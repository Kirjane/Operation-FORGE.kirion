const fs = require('fs');
const path = require('path');
const { repoRoot, forgeRoot, writeJson, canonicalJson, sha256, normalizeTask, loadConfig } = require('./io');
const { classifyTask, inferSignals, SIGNAL_KEYWORDS } = require('./classify');
const { scoreRisk, reconcileSignals, MODE_ORDER } = require('./risk');
const { routeTask, laneMap } = require('./route');
const { evaluateGates, STAGE_ORDER, REQUIREMENT_KINDS, INTERNAL_CHECKS } = require('./gates');
const { renderContext, renderRun } = require('./render');
const { probeGitRepository, runtimeFingerprint } = require('./git');
const { intakeTask } = require('./intake');
const { compileSemanticContext, semanticProviderDoctor } = require('./semantic-provider');
const { resolveFeatureContext, validateFeature } = require('./fci/resolve');
const { compactEngineeringContext } = require('./context-compactor');

function configFingerprint(cfg) {
  return sha256(canonicalJson({
    manifest: cfg.manifest,
    lanes: cfg.lanes,
    taskTypes: cfg.taskTypes,
    risk: cfg.risk,
    routing: cfg.routing,
    gates: cfg.gates,
    evidence: cfg.evidence,
  }));
}

function contextManifest(context) {
  const { documents = [], compacted_markdown, ...stable } = context || {};
  return { ...stable, documents: documents.map(({ content, ...d }) => d) };
}

function resolveTargetRepository(task, taskBaseDir) {
  if (!task.repository || !task.repository.path) return { status: 'NOT_REQUESTED' };
  const p = path.isAbsolute(task.repository.path)
    ? task.repository.path
    : path.resolve(taskBaseDir || process.cwd(), task.repository.path);
  return probeGitRepository(p);
}

// Opt-in FCI resolution: runs when `task.feature_context` is supplied OR when the host enables `requireFeaturePolicy`.
function compileFeatureContext(task, target, options) {
  const pin = task.feature_context;
  const requirePolicy = options.requireFeaturePolicy === true;
  if (!pin && !requirePolicy) return null;
  const host = options.featureContextHost;
  const blocked = code => ({
    status: 'BLOCKED', code, feature_id: pin ? pin.feature_id : null,
    manifest_sha256: pin ? pin.manifest_sha256 : null, authority_granted: false, evidence_ready: false,
  });
  if (!pin && requirePolicy) return blocked('FCI_MANDATORY_PIN_MISSING');
  if (!host || typeof host.loadManifest !== 'function') return blocked('FCI_HOST_UNAVAILABLE');
  try {
    let policy = null;
    if (requirePolicy || typeof host.policyForTask === 'function') {
      if (typeof host.policyForTask !== 'function') return blocked('FCI_POLICY_UNAVAILABLE');
      policy = host.policyForTask(task, target);
      if (!policy || policy.feature_id !== pin.feature_id || policy.manifest_sha256 !== pin.manifest_sha256) {
        return blocked('FCI_POLICY_PIN_MISMATCH');
      }
    }
    const raw = host.loadManifest(pin.feature_id, pin.manifest_sha256);
    if (validateFeature(raw)) return blocked('FCI_MANIFEST_INVALID');
    const feature = JSON.parse(JSON.stringify(raw));
    if (feature.feature_id !== pin.feature_id || sha256(canonicalJson(feature)) !== pin.manifest_sha256) {
      return blocked('FCI_MANIFEST_MISMATCH');
    }
    if (policy && !policy.required_claim_ids.every(id => (feature.required_claim_ids || []).includes(id))) {
      return blocked('FCI_POLICY_CLAIM_FLOOR_MISMATCH');
    }
    if (target.status !== 'RESOLVED' || target.clean !== true ||
        target.top_level !== path.resolve(feature.repository.path) ||
        target.head !== feature.repository.head ||
        (feature.repository.branch && target.branch !== feature.repository.branch)) {
      return blocked('FCI_TARGET_MISMATCH');
    }
    if (!Array.isArray(host.allowed_roots) ||
        !host.allowed_roots.some(root => typeof root === 'string' &&
          fs.realpathSync(path.resolve(root)) === fs.realpathSync(target.top_level))) {
      return blocked('FCI_TARGET_NOT_ALLOWLISTED');
    }
    if (task.repository?.sha && task.repository.sha !== target.head) return blocked('FCI_TASK_HEAD_MISMATCH');
    const resolved = resolveFeatureContext(feature, { allowed_roots: [target.top_level], verifiers: host.verifiers });
    if (resolved.status !== 'RESOLVED' || resolved.action_gate?.evidence_ready !== true) {
      return blocked(resolved.code || resolved.action_gate?.code || 'FCI_CONTEXT_UNVERIFIED');
    }
    return {
      status: 'EVIDENCE_READY', feature_id: pin.feature_id, manifest_sha256: pin.manifest_sha256,
      authority_granted: false, evidence_ready: true, repository: resolved.repository,
      contract: resolved.contract, sources: resolved.sources, claims: resolved.claims,
    };
  } catch {
    return blocked('FCI_HOST_RESOLUTION_FAILED');
  }
}

function buildTask(taskInput, options = {}) {
  const root = options.root || repoRoot();
  const fRoot = options.forgeRoot || forgeRoot(root);
  const cfg = loadConfig(root);
  const task = normalizeTask(taskInput);
  const classification = classifyTask(task, cfg.taskTypes);
  const baseSignals = inferSignals(task);
  const harness_git = probeGitRepository(root);
  const target_repository = resolveTargetRepository(task, options.taskBaseDir);
  const runtime_fingerprint = runtimeFingerprint(root);
  const config_sha256 = configFingerprint(cfg);

  if (classification.status !== 'RESOLVED') {
    const context = { status: 'BLOCKED', provider: 'GIT', reason: 'classification unresolved', documents: [], unresolved_links: [] };
    const gateCtx = { task, type: null, classification, signals: baseSignals, risk: { mode: 'LOW' }, route: null, context, harness_git, target_repository };
    const gates = evaluateGates(cfg.gates, gateCtx, { version: 1, claims: {} }, { throughStage: 'PRE_DESIGN' });
    return { cfg, task, classification, signals: baseSignals, risk: null, route: null, context, gates, gateCtx, harness_git, target_repository, runtime_fingerprint, config_sha256 };
  }

  const stage = options.stage || 'PRE_DESIGN';
  const reconciled = reconcileSignals(task, baseSignals, cfg.risk);
  const signals = reconciled.effectiveSignals;
  const risk = scoreRisk(task, classification.type, baseSignals, cfg.risk, { reconciled });
  const route = routeTask(classification.type, signals, risk.mode, cfg.routing, cfg.lanes, cfg.manifest.control_roots, {
    stage,
    projectOrigin: task.project_origin,
    workMode: task.work_mode,
    targetRepoPath: target_repository.status === 'RESOLVED' ? target_repository.top_level : null,
    forgeRoot: fRoot,
    includeEmpirical: task.include_empirical === true,
  });

  let context = compileSemanticContext(root, route, cfg.manifest, { provider: options.semanticProvider || 'GIT' });
  const feature = compileFeatureContext(task, target_repository, options);
  if (feature) {
    context = feature.evidence_ready === true
      ? { ...context, feature_context: feature }
      : { ...context, status: 'BLOCKED', reason: feature.code, documents: [], feature_context: feature };
  }

  // Always attach bounded obligation-locked compaction (16-32KB) when context resolved
  if (context.status === 'RESOLVED') {
    const cap = (cfg.manifest.context.compacted_max_bytes_by_mode || {})[risk.mode] || 24576;
    const compacted = compactEngineeringContext({
      repo: target_repository.top_level || 'Kirjane/Operation-FORGE.kirion',
      branch: target_repository.branch || harness_git.branch || 'UNKNOWN',
      exact_sha: target_repository.head || harness_git.head || 'UNKNOWN',
      risk_mode: risk.mode,
      authority_rules: ['Observable Git/runtime outranks prose.', 'Implementation != Acceptance.'],
      consequence_floors: risk.consequence_floors_fired,
      open_blockers: risk.unknown_obligations.map(u => u.obligation),
      documents: context.documents,
    }, { maxBytes: cap, forgeRoot: fRoot });
    context = { ...context, compacted_bytes: compacted.compacted_bytes, compacted_markdown: compacted.compacted_markdown };
  }

  const gateCtx = { task, type: classification.type, classification, signals, risk, route, context, harness_git, target_repository };
  const gates = evaluateGates(cfg.gates, gateCtx, { version: 1, claims: {} }, { throughStage: 'PRE_DESIGN' });
  return { cfg, task, classification, signals, risk, route, context, gates, gateCtx, harness_git, target_repository, runtime_fingerprint, config_sha256 };
}

function computeRun(run) {
  const task_sha256 = sha256(canonicalJson(run.task));
  const cm = contextManifest(run.context);
  const context_sha256 = run.context.status === 'RESOLVED' ? sha256(canonicalJson(cm)) : null;
  const basis = {
    harness_version: run.cfg.manifest.version,
    protocol_version: run.cfg.manifest.protocol_version,
    runtime_sha256: run.runtime_fingerprint.sha256,
    config_sha256: run.config_sha256,
    task_sha256,
    classification: run.classification,
    risk: run.risk,
    route: run.route && {
      lanes: run.route.lanes.map(x => x.id),
      deferred: (run.route.deferred_lanes || []).map(x => x.id),
      stage: run.route.evaluated_stage,
      profiles: run.route.profiles,
      active_signals: run.route.active_signals,
      unknown_signals: run.route.unknown_signals,
    },
    semantic_provider: 'GIT',
    context_sha256,
  };
  return { run_id: sha256(canonicalJson(basis)).slice(0, 20), task_sha256, context_sha256, context_manifest: cm };
}

function doctor(root = repoRoot(), options = {}) {
  const cfg = loadConfig(root);
  const errors = [];
  const warnings = [];
  let map = new Map();
  try { map = laneMap(cfg.lanes); } catch (e) { errors.push(e.message); }
  if (map.size === 0) errors.push('Lane registry must contain at least one lane');
  for (const r of cfg.manifest.control_roots || []) {
    if (!fs.existsSync(path.join(root, ...r.split('/')))) errors.push(`Missing control root: ${r}`);
  }
  for (const l of map.values()) {
    if (!fs.existsSync(path.join(root, ...l.path.split('/')))) errors.push(`Missing lane file for ${l.id}: ${l.path}`);
  }
  const semantic = semanticProviderDoctor(root, cfg.manifest, options);
  errors.push(...semantic.errors);
  warnings.push(...semantic.warnings);
  for (const [k, ids] of Object.entries(cfg.routing.by_task || {})) {
    for (const id of ids) if (!map.has(id)) errors.push(`routing.by_task.${k} references unknown lane ${id}`);
  }
  for (const [k, ids] of Object.entries(cfg.routing.by_signal || {})) {
    for (const id of ids) if (!map.has(id)) errors.push(`routing.by_signal.${k} references unknown lane ${id}`);
  }
  for (const [k, ids] of Object.entries(cfg.routing.by_mode || {})) {
    if (!MODE_ORDER.includes(k)) errors.push(`Unknown mode in routing.by_mode: ${k}`);
    for (const id of ids) if (!map.has(id)) errors.push(`routing.by_mode.${k} references unknown lane ${id}`);
  }
  for (const g of cfg.gates.gates || []) {
    if (!STAGE_ORDER.includes(g.stage)) errors.push(`Gate ${g.id} has unknown stage ${g.stage}`);
    const reqs = Array.isArray(g.requirements) ? g.requirements : (g.requirement ? [g.requirement] : []);
    if (reqs.length === 0) errors.push(`Gate ${g.id} is missing requirement`);
    for (const req of reqs) {
      if (!REQUIREMENT_KINDS.includes(req.kind)) errors.push(`Gate ${g.id} has unknown requirement kind ${req.kind}`);
      if (req.kind === 'internal' && !INTERNAL_CHECKS.includes(req.check)) errors.push(`Gate ${g.id} has unknown internal check ${req.check}`);
    }
  }
  const harness_git = probeGitRepository(root);
  const runtime_fingerprint = runtimeFingerprint(root);
  return {
    verdict: errors.length ? 'BLOCK' : 'PASS',
    harness: cfg.manifest.harness,
    version: cfg.manifest.version,
    lanes: map.size,
    task_types: Object.keys(cfg.taskTypes.types || {}).length,
    gates: (cfg.gates.gates || []).length,
    signals: Object.keys(SIGNAL_KEYWORDS).length,
    semantic_provider: semantic,
    harness_git,
    runtime_fingerprint,
    config_sha256: configFingerprint(cfg),
    errors,
    warnings,
  };
}

function bootstrapTask(taskInput, options = {}) {
  const root = options.root || repoRoot();
  const run = buildTask(taskInput, options);
  const meta = computeRun(run);
  const out = {
    run_id: meta.run_id,
    harness_version: run.cfg.manifest.version,
    protocol_version: run.cfg.manifest.protocol_version,
    runtime_sha256: run.runtime_fingerprint.sha256,
    config_sha256: run.config_sha256,
    task_sha256: meta.task_sha256,
    context_sha256: meta.context_sha256,
    semantic_provider: 'GIT',
    harness_git: run.harness_git,
    target_repository: run.target_repository,
    task: run.task,
    classification: run.classification,
    signals: run.signals,
    risk: run.risk,
    route: run.route,
    context: meta.context_manifest,
    compacted_markdown: run.context.compacted_markdown || null,
    gates: run.gates,
  };
  if (options.writeArtifacts !== false) {
    const outDir = options.outDir || path.join(root, '.harness', 'runs', run.task.id);
    fs.mkdirSync(outDir, { recursive: true });
    writeJson(path.join(outDir, 'route.json'), out);
    fs.writeFileSync(path.join(outDir, 'CONTEXT.md'), run.context.compacted_markdown || renderContext(run.context), 'utf8');
    fs.writeFileSync(path.join(outDir, 'RUN.md'), renderRun(out), 'utf8');
    out.out_dir = outDir;
  }
  return out;
}

function evaluateTask(taskInput, evidence, options = {}) {
  const throughStage = options.throughStage || 'PRE_DELIVERY';
  const run = buildTask(taskInput, { ...options, stage: options.stage || throughStage });
  const meta = computeRun(run);
  const evaluation = evaluateGates(run.cfg.gates, run.gateCtx, evidence, { throughStage });
  return {
    run_id: meta.run_id,
    harness_version: run.cfg.manifest.version,
    protocol_version: run.cfg.manifest.protocol_version,
    runtime_sha256: run.runtime_fingerprint.sha256,
    config_sha256: run.config_sha256,
    task_sha256: meta.task_sha256,
    context_sha256: meta.context_sha256,
    semantic_provider: 'GIT',
    harness_git: run.harness_git,
    target_repository: run.target_repository,
    task_id: run.task.id,
    classification: run.classification,
    risk: run.risk,
    route: run.route,
    context: meta.context_manifest,
    ...evaluation,
  };
}

function intake(input, options = {}) {
  const normalized = intakeTask(input);
  const run = buildTask(normalized, options);
  const meta = computeRun(run);
  return {
    task: run.task,
    run_id: meta.run_id,
    classification: run.classification,
    signals: run.signals,
    risk: run.risk,
    route: run.route,
    stop: run.classification.status !== 'RESOLVED' || run.context.status === 'BLOCKED',
    harness_git: run.harness_git,
    target_repository: run.target_repository,
  };
}

module.exports = { doctor, bootstrapTask, evaluateTask, intake, buildTask, computeRun, contextManifest };
