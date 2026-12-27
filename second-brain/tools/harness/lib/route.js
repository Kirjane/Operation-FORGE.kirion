const fs = require('fs');
const path = require('path');

const STAGE_ORDER = ['BOOTSTRAP', 'PRE_DESIGN', 'PRE_IMPLEMENTATION', 'PRE_DELIVERY', 'POST_DEPLOY', 'POST_VERIFY'];
const LOW_ESSENTIAL_LANES = new Set(['PROBLEM_SCOPE', 'CODE_QUALITY', 'VERIFICATION', 'DELIVERY_ACCEPTANCE']);

const EARLY_CONSTRAINT_HINTS = {
  BUILD_RELEASE: 'Verify packaging, artifact custody, and persistent upgrade continuity before architecture lock.',
  RUNTIME_HOST: 'Verify target OS, non-elevated ACLs, offline runtime capability, and persistent host constraints before design.',
  NETWORK_OPERATIONS: 'Verify LAN/offline connectivity, firewall/port boundaries, and transport custody before delegation.',
  COMMERCIAL_COMMITMENT: 'Verify recurring licensing and API tier limits before adopting dependencies.',
  RELIABILITY_RECOVERY: 'Verify backup/restore, RPO/RTO bounds, and rollback safety for persistent state before schema lock.',
  SUPPLY_CHAIN_TRUST: 'Verify third-party package/API capability via bounded probe before design commitment.',
};

function laneMap(registry) {
  const map = new Map();
  for (const [family, lanes] of Object.entries(registry.families || {})) {
    for (const lane of lanes) {
      if (map.has(lane.id)) throw new Error(`Duplicate lane id: ${lane.id}`);
      map.set(lane.id, { ...lane, family });
    }
  }
  return map;
}

function stageIndex(stage) {
  const i = STAGE_ORDER.indexOf(stage);
  if (i < 0) throw new Error(`Unknown lifecycle stage: ${stage}`);
  return i;
}

function applyStageScope(lanes, routing, taskType, stage) {
  const scope = routing.stage_scope || {};
  const floor = (routing.stage_floor_by_task || {})[taskType];
  const effectiveStage = floor && stageIndex(floor) > stageIndex(stage) ? floor : stage;
  const cutoff = stageIndex(effectiveStage);
  const active = [];
  const deferred = [];
  for (const lane of lanes) {
    const laneStage = scope[lane.id] || 'PRE_DESIGN';
    if (stageIndex(laneStage) <= cutoff) active.push({ ...lane, activates_at: laneStage });
    else deferred.push({ ...lane, activates_at: laneStage });
  }
  return { active, deferred, effectiveStage };
}

function detectProfilesAndStandards(signals, targetRepoPath, forgeRoot) {
  const profiles = [];
  if (targetRepoPath && fs.existsSync(targetRepoPath)) {
    try {
      const entries = fs.readdirSync(targetRepoPath);
      if (entries.some(e => e.endsWith('.sln') || e.endsWith('.csproj'))) profiles.push('profiles/csharp_aspnet.json');
      if (entries.includes('composer.json') || entries.includes('artisan')) profiles.push('profiles/php_laravel.json');
    } catch {}
  }
  const frontendDomains = [];
  if (signals.ui === true || signals.ui === 'UNKNOWN') {
    profiles.push('profiles/frontend_web.json');
    frontendDomains.push('evidence');
    if (signals.data === true || signals.auth === true || signals.financial === true) frontendDomains.push('integration');
  }
  if (signals.financial === true || signals.offline === true) {
    profiles.push('profiles/high_integrity.json');
  }
  const existingProfiles = [...new Set(profiles)].filter(p => !forgeRoot || fs.existsSync(path.join(forgeRoot, p)));
  return {
    profiles: existingProfiles,
    frontend_activation: frontendDomains.length ? { file: 'standards/frontend/activation.json', required_domains: [...new Set(frontendDomains)] } : null,
  };
}

function routeTask(type, signals, mode, routing, registry, controlRoots, options = {}) {
  const stage = options.stage || 'PRE_DESIGN';
  const map = laneMap(registry);
  const ids = new Set(routing.always || []);
  for (const id of (routing.by_task && routing.by_task[type]) || []) ids.add(id);
  for (const [signal, laneIds] of Object.entries(routing.by_signal || {})) {
    if (signals[signal] === true || signals[signal] === 'UNKNOWN') {
      for (const id of laneIds) ids.add(id);
    }
  }
  for (const id of (routing.by_mode && routing.by_mode[mode]) || []) ids.add(id);
  const unknown = [...ids].filter(id => !map.has(id));
  if (unknown.length) throw new Error(`Routing references unknown lane ids: ${unknown.join(', ')}`);

  const bySort = (a, b) => a.family.localeCompare(b.family) || a.id.localeCompare(b.id);
  const routed = [...ids].map(id => map.get(id)).sort(bySort);
  let { active, deferred, effectiveStage } = applyStageScope(routed, routing, type, stage);

  // Graduated PIO proportional LOW narrowing (always active)
  const hasUnknownSignals = Object.values(signals || {}).some(v => v === 'UNKNOWN');
  let proportionalNarrowed = false;
  let effectiveControlRoots = [...controlRoots];
  if (mode === 'LOW' && !hasUnknownSignals && (type === 'BUG_FIX' || type === 'REFACTOR')) {
    const kept = [];
    const newlyDeferred = [...deferred];
    for (const lane of active) {
      if (LOW_ESSENTIAL_LANES.has(lane.id)) kept.push(lane);
      else newlyDeferred.push({ ...lane, activates_at: lane.activates_at || 'PRE_IMPLEMENTATION' });
    }
    active = kept;
    deferred = newlyDeferred;
    const authorityRoots = effectiveControlRoots.filter(r => r.includes('AUTHORITY_AND_TRUTH'));
    if (authorityRoots.length) effectiveControlRoots = authorityRoots;
    proportionalNarrowed = true;
  }

  const earlyConstraintSummaries = effectiveStage === 'PRE_DESIGN'
    ? deferred.filter(l => EARLY_CONSTRAINT_HINTS[l.id]).map(l => ({ lane_id: l.id, activates_at: l.activates_at, summary: EARLY_CONSTRAINT_HINTS[l.id] }))
    : [];

  const bindings = detectProfilesAndStandards(signals, options.targetRepoPath, options.forgeRoot);

  return {
    task_type: type,
    rigor_mode: mode,
    evaluated_stage: effectiveStage,
    intake_protocol: 'protocols/project-inception.md',
    project_origin: options.projectOrigin || (options.targetRepoPath ? 'BROWNFIELD' : 'UNSPECIFIED'),
    work_mode: options.workMode || 'DISCOVERY',
    control_roots: effectiveControlRoots,
    lanes: active,
    deferred_lanes: deferred.map(x => ({ id: x.id, family: x.family, activates_at: x.activates_at })),
    early_constraint_summaries: earlyConstraintSummaries,
    proportional_narrowed: proportionalNarrowed,
    profiles: bindings.profiles,
    frontend_activation: bindings.frontend_activation,
    empirical_excluded: options.includeEmpirical !== true,
    routed_lane_count: routed.length,
    active_lane_count: active.length,
    families: [...new Set(active.map(x => x.family))].sort(),
    routed_families: [...new Set(routed.map(x => x.family))].sort(),
    active_signals: Object.keys(signals).filter(k => signals[k] === true).sort(),
    unknown_signals: Object.keys(signals).filter(k => signals[k] === 'UNKNOWN').sort(),
  };
}

module.exports = { routeTask, laneMap, applyStageScope, STAGE_ORDER, EARLY_CONSTRAINT_HINTS };
