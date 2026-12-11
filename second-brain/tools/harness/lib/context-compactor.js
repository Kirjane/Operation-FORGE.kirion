'use strict';

// Obligation-preserving deterministic context compaction and fresh-session reconstruction (V2).
// FEI-NX-02 & FEI-NX-06 hardened:
// - Caller-supplied items can NEVER elevate themselves to APPROVED_CANONICAL.
// - Authoritative obligations verify constitutional sources directly from committed Git blobs
//   against Ed25519 Issuer-signed (blob_sha, sha256, required_rules) pins and include ACTUAL
//   verbatim applicable constitutional rules (not merely hashes).
// - Complete untruncated blockers, evidence links, acceptance obligations, and mission state
//   are reconciled against exact live Git HEAD. If mandatory context exceeds maxBytes, refuses
//   to claim complete reconstruction (MANDATORY_OBLIGATIONS_EXCEED_BUDGET).

const { canonicalJson, sha256 } = require('./io');
const { canonicalSerialize } = require('./canonical-json');
const { scanThreats, redactSensitiveValue } = require('./threat-scanner');
const {
  assertBoundWorktree,
  gitExec,
  loadApprovedRepositoryMemory,
} = require('./memory-lifecycle');
const { rebuildFromGitMemory, searchEpisodicMemory, boundExcerpt } = require('./episodic-index');

const SHA_PATTERN = /^[a-f0-9]{40}$/;
const UNVERIFIED_HEADING = '## Unverified / Working Hypotheses';
const DEFAULT_MANDATORY_CONSTITUTIONAL_PATHS = ['AGENTS.md', 'SYSTEM_BOUNDARY.md', 'EVIDENCE_CROSSWALK.md'];
const TRUST_PRIORITY = {
  APPROVED_CANONICAL: 3,
  VERIFIED_EPISODE: 2,
  UNVERIFIED_EPISODE: 1,
  AUTOMATED_NOISE: 0,
};

function estimateTokens(bytes) {
  return Math.ceil(bytes / 4);
}

function validateObligationShape(obligations) {
  if (!obligations || typeof obligations !== 'object') {
    throw new Error('MANDATORY_OBLIGATIONS_REQUIRED');
  }
  const {
    constitutional_rules = [],
    authority_rules,
    mission_state,
    source_sha,
    safety_constraints,
    open_blockers,
    acceptance_obligations = [],
    evidence_links,
  } = obligations;
  if (!Array.isArray(authority_rules) || authority_rules.length === 0) {
    throw new Error('MANDATORY_AUTHORITY_RULES_REQUIRED');
  }
  if (typeof mission_state !== 'string' || !mission_state.trim()) {
    throw new Error('MANDATORY_MISSION_STATE_REQUIRED');
  }
  if (typeof source_sha !== 'string' || !SHA_PATTERN.test(source_sha) || /^0+$/.test(source_sha)) {
    throw new Error('MANDATORY_SOURCE_SHA_INVALID');
  }
  if (!Array.isArray(safety_constraints) || safety_constraints.length === 0) {
    throw new Error('MANDATORY_SAFETY_CONSTRAINTS_REQUIRED');
  }
  if (!Array.isArray(open_blockers)) {
    throw new Error('MANDATORY_OPEN_BLOCKERS_ARRAY_REQUIRED');
  }
  if (!Array.isArray(evidence_links)) {
    throw new Error('MANDATORY_EVIDENCE_LINKS_ARRAY_REQUIRED');
  }
  return {
    constitutional_rules: [...new Set((constitutional_rules || []).map(x => String(x).trim()).filter(Boolean))],
    authority_rules: [...new Set(authority_rules.map(x => String(x).trim()).filter(Boolean))],
    mission_state: mission_state.trim(),
    source_sha,
    safety_constraints: [...new Set(safety_constraints.map(x => String(x).trim()).filter(Boolean))],
    open_blockers: [...new Set(open_blockers.map(x => String(x).trim()).filter(Boolean))],
    acceptance_obligations: [...new Set((acceptance_obligations || []).map(x => String(x).trim()).filter(Boolean))],
    evidence_links: [...new Set(evidence_links.map(x => String(x).trim()).filter(Boolean))],
  };
}

const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const ALLOWED_APPLICABILITY_KEYS = new Set(['repositories', 'branches', 'all_repositories']);

function assertAllowedRepoScope(repository, allowedRepositories) {
  const repo = String(repository || '').toLowerCase();
  if (!REPO_PATTERN.test(repo)) {
    throw new Error('INVALID_REPOSITORY');
  }
  if (Array.isArray(allowedRepositories) && !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }
  return repo;
}

function evaluateRuleApplicability(applicability, { repository, branch, ruleId, sourcePath }) {
  if (applicability === undefined) return true;
  if (typeof applicability === 'string') {
    if (!applicability.trim()) {
      throw new Error(`CONSTITUTIONAL_RULE_APPLICABILITY_INVALID: ${ruleId} in ${sourcePath}`);
    }
    return true;
  }
  if (!applicability || typeof applicability !== 'object' || Array.isArray(applicability)) {
    throw new Error(`CONSTITUTIONAL_RULE_APPLICABILITY_INVALID: ${ruleId} in ${sourcePath}`);
  }
  const keys = Object.keys(applicability);
  if (keys.length === 0) {
    throw new Error(`CONSTITUTIONAL_RULE_APPLICABILITY_INVALID: ${ruleId} in ${sourcePath}`);
  }
  for (const k of keys) {
    if (!ALLOWED_APPLICABILITY_KEYS.has(k)) {
      throw new Error(`CONSTITUTIONAL_RULE_APPLICABILITY_INVALID: unknown key ${k} on ${ruleId} in ${sourcePath}`);
    }
  }
  if (applicability.all_repositories !== undefined && typeof applicability.all_repositories !== 'boolean') {
    throw new Error(`CONSTITUTIONAL_RULE_APPLICABILITY_INVALID: ${ruleId} in ${sourcePath}`);
  }
  if (applicability.repositories !== undefined) {
    if (!Array.isArray(applicability.repositories) || applicability.repositories.length === 0) {
      throw new Error(`CONSTITUTIONAL_RULE_APPLICABILITY_INVALID: ${ruleId} in ${sourcePath}`);
    }
    const repoMatch = applicability.repositories.some(
      r => String(r).toLowerCase() === String(repository).toLowerCase()
    );
    if (!repoMatch) return false;
  }
  if (applicability.branches !== undefined) {
    if (!Array.isArray(applicability.branches) || applicability.branches.length === 0) {
      throw new Error(`CONSTITUTIONAL_RULE_APPLICABILITY_INVALID: ${ruleId} in ${sourcePath}`);
    }
    if (!applicability.branches.includes(branch)) return false;
  }
  return true;
}

function deriveAuthoritativeObligations({
  repoRoot,
  repository,
  allowedRepositories,
  authorityVerifier,
  missionEnvelope = null,
  approvedRecords = [],
  callerSuppliedObligations = null,
  snapshotSha = null,
}) {
  assertAllowedRepoScope(repository, allowedRepositories);
  if (!authorityVerifier || typeof authorityVerifier.verifySignedMissionRecord !== 'function') {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE: cannot derive authoritative obligations');
  }
  const { gitTop, bound } = assertBoundWorktree(repoRoot, { repository, authorityVerifier });
  const branchRes = gitExec(gitTop, ['rev-parse', '--abbrev-ref', 'HEAD']);
  const headRes = snapshotSha
    ? gitExec(gitTop, ['rev-parse', '--verify', `${snapshotSha}^{commit}`])
    : gitExec(gitTop, ['rev-parse', 'HEAD']);
  if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout) || !branchRes.ok) {
    throw new Error('GIT_REALITY_UNRESOLVED');
  }
  const observedHead = headRes.stdout;
  const observedBranch = branchRes.stdout;

  // Verify Ed25519 Issuer-signed mission record bound to exact immutable snapshot commit!
  const signedEnv = missionEnvelope || authorityVerifier.getSignedMissionEnvelopeForRepo(repository);
  const mission = authorityVerifier.verifySignedMissionRecord(signedEnv, repository, observedHead);

  // IV-NX-07: Protected constitutional manifest independent of current repo file presence!
  // Mandatory sources MUST remain mandatory even if deleted from the repository unless an explicit
  // Root-signed `authorized_removals` entry authorizes removal/supersession!
  const sources = Array.isArray(mission.constitutional_sources) ? mission.constitutional_sources : [];
  if (sources.length === 0) {
    throw new Error('CONSTITUTIONAL_SOURCE_PINS_REQUIRED');
  }
  const pinnedByPath = new Map();
  for (const s of sources) {
    if (!s || typeof s.path !== 'string' || !s.path.trim()) {
      throw new Error('CONSTITUTIONAL_SOURCE_PATH_INVALID');
    }
    if (pinnedByPath.has(s.path)) {
      throw new Error(`CONSTITUTIONAL_SOURCE_DUPLICATE_PATH: ${s.path}`);
    }
    pinnedByPath.set(s.path, s);
  }

  const protectedManifest = typeof authorityVerifier.getConstitutionalManifest === 'function'
    ? authorityVerifier.getConstitutionalManifest(repository)
    : null;

  // R-03: Enforce external freshness constitutional pin unconditionally (even when protectedManifest is omitted!)
  const extConstPin = typeof authorityVerifier.getExternalConstitutionalPin === 'function'
    ? authorityVerifier.getExternalConstitutionalPin(repository, { hasProtectedManifest: Boolean(protectedManifest) })
    : null;

  const authorizedRemovalMap = new Map();
  const manifestSourceMap = new Map();
  const removedManifestSources = [];
  let manifestSha256 = null;
  if (protectedManifest) {
    if (!Number.isSafeInteger(protectedManifest.manifest_version) || protectedManifest.manifest_version < 1) {
      throw new Error('CONSTITUTIONAL_MANIFEST_VERSION_INVALID');
    }
    manifestSha256 = sha256(canonicalSerialize(protectedManifest));
    if (!Number.isSafeInteger(mission.constitutional_manifest_version)) {
      throw new Error('CONSTITUTIONAL_MANIFEST_VERSION_REQUIRED');
    }
    if (mission.constitutional_manifest_version !== protectedManifest.manifest_version) {
      throw new Error(
        `CONSTITUTIONAL_MANIFEST_VERSION_MISMATCH: mission=${mission.constitutional_manifest_version} manifest=${protectedManifest.manifest_version}`
      );
    }
    if (extConstPin) {
      if (
        extConstPin.manifest_version !== protectedManifest.manifest_version ||
        extConstPin.manifest_sha256 !== manifestSha256
      ) {
        throw new Error('CONSTITUTIONAL_MANIFEST_FRESHNESS_MISMATCH');
      }
    }

    const activeSources = Array.isArray(protectedManifest.mandatory_sources) ? protectedManifest.mandatory_sources : [];
    const removals = Array.isArray(protectedManifest.authorized_removals) ? protectedManifest.authorized_removals : [];
    const declaredSourcePaths = new Set();
    for (const ms of activeSources) {
      if (!ms || typeof ms.path !== 'string' || !ms.path.trim()) {
        throw new Error('CONSTITUTIONAL_MANIFEST_ENTRY_INVALID');
      }
      if (declaredSourcePaths.has(ms.path)) {
        throw new Error(`CONSTITUTIONAL_MANIFEST_DUPLICATE_PATH: ${ms.path}`);
      }
      declaredSourcePaths.add(ms.path);
      const st = ms.status ?? 'ACTIVE';
      if (st !== 'ACTIVE' && st !== 'REMOVED') {
        throw new Error(`CONSTITUTIONAL_MANIFEST_STATUS_INVALID: ${ms.path}`);
      }
      if (st === 'ACTIVE') {
        manifestSourceMap.set(ms.path, ms);
      } else {
        removedManifestSources.push(ms);
      }
    }
    if (manifestSourceMap.size === 0) {
      throw new Error('CONSTITUTIONAL_MANIFEST_EMPTY');
    }
    for (const rem of removals) {
      if (!rem || typeof rem.path !== 'string' || !rem.authorization_ref || !rem.reason) {
        throw new Error('CONSTITUTIONAL_REMOVAL_ENTRY_INVALID');
      }
      if (!declaredSourcePaths.has(rem.path)) {
        throw new Error(`CONSTITUTIONAL_REMOVAL_UNKNOWN_SOURCE: ${rem.path}`);
      }
      if (authorizedRemovalMap.has(rem.path)) {
        throw new Error(`CONSTITUTIONAL_REMOVAL_DUPLICATE_PATH: ${rem.path}`);
      }
      authorizedRemovalMap.set(rem.path, rem);
    }
    const survivingActiveSources = new Set();
    for (const mPath of manifestSourceMap.keys()) {
      if (!authorizedRemovalMap.has(mPath)) {
        survivingActiveSources.add(mPath);
      }
    }
    if (survivingActiveSources.size === 0) {
      throw new Error('CONSTITUTIONAL_MANIFEST_EMPTY');
    }
    for (const rem of removals) {
      if (rem.superseded_by) {
        if (rem.superseded_by === rem.path || !survivingActiveSources.has(rem.superseded_by)) {
          throw new Error(`CONSTITUTIONAL_REMOVAL_CHAINED_TARGET_DENIED: ${rem.path} -> ${rem.superseded_by}`);
        }
      } else if (rem.disposition !== 'RETIRED') {
        throw new Error('CONSTITUTIONAL_REMOVAL_ENTRY_INVALID');
      }
    }
    // V-NX-08: Every removed mandatory source MUST have an explicit Root-signed authorized_removals entry!
    for (const remSrc of removedManifestSources) {
      if (!authorizedRemovalMap.has(remSrc.path)) {
        throw new Error(`CONSTITUTIONAL_REMOVAL_UNAUTHORIZED: ${remSrc.path}`);
      }
    }
    for (const [mPath, ms] of manifestSourceMap.entries()) {
      if (authorizedRemovalMap.has(mPath)) {
        removedManifestSources.push(ms);
        continue;
      }
      const existsInCommit = gitExec(gitTop, ['cat-file', '-e', `${observedHead}:${mPath}`]);
      if (!existsInCommit.ok) {
        throw new Error(`MANDATORY_CONSTITUTIONAL_SOURCE_DELETED_OR_MISSING: ${mPath}`);
      }
      if (!pinnedByPath.has(mPath)) {
        throw new Error(`MANDATORY_CONSTITUTIONAL_SOURCE_UNPINNED: ${mPath}`);
      }
    }
  } else {
    const requiredConstitutionalCandidates =
      Array.isArray(bound.mandatory_constitutional_paths) && bound.mandatory_constitutional_paths.length > 0
        ? bound.mandatory_constitutional_paths
        : DEFAULT_MANDATORY_CONSTITUTIONAL_PATHS;
    for (const mandatoryPath of requiredConstitutionalCandidates) {
      const existsInCommit = gitExec(gitTop, ['cat-file', '-e', `${observedHead}:${mandatoryPath}`]);
      if (!existsInCommit.ok) {
        throw new Error(`MANDATORY_CONSTITUTIONAL_SOURCE_DELETED_OR_MISSING: ${mandatoryPath}`);
      }
      if (!pinnedByPath.has(mandatoryPath)) {
        throw new Error(`MANDATORY_CONSTITUTIONAL_SOURCE_UNPINNED: ${mandatoryPath}`);
      }
    }
  }
  const constitutionalDigests = [];
  const verifiedConstitutionalRules = [];
  const committedContentByPath = new Map();

  for (const pin of sources) {
    if (!pin || typeof pin.path !== 'string' || !pin.path || pin.path.includes('..') || pin.path.includes('\\')) {
      throw new Error('CONSTITUTIONAL_SOURCE_PATH_INVALID');
    }
    if (authorizedRemovalMap.has(pin.path)) {
      throw new Error(`CONSTITUTIONAL_REMOVED_SOURCE_PINNED: ${pin.path}`);
    }
    if (typeof pin.expected_blob_sha !== 'string' || !SHA_PATTERN.test(pin.expected_blob_sha)) {
      throw new Error(`CONSTITUTIONAL_SOURCE_BLOB_SHA_REQUIRED: ${pin.path}`);
    }
    const blobIdRes = gitExec(gitTop, ['rev-parse', '--verify', `${observedHead}:${pin.path}`]);
    if (!blobIdRes.ok || !SHA_PATTERN.test(blobIdRes.stdout)) {
      throw new Error(`CONSTITUTIONAL_SOURCE_MISSING_IN_COMMIT: ${pin.path}`);
    }
    if (blobIdRes.stdout !== pin.expected_blob_sha) {
      throw new Error(`CONSTITUTIONAL_SOURCE_TAMPERED: blob SHA mismatch for ${pin.path}`);
    }
    const blobRes = gitExec(gitTop, ['cat-file', 'blob', blobIdRes.stdout]);
    if (!blobRes.ok) throw new Error(`CONSTITUTIONAL_SOURCE_READ_FAILED: ${pin.path}`);
    const content = blobRes.rawStdout.replace(/\r\n/g, '\n');
    committedContentByPath.set(pin.path, content);
    const actualSha256 = sha256(content);
    if (!pin.expected_sha256 || actualSha256 !== pin.expected_sha256) {
      throw new Error(`CONSTITUTIONAL_SOURCE_TAMPERED: sha256 mismatch for ${pin.path}`);
    }

    // Cross-verify against Root-signed protected constitutional manifest when present!
    const mEntry = manifestSourceMap.get(pin.path);
    const manifestRuleTexts = new Set();
    if (mEntry) {
      if (mEntry.expected_blob_sha && blobIdRes.stdout !== mEntry.expected_blob_sha) {
        throw new Error(`CONSTITUTIONAL_MANIFEST_BLOB_MISMATCH: ${pin.path}`);
      }
      if (mEntry.expected_sha256 && actualSha256 !== mEntry.expected_sha256) {
        throw new Error(`CONSTITUTIONAL_MANIFEST_SHA256_MISMATCH: ${pin.path}`);
      }
      for (const mr of mEntry.mandatory_rules || []) {
        const mrText = String(mr.text || '').trim();
        const mrId = String(mr.rule_id || '').trim();
        if (!mrId || !mrText || !content.includes(mrText)) {
          throw new Error(`CONSTITUTIONAL_RULE_MISSING_IN_SOURCE: ${mrId} in ${pin.path}`);
        }
        if (!evaluateRuleApplicability(mr.applicability, { repository, branch: observedBranch, ruleId: mrId, sourcePath: pin.path })) {
          continue;
        }
        manifestRuleTexts.add(mrText);
        verifiedConstitutionalRules.push(`[${pin.path} | ${mrId}] ${mrText}`);
      }
    }

    const requiredRules = Array.isArray(pin.required_rules) ? pin.required_rules : [];
    if (requiredRules.length === 0) {
      throw new Error(`CONSTITUTIONAL_REQUIRED_RULES_EMPTY: ${pin.path}`);
    }
    let extraMissionRules = 0;
    for (const ruleText of requiredRules) {
      const trimmed = String(ruleText || '').trim();
      if (!trimmed || !content.includes(trimmed)) {
        throw new Error(`CONSTITUTIONAL_RULE_MISSING_IN_SOURCE: "${trimmed}" not found in ${pin.path}`);
      }
      // D-03: Never silently drop mission required_rules when protectedManifest is present!
      if (!manifestRuleTexts.has(trimmed)) {
        verifiedConstitutionalRules.push(`[${pin.path}] ${trimmed}`);
        extraMissionRules += 1;
      }
    }
    constitutionalDigests.push({
      path: pin.path,
      blob_sha: blobIdRes.stdout,
      sha256: actualSha256,
      rules_verified: (mEntry ? manifestRuleTexts.size : 0) + extraMissionRules,
    });
  }

  // V-NX-08: Verify mandatory rules of removed/superseded sources are preserved verbatim in superseded_by
  // unless explicitly retired via authorized_removals.retired_rule_ids!
  for (const remSrc of removedManifestSources) {
    const rem = authorizedRemovalMap.get(remSrc.path);
    const retiredSet = new Set(Array.isArray(rem.retired_rule_ids) ? rem.retired_rule_ids : []);
    for (const mr of remSrc.mandatory_rules || []) {
      const mrId = String(mr.rule_id || '').trim();
      const mrText = String(mr.text || '').trim();
      if (!mrId || !mrText) {
        throw new Error(`CONSTITUTIONAL_TRANSITION_RULE_INVALID: ${remSrc.path}`);
      }
      if (!evaluateRuleApplicability(mr.applicability, { repository, branch: observedBranch, ruleId: mrId, sourcePath: remSrc.path })) {
        continue;
      }
      if (retiredSet.has(mrId)) continue;
      if (!rem.superseded_by) {
        throw new Error(`CONSTITUTIONAL_TRANSITION_RULE_DROPPED: ${mrId} from ${remSrc.path}`);
      }
      const targetContent = committedContentByPath.get(rem.superseded_by);
      if (!targetContent || !targetContent.includes(mrText)) {
        throw new Error(`CONSTITUTIONAL_TRANSITION_RULE_DROPPED: ${mrId} missing from ${rem.superseded_by}`);
      }
      const entryLine = `[${rem.superseded_by} | ${mrId}] ${mrText}`;
      if (!verifiedConstitutionalRules.includes(entryLine)) {
        verifiedConstitutionalRules.push(entryLine);
      }
    }
  }

  // Reconcile COMPLETE, UNTRUNCATED blocker register (no .slice truncation!)
  const derivedBlockers = [...(mission.open_blockers || [])];
  for (const rec of approvedRecords || []) {
    if (rec.status !== 'ACTIVE') continue;
    for (const item of rec.records || []) {
      if (item.kind === 'NEXT_ACTION' || item.kind === 'FAILURE') {
        const entry = `[${rec.id}:${item.kind}] ${item.text}`;
        if (!derivedBlockers.includes(entry)) derivedBlockers.push(entry);
      }
    }
  }

  const derived = validateObligationShape({
    constitutional_rules: verifiedConstitutionalRules,
    authority_rules: [...(mission.authority_rules || [])],
    mission_state: mission.mission_state,
    source_sha: observedHead,
    safety_constraints: [...(mission.safety_constraints || [])],
    open_blockers: derivedBlockers,
    acceptance_obligations: [...(mission.acceptance_obligations || [])],
    evidence_links: [...(mission.evidence_links || [])],
  });

  // Strict check when caller supplies supplemental obligation claims: refuse omitted/substituted/obsolete
  if (callerSuppliedObligations !== null && callerSuppliedObligations !== undefined) {
    if (typeof callerSuppliedObligations !== 'object') {
      throw new Error('OBLIGATION_CALLER_PAYLOAD_INVALID');
    }
    if (callerSuppliedObligations.source_sha && callerSuppliedObligations.source_sha !== observedHead) {
      throw new Error(`OBLIGATION_SOURCE_SHA_OBSOLETE_OR_MISMATCH: caller=${callerSuppliedObligations.source_sha} observed=${observedHead}`);
    }
    if (callerSuppliedObligations.mission_state && callerSuppliedObligations.mission_state.trim() !== mission.mission_state.trim()) {
      throw new Error('OBLIGATION_OMITTED_OR_SUBSTITUTED: mission_state mismatch');
    }
    const checkSet = (callerArr, requiredArr, label) => {
      if (!Array.isArray(callerArr)) return;
      const provided = new Set(callerArr.map(x => String(x).trim()));
      for (const req of requiredArr || []) {
        if (!provided.has(String(req).trim())) {
          throw new Error(`OBLIGATION_OMITTED_OR_SUBSTITUTED: missing ${label} "${req}"`);
        }
      }
    };
    checkSet(callerSuppliedObligations.constitutional_rules, verifiedConstitutionalRules, 'constitutional_rule');
    checkSet(callerSuppliedObligations.authority_rules, mission.authority_rules, 'authority_rule');
    checkSet(callerSuppliedObligations.safety_constraints, mission.safety_constraints, 'safety_constraint');
    checkSet(callerSuppliedObligations.open_blockers, derivedBlockers, 'open_blocker');
    checkSet(callerSuppliedObligations.acceptance_obligations, mission.acceptance_obligations, 'acceptance_obligation');
    checkSet(callerSuppliedObligations.evidence_links, mission.evidence_links, 'evidence_link');
  }

  return {
    obligations: derived,
    provenance: 'AUTHORITY_DERIVED',
    authority_verified: true,
    constitutional_manifest_verified: Boolean(protectedManifest),
    mission_id: mission.mission_id,
    observed_head: observedHead,
    observed_branch: observedBranch,
    constitutional_digests: constitutionalDigests,
    trust_mode: mission.trust_mode,
    operational_authority_established: mission.operational_authority_established,
  };
}

function renderObligationsSection(ob, provenanceLabel) {
  const lines = [
    `## Mandatory Engineering Obligations (${provenanceLabel} — Protected, Never Truncated)`,
    `- Mission State: ${ob.mission_state}`,
    `- Exact Source SHA: ${ob.source_sha}`,
  ];
  if (ob.constitutional_rules.length > 0) {
    lines.push('### Verified Constitutional Rules (Verbatim)', ...ob.constitutional_rules.map(r => `- ${r}`));
  }
  lines.push(
    '### Authority Rules',
    ...ob.authority_rules.map(r => `- ${r}`),
    '### Safety Constraints',
    ...ob.safety_constraints.map(c => `- ${c}`),
    '### Open Blockers',
    ...(ob.open_blockers.length ? ob.open_blockers.map(b => `- ${b}`) : ['- None']),
    '### Acceptance Obligations',
    ...(ob.acceptance_obligations.length ? ob.acceptance_obligations.map(a => `- ${a}`) : ['- None']),
    '### Evidence Links',
    ...(ob.evidence_links.length ? ob.evidence_links.map(e => `- ${e}`) : ['- None'])
  );
  return lines.join('\n');
}

function verifyObligationsRetained(renderedText, ob) {
  const missing = [];
  if (!renderedText.includes(ob.mission_state)) missing.push('mission_state');
  if (!renderedText.includes(ob.source_sha)) missing.push('source_sha');
  for (const r of ob.constitutional_rules) if (!renderedText.includes(r)) missing.push(`constitutional_rule:${r}`);
  for (const r of ob.authority_rules) if (!renderedText.includes(r)) missing.push(`authority_rule:${r}`);
  for (const c of ob.safety_constraints) if (!renderedText.includes(c)) missing.push(`safety_constraint:${c}`);
  for (const b of ob.open_blockers) if (!renderedText.includes(b)) missing.push(`open_blocker:${b}`);
  for (const a of ob.acceptance_obligations) if (!renderedText.includes(a)) missing.push(`acceptance_obligation:${a}`);
  for (const e of ob.evidence_links) if (!renderedText.includes(e)) missing.push(`evidence_link:${e}`);
  return missing;
}

function compactEngineeringContext({
  obligations,
  obligationsProvenance = 'CALLER_SUPPLIED_UNVERIFIED',
  verifiedCanonicalItems = [],
  items = [],
  maxBytes = 12288,
  excerptMaxChars = 420,
  operatorPreferences = null,
}) {
  const ob = validateObligationShape(obligations);
  const isAuthorityDerived = obligationsProvenance === 'AUTHORITY_DERIVED';

  for (const item of items) {
    if (item && item.trust_tier === 'APPROVED_CANONICAL') {
      throw new Error(`CALLER_CANONICAL_TRUST_DENIED: item "${item.id || 'unnamed'}" cannot claim APPROVED_CANONICAL`);
    }
  }
  for (const cItem of verifiedCanonicalItems) {
    if (!cItem || cItem._canonical_provenance !== 'VERIFIED_GIT_MEMORY') {
      throw new Error('UNVERIFIED_CANONICAL_CHANNEL_ITEM');
    }
  }

  const protectedBlock = renderObligationsSection(
    ob,
    isAuthorityDerived ? 'AUTHORITY-DERIVED' : 'CALLER-SUPPLIED UNVERIFIED'
  );
  function renderFinalContext(vLines, uLines, pLines) {
    const secs = [
      protectedBlock,
      '## Approved Institutional & Project Memory',
      ...(vLines.length ? vLines : ['- None loaded']),
      UNVERIFIED_HEADING,
      ...(uLines.length ? uLines : ['None.']),
    ];
    if (pLines.length > 0) {
      secs.push(
        '## Non-Authoritative Operator Preferences (Scoped Hints Only — Grants No Authority)',
        ...pLines
      );
    }
    return secs.join('\n\n') + '\n';
  }

  // CR-09: Enforce strict final rendered byte budget including ALL formatting, headings, and metadata!
  const baselineRenderedBytes = Buffer.byteLength(renderFinalContext([], [], []), 'utf8');
  if (baselineRenderedBytes > maxBytes) {
    throw new Error(`MANDATORY_OBLIGATIONS_EXCEED_BUDGET: required_rendered_bytes=${baselineRenderedBytes} maxBytes=${maxBytes}`);
  }

  const combinedInput = [
    ...verifiedCanonicalItems.map(it => ({ ...it, trust_tier: 'APPROVED_CANONICAL' })),
    ...items.map(it => ({ ...it, trust_tier: it.trust_tier || 'UNVERIFIED_EPISODE' })),
  ];
  const rawPayload = [
    protectedBlock,
    ...combinedInput.map(it => `${it.title || it.id || ''}\n${it.body || it.text || ''}`),
  ].join('\n\n');
  const rawBytes = Buffer.byteLength(rawPayload, 'utf8');

  const ranked = [...combinedInput].sort((a, b) => {
    const ta = TRUST_PRIORITY[a.trust_tier] ?? 0;
    const tb = TRUST_PRIORITY[b.trust_tier] ?? 0;
    if (tb !== ta) return tb - ta;
    const sa = Number(a.score || 0);
    const sb = Number(b.score || 0);
    if (sb !== sa) return sb - sa;
    return String(a.id || a.record_id || '').localeCompare(String(b.id || b.record_id || ''));
  });

  const verifiedLines = [];
  const unverifiedLines = [];
  const includedManifest = [];
  const omittedManifest = [];

  for (const item of ranked) {
    const id = String(item.id || item.record_id || 'unnamed');
    if (item.status === 'SUPERSEDED' || item.status === 'REVOKED') {
      omittedManifest.push({ id, reason: item.status });
      continue;
    }
    const rawText = String(item.body || item.text || '').trim();
    if (!rawText) {
      omittedManifest.push({ id, reason: 'EMPTY' });
      continue;
    }
    const redacted = redactSensitiveValue(rawText);
    const threats = scanThreats(redacted.value, 'strict');
    if (threats.length > 0) {
      omittedManifest.push({ id, reason: 'THREAT_QUARANTINED', threats });
      continue;
    }
    const isVerified = item._canonical_provenance === 'VERIFIED_GIT_MEMORY' && item.trust_tier === 'APPROVED_CANONICAL';
    const trust = isVerified ? 'APPROVED_CANONICAL' : item.trust_tier;
    const compactText = boundExcerpt(redacted.value, isVerified ? Math.max(excerptMaxChars, 600) : excerptMaxChars);
    const origin = item.origin_ref || item.source?.url || item.path || 'unknown-origin';
    const sha = item.candidate_sha || 'unknown-sha';

    const line = isVerified
      ? `- [${id} | ${trust} | sha=${sha.slice(0, 12)} | origin=${origin}] ${compactText}`
      : `- UNVERIFIED: ${compactText} — basis=${origin} (id=${id}, trust=${trust}, sha=${sha.slice(0, 12)})`;

    const candidateV = isVerified ? [...verifiedLines, line] : verifiedLines;
    const candidateU = isVerified ? unverifiedLines : [...unverifiedLines, line];
    const candidateBytes = Buffer.byteLength(renderFinalContext(candidateV, candidateU, []), 'utf8');
    if (candidateBytes > maxBytes) {
      omittedManifest.push({ id, reason: 'BYTE_BUDGET', bytes: Buffer.byteLength(line + '\n', 'utf8') });
      continue;
    }
    if (isVerified) verifiedLines.push(line);
    else unverifiedLines.push(line);
    includedManifest.push({
      id,
      trust_tier: trust,
      origin_ref: origin,
      candidate_sha: sha,
      original_bytes: Buffer.byteLength(rawText, 'utf8'),
      compacted_bytes: Buffer.byteLength(line + '\n', 'utf8'),
      untrusted_data: !isVerified,
    });
  }

  const prefLines = [];
  if (operatorPreferences && typeof operatorPreferences === 'object') {
    for (const [key, val] of Object.entries(operatorPreferences)) {
      const text = `${key}: ${String(val)}`;
      if (scanThreats(text, 'strict').length > 0) continue;
      const line = `- ${redactSensitiveValue(text).value}`;
      const candidatePrefs = [...prefLines, line];
      if (Buffer.byteLength(renderFinalContext(verifiedLines, unverifiedLines, candidatePrefs), 'utf8') <= maxBytes) {
        prefLines.push(line);
      }
    }
  }

  const compactedText = renderFinalContext(verifiedLines, unverifiedLines, prefLines);
  const compactedBytes = Buffer.byteLength(compactedText, 'utf8');
  if (compactedBytes > maxBytes) {
    throw new Error(`FINAL_CONTEXT_BUDGET_EXCEEDED: actual=${compactedBytes} maxBytes=${maxBytes}`);
  }
  const missingObligations = verifyObligationsRetained(compactedText, ob);
  if (missingObligations.length > 0) {
    throw new Error(`COMPACTION_OBLIGATION_LOSS: ${missingObligations.join(',')}`);
  }
  const rawTokens = estimateTokens(rawBytes);
  const compactedTokens = estimateTokens(compactedBytes);
  const manifest = {
    schema_version: 2,
    obligations_provenance: isAuthorityDerived ? 'AUTHORITY_DERIVED' : 'CALLER_SUPPLIED_UNVERIFIED',
    obligations_authority_verified: isAuthorityDerived,
    obligations_text_retained: true,
    constitutional_rules_included_verbatim: ob.constitutional_rules.length > 0,
    epistemic_stance_preserved: true,
    source_sha: ob.source_sha,
    included_count: includedManifest.length,
    omitted_count: omittedManifest.length,
    included: includedManifest,
    omitted: omittedManifest,
    operator_preferences_authoritative: false,
    metrics: {
      raw_bytes: rawBytes,
      compacted_bytes: compactedBytes,
      bytes_saved: Math.max(0, rawBytes - compactedBytes),
      estimated_raw_tokens: rawTokens,
      estimated_compacted_tokens: compactedTokens,
      estimated_tokens_saved: Math.max(0, rawTokens - compactedTokens),
      compression_ratio: rawBytes > 0 ? Number((compactedBytes / rawBytes).toFixed(4)) : 1,
    },
  };
  manifest.manifest_sha256 = sha256(canonicalJson(manifest));

  return {
    compacted_context: compactedText,
    manifest,
  };
}

function reconstructFreshSessionContext({
  repoRoot,
  repository,
  authorityVerifier,
  missionEnvelope = null,
  allowedRepositories,
  stateDirectory,
  query = '',
  callerSuppliedObligations = null,
  maxBytes = 12288,
  includeEpisodic = true,
  rebuildIndex = true,
  operatorPreferences = null,
}) {
  assertAllowedRepoScope(repository, allowedRepositories);
  if (!authorityVerifier) {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE: fresh-session reconstruction requires public Ed25519 trust bundle');
  }
  // CR-09: Pin ONE immutable repository snapshot commit across memory, obligations, and episodic rebuild!
  const { gitTop } = assertBoundWorktree(repoRoot, { repository, authorityVerifier });
  const snapRes = gitExec(gitTop, ['rev-parse', 'HEAD']);
  if (!snapRes.ok || !SHA_PATTERN.test(snapRes.stdout)) {
    throw new Error('GIT_REALITY_UNRESOLVED');
  }
  const snapshotSha = snapRes.stdout;

  const approved = loadApprovedRepositoryMemory(repoRoot, {
    repository,
    allowedRepositories,
    authorityVerifier,
    commitRef: snapshotSha,
    includeSuperseded: false,
    includeRevoked: false,
  });

  const derived = deriveAuthoritativeObligations({
    repoRoot,
    repository,
    allowedRepositories,
    authorityVerifier,
    missionEnvelope,
    approvedRecords: approved.records,
    callerSuppliedObligations,
    snapshotSha,
  });

  let rebuildInfo = null;
  if (rebuildIndex && approved.index_verified === true) {
    rebuildInfo = rebuildFromGitMemory(repoRoot, {
      repository,
      authorityVerifier,
      allowedRepositories,
      stateDirectory,
      commitRef: snapshotSha,
    });
  }

  // Re-verify HEAD did not move concurrently during reconstruction (CR-09 snapshot consistency)
  const postSnapRes = gitExec(gitTop, ['rev-parse', 'HEAD']);
  if (!postSnapRes.ok || postSnapRes.stdout !== snapshotSha) {
    throw new Error(`SNAPSHOT_CONCURRENT_HEAD_DRIFT: snapshot=${snapshotSha} post=${postSnapRes.stdout}`);
  }

  const verifiedCanonicalItems = approved.records.map(rec => ({
    id: rec.id,
    title: rec.subject_key,
    body: (rec.records || []).map(r => `[${r.kind}] ${r.text}`).join(' '),
    trust_tier: 'APPROVED_CANONICAL',
    _canonical_provenance: 'VERIFIED_GIT_MEMORY',
    status: rec.status,
    candidate_sha: rec.candidate_sha,
    origin_ref: rec.source?.url || `memory/records/${rec.id}.json`,
    score: 10.0,
  }));

  const episodicItems = [];
  if (includeEpisodic && query && query.trim()) {
    const searchRes = searchEpisodicMemory(query, {
      repository,
      allowedRepositories,
      stateDirectory,
      limit: 8,
      includeSuperseded: false,
    });
    const seenIds = new Set(verifiedCanonicalItems.map(i => i.id));
    for (const hit of searchRes.hits) {
      if (seenIds.has(hit.record_id)) continue;
      seenIds.add(hit.record_id);
      episodicItems.push({
        id: hit.record_id,
        title: hit.title,
        body: hit.excerpt,
        trust_tier: hit.trust_tier === 'APPROVED_CANONICAL' ? 'VERIFIED_EPISODE' : hit.trust_tier,
        status: hit.status,
        candidate_sha: hit.candidate_sha,
        origin_ref: hit.origin_ref,
        score: hit.score,
      });
    }
  }

  const compacted = compactEngineeringContext({
    obligations: derived.obligations,
    obligationsProvenance: 'AUTHORITY_DERIVED',
    verifiedCanonicalItems,
    items: episodicItems,
    maxBytes,
    operatorPreferences,
  });

  return {
    reconstructed: true,
    repository: repository.toLowerCase(),
    mission_id: derived.mission_id,
    observed_head: derived.observed_head,
    observed_branch: derived.observed_branch,
    lineage_head_sha256: approved.lineage_head_sha256,
    constitutional_digests: derived.constitutional_digests,
    approved_records_loaded: approved.records.length,
    signatures_verified: true,
    trust_mode: derived.trust_mode,
    operational_authority_established: derived.operational_authority_established,
    stale_records_flagged: approved.stale_count,
    index_rebuilt: Boolean(rebuildInfo?.rebuilt),
    ...compacted,
  };
}

module.exports = {
  UNVERIFIED_HEADING,
  validateObligationShape,
  deriveAuthoritativeObligations,
  compactEngineeringContext,
  reconstructFreshSessionContext,
};
