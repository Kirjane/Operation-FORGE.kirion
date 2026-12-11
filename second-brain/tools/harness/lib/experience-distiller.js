'use strict';

// Session-driven self-improvement engine & governed skill diff proposer for Second Brain MCP.
// Implements RECALL -> EXECUTE -> OBSERVE -> DISTILL -> PROPOSE -> VERIFY -> PROMOTE -> REUSE.
// Never self-approves proposals, never mutates canonical memory/doctrine/Arsenal,
// enforces recursion depth <= 1 and bounded per-session proposal budgets, and emits explicit
// NO_LESSON_EXTRACTED receipts when nothing novel is discovered.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { canonicalJson, sha256 } = require('./io');
const { scanThreats, detectSecrets, detectInvisibleUnicode } = require('./threat-scanner');
const { isConstitutionalTarget } = require('./memory-lifecycle');

const SHA_PATTERN = /^[a-f0-9]{40}$/;
const MAX_PROPOSALS_PER_SESSION = 8;
const MAX_DISTILLATION_DEPTH = 1;

function lessonFingerprint(failureSignature, rootCause, targetScope) {
  const basis = [
    String(failureSignature || '').toLowerCase().replace(/\s+/g, ' ').trim(),
    String(rootCause || '').toLowerCase().replace(/\s+/g, ' ').trim(),
    String(targetScope || '').toLowerCase().trim(),
  ].join('|');
  return sha256(basis).slice(0, 16);
}

function atomicWrite(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  try {
    fs.renameSync(tmp, filePath);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
  return filePath;
}

const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

function distillSessionExperience(input, { stateDirectory, allowedRepositories = null }) {
  const {
    session_id,
    mission_id,
    repository,
    observed_sha,
    author_id,
    source_kind = 'engineering_session',
    distillation_depth = 0,
    observations = [],
    known_lesson_fingerprints = [],
    max_proposals = MAX_PROPOSALS_PER_SESSION,
  } = input || {};

  const normRepo = String(repository || '').toLowerCase();
  if (Array.isArray(allowedRepositories)) {
    if (!REPO_PATTERN.test(normRepo)) {
      throw new Error('INVALID_REPOSITORY');
    }
    if (!allowedRepositories.some(r => String(r).toLowerCase() === normRepo)) {
      throw new Error('REPOSITORY_NOT_ALLOWED');
    }
  }

  if (source_kind === 'distillation' || Number(distillation_depth) >= MAX_DISTILLATION_DEPTH) {
    throw new Error('RECURSIVE_DISTILLATION_DENIED');
  }
  if (typeof observed_sha !== 'string' || !SHA_PATTERN.test(observed_sha) || /^0+$/.test(observed_sha)) {
    throw new Error('INVALID_OBSERVED_SHA');
  }
  if (typeof author_id !== 'string' || !author_id.trim()) {
    throw new Error('AUTHOR_ID_REQUIRED');
  }
  if (!Array.isArray(observations)) {
    throw new Error('OBSERVATIONS_ARRAY_REQUIRED');
  }
  const budget = Math.max(1, Math.min(Number(max_proposals) || MAX_PROPOSALS_PER_SESSION, MAX_PROPOSALS_PER_SESSION));
  const known = new Set(known_lesson_fingerprints.map(x => String(x)));
  const proposals = [];
  const skippedDuplicates = [];
  const refusedTargets = [];
  const now = new Date().toISOString();

  for (const obs of observations) {
    if (proposals.length >= budget) break;
    if (!obs || typeof obs !== 'object') continue;
    const targetPath = String(obs.target_path || obs.target_skill_name || '');
    if (isConstitutionalTarget(targetPath)) {
      refusedTargets.push({ target: targetPath, reason: 'CONSTITUTIONAL_SELF_MODIFICATION_DENIED' });
      continue;
    }
    const textBlob = [obs.failure_signature, obs.root_cause, obs.proposed_guidance, obs.counterexample].filter(Boolean).join('\n');
    if (detectSecrets(textBlob).length > 0) {
      throw new Error('CREDENTIAL_DETECTED_IN_EXPERIENCE_OBSERVATION');
    }
    if (detectInvisibleUnicode(textBlob).length > 0 || scanThreats(textBlob, 'strict').length > 0) {
      refusedTargets.push({ target: targetPath || obs.failure_signature, reason: 'THREAT_PATTERN_BLOCKED' });
      continue;
    }
    const fp = lessonFingerprint(obs.failure_signature, obs.root_cause, targetPath);
    if (known.has(fp)) {
      skippedDuplicates.push({ fingerprint: fp, failure_signature: obs.failure_signature });
      continue;
    }
    known.add(fp);
    const proposalId = `lesson-${sha256(canonicalJson({ mission_id, session_id, observed_sha, fp })).slice(0, 16)}`;
    const proposal = {
      schema_version: 1,
      proposal_id: proposalId,
      fingerprint: fp,
      lifecycle_stage: 'PROPOSE',
      review_status: 'PENDING_HUMAN_REVIEW',
      auto_policy_elevation: false,
      canonical_memory_mutated: false,
      source_kind: 'distillation',
      distillation_depth: Number(distillation_depth) + 1,
      repository: String(repository || '').toLowerCase(),
      mission_id: String(mission_id || ''),
      session_id: String(session_id || ''),
      observed_sha,
      author_id: author_id.trim(),
      failure_signature: String(obs.failure_signature || '').trim(),
      root_cause: String(obs.root_cause || '').trim(),
      applicability: String(obs.applicability || 'Scoped to matching contract and failure signature.').trim(),
      counterexample: String(obs.counterexample || 'Do not apply outside verified applicability bounds.').trim(),
      proposed_guidance: String(obs.proposed_guidance || '').trim(),
      discriminating_test_name: String(obs.discriminating_test_name || '').trim(),
      evidence_refs: Array.isArray(obs.evidence_refs) ? obs.evidence_refs : [],
      target_skill_name: obs.target_skill_name || null,
      version_history: [{ version: 1, observed_sha, created_at: now, author_id: author_id.trim() }],
      created_at: now,
    };
    const filePath = atomicWrite(path.resolve(stateDirectory, 'lesson-proposals', `${proposalId}.json`), proposal);
    proposals.push({ ...proposal, proposal_path: filePath });
  }

  const outcome = proposals.length > 0 ? 'PROPOSALS_EMITTED' : 'NO_LESSON_EXTRACTED';
  const receiptId = `distill-${sha256(canonicalJson({ session_id, mission_id, observed_sha, outcome, count: proposals.length })).slice(0, 16)}`;
  const receipt = {
    schema_version: 1,
    receipt_id: receiptId,
    outcome,
    repository: String(repository || '').toLowerCase(),
    mission_id: String(mission_id || ''),
    session_id: String(session_id || ''),
    observed_sha,
    author_id: author_id.trim(),
    observations_reviewed: observations.length,
    proposals_emitted: proposals.length,
    proposal_ids: proposals.map(p => p.proposal_id),
    skipped_duplicates: skippedDuplicates,
    refused_targets: refusedTargets,
    budget_cap: budget,
    canonical_memory_mutated: false,
    doctrine_mutated: false,
    recorded_at: now,
  };
  const receiptPath = atomicWrite(path.resolve(stateDirectory, 'distillation-receipts', `${receiptId}.json`), receipt);
  return { receipt, receipt_path: receiptPath, proposals };
}

function proposeSkillDiff(input, { stateDirectory }) {
  const {
    skill_id,
    baseline_path,
    baseline_commit_sha,
    baseline_blob_sha,
    baseline_sha256,
    baseline_content,
    proposed_content,
    read_verified_sha256,
    author_id,
    mission_id,
    observed_sha,
    rationale,
    discriminating_test_name,
    operation = 'PATCH',
  } = input || {};

  if (String(operation).toUpperCase() === 'DELETE') {
    throw new Error('AUTONOMOUS_SKILL_DELETE_DENIED');
  }
  if (!/^[a-z0-9][a-z0-9_-]{1,63}$/.test(String(skill_id || ''))) {
    throw new Error('INVALID_SKILL_ID');
  }
  const allowedPaths = [
    `.agents/skills/${skill_id}/SKILL.md`,
    `integrations/antigravity/plugins/kirion-forge/skills/${skill_id}/SKILL.md`,
  ];
  if (!allowedPaths.includes(baseline_path)) {
    throw new Error('CANONICAL_SKILL_PATH_MISMATCH');
  }
  if (!SHA_PATTERN.test(String(observed_sha || '')) || !SHA_PATTERN.test(String(baseline_commit_sha || '')) || !SHA_PATTERN.test(String(baseline_blob_sha || ''))) {
    throw new Error('INVALID_SKILL_PIN_SHA');
  }
  if (typeof baseline_content !== 'string' || typeof proposed_content !== 'string' || !proposed_content.trim()) {
    throw new Error('INVALID_SKILL_CONTENT');
  }
  const computedBaselineHash = sha256(baseline_content);
  if (computedBaselineHash !== baseline_sha256 || read_verified_sha256 !== computedBaselineHash) {
    throw new Error('SKILL_NOT_READ_BEFORE_PATCH_OR_PIN_MISMATCH');
  }
  if (baseline_content === proposed_content) {
    throw new Error('NO_OP_SKILL_PATCH');
  }
  const lines = proposed_content.split(/\r?\n/);
  const secondFence = lines.indexOf('---', 1);
  if (lines[0] !== '---' || secondFence < 1) throw new Error('SKILL_FRONTMATTER_MISSING');
  const names = lines.slice(1, secondFence)
    .filter(l => l.startsWith('name:'))
    .map(l => l.split(':').slice(1).join(':').trim().replace(/^['"]|['"]$/g, ''));
  if (names.length !== 1 || names[0] !== skill_id) throw new Error('SKILL_FRONTMATTER_ID_MISMATCH');

  // Delta threat + secret scan: only newly introduced findings block
  const lineFindings = text => {
    const out = new Map();
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const lh = sha256(trimmed);
      for (const f of [...scanThreats(line, 'strict'), ...detectSecrets(line).map(s => `secret_${s}`)]) {
        const key = `${f}|${lh}`;
        out.set(key, (out.get(key) || 0) + 1);
      }
    }
    return out;
  };
  const baseMap = lineFindings(baseline_content);
  const propMap = lineFindings(proposed_content);
  const introduced = [];
  for (const [key, count] of propMap.entries()) {
    if (count > (baseMap.get(key) || 0)) introduced.push(key.split('|')[0]);
  }
  if (introduced.length > 0) {
    throw new Error(`SKILL_PATCH_SECURITY_REGRESSION: ${[...new Set(introduced)].sort().join(',')}`);
  }

  const candidateSha256 = sha256(proposed_content);
  const candidateBlobSha = crypto.createHash('sha1')
    .update(`blob ${Buffer.byteLength(proposed_content, 'utf8')}\0`)
    .update(proposed_content, 'utf8')
    .digest('hex');
  const proposalId = `skillprop-${skill_id}-${candidateSha256.slice(0, 12)}`;
  const now = new Date().toISOString();
  const proposal = {
    schema_version: 1,
    proposal_id: proposalId,
    status: 'PROPOSED_REVIEW_ONLY_NOT_ADOPTED',
    canonical_arsenal_mutated: false,
    promotion_authorized: false,
    skill_id,
    mission_id: String(mission_id || ''),
    author_id: String(author_id || '').trim(),
    observed_sha,
    rationale: String(rationale || '').trim(),
    discriminating_test_name: String(discriminating_test_name || '').trim(),
    rollback_pin: {
      path: baseline_path,
      commit_sha: baseline_commit_sha,
      blob_sha: baseline_blob_sha,
      sha256: baseline_sha256,
      bytes: Buffer.byteLength(baseline_content, 'utf8'),
    },
    candidate_pin: {
      path: baseline_path,
      blob_sha: candidateBlobSha,
      sha256: candidateSha256,
      bytes: Buffer.byteLength(proposed_content, 'utf8'),
    },
    delta_security_scan: { status: 'PASS', introduced_findings: [] },
    created_at: now,
  };
  const proposalPath = atomicWrite(path.resolve(stateDirectory, 'skill-proposals', `${proposalId}.json`), proposal);
  return { ...proposal, proposal_path: proposalPath };
}

module.exports = {
  MAX_PROPOSALS_PER_SESSION,
  MAX_DISTILLATION_DEPTH,
  lessonFingerprint,
  distillSessionExperience,
  proposeSkillDiff,
};
