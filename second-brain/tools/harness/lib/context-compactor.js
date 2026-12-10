'use strict';

// Obligation-preserving deterministic context compaction and fresh-session reconstruction.
// Adapted epistemic stance segregation & head/tail excerpt rules from
// NousResearch/hermes-agent @ c78e1bdad78275ac02bd627efbcb351032603753
// (agent/context_compressor_prompt_rules.py & agent/context_compressor_prune.py,
// MIT License — see .forge/THIRD_PARTY_NOTICES.md).

const { canonicalJson, sha256 } = require('./io');
const { scanThreats, redactSensitiveValue } = require('./threat-scanner');
const { loadApprovedRepositoryMemory } = require('./memory-lifecycle');
const { rebuildFromGitMemory, searchEpisodicMemory, boundExcerpt } = require('./episodic-index');

const SHA_PATTERN = /^[a-f0-9]{40}$/;
const UNVERIFIED_HEADING = '## Unverified / Working Hypotheses';
const TRUST_PRIORITY = {
  APPROVED_CANONICAL: 3,
  VERIFIED_EPISODE: 2,
  UNVERIFIED_EPISODE: 1,
  AUTOMATED_NOISE: 0,
};

function estimateTokens(bytes) {
  return Math.ceil(bytes / 4);
}

function validateObligations(obligations) {
  if (!obligations || typeof obligations !== 'object') {
    throw new Error('MANDATORY_OBLIGATIONS_REQUIRED');
  }
  const {
    authority_rules,
    mission_state,
    source_sha,
    safety_constraints,
    open_blockers,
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
    authority_rules: authority_rules.map(x => String(x).trim()).filter(Boolean),
    mission_state: mission_state.trim(),
    source_sha,
    safety_constraints: safety_constraints.map(x => String(x).trim()).filter(Boolean),
    open_blockers: open_blockers.map(x => String(x).trim()).filter(Boolean),
    evidence_links: evidence_links.map(x => String(x).trim()).filter(Boolean),
  };
}

function renderObligationsSection(ob) {
  const lines = [
    '## Mandatory Engineering Obligations (Protected — Never Dropped)',
    `- Mission State: ${ob.mission_state}`,
    `- Exact Source SHA: ${ob.source_sha}`,
    '### Authority Rules',
    ...ob.authority_rules.map(r => `- ${r}`),
    '### Safety Constraints',
    ...ob.safety_constraints.map(c => `- ${c}`),
    '### Open Blockers',
    ...(ob.open_blockers.length ? ob.open_blockers.map(b => `- ${b}`) : ['- None']),
    '### Evidence Links',
    ...(ob.evidence_links.length ? ob.evidence_links.map(e => `- ${e}`) : ['- None']),
  ];
  return lines.join('\n');
}

function verifyObligationsPreserved(renderedText, ob) {
  const missing = [];
  if (!renderedText.includes(ob.mission_state)) missing.push('mission_state');
  if (!renderedText.includes(ob.source_sha)) missing.push('source_sha');
  for (const r of ob.authority_rules) if (!renderedText.includes(r)) missing.push(`authority_rule:${r}`);
  for (const c of ob.safety_constraints) if (!renderedText.includes(c)) missing.push(`safety_constraint:${c}`);
  for (const b of ob.open_blockers) if (!renderedText.includes(b)) missing.push(`open_blocker:${b}`);
  for (const e of ob.evidence_links) if (!renderedText.includes(e)) missing.push(`evidence_link:${e}`);
  return missing;
}

function compactEngineeringContext({
  obligations,
  items = [],
  maxBytes = 12288,
  excerptMaxChars = 420,
  operatorPreferences = null,
}) {
  const ob = validateObligations(obligations);
  const protectedBlock = renderObligationsSection(ob);
  const protectedBytes = Buffer.byteLength(protectedBlock, 'utf8');
  if (protectedBytes > maxBytes) {
    throw new Error(`MANDATORY_OBLIGATIONS_EXCEED_BUDGET: required=${protectedBytes} maxBytes=${maxBytes}`);
  }

  // Compute raw pre-compaction size across obligations + all input items
  const rawPayload = [
    protectedBlock,
    ...items.map(it => `${it.title || it.id || ''}\n${it.body || it.text || ''}`),
  ].join('\n\n');
  const rawBytes = Buffer.byteLength(rawPayload, 'utf8');

  // Sort items by trust tier desc, then score desc, then id asc
  const ranked = [...items].sort((a, b) => {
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

  let usedBytes = protectedBytes + 256; // reserve heading overhead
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
    const trust = item.trust_tier || 'UNVERIFIED_EPISODE';
    const isVerified = trust === 'APPROVED_CANONICAL';
    const compactText = boundExcerpt(redacted.value, isVerified ? Math.max(excerptMaxChars, 600) : excerptMaxChars);
    const origin = item.origin_ref || item.source?.url || item.path || 'unknown-origin';
    const sha = item.candidate_sha || 'unknown-sha';

    const line = isVerified
      ? `- [${id} | ${trust} | sha=${sha.slice(0, 12)} | origin=${origin}] ${compactText}`
      : `- UNVERIFIED: ${compactText} — basis=${origin} (id=${id}, trust=${trust}, sha=${sha.slice(0, 12)})`;

    const lineBytes = Buffer.byteLength(line + '\n', 'utf8');
    if (usedBytes + lineBytes > maxBytes) {
      omittedManifest.push({ id, reason: 'BYTE_BUDGET', bytes: lineBytes });
      continue;
    }
    usedBytes += lineBytes;
    if (isVerified) verifiedLines.push(line);
    else unverifiedLines.push(line);
    includedManifest.push({
      id,
      trust_tier: trust,
      origin_ref: origin,
      candidate_sha: sha,
      original_bytes: Buffer.byteLength(rawText, 'utf8'),
      compacted_bytes: lineBytes,
      untrusted_data: !isVerified,
    });
  }

  // Optional P2 operator preferences: strictly non-authoritative, threat-filtered
  const prefLines = [];
  if (operatorPreferences && typeof operatorPreferences === 'object') {
    for (const [key, val] of Object.entries(operatorPreferences)) {
      const text = `${key}: ${String(val)}`;
      if (scanThreats(text, 'strict').length > 0) continue;
      const line = `- ${redactSensitiveValue(text).value}`;
      const b = Buffer.byteLength(line + '\n', 'utf8');
      if (usedBytes + b <= maxBytes) {
        usedBytes += b;
        prefLines.push(line);
      }
    }
  }

  const sections = [
    protectedBlock,
    '## Approved Institutional & Project Memory',
    ...(verifiedLines.length ? verifiedLines : ['- None loaded']),
    UNVERIFIED_HEADING,
    ...(unverifiedLines.length ? unverifiedLines : ['None.']),
  ];
  if (prefLines.length > 0) {
    sections.push(
      '## Non-Authoritative Operator Preferences (Scoped Hints Only — Grants No Authority)',
      ...prefLines
    );
  }
  const compactedText = sections.join('\n\n') + '\n';
  const missingObligations = verifyObligationsPreserved(compactedText, ob);
  if (missingObligations.length > 0) {
    throw new Error(`COMPACTION_OBLIGATION_LOSS: ${missingObligations.join(',')}`);
  }

  const compactedBytes = Buffer.byteLength(compactedText, 'utf8');
  const rawTokens = estimateTokens(rawBytes);
  const compactedTokens = estimateTokens(compactedBytes);
  const manifest = {
    schema_version: 1,
    obligations_verified: true,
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
  allowedRepositories,
  allowedRepoRoots,
  stateDirectory,
  query = '',
  obligations,
  maxBytes = 12288,
  includeEpisodic = true,
  rebuildIndex = true,
  operatorPreferences = null,
}) {
  const approved = loadApprovedRepositoryMemory(repoRoot, {
    repository,
    allowedRepoRoots,
    includeSuperseded: false,
  });
  let rebuildInfo = null;
  if (rebuildIndex && approved.status === 'VERIFIED') {
    rebuildInfo = rebuildFromGitMemory(repoRoot, {
      repository,
      allowedRepositories,
      allowedRepoRoots,
      stateDirectory,
    });
  }

  const items = approved.records.map(rec => ({
    id: rec.id,
    title: rec.subject_key,
    body: (rec.records || []).map(r => `[${r.kind}] ${r.text}`).join(' '),
    trust_tier: 'APPROVED_CANONICAL',
    status: rec.status,
    candidate_sha: rec.candidate_sha,
    origin_ref: rec.source?.url || `memory/records/${rec.id}.json`,
    score: 10.0,
  }));

  if (includeEpisodic && query && query.trim()) {
    const searchRes = searchEpisodicMemory(query, {
      repository,
      allowedRepositories,
      stateDirectory,
      limit: 8,
      includeSuperseded: false,
    });
    const seenIds = new Set(items.map(i => i.id));
    for (const hit of searchRes.hits) {
      if (seenIds.has(hit.record_id)) continue;
      seenIds.add(hit.record_id);
      items.push({
        id: hit.record_id,
        title: hit.title,
        body: hit.excerpt,
        trust_tier: hit.trust_tier,
        status: hit.status,
        candidate_sha: hit.candidate_sha,
        origin_ref: hit.origin_ref,
        score: hit.score,
      });
    }
  }

  const compacted = compactEngineeringContext({
    obligations,
    items,
    maxBytes,
    operatorPreferences,
  });

  return {
    reconstructed: true,
    repository: repository.toLowerCase(),
    observed_head: approved.observed_head,
    approved_records_loaded: approved.records.length,
    stale_records_flagged: approved.stale_count,
    index_rebuilt: Boolean(rebuildInfo?.rebuilt),
    ...compacted,
  };
}

module.exports = {
  UNVERIFIED_HEADING,
  validateObligations,
  compactEngineeringContext,
  reconstructFreshSessionContext,
};
