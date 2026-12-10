'use strict';

// Obligation-preserving deterministic context compaction and fresh-session reconstruction.
// FEI-NX-02 & FEI-NX-06 hardened:
// - Caller-supplied items CANNOT elevate themselves to APPROVED_CANONICAL.
// - Authoritative obligations are derived from authenticated mission records,
//   verified constitutional files, observed Git HEAD, and unresolved blockers.
// - Caller-supplied obligations NEVER yield `obligations_authority_verified: true`;
//   omitted, substituted, or obsolete obligations fail closed.

const fs = require('node:fs');
const { canonicalJson, sha256 } = require('./io');
const { runGit } = require('./git');
const { scanThreats, redactSensitiveValue } = require('./threat-scanner');
const {
  assertBoundWorktree,
  assertConfinedNoSymlink,
  loadApprovedRepositoryMemory,
} = require('./memory-lifecycle');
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

function validateObligationShape(obligations) {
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
    authority_rules: [...new Set(authority_rules.map(x => String(x).trim()).filter(Boolean))],
    mission_state: mission_state.trim(),
    source_sha,
    safety_constraints: [...new Set(safety_constraints.map(x => String(x).trim()).filter(Boolean))],
    open_blockers: [...new Set(open_blockers.map(x => String(x).trim()).filter(Boolean))],
    evidence_links: [...new Set(evidence_links.map(x => String(x).trim()).filter(Boolean))],
  };
}

function deriveAuthoritativeObligations({
  repoRoot,
  repository,
  authorityHost,
  allowedRepoRoots = null,
  approvedRecords = [],
  callerSuppliedObligations = null,
}) {
  if (!authorityHost || typeof authorityHost.getMissionObligations !== 'function') {
    throw new Error('TRUSTED_AUTHORITY_HOST_UNAVAILABLE: cannot derive authoritative obligations');
  }
  const gitTop = assertBoundWorktree(repoRoot, { repository, authorityHost, allowedRepoRoots });
  const headRes = runGit(gitTop, ['rev-parse', 'HEAD']);
  const branchRes = runGit(gitTop, ['rev-parse', '--abbrev-ref', 'HEAD']);
  if (!headRes.ok || !SHA_PATTERN.test(headRes.stdout.trim()) || !branchRes.ok) {
    throw new Error('GIT_REALITY_UNRESOLVED');
  }
  const observedHead = headRes.stdout.trim();
  const observedBranch = branchRes.stdout.trim();

  // Derive authenticated mission record bound to repository & observed HEAD
  const mission = authorityHost.getMissionObligations(repository, observedHead);

  // Verify constitutional files directly from bound worktree (zero symlinks)
  const constitutionalDigests = [];
  for (const relPath of mission.constitutional_files || ['AGENTS.md']) {
    const absPath = assertConfinedNoSymlink(gitTop, relPath, { mustExist: true });
    const raw = fs.readFileSync(absPath, 'utf8');
    constitutionalDigests.push({
      path: relPath,
      sha256: sha256(raw.replace(/\r\n/g, '\n')),
    });
  }

  // Merge unresolved blockers from approved canonical FAILURE / NEXT_ACTION records
  const derivedBlockers = [...mission.open_blockers];
  for (const rec of approvedRecords || []) {
    if (rec.status !== 'ACTIVE') continue;
    for (const item of rec.records || []) {
      if (item.kind === 'NEXT_ACTION' || item.kind === 'FAILURE') {
        const tag = `[${rec.id}:${item.kind}] ${item.text.slice(0, 160)}`;
        if (!derivedBlockers.includes(tag)) derivedBlockers.push(tag);
      }
    }
  }

  const derived = validateObligationShape({
    authority_rules: [
      ...mission.authority_rules,
      ...constitutionalDigests.map(c => `Constitutional anchor ${c.path} sha256=${c.sha256.slice(0, 16)}`),
    ],
    mission_state: mission.mission_state,
    source_sha: observedHead,
    safety_constraints: mission.safety_constraints,
    open_blockers: derivedBlockers,
    evidence_links: mission.evidence_links,
  });

  // FEI-NX-06: If caller passed obligation overrides/claims, verify none are obsolete, omitted, or substituted!
  if (callerSuppliedObligations !== null && callerSuppliedObligations !== undefined) {
    if (typeof callerSuppliedObligations !== 'object') {
      throw new Error('OBLIGATION_CALLER_PAYLOAD_INVALID');
    }
    if (callerSuppliedObligations.source_sha && callerSuppliedObligations.source_sha !== observedHead) {
      throw new Error(`OBLIGATION_SOURCE_SHA_OBSOLETE_OR_MISMATCH: caller=${callerSuppliedObligations.source_sha} observed=${observedHead}`);
    }
    if (callerSuppliedObligations.mission_state && callerSuppliedObligations.mission_state.trim() !== mission.mission_state.trim()) {
      throw new Error('OBLIGATION_OMITTED_OR_SUBSTITUTED: mission_state does not match authenticated mission record');
    }
    if (Array.isArray(callerSuppliedObligations.authority_rules)) {
      const provided = new Set(callerSuppliedObligations.authority_rules.map(x => String(x).trim()));
      for (const req of mission.authority_rules) {
        if (!provided.has(req.trim())) {
          throw new Error(`OBLIGATION_OMITTED_OR_SUBSTITUTED: missing authority rule "${req}"`);
        }
      }
    }
    if (Array.isArray(callerSuppliedObligations.safety_constraints)) {
      const provided = new Set(callerSuppliedObligations.safety_constraints.map(x => String(x).trim()));
      for (const req of mission.safety_constraints) {
        if (!provided.has(req.trim())) {
          throw new Error(`OBLIGATION_OMITTED_OR_SUBSTITUTED: missing safety constraint "${req}"`);
        }
      }
    }
    if (Array.isArray(callerSuppliedObligations.open_blockers)) {
      const provided = new Set(callerSuppliedObligations.open_blockers.map(x => String(x).trim()));
      for (const req of mission.open_blockers) {
        if (!provided.has(req.trim())) {
          throw new Error(`OBLIGATION_OMITTED_OR_SUBSTITUTED: missing open blocker "${req}"`);
        }
      }
    }
  }

  return {
    obligations: derived,
    provenance: 'AUTHORITY_DERIVED',
    authority_verified: true,
    mission_id: mission.mission_id,
    observed_head: observedHead,
    observed_branch: observedBranch,
    constitutional_digests: constitutionalDigests,
  };
}

function renderObligationsSection(ob, provenanceLabel) {
  const lines = [
    `## Mandatory Engineering Obligations (${provenanceLabel} — Protected)`,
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

function verifyObligationsRetained(renderedText, ob) {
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
  obligationsProvenance = 'CALLER_SUPPLIED_UNVERIFIED',
  verifiedCanonicalItems = [],
  items = [],
  maxBytes = 12288,
  excerptMaxChars = 420,
  operatorPreferences = null,
}) {
  const ob = validateObligationShape(obligations);
  const isAuthorityDerived = obligationsProvenance === 'AUTHORITY_DERIVED';

  // FEI-NX-02: Caller-supplied items can NEVER assert APPROVED_CANONICAL!
  for (const item of items) {
    if (item && item.trust_tier === 'APPROVED_CANONICAL') {
      throw new Error(`CALLER_CANONICAL_TRUST_DENIED: item "${item.id || 'unnamed'}" cannot claim APPROVED_CANONICAL through caller input`);
    }
  }
  // Internal verifiedCanonicalItems must carry explicit provenance from loadApprovedRepositoryMemory
  for (const cItem of verifiedCanonicalItems) {
    if (!cItem || cItem._canonical_provenance !== 'VERIFIED_GIT_MEMORY') {
      throw new Error('UNVERIFIED_CANONICAL_CHANNEL_ITEM');
    }
  }

  const protectedBlock = renderObligationsSection(
    ob,
    isAuthorityDerived ? 'AUTHORITY-DERIVED' : 'CALLER-SUPPLIED UNVERIFIED'
  );
  const protectedBytes = Buffer.byteLength(protectedBlock, 'utf8');
  if (protectedBytes > maxBytes) {
    throw new Error(`MANDATORY_OBLIGATIONS_EXCEED_BUDGET: required=${protectedBytes} maxBytes=${maxBytes}`);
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

  let usedBytes = protectedBytes + 256;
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
  const missingObligations = verifyObligationsRetained(compactedText, ob);
  if (missingObligations.length > 0) {
    throw new Error(`COMPACTION_OBLIGATION_LOSS: ${missingObligations.join(',')}`);
  }

  const compactedBytes = Buffer.byteLength(compactedText, 'utf8');
  const rawTokens = estimateTokens(rawBytes);
  const compactedTokens = estimateTokens(compactedBytes);
  const manifest = {
    schema_version: 1,
    obligations_provenance: isAuthorityDerived ? 'AUTHORITY_DERIVED' : 'CALLER_SUPPLIED_UNVERIFIED',
    obligations_authority_verified: isAuthorityDerived,
    obligations_text_retained: true,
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
  authorityHost,
  allowedRepositories,
  allowedRepoRoots = null,
  stateDirectory,
  query = '',
  callerSuppliedObligations = null,
  maxBytes = 12288,
  includeEpisodic = true,
  rebuildIndex = true,
  operatorPreferences = null,
}) {
  if (!authorityHost) {
    throw new Error('TRUSTED_AUTHORITY_HOST_UNAVAILABLE: fresh-session reconstruction requires authenticated authority host');
  }
  const approved = loadApprovedRepositoryMemory(repoRoot, {
    repository,
    authorityHost,
    allowedRepoRoots,
    includeSuperseded: false,
    requirePromotionSeal: true,
  });

  // FEI-NX-06: Derive authoritative obligations from mission record, constitutional sources, Git HEAD & blockers
  const derived = deriveAuthoritativeObligations({
    repoRoot,
    repository,
    authorityHost,
    allowedRepoRoots,
    approvedRecords: approved.records,
    callerSuppliedObligations,
  });

  let rebuildInfo = null;
  if (rebuildIndex && approved.status === 'VERIFIED') {
    rebuildInfo = rebuildFromGitMemory(repoRoot, {
      repository,
      authorityHost,
      allowedRepositories,
      allowedRepoRoots,
      stateDirectory,
      requirePromotionSeal: true,
    });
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
      // Episodic search hits never self-elevate through the non-canonical items channel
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
    constitutional_digests: derived.constitutional_digests,
    approved_records_loaded: approved.records.length,
    promotion_seals_verified: approved.promotion_seals_verified,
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
