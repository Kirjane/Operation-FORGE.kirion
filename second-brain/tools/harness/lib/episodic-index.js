'use strict';

// Rebuildable, repo-isolated BM25 episodic index for Forge Second Brain MCP.
// FEI-NX-02: Zero optional canonical verification paths! `rebuildFromGitMemory` ALWAYS requires
// `authorityVerifier` (public Ed25519 keys) and reads strictly from verified committed Git objects.
// Public `ingestEpisode` NEVER permits `APPROVED_CANONICAL`.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { sha256, canonicalJson } = require('./io');
const { redactSensitiveValue, scanThreats } = require('./threat-scanner');
const { loadApprovedRepositoryMemory } = require('./memory-lifecycle');

const TRUST_WEIGHTS = {
  APPROVED_CANONICAL: 3.0,
  VERIFIED_EPISODE: 1.5,
  UNVERIFIED_EPISODE: 0.5,
  AUTOMATED_NOISE: -1.5,
};
const CALLER_ALLOWED_TRUST_TIERS = new Set(['VERIFIED_EPISODE', 'UNVERIFIED_EPISODE', 'AUTOMATED_NOISE']);
const DEMOTED_SOURCES = new Set(['cron', 'automated_noise', 'bulk_log']);
const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const SHA_PATTERN = /^[a-f0-9]{40}$/;
const RELATIVE_TIME_RE = /^(\d+)\s*(h|d|w)$/i;
const UNIT_MS = { h: 3600e3, d: 86400e3, w: 604800e3 };

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(tok => tok.length >= 2);
}

function parseTimeBound(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  const text = String(value).trim();
  const rel = RELATIVE_TIME_RE.exec(text);
  if (rel) return Date.now() - Number(rel[1]) * UNIT_MS[rel[2].toLowerCase()];
  const parsed = Date.parse(text);
  if (!Number.isFinite(parsed)) throw new Error(`INVALID_TIME_BOUND: ${value}`);
  return parsed;
}

function boundExcerpt(text, maxChars = 600) {
  if (text.length <= maxChars) return text;
  const half = Math.max(32, Math.floor((maxChars - 24) / 2));
  return `${text.slice(0, half)}\n... [truncated] ...\n${text.slice(-half)}`;
}

function repoSlug(repository) {
  return repository.toLowerCase().replace(/[^a-z0-9._-]+/g, '__');
}

function indexFilePath(stateDirectory, repository) {
  const dir = path.resolve(stateDirectory, 'episodic-index');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return path.join(dir, `${repoSlug(repository)}.index.json`);
}

function readIndex(stateDirectory, repository) {
  const file = indexFilePath(stateDirectory, repository);
  if (!fs.existsSync(file)) {
    return { schema_version: 2, repository: repository.toLowerCase(), authoritative: false, documents: {} };
  }
  const st = fs.lstatSync(file);
  if (!st.isFile() || st.isSymbolicLink()) throw new Error('SYMLINK_OR_JUNCTION_DENIED: episodic index');
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (parsed.repository !== repository.toLowerCase()) throw new Error('EPISODIC_INDEX_REPO_MISMATCH');
  return parsed;
}

function writeIndex(stateDirectory, repository, indexObj) {
  const file = indexFilePath(stateDirectory, repository);
  const tmp = `${file}.${process.pid}.${crypto.randomUUID()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(indexObj, null, 2) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  try {
    fs.renameSync(tmp, file);
  } catch (err) {
    try { fs.unlinkSync(tmp); } catch {}
    throw err;
  }
  return file;
}

function ingestEpisode(episode, { stateDirectory, allowedRepositories }) {
  if (!episode || typeof episode !== 'object') throw new Error('INVALID_EPISODE');
  const repo = String(episode.repository || '').toLowerCase();
  if (!REPO_PATTERN.test(repo)) throw new Error('INVALID_REPOSITORY');
  if (!Array.isArray(allowedRepositories) || !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }
  if (typeof episode.candidate_sha !== 'string' || !SHA_PATTERN.test(episode.candidate_sha) || /^0+$/.test(episode.candidate_sha)) {
    throw new Error('INVALID_CANDIDATE_SHA');
  }
  const trustTier = episode.trust_tier || 'UNVERIFIED_EPISODE';
  if (trustTier === 'APPROVED_CANONICAL') {
    throw new Error('CANONICAL_TRUST_ELEVATION_DENIED: callers cannot assert APPROVED_CANONICAL on episodic ingestion');
  }
  if (!CALLER_ALLOWED_TRUST_TIERS.has(trustTier)) throw new Error(`INVALID_TRUST_TIER: ${trustTier}`);

  const sourceKind = episode.source_kind || 'session_summary';
  const effectiveTrust = DEMOTED_SOURCES.has(sourceKind) ? 'AUTOMATED_NOISE' : trustTier;
  const status = episode.status || 'ACTIVE';
  if (!['ACTIVE', 'SUPERSEDED', 'REVOKED', 'ARCHIVED'].includes(status)) throw new Error(`INVALID_STATUS: ${status}`);

  const redTitle = redactSensitiveValue(String(episode.title || '').slice(0, 400));
  const redBody = redactSensitiveValue(String(episode.body || '').slice(0, 8000));
  const threats = scanThreats(`${redTitle.value}\n${redBody.value}`, 'strict');

  const createdMs = parseTimeBound(episode.created_at || new Date().toISOString());
  const recordId = episode.record_id || `ep-${sha256(canonicalJson({ repo, title: redTitle.value, body: redBody.value, sha: episode.candidate_sha })).slice(0, 16)}`;
  const doc = {
    record_id: recordId,
    repository: repo,
    subject_key: episode.subject_key || recordId,
    kind: episode.kind || 'SESSION_EPISODE',
    title: redTitle.value,
    body: redBody.value,
    trust_tier: effectiveTrust,
    source_kind: sourceKind,
    status,
    superseded_by: episode.superseded_by || null,
    candidate_sha: episode.candidate_sha,
    origin_ref: episode.origin_ref || 'host-session',
    created_ms: createdMs,
    threats_flagged: threats,
    tokens: tokenize(`${episode.subject_key || ''} ${redTitle.value} ${redBody.value}`),
  };

  const idx = readIndex(stateDirectory, repo);
  idx.documents[recordId] = doc;
  idx.updated_at = new Date().toISOString();
  writeIndex(stateDirectory, repo, idx);

  return {
    indexed: true,
    authoritative: false,
    record_id: recordId,
    repository: repo,
    trust_tier: effectiveTrust,
    secrets_redacted: [...new Set([...redTitle.secrets_detected, ...redBody.secrets_detected])].sort(),
    threats_flagged: threats,
  };
}

function rebuildFromGitMemory(repoRoot, {
  repository,
  allowedRepositories,
  authorityVerifier,
  stateDirectory,
  commitRef = null,
  targetSubdir = 'memory',
}) {
  if (!authorityVerifier) {
    throw new Error('TRUST_BUNDLE_UNAVAILABLE: rebuild requires public Ed25519 trust bundle');
  }
  const repo = String(repository || '').toLowerCase();
  if (Array.isArray(allowedRepositories) && !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }
  const loaded = loadApprovedRepositoryMemory(repoRoot, {
    repository: repo,
    authorityVerifier,
    commitRef,
    includeSuperseded: true,
    includeRevoked: true,
    targetSubdir,
  });
  const fresh = {
    schema_version: 2,
    repository: repo,
    authoritative: false,
    rebuilt_from_git_head: loaded.observed_head,
    lineage_head_sha256: loaded.lineage_head_sha256,
    signatures_verified: true,
    updated_at: new Date().toISOString(),
    documents: {},
  };
  for (const rec of loaded.records) {
    const body = (rec.records || []).map(item => `[${item.kind}] ${item.text}`).join('\n');
    const title = `${rec.subject_key} (${rec.id})`;
    fresh.documents[rec.id] = {
      record_id: rec.id,
      repository: repo,
      subject_key: rec.subject_key,
      kind: rec.records?.[0]?.kind || 'DECISION',
      title,
      body,
      trust_tier: 'APPROVED_CANONICAL',
      source_kind: 'canonical_git_memory',
      status: rec.status,
      superseded_by: rec.superseded_by || null,
      candidate_sha: rec.candidate_sha,
      origin_ref: rec.source?.url || `memory/records/${rec.id}.json`,
      created_ms: parseTimeBound(rec.promoted_at || rec.source?.updated_at || '2026-01-01T00:00:00Z'),
      threats_flagged: [],
      tokens: tokenize(`${rec.subject_key} ${title} ${body}`),
    };
  }
  const indexPath = writeIndex(stateDirectory, repo, fresh);
  return {
    rebuilt: true,
    authoritative: false,
    repository: repo,
    observed_head: loaded.observed_head,
    lineage_head_sha256: loaded.lineage_head_sha256,
    records_indexed: Object.keys(fresh.documents).length,
    signatures_verified: true,
    trust_mode: loaded.trust_mode,
    revocation_verification_scope: loaded.revocation_verification_scope,
    trust_assessment: loaded.trust_assessment,
    index_path: indexPath,
  };
}

function searchEpisodicMemory(query, { repository, allowedRepositories, stateDirectory, limit = 8, includeSuperseded = false, after = null, before = null, maxExcerptChars = 600 }) {
  const repo = String(repository || '').toLowerCase();
  if (!REPO_PATTERN.test(repo)) throw new Error('INVALID_REPOSITORY');
  if (Array.isArray(allowedRepositories) && !allowedRepositories.some(r => String(r).toLowerCase() === repo)) {
    throw new Error('REPOSITORY_NOT_ALLOWED');
  }
  const qTokens = [...new Set(tokenize(query))];
  if (!qTokens.length) throw new Error('INVALID_SEARCH_QUERY');
  const afterMs = parseTimeBound(after);
  const beforeMs = parseTimeBound(before);
  const boundedLimit = Math.max(1, Math.min(Number(limit) || 8, 32));
  const boundedChars = Math.max(80, Math.min(Number(maxExcerptChars) || 600, 2000));

  const idx = readIndex(stateDirectory, repo);
  const candidates = Object.values(idx.documents).filter(doc => {
    if (doc.repository !== repo) return false;
    if (doc.status === 'REVOKED') return false;
    if (!includeSuperseded && doc.status !== 'ACTIVE') return false;
    if (afterMs !== null && doc.created_ms < afterMs) return false;
    if (beforeMs !== null && doc.created_ms >= beforeMs) return false;
    return true;
  });

  const N = Math.max(1, candidates.length);
  const avgdl = candidates.reduce((acc, d) => acc + Math.max(1, d.tokens.length), 0) / N;
  const df = new Map();
  for (const term of qTokens) {
    let count = 0;
    for (const doc of candidates) if (doc.tokens.includes(term)) count += 1;
    df.set(term, count);
  }
  const k1 = 1.5;
  const b = 0.75;
  const scored = [];
  for (const doc of candidates) {
    const tf = new Map();
    for (const t of doc.tokens) tf.set(t, (tf.get(t) || 0) + 1);
    let bm25 = 0;
    let matchedTerms = 0;
    for (const term of qTokens) {
      const f = tf.get(term) || 0;
      if (f === 0) continue;
      matchedTerms += 1;
      const n = df.get(term) || 0;
      const idf = Math.log(1 + (N - n + 0.5) / (n + 0.5));
      const dl = Math.max(1, doc.tokens.length);
      bm25 += idf * ((f * (k1 + 1)) / (f + k1 * (1 - b + b * (dl / avgdl))));
    }
    if (matchedTerms === 0) continue;
    const score = Number((bm25 + (TRUST_WEIGHTS[doc.trust_tier] || 0)).toFixed(4));
    scored.push({
      record_id: doc.record_id,
      repository: doc.repository,
      subject_key: doc.subject_key,
      kind: doc.kind,
      title: doc.title,
      excerpt: boundExcerpt(doc.body, boundedChars),
      trust_tier: doc.trust_tier,
      source_kind: doc.source_kind,
      status: doc.status,
      superseded_by: doc.superseded_by,
      candidate_sha: doc.candidate_sha,
      origin_ref: doc.origin_ref,
      score,
      untrusted_data: doc.trust_tier !== 'APPROVED_CANONICAL',
      threats_flagged: doc.threats_flagged || [],
    });
  }
  scored.sort((a, b2) => (b2.score - a.score) || a.record_id.localeCompare(b2.record_id));
  const hits = scored.slice(0, boundedLimit);
  return {
    repository: repo,
    query,
    include_superseded: Boolean(includeSuperseded),
    hit_count: hits.length,
    hits,
  };
}

module.exports = {
  TRUST_WEIGHTS,
  ingestEpisode,
  rebuildFromGitMemory,
  searchEpisodicMemory,
  parseTimeBound,
  boundExcerpt,
};
