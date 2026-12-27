const fs = require('fs');
const path = require('path');
const { runGit } = require('./git');
const { scanAndRedact } = require('./threat-scanner');

/**
 * Strictly EPHEMERAL, READ-ONLY BM25 recall over target repo's Git-tracked `.forge/`.
 * Ephemeral Memory Invariant: Zero `ingestEpisode` shadow state, zero persisted/committed DB.
 * Mechanically enforces EVIDENCE_CROSSWALK.md Rule 5 (`VERIFIED -> STALE` decay)
 * by comparing each record's `anchored_sha` and `anchored_paths` against live Git HEAD.
 */

const STANDING_WEIGHTS = {
  VERIFIED: 3.0,
  SUPPORTED: 1.5,
  HYPOTHESIS: 0.6,
  STALE: 0.3,
};

function parseFrontmatter(text) {
  const lines = String(text || '').split(/\r?\n/);
  if (!lines.length || lines[0].trim() !== '---') return { meta: {}, body: text };
  const meta = {};
  let i = 1;
  let currentListKey = null;
  for (; i < lines.length; i++) {
    const ln = lines[i];
    if (ln.trim() === '---') { i++; break; }
    if (/^\s*-\s+/.test(ln) && currentListKey) {
      meta[currentListKey].push(ln.replace(/^\s*-\s+/, '').trim().replace(/^['"]|['"]$/g, ''));
      continue;
    }
    const m = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(ln);
    if (!m) continue;
    const key = m[1];
    const val = m[2].trim();
    if (!val) {
      meta[key] = [];
      currentListKey = key;
    } else {
      currentListKey = null;
      if (val.startsWith('[') && val.endsWith(']')) {
        meta[key] = val.slice(1, -1).split(',').map(s => s.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
      } else {
        meta[key] = val.replace(/^['"]|['"]$/g, '');
      }
    }
  }
  return { meta, body: lines.slice(i).join('\n') };
}

function evaluateGitStaleness(repoPath, meta) {
  const declaredStanding = String(meta.standing || 'SUPPORTED').toUpperCase();
  if (declaredStanding === 'SUPERSEDED') return { standing: 'SUPERSEDED', stale_reason: 'SUPERSEDED' };
  const anchoredSha = typeof meta.anchored_sha === 'string' ? meta.anchored_sha.trim() : '';
  const anchoredPaths = Array.isArray(meta.anchored_paths) ? meta.anchored_paths : [];
  if (!/^[0-9a-f]{40}$/.test(anchoredSha)) {
    return { standing: declaredStanding, stale_reason: null };
  }
  const anc = runGit(repoPath, ['merge-base', '--is-ancestor', anchoredSha, 'HEAD']);
  if (!anc.ok) {
    return { standing: 'STALE', stale_reason: `anchored_sha ${anchoredSha.slice(0, 8)} is not an ancestor of HEAD` };
  }
  if (anchoredPaths.length > 0) {
    const diff = runGit(repoPath, ['diff', '--name-only', `${anchoredSha}..HEAD`, '--', ...anchoredPaths]);
    if (!diff.ok) {
      return {
        standing: 'STALE',
        stale_reason: `git diff failed while verifying anchored_paths since ${anchoredSha.slice(0, 8)}`,
      };
    }
    if (diff.stdout.trim().length > 0) {
      const mutated = diff.stdout.trim().split(/\r?\n/).filter(Boolean);
      return {
        standing: 'STALE',
        stale_reason: `anchored_paths mutated since ${anchoredSha.slice(0, 8)}: ${mutated.slice(0, 5).join(', ')}`,
      };
    }
  }
  return { standing: declaredStanding, stale_reason: null };
}

function tokenize(text) {
  return String(text || '').toLowerCase().replace(/[^a-z0-9_.-]+/g, ' ').split(/\s+/).filter(t => t.length >= 2);
}

function collectForgeRecords(targetRepoPath, options = {}) {
  const resolvedRepo = path.resolve(targetRepoPath);
  const forgeDir = path.join(resolvedRepo, '.forge');
  const records = [];

  if (fs.existsSync(forgeDir)) {
    const walk = (dir) => {
      for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, ent.name);
        const rel = path.relative(resolvedRepo, full).split(path.sep).join('/');
        if (rel.startsWith('examples/empirical/')) continue; // hard firewall
        if (ent.isDirectory()) {
          if (ent.name === '.cache' || ent.name === 'node_modules') continue;
          walk(full);
        } else if (ent.isFile() && ent.name.endsWith('.md')) {
          const raw = fs.readFileSync(full, 'utf8');
          const { meta, body } = parseFrontmatter(raw);
          const decay = evaluateGitStaleness(resolvedRepo, meta);
          if (decay.standing === 'SUPERSEDED') continue;
          const scanned = scanAndRedact(body, options);
          records.push({
            id: meta.id || rel,
            path: rel,
            source: 'FORGE_DURABLE',
            declared_standing: String(meta.standing || 'SUPPORTED').toUpperCase(),
            standing: decay.standing,
            stale_reason: decay.stale_reason,
            anchored_sha: meta.anchored_sha || null,
            anchored_paths: Array.isArray(meta.anchored_paths) ? meta.anchored_paths : [],
            text: scanned.redacted_text,
          });
        } else if (ent.isFile() && ent.name.endsWith('.json') && rel.startsWith('.forge/records/')) {
          try {
            const obj = JSON.parse(fs.readFileSync(full, 'utf8'));
            const decay = evaluateGitStaleness(resolvedRepo, obj);
            if (decay.standing === 'SUPERSEDED') continue;
            const scanned = scanAndRedact(String(obj.summary || obj.content || JSON.stringify(obj)), options);
            records.push({
              id: obj.id || rel,
              path: rel,
              source: 'FORGE_RECORD',
              declared_standing: String(obj.standing || 'SUPPORTED').toUpperCase(),
              standing: decay.standing,
              stale_reason: decay.stale_reason,
              anchored_sha: obj.anchored_sha || null,
              anchored_paths: Array.isArray(obj.anchored_paths) ? obj.anchored_paths : [],
              text: scanned.redacted_text,
            });
          } catch {}
        }
      }
    };
    walk(forgeDir);
  }

  // Empirical examples are strictly firewalled unless include_empirical === true
  if (options.includeEmpirical === true) {
    const empDir = path.join(resolvedRepo, 'examples', 'empirical');
    if (fs.existsSync(empDir)) {
      const walkEmp = (dir) => {
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, ent.name);
          if (ent.isDirectory()) walkEmp(full);
          else if (ent.isFile() && ent.name.endsWith('.md')) {
            const rel = path.relative(resolvedRepo, full).split(path.sep).join('/');
            const scanned = scanAndRedact(fs.readFileSync(full, 'utf8'), options);
            records.push({
              id: rel,
              path: rel,
              source: 'EMPIRICAL_NON_AUTHORITATIVE',
              declared_standing: 'HYPOTHESIS',
              standing: 'HYPOTHESIS',
              stale_reason: 'NON_AUTHORITATIVE_EMPIRICAL_STUDY',
              anchored_sha: null,
              anchored_paths: [],
              text: scanned.redacted_text,
            });
          }
        }
      };
      walkEmp(empDir);
    }
  }

  return records;
}

function recallEphemeralMemory(targetRepoPath, query, options = {}) {
  const limit = Number.isInteger(options.limit) && options.limit > 0 ? Math.min(options.limit, 20) : 5;
  const records = collectForgeRecords(targetRepoPath, options);
  const qTerms = [...new Set(tokenize(query))];
  if (!records.length || !qTerms.length) {
    return {
      status: 'RECALLED',
      ephemeral_only: true,
      empirical_excluded: options.includeEmpirical !== true,
      indexed_count: records.length,
      results: [],
    };
  }

  const tokenized = records.map(r => ({ r, terms: tokenize(r.path + ' ' + r.text) }));
  const avgdl = tokenized.reduce((s, x) => s + x.terms.length, 0) / tokenized.length || 1;
  const df = new Map();
  for (const term of qTerms) {
    let count = 0;
    for (const item of tokenized) if (item.terms.includes(term)) count++;
    df.set(term, count);
  }

  const k1 = 1.2, b = 0.75;
  const scored = [];
  for (const { r, terms } of tokenized) {
    const tf = new Map();
    for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
    let bm25 = 0;
    for (const qt of qTerms) {
      const f = tf.get(qt) || 0;
      if (!f) continue;
      const n = df.get(qt) || 0;
      const idf = Math.log(1 + (tokenized.length - n + 0.5) / (n + 0.5));
      bm25 += idf * ((f * (k1 + 1)) / (f + k1 * (1 - b + b * (terms.length / avgdl))));
    }
    if (bm25 <= 0) continue;
    const weight = STANDING_WEIGHTS[r.standing] ?? 1.0;
    const score = Number((bm25 * weight).toFixed(4));
    const excerpt = r.text.length > 600 ? r.text.slice(0, 420) + '\n...\n' + r.text.slice(-150) : r.text;
    scored.push({
      id: r.id,
      path: r.path,
      source: r.source,
      standing: r.standing,
      declared_standing: r.declared_standing,
      stale_reason: r.stale_reason,
      anchored_sha: r.anchored_sha,
      score,
      excerpt,
    });
  }

  scored.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));
  return {
    status: 'RECALLED',
    ephemeral_only: true,
    empirical_excluded: options.includeEmpirical !== true,
    indexed_count: records.length,
    results: scored.slice(0, limit),
  };
}

module.exports = { recallEphemeralMemory, collectForgeRecords, evaluateGitStaleness, parseFrontmatter };
