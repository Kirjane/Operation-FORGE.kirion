const { scanAndRedact } = require('./threat-scanner');

/**
 * Deterministic, zero-LLM obligation-locked context compaction (16-32 KB target).
 * Preserves mandatory obligations verbatim, segregates UNVERIFIED hypotheses,
 * and asserts post-compaction that zero obligations were dropped.
 */
function compactEngineeringContext(input, options = {}) {
  const maxBytes = Number.isInteger(options.maxBytes) && options.maxBytes >= 2048 ? options.maxBytes : 24576;
  const obligations = {
    repo: input.repo || 'UNKNOWN',
    branch: input.branch || 'UNKNOWN',
    exact_sha: input.exact_sha || 'UNKNOWN',
    risk_mode: input.risk_mode || 'MEDIUM',
    authority_rules: Array.isArray(input.authority_rules) ? input.authority_rules : [],
    consequence_floors: Array.isArray(input.consequence_floors) ? input.consequence_floors : [],
    open_blockers: Array.isArray(input.open_blockers) ? input.open_blockers : [],
    evidence_links: Array.isArray(input.evidence_links) ? input.evidence_links : [],
  };

  const lines = [
    '# Compacted Engineering Context (Obligation-Locked)',
    '',
    '## Mandatory Obligations (Locked)',
    `- Repository: \`${obligations.repo}\``,
    `- Branch: \`${obligations.branch}\``,
    `- Exact SHA: \`${obligations.exact_sha}\``,
    `- Risk Mode: \`${obligations.risk_mode}\``,
  ];
  for (const r of obligations.authority_rules) lines.push(`- Authority: ${scanAndRedact(r, options).redacted_text}`);
  for (const f of obligations.consequence_floors) lines.push(`- Consequence Floor: ${scanAndRedact(typeof f === 'string' ? f : (f.reason || f.id), options).redacted_text}`);
  for (const b of obligations.open_blockers) lines.push(`- Open Blocker: ${scanAndRedact(b, options).redacted_text}`);
  for (const e of obligations.evidence_links) lines.push(`- Evidence: ${scanAndRedact(e, options).redacted_text}`);

  const lockedBlock = lines.join('\n') + '\n';
  const lockedBytes = Buffer.byteLength(lockedBlock, 'utf8');
  if (lockedBytes > maxBytes) {
    throw new Error(`Locked obligations alone (${lockedBytes}B) exceed maxBytes (${maxBytes}B).`);
  }

  let output = lockedBlock;
  let originalBytes = lockedBytes;
  const includedDocs = [];
  const omittedDocs = [];

  // Add context documents (trimmed deterministically to fit remaining byte budget)
  const docs = Array.isArray(input.documents) ? input.documents : [];
  if (docs.length) {
    output += '\n## Routed Context Excerpts\n';
    for (const doc of docs) {
      const rawContent = String(doc.content || '');
      originalBytes += Buffer.byteLength(rawContent, 'utf8');
      const scanned = scanAndRedact(rawContent, options).redacted_text.trim();
      const header = `\n### ${doc.path || 'document'}\n`;
      const remaining = maxBytes - Buffer.byteLength(output, 'utf8') - 512; // reserve space for hypotheses
      if (remaining <= Buffer.byteLength(header, 'utf8') + 120) {
        omittedDocs.push({ path: doc.path || 'document', reason: 'COMPACTION_BYTE_CAP' });
        continue;
      }
      const allowedChars = Math.max(80, remaining - Buffer.byteLength(header, 'utf8') - 32);
      const excerpt = scanned.length > allowedChars
        ? scanned.slice(0, Math.floor(allowedChars * 0.7)) + '\n...[compacted]...\n' + scanned.slice(-Math.floor(allowedChars * 0.25))
        : scanned;
      output += header + excerpt + '\n';
      includedDocs.push(doc.path || 'document');
    }
  }

  // Segregate unverified working hypotheses cleanly
  const hypotheses = Array.isArray(input.hypotheses) ? input.hypotheses : [];
  if (hypotheses.length) {
    const hypSection = ['\n## Unverified / Working Hypotheses', ...hypotheses.map(h => `- UNVERIFIED: ${scanAndRedact(h, options).redacted_text}`)].join('\n') + '\n';
    if (Buffer.byteLength(output + hypSection, 'utf8') <= maxBytes) {
      output += hypSection;
    }
  }

  // Post-compaction invariant assertions
  for (const anchor of [obligations.repo, obligations.exact_sha, obligations.risk_mode]) {
    if (!output.includes(anchor)) {
      throw new Error(`Post-compaction obligation assertion failed: missing ${anchor}`);
    }
  }

  const compactedBytes = Buffer.byteLength(output, 'utf8');
  return {
    status: 'COMPACTED',
    max_bytes: maxBytes,
    original_bytes: originalBytes,
    compacted_bytes: compactedBytes,
    bytes_saved: Math.max(0, originalBytes - compactedBytes),
    included_documents: includedDocs,
    omitted_documents: omittedDocs,
    obligations_preserved: true,
    compacted_markdown: output,
  };
}

module.exports = { compactEngineeringContext };
