const { scanAndRedact } = require('./threat-scanner');

const VALID_STANDINGS = new Set(['VERIFIED', 'SUPPORTED', 'HYPOTHESIS']);
const SHA40_RE = /^[0-9a-f]{40}$/i;
const CONTROL_OR_NEWLINE_RE = /[\r\n\x00-\x1f]/;

/**
 * Stateless, threat-scanned handback formatter for Maintainer closeout.
 * Produces a human-PR Markdown snippet for `.forge/LESSONS.md` or an explicit
 * NO_LESSON_EXTRACTED receipt. Zero orphaned disk queues, zero auto-commits.
 *
 * Memory standing (`HYPOTHESIS | SUPPORTED | VERIFIED | STALE`) is distinct from
 * Socratic discovery decision provenance (`AGENT_PROPOSED`) in `protocols/project-inception.md`.
 * Unreviewed writer-emitted lessons default to `HYPOTHESIS`; human PR acceptance promotes them.
 */
function formatLessonHandback(input, options = {}) {
  if (!input || input.no_lesson === true) {
    const rawReason = String((input && input.reason) || 'No durable architectural or defect lesson required promotion.');
    const reasonScan = scanAndRedact(rawReason, options);
    if (reasonScan.threat_detected) {
      return {
        status: 'BLOCKED_THREAT',
        reason: 'Untrusted handback reason contained invisible Unicode or prompt-injection markers.',
        threat_scan: { reason: reasonScan },
        markdown: null,
      };
    }
    return {
      status: 'NO_LESSON_EXTRACTED',
      reason: reasonScan.redacted_text,
      markdown: null,
      secrets_redacted: [...reasonScan.secrets_redacted].sort(),
      threat_scan: {
        safe: reasonScan.safe,
        threat_detected: false,
        secrets_redacted: [...reasonScan.secrets_redacted].sort(),
      },
    };
  }
  const title = scanAndRedact(String(input.title || 'Untitled Lesson'), options);
  const summary = scanAndRedact(String(input.summary || ''), options);
  const rawStanding = String(input.standing || 'HYPOTHESIS').trim().toUpperCase();
  const rawSha = String(input.anchored_sha || 'UNKNOWN').trim();
  const rawPaths = Array.isArray(input.anchored_paths) ? input.anchored_paths.map(String) : [];

  if (!VALID_STANDINGS.has(rawStanding)) {
    return {
      status: 'BLOCKED_THREAT',
      reason: `Invalid handback standing (must be VERIFIED, SUPPORTED, or HYPOTHESIS).`,
      threat_scan: { title, summary },
      markdown: null,
    };
  }
  if (rawSha !== 'UNKNOWN' && !SHA40_RE.test(rawSha)) {
    return {
      status: 'BLOCKED_THREAT',
      reason: 'Invalid anchored_sha (must be UNKNOWN or a 40-char hex commit SHA).',
      threat_scan: { title, summary },
      markdown: null,
    };
  }

  const sanitizedPaths = [];
  const pathSecrets = [];
  for (const rawPath of rawPaths) {
    const pScan = scanAndRedact(rawPath, options);
    if (pScan.threat_detected || CONTROL_OR_NEWLINE_RE.test(rawPath) || /^\s*---/.test(rawPath)) {
      return {
        status: 'BLOCKED_THREAT',
        reason: 'Untrusted anchored_paths entry contained YAML breakouts, newlines, or prompt-injection markers.',
        threat_scan: { title, summary, path: pScan },
        markdown: null,
      };
    }
    pathSecrets.push(...pScan.secrets_redacted);
    const cleaned = pScan.redacted_text.trim();
    if (cleaned) sanitizedPaths.push(cleaned);
  }

  const threatDetected = title.threat_detected || summary.threat_detected;
  if (threatDetected) {
    return {
      status: 'BLOCKED_THREAT',
      reason: 'Untrusted handback content contained invisible Unicode or prompt-injection markers.',
      threat_scan: { title, summary },
      markdown: null,
    };
  }
  const id = String(input.id || 'LESSON-PENDING').replace(/[^A-Za-z0-9_-]/g, '-');
  const sha = rawSha === 'UNKNOWN' ? 'UNKNOWN' : rawSha.toLowerCase();
  const date = new Date().toISOString().slice(0, 10);

  const md = [
    '---',
    `id: ${id}`,
    `standing: ${rawStanding}`,
    `anchored_sha: "${sha}"`,
    'anchored_paths:',
    ...(sanitizedPaths.length ? sanitizedPaths.map(p => `  - ${JSON.stringify(p)}`) : ['  - ".forge/"']),
    `updated_at: "${date}"`,
    '---',
    `## ${title.redacted_text}`,
    '',
    summary.redacted_text,
    '',
  ].join('\n');

  return {
    status: 'PENDING_HUMAN_PR',
    secrets_redacted: [...new Set([...title.secrets_redacted, ...summary.secrets_redacted, ...pathSecrets])].sort(),
    markdown: md,
  };
}

module.exports = { formatLessonHandback, VALID_STANDINGS };
