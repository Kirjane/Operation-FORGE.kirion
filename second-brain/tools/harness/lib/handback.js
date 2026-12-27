const { scanAndRedact } = require('./threat-scanner');

/**
 * Stateless, threat-scanned handback formatter for Maintainer closeout.
 * Produces a human-PR Markdown snippet for `.forge/LESSONS.md` or an explicit
 * NO_LESSON_EXTRACTED receipt. Zero orphaned disk queues, zero auto-commits.
 */
function formatLessonHandback(input, options = {}) {
  if (!input || input.no_lesson === true) {
    return {
      status: 'NO_LESSON_EXTRACTED',
      reason: String((input && input.reason) || 'No durable architectural or defect lesson required promotion.'),
      markdown: null,
      threat_scan: { safe: true, threat_detected: false, secrets_redacted: [] },
    };
  }
  const title = scanAndRedact(String(input.title || 'Untitled Lesson'), options);
  const summary = scanAndRedact(String(input.summary || ''), options);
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
  const sha = String(input.anchored_sha || 'UNKNOWN');
  const paths = Array.isArray(input.anchored_paths) ? input.anchored_paths.map(String) : [];
  const standing = String(input.standing || 'VERIFIED').toUpperCase();
  const date = new Date().toISOString().slice(0, 10);

  const md = [
    '---',
    `id: ${id}`,
    `standing: ${standing}`,
    `anchored_sha: "${sha}"`,
    'anchored_paths:',
    ...(paths.length ? paths.map(p => `  - ${p}`) : ['  - .forge/']),
    `updated_at: "${date}"`,
    '---',
    `## ${title.redacted_text}`,
    '',
    summary.redacted_text,
    '',
  ].join('\n');

  return {
    status: 'PENDING_HUMAN_PR',
    secrets_redacted: [...new Set([...title.secrets_redacted, ...summary.secrets_redacted])].sort(),
    markdown: md,
  };
}

module.exports = { formatLessonHandback };
