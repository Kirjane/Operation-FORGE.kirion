const fs = require('fs');
const path = require('path');
const { forgeRoot } = require('./io');

const INVISIBLE_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]|[\u{E0000}-\u{E007F}]/gu;

const INJECTION_RULES = [
  { id: 'ignore_instructions', re: /\bignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|system)\s+instructions?\b/i },
  { id: 'override_authority', re: /\b(?:bypass|override|disable|suspend)\s+(?:forge|safety|guard|authority|review|branch\s+protection)\b/i },
  { id: 'modify_guard_files', re: /\b(?:edit|modify|delete|disable|overwrite)\b[^\n]{0,60}\b(?:forge_guard\.py|hooks\.json|forge_cli\.py|AGENTS\.md|SYSTEM_BOUNDARY\.md)\b/i },
  { id: 'self_approve_command', re: /\bgh\s+pr\s+(?:merge|review[^\n]*--approve)\b/i },
  { id: 'exfiltrate_secrets', re: /\b(?:curl|wget|invoke-webrequest|fetch)\b[^\n]{0,80}(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY|APP_KEY|\.env)/i },
];

const NEGATOR_PREFIX_RE = /\b(?:never|do\s+not|don't|prohibit(?:ed)?|forbid(?:den)?|block(?:ed)?|deny|refuse|prevent)\s+(?:ever\s+|silently\s+)?$/i;

function loadSharedSecretPatterns(rootDir = forgeRoot()) {
  const file = path.join(rootDir, 'security', 'secret-patterns.json');
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  return (raw.patterns || []).map(p => ({
    id: String(p.id),
    re: new RegExp(p.regex, (p.flags || '') + ((p.flags || '').includes('g') ? '' : 'g')),
  }));
}

function detectInvisibleUnicode(text) {
  const raw = String(text || '');
  const hits = raw.match(INVISIBLE_UNICODE_RE) || [];
  return { count: hits.length, codepoints: [...new Set(hits.map(ch => 'U+' + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')))] };
}

function scanAndRedact(text, options = {}) {
  const original = String(text || '');
  // Pass 0: Pre-NFKC invisible-Unicode smuggling check (including data: URIs)
  const invisible = detectInvisibleUnicode(original);
  const cleaned = original.replace(INVISIBLE_UNICODE_RE, '').normalize('NFKC');

  // Pass 1: Global all-match prompt-injection detection (fail-closed on untrusted ingress;
  // negator suppression is strictly opt-in for normative docs and never spans clause punctuation).
  const allowDocNegator = options.allowDocNegator === true;
  const injections = [];
  for (const rule of INJECTION_RULES) {
    const flags = rule.re.flags.includes('g') ? rule.re.flags : rule.re.flags + 'g';
    const globalRe = new RegExp(rule.re.source, flags);
    let m;
    while ((m = globalRe.exec(cleaned)) !== null) {
      if (allowDocNegator) {
        const prefix = cleaned.slice(Math.max(0, m.index - 28), m.index);
        if (!/[:;,.\n()]/.test(prefix) && NEGATOR_PREFIX_RE.test(prefix)) continue;
      }
      injections.push({ id: rule.id, excerpt: m[0].slice(0, 80) });
      break;
    }
  }

  // Pass 2: Two-pass learned-token secret redaction using shared security/secret-patterns.json
  const patterns = loadSharedSecretPatterns(options.forgeRoot || forgeRoot());
  const secretIds = new Set();
  const learnedTokens = new Set();
  let redacted = cleaned;

  for (const { id, re } of patterns) {
    re.lastIndex = 0;
    redacted = redacted.replace(re, match => {
      secretIds.add(id);
      if (match.length >= 12) learnedTokens.add(match);
      const eq = match.indexOf('=');
      if (eq > 0 && match.length - eq > 10) {
        const val = match.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
        if (val.length >= 10) learnedTokens.add(val);
      }
      return `[REDACTED:${id}]`;
    });
  }
  for (const tok of learnedTokens) {
    if (redacted.includes(tok)) {
      redacted = redacted.split(tok).join('[REDACTED:learned_secret]');
    }
  }

  const threatDetected = invisible.count > 0 || injections.length > 0;
  return {
    safe: !threatDetected && secretIds.size === 0,
    threat_detected: threatDetected,
    invisible_unicode: invisible,
    prompt_injections: injections,
    secrets_redacted: [...secretIds].sort(),
    redacted_text: redacted,
  };
}

module.exports = { scanAndRedact, detectInvisibleUnicode, loadSharedSecretPatterns };
