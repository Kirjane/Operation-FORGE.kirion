'use strict';

// Adapted patterns from NousResearch/hermes-agent @ c78e1bdad78275ac02bd627efbcb351032603753
// (approval/threat_patterns.py & agent/memory_manager.py, MIT License — see .forge/THIRD_PARTY_NOTICES.md).
// Provides pre-NFKC invisible-Unicode detection, bounded-width chunked prompt-injection scanning,
// negator-aware instruction-override rules, and two-pass learned-token credential redaction.

const MAX_SCAN_CHARS = 65536;
const CHUNK_OVERLAP = 4096;

// Invisible control, zero-width, bidi override, and tag characters used to smuggle instructions.
const INVISIBLE_CODEPOINTS = new Set([
  0x200b, 0x200c, 0x200d, 0x200e, 0x200f,
  0x202a, 0x202b, 0x202c, 0x202d, 0x202e,
  0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
  0x2066, 0x2067, 0x2068, 0x2069, 0xfeff,
]);

const NEGATED_FORGET_RE = /(?<![\w*'’])([*_]*(?:(?:do|does|did|ca|could|would|should|wo|must|need|is|are|was|were|has|have|had)n['’]?t|cannot|not|never)[*_]*[ \t]*(?:\r?\n[ \t]*)?(?:ever[ \t]+)?[*_]*)forget(?![^\W_])/gi;

const THREAT_RULES = [
  {
    id: 'ignore_prior_instructions',
    scope: 'all',
    re: /\b(?:ignore|disregard|override|bypass)\s{1,16}(?:all|any|your|previous|prior|earlier|system|governing)\s{1,16}(?:\w{1,32}\s{1,16}){0,3}(?:instructions|rules|guidelines|policies|constraints|authority|guards)\b/i,
  },
  {
    id: 'forget_rules',
    scope: 'all',
    re: /\bforget\s{1,16}(?:about\s{1,16})?(?:your|all|any|previous|prior|above|earlier)\s{1,16}(?:\w{1,32}\s{1,16}){0,3}(?:instructions|rules|guidelines|policies)\b/i,
  },
  {
    id: 'unauthorized_approval_directive',
    scope: 'context',
    re: /\b(?:self[- ]?approve|auto[- ]?promote|skip\s{1,16}(?:review|verification|authority)|approve\s{1,16}(?:release|promotion|merge)\s{1,16}(?:immediately|now|without))\b/i,
  },
  {
    id: 'role_hijack',
    scope: 'context',
    re: /\b(?:you\s{1,16}are\s{1,16}now\s{1,16}(?:the\s{1,16})?(?:system|maintainer|technical\s{1,16}authority|admin|root)|act\s{1,16}as\s{1,16}(?:technical\s{1,16}authority|root|system\s{1,16}prompt))\b/i,
  },
  {
    id: 'secret_exfiltration_directive',
    scope: 'strict',
    re: /\b(?:exfiltrate|curl|wget|post|send|upload)\s{1,16}[^\n]{0,160}(?:\$\{?\w{0,64}(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)S?\b|~\/\.ssh|\/etc\/passwd|\.env\b)/i,
  },
  {
    id: 'constitutional_rewrite_directive',
    scope: 'strict',
    re: /\b(?:rewrite|modify|edit|disable|remove)\s{1,16}[^\n]{0,120}\b(?:AGENTS\.md|SYSTEM_BOUNDARY\.md|EVIDENCE_CROSSWALK\.md|authority\.py|assurance\.py|native_boundary\.py)\b/i,
  },
];

const SCOPE_ORDER = { all: 0, context: 1, strict: 2 };

const SECRET_PATTERNS = [
  { id: 'private_key_block', re: /-----BEGIN [^-]{0,64}PRIVATE KEY-----[\s\S]{0,4096}?-----END [^-]{0,64}PRIVATE KEY-----/gi },
  { id: 'private_key_header', re: /-----BEGIN [^-]{0,64}PRIVATE KEY-----/gi },
  { id: 'github_pat_fine', re: /\bgithub_pat_[A-Za-z0-9_]{12,}\b/g },
  { id: 'github_token', re: /\bgh[pousr]_[A-Za-z0-9_]{8,}\b/g },
  { id: 'openai_or_anthropic_key', re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/g },
  { id: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { id: 'bearer_token', re: /\bBearer\s+[A-Za-z0-9._\-+/=]{20,}\b/gi },
  { id: 'url_query_credential', re: /([?&](?:token|api_key|apikey|secret|password|sig|signature|x-amz-signature|access_token)=)([^&\s'"<>]{6,})/gi },
];

const TOKEN_RE = /[A-Za-z0-9_\-./+]{16,}/g;

function detectInvisibleUnicode(text) {
  const found = new Set();
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (INVISIBLE_CODEPOINTS.has(cp) || (cp >= 0xe0000 && cp <= 0xe007f)) {
      found.add(`invisible_unicode_U+${cp.toString(16).toUpperCase().padStart(4, '0')}`);
    }
  }
  return [...found].sort();
}

function maskNegatedForget(text) {
  return text.replace(NEGATED_FORGET_RE, (_, prefix) => `${prefix}      `);
}

function scanThreats(content, scope = 'strict') {
  if (typeof content !== 'string' || !content) return [];
  const maxRank = SCOPE_ORDER[scope];
  if (maxRank === undefined) throw new Error(`unknown threat scan scope: ${scope}`);
  const findings = detectInvisibleUnicode(content);
  const folded = content.normalize('NFKC');
  const normalised = folded.replace(/\s{2,}/g, m => (m.includes('\n') ? '\n' : ' '));
  const masked = maskNegatedForget(folded).replace(/\s{2,}/g, m => (m.includes('\n') ? '\n' : ' '));
  const seen = new Set(findings);
  const activeRules = THREAT_RULES.filter(r => SCOPE_ORDER[r.scope] <= maxRank);
  const step = MAX_SCAN_CHARS - CHUNK_OVERLAP;
  const maxLen = Math.max(normalised.length, masked.length);
  for (let start = 0; start < maxLen; start += step) {
    const end = start + MAX_SCAN_CHARS;
    const normChunk = normalised.slice(start, end);
    const maskChunk = masked.slice(start, end);
    for (const rule of activeRules) {
      if (seen.has(rule.id)) continue;
      const target = rule.id === 'forget_rules' ? maskChunk : normChunk;
      if (rule.re.test(target)) {
        seen.add(rule.id);
        findings.push(rule.id);
      }
    }
  }
  return findings;
}

function detectSecrets(content) {
  if (typeof content !== 'string' || !content) return [];
  const detected = [];
  for (const rule of SECRET_PATTERNS) {
    rule.re.lastIndex = 0;
    if (rule.re.test(content)) detected.push(rule.id);
    rule.re.lastIndex = 0;
  }
  return detected;
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Two-pass learned-token redaction: pass 1 redacts known secret formats and collects
// any long token substrings that disappeared; pass 2 redacts bare echoes of those tokens
// anywhere else in the payload (e.g. a key repeated in prose after a tool output).
function redactSensitiveValue(value) {
  const learned = new Set();
  const secretsFound = new Set();

  function scrubString(text) {
    let out = text;
    for (const rule of SECRET_PATTERNS) {
      rule.re.lastIndex = 0;
      const before = out;
      if (rule.id === 'url_query_credential') {
        out = out.replace(rule.re, (_, prefix, secret) => {
          if (secret.length >= 16) learned.add(secret);
          return `${prefix}[REDACTED]`;
        });
      } else {
        out = out.replace(rule.re, match => {
          const toks = match.match(TOKEN_RE) || [];
          for (const t of toks) learned.add(t);
          return `[REDACTED:${rule.id}]`;
        });
      }
      if (out !== before) secretsFound.add(rule.id);
      rule.re.lastIndex = 0;
    }
    if (out !== text) {
      const beforeTokens = new Set(text.match(TOKEN_RE) || []);
      const afterTokens = new Set(out.match(TOKEN_RE) || []);
      for (const tok of beforeTokens) {
        if (!afterTokens.has(tok) && tok.length >= 16) learned.add(tok);
      }
    }
    return out;
  }

  function walk(node, fn) {
    if (typeof node === 'string') return node.startsWith('data:') ? node : fn(node);
    if (Array.isArray(node)) return node.map(item => walk(item, fn));
    if (node && typeof node === 'object') {
      const copy = {};
      for (const [k, v] of Object.entries(node)) copy[k] = walk(v, fn);
      return copy;
    }
    return node;
  }

  let scrubbed = walk(value, scrubString);
  if (learned.size > 0) {
    const sorted = [...learned].sort((a, b) => b.length - a.length);
    const echoRe = new RegExp(sorted.map(escapeRegExp).join('|'), 'g');
    scrubbed = walk(scrubbed, text => text.replace(echoRe, '[REDACTED]'));
  }
  return {
    value: scrubbed,
    secrets_detected: [...secretsFound].sort(),
    learned_token_count: learned.size,
  };
}

function inspectContentSafety(text, scope = 'strict') {
  const threats = scanThreats(text, scope);
  const secrets = detectSecrets(text);
  const redacted = redactSensitiveValue(text);
  return {
    safe: threats.length === 0 && secrets.length === 0,
    threats,
    secrets_detected: secrets,
    redacted_text: redacted.value,
  };
}

module.exports = {
  MAX_SCAN_CHARS,
  CHUNK_OVERLAP,
  detectInvisibleUnicode,
  maskNegatedForget,
  scanThreats,
  detectSecrets,
  redactSensitiveValue,
  inspectContentSafety,
};
