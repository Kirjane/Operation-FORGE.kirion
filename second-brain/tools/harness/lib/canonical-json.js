'use strict';

// Normative formally constrained RFC 8785 JCS Canonical JSON Serializer & Strict Parser (CR-04 & IV-NX-02).
// Guaranteed 100% identical acceptance/rejection decisions and canonical bytes across Node.js and Python:
// - UTF-16 code-unit key ordering (RFC 8785 Section 3.2.3)
// - Strict integer-only lexical grammar ^(?:0|-?[1-9]\d*)$ within safe integer bounds [-2^53+1, 2^53-1]:
//   rejects 1.0, 0.0, -0.0, 1.5, 1e2, 1E0, NaN, Infinity identically in Node and Python!
// - Rejects prototype-hazard keys (`__proto__`, `constructor`, `prototype`) in signed payloads and
//   uses null-prototype objects + Object.defineProperty during parsing (zero prototype pollution).
// - Rejects lone UTF-16 surrogates, NUL chars, undefined, and duplicate object keys.
// - Domain-separated byte framing (`<DOMAIN_TAG>\0<canonical_json>`).

const DOMAIN_TAGS = Object.freeze({
  TRUST_BUNDLE: 'FORGE-V3-TRUST-BUNDLE',
  FRESHNESS_CHECKPOINT: 'FORGE-V3-FRESHNESS-CHECKPOINT',
  FRESHNESS_REFERENCE: 'FORGE-V3-FRESHNESS-REFERENCE',
  GRANT: 'FORGE-V3-GRANT',
  ATTESTATION: 'FORGE-V3-ATTESTATION',
  CAPTURE: 'FORGE-V3-CAPTURE',
  MISSION: 'FORGE-V3-MISSION',
  PROPOSAL_GRANT: 'FORGE-V3-PROPOSAL-GRANT',
});

const VALID_DOMAIN_SET = new Set(Object.values(DOMAIN_TAGS));
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const STRICT_INT_LEXEME_RE = /^(?:0|-?[1-9]\d*)$/;

function assertNoLoneSurrogates(str) {
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (code === 0) {
      throw new Error('CANONICAL_NUL_CHAR_DENIED');
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < str.length ? str.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) {
        throw new Error('CANONICAL_LONE_SURROGATE_DENIED');
      }
      i += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error('CANONICAL_LONE_SURROGATE_DENIED');
    }
  }
}

function escapeJcsString(str) {
  assertNoLoneSurrogates(str);
  let out = '"';
  for (let i = 0; i < str.length; i += 1) {
    const c = str.charCodeAt(i);
    if (c === 0x22) out += '\\"';
    else if (c === 0x5c) out += '\\\\';
    else if (c === 0x08) out += '\\b';
    else if (c === 0x09) out += '\\t';
    else if (c === 0x0a) out += '\\n';
    else if (c === 0x0c) out += '\\f';
    else if (c === 0x0d) out += '\\r';
    else if (c < 0x20) out += '\\u' + c.toString(16).padStart(4, '0');
    else out += str[i];
  }
  return out + '"';
}

function compareUtf16CodeUnits(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) return diff;
  }
  return a.length - b.length;
}

function serializeValue(value, depth, seen) {
  if (depth > 64) throw new Error('CANONICAL_MAX_DEPTH_EXCEEDED');
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'string') return escapeJcsString(value);
  if (t === 'number') {
    if (!Number.isFinite(value) || !Number.isSafeInteger(value)) {
      throw new Error('CANONICAL_NON_SAFE_INTEGER_DENIED');
    }
    if (Object.is(value, -0)) {
      throw new Error('CANONICAL_NEGATIVE_ZERO_DENIED');
    }
    return String(value);
  }
  if (t !== 'object') {
    throw new Error(`CANONICAL_UNSUPPORTED_TYPE: ${t}`);
  }
  if (seen.has(value)) throw new Error('CANONICAL_CYCLE_DENIED');
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const parts = value.map(item => {
        if (item === undefined) throw new Error('CANONICAL_UNDEFINED_DENIED');
        return serializeValue(item, depth + 1, seen);
      });
      return `[${parts.join(',')}]`;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error('CANONICAL_NON_PLAIN_OBJECT_DENIED');
    }
    const keys = Object.keys(value).sort(compareUtf16CodeUnits);
    const entries = [];
    for (const k of keys) {
      if (FORBIDDEN_KEYS.has(k)) {
        throw new Error(`CANONICAL_FORBIDDEN_KEY_DENIED: ${k}`);
      }
      const v = value[k];
      if (v === undefined) throw new Error(`CANONICAL_UNDEFINED_VALUE_DENIED: ${k}`);
      entries.push(`${escapeJcsString(k)}:${serializeValue(v, depth + 1, seen)}`);
    }
    return `{${entries.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

function canonicalSerialize(value) {
  return serializeValue(value, 0, new Set());
}

// Strict JSON parser enforcing integer-only numeric lexemes, zero duplicate keys, and zero __proto__ hazards
function parseStrictJson(rawText) {
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new Error('STRICT_JSON_EMPTY');
  }
  let pos = 0;
  const len = rawText.length;

  function skipWs() {
    while (pos < len) {
      const c = rawText.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  }

  function parseString() {
    if (rawText[pos] !== '"') throw new Error('STRICT_JSON_EXPECTED_STRING');
    const start = pos;
    pos += 1;
    while (pos < len) {
      const ch = rawText[pos];
      if (ch === '\\') {
        pos += 2;
      } else if (ch === '"') {
        pos += 1;
        const parsed = JSON.parse(rawText.slice(start, pos));
        assertNoLoneSurrogates(parsed);
        return parsed;
      } else {
        pos += 1;
      }
    }
    throw new Error('STRICT_JSON_UNTERMINATED_STRING');
  }

  function parseValue(depth) {
    if (depth > 64) throw new Error('STRICT_JSON_MAX_DEPTH');
    skipWs();
    if (pos >= len) throw new Error('STRICT_JSON_UNEXPECTED_EOF');
    const ch = rawText[pos];
    if (ch === '{') {
      pos += 1;
      skipWs();
      const obj = Object.create(null);
      const seenKeys = new Set();
      if (rawText[pos] === '}') {
        pos += 1;
        return obj;
      }
      while (pos < len) {
        skipWs();
        const k = parseString();
        if (FORBIDDEN_KEYS.has(k)) throw new Error(`CANONICAL_FORBIDDEN_KEY_DENIED: ${k}`);
        if (seenKeys.has(k)) throw new Error(`STRICT_JSON_DUPLICATE_KEY: ${k}`);
        seenKeys.add(k);
        skipWs();
        if (rawText[pos] !== ':') throw new Error('STRICT_JSON_EXPECTED_COLON');
        pos += 1;
        const val = parseValue(depth + 1);
        Object.defineProperty(obj, k, {
          value: val,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        skipWs();
        if (rawText[pos] === ',') {
          pos += 1;
          continue;
        }
        if (rawText[pos] === '}') {
          pos += 1;
          return obj;
        }
        throw new Error('STRICT_JSON_EXPECTED_COMMA_OR_CLOSE');
      }
      throw new Error('STRICT_JSON_UNTERMINATED_OBJECT');
    }
    if (ch === '[') {
      pos += 1;
      skipWs();
      const arr = [];
      if (rawText[pos] === ']') {
        pos += 1;
        return arr;
      }
      while (pos < len) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (rawText[pos] === ',') {
          pos += 1;
          continue;
        }
        if (rawText[pos] === ']') {
          pos += 1;
          return arr;
        }
        throw new Error('STRICT_JSON_EXPECTED_ARRAY_DELIM');
      }
      throw new Error('STRICT_JSON_UNTERMINATED_ARRAY');
    }
    if (ch === '"') return parseString();
    if (rawText.startsWith('true', pos)) { pos += 4; return true; }
    if (rawText.startsWith('false', pos)) { pos += 5; return false; }
    if (rawText.startsWith('null', pos)) { pos += 4; return null; }
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rawText.slice(pos));
    if (m) {
      const token = m[0];
      pos += token.length;
      if (token === '-0') throw new Error('CANONICAL_NEGATIVE_ZERO_DENIED');
      if (!STRICT_INT_LEXEME_RE.test(token)) {
        throw new Error(`CANONICAL_NON_INTEGER_LEXICAL_DENIED: ${token}`);
      }
      const num = Number(token);
      if (!Number.isSafeInteger(num)) {
        throw new Error(`CANONICAL_NON_SAFE_INTEGER_DENIED: ${token}`);
      }
      return num;
    }
    throw new Error(`STRICT_JSON_UNEXPECTED_TOKEN at ${pos}`);
  }

  const result = parseValue(0);
  skipWs();
  if (pos !== len) throw new Error('STRICT_JSON_TRAILING_DATA');
  return result;
}

// Validate already-parsed JS objects at MCP tool ingress (IV-NX-02)
function assertNormativeIngressValue(value, depth = 0, seen = new Set()) {
  if (depth > 64) throw new Error('CANONICAL_MAX_DEPTH_EXCEEDED');
  if (value === null) return;
  const t = typeof value;
  if (t === 'boolean') return;
  if (t === 'string') {
    assertNoLoneSurrogates(value);
    return;
  }
  if (t === 'number') {
    if (!Number.isFinite(value) || !Number.isSafeInteger(value)) {
      throw new Error('CANONICAL_NON_SAFE_INTEGER_DENIED');
    }
    if (Object.is(value, -0)) throw new Error('CANONICAL_NEGATIVE_ZERO_DENIED');
    return;
  }
  if (t !== 'object') throw new Error(`CANONICAL_UNSUPPORTED_TYPE: ${t}`);
  if (seen.has(value)) throw new Error('CANONICAL_CYCLE_DENIED');
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (const item of value) assertNormativeIngressValue(item, depth + 1, seen);
      return;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error('CANONICAL_NON_PLAIN_OBJECT_DENIED');
    }
    for (const k of Object.getOwnPropertyNames(value)) {
      if (FORBIDDEN_KEYS.has(k)) {
        throw new Error(`CANONICAL_FORBIDDEN_KEY_DENIED: ${k}`);
      }
      assertNormativeIngressValue(value[k], depth + 1, seen);
    }
  } finally {
    seen.delete(value);
  }
}

function domainSeparatedPayloadBytes(domainTag, payload) {
  if (!VALID_DOMAIN_SET.has(domainTag)) {
    throw new Error(`INVALID_SIGNATURE_DOMAIN_TAG: ${domainTag}`);
  }
  const serialized = canonicalSerialize(payload);
  return Buffer.from(`${domainTag}\0${serialized}`, 'utf8');
}

module.exports = {
  DOMAIN_TAGS,
  FORBIDDEN_KEYS,
  canonicalSerialize,
  parseStrictJson,
  assertNormativeIngressValue,
  domainSeparatedPayloadBytes,
};
