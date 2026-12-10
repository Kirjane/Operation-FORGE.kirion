'use strict';

// Normative formally constrained RFC 8785 JCS Canonical JSON Serializer & Strict Parser (CR-04).
// Identical semantics and rejection behavior across Node.js and Python:
// - UTF-16 code-unit key ordering (RFC 8785 Section 3.2.3)
// - Safe integers only in signed payloads (rejects floats, NaN, Infinity, unsafe ints)
// - Rejects lone UTF-16 surrogates, NUL chars in strings, undefined, and duplicate JSON keys
// - Domain-separated byte framing so signatures from one envelope type never replay as another

const DOMAIN_TAGS = Object.freeze({
  TRUST_BUNDLE: 'FORGE-V3-TRUST-BUNDLE',
  FRESHNESS_CHECKPOINT: 'FORGE-V3-FRESHNESS-CHECKPOINT',
  GRANT: 'FORGE-V3-GRANT',
  ATTESTATION: 'FORGE-V3-ATTESTATION',
  CAPTURE: 'FORGE-V3-CAPTURE',
  MISSION: 'FORGE-V3-MISSION',
  PROPOSAL_GRANT: 'FORGE-V3-PROPOSAL-GRANT',
});

const VALID_DOMAIN_SET = new Set(Object.values(DOMAIN_TAGS));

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
    // Reject negative zero (-0) explicitly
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

// Strict JSON parser rejecting duplicate object keys at any nesting depth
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
        return JSON.parse(rawText.slice(start, pos));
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
      const obj = {};
      const seenKeys = new Set();
      if (rawText[pos] === '}') {
        pos += 1;
        return obj;
      }
      while (pos < len) {
        skipWs();
        const k = parseString();
        if (seenKeys.has(k)) throw new Error(`STRICT_JSON_DUPLICATE_KEY: ${k}`);
        seenKeys.add(k);
        skipWs();
        if (rawText[pos] !== ':') throw new Error('STRICT_JSON_EXPECTED_COLON');
        pos += 1;
        obj[k] = parseValue(depth + 1);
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
      return JSON.parse(token);
    }
    throw new Error(`STRICT_JSON_UNEXPECTED_TOKEN at ${pos}`);
  }

  const result = parseValue(0);
  skipWs();
  if (pos !== len) throw new Error('STRICT_JSON_TRAILING_DATA');
  return result;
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
  canonicalSerialize,
  parseStrictJson,
  domainSeparatedPayloadBytes,
};
