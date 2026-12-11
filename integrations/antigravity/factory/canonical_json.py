r"""Normative formally constrained RFC 8785 JCS Canonical JSON Serializer & Strict Parser (CR-04 & IV-NX-02).

Guaranteed 100% identical acceptance/rejection decisions and signed bytes to
`second-brain/tools/harness/lib/canonical-json.js`:
- UTF-16 code-unit key ordering (RFC 8785 Section 3.2.3 via UTF-16-BE byte sort)
- Strict integer-only lexical grammar ^(?:0|-?[1-9]\d*)$ within safe integer bounds [-2^53+1, 2^53-1]:
  rejects 1.0, 0.0, -0.0, 1.5, 1e2, 1E0, NaN, Infinity identically across Node and Python!
- Rejects prototype-hazard keys (`__proto__`, `constructor`, `prototype`), lone surrogates,
  NUL chars, and duplicate JSON object keys on parse.
- Domain-separated framing (`<DOMAIN_TAG>\0<canonical_json>`).
"""
from __future__ import annotations

import json
import re
from typing import Any

MAX_SAFE_INT = (1 << 53) - 1
MIN_SAFE_INT = -MAX_SAFE_INT

DOMAIN_TAGS = {
    "TRUST_BUNDLE": "FORGE-V3-TRUST-BUNDLE",
    "FRESHNESS_CHECKPOINT": "FORGE-V3-FRESHNESS-CHECKPOINT",
    "FRESHNESS_REFERENCE": "FORGE-V3-FRESHNESS-REFERENCE",
    "GRANT": "FORGE-V3-GRANT",
    "ATTESTATION": "FORGE-V3-ATTESTATION",
    "CAPTURE": "FORGE-V3-CAPTURE",
    "MISSION": "FORGE-V3-MISSION",
    "PROPOSAL_GRANT": "FORGE-V3-PROPOSAL-GRANT",
}
VALID_DOMAIN_SET = frozenset(DOMAIN_TAGS.values())
FORBIDDEN_KEYS = frozenset({"__proto__", "constructor", "prototype"})
STRICT_INT_LEXEME_RE = re.compile(r"^(?:0|-?[1-9]\d*)\Z")


def _escape_jcs_string(s: str) -> str:
    out: list[str] = ['"']
    for ch in s:
        cp = ord(ch)
        if cp == 0:
            raise ValueError("CANONICAL_NUL_CHAR_DENIED")
        if 0xD800 <= cp <= 0xDFFF:
            raise ValueError("CANONICAL_LONE_SURROGATE_DENIED")
        if cp == 0x22:
            out.append('\\"')
        elif cp == 0x5C:
            out.append("\\\\")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(s: str) -> bytes:
    try:
        return s.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise ValueError("CANONICAL_LONE_SURROGATE_DENIED") from exc


def _serialize_value(value: Any, depth: int, seen: set[int]) -> str:
    if depth > 64:
        raise ValueError("CANONICAL_MAX_DEPTH_EXCEEDED")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, int):
        if value < MIN_SAFE_INT or value > MAX_SAFE_INT:
            raise ValueError("CANONICAL_NON_SAFE_INTEGER_DENIED")
        return str(value)
    if isinstance(value, float):
        raise ValueError("CANONICAL_NON_SAFE_INTEGER_DENIED")
    obj_id = id(value)
    if obj_id in seen:
        raise ValueError("CANONICAL_CYCLE_DENIED")
    if isinstance(value, list):
        seen.add(obj_id)
        try:
            return "[" + ",".join(_serialize_value(item, depth + 1, seen) for item in value) + "]"
        finally:
            seen.remove(obj_id)
    if isinstance(value, dict):
        seen.add(obj_id)
        try:
            for k in value.keys():
                if not isinstance(k, str):
                    raise ValueError("CANONICAL_NON_STRING_KEY_DENIED")
                if k in FORBIDDEN_KEYS:
                    raise ValueError(f"CANONICAL_FORBIDDEN_KEY_DENIED: {k}")
            sorted_keys = sorted(value.keys(), key=_utf16_sort_key)
            parts = [f"{_escape_jcs_string(k)}:{_serialize_value(value[k], depth + 1, seen)}" for k in sorted_keys]
            return "{" + ",".join(parts) + "}"
        finally:
            seen.remove(obj_id)
    raise ValueError(f"CANONICAL_UNSUPPORTED_TYPE: {type(value).__name__}")


def canonical_serialize(value: Any) -> str:
    return _serialize_value(value, 0, set())


def _validate_parsed_strings(val: Any) -> Any:
    if isinstance(val, str):
        for ch in val:
            cp = ord(ch)
            if cp == 0:
                raise ValueError("CANONICAL_NUL_CHAR_DENIED")
            if 0xD800 <= cp <= 0xDFFF:
                raise ValueError("CANONICAL_LONE_SURROGATE_DENIED")
    elif isinstance(val, list):
        for item in val:
            _validate_parsed_strings(item)
    return val


def _no_duplicate_or_forbidden_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        _validate_parsed_strings(k)
        if k in FORBIDDEN_KEYS:
            raise ValueError(f"CANONICAL_FORBIDDEN_KEY_DENIED: {k}")
        if k in obj:
            raise ValueError(f"STRICT_JSON_DUPLICATE_KEY: {k}")
        obj[k] = _validate_parsed_strings(v)
    return obj


def _reject_bad_constant(const: str) -> Any:
    raise ValueError(f"STRICT_JSON_INVALID_CONSTANT: {const}")


def _reject_float_lexeme(raw_num: str) -> Any:
    raise ValueError(f"CANONICAL_NON_INTEGER_LEXICAL_DENIED: {raw_num}")


def _strict_int_lexeme(raw_num: str) -> int:
    if raw_num == "-0":
        raise ValueError("CANONICAL_NEGATIVE_ZERO_DENIED")
    if not STRICT_INT_LEXEME_RE.fullmatch(raw_num):
        raise ValueError(f"CANONICAL_NON_INTEGER_LEXICAL_DENIED: {raw_num}")
    val = int(raw_num)
    if val < MIN_SAFE_INT or val > MAX_SAFE_INT:
        raise ValueError(f"CANONICAL_NON_SAFE_INTEGER_DENIED: {raw_num}")
    return val


def parse_strict_json(raw_text: str) -> Any:
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise ValueError("STRICT_JSON_EMPTY")
    parsed = json.loads(
        raw_text,
        object_pairs_hook=_no_duplicate_or_forbidden_pairs,
        parse_constant=_reject_bad_constant,
        parse_float=_reject_float_lexeme,
        parse_int=_strict_int_lexeme,
    )
    return _validate_parsed_strings(parsed)


def domain_separated_payload_bytes(domain_tag: str, payload: Any) -> bytes:
    if domain_tag not in VALID_DOMAIN_SET:
        raise ValueError(f"INVALID_SIGNATURE_DOMAIN_TAG: {domain_tag!r}")
    serialized = canonical_serialize(payload)
    return f"{domain_tag}\0{serialized}".encode("utf-8")
