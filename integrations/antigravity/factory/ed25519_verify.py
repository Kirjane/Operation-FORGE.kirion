"""Pure-stdlib RFC 8032 Ed25519 verification and signing (zero third-party deps).

Interoperable byte-for-byte with Node.js `node:crypto` Ed25519 signatures so
Python Factory verifiers hold ONLY 32-byte public keys and never need shared
symmetric HMAC secrets.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, _P - 2, _P)) % _P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BX = _recover_x(_BY, 0)
assert _BX is not None
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mul(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = _NEUTRAL
    addend = pt
    while s > 0:
        if s & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        s >>= 1
    return res


def _point_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _point_decode(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _points_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def ed25519_public_from_seed(seed32: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("ED25519_SEED_MUST_BE_32_BYTES")
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    return _point_encode(_scalar_mul(a, _B))


def ed25519_sign_bytes(message: bytes, seed32: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("ED25519_SEED_MUST_BE_32_BYTES")
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    pub = _point_encode(_scalar_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _point_encode(_scalar_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify_bytes(message: bytes, signature64: bytes, public32: bytes) -> bool:
    if len(signature64) != 64 or len(public32) != 32:
        return False
    a_pt = _point_decode(public32)
    r_pt = _point_decode(signature64[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(signature64[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(signature64[:32] + public32 + message).digest(), "little") % _L
    lhs = _scalar_mul(s, _B)
    rhs = _point_add(r_pt, _scalar_mul(k, a_pt))
    return _points_equal(lhs, rhs)


def sign_payload_ed25519(payload: Any, seed32: bytes) -> str:
    return ed25519_sign_bytes(canonical_json(payload).encode("utf-8"), seed32).hex()


def verify_payload_ed25519(payload: Any, signature_hex: str, public_key_hex: str) -> bool:
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        return False
    if not isinstance(public_key_hex, str) or len(public_key_hex) != 64:
        return False
    try:
        sig = bytes.fromhex(signature_hex)
        pub = bytes.fromhex(public_key_hex)
    except ValueError:
        return False
    return ed25519_verify_bytes(canonical_json(payload).encode("utf-8"), sig, pub)
