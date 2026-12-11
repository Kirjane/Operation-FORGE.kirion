"""Maintained-library Ed25519 public-key verification with strict RFC 8032 & small-order validation (CR-01).

Verification-ONLY component:
- Uses `cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PublicKey` (OpenSSL-backed).
- Fails closed with `ED25519_CRYPTO_BACKEND_UNAVAILABLE` if `cryptography` is absent (zero custom
  signature verification fallback).
- Holds ZERO private-key signing or key-generation routines.
- Explicitly rejects all 8 Ed25519 small-order/identity torsion points, non-canonical field
  encodings (`y >= 2^255 - 19`), off-curve points, small-order `R`, and non-canonical `S >= L`
  so OpenSSL cofactor laxity (such as accepting all-zero order-4 keys) is completely eliminated.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .canonical_json import canonical_serialize as canonical_json
from .canonical_json import domain_separated_payload_bytes

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    _CRYPTO_AVAILABLE = True
except ImportError:  # pragma: no cover - fail closed when missing
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    _CRYPTO_AVAILABLE = False

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P

# All 8 Ed25519 torsion / small-order points (orders 1, 2, 4, 8) + non-canonical x=0 sign-bit variants.
SMALL_ORDER_POINT_HEX = frozenset({
    "0100000000000000000000000000000000000000000000000000000000000000",  # order 1 (identity)
    "0100000000000000000000000000000000000000000000000000000000000080",  # order 1 non-canon sign
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # order 2 (0, -1)
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  # order 2 non-canon sign
    "0000000000000000000000000000000000000000000000000000000000000000",  # order 4 (+i, 0)
    "0000000000000000000000000000000000000000000000000000000000000080",  # order 4 (-i, 0)
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  # order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  # order 8
})


def require_crypto_backend() -> None:
    if not _CRYPTO_AVAILABLE or Ed25519PublicKey is None:
        raise RuntimeError("ED25519_CRYPTO_BACKEND_UNAVAILABLE: install Python cryptography package")


def _validate_canonical_curve_point(raw32: bytes, *, reject_small_order: bool = True) -> None:
    if not isinstance(raw32, (bytes, bytearray)) or len(raw32) != 32:
        raise ValueError("ED25519_POINT_LENGTH_INVALID")
    hex_str = bytes(raw32).hex()
    if reject_small_order and hex_str in SMALL_ORDER_POINT_HEX:
        raise ValueError("ED25519_SMALL_ORDER_OR_IDENTITY_POINT_REJECTED")
    val = int.from_bytes(raw32, "little")
    y = val & ((1 << 255) - 1)
    sign = val >> 255
    if y >= _P:
        raise ValueError("ED25519_NON_CANONICAL_FIELD_ENCODING")
    denom = (_D * y * y + 1) % _P
    if denom == 0:
        raise ValueError("ED25519_INVALID_CURVE_POINT")
    x2 = ((y * y - 1) * pow(denom, _P - 2, _P)) % _P
    if x2 == 0:
        if sign != 0:
            raise ValueError("ED25519_NON_CANONICAL_ZERO_SIGN_BIT")
        return
    # Euler's criterion: x^2 is a quadratic residue mod p iff (x^2)^((p-1)/2) == 1 mod p
    if pow(x2, (_P - 1) // 2, _P) != 1:
        raise ValueError("ED25519_OFF_CURVE_POINT_REJECTED")


def validate_ed25519_public_key_hex(public_key_hex: str) -> bytes:
    require_crypto_backend()
    if not isinstance(public_key_hex, str) or len(public_key_hex) != 64:
        raise ValueError("ED25519_PUBLIC_KEY_FORMAT_INVALID")
    if public_key_hex != public_key_hex.lower():
        raise ValueError("ED25519_PUBLIC_KEY_HEX_MUST_BE_LOWERCASE")
    try:
        raw = bytes.fromhex(public_key_hex)
    except ValueError as exc:
        raise ValueError("ED25519_PUBLIC_KEY_HEX_INVALID") from exc
    _validate_canonical_curve_point(raw, reject_small_order=True)
    # Confirm OpenSSL/cryptography accepts the public key encoding cleanly
    Ed25519PublicKey.from_public_bytes(raw)
    return raw


def public_key_fingerprint_sha256(public_key_hex: str) -> str:
    raw = validate_ed25519_public_key_hex(public_key_hex)
    return hashlib.sha256(raw).hexdigest()


def validate_ed25519_signature_bytes(signature64: bytes) -> None:
    if not isinstance(signature64, (bytes, bytearray)) or len(signature64) != 64:
        raise ValueError("ED25519_SIGNATURE_LENGTH_INVALID")
    r_bytes = bytes(signature64[:32])
    s_bytes = bytes(signature64[32:])
    _validate_canonical_curve_point(r_bytes, reject_small_order=True)
    s_int = int.from_bytes(s_bytes, "little")
    if s_int >= _L:
        raise ValueError("ED25519_NON_CANONICAL_SCALAR_REJECTED")


def ed25519_verify_bytes(message: bytes, signature64: bytes, public32: bytes) -> bool:
    require_crypto_backend()
    try:
        _validate_canonical_curve_point(bytes(public32), reject_small_order=True)
        validate_ed25519_signature_bytes(bytes(signature64))
        key = Ed25519PublicKey.from_public_bytes(bytes(public32))
        key.verify(bytes(signature64), bytes(message))
        return True
    except (ValueError, InvalidSignature):
        return False


def verify_domain_payload_ed25519(
    domain_tag: str,
    payload: Any,
    signature_hex: str,
    public_key_hex: str,
) -> bool:
    require_crypto_backend()
    if not isinstance(signature_hex, str) or len(signature_hex) != 128 or signature_hex != signature_hex.lower():
        return False
    try:
        pub = validate_ed25519_public_key_hex(public_key_hex)
        sig = bytes.fromhex(signature_hex)
        msg = domain_separated_payload_bytes(domain_tag, payload)
    except ValueError:
        return False
    return ed25519_verify_bytes(msg, sig, pub)
