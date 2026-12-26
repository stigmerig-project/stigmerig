"""Pure-Python stdlib RFC 8032 strict (cofactorless) Ed25519 signature verifier.

Uses only stdlib `hashlib.sha512`. Public-data verification requires no secret
handling. Rejects non-canonical S >= L, non-canonical y >= P, invalid points,
and small-order public keys.
"""

from __future__ import annotations

import hashlib

_P: int = 2**255 - 19
_L: int = 2**252 + 27742317777372353535851937790883648493
_D: int = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1: int = pow(2, (_P - 1) // 4, _P)
_I_IDENTITY: tuple[int, int, int, int] = (0, 1, 1, 0)  # extended coords (X, Y, Z, T)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    """Extended twisted Edwards point addition on Curve25519."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(
    point: tuple[int, int, int, int],
    scalar: int,
) -> tuple[int, int, int, int]:
    """Double-and-add scalar multiplication for public-data verification."""
    res = _I_IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    """Compare two extended points without modular inversion."""
    if (p1[0] * p2[2] - p2[0] * p1[2]) % _P != 0:
        return False
    return (p1[1] * p2[2] - p2[1] * p1[2]) % _P == 0


def _decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    """Decode a 32-byte RFC 8032 compressed Edwards point, rejecting non-canonical y."""
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    sign = (raw[31] >> 7) & 1
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _SQRT_M1) % _P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _is_small_order(point: tuple[int, int, int, int]) -> bool:
    """Return True if [8]point is the identity element."""
    p2 = _point_add(point, point)
    p4 = _point_add(p2, p2)
    p8 = _point_add(p4, p4)
    return _point_equal(p8, _I_IDENTITY)


def _base_point() -> tuple[int, int, int, int]:
    by = (4 * pow(5, _P - 2, _P)) % _P
    pt = _decode_point(by.to_bytes(32, "little"))
    if pt is None:
        raise ValueError("Ed25519 base point decode failed")
    return pt


_B: tuple[int, int, int, int] = _base_point()


def verify_ed25519_strict(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature strictly (cofactorless, rejecting S >= L and small-order keys)."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _decode_point(public_key)
    if a_pt is None or _is_small_order(a_pt):
        return False
    r_bytes = signature[:32]
    r_pt = _decode_point(r_bytes)
    if r_pt is None or _is_small_order(r_pt):
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = hashlib.sha512(r_bytes + public_key + message).digest()
    k = int.from_bytes(h, "little") % _L
    lhs = _point_mul(_B, s)
    rhs = _point_add(r_pt, _point_mul(a_pt, k))
    return _point_equal(lhs, rhs)


__all__ = ["verify_ed25519_strict"]
