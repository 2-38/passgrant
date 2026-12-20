"""Pure-Python RFC 8032 Ed25519 (PureEdDSA) using only Python 3 standard library.

Uses extended twisted Edwards coordinates (X, Y, Z, T) where x = X/Z, y = Y/Z, xy = T/Z.
Enforces canonical encodings and 0 <= S < L per RFC 8032 Section 5.1.7.
"""

from __future__ import annotations

import hashlib
import os
from typing import Optional, Tuple

P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
K = (2 * D) % P
I = pow(2, (P - 1) // 4, P)

Point = Tuple[int, int, int, int]
NEUTRAL: Point = (0, 1, 1, 0)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= P:
        return None
    y2 = (y * y) % P
    u = (y2 - 1) % P
    v = (D * y2 + 1) % P
    x = (u * pow(v, 3, P) * pow((u * pow(v, 7, P)) % P, (P - 5) // 8, P)) % P
    vx2 = (v * x * x) % P
    if vx2 == u:
        pass
    elif vx2 == (-u) % P:
        x = (x * I) % P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _base_point() -> Point:
    y = (4 * pow(5, P - 2, P)) % P
    x = _recover_x(y, 0)
    assert x is not None
    return (x, y, 1, (x * y) % P)


BASE_POINT: Point = _base_point()


def _point_add(p1: Point, p2: Point) -> Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (t1 * K * t2) % P
    d = (z1 * 2 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _point_double(p: Point) -> Point:
    x1, y1, z1, _ = p
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (2 * z1 * z1) % P
    h = (a + b) % P
    e = (h - pow(x1 + y1, 2, P)) % P
    g = (a - b) % P
    f = (c + g) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _scalar_mult(scalar: int, point: Point) -> Point:
    result = NEUTRAL
    addend = point
    s = scalar
    while s > 0:
        if s & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        s >>= 1
    return result


def _point_encode(p: Point) -> bytes:
    x, y, z, _ = p
    zinv = pow(z, P - 2, P)
    ax = (x * zinv) % P
    ay = (y * zinv) % P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, "little")


def _point_decode(data: bytes) -> Optional[Point]:
    if len(data) != 32:
        return None
    val = int.from_bytes(data, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)


def _point_equal(p1: Point, p2: Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % P == 0) and ((y1 * z2 - y2 * z1) % P == 0)


def _clamp_scalar(seed: bytes) -> Tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes")
    h = bytearray(_sha512(seed))
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    return a, prefix


def generate_seed() -> bytes:
    return os.urandom(32)


def public_key_from_seed(seed: bytes) -> bytes:
    a, _ = _clamp_scalar(seed)
    return _point_encode(_scalar_mult(a, BASE_POINT))


def sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _clamp_scalar(seed)
    pub = _point_encode(_scalar_mult(a, BASE_POINT))

    r = int.from_bytes(_sha512(prefix + message), "little") % L
    big_r = _point_encode(_scalar_mult(r, BASE_POINT))

    k = int.from_bytes(_sha512(big_r + pub + message), "little") % L
    s = (r + k * a) % L
    return big_r + s.to_bytes(32, "little")


def verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _point_decode(public_key)
    if a_point is None:
        return False
    r_bytes = signature[:32]
    r_point = _point_decode(r_bytes)
    if r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False

    k = int.from_bytes(_sha512(r_bytes + public_key + message), "little") % L
    lhs = _scalar_mult(s, BASE_POINT)
    rhs = _point_add(r_point, _scalar_mult(k, a_point))
    return _point_equal(lhs, rhs)
