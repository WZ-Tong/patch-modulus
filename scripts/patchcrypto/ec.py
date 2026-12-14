"""Short-Weierstrass elliptic curve helpers for 1-byte public-key patching."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    @property
    def bsize(self) -> int:
        return (self.p.bit_length() + 7) // 8

    @property
    def g(self) -> tuple[int, int]:
        return (self.gx, self.gy)


CURVES: dict[str, Curve] = {
    "secp256k1": Curve(
        "secp256k1",
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
        0,
        7,
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    ),
    "secp256r1": Curve(
        "secp256r1",
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0B63BCE3C3E27D2604B,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    ),
    "secp384r1": Curve(
        "secp384r1",
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    ),
    "secp521r1": Curve(
        "secp521r1",
        (1 << 521) - 1,
        (1 << 521) - 4,
        0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
        0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66,
        0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650,
        0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    ),
}


def ec_add(P, Q, curve: Curve):
    p = curve.p
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        if y1 == 0:
            return None
        lam = ((3 * x1 * x1 + curve.a) % p) * pow((2 * y1) % p, -1, p) % p
    else:
        lam = ((y2 - y1) % p) * pow((x2 - x1) % p, -1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)


def ec_mul(k: int, P, curve: Curve):
    if k < 0:
        k = -k
        if P is not None:
            P = (P[0], (-P[1]) % curve.p)
    result = None
    addend = P
    while k:
        if k & 1:
            result = ec_add(result, addend, curve)
        addend = ec_add(addend, addend, curve)
        k >>= 1
    return result


def on_curve(P, curve: Curve) -> bool:
    if P is None:
        return True
    x, y = P
    if not (0 <= x < curve.p and 0 <= y < curve.p):
        return False
    return (y * y - (x * x * x + curve.a * x + curve.b)) % curve.p == 0


def mod_sqrt(a: int, p: int) -> Optional[int]:
    a %= p
    if a == 0:
        return 0
    if pow(a, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    q = p - 1
    s = 0
    while (q & 1) == 0:
        q >>= 1
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(a, q, p)
    r = pow(a, (q + 1) // 2, p)
    while t != 1:
        i = 1
        t2 = (t * t) % p
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
            if i == m:
                return None
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return r


def encode_uncompressed(curve: Curve, point) -> bytes:
    if point is None:
        raise ValueError("cannot encode point at infinity")
    x, y = point
    bs = curve.bsize
    return b"\x04" + x.to_bytes(bs, "big") + y.to_bytes(bs, "big")


def encode_compressed(curve: Curve, point) -> bytes:
    if point is None:
        raise ValueError("cannot encode point at infinity")
    x, y = point
    bs = curve.bsize
    return bytes([2 + (y & 1)]) + x.to_bytes(bs, "big")


def parse_public_point(curve: Curve, data: bytes) -> Optional[tuple[int, int]]:
    bs = curve.bsize
    if len(data) == 1 + 2 * bs and data[0] == 4:
        x = int.from_bytes(data[1 : 1 + bs], "big")
        y = int.from_bytes(data[1 + bs :], "big")
        return (x, y)
    if len(data) == 1 + bs and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        if x >= curve.p:
            return None
        rhs = (x * x * x + curve.a * x + curve.b) % curve.p
        y = mod_sqrt(rhs, curve.p)
        if y is None:
            return None
        if (y & 1) != (data[0] & 1):
            y = curve.p - y
        return (x, y)
    return None


def build_small_multiples_map(
    curve: Curve, base_point, max_bits: int
) -> dict[bytes, tuple[int, tuple[int, int]]]:
    """Map SEC1 encodings (uncompressed and compressed) of d*base to (d, point)."""
    total = 1 << max(1, max_bits)
    mapping: dict[bytes, tuple[int, tuple[int, int]]] = {}
    cur = None
    for d in range(1, total):
        cur = ec_add(cur, base_point, curve)
        if cur is None:
            break
        mapping[encode_uncompressed(curve, cur)] = (d, cur)
        mapping[encode_compressed(curve, cur)] = (d, cur)
    return mapping
