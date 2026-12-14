"""Ed25519 twisted Edwards helpers for 1-byte public-key patching."""

from __future__ import annotations

from typing import Optional

P = (1 << 255) - 19
D = (-121665 * pow(121666, -1, P)) % P
L = (1 << 252) + 27742317777372353535851937790883648493
BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
B = (BX, BY)


def ed_add(P1, P2):
    x1, y1 = P1
    x2, y2 = P2
    x1x2 = (x1 * x2) % P
    y1y2 = (y1 * y2) % P
    dxxyy = (D * x1x2 * y1y2) % P
    x3 = ((x1 * y2 + y1 * x2) % P) * pow((1 + dxxyy) % P, -1, P) % P
    y3 = ((y1y2 + x1x2) % P) * pow((1 - dxxyy) % P, -1, P) % P
    return (x3, y3)


def ed_mul(k: int, point):
    k %= L
    result = (0, 1)
    addend = point
    while k:
        if k & 1:
            result = ed_add(result, addend)
        addend = ed_add(addend, addend)
        k >>= 1
    return result


def encode_point(point) -> bytes:
    x, y = point
    data = bytearray(y.to_bytes(32, "little"))
    data[31] |= (x & 1) << 7
    return bytes(data)


def mod_sqrt_ed(a: int) -> Optional[int]:
    a %= P
    if a == 0:
        return 0
    if pow(a, (P - 1) // 2, P) != 1:
        return None
    x = pow(a, (P + 3) // 8, P)
    if (x * x) % P != a:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    return x if (x * x) % P == a else None


def parse_point(data: bytes):
    if len(data) != 32:
        return None
    raw = bytearray(data)
    sign = (raw[31] >> 7) & 1
    raw[31] &= 0x7F
    y = int.from_bytes(bytes(raw), "little")
    if y >= P:
        return None
    y2 = (y * y) % P
    x2 = ((y2 - 1) % P) * pow((D * y2 + 1) % P, -1, P) % P
    x = mod_sqrt_ed(x2)
    if x is None:
        return None
    if (x & 1) != sign:
        x = P - x
    return (x, y)


def on_curve(point) -> bool:
    x, y = point
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def build_small_multiples_map(max_bits: int):
    total = 1 << max(1, max_bits)
    mapping = {}
    cur = (0, 1)
    for d in range(1, total):
        cur = ed_add(cur, B)
        mapping[encode_point(cur)] = (d, cur)
    return mapping
