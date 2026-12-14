"""Pure-Python fallback with the same public API as patchcrypto.gmp.

Used only when no native GMP library can be loaded (for example on a machine
without libgmp installed).  All values are Python ints; Miller-Rabin replaces
GMP's probab_prime_p.  This is substantially slower than native GMP but keeps
the CLI functional everywhere.
"""

from __future__ import annotations

import math
from typing import Optional

from .errors import GmpLoadError  # re-exported for facade compatibility

GMP_DLL_PATH = "python-fallback"

_SMALL_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149,
    151, 157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229,
    233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313,
    317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409,
    419, 421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499,
    503, 509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587, 593, 599, 601,
    607, 613, 617, 619, 631, 641, 643, 647, 653, 659, 661, 673, 677, 683, 691,
    701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809,
    811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907,
    911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
]


def normalize_hex(text: str) -> str:
    if text is None:
        raise ValueError("empty hex string")
    out: list[str] = []
    s = text.strip()
    i = 0
    while i < len(s):
        c = s[i]
        if c.isspace() or c in "_:-,;":
            i += 1
            continue
        if c == "0" and i + 1 < len(s) and s[i + 1] in "xX":
            i += 2
            continue
        if c in "0123456789abcdefABCDEF":
            out.append(c)
            i += 1
            continue
        raise ValueError(f"invalid hex character: {c!r}")
    if not out:
        raise ValueError("empty hex string")
    return "".join(out)


def parse_hex_to_bytes(text: str, allow_odd: bool = True) -> bytes:
    h = normalize_hex(text)
    if len(h) % 2:
        if not allow_odd:
            raise ValueError("hex string must have even length")
        h = "0" + h
    return bytes.fromhex(h)


def bytes_to_hex(data: bytes, upper: bool = True) -> str:
    s = data.hex()
    return s.upper() if upper else s


def gmp_info() -> dict:
    return {"dll": "python-fallback (pure Python int + Miller-Rabin)"}


def _trunc_div(a: int, b: int) -> tuple[int, int]:
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        q = -q
    r = a - q * b
    return q, r


class Mpz:
    __slots__ = ("_v", "_closed")

    def __init__(self, value=None):
        self._v = 0
        self._closed = False
        if value is not None:
            self.set(value)

    def __del__(self):
        self._closed = True

    def close(self) -> None:
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def copy(self) -> "Mpz":
        return Mpz(self._v)

    def set(self, value, base: int = 16) -> "Mpz":
        if isinstance(value, Mpz):
            self._v = value._v
        elif isinstance(value, int):
            self._v = int(value)
        elif isinstance(value, str):
            if base == 16:
                h = normalize_hex(value)
                self._v = int(h, 16)
            else:
                self._v = int(value.strip(), base)
        else:
            raise TypeError("unsupported Mpz value type")
        return self

    @classmethod
    def from_int(cls, value: int) -> "Mpz":
        return cls(int(value))

    @classmethod
    def from_hex(cls, text: str) -> "Mpz":
        return cls().set(text)

    @classmethod
    def from_bytes_be(cls, data: bytes) -> "Mpz":
        return cls(int.from_bytes(data, "big") if data else 0)

    @classmethod
    def from_bytes_le(cls, data: bytes) -> "Mpz":
        return cls(int.from_bytes(data, "little") if data else 0)

    def set_ui(self, value: int) -> "Mpz":
        self._v = int(value)
        return self

    def to_int(self) -> int:
        return self._v

    def get_str(self, base: int = 16, upper: bool = False) -> str:
        if self._v == 0:
            return "0"
        neg = self._v < 0
        v = -self._v if neg else self._v
        if base == 10:
            s = str(v)
        elif base == 16:
            s = format(v, "X" if upper else "x")
        elif base == 2:
            s = format(v, "b")
        elif base == 8:
            s = format(v, "o")
        else:
            digits = "0123456789abcdefghijklmnopqrstuvwxyz"
            chars = []
            while v:
                v, r = divmod(v, base)
                chars.append(digits[r])
            s = "".join(reversed(chars))
        return ("-" + s) if neg else s

    def to_bytes_be(self) -> bytes:
        if self._v == 0:
            return b"\x00"
        sign = -1 if self._v < 0 else 1
        v = abs(self._v)
        n = (v.bit_length() + 7) // 8
        return v.to_bytes(n, "big") if sign > 0 else b"\x00" + v.to_bytes(n, "big")

    def to_bytes_le(self) -> bytes:
        return self.to_bytes_be()[::-1] if self._v >= 0 else self.to_bytes_be()[1:][::-1]

    def bit_length(self) -> int:
        return abs(self._v).bit_length()

    def is_zero(self) -> bool:
        return self._v == 0

    def is_negative(self) -> bool:
        return self._v < 0

    def fits_ulong(self) -> bool:
        return 0 <= self._v <= (1 << 64) - 1

    def get_ui(self) -> int:
        return self._v & ((1 << 64) - 1)

    def cmp(self, other: "Mpz") -> int:
        a, b = self._v, other._v
        return (a > b) - (a < b)

    def cmp_ui(self, v: int) -> int:
        a, b = self._v, int(v)
        return (a > b) - (a < b)

    def __eq__(self, other) -> bool:
        if isinstance(other, Mpz):
            return self._v == other._v
        if isinstance(other, int):
            return self._v == other
        return NotImplemented

    def __lt__(self, other) -> bool:
        if isinstance(other, Mpz):
            return self._v < other._v
        return self._v < int(other)

    def __repr__(self) -> str:
        return f"Mpz(0x{self.get_str(16)})"

    def add_ui(self, value: int) -> "Mpz":
        return Mpz(self._v + int(value))

    def sub_ui(self, value: int) -> "Mpz":
        return Mpz(self._v - int(value))

    def add(self, other: "Mpz") -> "Mpz":
        return Mpz(self._v + other._v)

    def sub(self, other: "Mpz") -> "Mpz":
        return Mpz(self._v - other._v)

    def mul(self, other: "Mpz") -> "Mpz":
        return Mpz(self._v * other._v)

    def mul_ui(self, value: int) -> "Mpz":
        return Mpz(self._v * int(value))

    def mod(self, modulus: "Mpz") -> "Mpz":
        m = modulus._v
        r = self._v % m
        if m > 0 and r < 0:
            r += m
        return Mpz(r)

    def neg(self) -> "Mpz":
        return Mpz(-self._v)

    def divisible_ui(self, value: int) -> bool:
        return value != 0 and self._v % int(value) == 0

    def divexact_ui(self, value: int) -> "Mpz":
        return Mpz(self._v // int(value))

    def tdiv_q_ui(self, value: int) -> tuple["Mpz", int]:
        q, r = _trunc_div(self._v, int(value))
        return Mpz(q), r

    def tdiv_qr(self, divisor: "Mpz") -> tuple["Mpz", "Mpz"]:
        q, r = _trunc_div(self._v, divisor._v)
        return Mpz(q), Mpz(r)

    def divexact(self, divisor: "Mpz") -> "Mpz":
        return Mpz(self._v // divisor._v)


def powm(base: Mpz, exp: Mpz, mod: Mpz) -> Mpz:
    return Mpz(pow(base._v, exp._v, mod._v))


def powm_ui(base: Mpz, exp: int, mod: Mpz) -> Mpz:
    return Mpz(pow(base._v, int(exp), mod._v))


def invert(a: Mpz, modulus: Mpz) -> Optional[Mpz]:
    try:
        return Mpz(pow(a._v, -1, modulus._v))
    except ValueError:
        return None


def gcd(a: Mpz, b: Mpz) -> Mpz:
    return Mpz(math.gcd(a._v, b._v))


def _is_probable_prime_int(n: int, reps: int) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while (d & 1) == 0:
        s += 1
        d >>= 1
    # deterministic set for 64-bit; fixed small primes + reproducible extras
    bases = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53]
    if n < (1 << 64):
        bases = [2, 325, 9375, 28178, 450775, 9780504, 1795265022]
    else:
        # deterministic pseudo-random bases derived from n
        state = (n ^ (n >> 64) ^ 0x9E3779B97F4A7C15) & ((1 << 64) - 1)
        rounds = max(int(reps), len(bases))

        def next_u64() -> int:
            nonlocal state
            state = (state + 0x9E3779B97F4A7C15) & ((1 << 64) - 1)
            z = state
            z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & ((1 << 64) - 1)
            z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & ((1 << 64) - 1)
            return z ^ (z >> 31)

        extra = []
        while len(bases) + len(extra) < rounds:
            extra.append(2 + next_u64() % (n - 3))
        bases = bases + extra
    for a in bases:
        a %= n
        if a in (0, 1):
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def probab_prime_p(n: Mpz, reps: int = 25) -> int:
    return 1 if _is_probable_prime_int(n._v, reps) else 0


def is_probable_prime(n: Mpz, reps: int = 25) -> bool:
    return probab_prime_p(n, reps) > 0
