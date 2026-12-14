from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Iterable, Optional, Sequence

from .gmp import Mpz, invert, probab_prime_p, powm
from .primes_live import LazyPrimeSequence

# Prime sieve, primality cache, factorization algorithms (GMP + Python int)
# ============================================================================

_PRIME_CACHE: dict[tuple[int, str], object] = {}
LAZY_PRIME_THRESHOLD = 16_777_213
_PRIME_TEST_CACHE: dict[tuple[int, int], bool] = {}


def primes_up_to(limit: int, order: str = "asc"):
    limit = int(limit)
    if order not in ("asc", "desc"):
        raise ValueError("prime order must be asc or desc")
    if limit < 2:
        return []
    key = (limit, order)
    cached = _PRIME_CACHE.get(key)
    if cached is not None:
        return cached
    if limit > LAZY_PRIME_THRESHOLD:
        seq = LazyPrimeSequence(limit, descending=(order == "desc"))
        if len(_PRIME_CACHE) < 16:
            _PRIME_CACHE[key] = seq
        return seq
    # Odd-only sieve: index i represents number 2*i+1 (half memory, faster slices).
    size = (limit // 2) + 1
    sieve = bytearray(b"\x01") * size
    sieve[0] = 0
    root = math.isqrt(limit)
    for p in range(3, root + 1, 2):
        if sieve[p // 2]:
            start = (p * p) // 2
            count = ((size - 1 - start) // p) + 1
            sieve[start::p] = b"\x00" * count
    primes = [2]
    primes.extend(2 * i + 1 for i in range(1, size) if sieve[i] and 2 * i + 1 <= limit)
    if order == "desc":
        primes.reverse()
    if len(_PRIME_CACHE) < 16:
        _PRIME_CACHE[key] = primes
    return primes


def is_prime_int(value: int, reps: int = 25) -> bool:
    if value < 2:
        return False
    key = (value, reps)
    cached = _PRIME_TEST_CACHE.get(key)
    if cached is not None:
        return cached
    z = Mpz.from_int(value)
    result = probab_prime_p(z, reps) > 0
    if len(_PRIME_TEST_CACHE) < 100000:
        _PRIME_TEST_CACHE[key] = result
    return result


class Deadline:
    __slots__ = ("start", "timeout")

    def __init__(self, timeout_ms: Optional[float]):
        self.start = time.perf_counter()
        if timeout_ms is None or timeout_ms <= 0:
            self.timeout = None
        else:
            self.timeout = float(timeout_ms) / 1000.0

    def expired(self) -> bool:
        return self.timeout is not None and (time.perf_counter() - self.start) >= self.timeout

    def elapsed_ms(self) -> float:
        return (time.perf_counter() - self.start) * 1000.0


def trial_factor_int(
    n: int,
    primes: Sequence[int],
    reps: int = 25,
    assume_composite: bool = False,
) -> tuple[int, list[tuple[int, int]]]:
    """Divide n by the given primes; return (remaining, [(prime, exponent), ...])."""
    if n <= 1:
        return n, []
    factors: list[tuple[int, int]] = []
    rem = n
    for p in primes:
        if rem % p == 0:
            exp = 0
            while rem % p == 0:
                rem //= p
                exp += 1
            factors.append((p, exp))
            if rem == 1:
                break
            if is_prime_int(rem, reps):
                factors.append((rem, 1))
                rem = 1
                break
    if rem > 1:
        if assume_composite and not factors:
            return rem, factors
        if is_prime_int(rem, reps):
            factors.append((rem, 1))
            rem = 1
    return rem, factors


def pollard_rho_brent(n: int, max_iter: int, deadline: Deadline) -> Optional[int]:
    if n % 2 == 0:
        return 2
    if n % 3 == 0:
        return 3
    if n % 5 == 0:
        return 5
    for c in range(1, 25):
        if deadline.expired():
            return None
        y = 2
        r = 1
        g = 1
        x = 0
        ys = 0
        m = 128
        it = 0
        while g == 1 and it < max_iter:
            if deadline.expired():
                return None
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            q = 1
            while k < r and g == 1:
                ys = y
                lim = m if m < (r - k) else (r - k)
                for _ in range(lim):
                    y = (y * y + c) % n
                    diff = x - y
                    if diff < 0:
                        diff = -diff
                    q = (q * diff) % n
                    it += 1
                g = math.gcd(q, n)
                k += lim
                if it >= max_iter or ((it & 1023) == 0 and deadline.expired()):
                    break
            if it >= max_iter or deadline.expired():
                break
            r <<= 1
        if g == n:
            while it < max_iter:
                ys = (ys * ys + c) % n
                diff = x - ys
                if diff < 0:
                    diff = -diff
                g = math.gcd(diff, n)
                it += 1
                if g > 1 or deadline.expired():
                    break
        if 1 < g < n:
            return int(g)
        if deadline.expired():
            return None
    return None


_P1_EXP_CACHE: dict[int, int] = {}


def _pollard_p1_exponent(bound: int) -> int:
    cached = _P1_EXP_CACHE.get(bound)
    if cached is not None:
        return cached
    product = 1
    for p in primes_up_to(bound):
        pk = p
        while pk * p <= bound:
            pk *= p
        product *= pk
    if len(_P1_EXP_CACHE) < 8:
        _P1_EXP_CACHE[bound] = product
    return product


def pollard_p1(n: int, bound: int, deadline: Deadline) -> Optional[int]:
    if n % 2 == 0:
        return 2
    if n % 3 == 0:
        return 3
    bounds: list[int] = []
    b = int(bound)
    while b >= 2 and len(bounds) < 8:
        bounds.append(b)
        b //= 2
    if not bounds:
        bounds = [2]
    for stage_bound in bounds:
        exponent = _pollard_p1_exponent(stage_bound)
        for base in (2, 3, 5, 7, 11):
            if deadline.expired():
                return None
            try:
                x = pow(base, exponent, n)
            except (ValueError, OverflowError):
                continue
            g = math.gcd(x - 1, n)
            if 1 < g < n:
                return int(g)
            if g == 1:
                # This base found nothing at this bound; others may still differ.
                continue
    return None


def fermat_factor(n: int, max_iter: int, deadline: Deadline) -> Optional[int]:
    if n % 2 == 0:
        return 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for i in range(max_iter):
        if (i & 1023) == 0 and deadline.expired():
            return None
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            d = a - b
            if 1 < d < n:
                return int(d)
        a += 1
    return None


def _count_factors(primes: Iterable[int]) -> list[tuple[int, int]]:
    counts: dict[int, int] = {}
    for p in primes:
        counts[p] = counts.get(p, 0) + 1
    return sorted(counts.items())


@dataclass
class FactorOutcome:
    n_int: int
    factors: list[tuple[int, int]]
    complete: bool
    leftover: list[int]
    method: str
    elapsed_ms: float

    def is_consistent(self) -> bool:
        if not self.complete or not self.factors:
            return False
        product = 1
        for p, exp in self.factors:
            if p < 2 or exp < 1:
                return False
            product *= pow(p, exp)
        return product == self.n_int

    def phi_int(self) -> Optional[int]:
        if not self.complete:
            return None
        phi = 1
        for p, exp in self.factors:
            phi *= (p - 1) * pow(p, exp - 1)
        return phi

    def lambda_int(self) -> Optional[int]:
        if not self.complete:
            return None
        lam = 1
        for p, exp in self.factors:
            term = (p - 1) * pow(p, exp - 1)
            lam = lam // math.gcd(lam, term) * term
        return lam

    def to_dict(self) -> dict[str, Any]:
        return {
            "nHex": format(self.n_int, "X").lower(),
            "method": self.method,
            "complete": self.complete,
            "elapsedMs": round(self.elapsed_ms, 3),
            "factors": [
                {"primeHex": format(p, "X").lower(), "exponent": exp}
                for p, exp in self.factors
            ],
            "leftoverHex": [format(x, "X").lower() for x in self.leftover],
            "phiHex": (
                format(self.phi_int(), "X").lower() if self.phi_int() is not None else None
            ),
            "lambdaHex": (
                format(self.lambda_int(), "X").lower()
                if self.lambda_int() is not None
                else None
            ),
        }


def factor_int_full(
    n_int: int,
    method: str,
    primes: Sequence[int],
    reps: int = 25,
    timeout_ms: float = 5000.0,
    known_composite: bool = False,
) -> FactorOutcome:
    """Factor n using one of: small/trial, pollard, pollard-p1, fermat, auto."""
    start = time.perf_counter()
    deadline = Deadline(timeout_ms)
    found: list[int] = []
    leftover: list[int] = []
    methods_used: list[str] = []

    def add_factors(facs: list[tuple[int, int]]) -> None:
        for p, exp in facs:
            for _ in range(exp):
                found.append(p)

    def rec_method(x: int, use_method: str) -> None:
        if x <= 1:
            return
        if deadline.expired():
            leftover.append(x)
            return
        if is_prime_int(x, reps):
            found.append(x)
            return
        d: Optional[int] = None
        if use_method in ("pollard", "auto"):
            d = pollard_rho_brent(x, 200000, deadline)
            if d is not None:
                methods_used.append("pollard-rho")
        if d is None and use_method in ("pollard-p1", "auto"):
            d = pollard_p1(x, 20000, deadline)
            if d is not None:
                methods_used.append("pollard-p1")
        if d is None and use_method in ("fermat", "auto"):
            d = fermat_factor(x, 200000, deadline)
            if d is not None:
                methods_used.append("fermat")
        if d is None or d <= 1 or d >= x:
            leftover.append(x)
            return
        rec_method(d, use_method)
        rec_method(x // d, use_method)

    if n_int <= 1:
        return FactorOutcome(n_int, [], n_int == 1, [] if n_int == 1 else [n_int], method, 0.0)

    if method in ("small", "trial"):
        rem, facs = trial_factor_int(
            n_int, primes, reps, assume_composite=known_composite
        )
        add_factors(facs)
        if rem > 1:
            leftover.append(rem)
        used = "small-prime" if method == "small" else "trial-division"
    elif method == "auto":
        rem, facs = trial_factor_int(
            n_int, primes, reps, assume_composite=known_composite
        )
        add_factors(facs)
        methods_used.append("trial-division")
        if rem > 1:
            if is_prime_int(rem, reps):
                found.append(rem)
            else:
                rec_method(rem, "auto")
        used = "+".join(dict.fromkeys(methods_used)) or "auto"
    elif method in ("pollard", "pollard-p1", "fermat"):
        rec_method(n_int, method)
        used = methods_used[0] if methods_used else method
    else:
        raise ValueError(f"unknown factor method: {method}")

    factors = _count_factors(found)
    leftover_sorted = sorted(leftover)
    complete = len(leftover_sorted) == 0 and len(factors) > 0
    return FactorOutcome(
        n_int=n_int,
        factors=factors,
        complete=complete,
        leftover=leftover_sorted,
        method=used,
        elapsed_ms=(time.perf_counter() - start) * 1000.0,
    )




def parse_mpz_positive(text: str, name: str = "value") -> Mpz:
    try:
        z = Mpz.from_hex(text)
    except Exception as exc:
        raise ValueError(f"invalid {name}: {exc}")
    if z.is_zero() or z.is_negative():
        raise ValueError(f"{name} must be positive")
    return z
