"""On-the-fly prime enumeration (segmented odd sieve), descending/ascending.

No large prebuilt archive is stored on disk.  For large limits a lazy segmented
sequence is generated on demand (segment arrays cached in memory only when a
segment is actually visited).  Default order for factor searches is descending:
primes near the selected upper bound are tested first.
"""

from __future__ import annotations

import math
from array import array
from typing import Iterator, Optional

DEFAULT_SEGMENT_ODD_SIZE = 1 << 26


def _small_primes_asc(limit: int) -> list[int]:
    if limit < 2:
        return []
    size = (limit // 2) + 1
    sieve = bytearray(b"\x01") * size
    sieve[0] = 0
    root = math.isqrt(limit)
    for p in range(3, root + 1, 2):
        if sieve[p // 2]:
            start = (p * p) // 2
            sieve[start::p] = b"\x00" * (((size - 1 - start) // p) + 1)
    primes = [2]
    primes.extend(2 * i + 1 for i in range(1, size) if sieve[i] and 2 * i + 1 <= limit)
    return primes


_PI_CACHE: dict[int, int] = {}


def prime_pi(n: int) -> int:
    """Exact pi(n) for moderately large n (Lucy DP over floor values)."""
    n = int(n)
    if n < 2:
        return 0
    cached = _PI_CACHE.get(n)
    if cached is not None:
        return cached
    r = math.isqrt(n)
    V = [n // i for i in range(1, r + 1)]
    V += list(range(V[-1] - 1, 0, -1))
    S = {v: v - 1 for v in V}
    for p in range(2, r + 1):
        if S[p] > S[p - 1]:
            sp = S[p - 1]
            p2 = p * p
            for v in V:
                if v < p2:
                    break
                S[v] -= S[v // p] - sp
    ans = int(S[n])
    if len(_PI_CACHE) < 32:
        _PI_CACHE[n] = ans
    return ans


def _segment_primes(
    k_start: int,
    k_end: int,
    base_primes: list[int],
    limit: int,
) -> array:
    """Odd primes in 2*k_start+1 .. 2*k_end+1 (inclusive), ascending array."""
    count = k_end - k_start + 1
    low = 2 * k_start + 1
    high = 2 * k_end + 1
    sieve = bytearray(b"\x01") * count
    root = math.isqrt(high)
    for p in base_primes:
        if p > root:
            break
        start = max(p * p, ((low + p - 1) // p) * p)
        if (start & 1) == 0:
            start += p
        if start > high:
            continue
        j0 = (start - low) // 2
        sieve[j0::p] = b"\x00" * (((count - 1 - j0) // p) + 1)
    typecode = "I" if limit <= 0xFFFFFFFF and array("I").itemsize == 4 else "Q"
    arr = array(typecode)
    try:
        import numpy as np

        idxs = np.nonzero(np.frombuffer(sieve, dtype=np.uint8))[0]
        if len(idxs):
            vals = idxs.astype(np.uint64) * np.uint64(2) + np.uint64(low)
            if typecode == "I":
                vals = vals.astype(np.uint32)
                arr.frombytes(vals.tobytes())
            else:
                arr.frombytes(vals.tobytes())
        return arr
    except Exception:
        pass
    append = arr.append
    base = count
    for i, flag in enumerate(sieve):
        if flag:
            append(low + 2 * i)
    return arr


class LazyPrimeSequence:
    def __init__(
        self,
        limit: int,
        descending: bool = True,
        segment_odd_size: int = DEFAULT_SEGMENT_ODD_SIZE,
    ):
        if limit < 2:
            raise ValueError("limit must be >= 2")
        self.limit = int(limit)
        self.descending = bool(descending)
        self.k_max = (self.limit - 1) // 2
        self.seg_size = max(1024, int(segment_odd_size))
        if self.limit >= 3:
            self.base_primes = [p for p in _small_primes_asc(math.isqrt(self.limit)) if p >= 3]
        else:
            self.base_primes = []
        self._ranges: list[tuple[int, int]] = []
        k = 1
        while k <= self.k_max:
            k_end = min(self.k_max, k + self.seg_size - 1)
            self._ranges.append((k, k_end))
            k = k_end + 1
        self._cache: dict[int, array] = {}
        self._len = prime_pi(self.limit)

    def __len__(self) -> int:
        return self._len

    def load_segment(self, idx: int) -> array:
        cached = self._cache.get(idx)
        if cached is not None:
            return cached
        k_start, k_end = self._ranges[idx]
        arr = _segment_primes(k_start, k_end, self.base_primes, self.limit)
        self._cache[idx] = arr
        return arr

    def __iter__(self) -> Iterator[int]:
        if self.limit < 2:
            return
        if not self.descending:
            yield 2
            for idx in range(len(self._ranges)):
                yield from self.load_segment(idx)
            return
        for idx in range(len(self._ranges) - 1, -1, -1):
            arr = self.load_segment(idx)
            for v in reversed(arr):
                yield int(v)
        yield 2

    def __getitem__(self, item):
        if isinstance(item, slice):
            return [self[i] for i in range(*item.indices(self._len))]
        idx = int(item)
        if idx < 0:
            idx += self._len
        if idx < 0 or idx >= self._len:
            raise IndexError(idx)
        if self.descending:
            if idx == self._len - 1:
                return 2
            idx = self._len - 2 - idx
            # fall through ascending index mapping for odd primes
            target = idx
            for seg_idx in range(len(self._ranges)):
                arr = self.load_segment(seg_idx)
                if target < len(arr):
                    return int(arr[target])
                target -= len(arr)
            raise IndexError(item)
        if idx == 0:
            return 2
        idx -= 1
        for seg_idx in range(len(self._ranges)):
            arr = self.load_segment(seg_idx)
            if idx < len(arr):
                return int(arr[idx])
            idx -= len(arr)
        raise IndexError(item)
