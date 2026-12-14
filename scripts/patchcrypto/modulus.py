"""Generic byte-replacement search engine for modulus-trapdoor algorithms.

The engine knows nothing about RSA specifically.  An algorithm module provides
a ModulusScheme with two hooks:
  * evaluate_prime(n_mpz, ctx)                 -> material dict | None
  * evaluate_factors(n_mpz, n_int, outcome, ctx) -> material dict | None
The engine handles candidate byte generation, primality/factorization, parallel
evaluation, position/index semantics and result ordering.
"""

from __future__ import annotations

import math
import os
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

from .constants import DEFAULT_PRIME_LIMIT
from .gmp import Mpz, probab_prime_p
from .numeric import (
    Deadline,
    FactorOutcome,
    factor_int_full,
    parse_mpz_positive,
    primes_up_to,
)


@dataclass
class ByteChange:
    position: int
    old_byte: int
    new_byte: int

    def to_dict(self) -> dict[str, int]:
        return {
            "position": self.position,
            "oldByte": self.old_byte,
            "newByte": self.new_byte,
        }


@dataclass
class ModulusResult:
    changes: list[ByteChange]
    new_modulus_hex: str
    new_modulus_bits: int
    method: str
    is_prime_modulus: bool
    verified: bool
    candidate_order: int
    data: dict[str, Any] = field(default_factory=dict)

    def to_generic_dict(self, upper_hex: bool = False) -> dict[str, Any]:
        def conv(v: Any) -> Any:
            if isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]+", v):
                return v.upper() if upper_hex else v.lower()
            if isinstance(v, list):
                return [conv(x) for x in v]
            if isinstance(v, dict):
                return {k: conv(x) for k, x in v.items()}
            return v

        out: dict[str, Any] = {
            "changes": [
                {
                    "position": c.position,
                    "oldByte": f"{c.old_byte & 0xFF:02X}",
                    "newByte": f"{c.new_byte & 0xFF:02X}",
                }
                for c in self.changes
            ],
            "newModulusHex": (
                self.new_modulus_hex.upper() if upper_hex else self.new_modulus_hex.lower()
            ),
            "newModulusBits": self.new_modulus_bits,
            "method": self.method,
            "isPrimeModulus": self.is_prime_modulus,
            "verified": self.verified,
            "candidateOrder": self.candidate_order,
            "data": conv(self.data),
        }
        return out


@dataclass
class ModulusSearchOptions:
    modulus_hex: str
    start_position: int = 0
    position_mode: str = "msb"
    strategy: str = "nibble"
    custom_candidates: list[int] = field(default_factory=list)
    near_limit: int = 16
    shuffle_seed: int = 0
    output_all_for_byte: bool = True
    auto_next_byte: bool = True
    scan_all_positions: bool = False
    end_position: Optional[int] = None
    second_position: Optional[int] = None
    factor_mode: str = "small"
    prime_limit: int = DEFAULT_PRIME_LIMIT
    prime_list: Optional[Sequence[int]] = None
    prime_order: str = "desc"
    mr_rounds: int = 25
    threads: int = 0
    factor_timeout_ms: float = 3000.0
    max_results: int = 0
    cancel_event: Optional[threading.Event] = None


@dataclass
class ModulusSearchSummary:
    ok: bool
    modulus_hex: str = ""
    modulus_bytes: int = 0
    modulus_bits: int = 0
    position_mode: str = "msb"
    start_position: int = 0
    second_position: Optional[int] = None
    strategy: str = "nibble"
    factor_mode: str = "small"
    prime_limit: int = DEFAULT_PRIME_LIMIT
    prime_range_text: str = "2~65521"
    prime_count: int = 0
    prime_order: str = "desc"
    mr_rounds: int = 25
    threads: int = 0
    output_all_for_byte: bool = True
    auto_next_byte: bool = True
    scan_all_positions: bool = False
    results: list[ModulusResult] = field(default_factory=list)
    stopped: bool = False
    elapsed_ms: float = 0.0
    error: Optional[str] = None


class ModulusScheme:
    """Algorithm hook interface; subclasses are stateless per evaluation."""

    name = "modulus"

    def evaluate_prime(self, n_mpz: Mpz, ctx: Any) -> Optional[dict[str, Any]]:
        raise NotImplementedError

    def evaluate_factors(
        self,
        n_mpz: Mpz,
        n_int: int,
        outcome: FactorOutcome,
        ctx: Any,
    ) -> Optional[dict[str, Any]]:
        raise NotImplementedError

    def accept_factor_outcome(
        self, outcome: FactorOutcome, factor_mode: str, ctx: Any
    ) -> bool:
        return True


def parse_byte_list(text: str) -> list[int]:
    values: list[int] = []
    for token in re.split(r"[\s,;]+", (text or "").strip()):
        if not token:
            continue
        t = token.strip()
        low = t.lower()
        if low.startswith("d") and low[1:].isdigit():
            v = int(low[1:], 10)
        else:
            if low.startswith("0x"):
                t = t[2:]
            try:
                v = int(t, 16)
            except ValueError:
                raise ValueError(f"invalid custom candidate byte: {token!r}")
        if not 0 <= v <= 255:
            raise ValueError(f"custom candidate byte out of range: {token!r}")
        values.append(v)
    return values


def build_candidates(original: int, opt: ModulusSearchOptions) -> list[int]:
    strategy = opt.strategy
    if strategy == "full":
        return [i for i in range(256) if i != original]
    if strategy == "nibble":
        high = original & 0xF0
        low = original & 0x0F
        out: list[int] = []
        for h in range(0, 0x100, 0x10):
            if h != high:
                out.append(h | low)
        for l in range(16):
            if l != low:
                out.append(high | l)
        return out
    if strategy == "bit":
        return [original ^ (1 << b) for b in range(8)]
    if strategy == "near":
        vals = [i for i in range(256) if i != original]
        vals.sort(key=lambda c: (abs(c - original), c))
        lim = opt.near_limit
        if lim is None or lim <= 0 or lim >= len(vals):
            return vals
        return vals[:lim]
    if strategy == "shuffle":
        vals = [i for i in range(256) if i != original]
        random.Random(opt.shuffle_seed).shuffle(vals)
        return vals
    if strategy == "custom":
        seen: set[int] = set()
        out = []
        for v in opt.custom_candidates:
            if v == original or v in seen:
                continue
            seen.add(v)
            out.append(v)
        return out
    raise ValueError(f"unknown candidate strategy: {strategy}")


def _make_result(
    new_n: Mpz,
    changes: list[ByteChange],
    order: int,
    material: dict[str, Any],
) -> ModulusResult:
    mat = dict(material)
    method = str(mat.pop("method", "unknown"))
    is_prime = bool(mat.pop("is_prime_modulus", False))
    verified = bool(mat.pop("verified", True))
    return ModulusResult(
        changes=changes,
        new_modulus_hex=new_n.get_str(16).lower(),
        new_modulus_bits=new_n.bit_length(),
        method=method,
        is_prime_modulus=is_prime,
        verified=verified,
        candidate_order=order,
        data=mat,
    )


def _evaluate_modulus_candidate(
    new_n: Mpz,
    changes: list[ByteChange],
    order: int,
    scheme: ModulusScheme,
    ctx: Any,
    prime_list: Sequence[int],
    reps: int,
    factor_mode: str,
    factor_timeout_ms: float,
) -> Optional[ModulusResult]:
    rc = probab_prime_p(new_n, reps)
    if rc > 0:
        mat = scheme.evaluate_prime(new_n, ctx)
        if mat is None:
            return None
        mat.setdefault("method", "prime")
        mat.setdefault("is_prime_modulus", True)
        mat.setdefault("verified", True)
        return _make_result(new_n, changes, order, mat)
    if factor_mode == "none":
        return None
    n_int = new_n.to_int()
    outcome = factor_int_full(
        n_int,
        factor_mode,
        prime_list,
        reps,
        factor_timeout_ms,
        known_composite=True,
    )
    if not outcome.complete or not outcome.is_consistent():
        return None
    if not scheme.accept_factor_outcome(outcome, factor_mode, ctx):
        return None
    mat = scheme.evaluate_factors(new_n, n_int, outcome, ctx)
    if mat is None:
        return None
    mat.setdefault("method", outcome.method)
    mat.setdefault("is_prime_modulus", False)
    mat.setdefault("verified", True)
    return _make_result(new_n, changes, order, mat)


def evaluate_single_position(
    base_bytes: bytes,
    pos: int,
    cands: list[int],
    scheme: ModulusScheme,
    ctx: Any,
    prime_list: Sequence[int],
    reps: int,
    factor_mode: str,
    factor_timeout_ms: float,
    output_all: bool,
    threads: int,
    pool: Optional[ThreadPoolExecutor],
    cancel_event: Optional[threading.Event] = None,
) -> list[ModulusResult]:
    old_byte = base_bytes[pos]
    results: list[ModulusResult] = []
    total = len(cands)
    if total == 0:
        return results

    def cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    def eval_one(cand: int, order: int) -> Optional[ModulusResult]:
        arr = bytearray(base_bytes)
        arr[pos] = cand
        new_n = Mpz.from_bytes_be(bytes(arr))
        changes = [ByteChange(pos, old_byte, cand)]
        return _evaluate_modulus_candidate(
            new_n,
            changes,
            order,
            scheme,
            ctx,
            prime_list,
            reps,
            factor_mode,
            factor_timeout_ms,
        )

    if output_all:
        if threads <= 1 or pool is None:
            for order, cand in enumerate(cands):
                if cancelled():
                    break
                res = eval_one(cand, order)
                if res is not None:
                    results.append(res)
        else:
            futures = []
            for order, cand in enumerate(cands):
                futures.append(pool.submit(eval_one, cand, order))
            collected: list[ModulusResult] = []
            for fut in futures:
                res = fut.result()
                if res is not None:
                    collected.append(res)
                if cancelled():
                    break
            collected.sort(key=lambda r: r.candidate_order)
            results = collected
        return results

    batch_size = max(1, min(threads if threads > 0 else 1, total))
    idx = 0
    while idx < total:
        if cancelled():
            break
        batch = cands[idx : idx + batch_size]
        if threads <= 1 or pool is None or len(batch) == 1:
            found = False
            for j, cand in enumerate(batch):
                res = eval_one(cand, idx + j)
                if res is not None:
                    results.append(res)
                    found = True
                    break
            if found:
                break
        else:
            futures = [
                pool.submit(eval_one, cand, idx + j)
                for j, cand in enumerate(batch)
            ]
            got: list[ModulusResult] = []
            for fut in futures:
                res = fut.result()
                if res is not None:
                    got.append(res)
            if got:
                got.sort(key=lambda r: r.candidate_order)
                results.append(got[0])
                break
        idx += len(batch)
    return results


def evaluate_two_positions(
    base_bytes: bytes,
    p1: int,
    p2: int,
    cands1: list[int],
    cands2: list[int],
    scheme: ModulusScheme,
    ctx: Any,
    prime_list: Sequence[int],
    reps: int,
    factor_mode: str,
    factor_timeout_ms: float,
    output_all: bool,
    threads: int,
    pool: Optional[ThreadPoolExecutor],
    cancel_event: Optional[threading.Event] = None,
) -> list[ModulusResult]:
    old1 = base_bytes[p1]
    old2 = base_bytes[p2]
    results: list[ModulusResult] = []
    n1 = len(cands1)
    n2 = len(cands2)
    if n1 == 0 or n2 == 0:
        return results

    def cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    def eval_pair(c1: int, c2: int, order: int) -> Optional[ModulusResult]:
        arr = bytearray(base_bytes)
        arr[p1] = c1
        arr[p2] = c2
        new_n = Mpz.from_bytes_be(bytes(arr))
        changes = [ByteChange(p1, old1, c1), ByteChange(p2, old2, c2)]
        return _evaluate_modulus_candidate(
            new_n,
            changes,
            order,
            scheme,
            ctx,
            prime_list,
            reps,
            factor_mode,
            factor_timeout_ms,
        )

    total = n1 * n2
    if output_all:
        chunk = max((threads if threads > 0 else 1) * 4, 32)
        tasks: list[tuple[int, int, int]] = []
        order = 0
        for c1 in cands1:
            for c2 in cands2:
                tasks.append((order, c1, c2))
                order += 1
                if len(tasks) >= chunk:
                    results.extend(
                        _run_double_chunk(
                            eval_pair, tasks, threads, pool, all_results=True
                        )
                    )
                    tasks = []
                    if cancelled():
                        break
            if cancelled():
                break
        if tasks:
            results.extend(
                _run_double_chunk(eval_pair, tasks, threads, pool, all_results=True)
            )
        results.sort(key=lambda r: r.candidate_order)
        return results

    chunk = max(1, threads if threads > 0 else 1)
    tasks = []
    order = 0
    for c1 in cands1:
        for c2 in cands2:
            tasks.append((order, c1, c2))
            order += 1
            if len(tasks) >= chunk:
                got = _run_double_chunk(
                    eval_pair, tasks, threads, pool, all_results=False
                )
                if got:
                    got.sort(key=lambda r: r.candidate_order)
                    results.append(got[0])
                    return results
                tasks = []
                if cancelled():
                    return results
        if cancelled():
            break
    if tasks:
        got = _run_double_chunk(
            eval_pair, tasks, threads, pool, all_results=False
        )
        if got:
            got.sort(key=lambda r: r.candidate_order)
            results.append(got[0])
    return results


def _run_double_chunk(
    eval_pair: Any,
    tasks: list[tuple[int, int, int]],
    threads: int,
    pool: Optional[ThreadPoolExecutor],
    all_results: bool,
) -> list[ModulusResult]:
    out: list[ModulusResult] = []
    if threads <= 1 or pool is None or len(tasks) == 1:
        for order, c1, c2 in tasks:
            res = eval_pair(c1, c2, order)
            if res is not None:
                out.append(res)
                if not all_results:
                    break
        return out
    futures = []
    for order, c1, c2 in tasks:
        futures.append(pool.submit(eval_pair, c1, c2, order))
    for fut in futures:
        res = fut.result()
        if res is not None:
            out.append(res)
    if not all_results and out:
        out.sort(key=lambda r: r.candidate_order)
        return [out[0]]
    return out


def run_modulus_search(
    opt: ModulusSearchOptions,
    scheme: ModulusScheme,
    ctx: Any,
) -> ModulusSearchSummary:
    start_time = time.perf_counter()
    n_mpz = parse_mpz_positive(opt.modulus_hex, "N")
    n_bytes_data = n_mpz.to_bytes_be()
    n_len = len(n_bytes_data)
    n_bits = n_mpz.bit_length()

    if opt.factor_mode not in (
        "none",
        "small",
        "pollard",
        "pollard-p1",
        "fermat",
        "auto",
    ):
        raise ValueError(f"unknown factor mode: {opt.factor_mode}")
    if opt.strategy not in (
        "full",
        "nibble",
        "bit",
        "near",
        "shuffle",
        "custom",
    ):
        raise ValueError(f"unknown strategy: {opt.strategy}")
    if opt.strategy == "custom" and not opt.custom_candidates:
        raise ValueError("custom strategy requires non-empty custom candidates")
    if opt.position_mode not in ("msb", "lsb"):
        raise ValueError("position_mode must be msb or lsb")
    if opt.mr_rounds < 1:
        opt.mr_rounds = 25
    if opt.threads is None or opt.threads <= 0:
        opt.threads = max(1, os.cpu_count() or 1)
    if opt.threads < 1:
        opt.threads = 1

    prime_list: list[int] = []
    prime_range_text = "1"
    prime_count = 0
    if opt.factor_mode != "none":
        if opt.prime_list is not None:
            prime_list = opt.prime_list
        else:
            prime_list = primes_up_to(opt.prime_limit, order=opt.prime_order)
        prime_range_text = f"2~{opt.prime_limit}"
        prime_count = len(prime_list)

    if opt.start_position < 0:
        raise ValueError("replace position must be >= 0")

    def to_msb(user_pos: int) -> int:
        if opt.position_mode == "msb":
            return user_pos
        return n_len - 1 - user_pos

    start_msb = to_msb(opt.start_position)
    if start_msb < 0 or start_msb >= n_len:
        raise ValueError(
            f"N 的字节长度为 {n_len}，替换位置应该在 0 和 {n_len - 1} 之间！"
        )

    second_msb: Optional[int] = None
    if opt.second_position is not None:
        second_msb = to_msb(opt.second_position)
        if second_msb < 0 or second_msb >= n_len:
            raise ValueError(
                f"N 的字节长度为 {n_len}，第二替换位置应该在 0 和 {n_len - 1} 之间！"
            )
        if second_msb == start_msb:
            raise ValueError("two replacement positions must be different")

    end_msb: Optional[int] = None
    if opt.end_position is not None:
        end_msb = to_msb(opt.end_position)
        if end_msb < 0 or end_msb >= n_len:
            raise ValueError(
                f"N 的字节长度为 {n_len}，结束位置应该在 0 和 {n_len - 1} 之间！"
            )
        if end_msb < start_msb:
            raise ValueError(
                "end position must be >= start position (in chosen index mode)"
            )
    elif opt.scan_all_positions:
        end_msb = n_len - 1

    summary = ModulusSearchSummary(
        ok=True,
        modulus_hex=n_mpz.get_str(16).lower(),
        modulus_bytes=n_len,
        modulus_bits=n_bits,
        position_mode=opt.position_mode,
        start_position=opt.start_position,
        second_position=opt.second_position,
        strategy=opt.strategy,
        factor_mode=opt.factor_mode,
        prime_limit=opt.prime_limit,
        prime_range_text=prime_range_text,
        prime_count=prime_count,
        prime_order=opt.prime_order,
        mr_rounds=opt.mr_rounds,
        threads=opt.threads,
        output_all_for_byte=opt.output_all_for_byte,
        auto_next_byte=opt.auto_next_byte,
        scan_all_positions=opt.scan_all_positions,
    )

    pool: Optional[ThreadPoolExecutor] = None
    if opt.threads > 1:
        pool = ThreadPoolExecutor(max_workers=opt.threads)
    try:
        if second_msb is not None:
            cands1 = build_candidates(n_bytes_data[start_msb], opt)
            cands2 = build_candidates(n_bytes_data[second_msb], opt)
            summary.results = evaluate_two_positions(
                n_bytes_data,
                start_msb,
                second_msb,
                cands1,
                cands2,
                scheme,
                ctx,
                prime_list,
                opt.mr_rounds,
                opt.factor_mode,
                opt.factor_timeout_ms,
                opt.output_all_for_byte,
                opt.threads,
                pool,
                opt.cancel_event,
            )
            if opt.max_results > 0 and len(summary.results) > opt.max_results:
                summary.results = summary.results[: opt.max_results]
        else:
            pos = start_msb
            while True:
                if opt.cancel_event is not None and opt.cancel_event.is_set():
                    summary.stopped = True
                    break
                cands = build_candidates(n_bytes_data[pos], opt)
                pos_results = evaluate_single_position(
                    n_bytes_data,
                    pos,
                    cands,
                    scheme,
                    ctx,
                    prime_list,
                    opt.mr_rounds,
                    opt.factor_mode,
                    opt.factor_timeout_ms,
                    opt.output_all_for_byte,
                    opt.threads,
                    pool,
                    opt.cancel_event,
                )
                if pos_results:
                    summary.results.extend(pos_results)
                    if opt.max_results > 0 and len(summary.results) >= opt.max_results:
                        summary.results = summary.results[: opt.max_results]
                        break
                found = bool(pos_results)
                if opt.scan_all_positions:
                    if end_msb is not None and pos >= end_msb:
                        break
                    if pos >= n_len - 1:
                        break
                    pos += 1
                    continue
                if found:
                    break
                if not opt.auto_next_byte:
                    break
                if end_msb is not None and pos >= end_msb:
                    break
                if pos >= n_len - 1:
                    break
                pos += 1
    except KeyboardInterrupt:
        summary.stopped = True
    finally:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)

    summary.elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    return summary


def solve_single_modulus(
    n_mpz: Mpz,
    scheme: ModulusScheme,
    ctx: Any,
    factor_mode: str = "small",
    prime_limit: int = DEFAULT_PRIME_LIMIT,
    prime_list: Optional[Sequence[int]] = None,
    reps: int = 25,
    factor_timeout_ms: float = 3000.0,
    prime_order: str = "desc",
) -> Optional[ModulusResult]:
    if factor_mode not in (
        "none",
        "small",
        "pollard",
        "pollard-p1",
        "fermat",
        "auto",
    ):
        raise ValueError(f"unknown factor mode: {factor_mode}")
    primes: Sequence[int] = []
    if factor_mode != "none":
        primes = prime_list if prime_list is not None else primes_up_to(prime_limit, order=prime_order)
    rc = probab_prime_p(n_mpz, reps)
    if rc > 0:
        mat = scheme.evaluate_prime(n_mpz, ctx)
        if mat is None:
            return None
        mat.setdefault("method", "prime")
        mat.setdefault("is_prime_modulus", True)
        mat.setdefault("verified", True)
        return _make_result(n_mpz, [], 0, mat)
    if factor_mode == "none":
        return None
    outcome = factor_int_full(
        n_mpz.to_int(),
        factor_mode,
        primes,
        reps,
        factor_timeout_ms,
        known_composite=True,
    )
    if not outcome.complete or not outcome.is_consistent():
        return None
    if not scheme.accept_factor_outcome(outcome, factor_mode, ctx):
        return None
    mat = scheme.evaluate_factors(n_mpz, n_mpz.to_int(), outcome, ctx)
    if mat is None:
        return None
    mat.setdefault("method", outcome.method)
    mat.setdefault("is_prime_modulus", False)
    mat.setdefault("verified", True)
    return _make_result(n_mpz, [], 0, mat)
