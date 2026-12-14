"""Finite-field smooth-order DLP one-byte patch support (ElGamal / Diffie-Hellman).

For a patched prime p' the trapdoor is the discrete log x = log_g(y mod p')
in the multiplicative group F_{p'}*.  A one-byte patch is only practical when
p' - 1 can be completely factored and its prime factors are small enough for
Pohlig-Hellman + BSGS.  The algorithm-specific modules (elgamal.py, dh.py)
just register different subcommand names around this shared implementation.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass
from typing import Any, Optional

from . import args as O
from .constants import DEFAULT_PRIME_LIMIT, TOOL_NAME, TOOL_VERSION
from .gmp import Mpz, normalize_hex
from .modulus import (
    ModulusResult,
    ModulusScheme,
    ModulusSearchOptions,
    ModulusSearchSummary,
    run_modulus_search,
    solve_single_modulus,
)
from .numeric import factor_int_full, parse_mpz_positive, primes_up_to
from .output import apply_patch_for_result, emit_error, write_json


@dataclass
class DlpContext:
    g_hex: str
    y_hex: str
    order_factor_mode: str = "small"
    order_primes: list[int] = None
    reps: int = 25
    order_timeout_ms: float = 3000.0
    max_factor_bits: int = 36
    max_bsgs_steps: int = 200000


def _bsgs(base: int, target: int, order: int, mod: int, max_steps: int) -> Optional[int]:
    """Baby-step giant-step in subgroup of prime order 'order' modulo prime mod."""
    if order <= 1:
        return 0 if target % mod == 1 else None
    m = math.isqrt(order)
    if m * m < order:
        m += 1
    if max_steps > 0 and m > max_steps:
        return None
    table: dict[int, int] = {}
    cur = 1
    for j in range(m):
        if cur not in table:
            table[cur] = j
        cur = (cur * base) % mod
    step = pow(pow(base, m, mod), -1, mod)
    cur = target % mod
    for i in range(m + 1):
        j = table.get(cur)
        if j is not None:
            x = i * m + j
            if x < order:
                return x
        cur = (cur * step) % mod
    return None


def _compute_dlog(
    p: int,
    g: int,
    y: int,
    factors_pm1: list[tuple[int, int]],
    max_factor_bits: int,
    max_bsgs_steps: int,
) -> Optional[dict[str, Any]]:
    if p <= 3 or not (1 < g < p) or not (0 < y < p):
        return None
    if factors_pm1 is None:
        return None
    order = p - 1
    factor_map: dict[int, int] = {}
    for q, e in factors_pm1:
        factor_map[q] = factor_map.get(q, 0) + e
    for q in sorted(factor_map):
        while order % q == 0 and pow(g, order // q, p) == 1:
            order //= q
    if pow(y, order, p) != 1:
        return None
    order_factors: list[tuple[int, int]] = []
    tmp = order
    for q in sorted(factor_map):
        e = 0
        while tmp % q == 0:
            tmp //= q
            e += 1
        if e:
            order_factors.append((q, e))
    if tmp != 1:
        return None
    for q, _ in order_factors:
        if max_factor_bits > 0 and q.bit_length() > max_factor_bits:
            return None
    x = 0
    modulus_m = 1
    for q, e in order_factors:
        qe = q ** e
        gamma = pow(g, order // q, p)
        xq = 0
        for k in range(e):
            gx = pow(g, xq, p)
            inv_gx = pow(gx, -1, p)
            hk = pow((y * inv_gx) % p, order // (q ** (k + 1)), p)
            dk = _bsgs(gamma, hk, q, p, max_bsgs_steps)
            if dk is None:
                return None
            xq += dk * (q ** k)
        if modulus_m == 1:
            x = xq
            modulus_m = qe
        else:
            inv_m = pow(modulus_m, -1, qe)
            t = ((xq - x) % qe) * inv_m % qe
            x += modulus_m * t
            modulus_m *= qe
    x %= order
    if pow(g, x, p) != y:
        return None
    return {
        "x": x,
        "order": order,
        "order_factors": order_factors,
    }


class DlpScheme(ModulusScheme):
    name = "dlp"

    def evaluate_prime(self, n_mpz: Mpz, ctx: DlpContext) -> Optional[dict[str, Any]]:
        p = n_mpz.to_int()
        if p <= 3:
            return None
        g_full = int(normalize_hex(ctx.g_hex), 16)
        y_full = int(normalize_hex(ctx.y_hex), 16)
        g = g_full % p
        y = y_full % p
        if g <= 1 or y == 0:
            return None
        if ctx.order_factor_mode == "none":
            return None
        primes = ctx.order_primes if ctx.order_primes is not None else primes_up_to(DEFAULT_PRIME_LIMIT)
        outcome = factor_int_full(
            p - 1,
            ctx.order_factor_mode,
            primes,
            ctx.reps,
            ctx.order_timeout_ms,
            known_composite=True,
        )
        if not outcome.complete or not outcome.is_consistent():
            return None
        dlog = _compute_dlog(
            p,
            g,
            y,
            outcome.factors,
            ctx.max_factor_bits,
            ctx.max_bsgs_steps,
        )
        if dlog is None:
            return None
        return {
            "method": "smooth-order",
            "is_prime_modulus": True,
            "verified": True,
            "xHex": format(dlog["x"], "x"),
            "orderHex": format(dlog["order"], "x"),
            "gHex": format(g, "x"),
            "yHex": format(y, "x"),
            "orderFactors": [
                (format(q, "x"), exp) for q, exp in dlog["order_factors"]
            ],
            "pMinus1Factors": [
                (format(q, "x"), exp) for q, exp in outcome.factors
            ],
        }

    def evaluate_factors(
        self, n_mpz: Mpz, n_int: int, outcome: Any, ctx: DlpContext
    ) -> Optional[dict[str, Any]]:
        # Field prime must itself be prime; composite p' is not accepted.
        return None


def _h(value: Optional[str], upper: bool) -> Optional[str]:
    if value is None:
        return None
    return value.upper() if upper else value.lower()


def _result_text(r: ModulusResult, upper: bool, include_changes: bool = True) -> str:
    out: list[str] = []
    if include_changes:
        for ch in r.changes:
            out.append(
                "替换位置 %d ：%02X --> %02X\r\n"
                % (ch.position, ch.old_byte & 0xFF, ch.new_byte & 0xFF)
            )
    data = r.data
    out.append("new p: " + _h(r.new_modulus_hex, upper) + "\r\n")
    out.append("g: " + _h(data.get("gHex"), upper) + "\r\n")
    out.append("y: " + _h(data.get("yHex"), upper) + "\r\n")
    out.append("private x: " + _h(data.get("xHex"), upper) + "\r\n")
    out.append("order: " + _h(data.get("orderHex"), upper) + "\r\n")
    facs = data.get("orderFactors") or []
    if facs:
        out.append(
            "order factors: "
            + ", ".join(
                (_h(q, upper) or "")
                + ("" if exp == 1 else f"^{exp}")
                for q, exp in facs
            )
            + "\r\n"
        )
    out.append("校验结果：成功！\r\n\r\n")
    return "".join(out)


def _result_dict(r: ModulusResult, upper: bool) -> dict[str, Any]:
    data = r.data
    return {
        "changes": [
            {
                "position": c.position,
                "oldByte": f"{c.old_byte & 0xFF:02X}",
                "newByte": f"{c.new_byte & 0xFF:02X}",
            }
            for c in r.changes
        ],
        "newPHex": _h(r.new_modulus_hex, upper),
        "newPBits": r.new_modulus_bits,
        "method": r.method,
        "isPrimeModulus": r.is_prime_modulus,
        "xHex": _h(data.get("xHex"), upper),
        "orderHex": _h(data.get("orderHex"), upper),
        "gHex": _h(data.get("gHex"), upper),
        "yHex": _h(data.get("yHex"), upper),
        "orderFactors": [
            {"primeHex": _h(q, upper) or "", "exponent": exp}
            for q, exp in data.get("orderFactors", [])
        ],
        "pMinus1Factors": [
            {"primeHex": _h(q, upper) or "", "exponent": exp}
            for q, exp in data.get("pMinus1Factors", [])
        ],
        "verified": r.verified,
        "candidateOrder": r.candidate_order,
    }


def _summary_text(s: ModulusSearchSummary, upper: bool) -> str:
    if not s.ok:
        return (s.error or "error") + "\r\n"
    parts: list[str] = []
    for res in s.results:
        parts.append(_result_text(res, upper, True))
    if s.stopped:
        parts.append("计算任务已停止。\r\n\r\n")
    if not s.results and not s.stopped:
        if s.second_position is not None:
            parts.append("未找到可双字节替换的 p。")
        else:
            parts.append("未找到可使群阶可解的一字节替换 p。")
    if s.results or s.stopped:
        seconds = int(s.elapsed_ms) // 1000
        millis = int(s.elapsed_ms) % 1000
        parts.append(
            "计算成功总数：%d \r\n总耗时：%d 秒 %d 毫秒\r\n线程数: %d\r\n"
            % (len(s.results), seconds, millis, s.threads)
        )
    return "".join(parts)


def _build_context(args: argparse.Namespace) -> DlpContext:
    primes = (
        primes_up_to(args.prime_limit, order=args.prime_order)
        if args.factor_mode != "none"
        else []
    )
    return DlpContext(
        g_hex=args.g,
        y_hex=args.y,
        order_factor_mode=args.factor_mode,
        order_primes=primes,
        reps=args.mr_rounds,
        order_timeout_ms=args.factor_timeout_ms,
        max_factor_bits=args.max_factor_bits,
        max_bsgs_steps=args.max_bsgs_steps,
    )


def cmd_search(args: argparse.Namespace, alg_name: str) -> int:
    try:
        opt = O.make_search_options(args, args.p)
        # Field prime p' itself must be prime; factor_mode controls p'-1/order.
        opt.factor_mode = "none"
        ctx = _build_context(args)
        summary = run_modulus_search(opt, DlpScheme(), ctx)
    except ValueError as exc:
        return emit_error(f"{alg_name} search", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": f"{alg_name} search",
        "ok": summary.ok,
        "error": summary.error,
        "elapsedMs": round(summary.elapsed_ms, 3),
        "stopped": summary.stopped,
        "options": {
            "pHex": _h(args.p, upper),
            "gHex": _h(args.g, upper),
            "yHex": _h(args.y, upper),
            "pBytes": summary.modulus_bytes,
            "pBits": summary.modulus_bits,
            "positionMode": summary.position_mode,
            "startPosition": summary.start_position,
            "secondPosition": summary.second_position,
            "strategy": summary.strategy,
            "orderFactorMode": args.factor_mode,
            "primeLimit": args.prime_limit,
            "primeOrder": args.prime_order,
            "maxFactorBits": args.max_factor_bits,
            "maxBsgsSteps": args.max_bsgs_steps,
            "mrRounds": args.mr_rounds,
            "threads": summary.threads,
            "outputAllForByte": summary.output_all_for_byte,
            "autoNextByte": summary.auto_next_byte,
            "scanAllPositions": summary.scan_all_positions,
        },
        "successCount": len(summary.results),
        "results": [_result_dict(r, upper) for r in summary.results],
    }
    exit_code = 0 if summary.results else 1
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        text = _summary_text(summary, upper)
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    try:
        if args.patch_file:
            if not summary.results:
                emit_event("patch_skipped", reason="no_results")
                return 1
            idx = args.patch_result_index
            if not 0 <= idx < len(summary.results):
                emit_event("patch_skipped", reason="result_index_out_of_range", resultIndex=idx)
                return 1
            outcome = apply_patch_for_result(
                args.patch_file,
                args.patch_out,
                summary.modulus_hex,
                summary.results[idx],
                storage_endian=args.patch_storage_endian,
                all_occurrences=bool(args.patch_all),
                force=bool(args.patch_force),
            )
            emit_event("patch_result", outcome=outcome.to_dict())
            if not outcome.ok:
                return 1
    except ValueError as exc:
        emit_event("error", stage="patch", message=str(exc))
        return 2
    return exit_code


def cmd_calc(args: argparse.Namespace, alg_name: str) -> int:
    try:
        p_mpz = parse_mpz_positive(args.p, "p")
        ctx = _build_context(args)
        res = solve_single_modulus(
            p_mpz,
            DlpScheme(),
            ctx,
            factor_mode="none",
            prime_limit=args.prime_limit,
            reps=args.mr_rounds,
            factor_timeout_ms=args.factor_timeout_ms,
        )
        if res is None:
            raise ValueError(
                "无法在该 p 下求出离散对数（p 非素数、p-1 无法完全分解或最大素因子超过限制）"
            )
    except ValueError as exc:
        return emit_error(f"{alg_name} calc", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": f"{alg_name} calc",
        "ok": True,
        "result": _result_dict(res, upper),
    }
    text = _result_text(res, upper, False)
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    return 0


def register_dlp_algorithm(subparsers: Any, name: str, help_text: str) -> None:
    p = subparsers.add_parser(name, help=help_text)
    act = p.add_subparsers(dest=f"{name}_action")

    sp = act.add_parser("search", help="search 1-byte p patch yielding smooth-order DLP private x")
    sp.add_argument("--p", "-P", required=True, help="prime modulus p hex")
    sp.add_argument("--g", "-g", required=True, help="generator g hex")
    sp.add_argument("--y", "-Y", required=True, help="public value y=g^x mod p hex")
    O.add_candidate_options(sp)
    O.add_factor_options(sp)
    sp.add_argument(
        "--max-factor-bits",
        "-K",
        type=int,
        default=36,
        help="maximum bit length allowed for a prime factor of ord(g) in DLP",
    )
    sp.add_argument(
        "--max-bsgs-steps",
        "-W",
        type=int,
        default=200000,
        help="BSGS table/walk limit per prime factor (0 = unlimited)",
    )
    O.add_output_options(sp)
    O.add_search_patch_options(sp)
    sp.set_defaults(func=lambda args, n=name: cmd_search(args, n))

    cp = act.add_parser("calc", help="compute private x for given p,g,y (smooth order DLP)")
    cp.add_argument("--p", "-P", required=True, help="prime modulus p hex")
    cp.add_argument("--g", "-g", required=True, help="generator g hex")
    cp.add_argument("--y", "-Y", required=True, help="public value y=g^x mod p hex")
    O.add_factor_options(cp, with_threads=False)
    cp.add_argument("--max-factor-bits", "-K", type=int, default=36)
    cp.add_argument("--max-bsgs-steps", "-W", type=int, default=200000)
    O.add_output_options(cp)
    cp.set_defaults(func=lambda args, n=name: cmd_calc(args, n))
