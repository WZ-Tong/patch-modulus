"""Goldwasser-Micali algorithm module: 1-byte modulus patch to factorized private key.

GM public key is (N, x) where N=pq and x is a quadratic non-residue modulo both
primes (Jacobi symbol +1).  Replacing N by a byte-near factorable modulus N'
with known factorization yields the private key (p, q), provided x remains a
non-residue modulo the new prime factors.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass
from typing import Any, Optional

from patchcrypto import args as O
from patchcrypto.constants import TOOL_NAME, TOOL_VERSION
from patchcrypto.gmp import Mpz, normalize_hex
from patchcrypto.modulus import (
    ModulusResult,
    ModulusScheme,
    ModulusSearchSummary,
    run_modulus_search,
    solve_single_modulus,
)
from patchcrypto.numeric import FactorOutcome, parse_mpz_positive
from patchcrypto.output import apply_patch_for_result, emit_error, write_json, emit_event


@dataclass
class GMContext:
    x_hex: str


def _legendre(a: int, p: int) -> int:
    a %= p
    if a == 0:
        return 0
    r = pow(a, (p - 1) // 2, p)
    return -1 if r == p - 1 else r


class GMScheme(ModulusScheme):
    name = "gm"

    def accept_factor_outcome(
        self, outcome: FactorOutcome, factor_mode: str, ctx: GMContext
    ) -> bool:
        return (
            len(outcome.factors) == 2
            and outcome.factors[0][1] == 1
            and outcome.factors[1][1] == 1
            and outcome.factors[0][0] > 2
            and outcome.factors[1][0] > 2
        )

    def evaluate_prime(self, n_mpz: Mpz, ctx: GMContext) -> Optional[dict[str, Any]]:
        # GM requires a composite modulus whose factors hide quadratic residuosity.
        return None

    def evaluate_factors(
        self,
        n_mpz: Mpz,
        n_int: int,
        outcome: FactorOutcome,
        ctx: GMContext,
    ) -> Optional[dict[str, Any]]:
        if len(outcome.factors) != 2:
            return None
        p, ep = outcome.factors[0]
        q, eq = outcome.factors[1]
        if ep != 1 or eq != 1 or p <= 2 or q <= 2 or p == q:
            return None
        x = int(normalize_hex(ctx.x_hex), 16)
        if _legendre(x, p) != -1 or _legendre(x, q) != -1:
            return None
        # Verify GM encrypt/decrypt bit property with a coprime randomizer.
        r = 2
        while r < 256 and math.gcd(r, n_int) != 1:
            r += 1
        if math.gcd(r, n_int) != 1:
            return None
        c0 = (r * r) % n_int
        c1 = (c0 * (x % n_int)) % n_int
        if _legendre(c0, p) != 1 or _legendre(c1, p) != -1:
            return None
        if _legendre(c0, q) != 1 or _legendre(c1, q) != -1:
            return None
        return {
            "method": outcome.method,
            "is_prime_modulus": False,
            "verified": True,
            "pHex": format(p, "x"),
            "qHex": format(q, "x"),
            "xHex": format(x, "x"),
            "factors": [(format(p, "x"), 1), (format(q, "x"), 1)],
        }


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
    out.append("new N: " + _h(r.new_modulus_hex, upper) + "\r\n")
    out.append("new P: " + _h(data.get("pHex"), upper) + "\r\n")
    out.append("new Q: " + _h(data.get("qHex"), upper) + "\r\n")
    out.append("x: " + _h(data.get("xHex"), upper) + "\r\n")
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
        "newNHex": _h(r.new_modulus_hex, upper),
        "newNBits": r.new_modulus_bits,
        "method": r.method,
        "isPrimeModulus": r.is_prime_modulus,
        "pHex": _h(data.get("pHex"), upper),
        "qHex": _h(data.get("qHex"), upper),
        "xHex": _h(data.get("xHex"), upper),
        "factors": [
            {"primeHex": _h(p, upper) or "", "exponent": exp}
            for p, exp in data.get("factors", [])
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
            parts.append("未找到可双字节替换的 N。")
        else:
            parts.append("未找到可一字节替换的 N。")
    if s.results or s.stopped:
        seconds = int(s.elapsed_ms) // 1000
        millis = int(s.elapsed_ms) % 1000
        parts.append(
            "计算成功总数：%d \r\n总耗时：%d 秒 %d 毫秒\r\n线程数: %d\r\n"
            % (len(s.results), seconds, millis, s.threads)
        )
    return "".join(parts)


def cmd_search(args: argparse.Namespace) -> int:
    try:
        opt = O.make_search_options(args, args.n)
        ctx = GMContext(x_hex=args.x)
        summary = run_modulus_search(opt, GMScheme(), ctx)
    except ValueError as exc:
        return emit_error("gm search", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "gm search",
        "ok": summary.ok,
        "error": summary.error,
        "elapsedMs": round(summary.elapsed_ms, 3),
        "stopped": summary.stopped,
        "options": {
            "nHex": _h(summary.modulus_hex, upper),
            "xHex": _h(args.x, upper),
            "nBytes": summary.modulus_bytes,
            "nBits": summary.modulus_bits,
            "positionMode": summary.position_mode,
            "startPosition": summary.start_position,
            "secondPosition": summary.second_position,
            "strategy": summary.strategy,
            "factorMode": summary.factor_mode,
            "primeLimit": summary.prime_limit,
            "primeRange": summary.prime_range_text,
            "primeCount": summary.prime_count,
            "mrRounds": summary.mr_rounds,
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


def cmd_calc(args: argparse.Namespace) -> int:
    try:
        n_mpz = parse_mpz_positive(args.n, "N")
        ctx = GMContext(x_hex=args.x)
        res = solve_single_modulus(
            n_mpz,
            GMScheme(),
            ctx,
            factor_mode=args.factor_mode,
            prime_limit=args.prime_limit,
            reps=args.mr_rounds,
            factor_timeout_ms=args.factor_timeout_ms,
            prime_order=getattr(args, "prime_order", "desc"),
        )
        if res is None:
            raise ValueError(
                "无法从该 N 派生 GM 私钥因子（需两素数分解且 x 对两素数均为二次非剩余）"
            )
    except ValueError as exc:
        return emit_error("gm calc", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "gm calc",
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


def register(subparsers: Any) -> None:
    p = subparsers.add_parser("gm", help="Goldwasser-Micali modulus trapdoor toolkit")
    act = p.add_subparsers(dest="gm_action")

    sp = act.add_parser("search", help="search 1-byte N patch yielding factorized GM private key")
    sp.add_argument("--n", "-n", required=True, help="composite modulus N hex")
    sp.add_argument("--x", "-x", required=True, help="GM public non-residue x hex")
    O.add_candidate_options(sp)
    O.add_factor_options(sp)
    O.add_output_options(sp)
    O.add_search_patch_options(sp)
    sp.set_defaults(func=cmd_search)

    cp = act.add_parser("calc", help="factor N and validate GM private factors")
    cp.add_argument("--n", "-n", required=True, help="composite modulus N hex")
    cp.add_argument("--x", "-x", required=True, help="GM public non-residue x hex")
    O.add_factor_options(cp, with_threads=False)
    O.add_output_options(cp)
    cp.set_defaults(func=cmd_calc)
