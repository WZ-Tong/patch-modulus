"""Paillier algorithm module: byte-patch modulus search and key derivation.

Paillier decryption trapdoor is lambda(n) (or lambda(n^2) coverage via n*lambda)
and mu = L(g^lambda mod n^2)^-1 mod n.  If the verifier's modulus N is replaced
by a prime or a modulus with known factorization, the attacker can compute
lambda/mu and decrypt or forge ciphertexts for the patched public key.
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
from patchcrypto.gmp import Mpz, invert, powm
from patchcrypto.modulus import (
    ModulusResult,
    ModulusScheme,
    ModulusSearchSummary,
    run_modulus_search,
    solve_single_modulus,
)
from patchcrypto.numeric import FactorOutcome, parse_mpz_positive
from patchcrypto.output import (
    apply_patch_for_result,
    emit_error,
    emit_result,
    hex_case,
    write_json,
    emit_event,
)


@dataclass
class PaillierContext:
    g_mpz: Optional[Mpz] = None


def _paillier_material(
    n_mpz: Mpz,
    n_int: int,
    lam_int: int,
    factors: list[tuple[int, int]],
    p_val: Optional[int],
    q_val: Optional[int],
    method: str,
    is_prime: bool,
    ctx: PaillierContext,
) -> Optional[dict[str, Any]]:
    if n_int <= 2:
        return None
    n2 = n_mpz.mul(n_mpz)
    lam_mpz = Mpz.from_int(lam_int)
    if ctx.g_mpz is not None:
        g_mpz = ctx.g_mpz.copy()
        if g_mpz.cmp(n2) >= 0:
            g_mpz = g_mpz.mod(n2)
    else:
        g_mpz = n_mpz.add_ui(1)
    if g_mpz.is_zero() or g_mpz.is_negative():
        return None
    g_lam = powm(g_mpz, lam_mpz, n2)
    if g_lam.cmp_ui(1) == 0:
        return None
    lq, rem = g_lam.sub_ui(1).tdiv_qr(n_mpz)
    if not rem.is_zero():
        return None
    l_mod = lq.mod(n_mpz)
    if l_mod.is_zero():
        return None
    mu = invert(l_mod, n_mpz)
    if mu is None:
        return None

    # Verify with a known plaintext: encrypt m=1 with a coprime r and decrypt.
    r_mpz: Optional[Mpz] = None
    for r_try in range(2, 256):
        if math.gcd(r_try, n_int) == 1:
            r_mpz = Mpz.from_int(r_try)
            break
    if r_mpz is None:
        return None
    m_test = 1
    c = powm(g_mpz, Mpz.from_int(m_test), n2).mul(
        powm(r_mpz, n_mpz, n2)
    ).mod(n2)
    x = powm(c, lam_mpz, n2)
    q, rem2 = x.sub_ui(1).tdiv_qr(n_mpz)
    if not rem2.is_zero():
        return None
    recovered = q.mod(n_mpz).mul(mu).mod(n_mpz)
    if recovered.cmp_ui(m_test) != 0:
        return None

    return {
        "method": method,
        "is_prime_modulus": is_prime,
        "verified": True,
        "lambdaHex": format(lam_int, "x"),
        "muHex": mu.get_str(16).lower(),
        "gHex": g_mpz.get_str(16).lower(),
        "pHex": format(p_val, "x") if p_val is not None else None,
        "qHex": format(q_val, "x") if q_val is not None else None,
        "factors": [(format(p, "x"), exp) for p, exp in factors],
    }


class PaillierScheme(ModulusScheme):
    name = "paillier"

    def evaluate_prime(self, n_mpz: Mpz, ctx: PaillierContext) -> Optional[dict[str, Any]]:
        n_int = n_mpz.to_int()
        lam_int = n_int - 1
        return _paillier_material(
            n_mpz, n_int, lam_int, [(n_int, 1)], None, None, "prime", True, ctx
        )

    def evaluate_factors(
        self,
        n_mpz: Mpz,
        n_int: int,
        outcome: FactorOutcome,
        ctx: PaillierContext,
    ) -> Optional[dict[str, Any]]:
        lam_int = outcome.lambda_int()
        if lam_int is None:
            return None
        p_val = q_val = None
        if (
            len(outcome.factors) == 2
            and outcome.factors[0][1] == 1
            and outcome.factors[1][1] == 1
        ):
            p_val = outcome.factors[0][0]
            q_val = outcome.factors[1][0]
        return _paillier_material(
            n_mpz,
            n_int,
            lam_int,
            outcome.factors,
            p_val,
            q_val,
            outcome.method,
            False,
            ctx,
        )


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
    out.append("new N: " + _h(r.new_modulus_hex, upper) + "\r\n")
    data = r.data
    if data.get("pHex") is not None and data.get("qHex") is not None:
        out.append("new P: " + _h(data["pHex"], upper) + "\r\n")
        out.append("new Q: " + _h(data["qHex"], upper) + "\r\n")
    out.append("new lambda: " + _h(data.get("lambdaHex"), upper) + "\r\n")
    out.append("new mu: " + _h(data.get("muHex"), upper) + "\r\n")
    out.append("g: " + _h(data.get("gHex"), upper) + "\r\n")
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
        "lambdaHex": _h(data.get("lambdaHex"), upper),
        "muHex": _h(data.get("muHex"), upper),
        "gHex": _h(data.get("gHex"), upper),
        "pHex": _h(data.get("pHex"), upper),
        "qHex": _h(data.get("qHex"), upper),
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
            parts.append("未找到可双字节替换的N。")
        else:
            parts.append("未找到可一字节替换的N。")
    if s.results or s.stopped:
        seconds = int(s.elapsed_ms) // 1000
        millis = int(s.elapsed_ms) % 1000
        if s.factor_mode == "none":
            range_text, prime_count = "1", 0
        else:
            range_text, prime_count = s.prime_range_text, s.prime_count
        parts.append(
            "计算成功总数：%d \r\n总耗时：%d 秒 %d 毫秒\r\n线程数: %d\r\n"
            "素数集：%s 区间内的素数\r\n素数个数：%d\r\n"
            % (
                len(s.results),
                seconds,
                millis,
                s.threads,
                range_text,
                prime_count,
            )
        )
    return "".join(parts)


def cmd_search(args: argparse.Namespace) -> int:
    try:
        g_mpz = parse_mpz_positive(args.g, "g") if args.g else None
        opt = O.make_search_options(args, args.n)
        ctx = PaillierContext(g_mpz=g_mpz)
        summary = run_modulus_search(opt, PaillierScheme(), ctx)
    except ValueError as exc:
        return emit_error("paillier search", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "paillier search",
        "ok": summary.ok,
        "error": summary.error,
        "elapsedMs": round(summary.elapsed_ms, 3),
        "stopped": summary.stopped,
        "options": {
            "nHex": _h(summary.modulus_hex, upper),
            "gHex": _h(args.g, upper),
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
        n_mpz = parse_mpz_positive(args.n, "new N")
        g_mpz = parse_mpz_positive(args.g, "g") if args.g else None
        ctx = PaillierContext(g_mpz=g_mpz)
        res = solve_single_modulus(
            n_mpz,
            PaillierScheme(),
            ctx,
            factor_mode=args.factor_mode,
            prime_limit=args.prime_limit,
            reps=args.mr_rounds,
            factor_timeout_ms=args.factor_timeout_ms,
            prime_order=getattr(args, "prime_order", "desc"),
        )
        if res is None:
            raise ValueError("无法从该 N 派生 Paillier lambda/mu（N 非素数且分解失败，或 g 非法）")
    except ValueError as exc:
        return emit_error("paillier calc", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "paillier calc",
        "ok": True,
        "result": _result_dict(res, upper),
    }
    return emit_result(args, report, _result_text(res, upper, False))


def register(subparsers: Any) -> None:
    p = subparsers.add_parser("paillier", help="Paillier modulus trapdoor toolkit")
    act = p.add_subparsers(dest="paillier_action")

    sp = act.add_parser("search", help="search replacement bytes for Paillier modulus N")
    sp.add_argument("--n", "-n", required=True, help="modulus hex")
    sp.add_argument("--g", "-g", default=None, help="fixed generator g hex (default: per-candidate n+1)")
    O.add_candidate_options(sp)
    O.add_factor_options(sp)
    O.add_output_options(sp)
    O.add_search_patch_options(sp)
    sp.set_defaults(func=cmd_search)

    cp = act.add_parser("calc", help="derive Paillier lambda/mu for a given new N")
    cp.add_argument("--n", "-n", required=True, help="new modulus hex")
    cp.add_argument("--g", "-g", default=None, help="fixed generator g hex (default: n+1)")
    O.add_factor_options(cp, with_threads=False)
    O.add_output_options(cp)
    cp.set_defaults(func=cmd_calc)
