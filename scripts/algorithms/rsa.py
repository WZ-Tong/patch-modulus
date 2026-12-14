"""RSA algorithm module (search / calc-d / export)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from patchcrypto import args as O
from patchcrypto.constants import DEFAULT_E_HEX, DEFAULT_N_HEX, TOOL_NAME, TOOL_VERSION
from patchcrypto.gmp import Mpz, invert, powm, probab_prime_p
from patchcrypto.keyio import export_key_formats, write_export_files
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
class RSAContext:
    e_mpz: Mpz
    verify_extra: bool = False
    use_lambda: bool = False


def verify_rsa(n_mpz: Mpz, e_mpz: Mpz, d_mpz: Mpz, extra_bases: bool = False) -> bool:
    """Original check: (base^e)^d == base (mod n), base 19 (+ optional extras)."""
    if n_mpz.cmp_ui(3) <= 0:
        return False
    bases = [19]
    if n_mpz.cmp_ui(19) <= 0:
        bases = [2]
    if extra_bases:
        for b in (2, 3, 5, 7, 11, 13, 17, 23, 29, 31, 37, 41, 43):
            if b not in bases:
                bases.append(b)
    for b in bases:
        if n_mpz.cmp_ui(b) <= 0:
            continue
        base = Mpz.from_int(b)
        x = powm(base, e_mpz, n_mpz)
        y = powm(x, d_mpz, n_mpz)
        if y.cmp(base) != 0:
            return False
    return True


class RSAScheme(ModulusScheme):
    name = "rsa"

    def evaluate_prime(self, n_mpz: Mpz, ctx: RSAContext) -> Optional[dict[str, Any]]:
        modulus = n_mpz.sub_ui(1)
        d = invert(ctx.e_mpz, modulus)
        if d is None:
            return None
        if not verify_rsa(n_mpz, ctx.e_mpz, d, ctx.verify_extra):
            return None
        mod_hex = modulus.get_str(16).lower()
        return {
            "method": "prime",
            "is_prime_modulus": True,
            "verified": True,
            "dHex": d.get_str(16).lower(),
            "pHex": None,
            "qHex": None,
            "factors": [],
            "modulusUsed": "phi",
            "modulusHex": mod_hex,
            "phiHex": mod_hex,
            "lambdaHex": mod_hex,
        }

    def accept_factor_outcome(
        self, outcome: FactorOutcome, factor_mode: str, ctx: RSAContext
    ) -> bool:
        # Original "small prime set" path only accepts N' = p*q with distinct primes.
        if factor_mode in ("small", "trial"):
            return (
                len(outcome.factors) == 2
                and outcome.factors[0][1] == 1
                and outcome.factors[1][1] == 1
            )
        return True

    def evaluate_factors(
        self,
        n_mpz: Mpz,
        n_int: int,
        outcome: FactorOutcome,
        ctx: RSAContext,
    ) -> Optional[dict[str, Any]]:
        phi_int = outcome.phi_int()
        lambda_int = outcome.lambda_int()
        if phi_int is None or lambda_int is None:
            return None
        mod_int = lambda_int if ctx.use_lambda else phi_int
        mod_mpz = Mpz.from_int(mod_int)
        d = invert(ctx.e_mpz, mod_mpz)
        if d is None:
            return None
        if not verify_rsa(n_mpz, ctx.e_mpz, d, ctx.verify_extra):
            return None
        p_hex = q_hex = None
        if (
            len(outcome.factors) == 2
            and outcome.factors[0][1] == 1
            and outcome.factors[1][1] == 1
        ):
            p_hex = format(outcome.factors[0][0], "x")
            q_hex = format(outcome.factors[1][0], "x")
        factors_hex = [(format(p, "x"), exp) for p, exp in outcome.factors]
        return {
            "method": outcome.method,
            "is_prime_modulus": False,
            "verified": True,
            "dHex": d.get_str(16).lower(),
            "pHex": p_hex,
            "qHex": q_hex,
            "factors": factors_hex,
            "modulusUsed": "lambda" if ctx.use_lambda else "phi",
            "modulusHex": mod_mpz.get_str(16).lower(),
            "phiHex": format(phi_int, "x"),
            "lambdaHex": format(lambda_int, "x"),
        }


def _h(value: Optional[str], upper: bool) -> Optional[str]:
    if value is None:
        return None
    return value.upper() if upper else value.lower()


def _result_core_text(r: ModulusResult, upper: bool) -> str:
    out: list[str] = []
    for ch in r.changes:
        out.append(
            "替换位置 %d ：%02X --> %02X\r\n"
            % (ch.position, ch.old_byte & 0xFF, ch.new_byte & 0xFF)
        )
    out.append("new N: " + _h(r.new_modulus_hex, upper) + "\r\n")
    if r.data.get("pHex") is not None and r.data.get("qHex") is not None:
        out.append("new P: " + _h(r.data["pHex"], upper) + "\r\n")
        out.append("new Q: " + _h(r.data["qHex"], upper) + "\r\n")
    out.append("new D: " + _h(r.data.get("dHex"), upper) + "\r\n")
    out.append("校验结果：成功！\r\n\r\n")
    return "".join(out)


def _summary_legacy_text(s: ModulusSearchSummary, upper: bool = False) -> str:
    if not s.ok:
        return (s.error or "error") + "\r\n"
    parts: list[str] = []
    for res in s.results:
        parts.append(_result_core_text(res, upper))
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
            range_text = "1"
            prime_count = 0
        else:
            range_text = s.prime_range_text
            prime_count = s.prime_count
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


def _result_to_dict(r: ModulusResult, upper: bool) -> dict[str, Any]:
    data = r.data
    factors = [
        {"primeHex": _h(p, upper) or "", "exponent": exp}
        for p, exp in data.get("factors", [])
    ]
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
        "dHex": _h(data.get("dHex"), upper),
        "pHex": _h(data.get("pHex"), upper),
        "qHex": _h(data.get("qHex"), upper),
        "factors": factors,
        "modulusUsed": data.get("modulusUsed", "phi"),
        "modulusHex": _h(data.get("modulusHex"), upper),
        "phiHex": _h(data.get("phiHex"), upper),
        "lambdaHex": _h(data.get("lambdaHex"), upper),
        "verified": r.verified,
        "candidateOrder": r.candidate_order,
    }


def _summary_to_dict(s: ModulusSearchSummary, args: argparse.Namespace, upper: bool) -> dict[str, Any]:
    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "rsa search",
        "ok": s.ok,
        "error": s.error,
        "elapsedMs": round(s.elapsed_ms, 3),
        "stopped": s.stopped,
        "options": {
            "eHex": _h(args.e, upper),
            "nHex": _h(s.modulus_hex, upper),
            "nBytes": s.modulus_bytes,
            "nBits": s.modulus_bits,
            "positionMode": s.position_mode,
            "startPosition": s.start_position,
            "secondPosition": s.second_position,
            "strategy": s.strategy,
            "compositeMode": s.factor_mode,
            "factorMode": s.factor_mode,
            "primeLimit": s.prime_limit,
            "primeRange": s.prime_range_text,
            "primeCount": s.prime_count,
            "primeOrder": s.prime_order,
            "mrRounds": s.mr_rounds,
            "threads": s.threads,
            "outputAllForByte": s.output_all_for_byte,
            "autoNextByte": s.auto_next_byte,
            "scanAllPositions": s.scan_all_positions,
            "useLambda": bool(getattr(args, "use_lambda", False)),
            "verifyExtraBases": bool(getattr(args, "verify_extra_bases", False)),
        },
        "successCount": len(s.results),
        "results": [_result_to_dict(r, upper) for r in s.results],
    }


def _export_search_results(args: argparse.Namespace, s: ModulusSearchSummary) -> None:
    formats_text = getattr(args, "export_formats", None)
    if not formats_text:
        return
    out_dir = getattr(args, "export_dir", None)
    if not out_dir:
        raise ValueError("--export-formats requires --export-dir")
    formats = [f.strip() for f in formats_text.split(",") if f.strip()]
    for idx, res in enumerate(s.results):
        try:
            exported = export_key_formats(
                args.e,
                res.new_modulus_hex,
                d_hex=res.data.get("dHex"),
                p_hex=res.data.get("pHex"),
                q_hex=res.data.get("qHex"),
                formats=formats,
            )
            written = write_export_files(out_dir, f"result_{idx}", exported)
            for p in written:
                emit_event("exported", resultIndex=idx, path=str(p))
        except ValueError as exc:
            emit_event("export_skipped", resultIndex=idx, error=str(exc))


def cmd_search(args: argparse.Namespace) -> int:
    try:
        e_mpz = parse_mpz_positive(args.e, "E")
        opt = O.make_search_options(args, args.n)
        ctx = RSAContext(
            e_mpz=e_mpz,
            verify_extra=bool(args.verify_extra_bases),
            use_lambda=bool(args.use_lambda),
        )
        summary = run_modulus_search(opt, RSAScheme(), ctx)
    except ValueError as exc:
        report = {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "command": "rsa search",
            "ok": False,
            "error": str(exc),
        }
        write_json(getattr(args, "json_path", None), report)
        if getattr(args, "format", "text") == "json":
            sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
        else:
            print(f"错误: {exc}", file=sys.stderr)
        return 2
    upper = bool(args.upper)
    report = _summary_to_dict(summary, args, upper)
    exit_code = 0 if summary.results else 1
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        text = _summary_legacy_text(summary, upper)
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    try:
        _export_search_results(args, summary)
        if getattr(args, "patch_file", None):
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


def cmd_calc_d(args: argparse.Namespace) -> int:
    try:
        e_mpz = parse_mpz_positive(args.e, "E")
        n_mpz = parse_mpz_positive(args.n, "new N")
        ctx = RSAContext(
            e_mpz=e_mpz,
            verify_extra=bool(args.verify_extra_bases),
            use_lambda=bool(args.use_lambda),
        )
        res = solve_single_modulus(
            n_mpz,
            RSAScheme(),
            ctx,
            factor_mode=args.factor_mode,
            prime_limit=args.prime_limit,
            reps=args.mr_rounds,
            factor_timeout_ms=args.factor_timeout_ms,
            prime_order=args.prime_order,
        )
        if res is None:
            if probab_prime_p(n_mpz, args.mr_rounds) == 0 and args.factor_mode == "none":
                raise ValueError("新 N 非质数，可尝试小素数分解模式。")
            if probab_prime_p(n_mpz, args.mr_rounds) == 0 and args.factor_mode == "small":
                raise ValueError("新 N 非质数且进行小素数分解失败，可扩大素数范围再尝试。")
            raise ValueError("无法计算 D（逆数不存在或 RSA 验证失败）！")
    except ValueError as exc:
        return emit_error("rsa calc-d", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    core = _result_core_text(res, upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "rsa calc-d",
        "ok": True,
        "result": _result_to_dict(res, upper),
    }
    if getattr(args, "export_formats", None):
        try:
            if not args.export_dir:
                raise ValueError("--export-formats requires --export-dir")
            formats = [f.strip() for f in args.export_formats.split(",") if f.strip()]
            exported = export_key_formats(
                args.e,
                res.new_modulus_hex,
                d_hex=res.data.get("dHex"),
                p_hex=res.data.get("pHex"),
                q_hex=res.data.get("qHex"),
                formats=formats,
            )
            write_export_files(args.export_dir, "result_0", exported)
        except ValueError as exc:
            emit_event("export_failed", error=str(exc))
    return emit_result(args, report, core)


def cmd_export(args: argparse.Namespace) -> int:
    try:
        formats = [f.strip() for f in args.formats.split(",") if f.strip()]
        if not formats:
            raise ValueError("empty formats list")
        exported = export_key_formats(
            args.e, args.n, d_hex=args.d, p_hex=args.p, q_hex=args.q, formats=formats
        )
    except ValueError as exc:
        return emit_error("rsa export", args, str(exc), TOOL_NAME, TOOL_VERSION)
    files: list[str] = []
    if args.out_dir:
        written = write_export_files(args.out_dir, args.prefix, exported)
        files = [str(p) for p in written]
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "rsa export",
        "ok": True,
        "formats": formats,
        "files": files,
        "exported": exported,
    }
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    elif args.out_dir:
        for p in files:
            print(p)
    else:
        for fmt in formats:
            sys.stdout.write(f"===== {fmt} =====\n")
            content = exported[fmt]
            sys.stdout.write(content)
            if not content.endswith("\n"):
                sys.stdout.write("\n")
    return 0


def register(subparsers: Any) -> None:
    p = subparsers.add_parser("rsa", help="RSA modulus replacement toolkit")
    act = p.add_subparsers(dest="rsa_action")

    sp = act.add_parser("search", help="search replacement bytes for RSA modulus N")
    sp.add_argument("--e", "-e", default=DEFAULT_E_HEX, help="public exponent hex (default 10001)")
    sp.add_argument("--n", "-n", default=DEFAULT_N_HEX, help="modulus hex (default original sample)")
    O.add_candidate_options(sp)
    O.add_factor_options(sp)
    O.add_rsa_verify_options(sp)
    O.add_output_options(sp)
    O.add_export_search_options(sp)
    O.add_search_patch_options(sp)
    sp.set_defaults(func=cmd_search)

    cp = act.add_parser("calc-d", help="compute D for a given new N (original new N -> D)")
    cp.add_argument("--e", "-e", default=DEFAULT_E_HEX, help="public exponent hex")
    cp.add_argument("--n", "-n", required=True, help="new N hex")
    O.add_factor_options(cp)
    O.add_rsa_verify_options(cp)
    O.add_output_options(cp)
    O.add_export_search_options(cp)
    cp.set_defaults(func=cmd_calc_d)

    ep = act.add_parser("export", help="export RSA key material in PEM/JWK/XML/JSON/snippets")
    O.add_rsa_export_args(ep)
    ep.set_defaults(func=cmd_export)
