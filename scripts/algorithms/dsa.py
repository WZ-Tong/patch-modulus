"""DSA algorithm module: 1-byte public-key patch to a small known discrete log.

DSA relies on a subgroup of prime order q, so patching p alone rarely preserves
q | p'-1 and g^q = 1 mod p'.  Instead this module patches one byte of the
public key y (or generator g) and uses bounded BSGS to find a small private
exponent:

  target y: find x with g^x == y' (mod p)  -> private key x (mod q if q given)
  target g: find k with y^k == g' (mod p)  -> private key x = k^-1 mod q
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any, Optional

from patchcrypto import args as O
from patchcrypto.constants import TOOL_NAME, TOOL_VERSION
from patchcrypto.gmp import Mpz, normalize_hex, probab_prime_p
from patchcrypto.modulus import (
    ByteChange,
    ModulusResult,
    ModulusSearchOptions,
    ModulusSearchSummary,
    build_candidates,
    parse_byte_list,
)
from patchcrypto.output import apply_patch_for_result, emit_error, write_json, emit_event


def _h(value: Optional[str], upper: bool) -> Optional[str]:
    if value is None:
        return None
    return value.upper() if upper else value.lower()


def _bounded_table(base: int, mod: int, upper: int) -> tuple[dict[int, int], int, int]:
    m = math.isqrt(upper)
    if m * m < upper:
        m += 1
    table: dict[int, int] = {}
    cur = 1
    for j in range(m):
        if cur not in table:
            table[cur] = j
        cur = (cur * base) % mod
    factor = pow(pow(base, m, mod), -1, mod)
    return table, m, factor


def _bounded_lookup(
    target: int, mod: int, upper: int, table: dict[int, int], m: int, factor: int
) -> Optional[int]:
    cur = target % mod
    for i in range(m + 1):
        j = table.get(cur)
        if j is not None:
            x = i * m + j
            if x < upper:
                return x
        cur = (cur * factor) % mod
    return None


def _positive_int(text: str, name: str) -> int:
    try:
        v = int(normalize_hex(text), 16)
    except Exception as exc:
        raise ValueError(f"invalid {name}: {exc}")
    if v <= 0:
        raise ValueError(f"{name} must be positive")
    return v


def _prepare_params(args: argparse.Namespace) -> dict[str, Any]:
    p = _positive_int(args.p, "p")
    if probab_prime_p(Mpz.from_int(p), 25) <= 0:
        raise ValueError("p must be a prime (or probable prime) for DSA")
    g = _positive_int(args.g, "g")
    y = _positive_int(args.y, "y")
    if not (1 < g < p):
        raise ValueError("g must satisfy 1 < g < p")
    if not (1 < y < p):
        raise ValueError("y must satisfy 1 < y < p")
    target_mode = getattr(args, "patch_target", "y")
    q: Optional[int] = None
    if args.q:
        q = _positive_int(args.q, "q")
        if q <= 1:
            raise ValueError("q must be > 1")
        if target_mode != "g" and pow(g, q, p) != 1:
            raise ValueError("g^q mod p != 1 (not DSA-compatible)")
        if target_mode == "g" and pow(y, q, p) != 1:
            raise ValueError("y^q mod p != 1 (not a DSA subgroup element)")
    if target_mode == "g" and q is None:
        raise ValueError("--patch-target g requires --q for modular inverse of k")
    return {"p": p, "g": g, "y": y, "q": q}


def _target_bytes(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")


def _make_search_opt(args: argparse.Namespace, target_hex: str) -> ModulusSearchOptions:
    custom = parse_byte_list(args.custom_candidates) if args.custom_candidates else []
    opt = ModulusSearchOptions(
        modulus_hex=target_hex,
        start_position=args.pos,
        position_mode=args.pos_endian,
        strategy=args.strategy,
        custom_candidates=custom,
        near_limit=args.near_limit,
        shuffle_seed=args.shuffle_seed,
        output_all_for_byte=bool(getattr(args, "all_results", False))
        and not bool(getattr(args, "first_result", False)),
        auto_next_byte=getattr(args, "auto_next", "on") != "off",
        scan_all_positions=args.scan_all_positions,
        end_position=args.end_pos,
        second_position=args.second_pos,
        factor_mode="none",
        prime_limit=0,
        mr_rounds=25,
        threads=1,
        factor_timeout_ms=0.0,
        max_results=args.max_results,
    )
    if opt.second_position is not None:
        raise ValueError("two-byte patch is not supported by dsa target search")
    return opt


def _result_dict(r: ModulusResult, upper: bool) -> dict[str, Any]:
    d = r.data
    return {
        "changes": [
            {
                "position": c.position,
                "oldByte": f"{c.old_byte & 0xFF:02X}",
                "newByte": f"{c.new_byte & 0xFF:02X}",
            }
            for c in r.changes
        ],
        "target": d.get("target"),
        "newTargetHex": _h(r.new_modulus_hex, upper),
        "newTargetBits": r.new_modulus_bits,
        "privateXHex": _h(d.get("xHex"), upper),
        "pHex": _h(d.get("pHex"), upper),
        "qHex": _h(d.get("qHex"), upper),
        "gHex": _h(d.get("gHex"), upper),
        "yHex": _h(d.get("yHex"), upper),
        "method": r.method,
        "verified": r.verified,
        "candidateOrder": r.candidate_order,
    }


def _result_text(r: ModulusResult, upper: bool, include_changes: bool = True) -> str:
    d = r.data
    out: list[str] = []
    if include_changes:
        for ch in r.changes:
            out.append(
                "替换位置 %d ：%02X --> %02X\r\n"
                % (ch.position, ch.old_byte & 0xFF, ch.new_byte & 0xFF)
            )
    target = d.get("target", "y")
    out.append(("new y: " if target == "y" else "new g: ") + _h(r.new_modulus_hex, upper) + "\r\n")
    out.append("p: " + _h(d.get("pHex"), upper) + "\r\n")
    if d.get("qHex") is not None:
        out.append("q: " + _h(d.get("qHex"), upper) + "\r\n")
    out.append("g: " + _h(d.get("gHex"), upper) + "\r\n")
    out.append("y: " + _h(d.get("yHex"), upper) + "\r\n")
    out.append("private x: " + _h(d.get("xHex"), upper) + "\r\n")
    out.append("校验结果：成功！\r\n\r\n")
    return "".join(out)


def _eval_candidate(
    base_bytes: bytes,
    pos: int,
    cand: int,
    order: int,
    target: str,
    params: dict[str, Any],
    upper_bound: int,
    table: dict[int, int],
    m: int,
    factor: int,
) -> Optional[ModulusResult]:
    old_byte = base_bytes[pos]
    arr = bytearray(base_bytes)
    arr[pos] = cand
    new_val = int.from_bytes(bytes(arr), "big")
    p = params["p"]
    g = params["g"]
    y = params["y"]
    q = params["q"]
    if not (1 < new_val < p):
        return None
    if target == "y":
        x_found = _bounded_lookup(new_val, p, upper_bound, table, m, factor)
        if x_found is None or x_found == 0:
            return None
        if q is not None:
            x = x_found % q
            if x == 0:
                return None
            if pow(g, x, p) != new_val % p:
                return None
        else:
            x = x_found
            if pow(g, x, p) != new_val:
                return None
        data = {
            "target": "y",
            "xHex": format(x, "x"),
            "pHex": format(p, "x"),
            "qHex": format(q, "x") if q is not None else None,
            "gHex": format(g, "x"),
            "yHex": format(new_val, "x"),
        }
    else:
        k = _bounded_lookup(new_val, p, upper_bound, table, m, factor)
        if k is None or k == 0 or q is None:
            return None
        if math.gcd(k, q) != 1:
            return None
        x = pow(k, -1, q)
        if x == 0:
            return None
        if pow(new_val, x, p) != y or pow(new_val, q, p) != 1:
            return None
        data = {
            "target": "g",
            "xHex": format(x, "x"),
            "pHex": format(p, "x"),
            "qHex": format(q, "x"),
            "gHex": format(new_val, "x"),
            "yHex": format(y, "x"),
        }
    return ModulusResult(
        changes=[ByteChange(pos, old_byte, cand)],
        new_modulus_hex=format(new_val, "x"),
        new_modulus_bits=new_val.bit_length(),
        method="small-dlog",
        is_prime_modulus=True,
        verified=True,
        candidate_order=order,
        data=data,
    )


def cmd_search(args: argparse.Namespace, alg_name: str = "dsa") -> int:
    try:
        params = _prepare_params(args)
        target = args.patch_target
        target_orig = params["y"] if target == "y" else params["g"]
        target_hex = format(target_orig, "x")
        opt = _make_search_opt(args, target_hex)
        base_bytes = _target_bytes(target_orig)
        n_len = len(base_bytes)
        upper_bound = 1 << int(args.max_x_bits)
        if params["q"] is not None:
            upper_bound = min(upper_bound, params["q"])
        if target == "y":
            base_int = params["g"]
        else:
            base_int = params["y"]
        table, m, factor = _bounded_table(base_int % params["p"], params["p"], upper_bound)
        start_msb = (
            opt.start_position
            if opt.position_mode == "msb"
            else n_len - 1 - opt.start_position
        )
        if start_msb < 0 or start_msb >= n_len:
            raise ValueError(
                f"target byte length is {n_len}; position must be between 0 and {n_len - 1}"
            )
        end_msb: Optional[int] = None
        if opt.end_position is not None:
            end_msb = (
                opt.end_position
                if opt.position_mode == "msb"
                else n_len - 1 - opt.end_position
            )
            if end_msb < 0 or end_msb >= n_len:
                raise ValueError("end position out of range")
        elif opt.scan_all_positions:
            end_msb = n_len - 1
        results: list[ModulusResult] = []
        pos = start_msb
        while True:
            cands = build_candidates(base_bytes[pos], opt)
            got: list[ModulusResult] = []
            for order, cand in enumerate(cands):
                res = _eval_candidate(
                    base_bytes, pos, cand, order, target, params, upper_bound,
                    table, m, factor,
                )
                if res is not None:
                    got.append(res)
                    if not opt.output_all_for_byte:
                        break
            if got:
                results.extend(got)
                if opt.max_results > 0 and len(results) >= opt.max_results:
                    results = results[: opt.max_results]
                    break
            found = bool(got)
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
        summary = ModulusSearchSummary(
            ok=True,
            modulus_hex=target_hex,
            modulus_bytes=n_len,
            modulus_bits=target_orig.bit_length(),
            position_mode=opt.position_mode,
            start_position=opt.start_position,
            second_position=opt.second_position,
            strategy=opt.strategy,
            factor_mode="none",
            prime_limit=0,
            prime_range_text="1",
            prime_count=0,
            mr_rounds=0,
            threads=1,
            output_all_for_byte=opt.output_all_for_byte,
            auto_next_byte=opt.auto_next_byte,
            scan_all_positions=opt.scan_all_positions,
            results=results,
        )
    except ValueError as exc:
        return emit_error(f"{alg_name} search", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    summary_text = "".join(_result_text(r, upper, True) for r in results)
    if not results:
        summary_text = "未找到可一字节替换并解出小离散对数的 " + ("y" if args.patch_target == "y" else "g") + "。"
    elif results:
        summary_text += "计算成功总数：%d \r\n" % len(results)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": f"{alg_name} search",
        "ok": True,
        "error": None,
        "elapsedMs": 0.0,
        "stopped": False,
        "options": {
            "pHex": _h(args.p, upper),
            "qHex": _h(args.q, upper),
            "gHex": _h(args.g, upper),
            "yHex": _h(args.y, upper),
            "patchTarget": args.patch_target,
            "maxXBits": args.max_x_bits,
            "strategy": args.strategy,
            "pos": args.pos,
        },
        "successCount": len(results),
        "results": [_result_dict(r, upper) for r in results],
    }
    exit_code = 0 if results else 1
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(summary_text)
        if not summary_text.endswith("\n"):
            sys.stdout.write("\n")
    try:
        if args.patch_file:
            if not results:
                emit_event("patch_skipped", reason="no_results")
                return 1
            idx = args.patch_result_index
            if not 0 <= idx < len(results):
                emit_event("patch_skipped", reason="result_index_out_of_range", resultIndex=idx)
                return 1
            outcome = apply_patch_for_result(
                args.patch_file,
                args.patch_out,
                format(target_orig, "x"),
                results[idx],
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


def cmd_calc(args: argparse.Namespace, alg_name: str = "dsa") -> int:
    try:
        params = _prepare_params(args)
        p = params["p"]
        g = params["g"]
        y = params["y"]
        q = params["q"]
        upper_bound = 1 << int(args.max_x_bits)
        if q is not None:
            upper_bound = min(upper_bound, q)
        table, m, factor = _bounded_table(g % p, p, upper_bound)
        x_found = _bounded_lookup(y % p, p, upper_bound, table, m, factor)
        if x_found is None or x_found == 0:
            raise ValueError(f"未在 2^{args.max_x_bits} 范围内找到离散对数")
        if q is not None and pow(g, q, p) == 1:
            x = x_found % q
        else:
            x = x_found
        if x == 0 or pow(g, x, p) != y % p:
            raise ValueError("离散对数校验失败或 x=0")
    except ValueError as exc:
        return emit_error(f"{alg_name} calc", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    data = {
        "xHex": format(x, "x"),
        "pHex": format(p, "x"),
        "qHex": format(q, "x") if q is not None else None,
        "gHex": format(g, "x"),
        "yHex": format(y, "x"),
    }
    result = ModulusResult(
        changes=[],
        new_modulus_hex=format(y, "x"),
        new_modulus_bits=y.bit_length(),
        method="small-dlog",
        is_prime_modulus=True,
        verified=True,
        candidate_order=0,
        data={"target": "y", **data},
    )
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": f"{alg_name} calc",
        "ok": True,
        "result": _result_dict(result, upper),
    }
    text = _result_text(result, upper, False)
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    return 0


def register_dsa_like(subparsers: Any, name: str, help_text: str) -> None:
    p = subparsers.add_parser(name, help=help_text)
    act = p.add_subparsers(dest=f"{name}_action")

    for action in ("search", "calc"):
        sp = act.add_parser(
            action,
            help="search 1-byte y/g patch for small private x"
            if action == "search"
            else "compute small private x for given p,q,g,y",
        )
        sp.add_argument("--p", "-P", required=True, help="prime modulus p hex")
        sp.add_argument("--q", "-q", default=None, help="subgroup order q hex (optional for y target, required for g target)")
        sp.add_argument("--g", "-g", required=True, help="generator/subgroup element g hex")
        sp.add_argument("--y", "-Y", required=True, help="public key y=g^x mod p hex")
        sp.add_argument("--max-x-bits", "-Z", type=int, default=20, help="search bound 2^N for small x (default 20)")
        if action == "search":
            sp.add_argument(
                "--patch-target",
                "-O",
                choices=["y", "g"],
                default="y",
                help="which public value to byte-patch: y (public key) or g (generator)",
            )
            O.add_candidate_options(sp)
            O.add_output_options(sp)
            O.add_search_patch_options(sp)
            sp.set_defaults(func=lambda args, n=name: cmd_search(args, n))
        else:
            O.add_output_options(sp)
            sp.set_defaults(func=lambda args, n=name: cmd_calc(args, n))


def register(subparsers: Any) -> None:
    register_dsa_like(
        subparsers,
        "dsa",
        "DSA one-byte public-key patch to small discrete log",
    )
