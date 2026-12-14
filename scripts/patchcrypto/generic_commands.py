"""Generic factor/patch CLI commands shared by all algorithms."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .constants import TOOL_NAME, TOOL_VERSION
from .gmp import Mpz, invert
from .numeric import (
    factor_int_full,
    parse_mpz_positive,
    primes_up_to,
)
from .output import emit_error, parse_byte_value, write_json
from .patchfile import apply_patch_to_file


def cmd_factor(args: argparse.Namespace) -> int:
    try:
        n_mpz = parse_mpz_positive(args.n, "N")
        n_int = n_mpz.to_int()
        need_primes = args.mode in ("small", "trial", "auto")
        primes = primes_up_to(args.prime_limit, order=args.prime_order) if need_primes else []
        outcome = factor_int_full(
            n_int, args.mode, primes, args.mr_rounds, args.timeout_ms
        )
        d_hex = None
        d_error = None
        if args.e and outcome.complete:
            try:
                e_mpz = parse_mpz_positive(args.e, "E")
                phi_int = outcome.phi_int()
                lam_int = outcome.lambda_int()
                mod_int = lam_int if args.use_lambda else phi_int
                if mod_int is None:
                    raise ValueError("missing modulus")
                mod_mpz = Mpz.from_int(mod_int)
                d_mpz = invert(e_mpz, mod_mpz)
                if d_mpz is None:
                    raise ValueError("e is not invertible modulo phi/lambda")
                d_hex = d_mpz.get_str(16)
            except ValueError as exc:
                d_error = str(exc)
    except ValueError as exc:
        return emit_error("factor", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "factor",
        "ok": True,
        "input": {"nHex": n_mpz.get_str(16, upper)},
        "result": outcome.to_dict(),
        "dHex": d_hex.upper() if (d_hex and upper) else d_hex,
        "dError": d_error,
    }
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        print(f"N = {n_mpz.get_str(16, upper)}")
        print(
            f"complete = {outcome.complete}, method = {outcome.method}, "
            f"elapsed = {outcome.elapsed_ms:.3f} ms"
        )
        if outcome.factors:
            print("factors:")
            for p, exp in outcome.factors:
                ps = format(p, "X") if upper else format(p, "x")
                print(f"  {ps}^{exp}  (decimal {p}, {p.bit_length()} bits)")
        if outcome.leftover:
            print("leftover:")
            for x in outcome.leftover:
                xs = format(x, "X") if upper else format(x, "x")
                print(f"  {xs}")
        if outcome.complete:
            phi = outcome.phi_int()
            lam = outcome.lambda_int()
            print(f"phi    = {format(phi, 'X' if upper else 'x')}")
            print(f"lambda = {format(lam, 'X' if upper else 'x')}")
        if d_hex:
            print(f"D      = {d_hex.upper() if upper else d_hex}")
        if d_error:
            print(f"D error: {d_error}")
    return 0 if outcome.complete else 1


def cmd_patch(args: argparse.Namespace) -> int:
    try:
        if args.from_json:
            data = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
            results = data.get("results") or []
            if not 0 <= args.result_index < len(results):
                raise ValueError(f"result index out of range: {args.result_index}")
            res = results[args.result_index]
            opts = data.get("options") or {}
            n_hex = opts.get("nHex") or opts.get("modulusHex") or args.n
            if not n_hex:
                raise ValueError("JSON report lacks options.nHex; pass --n")
            changes = [
                (
                    int(c["position"]),
                    int(str(c["oldByte"]), 16),
                    int(str(c["newByte"]), 16),
                )
                for c in res.get("changes", [])
            ]
            if not changes:
                raise ValueError("selected result has no changes")
        else:
            if not args.n or args.pos is None or args.new_byte is None:
                raise ValueError("--n --pos --new-byte are required unless --from-json is used")
            n_mpz = parse_mpz_positive(args.n, "N")
            canonical = n_mpz.to_bytes_be()
            n_len = len(canonical)
            pos_msb = args.pos if args.pos_endian == "msb" else (n_len - 1 - args.pos)
            if not 0 <= pos_msb < n_len:
                raise ValueError(f"position out of range for N of {n_len} bytes")
            old_byte = (
                parse_byte_value(args.old_byte) if args.old_byte else canonical[pos_msb]
            )
            new_byte = parse_byte_value(args.new_byte)
            changes = [(pos_msb, old_byte, new_byte)]
            n_hex = args.n
        out_path = args.out
        if not out_path:
            out_path = args.file if args.in_place else (args.file + ".patched")
        outcome = apply_patch_to_file(
            args.file,
            out_path,
            n_hex,
            changes,
            storage_endian=args.storage_endian,
            all_occurrences=bool(args.all_occurrences),
            force=bool(args.force),
            in_place=bool(args.in_place),
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        return emit_error("patch", args, str(exc), TOOL_NAME, TOOL_VERSION)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "patch",
        **outcome.to_dict(),
    }
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    elif outcome.ok:
        print(
            f"patched {outcome.matches} occurrence(s): {outcome.file} -> {outcome.out_file}"
        )
        for rec in outcome.changes:
            print(
                "  offset 0x%X: position %d, %s -> %s"
                % (
                    rec["fileOffset"],
                    rec["positionMsb"],
                    rec["oldByte"],
                    rec["newByte"],
                )
            )
    else:
        print(f"错误: {outcome.error}", file=sys.stderr)
    return 0 if outcome.ok else 1
