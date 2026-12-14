"""ECDSA algorithm module: 1-byte public-key point patch to a small scalar.

For a small-multiple table d*G (d < 2^Z) this searches one-byte variants of the
SEC1 public key (uncompressed 04||X||Y or compressed 02/03||X) that exactly
match an entry, yielding private scalar d for the patched public key.
The --target gen mode instead searches one-byte variants of the curve
generator G for G'=k*Q and outputs d=k^-1 mod n.
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Any, Optional

from patchcrypto.constants import TOOL_NAME, TOOL_VERSION
from patchcrypto.ec import (
    CURVES,
    build_small_multiples_map,
    ec_mul,
    encode_compressed,
    parse_public_point,
)
from patchcrypto.gmp import normalize_hex, parse_hex_to_bytes
from patchcrypto.modulus import ByteChange, ModulusResult
from patchcrypto.output import apply_patch_for_result, emit_error, write_json, emit_event


def _h(value: Optional[str], upper: bool) -> Optional[str]:
    if value is None:
        return None
    return value.upper() if upper else value.lower()


def _result_text(r: ModulusResult, upper: bool, target: str) -> str:
    d = r.data
    out: list[str] = []
    for ch in r.changes:
        label = "替换公钥字节" if target == "pub" else "替换生成元字节"
        out.append(
            "%s %d ：%02X --> %02X\r\n"
            % (label, ch.position, ch.old_byte & 0xFF, ch.new_byte & 0xFF)
        )
    if target == "pub":
        out.append("new public key: " + _h(r.new_modulus_hex, upper) + "\r\n")
    else:
        out.append("new generator: " + _h(r.new_modulus_hex, upper) + "\r\n")
        out.append("public key: " + _h(d.get("pubHex"), upper) + "\r\n")
    out.append("private scalar: " + _h(d.get("dHex"), upper) + "\r\n")
    out.append("curve: " + str(d.get("curve")) + "\r\n")
    out.append("校验结果：成功！\r\n\r\n")
    return "".join(out)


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
        "curve": d.get("curve"),
        "newTargetHex": _h(r.new_modulus_hex, upper),
        "publicKeyHex": _h(d.get("pubHex"), upper),
        "privateScalarHex": _h(d.get("dHex"), upper),
        "verified": r.verified,
    }


def cmd_search(args: argparse.Namespace) -> int:
    try:
        curve = CURVES[args.curve]
        pub_bytes = parse_hex_to_bytes(args.pub, allow_odd=True)
        target = args.target
        max_bits = int(args.max_bits)
        if max_bits < 1 or max_bits > 16:
            raise ValueError("--max-bits must be in [1, 16]")
        if target == "pub":
            target_bytes = pub_bytes
            mapping = build_small_multiples_map(curve, curve.g, max_bits)
            q_point = None
        else:
            q_point = parse_public_point(curve, pub_bytes)
            if q_point is None:
                raise ValueError("cannot decode public point for --target gen")
            target_bytes = encode_compressed(curve, curve.g)
            mapping = build_small_multiples_map(curve, q_point, max_bits)
        positions: list[int]
        if args.pos is None:
            positions = list(range(len(target_bytes)))
        else:
            p = args.pos
            if p < 0:
                p = len(target_bytes) + p
            if not 0 <= p < len(target_bytes):
                raise ValueError("position out of range for public key bytes")
            positions = [p]
        results: list[ModulusResult] = []
        order = 0
        stop_single = bool(args.first_result) or not bool(getattr(args, "all_results", False))
        for pos in positions:
            old = target_bytes[pos]
            for cand_byte in range(256):
                if cand_byte == old:
                    continue
                arr = bytearray(target_bytes)
                arr[pos] = cand_byte
                cand_bytes = bytes(arr)
                hit = mapping.get(cand_bytes)
                if hit is None:
                    continue
                d_found, point = hit
                if target == "pub":
                    priv = d_found
                    verify_point = point
                    new_target_bytes = cand_bytes
                    pub_hex = new_target_bytes.hex()
                else:
                    k = d_found
                    if math.gcd(k, curve.n) != 1:
                        continue
                    priv = pow(k, -1, curve.n)
                    if ec_mul(priv, point, curve) != q_point:
                        continue
                    new_target_bytes = cand_bytes
                    pub_hex = pub_bytes.hex()
                if priv == 0:
                    continue
                result = ModulusResult(
                    changes=[ByteChange(pos, old, cand_byte)],
                    new_modulus_hex=new_target_bytes.hex(),
                    new_modulus_bits=len(new_target_bytes) * 8,
                    method="small-scalar",
                    is_prime_modulus=True,
                    verified=True,
                    candidate_order=order,
                    data={
                        "target": target,
                        "curve": curve.name,
                        "dHex": format(priv, "x"),
                        "pubHex": pub_hex,
                    },
                )
                order += 1
                results.append(result)
                if stop_single or (args.max_results > 0 and len(results) >= args.max_results):
                    break
            if stop_single or (args.max_results > 0 and len(results) >= args.max_results):
                break
    except ValueError as exc:
        return emit_error("ecdsa search", args, str(exc), TOOL_NAME, TOOL_VERSION)
    upper = bool(args.upper)
    text_parts = [_result_text(r, upper, args.target) for r in results]
    if not results:
        text_parts.append(
            "未找到可一字节匹配小倍数的"
            + ("公钥点" if args.target == "pub" else "生成元")
            + "。"
        )
    else:
        text_parts.append("计算成功总数：%d \r\n" % len(results))
    text = "".join(text_parts)
    report = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "command": "ecdsa search",
        "ok": True,
        "error": None,
        "options": {
            "curve": args.curve,
            "target": args.target,
            "pos": args.pos,
            "maxBits": args.max_bits,
            "publicKeyHex": _h(pub_bytes.hex(), upper),
        },
        "successCount": len(results),
        "results": [_result_dict(r, upper) for r in results],
    }
    exit_code = 0 if results else 1
    write_json(args.json_path, report)
    if args.format == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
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
            original_hex = (
                pub_bytes.hex()
                if args.target == "pub"
                else encode_compressed(curve, curve.g).hex()
            )
            outcome = apply_patch_for_result(
                args.patch_file,
                args.patch_out,
                original_hex,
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


def register(subparsers: Any) -> None:
    p = subparsers.add_parser("ecdsa", help="ECDSA/EC public-key 1-byte patch to small scalar")
    act = p.add_subparsers(dest="ecdsa_action")
    sp = act.add_parser("search", help="search 1-byte public key/generator patch matching small scalar multiple")
    sp.add_argument("--pub", "-P", required=True, help="SEC1 public key hex (04||X||Y or 02/03||X)")
    sp.add_argument("--curve", "-C", choices=sorted(CURVES.keys()), default="secp256k1", help="standard curve")
    sp.add_argument("--target", "-O", choices=["pub", "gen"], default="pub", help="patch public key point or generator G")
    sp.add_argument("--pos", "-p", type=int, default=None, help="byte index to patch (default: all bytes)")
    sp.add_argument("--max-bits", "-Z", type=int, default=12, help="search small scalars 1..2^Z-1 (default 12)")
    sp.add_argument("--all-results", "-r", action="store_true", help="output all matches (default: single result)")
    sp.add_argument("--first-result", "-f", action="store_true", help="deprecated single-result compatibility flag (default)")
    sp.add_argument("--max-results", "-M", type=int, default=0, help="maximum results (0 = unlimited)")
    sp.add_argument("--json", "-j", dest="json_path", default=None, help="write JSON report to file")
    sp.add_argument("--format", "-F", choices=["text", "json"], default="json", help="stdout format")
    sp.add_argument("--upper", "-U", action="store_true", help="upper-case hex output")
    sp.add_argument("--patch-file", "-k", default=None, help="apply result to target file")
    sp.add_argument("--patch-out", "-o", default=None, help="patch output path")
    sp.add_argument("--patch-result-index", "-i", type=int, default=0)
    sp.add_argument("--patch-all", "-b", action="store_true")
    sp.add_argument("--patch-force", "-y", action="store_true")
    sp.add_argument("--patch-storage-endian", "-z", choices=["big", "little"], default="big")
    sp.set_defaults(func=cmd_search)
