"""CLI parser, algorithm discovery and subcommand dispatch."""

from __future__ import annotations

import argparse
import importlib
import json
import pkgutil
import sys
from typing import Any, Callable, Optional, Sequence

from . import args as O
from .constants import TOOL_NAME, TOOL_VERSION
from .gmp import GmpLoadError
from .generic_commands import cmd_factor, cmd_patch


def discover_algorithms() -> list[Any]:
    import algorithms

    mods: list[Any] = []
    for info in pkgutil.iter_modules(algorithms.__path__):
        if info.name.startswith("_"):
            continue
        mod = importlib.import_module("algorithms." + info.name)
        if hasattr(mod, "register"):
            mods.append(mod)
    mods.sort(key=lambda m: getattr(m, "__name__", ""))
    return mods


def cmd_algorithms(args: argparse.Namespace) -> int:
    import json

    import algorithms

    items = []
    for info in pkgutil.iter_modules(algorithms.__path__):
        if info.name.startswith("_"):
            continue
        mod = importlib.import_module("algorithms." + info.name)
        doc = (mod.__doc__ or "").strip().splitlines()
        items.append({"name": info.name, "description": doc[0] if doc else ""})
    sys.stdout.write(
        json.dumps({"ok": True, "command": "algorithms", "algorithms": items}, ensure_ascii=False, separators=(",", ":")) + "\n"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patch_modulus.py",
        description=(
            "PatchModulus: byte-replacement search for modulus-trapdoor public-key "
            "algorithms (RSA / Paillier / Rabin). Hot big-integer arithmetic uses GMP."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1\n"
            "  python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1 -s bit -m auto\n"
            "  python scripts/patch_modulus.py rsa calc-d -e 10001 -n <NEW_N_HEX> -m auto\n"
            "  python scripts/patch_modulus.py rsa export -e 10001 -n <HEX> -p <P> -q <Q> -f pem-pub,pem-priv\n"
            "  python scripts/patch_modulus.py paillier search -n <HEX> -p 1 -m auto\n"
            "  python scripts/patch_modulus.py rabin search -n <HEX> -p 1 -m auto\n"
            "  python scripts/patch_modulus.py factor -n <HEX> -m auto\n"
            "  python scripts/patch_modulus.py patch -f app.bin -n <HEX> -p 1 -N 13 -o app.patched\n"
            "  python scripts/patch_modulus.py selftest\n"
            "Legacy top-level aliases: search -> rsa search, calc-d -> rsa calc-d, export -> rsa export\n"
        ),
    )
    parser.add_argument(
        "--version", "-V", action="version", version=f"{TOOL_NAME} {TOOL_VERSION}"
    )
    sub = parser.add_subparsers(dest="command")

    for mod in discover_algorithms():
        mod.register(sub)

    fp = sub.add_parser("factor", help="factor an integer (shared by all algorithms)")
    O.add_generic_factor_args(fp)
    fp.set_defaults(func=cmd_factor)

    pp = sub.add_parser("patch", help="patch replacement byte(s) into a target file")
    O.add_generic_patch_args(pp)
    pp.set_defaults(func=cmd_patch)

    ap = sub.add_parser("algorithms", help="list available algorithm modules")
    ap.set_defaults(func=cmd_algorithms)

    sp = sub.add_parser("selftest", help="run built-in self tests")
    sp.set_defaults(func=lambda args: _run_selftest())
    return parser


def _run_selftest() -> int:
    from .selftest import run_selftest

    return run_selftest()


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")
            except Exception:
                pass
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if argv and argv[0] in ("search", "calc-d", "export"):
        argv = ["rsa"] + argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    func: Optional[Callable[[argparse.Namespace], int]] = getattr(args, "func", None)
    if func is None:
        parser.parse_args([args.command, "--help"])
        return 0
    try:
        return int(func(args) or 0)
    except GmpLoadError as exc:
        sys.stderr.write(json.dumps({"event": "error", "kind": "gmp_load_error", "message": str(exc)}, ensure_ascii=False, separators=(",", ":")) + "\n")
        return 3
    except BrokenPipeError:
        return 0
