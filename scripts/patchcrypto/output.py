"""Shared CLI output / report helpers."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from .gmp import bytes_to_hex
from .constants import TOOL_NAME, TOOL_VERSION
from .patchfile import PatchOutcome, apply_patch_to_file
from .modulus import ModulusResult, ModulusSearchSummary


def emit_event(event: str, **fields: Any) -> None:
    payload = {"event": event}
    payload.update(fields)
    sys.stderr.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")


def write_json(path: Optional[str], data: Any) -> None:
    if not path:
        return
    try:
        Path(path).write_text(
            json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8"
        )
    except OSError as exc:
        emit_event("warning", kind="write_json_failed", path=str(path), error=str(exc))


def hex_case(value: Optional[str], upper: bool) -> Optional[str]:
    if value is None:
        return None
    return value.upper() if upper else value.lower()


def emit_result(args: Any, report: dict[str, Any], text: str) -> int:
    write_json(getattr(args, "json_path", None), report)
    if getattr(args, "format", "json") == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
    return 0


def emit_error(command: str, args: Any, error: str, tool: str = TOOL_NAME, version: str = TOOL_VERSION) -> int:
    report = {
        "tool": tool,
        "version": version,
        "command": command,
        "ok": False,
        "error": error,
    }
    write_json(getattr(args, "json_path", None), report)
    if getattr(args, "format", "json") == "json":
        sys.stdout.write(json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n")
    else:
        print(f"错误: {error}", file=sys.stderr)
    return 1


def parse_byte_value(text: str) -> int:
    t = (text or "").strip()
    low = t.lower()
    if low.startswith("d") and low[1:].isdigit():
        v = int(low[1:], 10)
    else:
        if low.startswith("0x"):
            t = t[2:]
        try:
            v = int(t, 16)
        except ValueError:
            raise ValueError(f"invalid byte value: {text!r}")
    if not 0 <= v <= 255:
        raise ValueError(f"byte value out of range: {text!r}")
    return v


def apply_patch_for_result(
    patch_file: str,
    patch_out: Optional[str],
    modulus_hex: str,
    result: ModulusResult,
    storage_endian: str = "big",
    all_occurrences: bool = False,
    force: bool = False,
) -> PatchOutcome:
    out_path = patch_out or (patch_file + ".patched")
    changes = [(c.position, c.old_byte, c.new_byte) for c in result.changes]
    return apply_patch_to_file(
        patch_file,
        out_path,
        modulus_hex,
        changes,
        storage_endian=storage_endian,
        all_occurrences=all_occurrences,
        force=force,
        in_place=False,
    )
