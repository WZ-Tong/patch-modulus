from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence

from .numeric import parse_mpz_positive

@dataclass
class PatchOutcome:
    ok: bool
    file: str
    out_file: str
    storage_endian: str
    matches: int
    changed_offsets: list[int]
    changes: list[dict[str, Any]]
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "file": self.file,
            "outFile": self.out_file,
            "storageEndian": self.storage_endian,
            "matches": self.matches,
            "changedOffsets": self.changed_offsets,
            "changes": self.changes,
            "error": self.error,
        }


def apply_patch_to_file(
    input_path: str | Path,
    output_path: str | Path,
    n_hex: str,
    changes: Sequence[tuple[int, int, int]],
    storage_endian: str = "big",
    all_occurrences: bool = False,
    force: bool = False,
    in_place: bool = False,
) -> PatchOutcome:
    """Patch bytes of N stored in a file.

    changes: sequence of (position_msb, old_byte, new_byte) using canonical
    big-endian minimal N bytes; position_msb is counted from the MSB (index 0).
    """
    in_path = Path(input_path)
    out_path = Path(output_path)
    data = bytearray(in_path.read_bytes())
    n_mpz = parse_mpz_positive(n_hex, "N")
    canonical = n_mpz.to_bytes_be()
    n_len = len(canonical)
    if storage_endian not in ("big", "little"):
        raise ValueError("storage_endian must be big or little")
    if not changes:
        raise ValueError("no changes supplied")

    norm_changes: list[tuple[int, int, int]] = []
    for pos_msb, old_byte, new_byte in changes:
        if not 0 <= pos_msb < n_len:
            raise ValueError(f"position {pos_msb} out of range for N of {n_len} bytes")
        expected_old = canonical[pos_msb]
        if old_byte is None:
            old_byte = expected_old
        old_byte &= 0xFF
        new_byte &= 0xFF
        if not force and old_byte != expected_old:
            raise ValueError(
                f"old byte mismatch at position {pos_msb}: N has {expected_old:02X}, got {old_byte:02X}"
            )
        norm_changes.append((pos_msb, expected_old, new_byte))

    # Ensure no two changes target the same position (unless same new byte, reject).
    seen_pos: set[int] = set()
    for pos_msb, _, _ in norm_changes:
        if pos_msb in seen_pos:
            raise ValueError("duplicate patch position")
        seen_pos.add(pos_msb)

    if storage_endian == "big":
        pattern = bytes(canonical)
    else:
        pattern = bytes(reversed(canonical))

    # Find all occurrences (non-overlapping search).
    occurrences: list[int] = []
    start = 0
    while True:
        idx = data.find(pattern, start)
        if idx < 0:
            break
        occurrences.append(idx)
        start = idx + len(pattern)
        if not all_occurrences:
            break
    if not occurrences:
        return PatchOutcome(
            ok=False,
            file=str(in_path),
            out_file=str(out_path),
            storage_endian=storage_endian,
            matches=0,
            changed_offsets=[],
            changes=[],
            error="original N byte sequence not found in target file"
        )

    changed_offsets: list[int] = []
    change_records: list[dict[str, Any]] = []
    for occ in occurrences:
        for pos_msb, old_byte, new_byte in norm_changes:
            if storage_endian == "big":
                delta = pos_msb
            else:
                delta = n_len - 1 - pos_msb
            off = occ + delta
            actual = data[off]
            if actual != old_byte:
                if force:
                    pass
                else:
                    return PatchOutcome(
                        ok=False,
                        file=str(in_path),
                        out_file=str(out_path),
                        storage_endian=storage_endian,
                        matches=len(occurrences),
                        changed_offsets=changed_offsets,
                        changes=change_records,
                        error=(
                            f"file byte at offset {off} is {actual:02X}, expected {old_byte:02X} "
                            "(use --force to patch anyway)"
                        ),
                    )
            data[off] = new_byte
            changed_offsets.append(off)
            change_records.append(
                {
                    "positionMsb": pos_msb,
                    "fileOffset": off,
                    "oldByte": f"{old_byte:02X}",
                    "newByte": f"{new_byte:02X}",
                }
            )

    if out_path.resolve() == in_path.resolve() and not in_place:
        return PatchOutcome(
            ok=False,
            file=str(in_path),
            out_file=str(out_path),
            storage_endian=storage_endian,
            matches=len(occurrences),
            changed_offsets=changed_offsets,
            changes=change_records,
            error="output path equals input path; pass --in-place explicitly",
        )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.resolve() == in_path.resolve():
        tmp = out_path.with_name(out_path.name + f".{os.getpid()}.tmp")
        tmp.write_bytes(bytes(data))
        os.replace(tmp, out_path)
    else:
        out_path.write_bytes(bytes(data))
    return PatchOutcome(
        ok=True,
        file=str(in_path),
        out_file=str(out_path),
        storage_endian=storage_endian,
        matches=len(occurrences),
        changed_offsets=changed_offsets,
        changes=change_records,
    )


# ============================================================================
