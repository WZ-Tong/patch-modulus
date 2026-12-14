"""Diffie-Hellman algorithm module: 1-byte finite-field prime patch to smooth-order DLP."""

from __future__ import annotations

from typing import Any

from patchcrypto.dlp import register_dlp_algorithm


def register(subparsers: Any) -> None:
    register_dlp_algorithm(
        subparsers,
        "dh",
        "Diffie-Hellman one-byte p patch -> smooth-order DLP private x",
    )
