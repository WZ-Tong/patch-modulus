"""Schnorr algorithm module: 1-byte public-key y/g patch to small discrete log."""

from __future__ import annotations

from typing import Any

from algorithms.dsa import register_dsa_like


def register(subparsers: Any) -> None:
    register_dsa_like(
        subparsers,
        "schnorr",
        "Schnorr one-byte public-key patch to small discrete log",
    )
