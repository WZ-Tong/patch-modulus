"""GMP backend facade.

Tries the native ctypes GMP binding first (Windows / Linux / macOS library
discovery).  If no native GMP is available, falls back to the pure-Python
implementation in gmp_fallback.py unless PATCH_MODULUS_REQUIRE_GMP=1 is set.
Set PATCH_MODULUS_GMP_FALLBACK=1 to force the pure-Python backend.
"""

from __future__ import annotations

import json
import os
import sys

from .errors import GmpLoadError

_FORCE_FALLBACK = os.environ.get("PATCH_MODULUS_GMP_FALLBACK", "").lower() in (
    "1",
    "true",
    "yes",
    "fallback",
)
_REQUIRE_NATIVE = os.environ.get("PATCH_MODULUS_REQUIRE_GMP", "").lower() in (
    "1",
    "true",
    "yes",
)

_native_error: Exception | None = None
_backend = None
if not _FORCE_FALLBACK:
    try:
        from . import _gmp_native as _backend
    except Exception as exc:
        _native_error = exc
        if _REQUIRE_NATIVE:
            raise
if _backend is None:
    from . import gmp_fallback as _backend
    if _native_error is not None and not _FORCE_FALLBACK:
        sys.stderr.write(
            json.dumps(
                {
                    "event": "warning",
                    "kind": "gmp_fallback",
                    "message": str(_native_error).splitlines()[0],
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n"
        )

for _name in (
    "Mpz",
    "powm",
    "powm_ui",
    "invert",
    "gcd",
    "probab_prime_p",
    "is_probable_prime",
    "gmp_info",
    "normalize_hex",
    "parse_hex_to_bytes",
    "bytes_to_hex",
    "GMP_DLL_PATH",
):
    globals()[_name] = getattr(_backend, _name)

__all__ = [
    "GmpLoadError",
    "Mpz",
    "powm",
    "powm_ui",
    "invert",
    "gcd",
    "probab_prime_p",
    "is_probable_prime",
    "gmp_info",
    "normalize_hex",
    "parse_hex_to_bytes",
    "bytes_to_hex",
    "GMP_DLL_PATH",
]
