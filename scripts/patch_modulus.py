#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""PatchModulus entrypoint: dispatches algorithm subcommands."""

from __future__ import annotations

import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from patchcrypto.errors import GmpLoadError  # noqa: E402

try:
    from patchcrypto.cli import main  # noqa: E402
except GmpLoadError as exc:
    import json as _json
    sys.stderr.write(_json.dumps({"event": "error", "kind": "gmp_load_error", "message": str(exc)}, ensure_ascii=False, separators=(",", ":")) + "\n")
    raise SystemExit(3)

if __name__ == "__main__":
    raise SystemExit(main())
