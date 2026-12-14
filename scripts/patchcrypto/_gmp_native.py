from __future__ import annotations

import ctypes
import ctypes.util
import os
from ctypes import (
    POINTER,
    byref,
    c_int,
    c_size_t,
    c_ubyte,
    c_ulong,
    c_void_p,
    create_string_buffer,
)
from pathlib import Path

from .errors import GmpLoadError


class _MpzStruct(ctypes.Structure):
    # GMP's __mpz_struct: int _mp_alloc; int _mp_size; mp_limb_t *_mp_d;
    _fields_ = [
        ("_mp_alloc", c_int),
        ("_mp_size", c_int),
        ("_mp_d", c_void_p),
    ]


_MPZ_PTR = POINTER(_MpzStruct)


def _candidate_dlls(explicit: str | None) -> list[str]:
    names = [
        "libgmp-10.dll",
        "libgmp.so.10",
        "libgmp.so",
        "libgmp.dylib",
        "libgmp.10.dylib",
    ]
    out: list[str] = []

    def add(value: object) -> None:
        v = str(value)
        if v and v not in out:
            out.append(v)

    if explicit:
        add(explicit)
    for env_name in ("PATCH_MODULUS_GMP_DLL", "PATCHRSA_GMP_DLL", "GMP_DLL_PATH"):
        val = os.environ.get(env_name)
        if val:
            add(val)
    here = Path(__file__).resolve()
    project_root = here.parent.parent
    script_dir = here.parent
    for base in (script_dir, script_dir / "vendor", project_root, project_root / "vendor"):
        for name in names:
            add(base / name)
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if directory:
            for name in names:
                add(Path(directory) / name)
    # Windows (Git for Windows / MSYS2)
    add(r"C:\Program Files\Git\mingw64\bin\libgmp-10.dll")
    add(r"C:\Program Files\Git\usr\bin\libgmp-10.dll")
    add(r"C:\Program Files (x86)\Git\mingw32\bin\libgmp-10.dll")
    # Linux / BSD
    for p in (
        "/usr/lib/x86_64-linux-gnu/libgmp.so.10",
        "/usr/lib/aarch64-linux-gnu/libgmp.so.10",
        "/usr/lib/arm-linux-gnueabihf/libgmp.so.10",
        "/usr/lib/riscv64-linux-gnu/libgmp.so.10",
        "/usr/lib64/libgmp.so.10",
        "/usr/lib/libgmp.so.10",
        "/usr/local/lib/libgmp.so.10",
        "/lib/x86_64-linux-gnu/libgmp.so.10",
        "/lib/aarch64-linux-gnu/libgmp.so.10",
        "/usr/lib/libgmp.so",
        "/usr/local/lib/libgmp.so",
    ):
        add(p)
    # macOS (Homebrew / MacPorts)
    for p in (
        "/opt/homebrew/lib/libgmp.dylib",
        "/opt/homebrew/opt/gmp/lib/libgmp.dylib",
        "/usr/local/lib/libgmp.dylib",
        "/usr/local/opt/gmp/lib/libgmp.dylib",
        "/opt/local/lib/libgmp.dylib",
    ):
        add(p)
    try:
        found = ctypes.util.find_library("gmp")
        if found:
            add(found)
    except Exception:
        pass
    for name in names:
        add(name)
    return out


def _load_dll(explicit: str | None = None) -> tuple[ctypes.CDLL, str]:
    errors: list[str] = []
    no_external = os.environ.get(
        "PATCH_MODULUS_NO_EXTERNAL_GMP", os.environ.get("PATCHRSA_NO_EXTERNAL_GMP", "")
    ).lower() in ("1", "true", "yes")
    candidates = [] if no_external else _candidate_dlls(explicit)
    for cand in candidates:
        try:
            has_sep = ("/" in cand) or ("\\" in cand) or (os.sep in cand)
            if has_sep and not Path(cand).exists():
                continue
            lib = ctypes.CDLL(cand)
            return lib, cand
        except OSError as exc:
            errors.append(f"{cand}: {exc}")
    raise GmpLoadError(
        "Unable to load native GMP. Install libgmp (apt: libgmp10 / brew: gmp) "
        "or set PATCH_MODULUS_GMP_DLL to a libgmp library. Tried:\n  "
        + "\n  ".join(errors[:10])
    )


_lib, GMP_DLL_PATH = _load_dll()

# Cache exported GMP entry points (avoiding Python name mangling inside classes).
_gmpz_add = getattr(_lib, "__gmpz_add")
_gmpz_add_ui = getattr(_lib, "__gmpz_add_ui")
_gmpz_clear = getattr(_lib, "__gmpz_clear")
_gmpz_cmp = getattr(_lib, "__gmpz_cmp")
_gmpz_cmp_si = getattr(_lib, "__gmpz_cmp_si")
_gmpz_cmp_ui = getattr(_lib, "__gmpz_cmp_ui")
_gmpz_divexact = getattr(_lib, "__gmpz_divexact")
_gmpz_divexact_ui = getattr(_lib, "__gmpz_divexact_ui")
_gmpz_divisible_ui_p = getattr(_lib, "__gmpz_divisible_ui_p")
_gmpz_export = getattr(_lib, "__gmpz_export")
_gmpz_fits_ulong_p = getattr(_lib, "__gmpz_fits_ulong_p")
_gmpz_gcd = getattr(_lib, "__gmpz_gcd")
_gmpz_get_str = getattr(_lib, "__gmpz_get_str")
_gmpz_get_ui = getattr(_lib, "__gmpz_get_ui")
_gmpz_import = getattr(_lib, "__gmpz_import")
_gmpz_init = getattr(_lib, "__gmpz_init")
_gmpz_invert = getattr(_lib, "__gmpz_invert")
_gmpz_mod = getattr(_lib, "__gmpz_mod")
_gmpz_mul = getattr(_lib, "__gmpz_mul")
_gmpz_mul_ui = getattr(_lib, "__gmpz_mul_ui")
_gmpz_neg = getattr(_lib, "__gmpz_neg")
_gmpz_powm = getattr(_lib, "__gmpz_powm")
_gmpz_powm_ui = getattr(_lib, "__gmpz_powm_ui")
_gmpz_probab_prime_p = getattr(_lib, "__gmpz_probab_prime_p")
_gmpz_set = getattr(_lib, "__gmpz_set")
_gmpz_set_si = getattr(_lib, "__gmpz_set_si")
_gmpz_set_str = getattr(_lib, "__gmpz_set_str")
_gmpz_set_ui = getattr(_lib, "__gmpz_set_ui")
_gmpz_sizeinbase = getattr(_lib, "__gmpz_sizeinbase")
_gmpz_sub = getattr(_lib, "__gmpz_sub")
_gmpz_sub_ui = getattr(_lib, "__gmpz_sub_ui")
_gmpz_tdiv_q_ui = getattr(_lib, "__gmpz_tdiv_q_ui")
_gmpz_tdiv_qr = getattr(_lib, "__gmpz_tdiv_qr")


def _bind() -> None:
    fn = _gmpz_init
    fn.argtypes = [_MPZ_PTR]
    fn.restype = None

    fn = _gmpz_clear
    fn.argtypes = [_MPZ_PTR]
    fn.restype = None

    fn = _gmpz_set_str
    fn.argtypes = [_MPZ_PTR, ctypes.c_char_p, c_int]
    fn.restype = c_int

    fn = _gmpz_get_str
    fn.argtypes = [c_void_p, c_int, _MPZ_PTR]
    fn.restype = c_void_p

    fn = _gmpz_sizeinbase
    fn.argtypes = [_MPZ_PTR, c_int]
    fn.restype = c_size_t

    fn = _gmpz_export
    fn.argtypes = [c_void_p, POINTER(c_size_t), c_int, c_size_t, c_int, c_size_t, _MPZ_PTR]
    fn.restype = c_void_p

    fn = _gmpz_import
    fn.argtypes = [_MPZ_PTR, c_size_t, c_int, c_size_t, c_int, c_size_t, c_void_p]
    fn.restype = None

    fn = _gmpz_probab_prime_p
    fn.argtypes = [_MPZ_PTR, c_int]
    fn.restype = c_int

    fn = _gmpz_powm
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_powm_ui
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, c_ulong, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_invert
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = c_int

    fn = _gmpz_gcd
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_cmp
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR]
    fn.restype = c_int

    fn = _gmpz_cmp_ui
    fn.argtypes = [_MPZ_PTR, c_ulong]
    fn.restype = c_int

    fn = _gmpz_cmp_si
    fn.argtypes = [_MPZ_PTR, ctypes.c_long]
    fn.restype = c_int

    fn = _gmpz_set_ui
    fn.argtypes = [_MPZ_PTR, c_ulong]
    fn.restype = None

    fn = _gmpz_set_si
    fn.argtypes = [_MPZ_PTR, ctypes.c_long]
    fn.restype = None

    fn = _gmpz_set
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_add_ui
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, c_ulong]
    fn.restype = None

    fn = _gmpz_sub_ui
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, c_ulong]
    fn.restype = None

    fn = _gmpz_add
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_sub
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_mul
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_mul_ui
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, c_ulong]
    fn.restype = None

    fn = _gmpz_mod
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_tdiv_q_ui
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, c_ulong]
    fn.restype = c_ulong

    fn = _gmpz_tdiv_qr
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_divexact_ui
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, c_ulong]
    fn.restype = None

    fn = _gmpz_divexact
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR, _MPZ_PTR]
    fn.restype = None

    fn = _gmpz_divisible_ui_p
    fn.argtypes = [_MPZ_PTR, c_ulong]
    fn.restype = c_int

    fn = _gmpz_get_ui
    fn.argtypes = [_MPZ_PTR]
    fn.restype = c_ulong

    fn = _gmpz_fits_ulong_p
    fn.argtypes = [_MPZ_PTR]
    fn.restype = c_int

    fn = _gmpz_neg
    fn.argtypes = [_MPZ_PTR, _MPZ_PTR]
    fn.restype = None


_bind()


def gmp_info() -> dict:
    return {"dll": GMP_DLL_PATH}


def normalize_hex(text: str) -> str:
    if text is None:
        raise ValueError("empty hex string")
    out: list[str] = []
    i = 0
    s = text.strip()
    while i < len(s):
        c = s[i]
        if c.isspace() or c in "_:-,;":
            i += 1
            continue
        if c == "0" and i + 1 < len(s) and s[i + 1] in "xX":
            i += 2
            continue
        if c in "0123456789abcdefABCDEF":
            out.append(c)
            i += 1
            continue
        raise ValueError(f"invalid hex character: {c!r}")
    if not out:
        raise ValueError("empty hex string")
    return "".join(out)


def parse_hex_to_bytes(text: str, allow_odd: bool = True) -> bytes:
    h = normalize_hex(text)
    if len(h) % 2:
        if not allow_odd:
            raise ValueError("hex string must have even length")
        h = "0" + h
    return bytes.fromhex(h)


def bytes_to_hex(data: bytes, upper: bool = True) -> str:
    s = data.hex()
    return s.upper() if upper else s


class Mpz:
    """Thin RAII wrapper around a GMP mpz_t."""

    __slots__ = ("_v", "_closed")

    def __init__(self, value: int | str | "Mpz" | None = None):
        self._v = _MpzStruct()
        _gmpz_init(byref(self._v))
        self._closed = False
        if value is not None:
            self.set(value)

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    def close(self) -> None:
        if not getattr(self, "_closed", True):
            _gmpz_clear(byref(self._v))
            self._closed = True

    def __enter__(self) -> "Mpz":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _p(self):
        if self._closed:
            raise RuntimeError("Mpz already closed")
        return byref(self._v)

    def copy(self) -> "Mpz":
        z = Mpz()
        _gmpz_set(byref(z._v), self._p())
        return z

    # ---- assignment / conversion -------------------------------------
    def set(self, value: int | str | "Mpz", base: int = 16) -> "Mpz":
        if isinstance(value, Mpz):
            _gmpz_set(self._p(), value._p())
        elif isinstance(value, int):
            if value < 0:
                raise ValueError("negative int not supported by set(); use set_str")
            h = format(value, "X")
            rc = _gmpz_set_str(self._p(), h.encode("ascii"), 16)
            if rc != 0:
                raise ValueError(f"mpz_set_str failed for {value}")
        elif isinstance(value, str):
            h = normalize_hex(value) if base == 16 else value.strip()
            rc = _gmpz_set_str(self._p(), h.encode("ascii"), base)
            if rc != 0:
                raise ValueError(f"invalid base-{base} integer: {value!r}")
        else:
            raise TypeError("unsupported Mpz value type")
        return self

    @classmethod
    def from_int(cls, value: int) -> "Mpz":
        z = cls()
        z.set(value)
        return z

    @classmethod
    def from_hex(cls, text: str) -> "Mpz":
        z = cls()
        z.set(text)
        return z

    @classmethod
    def from_bytes_be(cls, data: bytes) -> "Mpz":
        z = cls()
        if data:
            buf = (c_ubyte * len(data)).from_buffer_copy(data)
            _gmpz_import(byref(z._v), len(data), 1, 1, 0, 0, buf)
        return z

    @classmethod
    def from_bytes_le(cls, data: bytes) -> "Mpz":
        z = cls()
        if data:
            buf = (c_ubyte * len(data)).from_buffer_copy(data)
            _gmpz_import(byref(z._v), len(data), -1, 1, 0, 0, buf)
        return z

    def set_ui(self, value: int) -> "Mpz":
        _gmpz_set_ui(self._p(), c_ulong(value))
        return self

    def to_int(self) -> int:
        s = self.get_str(16, upper=True)
        return int(s, 16)

    def get_str(self, base: int = 16, upper: bool = False) -> str:
        if self.is_zero():
            return "0"
        digits = int(_gmpz_sizeinbase(self._p(), base))
        buf = create_string_buffer(digits + 4)
        _gmpz_get_str(ctypes.cast(buf, c_void_p), base, self._p())
        s = buf.value.decode("ascii")
        if base == 16:
            s = s.upper() if upper else s.lower()
        return s

    def to_bytes_be(self) -> bytes:
        if self.is_zero():
            return b"\x00"
        bits = self.bit_length()
        size = (bits + 7) // 8
        buf = (c_ubyte * size)()
        count = c_size_t()
        _gmpz_export(buf, byref(count), 1, 1, 0, 0, self._p())
        return bytes(buf[: count.value])

    def to_bytes_le(self) -> bytes:
        if self.is_zero():
            return b"\x00"
        bits = self.bit_length()
        size = (bits + 7) // 8
        buf = (c_ubyte * size)()
        count = c_size_t()
        _gmpz_export(buf, byref(count), -1, 1, 0, 0, self._p())
        return bytes(buf[: count.value])

    def bit_length(self) -> int:
        if self.is_zero():
            return 0
        # sizeinbase for power-of-two base is exact per GMP docs.
        return int(_gmpz_sizeinbase(self._p(), 2))

    def is_zero(self) -> bool:
        return self._v._mp_size == 0

    def is_negative(self) -> bool:
        return self._v._mp_size < 0

    def fits_ulong(self) -> bool:
        return bool(_gmpz_fits_ulong_p(self._p()))

    def get_ui(self) -> int:
        return int(_gmpz_get_ui(self._p()))

    # ---- comparisons --------------------------------------------------
    def cmp(self, other: "Mpz") -> int:
        return int(_gmpz_cmp(self._p(), other._p()))

    def cmp_ui(self, v: int) -> int:
        return int(_gmpz_cmp_ui(self._p(), c_ulong(v)))

    def __eq__(self, other) -> bool:
        if isinstance(other, Mpz):
            return self.cmp(other) == 0
        if isinstance(other, int):
            return self.to_int() == other
        return NotImplemented

    def __lt__(self, other) -> bool:
        if isinstance(other, Mpz):
            return self.cmp(other) < 0
        return self.to_int() < int(other)

    def __repr__(self) -> str:
        return f"Mpz(0x{self.get_str(16)})"

    # ---- arithmetic ---------------------------------------------------
    def add_ui(self, value: int) -> "Mpz":
        out = Mpz()
        _gmpz_add_ui(byref(out._v), self._p(), c_ulong(value))
        return out

    def sub_ui(self, value: int) -> "Mpz":
        out = Mpz()
        _gmpz_sub_ui(byref(out._v), self._p(), c_ulong(value))
        return out

    def add(self, other: "Mpz") -> "Mpz":
        out = Mpz()
        _gmpz_add(byref(out._v), self._p(), other._p())
        return out

    def sub(self, other: "Mpz") -> "Mpz":
        out = Mpz()
        _gmpz_sub(byref(out._v), self._p(), other._p())
        return out

    def mul(self, other: "Mpz") -> "Mpz":
        out = Mpz()
        _gmpz_mul(byref(out._v), self._p(), other._p())
        return out

    def mul_ui(self, value: int) -> "Mpz":
        out = Mpz()
        _gmpz_mul_ui(byref(out._v), self._p(), c_ulong(value))
        return out

    def mod(self, modulus: "Mpz") -> "Mpz":
        out = Mpz()
        _gmpz_mod(byref(out._v), self._p(), modulus._p())
        return out

    def neg(self) -> "Mpz":
        out = Mpz()
        _gmpz_neg(byref(out._v), self._p())
        return out

    def divisible_ui(self, value: int) -> bool:
        return bool(_gmpz_divisible_ui_p(self._p(), c_ulong(value)))

    def divexact_ui(self, value: int) -> "Mpz":
        out = Mpz()
        _gmpz_divexact_ui(byref(out._v), self._p(), c_ulong(value))
        return out

    def tdiv_q_ui(self, value: int) -> tuple["Mpz", int]:
        out = Mpz()
        rem = int(_gmpz_tdiv_q_ui(byref(out._v), self._p(), c_ulong(value)))
        return out, rem

    def tdiv_qr(self, divisor: "Mpz") -> tuple["Mpz", "Mpz"]:
        q = Mpz()
        r = Mpz()
        _gmpz_tdiv_qr(byref(q._v), byref(r._v), self._p(), divisor._p())
        return q, r

    def divexact(self, divisor: "Mpz") -> "Mpz":
        out = Mpz()
        _gmpz_divexact(byref(out._v), self._p(), divisor._p())
        return out


# ---- module-level helpers ------------------------------------------------
def powm(base: Mpz, exp: Mpz, mod: Mpz) -> Mpz:
    out = Mpz()
    _gmpz_powm(byref(out._v), base._p(), exp._p(), mod._p())
    return out


def powm_ui(base: Mpz, exp: int, mod: Mpz) -> Mpz:
    out = Mpz()
    _gmpz_powm_ui(byref(out._v), base._p(), c_ulong(exp), mod._p())
    return out


def invert(a: Mpz, modulus: Mpz) -> Mpz | None:
    out = Mpz()
    ok = _gmpz_invert(byref(out._v), a._p(), modulus._p())
    if not ok:
        out.close()
        return None
    return out


def gcd(a: Mpz, b: Mpz) -> Mpz:
    out = Mpz()
    _gmpz_gcd(byref(out._v), a._p(), b._p())
    return out


def probab_prime_p(n: Mpz, reps: int = 25) -> int:
    """0 = definitely composite, 1 = probably prime, 2 = definitely prime."""
    return int(_gmpz_probab_prime_p(n._p(), c_int(reps)))


def is_probable_prime(n: Mpz, reps: int = 25) -> bool:
    return probab_prime_p(n, reps) > 0


# ============================================================================
