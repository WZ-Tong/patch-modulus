from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Optional, Sequence

from .gmp import bytes_to_hex, normalize_hex

# Key material export (DER/PEM/JWK/XML/JSON/snippets) and binary patching
# ============================================================================

def _int_from_hex(text: str, name: str = "value") -> int:
    try:
        h = normalize_hex(text)
    except Exception as exc:
        raise ValueError(f"invalid {name}: {exc}")
    return int(h, 16)


def _minimal_bytes(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative integer")
    return value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    data = _minimal_bytes(length)
    return bytes([0x80 | len(data)]) + data


def _der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(content)) + content


def _der_int(value: int) -> bytes:
    if value < 0:
        raise ValueError("DER INTEGER must be non-negative")
    data = _minimal_bytes(value)
    if data[0] & 0x80:
        data = b"\x00" + data
    return _der_tlv(0x02, data)


def _der_seq(*parts: bytes) -> bytes:
    return _der_tlv(0x30, b"".join(parts))


_DER_OID_RSA_ENCRYPTION = bytes.fromhex("06092A864886F70D010101")
_DER_NULL = b"\x05\x00"
_DER_ALG_ID = _der_seq(_DER_OID_RSA_ENCRYPTION, _DER_NULL)


def _der_bitstring(data: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + data)


def _der_octetstring(data: bytes) -> bytes:
    return _der_tlv(0x04, data)


def _pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return (
        "-----BEGIN "
        + label
        + "-----\n"
        + "\n".join(lines)
        + "\n-----END "
        + label
        + "-----\n"
    )


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_uint(value: int) -> str:
    return _b64url(_minimal_bytes(value))


def export_key_formats(
    e_hex: str,
    n_hex: str,
    d_hex: Optional[str] = None,
    p_hex: Optional[str] = None,
    q_hex: Optional[str] = None,
    formats: Sequence[str] = ("pem-pub",),
) -> dict[str, str]:
    e = _int_from_hex(e_hex, "e")
    n = _int_from_hex(n_hex, "n")
    d = _int_from_hex(d_hex, "d") if d_hex else None
    p = _int_from_hex(p_hex, "p") if p_hex else None
    q = _int_from_hex(q_hex, "q") if q_hex else None

    pub_pkcs1_der = _der_seq(_der_int(n), _der_int(e))
    pub_spki_der = _der_seq(_DER_ALG_ID, _der_bitstring(pub_pkcs1_der))

    priv_ready = False
    priv_pkcs1_der: Optional[bytes] = None
    priv_pkcs8_der: Optional[bytes] = None
    dp = dq = qi = None
    if p is not None and q is not None:
        if p <= 1 or q <= 1 or p == q:
            raise ValueError("private key requires distinct primes p and q > 1")
        if p * q != n:
            raise ValueError("p * q != n")
        if d is None:
            phi = (p - 1) * (q - 1)
            try:
                d = pow(e, -1, phi)
            except ValueError:
                raise ValueError("unable to derive d: e is not invertible modulo phi")
        dp = d % (p - 1)
        dq = d % (q - 1)
        try:
            qi = pow(q, -1, p)
        except ValueError:
            try:
                qi = pow(p, -1, q)
                p, q = q, p
                dp, dq = dq, dp
            except ValueError:
                raise ValueError("cannot compute CRT coefficient (gcd(p,q) != 1)")
        priv_pkcs1_der = _der_seq(
            _der_int(0),
            _der_int(n),
            _der_int(e),
            _der_int(d),
            _der_int(p),
            _der_int(q),
            _der_int(dp),
            _der_int(dq),
            _der_int(qi),
        )
        priv_pkcs8_der = _der_seq(
            _der_int(0), _DER_ALG_ID, _der_octetstring(priv_pkcs1_der)
        )
        priv_ready = True

    out: dict[str, str] = {}
    for fmt in formats:
        f = fmt.strip().lower()
        if not f:
            continue
        if f == "pem-pub":
            out[f] = _pem("PUBLIC KEY", pub_spki_der)
        elif f == "pem-pub-pkcs1":
            out[f] = _pem("RSA PUBLIC KEY", pub_pkcs1_der)
        elif f == "pem-priv":
            if not priv_ready:
                raise ValueError("private key export requires --p and --q (and valid --d or derivable d)")
            out[f] = _pem("PRIVATE KEY", priv_pkcs8_der)
        elif f == "pem-priv-pkcs1":
            if not priv_ready:
                raise ValueError("private key export requires --p and --q (and valid --d or derivable d)")
            out[f] = _pem("RSA PRIVATE KEY", priv_pkcs1_der)
        elif f == "der-pub":
            out[f] = base64.b64encode(pub_spki_der).decode("ascii")
        elif f == "der-pub-pkcs1":
            out[f] = base64.b64encode(pub_pkcs1_der).decode("ascii")
        elif f == "der-priv":
            if not priv_ready:
                raise ValueError("private key export requires --p and --q")
            out[f] = base64.b64encode(priv_pkcs8_der).decode("ascii")
        elif f == "der-priv-pkcs1":
            if not priv_ready:
                raise ValueError("private key export requires --p and --q")
            out[f] = base64.b64encode(priv_pkcs1_der).decode("ascii")
        elif f == "jwk-pub":
            out[f] = json.dumps(
                {
                    "kty": "RSA",
                    "n": _b64url_uint(n),
                    "e": _b64url_uint(e),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
        elif f == "jwk-priv":
            if not priv_ready:
                raise ValueError("private JWK requires --p and --q")
            out[f] = json.dumps(
                {
                    "kty": "RSA",
                    "n": _b64url_uint(n),
                    "e": _b64url_uint(e),
                    "d": _b64url_uint(d),
                    "p": _b64url_uint(p),
                    "q": _b64url_uint(q),
                    "dp": _b64url_uint(dp),
                    "dq": _b64url_uint(dq),
                    "qi": _b64url_uint(qi),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )
        elif f in ("xml", "xml-pub"):
            out[f] = (
                "<RSAKeyValue><Modulus>%s</Modulus><Exponent>%s</Exponent></RSAKeyValue>"
                % (
                    base64.b64encode(_minimal_bytes(n)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(e)).decode("ascii"),
                )
            )
        elif f == "xml-priv":
            if not priv_ready:
                raise ValueError("private XML requires --p and --q")
            out[f] = (
                "<RSAKeyValue><Modulus>%s</Modulus><Exponent>%s</Exponent>"
                "<P>%s</P><Q>%s</Q><DP>%s</DP><DQ>%s</DQ><InverseQ>%s</InverseQ>"
                "<D>%s</D></RSAKeyValue>"
                % (
                    base64.b64encode(_minimal_bytes(n)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(e)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(p)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(q)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(dp)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(dq)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(qi)).decode("ascii"),
                    base64.b64encode(_minimal_bytes(d)).decode("ascii"),
                )
            )
        elif f == "python":
            lines = [f"e = 0x{e:x}", f"n = 0x{n:x}"]
            if d is not None:
                lines.append(f"d = 0x{d:x}")
            if p is not None:
                lines.append(f"p = 0x{p:x}")
            if q is not None:
                lines.append(f"q = 0x{q:x}")
            if priv_ready:
                lines.extend(
                    [f"dp = 0x{dp:x}", f"dq = 0x{dq:x}", f"qi = 0x{qi:x}"]
                )
            out[f] = "\n".join(lines) + "\n"
        elif f == "c":
            lines = [f'const char *rsa_e_hex = "{e:X}";', f'const char *rsa_n_hex = "{n:X}";']
            if d is not None:
                lines.append(f'const char *rsa_d_hex = "{d:X}";')
            if p is not None:
                lines.append(f'const char *rsa_p_hex = "{p:X}";')
            if q is not None:
                lines.append(f'const char *rsa_q_hex = "{q:X}";')
            out[f] = "\n".join(lines) + "\n"
        elif f == "hex":
            lines = [f"e = {e:x}", f"n = {n:x}"]
            if d is not None:
                lines.append(f"d = {d:x}")
            if p is not None:
                lines.append(f"p = {p:x}")
            if q is not None:
                lines.append(f"q = {q:x}")
            out[f] = "\n".join(lines) + "\n"
        elif f == "dec":
            lines = [f"e = {e}", f"n = {n}"]
            if d is not None:
                lines.append(f"d = {d}")
            if p is not None:
                lines.append(f"p = {p}")
            if q is not None:
                lines.append(f"q = {q}")
            out[f] = "\n".join(lines) + "\n"
        elif f == "json":
            data: dict[str, Any] = {
                "eHex": format(e, "x"),
                "nHex": format(n, "x"),
            }
            if d is not None:
                data["dHex"] = format(d, "x")
            if p is not None:
                data["pHex"] = format(p, "x")
            if q is not None:
                data["qHex"] = format(q, "x")
            if priv_ready:
                data.update(
                    {
                        "dpHex": format(dp, "x"),
                        "dqHex": format(dq, "x"),
                        "qiHex": format(qi, "x"),
                    }
                )
            out[f] = json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"
        else:
            raise ValueError(f"unknown export format: {fmt}")
    return out


_FORMAT_EXTENSIONS = {
    "pem-pub": "pub.pem",
    "pem-pub-pkcs1": "pub_pkcs1.pem",
    "pem-priv": "priv.pem",
    "pem-priv-pkcs1": "priv_pkcs1.pem",
    "der-pub": "pub.der.b64",
    "der-pub-pkcs1": "pub_pkcs1.der.b64",
    "der-priv": "priv.der.b64",
    "der-priv-pkcs1": "priv_pkcs1.der.b64",
    "jwk-pub": "jwk_pub.json",
    "jwk-priv": "jwk_priv.json",
    "xml": "pub.xml",
    "xml-pub": "pub.xml",
    "xml-priv": "priv.xml",
    "python": "key.py",
    "c": "key.h",
    "hex": "key.hex.txt",
    "dec": "key.dec.txt",
    "json": "key.json",
}


def write_export_files(
    directory: str | Path,
    prefix: str,
    exported: dict[str, str],
) -> list[Path]:
    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for fmt, content in exported.items():
        ext = _FORMAT_EXTENSIONS.get(fmt, fmt + ".txt")
        path = out_dir / f"{prefix}_{ext}"
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
    return written

