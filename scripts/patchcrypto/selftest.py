"""Built-in self tests for patch-modulus."""

from __future__ import annotations

import contextlib
import io
import json
import math
import shutil
import tempfile
from pathlib import Path

from .constants import DEFAULT_E_HEX, DEFAULT_N_HEX, TOOL_NAME, TOOL_VERSION
from .gmp import Mpz, gmp_info, invert, powm, probab_prime_p
from .keyio import export_key_formats
from .modulus import (
    ModulusSearchOptions,
    build_candidates,
    run_modulus_search,
    solve_single_modulus,
)
from .numeric import factor_int_full, parse_mpz_positive, primes_up_to
from .patchfile import apply_patch_to_file
from algorithms.gm import GMContext, GMScheme
from algorithms.paillier import PaillierContext, PaillierScheme
from algorithms.rabin import RabinScheme
from algorithms.rsa import RSAContext, RSAScheme, _summary_legacy_text
from patchcrypto.dlp import DlpContext, DlpScheme


def _check(cond: bool, message: str) -> None:
    if not cond:
        raise AssertionError(message)


def _decrypt_paillier_check(n_hex: str, lam_hex: str, mu_hex: str, g_hex: str) -> bool:
    n = int(n_hex, 16)
    lam = int(lam_hex, 16)
    mu = int(mu_hex, 16)
    g = int(g_hex, 16)
    n2 = n * n
    m = 42 % n
    r = 2
    while math.gcd(r, n) != 1:
        r += 1
    c = (pow(g, m, n2) * pow(r, n, n2)) % n2
    x = pow(c, lam, n2)
    lval = (x - 1) // n
    recovered = (lval * mu) % n
    return recovered == m


def run_selftest() -> int:
    print(f"{TOOL_NAME} {TOOL_VERSION} selftest")
    print("GMP:", gmp_info())

    # 1. GMP primitives
    z = Mpz.from_hex(DEFAULT_N_HEX)
    _check(z.bit_length() == 491, "default N bit length")
    _check(len(z.to_bytes_be()) == 62, "default N bytes")
    _check(z.to_bytes_be()[:3].hex() == "07d90c", "big-endian export order")
    _check(Mpz.from_bytes_be(z.to_bytes_be()).cmp(z) == 0, "import/export roundtrip")
    inv = invert(Mpz.from_int(3), Mpz.from_int(11))
    _check(inv is not None and inv.cmp_ui(4) == 0, "mod inverse")
    _check(powm(Mpz.from_int(2), Mpz.from_int(10), Mpz.from_int(1000)).cmp_ui(24) == 0, "powm")
    _check(len(primes_up_to(251)) == 54 and primes_up_to(251)[-1] == 251, "sieve")
    _check(primes_up_to(100, order="desc")[:3] == [97, 89, 83], "descending prime order")
    from .primes_live import LazyPrimeSequence
    lazy = LazyPrimeSequence(1000000, descending=True)
    _check(len(lazy) == 78498 and next(iter(lazy)) == 999983, "lazy descending primes")

    # 2. RSA default sample parity (10 results at position 1)
    e_mpz = parse_mpz_positive(DEFAULT_E_HEX, "E")
    rsa_ctx = RSAContext(e_mpz=e_mpz, verify_extra=False, use_lambda=False)
    opt = ModulusSearchOptions(
        modulus_hex=DEFAULT_N_HEX,
        start_position=1,
        strategy="full",
        output_all_for_byte=True,
        auto_next_byte=False,
        factor_mode="small",
        prime_limit=251,
        mr_rounds=25,
        threads=1,
    )
    summary = run_modulus_search(opt, RSAScheme(), rsa_ctx)
    _check(summary.ok, "default search ok")
    _check(len(summary.results) == 10, f"expected 10 results got {len(summary.results)}")
    expected_bytes = [0x13, 0x1E, 0x57, 0x6A, 0x75, 0x77, 0x91, 0x96, 0xC6, 0xEE]
    got_bytes = [r.changes[0].new_byte for r in summary.results]
    _check(got_bytes == expected_bytes, f"candidate bytes mismatch: {got_bytes}")
    _check(summary.results[0].method == "prime", "candidate 13 prime")
    _check(summary.results[1].method == "small-prime", "candidate 1E small-prime")
    _check(summary.results[1].data.get("pHex") == "5", "candidate 1E P=5")
    prime_cands = [r.changes[0].new_byte for r in summary.results if r.method == "prime"]
    _check(prime_cands == [0x13, 0x75, 0xEE], f"prime candidates: {prime_cands}")

    n_bytes = Mpz.from_hex(DEFAULT_N_HEX).to_bytes_be()
    e_int = 0x10001
    for r in summary.results:
        m_int = int(r.new_modulus_hex, 16)
        d_int = int(r.data["dHex"], 16)
        _check(
            pow(pow(19, e_int, m_int), d_int, m_int) == 19 % m_int,
            "RSA verify base 19",
        )
        mb = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big")
        ch = r.changes[0]
        _check(ch.position == 1 and ch.old_byte == 0xD9, "change position")
        _check(mb[1] == ch.new_byte and mb[:1] == n_bytes[:1] and mb[2:] == n_bytes[2:], "only target byte changed")
        if r.is_prime_modulus:
            _check((e_int * d_int) % (m_int - 1) == 1, "prime modulus inversion")
    legacy = _summary_legacy_text(summary, False)
    _check("替换位置 1 ：D9 --> 13\r\n" in legacy, "legacy change line")
    _check("new N: " in legacy and "new P: 5\r\n" in legacy, "legacy N/P lines")
    _check("校验结果：成功！" in legacy, "legacy verify line")
    _check("计算成功总数：10" in legacy, "legacy summary")
    _check("素数集：2~251 区间内的素数" in legacy and "素数个数：54" in legacy, "legacy prime info")

    # 3. Multi-thread determinism
    opt_mt = ModulusSearchOptions(
        modulus_hex=DEFAULT_N_HEX,
        start_position=1,
        strategy="full",
        output_all_for_byte=True,
        auto_next_byte=False,
        factor_mode="small",
        prime_limit=251,
        mr_rounds=25,
        threads=4,
    )
    mt_summary = run_modulus_search(opt_mt, RSAScheme(), rsa_ctx)
    st_sig = [(r.changes[0].new_byte, r.method, r.data["dHex"]) for r in summary.results]
    mt_sig = [(r.changes[0].new_byte, r.method, r.data["dHex"]) for r in mt_summary.results]
    _check(st_sig == mt_sig, "multi-thread deterministic parity")

    # 4. Nibble strategy
    opt_nib = ModulusSearchOptions(
        modulus_hex=DEFAULT_N_HEX,
        start_position=1,
        strategy="nibble",
        output_all_for_byte=True,
        auto_next_byte=False,
        factor_mode="small",
        prime_limit=251,
        mr_rounds=25,
        threads=2,
    )
    nib_summary = run_modulus_search(opt_nib, RSAScheme(), rsa_ctx)
    allowed = set(build_candidates(0xD9, opt_nib))
    _check(len(allowed) == 30, "nibble candidates count")
    _check(all(r.changes[0].new_byte in allowed for r in nib_summary.results), "nibble result membership")

    # 5. calc-d / solve_single_modulus for RSA
    res_prime = summary.results[0]
    n_prime = parse_mpz_positive(res_prime.new_modulus_hex, "new N")
    cd = solve_single_modulus(n_prime, RSAScheme(), rsa_ctx, "small", 251, None, 25, 3000.0)
    _check(cd is not None and cd.is_prime_modulus and cd.data["dHex"] == res_prime.data["dHex"], "RSA calc-d prime")
    res_fac = summary.results[1]
    n_fac = parse_mpz_positive(res_fac.new_modulus_hex, "new N")
    cd2 = solve_single_modulus(n_fac, RSAScheme(), rsa_ctx, "small", 251, None, 25, 3000.0)
    _check(cd2 is not None and not cd2.is_prime_modulus and cd2.data["dHex"] == res_fac.data["dHex"], "RSA calc-d factor")
    _check(cd2.data.get("pHex") == "5", "RSA calc-d P=5")

    # 6. Enhanced factor methods
    p = 1000003
    q = 1000033
    semiprime = p * q
    out_pollard = factor_int_full(semiprime, "pollard", [], 25, 3000)
    _check(out_pollard.complete and sorted(x[0] for x in out_pollard.factors) == [p, q], "pollard rho")
    out_fermat = factor_int_full(semiprime, "fermat", [], 25, 3000)
    _check(out_fermat.complete and sorted(x[0] for x in out_fermat.factors) == [p, q], "fermat")
    p1, q1 = 1009, 1000003
    out_p1 = factor_int_full(p1 * q1, "pollard-p1", [], 25, 3000)
    _check(out_p1.complete and sorted(x[0] for x in out_p1.factors) == [p1, q1], "pollard p-1")
    out_auto = factor_int_full(semiprime, "auto", primes_up_to(251), 25, 3000)
    _check(out_auto.complete and out_auto.is_consistent(), "auto factor consistency")
    _check(sorted(x[0] for x in out_auto.factors) == [p, q], "auto factor")
    _check(out_auto.phi_int() == (p - 1) * (q - 1), "phi")
    _check(out_auto.lambda_int() == math.lcm(p - 1, q - 1), "lambda")

    # 7. RSA key exports
    e_exp = 65537
    d_exp = pow(e_exp, -1, (p - 1) * (q - 1))
    ex_formats = [
        "pem-pub", "pem-pub-pkcs1", "pem-priv", "pem-priv-pkcs1",
        "der-pub", "der-pub-pkcs1", "der-priv", "der-priv-pkcs1",
        "jwk-pub", "jwk-priv", "xml", "xml-pub", "xml-priv",
        "python", "c", "hex", "dec", "json",
    ]
    exported = export_key_formats(
        format(e_exp, "x"), format(semiprime, "x"),
        d_hex=format(d_exp, "x"), p_hex=format(p, "x"), q_hex=format(q, "x"),
        formats=ex_formats,
    )
    _check(exported["pem-pub"].startswith("-----BEGIN PUBLIC KEY-----\n"), "pem public")
    _check(exported["pem-pub-pkcs1"].startswith("-----BEGIN RSA PUBLIC KEY-----"), "pem pkcs1 public")
    _check(exported["pem-priv"].startswith("-----BEGIN PRIVATE KEY-----\n"), "pem private pkcs8")
    _check(exported["pem-priv-pkcs1"].startswith("-----BEGIN RSA PRIVATE KEY-----"), "pem private pkcs1")
    jwk = json.loads(exported["jwk-priv"])
    _check(jwk["kty"] == "RSA" and "d" in jwk and "qi" in jwk, "jwk private")
    _check("<RSAKeyValue><Modulus>" in exported["xml"], "xml public")
    _check("<InverseQ>" in exported["xml-priv"], "xml private")
    _check("n = 0x" in exported["python"], "python snippet")

    # 8. Binary patching (big and little storage)
    tmpdir = Path(tempfile.mkdtemp(prefix="patch_modulus_selftest_"))
    try:
        target = tmpdir / "target.bin"
        out = tmpdir / "out.bin"
        target.write_bytes(b"\xAA\xBB" + n_bytes + b"\xCC")
        old_byte = n_bytes[1]
        new_byte = (old_byte + 1) & 0xFF
        outcome = apply_patch_to_file(
            target, out, DEFAULT_N_HEX, [(1, old_byte, new_byte)], storage_endian="big"
        )
        _check(outcome.ok and outcome.matches == 1, f"patch big: {outcome.error}")
        _check(outcome.changed_offsets == [3], "patch big offset")
        patched = out.read_bytes()
        _check(patched[0:2] == b"\xAA\xBB" and patched[3] == new_byte, "patched bytes")
        _check(patched[2 + len(n_bytes):] == b"\xCC", "patched tail")

        target_le = tmpdir / "target_le.bin"
        out_le = tmpdir / "out_le.bin"
        target_le.write_bytes(b"\x00" + n_bytes[::-1] + b"\xFF")
        outcome_le = apply_patch_to_file(
            target_le, out_le, DEFAULT_N_HEX, [(1, old_byte, new_byte)], storage_endian="little"
        )
        _check(outcome_le.ok and outcome_le.matches == 1, f"patch little: {outcome_le.error}")
        off = 1 + (len(n_bytes) - 1 - 1)
        _check(outcome_le.changed_offsets == [off], "patch little offset")
        _check(out_le.read_bytes()[off] == new_byte, "patch little byte")
    finally:
        shutil.rmtree(str(tmpdir), ignore_errors=True)

    # 9. Two-byte search smoke
    opt_two = ModulusSearchOptions(
        modulus_hex="7FFFFFFF",
        start_position=1,
        second_position=2,
        strategy="bit",
        output_all_for_byte=True,
        auto_next_byte=False,
        factor_mode="small",
        prime_limit=251,
        mr_rounds=25,
        threads=1,
    )
    two_summary = run_modulus_search(opt_two, RSAScheme(), rsa_ctx)
    _check(two_summary.ok and two_summary.results, "two-byte search results")
    for r in two_summary.results:
        _check(len(r.changes) == 2, "two changes")
        m_int = int(r.new_modulus_hex, 16)
        d_int = int(r.data["dHex"], 16)
        _check(pow(pow(19, 65537, m_int), d_int, m_int) == 19 % m_int, "two-byte RSA verify")

    # 10. Paillier: composite and prime modulus material + decrypt check
    pa_ctx = PaillierContext()
    n_pa = parse_mpz_positive(format(1009 * 1013, "x"), "paillier N")
    pa_res = solve_single_modulus(n_pa, PaillierScheme(), pa_ctx, "auto", 251, None, 25, 3000.0)
    _check(pa_res is not None, "paillier composite calc")
    _check(
        _decrypt_paillier_check(
            pa_res.new_modulus_hex,
            pa_res.data["lambdaHex"],
            pa_res.data["muHex"],
            pa_res.data["gHex"],
        ),
        "paillier composite decrypt",
    )
    n_pa_prime = parse_mpz_positive(format(1000003, "x"), "paillier prime")
    pa_prime = solve_single_modulus(n_pa_prime, PaillierScheme(), pa_ctx, "none", 251, None, 25, 3000.0)
    _check(pa_prime is not None and pa_prime.is_prime_modulus, "paillier prime modulus")
    _check(
        _decrypt_paillier_check(
            pa_prime.new_modulus_hex,
            pa_prime.data["lambdaHex"],
            pa_prime.data["muHex"],
            pa_prime.data["gHex"],
        ),
        "paillier prime decrypt",
    )

    # 11. Rabin: semiprime and prime factors
    n_rabin = parse_mpz_positive(format(1009 * 1013, "x"), "rabin N")
    rb = solve_single_modulus(n_rabin, RabinScheme(), None, "auto", 251, None, 25, 3000.0)
    _check(rb is not None and rb.data.get("pHex") == format(1009, "x"), "rabin factors")
    rb_prime = solve_single_modulus(n_pa_prime, RabinScheme(), None, "none", 251, None, 25, 3000.0)
    _check(rb_prime is not None and rb_prime.is_prime_modulus, "rabin prime modulus")

    # 12. Paillier/Rabin search-engine hook smoke tests
    small_n = format(1009 * 1000003, "x")
    pa_opt = ModulusSearchOptions(
        modulus_hex=small_n,
        start_position=1,
        strategy="full",
        output_all_for_byte=False,
        auto_next_byte=False,
        factor_mode="auto",
        prime_limit=251,
        mr_rounds=25,
        threads=1,
    )
    pa_search = run_modulus_search(pa_opt, PaillierScheme(), PaillierContext())
    _check(pa_search.ok and pa_search.results, "paillier search smoke")
    for r in pa_search.results:
        _check(
            _decrypt_paillier_check(
                r.new_modulus_hex,
                r.data["lambdaHex"],
                r.data["muHex"],
                r.data["gHex"],
            ),
            "paillier search decrypt",
        )
    rb_opt = ModulusSearchOptions(
        modulus_hex=small_n,
        start_position=1,
        strategy="full",
        output_all_for_byte=False,
        auto_next_byte=False,
        factor_mode="auto",
        prime_limit=251,
        mr_rounds=25,
        threads=1,
    )
    rb_search = run_modulus_search(rb_opt, RabinScheme(), None)
    _check(rb_search.ok and rb_search.results, "rabin search smoke")
    for r in rb_search.results:
        _check(len(r.changes) >= 1 and r.verified, "rabin search result")

    # 13. Finite-field DLP (ElGamal/DH): smooth-order calc and 1-byte search
    p_dlp = 1000003
    g_dlp = 2
    k_dlp = 42
    y_calc = pow(g_dlp, k_dlp, p_dlp)
    dlp_ctx = DlpContext(
        g_hex=format(g_dlp, "x"),
        y_hex=format(y_calc, "x"),
        order_factor_mode="auto",
        order_primes=primes_up_to(251),
        reps=25,
        order_timeout_ms=3000.0,
        max_factor_bits=36,
        max_bsgs_steps=200000,
    )
    dlp_calc = solve_single_modulus(
        Mpz.from_int(p_dlp), DlpScheme(), dlp_ctx, "none", 251, None, 25, 3000.0
    )
    _check(dlp_calc is not None and dlp_calc.data.get("xHex") == format(k_dlp, "x"), "dlp calc")
    _check(pow(g_dlp, int(dlp_calc.data["xHex"], 16), p_dlp) == y_calc, "dlp calc verify")

    p_orig = 1000003          # 0xf4243 -> change last byte ...43 -> ...11 => p'=0xf4211
    p_target = 0xF4211
    y_patch = pow(2, 42, p_target)
    dlp_patch_ctx = DlpContext(
        g_hex="2",
        y_hex=format(y_patch, "x"),
        order_factor_mode="auto",
        order_primes=primes_up_to(251),
        reps=25,
        order_timeout_ms=500.0,
        max_factor_bits=36,
        max_bsgs_steps=200000,
    )
    dlp_opt = ModulusSearchOptions(
        modulus_hex=format(p_orig, "x"),
        start_position=2,
        strategy="custom",
        custom_candidates=[0x11],
        output_all_for_byte=True,
        auto_next_byte=False,
        factor_mode="none",
        prime_limit=251,
        mr_rounds=25,
        threads=1,
    )
    dlp_search = run_modulus_search(dlp_opt, DlpScheme(), dlp_patch_ctx)
    _check(dlp_search.ok and dlp_search.results, "dlp search smoke")
    dr = dlp_search.results[0]
    _check(dr.changes[0].new_byte == 0x11 and dr.data.get("xHex") == "2a", "dlp search x")
    _check(pow(2, int(dr.data["xHex"], 16), p_target) == y_patch % p_target, "dlp search verify")

    # 14. Goldwasser-Micali: factorized modulus -> private factors (p, q)
    gm_p, gm_q, gm_x = 1009, 1013, 17
    gm_n = gm_p * gm_q
    _check(
        pow(gm_x, (gm_p - 1) // 2, gm_p) == gm_p - 1
        and pow(gm_x, (gm_q - 1) // 2, gm_q) == gm_q - 1,
        "gm x fixture",
    )
    gm_ctx = GMContext(x_hex="11")
    gm_calc = solve_single_modulus(
        Mpz.from_int(gm_n), GMScheme(), gm_ctx, "auto", 251, None, 25, 3000.0
    )
    _check(
        gm_calc is not None
        and gm_calc.data.get("pHex") == format(gm_p, "x")
        and gm_calc.data.get("qHex") == format(gm_q, "x"),
        "gm calc factors",
    )
    gm_n_orig = gm_n - 1  # 0xf98a5 -> 0xf98a4, patch last byte 0xa5
    gm_opt = ModulusSearchOptions(
        modulus_hex=format(gm_n_orig, "x"),
        start_position=2,
        strategy="custom",
        custom_candidates=[0xA5],
        output_all_for_byte=True,
        auto_next_byte=False,
        factor_mode="auto",
        prime_limit=251,
        mr_rounds=25,
        threads=1,
    )
    gm_search = run_modulus_search(gm_opt, GMScheme(), gm_ctx)
    _check(gm_search.ok and gm_search.results, "gm search smoke")
    gr = gm_search.results[0]
    _check(
        gr.changes[0].new_byte == 0xA5
        and gr.data.get("pHex") == format(gm_p, "x")
        and gr.data.get("qHex") == format(gm_q, "x"),
        "gm search factors",
    )

    # 15. DSA: y/g target 1-byte patch to small discrete log (CLI path)
    from .cli import main as cli_main

    def run_cli_capture(argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(argv)
        return rc, json.loads(buf.getvalue())

    default_argv = ["rsa", "search", "-e", DEFAULT_E_HEX, "-n", DEFAULT_N_HEX, "-p", "1"]
    raw_buf = io.StringIO()
    with contextlib.redirect_stdout(raw_buf):
        rc = cli_main(default_argv)
    raw_default = raw_buf.getvalue()
    rsa_default = json.loads(raw_default)
    _check(rc == 0 and rsa_default["successCount"] == 1, "cli default single result")
    _check("legacyText" not in rsa_default, "structured output has no legacyText")
    _check(rsa_default["options"]["threads"] >= 1, "default threads resolved")
    _check(rsa_default["options"]["strategy"] == "nibble", "default strategy nibble")
    _check(rsa_default["options"]["primeLimit"] == 65521, "default prime limit")
    _check(rsa_default["options"]["primeOrder"] == "desc", "default prime order desc")
    _check(rsa_default["options"]["autoNextByte"] is True, "default autoNext true")
    _check(
        raw_default
        == json.dumps(rsa_default, ensure_ascii=False, separators=(",", ":")) + "\n",
        "cli output compact JSON",
    )
    rc, rsa_all = run_cli_capture(
        ["rsa", "search", "-e", DEFAULT_E_HEX, "-n", DEFAULT_N_HEX, "-p", "1",
         "-s", "full", "-L", "251", "-r", "-F", "json"]
    )
    _check(rc == 0 and rsa_all["successCount"] == 10, "cli --all-results")
    rc, rsa_no_auto = run_cli_capture(
        ["rsa", "search", "-e", DEFAULT_E_HEX, "-n", DEFAULT_N_HEX, "-p", "1",
         "-s", "full", "-L", "251", "-A", "off"]
    )
    _check(rc == 0 and rsa_no_auto["options"]["autoNextByte"] is False, "cli --auto-next off")

    rc, dsa_calc = run_cli_capture(
        ["dsa", "calc", "-P", "f4243", "-q", "28b0b", "-g", "40", "-Y", "c8c15", "-Z", "20", "-F", "json"]
    )
    _check(rc == 0 and dsa_calc["result"]["privateXHex"] == "2a", "dsa calc")
    rc, dsa_y = run_cli_capture(
        ["dsa", "search", "-P", "f4243", "-q", "28b0b", "-g", "40", "-Y", "c8c16",
         "-O", "y", "-p", "2", "-s", "custom", "-c", "15", "-Z", "20", "-f", "-F", "json"]
    )
    _check(
        rc == 0
        and dsa_y["successCount"] == 1
        and dsa_y["results"][0]["privateXHex"] == "2a",
        "dsa search target y",
    )
    rc, dsa_g = run_cli_capture(
        ["dsa", "search", "-P", "f4243", "-q", "28b0b", "-g", "9ac34", "-Y", "c8c15",
         "-O", "g", "-p", "2", "-s", "custom", "-c", "33", "-Z", "20", "-f", "-F", "json"]
    )
    _check(
        rc == 0
        and dsa_g["successCount"] == 1
        and dsa_g["results"][0]["privateXHex"] == "d904",
        "dsa search target g",
    )

    # 16. Schnorr shares DSA-like public-key short-DLP patch path
    rc, schnorr_calc = run_cli_capture(
        ["schnorr", "calc", "-P", "f4243", "-q", "28b0b", "-g", "40", "-Y", "c8c15", "-Z", "20", "-F", "json"]
    )
    _check(rc == 0 and schnorr_calc["result"]["privateXHex"] == "2a", "schnorr calc")

    # 17. ECDSA: public key / generator 1-byte patch to small scalar multiple
    from patchcrypto.ec import (
        CURVES,
        ec_mul,
        encode_compressed,
        encode_uncompressed,
        on_curve,
        parse_public_point,
    )

    curve = CURVES["secp256k1"]
    q_point = ec_mul(5, curve.g, curve)
    q_enc = encode_uncompressed(curve, q_point)
    q_orig = bytearray(q_enc)
    q_orig[-1] = (q_orig[-1] + 1) & 0xFF
    rc, ec_pub = run_cli_capture(
        ["ecdsa", "search", "-P", bytes(q_orig).hex(), "-C", "secp256k1",
         "-O", "pub", "-p", str(len(q_enc) - 1), "-Z", "5", "-f", "-F", "json"]
    )
    _check(
        rc == 0
        and ec_pub["successCount"] == 1
        and ec_pub["results"][0]["privateScalarHex"] == "5",
        "ecdsa pub patch",
    )
    g_comp = encode_compressed(curve, curve.g)
    g_found = None
    for pos in range(len(g_comp) - 1, 0, -1):
        for b in range(256):
            if b == g_comp[pos]:
                continue
            cand = bytearray(g_comp)
            cand[pos] = b
            pt = parse_public_point(curve, bytes(cand))
            if pt is not None and on_curve(pt, curve):
                g_found = (pos, pt)
                break
        if g_found:
            break
    _check(g_found is not None, "ecdsa generator neighbor fixture")
    g_pos, g_prime = g_found
    k_inv = pow(3, -1, curve.n)
    q_for_gen = ec_mul(k_inv, g_prime, curve)
    q_for_gen_enc = encode_uncompressed(curve, q_for_gen)
    rc, ec_gen = run_cli_capture(
        ["ecdsa", "search", "-P", q_for_gen_enc.hex(), "-C", "secp256k1",
         "-O", "gen", "-p", str(g_pos), "-Z", "5", "-f", "-F", "json"]
    )
    _check(
        rc == 0
        and ec_gen["successCount"] == 1
        and ec_gen["results"][0]["privateScalarHex"] == format(k_inv, "x"),
        "ecdsa gen patch",
    )

    # 18. Ed25519: public key / basepoint 1-byte patch to small scalar
    from patchcrypto.ed import (
        B as ED_B,
        L as ED_L,
        ed_mul,
        encode_point,
        parse_point,
        on_curve as ed_on_curve,
    )

    a_point = ed_mul(5, ED_B)
    a_enc = encode_point(a_point)
    a_orig = bytearray(a_enc)
    a_orig[-1] = (a_orig[-1] + 1) & 0xFF
    rc, ed_pub = run_cli_capture(
        ["ed25519", "search", "-P", bytes(a_orig).hex(), "-O", "pub",
         "-p", "31", "-Z", "5", "-f", "-F", "json"]
    )
    _check(
        rc == 0
        and ed_pub["successCount"] == 1
        and ed_pub["results"][0]["privateScalarHex"] == "5",
        "ed25519 pub patch",
    )
    b_enc = encode_point(ED_B)
    b_found = None
    for pos in range(31, 0, -1):
        for b in range(256):
            if b == b_enc[pos]:
                continue
            cand = bytearray(b_enc)
            cand[pos] = b
            pt = parse_point(bytes(cand))
            if pt is not None and ed_on_curve(pt):
                b_found = (pos, pt)
                break
        if b_found:
            break
    _check(b_found is not None, "ed25519 basepoint neighbor fixture")
    b_pos, b_prime = b_found
    k_inv = pow(3, -1, ED_L)
    a_for_gen = ed_mul(k_inv, b_prime)
    rc, ed_gen = run_cli_capture(
        ["ed25519", "search", "-P", encode_point(a_for_gen).hex(), "-O", "gen",
         "-p", str(b_pos), "-Z", "5", "-f", "-F", "json"]
    )
    _check(
        rc == 0
        and ed_gen["successCount"] == 1
        and ed_gen["results"][0]["privateScalarHex"] == format(k_inv, "x"),
        "ed25519 gen patch",
    )

    print("All self-tests passed.")
    return 0
