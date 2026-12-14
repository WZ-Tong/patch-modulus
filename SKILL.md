---
name: patch-modulus
description: PatchModulus (formerly PatchRSA-Enhanced) is a GMP-accelerated CLI toolkit for 1-byte/2-byte patching of public moduli/parameters to derive private-key-type trapdoors: RSA D, Rabin/GM factors, Paillier lambda/mu, finite-field ElGamal/DH smooth-order discrete logs, DSA/Schnorr public-key y/g patches to small discrete logs, and ECDSA/Ed25519 public-key point patches to small scalar multiples. Use when analyzing PatchRSA/PatchRSA.bndb, searching replacement bytes for N/p, deriving D/lambda/mu/factors/x, factoring candidate moduli, exporting RSA keys, patching binaries, or extending byte-patch modulus attacks to other public-key algorithms.
---

# PatchModulus

GMP-accelerated Python CLI toolkit for 1-byte / 2-byte patching of public
moduli and key parameters to derive private-key-type trapdoors. Supports RSA
(`D`, `P/Q`), Rabin/GM factors, Paillier (`lambda`, `mu`), ElGamal/DH
smooth-order discrete logs, DSA/Schnorr `y`/`g` patches, and ECDSA/Ed25519
public-key point patches, plus modulus factorization, binary patching and key
export.

## Usage

All commands use `python scripts/patch_modulus.py ...`; algorithm commands use
`<algorithm> <action> [options]`. Legacy top-level `search` / `calc-d` /
`export` remain aliases for `rsa ...`.

```bash
python scripts/patch_modulus.py --version
python scripts/patch_modulus.py selftest
python scripts/patch_modulus.py algorithms

# RSA
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1 -s full -L 251 -r
python scripts/patch_modulus.py rsa calc-d -e 10001 -n <NEW_N_HEX> -m auto
python scripts/patch_modulus.py rsa export -e 10001 -n <HEX> -p <P> -q <Q> -f pem-pub,pem-priv -o out

# Other algorithms
python scripts/patch_modulus.py rabin search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py paillier search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py gm search -n <HEX> -x <X> -p 1 -m auto
python scripts/patch_modulus.py elgamal search -P <P_HEX> -g <G_HEX> -Y <Y_HEX> -p 1 -m auto
python scripts/patch_modulus.py dh calc -P <P_HEX> -g <G_HEX> -Y <Y_HEX> -m auto
python scripts/patch_modulus.py dsa search -P <P_HEX> -q <Q_HEX> -g <G_HEX> -Y <Y_HEX> -O y -p <IDX> -Z 20
python scripts/patch_modulus.py ecdsa search -P <SEC1_PUB_HEX> -C secp256k1 -O pub -Z 12
python scripts/patch_modulus.py ed25519 search -P <32B_PUB_HEX> -O pub -Z 12

# Shared tools
python scripts/patch_modulus.py factor -n <HEX> -m auto
python scripts/patch_modulus.py patch -f app.bin -n <HEX> -p 1 -N 13 -o app.patched
python scripts/patch_modulus.py patch -f app.bin -J result.json -r 1 -o app.patched
```

## Defaults and I/O

- Search/report output is compact single-line JSON on stdout by default
  (`--format/-F json`); `--format text` is legacy only. Full fields, stderr
  events and exit codes: `references/io-contract.md`.
- Defaults: threads `-t 0` = CPU count; single result per byte (`--all-results/-r`
  for all); strategy `nibble` (`--strategy/-s` = `nibble|full|bit|near|shuffle|custom`);
  factor mode `small` (`--factor-mode/-m` = `none|small|pollard|pollard-p1|fermat|auto`);
  prime limit `65521` in descending order; `--auto-next on` (`-A off` stops after
  an empty byte).
- `--pos/-p` is 0-based from the MSB of minimal big-endian N bytes;
  `--pos-endian/-E lsb` flips it.
- Primes are generated on the fly and cached in memory only; there are no
  prebuilt prime files or disk caches.
- Exit codes: `0` success, `1` no result or business failure, `2` CLI error,
  `3` native GMP required but unavailable.
- All options and short aliases: `--help` and `references/analysis.md`.

## GMP Backend

Native GMP is preferred via `ctypes` (`scripts/vendor/libgmp-10.dll` on
Windows, system `libgmp` on Linux/macOS); otherwise `gmp_fallback.py` provides a
slower pure-Python Miller-Rabin backend. Override the library path with
`PATCH_MODULUS_GMP_DLL` / `GMP_DLL_PATH`; `PATCH_MODULUS_REQUIRE_GMP=1` forbids
fallback (exit 3), and `PATCH_MODULUS_GMP_FALLBACK=1` forces it.

## References

- `references/io-contract.md`: JSON envelopes, result fields, exit codes and
  stderr events.
- `references/analysis.md`: original PatchRSA reverse-engineering notes,
  algorithm matrix, full options/short aliases, source layout and how to add
  algorithms.
