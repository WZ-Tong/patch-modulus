---
name: patch-modulus
description: PatchModulus (formerly PatchRSA-Enhanced) is a GMP-accelerated CLI toolkit for 1-byte/2-byte patching of public moduli/parameters to derive private-key-type trapdoors: RSA D, Rabin/GM factors, Paillier lambda/mu, finite-field ElGamal/DH smooth-order discrete logs, DSA/Schnorr public-key y/g patches to small discrete logs, and ECDSA/Ed25519 public-key point patches to small scalar multiples. Use when analyzing PatchRSA/PatchRSA.bndb, searching replacement bytes for N/p, deriving D/lambda/mu/factors/x, factoring candidate moduli, exporting RSA keys, patching binaries, or extending byte-patch modulus attacks to other public-key algorithms.
---

# PatchModulus

## Overview

Reproduces and extends the original PatchRSA v1.3 (Nisy/PYG) workflow:
replace one or two bytes of a public modulus `N` at a chosen byte position so the
patched modulus becomes prime or has a known factorization, then derive the
scheme's trapdoor material:

- RSA: `D = e^-1 mod (N-1)` (prime) or `D = e^-1 mod phi/lambda` (factored)
- Paillier: `lambda = lambda(N)` and `mu = L(g^lambda mod N^2)^-1 mod N`
- Rabin: private factorization `(p, q)` (or prime `N`)
- Goldwasser-Micali: factorized `N'` with `x` quadratic non-residue modulo both primes -> private `(p, q)`
- ElGamal / Diffie-Hellman: prime patch `p'` whose order factors are tractable -> private `x = log_g(y mod p')` via Pohlig-Hellman
- DSA / Schnorr: patch 1 byte of public `y` (or generator `g`) to a small discrete-log value -> private `x` via bounded BSGS
- ECDSA / Ed25519: patch 1 byte of public key (or base point) to match a small scalar multiple table -> private scalar

The CLI is multi-file Python; big-integer hot paths normally run in native GMP
via cross-platform `ctypes` (Windows vendored `libgmp-10.dll`, Linux/macOS system
`libgmp.so.10` / `libgmp.dylib` via paths and `ctypes.util.find_library`). If no
native GMP is found, `gmp_fallback.py` provides a pure-Python int + Miller-Rabin
backend (works everywhere, much slower; set `PATCH_MODULUS_REQUIRE_GMP=1` to
forbid fallback, or `PATCH_MODULUS_GMP_FALLBACK=1` to force it). Override library
path with `PATCH_MODULUS_GMP_DLL` / `GMP_DLL_PATH`.

## Locations

- Entrypoint / subcommand dispatch: `scripts/patch_modulus.py`
- Algorithm modules (one file per algorithm): `scripts/algorithms/rsa.py`,
  `scripts/algorithms/paillier.py`, `scripts/algorithms/rabin.py`,
  `scripts/algorithms/gm.py`, `scripts/algorithms/elgamal.py`, `scripts/algorithms/dh.py`,
  `scripts/algorithms/dsa.py`, `scripts/algorithms/schnorr.py`, `scripts/algorithms/ecdsa.py`,
  `scripts/algorithms/ed25519.py` (ElGamal/DH share `patchcrypto/dlp.py`; DSA/Schnorr share
  one implementation; EC helpers in `patchcrypto/ec.py` and `patchcrypto/ed.py`)
- Core framework: `scripts/patchcrypto/` (`gmp.py`, `_gmp_native.py`, `gmp_fallback.py`,
  `numeric.py`, `primes_live.py`, `modulus.py`, `keyio.py`, `patchfile.py`, `args.py`,
  `output.py`, `cli.py`, `selftest.py`)
- Detailed original-program analysis, addresses, options and short aliases:
  `references/analysis.md`
- Original sample: `e=10001`, `N=7D90C4D56C0EA3E4C8D8C39772007BBAB8011334FC2F5417E2C843D014B81BAE6EEFC53E40F795D394DD1CDB5999AD6E11A0988AC49923C9D65F326484F`, `pos=1` with `-s full -L 251` gives 10 results:
  `13, 1E, 57, 6A, 75, 77, 91, 96, C6, EE`.

## Usage

```bash
python scripts/patch_modulus.py --version
python scripts/patch_modulus.py selftest
python scripts/patch_modulus.py algorithms

# RSA (legacy top-level `search`/`calc-d`/`export` are aliases for `rsa ...`)
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1 -s full -L 251 -r
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1 -s bit -m auto -t 4
python scripts/patch_modulus.py rsa calc-d -e 10001 -n <NEW_N_HEX> -m auto
python scripts/patch_modulus.py rsa export -e 10001 -n <HEX> -p <P> -q <Q> -f pem-pub,pem-priv -o out

# Paillier / Rabin
python scripts/patch_modulus.py paillier search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py paillier calc -n <NEW_N_HEX> -m auto
python scripts/patch_modulus.py rabin search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py rabin calc -n <NEW_N_HEX> -m auto
python scripts/patch_modulus.py gm search -n <HEX> -x <X> -p 1 -m auto
python scripts/patch_modulus.py gm calc -n <NEW_N_HEX> -x <X> -m auto
python scripts/patch_modulus.py elgamal search -P <P_HEX> -g <G_HEX> -Y <Y_HEX> -p 1 -m auto
python scripts/patch_modulus.py dh calc -P <P_HEX> -g <G_HEX> -Y <Y_HEX> -m auto
python scripts/patch_modulus.py dsa search -P <P_HEX> -q <Q_HEX> -g <G_HEX> -Y <Y_HEX> -O y -p <IDX> -Z 20
python scripts/patch_modulus.py dsa calc -P <P_HEX> -q <Q_HEX> -g <G_HEX> -Y <Y_HEX> -Z 20
python scripts/patch_modulus.py ecdsa search -P <SEC1_PUB_HEX> -C secp256k1 -O pub -Z 12
python scripts/patch_modulus.py ed25519 search -P <32B_PUB_HEX> -O pub -Z 12

# Shared tools
python scripts/patch_modulus.py factor -n <HEX> -m auto
python scripts/patch_modulus.py patch -f app.bin -n <HEX> -p 1 -N 13 -o app.patched
python scripts/patch_modulus.py patch -f app.bin -J result.json -r 1 -o app.patched
```

- Default RSA `search`: nibble 30-candidate order (original half-byte mode),
  small-prime semiprime decomposition, auto-next byte, and single result
  (use `--strategy/-s full` for 0..255, `--all-results/-r` for all results per
  byte; `--first-result/-f` retained as compatibility). Trial primes are
  enumerated on the fly from high to low (`--prime-order/-D desc`; `asc`
  restores ascending); there are no prebuilt data files or disk caches.
- Prime limit defaults to 65521 (6542 primes) with descending order so the
  trial range is useful without making small-factor scanning too slow. Limits
  above 16,777,213 switch to a lazy segmented odd sieve in memory.
- `--pos/-p` is 0-based from MSB of minimal big-endian N bytes (`--pos-endian/-E lsb` flips).
- Factor modes: `--factor-mode/-m` = `none|small|pollard|pollard-p1|fermat|auto`.
- Candidate strategies: `--strategy/-s` = `nibble(default)|full|bit|near|shuffle|custom`.
- Output: structured **compact single-line JSON by default** (`--format/-F json`, default, no indentation/whitespace); `--format text` is opt-in legacy only; `--json/-j PATH` also writes the same compact JSON report. See `references/io-contract.md` for the full I/O contract.
- Defaults: threads `-t 0` = CPU count; result count single (`--all-results/-r` for all); `--strategy nibble`; `--prime-order desc`; `--prime-limit 65521`; `--auto-next on` (`-A off` stops after an empty byte).
- Patch/export options: see `--help` and `references/analysis.md`.

## Adding Algorithms

Each algorithm lives in its own `scripts/algorithms/<name>.py` and registers an
algorithm-level subcommand (`rsa`, `paillier`, `rabin`, ...) with nested actions
(`search`, `calc`, ...). The shared `patchcrypto/modulus.py` engine handles
candidate generation, primality/factorization, parallel evaluation and position
semantics; an algorithm only supplies `ModulusScheme.evaluate_prime` and
`evaluate_factors` hooks plus its output/export formatting.
