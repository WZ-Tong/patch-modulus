# PatchModulus

GMP-accelerated Python CLI toolkit for 1-byte / 2-byte patching of public
moduli and key parameters to derive private-key-type trapdoors.

Supports RSA (`D`, `P/Q`), Rabin and Goldwasser-Micali factors, Paillier
(`lambda`, `mu`), finite-field ElGamal/DH smooth-order discrete logs,
DSA/Schnorr `y`/`g` patches, and ECDSA/Ed25519 public-key point patches.
It also includes modulus factorization, binary patching, and key export
(PEM/DER/JWK/XML/JSON, etc.). The workflow reproduces and extends the original
PatchRSA v1.3 behavior.

## Quick start

Requires Python 3.10+ (standard library only). Native GMP is used when
available (`scripts/vendor/libgmp-10.dll` on Windows, or system `libgmp`);
otherwise it falls back to a pure-Python Miller-Rabin backend.

```bash
python scripts/patch_modulus.py --version
python scripts/patch_modulus.py selftest
python scripts/patch_modulus.py algorithms

# RSA example (original sample modulus, byte position 1)
python scripts/patch_modulus.py rsa search -e 10001 -n <HEX> -p 1

# Other algorithms
python scripts/patch_modulus.py rabin search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py paillier search -n <HEX> -p 1 -m auto
python scripts/patch_modulus.py dsa search -P <P> -q <Q> -g <G> -Y <Y> -O y -p 1
python scripts/patch_modulus.py ecdsa search -P <SEC1_PUB> -C secp256k1 -O pub
```

Default output is compact single-line JSON on stdout (consistent, easily
parseable). Useful defaults: candidate strategy `nibble`, prime limit `65521`
enumerated descending, single result per byte, auto-next enabled, threads equal
to CPU count. Use `-s full` for all 256 bytes, `-r` for all results in a byte,
`-A off` to stop after an empty byte, or `-F text` for legacy human-readable
output. See `--help` for all options.

## Documentation

- `SKILL.md` — agent/skill entrypoint, capabilities, usage and defaults.
- `references/io-contract.md` — JSON envelopes, result fields, exit codes and stderr events.
- `references/analysis.md` — original PatchRSA reverse-engineering notes, algorithm matrix,
  detailed options, short aliases and implementation structure.

## Notes

- No prebuilt prime files or disk caches: primes are generated on the fly and
  only cached in memory.
- Use for authorized security research, CTF challenges, and interoperability
  analysis only.
