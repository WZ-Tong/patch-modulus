# patch-modulus I/O Contract

## General

- Default output is a single compact JSON document on one line on stdout
  (`--format/-F json` is the default; no indentation, separators `,`/`:` without spaces).
- `--format text` is an opt-in legacy human-readable mode; do not parse it.
- `--json/-j PATH` additionally writes the same compact JSON document to a file
  (single line plus trailing newline); exported JSON key/result strings are compact too.
- Diagnostics/events are single-line JSON objects on stderr, one object per line,
  each with an `"event"` key (for example `{"event":"warning","kind":"write_json_failed",...}`,
  `{"event":"patch_result","outcome":{...}}`, `{"event":"exported","resultIndex":0,"path":"..."}`).
- Hex inputs accept upper/lower case and optional `0x`; whitespace/separators are ignored.
- Byte values accept hex (`1f`, `0x1f`) or `dN` decimal (`d31`).
- Exit codes: `0` = success with results/operation completed, `1` = operation completed with
  no result or validation/business failure, `2` = command-line/argument error,
  `3` = native GMP required (`PATCH_MODULUS_REQUIRE_GMP=1`) but unavailable.

## Common result envelope

Search/report commands emit (pretty-printed here for readability; actual output is a single compact line):

```json
{
  "tool": "PatchModulus",
  "version": "2.6.0",
  "command": "rsa search",
  "ok": true,
  "error": null,
  "elapsedMs": 1.23,
  "stopped": false,
  "options": { "...": "effective normalized options" },
  "successCount": 1,
  "results": [ { "...": "algorithm-specific result objects" } ]
}
```

Error responses are JSON with `"ok": false` and `"error": "<message>"` (some commands
also include `event/stage/kind` in stderr event lines).

## Algorithm result payloads

- `rsa search/calc-d`: `changes` (`position`, `oldByte`, `newByte`), `newNHex`,
  `newNBits`, `method`, `isPrimeModulus`, `dHex`, `pHex`, `qHex`, `factors`,
  `modulusUsed`, `modulusHex`, `phiHex`, `lambdaHex`, `verified`, `candidateOrder`.
- `rsa export`: `ok`, `formats`, `files`, `exported` (format -> content/string).
- `factor`: `ok`, `input.nHex`, `result` (`complete`, `method`, `factors` with
  `primeHex`/`exponent`, `leftoverHex`, `phiHex`, `lambdaHex`), `dHex`, `dError`.
- `patch`: `ok`, `file`, `outFile`, `storageEndian`, `matches`, `changedOffsets`,
  `changes` (`positionMsb`, `fileOffset`, `oldByte`, `newByte`), `error`.
- `paillier search/calc`: RSA-like change fields plus `newNHex`, `lambdaHex`, `muHex`,
  `gHex`, `pHex`, `qHex`, `factors`, `verified`.
- `rabin search/calc`: change fields plus `newNHex`, `pHex`, `qHex`, `factors`, `verified`.
- `gm search/calc`: change fields plus `newNHex`, `pHex`, `qHex`, `xHex`, `factors`, `verified`.
- `elgamal/dh search/calc`: change fields plus `newPHex`, `newPBits`, `xHex`, `orderHex`,
  `gHex`, `yHex`, `orderFactors`, `pMinus1Factors`, `verified`.
- `dsa/schnorr search/calc`: change fields plus `target` (`y`/`g`), `newTargetHex`,
  `privateXHex`, `pHex`, `qHex`, `gHex`, `yHex`, `verified`.
- `ecdsa search`: `changes` (public key/gen bytes positions), `curve`, `target` (`pub`/`gen`),
  `newTargetHex`, `publicKeyHex`, `privateScalarHex`, `verified`.
- `ed25519 search`: same shape with `curve: "ed25519"`, 32-byte hex values.
- `algorithms`: `{"ok":true,"command":"algorithms","algorithms":[{"name":...,"description":...}]}`.

## Default policy (current)

- Threads: `--threads 0` = use CPU count (default; candidate evaluation uses a thread pool).
- Result count: single result by default; `--all-results/-r` outputs all candidates for the byte.
- Prime enumeration: `--prime-order desc` by default (largest prime below `--prime-limit`
  first); `--prime-order asc` restores ascending order.
- Prime limit: `--prime-limit 65521` (6542 primes, descending order); all ranges are
  enumerated on the fly (in-memory sieve/cache only; no prebuilt files or disk cache);
  limits above 16,777,213 use a lazy segmented sieve.
- Factor mode: `--factor-mode small` (original small-prime semiprime rule); `none`,
  `pollard`, `pollard-p1`, `fermat`, `auto` available.
- Strategy: `--strategy nibble` (original 30-candidate half-byte mode, default);
  `full` is 0..255 skipping the original byte.
- Position: `--pos` default 1, index from MSB of minimal big-endian value; `--pos-endian lsb` flips.
- Auto-next byte: `--auto-next on|off` (`-A on|off`), default `on`; set `off` to stop
  when the current byte has no result.
- Primality: `--mr-rounds 25` (GMP `probab_prime_p`), `--verify-extra-bases` off.
- D modulus: `phi` by default; `--use-lambda` switches to lambda.
- GMP: native preferred; if unavailable, pure-Python fallback is used with a structured
  stderr warning unless `PATCH_MODULUS_REQUIRE_GMP=1` (then exit 3).
