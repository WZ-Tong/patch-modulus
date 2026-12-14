"""Shared argparse option builders with short aliases."""

from __future__ import annotations

import argparse
from typing import Any

from .constants import DEFAULT_PRIME_LIMIT
from .modulus import ModulusSearchOptions, parse_byte_list

FACTOR_MODES = ["none", "small", "pollard", "pollard-p1", "fermat", "auto"]
STRATEGIES = ["full", "nibble", "bit", "near", "shuffle", "custom"]


def add_output_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", "-j", dest="json_path", default=None, help="write JSON report to file")
    p.add_argument("--format", "-F", choices=["text", "json"], default="json", help="stdout format")
    p.add_argument("--upper", "-U", action="store_true", help="use upper-case hex in output/JSON")


def add_factor_options(p: argparse.ArgumentParser, with_threads: bool = True) -> None:
    p.add_argument(
        "--factor-mode",
        "-m",
        choices=FACTOR_MODES,
        default="small",
        help="composite handling: none|small(original)|pollard|pollard-p1|fermat|auto",
    )
    p.add_argument(
        "--prime-limit",
        "-L",
        type=int,
        default=DEFAULT_PRIME_LIMIT,
        help="prime sieve upper bound (default 65521; presets: 251,4093,65521,1048573,16777213)",
    )
    p.add_argument("--mr-rounds", "-R", type=int, default=25, help="GMP probab_prime_p rounds (original 25)")
    p.add_argument(
        "--prime-order",
        "-D",
        choices=["desc", "asc"],
        default="desc",
        help="enumerate trial primes from upper bound down (desc, default) or ascending (asc)",
    )
    if with_threads:
        p.add_argument("--threads", "-t", type=int, default=0, help="worker threads (0 = CPU count, default)")
    p.add_argument(
        "--factor-timeout-ms",
        "-T",
        type=float,
        default=3000.0,
        help="per-candidate Pollard/Fermat/p-1 budget in ms (0 = no deadline)",
    )


def add_candidate_options(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--pos",
        "-p",
        type=int,
        default=1,
        help="replacement byte position (default 1; 0 = MSB byte in chosen index mode)",
    )
    p.add_argument(
        "--pos-endian",
        "-E",
        choices=["msb", "lsb"],
        default="msb",
        help="interpret positions from MSB (original) or LSB",
    )
    p.add_argument(
        "--strategy",
        "-s",
        choices=STRATEGIES,
        default="nibble",
        help="candidate order: nibble(original half-byte, default)|full|bit|near|shuffle|custom",
    )
    p.add_argument(
        "--custom-candidates",
        "-c",
        default="",
        help="candidate bytes for strategy custom (hex bytes; dN for decimal)",
    )
    p.add_argument("--near-limit", "-N", type=int, default=16, help="candidate count for strategy near")
    p.add_argument("--shuffle-seed", "-S", type=int, default=0, help="seed for strategy shuffle")
    p.add_argument(
        "--all-results",
        "-r",
        action="store_true",
        help="output all successful candidates for the byte (default: single result)",
    )
    p.add_argument(
        "--first-result",
        "-f",
        action="store_true",
        help="deprecated single-result compatibility flag (default)",
    )
    p.add_argument(
        "--auto-next",
        "-A",
        choices=["on", "off"],
        default="on",
        help="continue to next byte when current byte has no result (default: on)",
    )
    p.add_argument(
        "--scan-all-positions",
        "-a",
        action="store_true",
        help="continue through all positions even after a success",
    )
    p.add_argument("--end-pos", "-Q", type=int, default=None, help="inclusive end position")
    p.add_argument(
        "--second-pos",
        "-B",
        type=int,
        default=None,
        help="second replacement position -> two-byte replacement search",
    )
    p.add_argument("--max-results", "-M", type=int, default=0, help="stop after N results (0 = unlimited)")


def add_search_patch_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--patch-file", "-k", default=None, help="apply selected result to target file")
    p.add_argument("--patch-out", "-o", default=None, help="patch output path (default <file>.patched)")
    p.add_argument("--patch-result-index", "-i", type=int, default=0, help="result index to patch")
    p.add_argument("--patch-all", "-b", action="store_true", help="patch all N occurrences in file")
    p.add_argument("--patch-force", "-y", action="store_true", help="skip old-byte verification in file")
    p.add_argument(
        "--patch-storage-endian",
        "-z",
        choices=["big", "little"],
        default="big",
        help="endianness of N bytes stored in target file",
    )


def add_rsa_verify_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--use-lambda", "-l", action="store_true", help="compute D modulo lambda instead of phi")
    p.add_argument(
        "--verify-extra-bases",
        "-X",
        action="store_true",
        help="verify RSA relation with extra bases beyond original base 19",
    )


def add_export_search_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--export-dir", "-d", default=None, help="export key files for each result into directory")
    p.add_argument(
        "--export-formats",
        "-x",
        default=None,
        help="comma list of formats for results, e.g. pem-pub,jwk-pub,json",
    )


def make_search_options(args: argparse.Namespace, modulus_hex: str) -> ModulusSearchOptions:
    custom = parse_byte_list(args.custom_candidates) if args.custom_candidates else []
    return ModulusSearchOptions(
        modulus_hex=modulus_hex,
        start_position=args.pos,
        position_mode=args.pos_endian,
        strategy=args.strategy,
        custom_candidates=custom,
        near_limit=args.near_limit,
        shuffle_seed=args.shuffle_seed,
        output_all_for_byte=bool(getattr(args, "all_results", False))
        and not bool(getattr(args, "first_result", False)),
        auto_next_byte=getattr(args, "auto_next", "on") != "off",
        scan_all_positions=args.scan_all_positions,
        end_position=args.end_pos,
        second_position=args.second_pos,
        factor_mode=args.factor_mode,
        prime_limit=args.prime_limit,
        prime_order=getattr(args, "prime_order", "desc"),
        mr_rounds=args.mr_rounds,
        threads=args.threads,
        factor_timeout_ms=args.factor_timeout_ms,
        max_results=args.max_results,
    )


def add_generic_patch_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--file", "-f", required=True, help="target file")
    p.add_argument("--out", "-o", default=None, help="output file (default <file>.patched)")
    p.add_argument("--in-place", "-i", action="store_true", help="allow overwriting input file")
    p.add_argument("--n", "-n", default=None, help="original N hex")
    p.add_argument("--pos", "-p", type=int, default=None, help="replacement position")
    p.add_argument("--pos-endian", "-E", choices=["msb", "lsb"], default="msb", help="position index mode")
    p.add_argument("--old-byte", "-O", default=None, help="old byte hex to verify (optional)")
    p.add_argument("--new-byte", "-N", default=None, help="new byte value (hex or dN)")
    p.add_argument("--storage-endian", "-s", choices=["big", "little"], default="big", help="storage endianness of N in file")
    p.add_argument("--all", "-a", action="store_true", dest="all_occurrences", help="patch all occurrences")
    p.add_argument("--force", "-y", action="store_true", help="skip old-byte verification")
    p.add_argument("--from-json", "-J", default=None, help="apply a result from a search JSON report")
    p.add_argument("--result-index", "-r", type=int, default=0, help="result index for --from-json")
    p.add_argument("--json", "-j", dest="json_path", default=None, help="write JSON report to file")
    p.add_argument("--format", "-F", choices=["text", "json"], default="json", help="stdout format")


def add_generic_factor_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--n", "-n", required=True, help="integer hex to factor")
    p.add_argument(
        "--mode",
        "-m",
        choices=["auto", "pollard", "pollard-p1", "fermat", "small", "trial"],
        default="auto",
        help="factor method",
    )
    p.add_argument("--prime-limit", "-L", type=int, default=DEFAULT_PRIME_LIMIT, help="trial prime sieve bound (default 65521)")
    p.add_argument("--mr-rounds", "-R", type=int, default=25, help="GMP probab_prime_p rounds")
    p.add_argument(
        "--prime-order",
        "-D",
        choices=["desc", "asc"],
        default="desc",
        help="enumerate trial primes from upper bound down (desc, default) or ascending (asc)",
    )
    p.add_argument("--timeout-ms", "-T", type=float, default=10000.0, help="time budget in ms (0 = none)")
    p.add_argument("--e", "-e", default=None, help="optional exponent e to derive D when complete")
    p.add_argument("--use-lambda", "-l", action="store_true")
    p.add_argument("--verify-extra-bases", "-X", action="store_true")
    add_output_options(p)


def add_rsa_export_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--e", "-e", required=True, help="public exponent hex")
    p.add_argument("--n", "-n", required=True, help="modulus hex")
    p.add_argument("--d", "-d", default=None, help="private exponent hex (optional if p,q given)")
    p.add_argument("--p", "-p", default=None, help="prime factor p hex")
    p.add_argument("--q", "-q", default=None, help="prime factor q hex")
    p.add_argument(
        "--formats",
        "-f",
        default="pem-pub",
        help="comma list: pem-pub,pem-pub-pkcs1,pem-priv,pem-priv-pkcs1,der-*,jwk-*,xml*,python,c,hex,dec,json",
    )
    p.add_argument("--out-dir", "-o", default=None, help="write files under this directory")
    p.add_argument("--prefix", "-x", default="rsa", help="file prefix for --out-dir (default rsa)")
    p.add_argument("--json", "-j", dest="json_path", default=None, help="write JSON report to file")
    p.add_argument("--format", "-F", choices=["text", "json"], default="json", help="stdout format")
