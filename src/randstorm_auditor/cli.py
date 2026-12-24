"""Command line interface for randstorm-auditor.

Audits your own keys, entropy, and seeds for the weak random
number generators behind the 2011 to 2015 browser wallet weakness
and related disclosures. Defensive tool only: it never checks
balances, never touches a network, and never processes anyone
else's keys. A "not found" verdict rules out only the window or
space actually searched.
"""

import argparse
import json
import sys

from . import __version__, audit, illbloom, mwc1616, yasmarang

SCOPE_NOTE = (
    "Scope: this tool audits YOUR OWN keys, entropy, and seeds "
    "only. It never checks balances, never touches a network, "
    "and never processes anyone else's keys."
)


def _print_result(result):
    print(json.dumps(result, indent=2, default=str))


def _cmd_audit_key(args):
    result = audit.audit_private_key(
        priv_hex=args.priv, address=args.address,
        created=args.created, window_seconds=args.window_seconds,
        raw_base=args.raw_base, raw_size=args.raw_size)
    _print_result(result)
    return 0 if result["verdict"] == "NOT FOUND" else 2


def _cmd_audit_entropy(args):
    result = audit.audit_entropy(
        args.entropy, seed_bits=args.seed_bits)
    _print_result(result)
    return 0 if result["verdict"] == "NOT FOUND" else 2


def _cmd_audit_yasmarang(args):
    if args.hash_variant:
        result = audit.audit_yasmarang_seed_hash(
            args.seed, args.device_id, timer_start=args.timer_start,
            timer_window=args.timer_window, reseed=args.reseed,
            hash_variant=args.hash_variant)
    else:
        result = audit.audit_yasmarang_seed(
            args.seed, args.device_id, timer_start=args.timer_start,
            timer_window=args.timer_window, reseed=args.reseed)
    _print_result(result)
    return 0 if result["verdict"] == "NOT FOUND" else 2


def _cmd_gen_test_wallet(args):
    result = audit.make_test_wallet(
        timestamp=args.timestamp, raw_seed=args.raw_seed)
    _print_result(result)
    print("Synthetic test key. Never use it for real funds.",
          file=sys.stderr)
    return 0


def _cmd_keyspace(args):
    table = mwc1616.keyspace_time_table(args.rate)
    _print_result(table)
    return 0


def _cmd_info(args):
    print("randstorm-auditor %s" % __version__)
    print()
    print("Checks in this tool:")
    print("- MWC1616 timestamp-seeded keys (2011 to 2015 browser")
    print("  wallet weakness, disclosed 14 November 2023). A key")
    print("  seeded from its creation timestamp, or from a raw")
    print("  32-bit seed, is reproducible from a small space.")
    print("- CryptoJS 3.x WordArray.random() entropy (CVE-2026-71851).")
    print("  A nominal 128-bit request collapses to about 2^39")
    print("  effective bits, a 256-bit request to about 2^47.")
    print("- Yasmarang timer-window seeds (firmware 29 March 2021")
    print("  through 30 July 2026). Effective entropy about 40 bits")
    print("  on Mk2/Mk3, about 72 bits on Mk4/Mk5/Q.")
    print()
    print("Keyspace sizes:")
    print("- Pure 32-bit seed space: 2^32 candidates.")
    print("- Timestamp-millisecond space 2011 to 2015:")
    print("  157,766,399 seconds, about 1.58 x 10^11 candidates.")
    print()
    print("Effective bits for a CryptoJS WordArray.random() request:")
    print("- 4 words (128-bit request): %d bits."
          % illbloom.effective_bits(4))
    print("- 8 words (256-bit request): %d bits."
          % illbloom.effective_bits(8))
    print()
    print("Yasmarang entropy by model:")
    print("- Mk2/Mk3: about %d bits."
          % yasmarang.ENTROPY_BITS_MK2_MK3)
    print("- Mk4/Mk5/Q: about %d bits."
          % yasmarang.ENTROPY_BITS_MK4_MK5_Q)
    print()
    print(SCOPE_NOTE)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="randstorm-audit",
        description="Audit your own keys, entropy, and seeds for "
                    "weak random number generators. Defensive tool "
                    "only: never checks balances, never touches a "
                    "network.")
    parser.add_argument("--version", action="version",
                        version="randstorm-auditor %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser(
        "audit-key",
        help="Check a private key or address against MWC1616 "
             "timestamp and raw-seed windows.")
    p.add_argument("--priv", default=None,
                   help="Private key, hex (your own key only).")
    p.add_argument("--address", default=None,
                   help="P2PKH address to match instead of a key.")
    p.add_argument("--created", default=None,
                   help="Wallet creation time: epoch seconds or "
                        "YYYY-MM-DD.")
    p.add_argument("--window-seconds", type=int, default=3600,
                   help="Seconds searched either side of --created "
                        "(default 3600).")
    p.add_argument("--raw-base", default=None,
                   help="Raw 32-bit seed window base, hex.")
    p.add_argument("--raw-size", type=int, default=0,
                   help="Raw 32-bit seed window size (default 0).")
    p.set_defaults(func=_cmd_audit_key)

    p = sub.add_parser(
        "audit-entropy",
        help="Check entropy bytes against the CryptoJS "
             "WordArray.random() generator (CVE-2026-71851).")
    p.add_argument("--entropy", required=True,
                   help="Entropy bytes, hex (16 or 32 bytes).")
    p.add_argument("--seed-bits", type=int, default=24,
                   help="Reduced seed space searched, in bits "
                        "(default 24).")
    p.set_defaults(func=_cmd_audit_entropy)

    p = sub.add_parser(
        "audit-yasmarang",
        help="Check a 32-byte seed against the Yasmarang "
             "timer-window model.")
    p.add_argument("--seed", required=True,
                   help="Seed, hex: 32 raw bytes, or a 32-byte hash "
                        "with --hash-variant.")
    p.add_argument("--device-id", required=True,
                   help="Device identifier, hex (your own device).")
    p.add_argument("--timer-start", type=int, default=0,
                   help="First timer value searched (default 0).")
    p.add_argument("--timer-window", type=int, default=1048576,
                   help="Timer values searched (default 1048576).")
    p.add_argument("--reseed", default=None,
                   help="32-bit boot reseed, hex (Mk4/Mk5/Q model).")
    p.add_argument("--hash-variant", default=None,
                   choices=["sha256", "sha256d"],
                   help="Treat --seed as a hash digest of this type.")
    p.set_defaults(func=_cmd_audit_yasmarang)

    p = sub.add_parser(
        "gen-test-wallet",
        help="Build a synthetic weak test wallet, for testing the "
             "audit commands. Never use it for real funds.")
    p.add_argument("--timestamp", type=int, default=None,
                   help="Creation timestamp, epoch seconds.")
    p.add_argument("--raw-seed", default=None,
                   help="Raw 32-bit seed, hex.")
    p.set_defaults(func=_cmd_gen_test_wallet)

    p = sub.add_parser(
        "keyspace",
        help="Show exhaustion times for the MWC1616 keyspaces.")
    p.add_argument("--rate", type=float, default=141.56,
                   help="Measured candidates per second "
                        "(default 141.56, the lab rate).")
    p.set_defaults(func=_cmd_keyspace)

    p = sub.add_parser("info", help="Show background and limits.")
    p.set_defaults(func=_cmd_info)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    print(SCOPE_NOTE, file=sys.stderr)
    try:
        return args.func(args)
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
