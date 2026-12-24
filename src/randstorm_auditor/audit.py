"""Audit entry points: check the user's own keys, entropy, and
seeds against the weak generators in this package.

Every audit returns a plain dict with a verdict. A verdict of
"not found" means the key was not reproduced inside the searched
window or space. It does not prove the key is safe: the window may
be centered on the wrong time, the pipeline may differ (pool
filling and RC4 stirring are not modeled here), or the search space
may be larger than the budget. A verdict of "vulnerable" means the
key was reproduced exactly from a weak generator, and the key must
be treated as compromised: move any funds to a fresh key generated
with a cryptographic RNG, then stop using the old key.

Audits run offline, on material the user supplies. No network
access, no balance checks, never anyone else's keys.
"""

import hashlib
import time

from . import illbloom, mwc1616, yasmarang
from .secp256k1 import N, p2pkh_address


def _parse_privkey(priv_hex):
    try:
        key = int(priv_hex, 16)
    except ValueError:
        raise ValueError("private key must be hex") from None
    if not 1 <= key < N:
        raise ValueError("private key out of range 1 .. N-1")
    return key


def _parse_hex(data_hex, what):
    try:
        raw = bytes.fromhex(data_hex)
    except ValueError:
        raise ValueError("%s must be hex" % what) from None
    if not raw:
        raise ValueError("%s must not be empty" % what)
    return raw


def audit_private_key(priv_hex=None, address=None, created=None,
                      window_seconds=3600, raw_base=None,
                      raw_size=0):
    """Audit one private key (hex) or one P2PKH address against the
    MWC1616 generators.

    created is the wallet creation time as an epoch second (int) or
    an ISO date string (YYYY-MM-DD). The timestamp search covers
    created minus window_seconds through created plus
    window_seconds, at one candidate per second. raw_base and
    raw_size optionally add a raw 32-bit seed window. Either
    priv_hex or address must be given; when both are given they
    must agree.
    """
    if priv_hex is None and address is None:
        raise ValueError("give a private key hex or an address")
    target_keys = set()
    target_addresses = set()
    if address is not None:
        target_addresses.add(address)
    if priv_hex is not None:
        key = _parse_privkey(priv_hex)
        target_keys.add(key)
        derived_address = p2pkh_address(key)
        target_addresses.add(derived_address)
        if address is not None and address != derived_address:
            raise ValueError(
                "address does not match the private key")
    if created is None and raw_size == 0:
        raise ValueError(
            "give a creation time, a raw seed window, or both")
    t0 = time.time()
    findings = []
    searched = []
    if created is not None:
        if isinstance(created, str):
            try:
                created = int(created)
            except ValueError:
                import datetime
                created = int(datetime.datetime.strptime(
                    created, "%Y-%m-%d").replace(
                        tzinfo=datetime.timezone.utc).timestamp())
        start = int(created) - int(window_seconds)
        seconds = 2 * int(window_seconds) + 1
        matches, tried, _, _ = mwc1616.enumerate_timestamps(
            start, seconds, target_keys, target_addresses)
        searched.append({
            "pipeline": "timestamp-seeded MWC1616",
            "window_start": start,
            "window_seconds": seconds,
            "candidates_tried": tried,
        })
        for ts, key in matches.items():
            findings.append({
                "pipeline": "timestamp-seeded MWC1616",
                "seed": ts,
                "seed_hex": "0x%08x" % ts,
                "address": p2pkh_address(key),
            })
    if raw_size:
        base = int(raw_base, 16) if isinstance(
            raw_base, str) else int(raw_base)
        matches, tried, _, _ = mwc1616.enumerate_raw_seeds(
            base, int(raw_size), target_keys, target_addresses)
        searched.append({
            "pipeline": "raw 32-bit seed MWC1616",
            "window_base": "0x%08x" % base,
            "window_size": int(raw_size),
            "candidates_tried": tried,
        })
        for seed, key in matches.items():
            findings.append({
                "pipeline": "raw 32-bit seed MWC1616",
                "seed": seed,
                "seed_hex": "0x%08x" % seed,
                "address": p2pkh_address(key),
            })
    return {
        "verdict": "VULNERABLE" if findings else "NOT FOUND",
        "findings": findings,
        "searched": searched,
        "seconds": time.time() - t0,
        "note": ("NOT FOUND does not prove safety: the window may "
                 "be mis-centered, the pipeline may differ, or the "
                 "space may exceed the budget."),
    }


def audit_entropy(entropy_hex, seed_bits=24):
    """Audit entropy bytes against the CryptoJS WordArray.random()
    generator (CVE-2026-71851).

    Enumerates seeds 0 through 2^seed_bits - 1 with all sign draws
    -1, the reduced space used for test fixtures. The real spaces
    are 2^39 (128-bit request) and 2^47 (256-bit request), far
    beyond a pure-Python enumeration; the report states the
    effective bits either way.
    """
    target = _parse_hex(entropy_hex, "entropy")
    if len(target) not in (16, 32):
        raise ValueError("entropy must be 16 or 32 bytes")
    n_words = len(target) // 4
    found, tried, elapsed, rate = illbloom.enumerate_illbloom(
        target, seed_bits)
    return {
        "verdict": "VULNERABLE" if found is not None else "NOT FOUND",
        "found_seed": found,
        "found_seed_hex": ("0x%x" % found) if found is not None else None,
        "bytes": len(target),
        "effective_bits": illbloom.effective_bits(n_words),
        "seed_bits_searched": seed_bits,
        "candidates_tried": tried,
        "seconds": elapsed,
        "candidates_per_second": rate,
        "note": ("NOT FOUND only rules out the searched reduced "
                 "space. The real space is 2^39 for a 128-bit "
                 "request and 2^47 for a 256-bit request."),
    }


def audit_yasmarang_seed(seed_hex, device_id, timer_start=0,
                         timer_window=1048576, reseed=None):
    """Audit a 32-byte seed (raw hex, or a sha256/sha256d hex of
    it) against the Yasmarang timer-window model.

    device_id is the device identifier as hex (the low 32 bits of
    the chip unique identifier, a value the user reads from their
    own device). timer_start and timer_window bound the searched
    timer values. reseed, when given as hex, is the 32-bit boot
    reseed for the Mk4/Mk5/Q model.
    """
    raw = _parse_hex(seed_hex, "seed")
    if len(raw) != 32:
        raise ValueError("seed must be 32 bytes of raw seed hex")
    target_raw = raw
    dev = int(device_id, 16) if isinstance(device_id, str) else int(device_id)
    reseed_value = None
    if reseed is not None:
        reseed_value = int(reseed, 16) if isinstance(
            reseed, str) else int(reseed)
    result = yasmarang.enumerate_timer_window(
        dev, target_raw, int(timer_window),
        start=int(timer_start), reseed=reseed_value)
    hexes = None
    if result["found"]:
        hexes = yasmarang.seed_hexes(
            yasmarang.combined_seed_raw(
                dev, result["found_timer"], reseed_value))
    return {
        "verdict": "VULNERABLE" if result["found"] else "NOT FOUND",
        "found_timer": result["found_timer"],
        "timer_window_start": int(timer_start),
        "timer_window_size": int(timer_window),
        "candidates_tried": result["candidates_tried"],
        "seconds": result["seconds"],
        "candidates_per_second": result["candidates_per_second"],
        "seed_hexes": hexes,
        "note": ("NOT FOUND only rules out the searched timer "
                 "window for this device identifier. The real "
                 "Mk2/Mk3 timer space is about 2^40."),
    }


def audit_yasmarang_seed_hash(seed_hash_hex, device_id,
                              timer_start=0, timer_window=1048576,
                              reseed=None, hash_variant="sha256d"):
    """Audit a seed given as a sha256 or sha256d hex digest.

    The enumeration compares raw bytes, so a hash input is
    checked by hashing each candidate's raw bytes with the
    chosen variant and comparing digests. Slower than the raw
    comparison; use the raw form when it is available.
    """
    digest = _parse_hex(seed_hash_hex, "seed hash")
    if len(digest) != 32:
        raise ValueError("seed hash must be 32 bytes")
    dev = int(device_id, 16) if isinstance(device_id, str) else int(device_id)
    reseed_value = None
    if reseed is not None:
        reseed_value = int(reseed, 16) if isinstance(
            reseed, str) else int(reseed)
    t0 = time.time()
    found = None
    tried = 0
    for timer in range(int(timer_start),
                       int(timer_start) + int(timer_window)):
        tried += 1
        raw = yasmarang.combined_seed_raw(dev, timer, reseed_value)
        if hash_variant == "sha256":
            candidate = hashlib.sha256(raw).digest()
        else:
            candidate = hashlib.sha256(
                hashlib.sha256(raw).digest()).digest()
        if candidate == digest:
            found = timer
            break
    elapsed = time.time() - t0
    return {
        "verdict": "VULNERABLE" if found is not None else "NOT FOUND",
        "found_timer": found,
        "hash_variant": hash_variant,
        "timer_window_start": int(timer_start),
        "timer_window_size": int(timer_window),
        "candidates_tried": tried,
        "seconds": elapsed,
        "note": ("NOT FOUND only rules out the searched timer "
                 "window for this device identifier."),
    }


def keyspace_report(measured_rate_per_second):
    """Exhaustion-time table for the MWC1616 spaces, at a measured
    rate and at 10^6, 10^7, and 10^8 candidates per second."""
    return mwc1616.keyspace_time_table(measured_rate_per_second)


def make_test_wallet(timestamp=None, raw_seed=None):
    """Build a synthetic test wallet from a weak generator, for
    testing the audit commands. The key is synthetic test material
    with no funds and no value. Never use a test key for real funds.

    Give a timestamp (epoch seconds) for a timestamp-seeded key,
    or a raw 32-bit seed for a raw-seeded key.
    """
    if timestamp is not None and raw_seed is not None:
        raise ValueError("give a timestamp or a raw seed, not both")
    if timestamp is None and raw_seed is None:
        raise ValueError("give a timestamp or a raw seed")
    if timestamp is not None:
        key = mwc1616.wallet_key_at(int(timestamp))
        return {
            "pipeline": "timestamp-seeded MWC1616",
            "seed": int(timestamp),
            "seed_hex": "0x%08x" % int(timestamp),
            "private_key_hex": "%064x" % key,
            "address": p2pkh_address(key),
            "synthetic": True,
        }
    seed = int(raw_seed, 16) if isinstance(raw_seed, str) else int(raw_seed)
    key = mwc1616.pure_key_from_seed(seed)
    return {
        "pipeline": "raw 32-bit seed MWC1616",
        "seed": seed,
        "seed_hex": "0x%08x" % seed,
        "private_key_hex": "%064x" % key,
        "address": p2pkh_address(key),
        "synthetic": True,
    }
