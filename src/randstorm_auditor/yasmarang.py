"""Yasmarang timer-window model, for auditing seeds that may come
from the vulnerable firmware window.

Background, from the published record: firmware released 29 March
2021 through 30 July 2026 used the Yasmarang software PRNG instead
of the hardware RNG for seed generation. On the affected models the
fallback stream is seeded from a device identifier XOR a SysTick
timer value, with fixed RTC registers, so the seed space collapses
to the timer window: about 40 bits on Mk2/Mk3 and about 72 bits on
Mk4/Mk5/Q (the latter adds a boot reseed from secure-element
material). The hotfix tag of 31 July 2026 restored the hardware
RNG.

This module reimplements the Yasmarang generator from the published
MicroPython source and the combined fallback plus libngu seed
construction, so the auditor can check whether a seed the user owns
can be reproduced from a device identifier and a timer value inside
a window the user supplies.

Scope: the user's own seeds and synthetic test seeds only. Device
identifiers and timer values here are values the user supplies for
their own device. No network access, no balance checks.
"""

import hashlib
import time

MASK32 = 0xFFFFFFFF
MASK8 = 0xFF

# Yasmarang constants from the published sources. The MicroPython
# default pad and the fixed libngu second-stream constant share
# n 69, d 233, dat 0.
MICROPYTHON_DEFAULT_PAD = 0xEDA4BABA
LIBNGU_PAD = 0x0A8CE26F
YASMARANG_N_DEFAULT = 69
YASMARANG_D_DEFAULT = 233

# Fixed synthetic RTC registers. On the affected models the RTC
# reads static at cold boot, so these contribute zero unknown bits.
RTC_TIME = 0x00120530
RTC_SUBSEC = 0x0000ABCD

# Effective entropy, in bits, for the two model families.
ENTROPY_BITS_MK2_MK3 = 40
ENTROPY_BITS_MK4_MK5_Q = 72


class Yasmarang:
    """Yasmarang PRNG by Ilya Levin, as published in MicroPython.

    State is pad, n, d (32-bit each) and dat (8-bit). The update
    rule is copied from the published C source, in 32-bit
    arithmetic.
    """

    __slots__ = ("pad", "n", "d", "dat")

    def __init__(self, pad, n, d, dat=0):
        self.pad = pad & MASK32
        self.n = n & MASK32
        self.d = d & MASK32
        self.dat = dat & MASK8

    def next_u32(self):
        self.pad = (self.pad + self.dat
                    + (self.d * self.n & MASK32)) & MASK32
        self.pad = ((self.pad << 3) + (self.pad >> 29)) & MASK32
        self.n = self.pad | 2
        self.d ^= ((self.pad << 31) + (self.pad >> 1)) & MASK32
        self.d &= MASK32
        self.dat = (self.dat ^ (self.pad & MASK8)
                    ^ ((self.d >> 8) & MASK8) ^ 1) & MASK8
        return (self.pad ^ ((self.d << 5) & MASK32)
                ^ (self.pad >> 18) ^ (self.dat << 1)) & MASK32


def _fallback_stream(device_id, timer):
    """MicroPython STM32 fallback Yasmarang, seeded on first use.

    pad is the device identifier XOR the timer value, n is the
    RTC time register, d is the RTC sub-second register.
    """
    return Yasmarang(device_id ^ timer, RTC_TIME, RTC_SUBSEC, 0)


def _libngu_stream(reseed=None):
    """libngu fixed Yasmarang stream, optionally boot-reseeded.

    Without a reseed the pad is the published fixed constant.
    With a reseed the pad is the 32-bit reseed value and the
    other state words reset to the published defaults.
    """
    if reseed is None:
        return Yasmarang(LIBNGU_PAD, YASMARANG_N_DEFAULT,
                         YASMARANG_D_DEFAULT, 0)
    return Yasmarang(reseed, YASMARANG_N_DEFAULT,
                     YASMARANG_D_DEFAULT, 0)


def combined_seed_raw(device_id, timer, reseed=None):
    """32 raw seed bytes from the combined firmware provider.

    Eight words, each the XOR of one word from the fallback
    stream and one word from the libngu stream, little-endian.
    """
    fallback = _fallback_stream(device_id, timer)
    libngu = _libngu_stream(reseed)
    out = bytearray()
    for _ in range(8):
        word = fallback.next_u32() ^ libngu.next_u32()
        out += word.to_bytes(4, "little")
    raw = bytes(out)
    assert len(set(raw)) > 4, "seed failed the distinct-bytes check"
    return raw


def seed_hexes(raw):
    """Final seed hexes under both hash variants in the record.

    Early firmware hashed once, the 31 July 2026 hotfix tag hashed
    twice. Hashing cannot add entropy, so the enumeration compares
    the raw bytes and both hexes are reported from the same raw
    material.
    """
    return {
        "raw_hex": raw.hex(),
        "sha256_hex": hashlib.sha256(raw).hexdigest(),
        "sha256d_hex": hashlib.sha256(
            hashlib.sha256(raw).digest()).hexdigest(),
    }


def enumerate_timer_window(device_id, target_raw, window_size,
                           start=0, reseed=None):
    """Enumerate timer values ascending, return the first match.

    Each candidate regenerates the full 32 raw bytes and compares
    them with the target. Returns a dict with the found timer (or
    None), candidates tried, wall seconds, and the measured rate.
    """
    t0 = time.time()
    found = None
    tried = 0
    for timer in range(start, start + window_size):
        tried += 1
        if combined_seed_raw(device_id, timer, reseed) == target_raw:
            found = timer
            break
    seconds = time.time() - t0
    rate = tried / seconds if seconds > 0.0 else 0.0
    return {
        "found_timer": found,
        "found": found is not None,
        "candidates_tried": tried,
        "seconds": seconds,
        "candidates_per_second": rate,
    }
