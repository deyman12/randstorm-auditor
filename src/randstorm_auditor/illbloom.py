"""CryptoJS 3.x WordArray.random() entropy collapse (CVE-2026-71851),
as documented in the Ill Bloom disclosure.

The vulnerable implementation is a custom variation of George
Marsaglia's multiply-with-carry generator, seeded from
Math.random(), introduced in crypto-js 3.1.2-4 in June 2014 and
present in almost all 3.x releases except 3.2.0 and 3.2.1. Version
4.0.0 in February 2020 replaced it with the platform cryptographic
API. A nominal 128-bit entropy request collapses to about 2^39
effective bits, and a nominal 256-bit request to about 2^47.

The bit accounting: each 4-byte word is produced by a fresh MWC
instance whose only fresh input is one Math.random() draw, plus two
further Math.random() draws that choose the sign of each generator
call. The first draw contributes at most 32 bits (its first bitwise
use truncates to int32). Each word after the first adds the two sign
bits of its calls, except the final word's first call, whose result
only seeds a next word that never runs. The count is therefore
32 + 2n - 1 bits for n words: 39 for 4 words (128-bit request) and
47 for 8 words (256-bit request).

This module reimplements the vulnerable generator in pure Python
from the documented algorithm, with JavaScript double semantics.
It is used here to audit the user's own entropy: if the entropy
can be reproduced from a small seed, it came from the vulnerable
generator.

Scope: synthetic entropy and the user's own entropy only. No
network access, no balance checks, no real recovery phrases.
"""

import math
import time

_MWC_MZ_INIT = 0x3ADE68B1
_MWC_MZ_MULT = 0x9069
_MWC_MW_MULT = 0x4650
_RCACHE_FACTOR = 0x3ADE67B7
_MASK32 = 0xFFFFFFFF
_TWO32 = 0x100000000

# Effective search space, in bits, for a nominal 128-bit request
# (4 words) and a nominal 256-bit request (8 words).
SPACE_BITS_128 = 39
SPACE_BITS_256 = 47


def effective_bits(n_words):
    """Effective search space in bits for an n-word request:
    32 + 2n - 1."""
    return 32 + 2 * n_words - 1


def _to_int32(x):
    """JavaScript ToInt32: truncate toward zero, then take the
    value modulo 2^32 mapped into [-2^31, 2^31)."""
    t = math.trunc(x) % (1 << 32)
    if t >= (1 << 31):
        t -= (1 << 32)
    return t


def _mwc_next(m_z, m_w, sign):
    """One generator call of the 3.x WordArray.random() MWC.

    Returns (new m_z, new m_w, value, numerator), where value is
    the signed float in (-1, 1) and numerator is the signed 32-bit
    integer the value was derived from. The numerator is returned
    so callers can detect the exact-zero edge case with an integer
    comparison, never a float equality.
    """
    w = _to_int32(m_w)
    m_z = _to_int32(_MWC_MZ_MULT * (m_z & 0xFFFF) + (m_z >> 16))
    m_w = _to_int32(_MWC_MW_MULT * (w & 0xFFFF) + (w >> 16))
    num = _to_int32(((m_z << 16) + m_w) & _MASK32)
    return m_z, m_w, (num / _TWO32 + 0.5) * sign, num


def _sign_bit(seed, call_index):
    """Sign of one generator call: bit 32 + call_index of the seed
    integer, set means +1, clear means -1."""
    if (seed >> (32 + call_index)) & 1:
        return 1
    return -1


def wordarray_random(seed, n_bytes):
    """CryptoJS 3.x CryptoJS.lib.WordArray.random(), reimplemented
    in pure Python from the documented algorithm.

    seed is one integer: its low 32 bits are the Math.random()
    derived value (the integer part of Math.random() times 2^32),
    and its higher bits supply the per-call sign draws in call
    order (see _sign_bit). n_bytes is the requested byte count.
    Returns bytes, big-endian words, truncated to n_bytes.
    """
    if seed < 0:
        raise ValueError("seed must be a non-negative integer")
    if n_bytes < 0:
        raise ValueError("n_bytes must be non-negative")
    words = []
    rcache = None
    rcache_zero = False
    call = 0
    for _ in range(0, n_bytes, 4):
        if rcache is None or rcache_zero:
            # First word: a fresh Math.random() draw. Later words:
            # rcache, unless it is exactly zero, in which case the
            # source falls back to a fresh draw.
            m_w_init = float(seed & _MASK32)
        else:
            m_w_init = rcache * _TWO32
        m_z = _MWC_MZ_INIT
        m_w = m_w_init
        m_z, m_w, value_a, num_a = _mwc_next(
            m_z, m_w, _sign_bit(seed, call))
        call += 1
        rcache = value_a * _RCACHE_FACTOR
        rcache_zero = (num_a == -(1 << 31))
        m_z, m_w, value_b, _num_b = _mwc_next(
            m_z, m_w, _sign_bit(seed, call))
        call += 1
        words.append(_to_int32(value_b * _TWO32))
    out = bytearray()
    for word in words:
        out += (word & _MASK32).to_bytes(4, "big")
    return bytes(out[:n_bytes])


def sign_accounting_check():
    """Live check behind the 32 + 2n - 1 count, for a 4-word
    request: flipping the final word's first-call sign leaves the
    output unchanged, while flipping any of the other six
    effective sign bits changes it.

    Returns a dict with both halves of the check.
    """
    base_seed = 0x00ABCDEF
    base = wordarray_random(base_seed, 16)
    # Final word's first call is call index 6 (calls 0..7, the
    # final word uses calls 6 and 7; call 6 seeds a next word
    # that never runs).
    flipped_final_first = wordarray_random(
        base_seed ^ (1 << (32 + 6)), 16)
    final_first_irrelevant = flipped_final_first == base
    others_change = True
    for call_index in (0, 1, 2, 3, 4, 5, 7):
        flipped = wordarray_random(
            base_seed ^ (1 << (32 + call_index)), 16)
        if flipped == base:
            others_change = False
    return {
        "final_word_first_call_irrelevant": final_first_irrelevant,
        "other_sign_bits_change_output": others_change,
        "effective_bits_4_words": effective_bits(4),
        "effective_bits_8_words": effective_bits(8),
    }


def enumerate_illbloom(target_entropy, seed_bits, max_seeds=None):
    """Enumerate low seeds (all sign draws -1, as in a reduced
    seed space) and check whether any reproduces the target
    entropy bytes.

    seed_bits caps the search: seeds run from 0 to 2^seed_bits - 1.
    max_seeds, when given, caps the number of candidates tried.
    Returns (found_seed or None, candidates_tried, seconds, rate).
    The full 2^39 and 2^47 spaces are far beyond a pure-Python
    enumeration; this audits reduced spaces and test fixtures.
    """
    limit = 1 << seed_bits
    if max_seeds is not None:
        limit = min(limit, max_seeds)
    t0 = time.time()
    found = None
    tried = 0
    for seed in range(limit):
        tried += 1
        if wordarray_random(seed, len(target_entropy)) == target_entropy:
            found = seed
            break
    elapsed = time.time() - t0
    rate = tried / elapsed if elapsed > 0.0 else 0.0
    return found, tried, elapsed, rate
