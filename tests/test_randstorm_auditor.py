"""Tests for randstorm-auditor.

Vectors marked "lab" were verified live against the lab modules
before this tool was written: the MWC1616 stream and addresses
against randstorm_mwc1616_pure_model.py, the Ill Bloom entropy
against cryptojs_wordarray_random_entropy.py, and the Yasmarang
seed bytes against coldcard_yasmarang_seed_entropy.py. All test
keys and seeds are synthetic, with no funds and no value.
"""

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from randstorm_auditor import audit, illbloom, mwc1616, yasmarang
from randstorm_auditor.secp256k1 import (
    _ripemd160_pure,
    p2pkh_address,
)


class TestMWC1616(unittest.TestCase):
    def test_determinism(self):
        a = mwc1616.MWC1616(0x20003039)
        b = mwc1616.MWC1616(0x20003039)
        self.assertEqual([a.next_u32() for _ in range(4)],
                         [b.next_u32() for _ in range(4)])

    def test_stream_first_outputs(self):
        # Lab vector: first four outputs for seed 0x20003039.
        gen = mwc1616.MWC1616(0x20003039)
        self.assertEqual([gen.next_u32() for _ in range(4)],
                         [0x3499A9B7, 0x6A6BEE90,
                          0x0E354EE4, 0x32C1A46F])

    def test_pure_address_lab_vector(self):
        # Lab staged vector: seed 0x20003039.
        self.assertEqual(
            mwc1616.pure_address_from_seed(0x20003039),
            "1Km7pXYa2yhdqte9CSu88FReEi3pU9t1kP")

    def test_pure_address_staged_vector(self):
        # Lab staged enumeration vector: seed 536871560.
        self.assertEqual(
            mwc1616.pure_address_from_seed(536871560),
            "19fo3ei89hbAN4sVE4TWHcpcbakzaWBzwL")

    def test_timestamp_address_lab_vector(self):
        # Lab vector: 2012-01-01 00:00:00 UTC as a timestamp seed.
        self.assertEqual(
            mwc1616.timestamp_address_at(1325376000),
            "12ZT4A3r3gy5KL6DV88fPocNfAsqSJUyAr")

    def test_keyspace_table_reference_rates(self):
        table = mwc1616.keyspace_time_table(141.5626239390197)
        pure = table["pure_2_32_seed_space"]
        self.assertAlmostEqual(
            pure["seconds_at_1e+06_per_second"], 4294.967296, places=4)
        self.assertAlmostEqual(
            pure["seconds_at_1e+08_per_second"], 42.94967296, places=4)
        ts = table["timestamp_millisecond_space"]
        self.assertAlmostEqual(
            ts["seconds_at_1e+06_per_second"], 157766.399, places=3)
        self.assertAlmostEqual(
            ts["seconds_at_1e+08_per_second"], 1577.66399, places=4)


class TestSecp256k1(unittest.TestCase):
    def test_ripemd160_vectors(self):
        self.assertEqual(
            _ripemd160_pure(b"").hex(),
            "9c1185a5c5e9fc54612808977ee8f548b2258d31")
        self.assertEqual(
            _ripemd160_pure(b"abc").hex(),
            "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
        self.assertEqual(
            _ripemd160_pure(b"a" * 1000000).hex(),
            "52783243c1697bdbe16d37f97f68f08325dc1528")

    def test_ripemd160_matches_hashlib(self):
        for data in (b"hello world", b"randstorm", bytes(range(256))):
            self.assertEqual(
                _ripemd160_pure(data),
                hashlib.new("ripemd160", data).digest())

    def test_privkey_one_address(self):
        self.assertEqual(
            p2pkh_address(1),
            "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH")


class TestIllBloom(unittest.TestCase):
    def test_wordarray_lab_vector(self):
        # Lab staged vector: seed 11044943, 16 bytes.
        self.assertEqual(
            illbloom.wordarray_random(11044943, 16).hex(),
            "6308bf104e525f116aaae2076e3c7ad3")

    def test_wordarray_determinism(self):
        self.assertEqual(illbloom.wordarray_random(424242, 16),
                         illbloom.wordarray_random(424242, 16))

    def test_effective_bits(self):
        self.assertEqual(illbloom.effective_bits(4), 39)
        self.assertEqual(illbloom.effective_bits(8), 47)

    def test_sign_accounting(self):
        check = illbloom.sign_accounting_check()
        self.assertTrue(check["final_word_first_call_irrelevant"])
        self.assertTrue(check["other_sign_bits_change_output"])

    def test_enumeration_finds_reduced_seed(self):
        target = illbloom.wordarray_random(54321, 16)
        found, tried, _, _ = illbloom.enumerate_illbloom(
            target, 17)
        self.assertEqual(found, 54321)
        self.assertEqual(tried, 54322)


class TestYasmarang(unittest.TestCase):
    def test_combined_seed_lab_vector(self):
        # Lab staged vector: device 0x1A2B3C4D, timer 700000.
        raw = yasmarang.combined_seed_raw(0x1A2B3C4D, 700000)
        self.assertEqual(
            raw.hex(),
            "1e40be81347f8274147ca2bc726b35eb1d75ee540edbfbaf8"
            "ba0f9dc57b3ffa8")

    def test_determinism(self):
        a = yasmarang.combined_seed_raw(0x1A2B3C4D, 12345)
        b = yasmarang.combined_seed_raw(0x1A2B3C4D, 12345)
        self.assertEqual(a, b)

    def test_timer_enumeration_finds_timer(self):
        target = yasmarang.combined_seed_raw(0x1A2B3C4D, 4321)
        result = yasmarang.enumerate_timer_window(
            0x1A2B3C4D, target, 10000)
        self.assertTrue(result["found"])
        self.assertEqual(result["found_timer"], 4321)

    def test_timer_enumeration_misses_wrong_device(self):
        target = yasmarang.combined_seed_raw(0x1A2B3C4D, 4321)
        result = yasmarang.enumerate_timer_window(
            0x5E6F7A8B, target, 1000)
        self.assertFalse(result["found"])


class TestAudit(unittest.TestCase):
    def test_audit_key_finds_timestamp_seed(self):
        wallet = audit.make_test_wallet(timestamp=1325376500)
        result = audit.audit_private_key(
            priv_hex=wallet["private_key_hex"],
            created=1325376500, window_seconds=120)
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["findings"][0]["seed"], 1325376500)
        self.assertEqual(result["findings"][0]["pipeline"],
                         "timestamp-seeded MWC1616")

    def test_audit_key_by_address_only(self):
        wallet = audit.make_test_wallet(timestamp=1325376500)
        result = audit.audit_private_key(
            address=wallet["address"],
            created=1325376500, window_seconds=120)
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_audit_key_misses_full_entropy_key(self):
        key = int.from_bytes(os.urandom(32), "big") % (
            2 ** 256 - 1) or 1
        result = audit.audit_private_key(
            priv_hex="%064x" % key,
            created=1325376500, window_seconds=60)
        self.assertEqual(result["verdict"], "NOT FOUND")

    def test_audit_key_finds_raw_seed(self):
        wallet = audit.make_test_wallet(raw_seed="0x20000064")
        result = audit.audit_private_key(
            priv_hex=wallet["private_key_hex"],
            raw_base="0x20000000", raw_size=300)
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["findings"][0]["seed"], 0x20000064)

    def test_audit_key_rejects_bad_privkey(self):
        with self.assertRaises(ValueError):
            audit.audit_private_key(priv_hex="zz", created=1325376500)

    def test_audit_entropy_finds_reduced_seed(self):
        target = illbloom.wordarray_random(54321, 16)
        result = audit.audit_entropy(target.hex(), seed_bits=17)
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["found_seed"], 54321)
        self.assertEqual(result["effective_bits"], 39)

    def test_audit_entropy_misses_full_entropy(self):
        result = audit.audit_entropy(os.urandom(16).hex(),
                                     seed_bits=16)
        self.assertEqual(result["verdict"], "NOT FOUND")

    def test_audit_yasmarang_finds_timer(self):
        raw = yasmarang.combined_seed_raw(0x1A2B3C4D, 4321)
        result = audit.audit_yasmarang_seed(
            raw.hex(), "0x1A2B3C4D", timer_window=10000)
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["found_timer"], 4321)

    def test_audit_yasmarang_hash_variant(self):
        raw = yasmarang.combined_seed_raw(0x1A2B3C4D, 4321)
        digest = hashlib.sha256(
            hashlib.sha256(raw).digest()).hexdigest()
        result = audit.audit_yasmarang_seed_hash(
            digest, "0x1A2B3C4D", timer_window=10000,
            hash_variant="sha256d")
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["found_timer"], 4321)

    def test_make_test_wallet_rejects_both(self):
        with self.assertRaises(ValueError):
            audit.make_test_wallet(timestamp=1, raw_seed="0x1")


if __name__ == "__main__":
    unittest.main()
