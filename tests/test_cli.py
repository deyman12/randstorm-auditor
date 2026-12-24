"""CLI smoke tests for randstorm-auditor. All keys and seeds are
synthetic test material, with no funds and no value.
"""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from randstorm_auditor import audit, cli, illbloom, yasmarang


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_info(self):
        code, out, _ = run_cli(["info"])
        self.assertEqual(code, 0)
        self.assertIn("39 bits", out)
        self.assertIn("47 bits", out)
        self.assertIn("40 bits", out)

    def test_keyspace(self):
        code, out, _ = run_cli(["keyspace", "--rate", "1000000"])
        self.assertEqual(code, 0)
        table = json.loads(out)
        self.assertAlmostEqual(
            table["pure_2_32_seed_space"]["seconds_at_1e+06_per_second"],
            4294.967296, places=4)

    def test_gen_test_wallet_and_audit_key(self):
        code, out, _ = run_cli(
            ["gen-test-wallet", "--timestamp", "1325376500"])
        self.assertEqual(code, 0)
        wallet = json.loads(out)
        self.assertTrue(wallet["synthetic"])
        code, out, _ = run_cli([
            "audit-key", "--priv", wallet["private_key_hex"],
            "--created", "1325376500", "--window-seconds", "120"])
        self.assertEqual(code, 2)
        result = json.loads(out)
        self.assertEqual(result["verdict"], "VULNERABLE")

    def test_audit_key_not_found_exit_zero(self):
        key = "%064x" % 123456789
        code, out, _ = run_cli([
            "audit-key", "--priv", key,
            "--created", "1325376500", "--window-seconds", "60"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["verdict"], "NOT FOUND")

    def test_audit_entropy(self):
        target = illbloom.wordarray_random(54321, 16).hex()
        code, out, _ = run_cli([
            "audit-entropy", "--entropy", target,
            "--seed-bits", "17"])
        self.assertEqual(code, 2)
        result = json.loads(out)
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["found_seed"], 54321)

    def test_audit_yasmarang(self):
        raw = yasmarang.combined_seed_raw(0x1A2B3C4D, 4321)
        code, out, _ = run_cli([
            "audit-yasmarang", "--seed", raw.hex(),
            "--device-id", "0x1A2B3C4D",
            "--timer-window", "10000"])
        self.assertEqual(code, 2)
        result = json.loads(out)
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertEqual(result["found_timer"], 4321)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
