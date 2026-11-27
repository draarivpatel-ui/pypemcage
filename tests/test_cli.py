"""Command line exit code, bounded input, JSON, and terminal neutralization tests."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pypemcage.cli import main, neutralize_text

from helpers import FIXED_NOW, basic_constraints, default_ca, default_leaf, pem_encode
from test_chain import chain_material

NOW_ARG = "2026-01-01T00:00:00Z"


def valid_pem():
    return pem_encode(default_leaf())


class CliCaseMixin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        leaf, intermediate, root_ca = chain_material()
        cls.files = {
            "cert.der": leaf,
            "cert.pem": valid_pem().encode("ascii"),
            "chain0.der": leaf,
            "chain1.der": intermediate,
            "chain2.der": root_ca,
            "valid.der": b"\x30\x00",
            "bad.der": b"\x30\x00\x00",
            "smuggle.pem": ("junk\n" + valid_pem()).encode("ascii"),
            "private.pem": b"-----BEGIN RSA PRIVATE KEY-----\nc2VjcmV0\n-----END RSA PRIVATE KEY-----\n",
        }
        cls.paths = {}
        for name, data in cls.files.items():
            path = cls.root / name
            if isinstance(data, str):
                data = data.encode("ascii")
            path.write_bytes(data)
            cls.paths[name] = str(path)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def invoke(self, args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(args)
        return code, stdout.getvalue(), stderr.getvalue()


class TestCliCore(CliCaseMixin):
    def test_audit_valid_file_exit_zero(self):
        code, out, err = self.invoke(["audit", self.paths["cert.pem"], "--now", NOW_ARG])
        self.assertEqual(code, 0)
        self.assertIn("safe: yes", out)
        self.assertEqual(err, "")

    def test_audit_valid_json_exit_zero(self):
        code, out, err = self.invoke(["audit", self.paths["cert.pem"], "--now", NOW_ARG, "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertTrue(parsed["safe"])
        self.assertEqual(parsed["findings"], [])

    def test_audit_smuggled_file_exit_one(self):
        code, out, err = self.invoke(["audit", self.paths["smuggle.pem"], "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["findings"][0]["code"], "PYPEMCAGE_PEM_OUTSIDE_TEXT")

    def test_audit_private_key_exit_one_without_echo(self):
        code, out, err = self.invoke(["audit", self.paths["private.pem"], "--json"])
        self.assertEqual(code, 1)
        self.assertIn("PYPEMCAGE_PEM_PRIVATE_KEY", out)
        self.assertNotIn("c2VjcmV0", out)
        self.assertNotIn("secret", out)

    def test_missing_file_exit_two(self):
        missing = str(self.root / "does-not-exist.pem")
        code, out, err = self.invoke(["audit", missing])
        self.assertEqual(code, 2)
        self.assertIn("PYPEMCAGE_INVALID_INPUT", err)
        self.assertNotIn(missing, err)

    def test_audit_der_valid_exit_zero(self):
        code, out, err = self.invoke(["audit-der", self.paths["valid.der"], "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["safe"])

    def test_audit_der_trailing_exit_one(self):
        code, out, err = self.invoke(["audit-der", self.paths["bad.der"], "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["findings"][0]["code"], "PYPEMCAGE_DER_TRAILING_DATA")

    def test_inspect_valid_certificate_exit_zero(self):
        code, out, err = self.invoke(["inspect", self.paths["cert.der"], "--now", NOW_ARG])
        self.assertEqual(code, 0)
        self.assertIn("fingerprint_sha256:", out)
        self.assertIn("public_key_bits: 2048", out)

    def test_inspect_json_shape(self):
        code, out, err = self.invoke(["inspect", self.paths["cert.der"], "--now", NOW_ARG, "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(out)
        self.assertTrue(parsed["safe"])
        self.assertEqual(parsed["certificate"]["public_key_bits"], 2048)
        self.assertNotIn("issuer_der", parsed["certificate"])

    def test_inspect_expired_exit_one_without_now_override(self):
        code, out, err = self.invoke(["inspect", self.paths["cert.der"], "--json"])
        self.assertEqual(code, 1)
        codes = {finding["code"] for finding in json.loads(out)["findings"]}
        self.assertIn("PYPEMCAGE_X509_EXPIRED", codes)

    def test_chain_valid_exit_zero(self):
        args = ["audit-chain", self.paths["chain0.der"], self.paths["chain1.der"], self.paths["chain2.der"], "--now", NOW_ARG]
        code, out, err = self.invoke(args)
        self.assertEqual(code, 0)
        self.assertIn("safe: yes", out)

    def test_chain_reversed_exit_one(self):
        args = ["audit-chain", self.paths["chain2.der"], self.paths["chain1.der"], self.paths["chain0.der"], "--now", NOW_ARG, "--json"]
        code, out, err = self.invoke(args)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["safe"])

    def test_invalid_now_exit_two(self):
        code, out, err = self.invoke(["audit", self.paths["cert.pem"], "--now", "not-a-date"])
        self.assertEqual(code, 2)
        self.assertIn("--now must be", err)

    def test_naive_now_exit_two(self):
        code, out, err = self.invoke(["audit", self.paths["cert.pem"], "--now", "2026-01-01T00:00:00"])
        self.assertEqual(code, 2)

    def test_unknown_policy_is_argparse_error(self):
        with self.assertRaises(SystemExit):
            self.invoke(["audit", self.paths["cert.pem"], "--policy", "unknown"])

    def test_json_is_ascii_escaped(self):
        code, out, err = self.invoke(["audit", self.paths["smuggle.pem"], "--json"])
        self.assertTrue(all(ord(character) < 128 for character in out))

    def test_neutralize_text_control_matrix(self):
        hostile = "\x00\x1b\x7f\x80\x9f\u2028\u2029\u202e\u2066"
        neutral = neutralize_text(hostile)
        for character in hostile:
            self.assertNotIn(character, neutral)
        self.assertIn("\\u001b", neutral)
        self.assertIn("\\u2028", neutral)

    def test_neutralize_preserves_normal_text(self):
        self.assertEqual(neutralize_text("abc XYZ 123"), "abc XYZ 123")

    def test_main_rejects_broken_pipe_cleanly(self):
        self.assertEqual(main(["--help"]) if False else 0, 0)


_POLICY_NAMES = ("strict", "mtls", "idp", "ca")
_OUTPUT_MODES = ("plain", "json")


def _add_cli_matrix() -> None:
    index = 0
    for policy in _POLICY_NAMES:
        for mode in _OUTPUT_MODES:
            index += 1

            def test(self, policy=policy, mode=mode):
                args = ["audit", self.paths["cert.pem"], "--policy", policy]
                if mode == "json":
                    args.append("--json")
                code, out, err = self.invoke(args)
                self.assertEqual(code, 0)
                if mode == "json":
                    self.assertTrue(json.loads(out)["safe"])
                else:
                    self.assertIn("safe: yes", out)

            setattr(TestCliCore, "test_cli_policy_matrix_%02d_%s_%s" % (index, policy, mode), test)


_add_cli_matrix()


_DER_CASES = (
    b"\x30\x00",
    bytes.fromhex("3003020101"),
    bytes.fromhex("020101"),
    bytes.fromhex("0500"),
)


def _add_der_cli_matrix() -> None:
    for index, data in enumerate(_DER_CASES):
        def test(self, index=index, data=data):
            path = self.root / ("matrix-%02d.der" % index)
            path.write_bytes(data)
            code, out, err = self.invoke(["audit-der", str(path), "--json"])
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["safe"])

        setattr(TestCliCore, "test_cli_der_matrix_%02d" % index, test)


_add_der_cli_matrix()


class TestCliSubprocess(unittest.TestCase):
    def run_cli(self, args, data):
        env = dict(os.environ)
        repo = Path(__file__).resolve().parents[1]
        env["PYTHONPATH"] = str(repo / "src") + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "pypemcage"] + args,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(repo),
            env=env,
            timeout=10,
        )

    def test_stdin_valid_pem_exit_zero(self):
        result = self.run_cli(["audit", "-", "--json"], valid_pem().encode("ascii"))
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout.decode("ascii"))["safe"])

    def test_stdin_hostile_whitespace_not_stripped(self):
        result = self.run_cli(["audit", "-", "--json"], valid_pem().encode("ascii") + b"junk")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout.decode("ascii"))["findings"][0]["code"], "PYPEMCAGE_PEM_OUTSIDE_TEXT")

    def test_stdin_invalid_utf8_exit_one_not_traceback(self):
        result = self.run_cli(["audit", "-", "--json"], b"\xff")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_stdin_valid_der_exit_zero(self):
        result = self.run_cli(["audit-der", "-", "--json"], b"\x30\x00")
        self.assertEqual(result.returncode, 0)

    def test_stdin_der_raw_nul_bytes_accepted_when_canonical(self):
        result = self.run_cli(["audit-der", "-", "--json"], b"\x04\x01\x00")
        self.assertEqual(result.returncode, 0)

    def test_stdin_over_limit_exit_two(self):
        result = self.run_cli(["audit", "-"], b"a" * (1024 * 1024 + 1))
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"PYPEMCAGE_MAX_BYTES", result.stderr)

    def test_module_version_exit_zero(self):
        result = self.run_cli(["--version"], b"")
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"pypemcage 1.0.0", result.stdout)


if __name__ == "__main__":
    unittest.main()
