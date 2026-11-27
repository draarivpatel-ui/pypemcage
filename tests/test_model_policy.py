"""Immutability, policy validation, typed error, and input-boundary tests."""
from __future__ import annotations

import dataclasses
import json
import unittest
from datetime import datetime, timezone
from types import MappingProxyType

from pypemcage import (
    CA_POLICY,
    IDP_POLICY,
    MTLS_POLICY,
    STRICT_POLICY,
    PemCageError,
    PemCageFinding,
    PemPolicy,
    audit_pem,
    get_policy,
    parse_der,
    parse_pem,
    validate_certificate,
)
from pypemcage.errors import ERROR_CODES as ERROR
from pypemcage.model import CertificateAuditReport, ChainAuditReport, DerAuditReport, PemAuditReport, freeze_value, plain_value

from helpers import FIXED_NOW, default_leaf, pem_encode


def simple_pem(payload: bytes = b"\x30\x00") -> str:
    return pem_encode(payload)


def simple_der():
    return b"\x30\x00"


class TestImmutability(unittest.TestCase):
    def assert_frozen(self, obj, field):
        with self.assertRaises(dataclasses.FrozenInstanceError):
            setattr(obj, field, object())
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(obj, field, object())

    def test_policy_frozen_normal_and_object_setattr(self):
        self.assert_frozen(PemPolicy(), "max_depth")

    def test_policy_reinit_blocked(self):
        policy = PemPolicy()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            policy.__init__()

    def test_dataclasses_replace_creates_changed_copy(self):
        policy = dataclasses.replace(PemPolicy(), max_depth=4)
        self.assertEqual(policy.max_depth, 4)
        self.assertEqual(PemPolicy().max_depth, 32)

    def test_finding_frozen(self):
        self.assert_frozen(PemCageFinding("c", "m"), "code")

    def test_pem_block_frozen(self):
        block = parse_pem(simple_pem())[0]
        self.assert_frozen(block, "label")

    def test_der_node_frozen(self):
        node = parse_der(simple_der()).root
        self.assert_frozen(node, "tag_number")

    def test_pem_report_frozen(self):
        report = audit_pem(simple_pem())
        self.assert_frozen(report, "safe")

    def test_der_report_frozen(self):
        report = DerAuditReport(True, tuple(), parse_der(simple_der()).root)
        self.assert_frozen(report, "safe")

    def test_certificate_report_frozen(self):
        report = CertificateAuditReport(True, tuple(), None)
        self.assert_frozen(report, "safe")

    def test_chain_report_frozen(self):
        report = ChainAuditReport(True, tuple(), tuple())
        self.assert_frozen(report, "safe")

    def test_certificate_extension_frozen(self):
        info = validate_certificate(default_leaf(), policy=PemPolicy(now=FIXED_NOW))
        self.assert_frozen(info.extensions[0], "oid")

    def test_certificate_info_frozen(self):
        info = validate_certificate(default_leaf(), policy=PemPolicy(now=FIXED_NOW))
        self.assert_frozen(info, "serial_number")

    def test_preset_frozen(self):
        self.assert_frozen(STRICT_POLICY, "max_bytes")
        self.assert_frozen(MTLS_POLICY, "max_chain_length")
        self.assert_frozen(IDP_POLICY, "require_san")
        self.assert_frozen(CA_POLICY, "expect_leaf")

    def test_finding_details_recursively_frozen(self):
        details = {"outer": [{"inner": [1, 2]}, {"set": {3, 4}}]}
        finding = PemCageFinding("c", "m", details=details)
        details["outer"][0]["inner"].append(99)
        self.assertIsInstance(finding.details, MappingProxyType)
        self.assertIsInstance(finding.details["outer"], tuple)
        self.assertIsInstance(finding.details["outer"][0], MappingProxyType)
        self.assertEqual(finding.details["outer"][0]["inner"], (1, 2))
        with self.assertRaises(TypeError):
            finding.details["new"] = 1

    def test_pem_block_der_copied(self):
        backing = bytearray(b"\x30\x00")
        result = parse_pem(simple_pem(bytes(backing)))
        backing[:] = b"\x31\x00"
        self.assertEqual(result[0].der, b"\x30\x00")

    def test_report_findings_tuple_copied(self):
        finding = PemCageFinding("c", "m")
        findings = [finding]
        report = PemAuditReport(False, findings, tuple(), 0)
        findings.append(finding)
        self.assertEqual(len(report.findings), 1)

    def test_der_node_children_tuple_copied(self):
        result = parse_der(bytes.fromhex("3003020101"))
        child = result.root.children[0]
        self.assertEqual(result.root.children, (child,))
        with self.assertRaises(AttributeError):
            result.root.children.append(child)

    def test_freeze_value_deep(self):
        frozen = freeze_value({"a": [{"b": {1, 2}}]})
        self.assertIsInstance(frozen, MappingProxyType)
        self.assertIsInstance(frozen["a"], tuple)
        self.assertIsInstance(frozen["a"][0]["b"], frozenset)

    def test_plain_value_round_trips_json_types(self):
        plain = plain_value(freeze_value({"a": [(1, 2)], "b": b"\x01"}))
        self.assertEqual(plain["a"], [[1, 2]])
        self.assertEqual(plain["b"], "01")
        json.dumps(plain)

    def test_public_report_json_serializable(self):
        json.dumps(audit_pem(simple_pem()).to_dict())
        json.dumps(DerAuditReport(True, tuple(), parse_der(simple_der()).root).to_dict())

    def test_error_shape(self):
        error = PemCageError("PYPEMCAGE_TEST", "detail", 7, {"x": 1})
        self.assertEqual(error.code, "PYPEMCAGE_TEST")
        self.assertEqual(error.detail, "detail")
        self.assertEqual(error.offset, 7)
        self.assertEqual(error.to_dict()["details"]["x"], 1)
        with self.assertRaises(TypeError):
            error.details["x"] = 2

    def test_private_key_error_does_not_include_payload(self):
        marker = "c2VjcmV0"
        report = audit_pem("-----BEGIN PRIVATE KEY-----\n" + marker + "\n-----END PRIVATE KEY-----\n")
        rendered = repr(report.to_dict())
        self.assertNotIn(marker, rendered)
        self.assertNotIn("secret", rendered)


_INVALID_POLICY_VALUES = [
    ("max_bytes", 0), ("max_bytes", -1), ("max_bytes", 64 * 1024 * 1024 + 1), ("max_bytes", "1024"), ("max_bytes", True),
    ("max_blocks", 0), ("max_blocks", 1025), ("max_blocks", "2"),
    ("max_block_bytes", 0), ("max_block_bytes", 16 * 1024 * 1024 + 1), ("max_block_bytes", "2"),
    ("max_depth", 0), ("max_depth", 513), ("max_depth", 1.5),
    ("max_nodes", 0), ("max_nodes", 1000001), ("max_nodes", "5"),
    ("max_findings", -1), ("max_findings", 100001), ("max_findings", "0"),
    ("max_chain_length", 0), ("max_chain_length", 65), ("max_chain_length", "2"),
    ("clock_skew_seconds", -1), ("clock_skew_seconds", 86401), ("clock_skew_seconds", "0"),
    ("max_leaf_validity_days", 0), ("max_leaf_validity_days", 36501), ("max_leaf_validity_days", "398"),
    ("min_rsa_bits", 511), ("min_rsa_bits", 16385), ("min_rsa_bits", "2048"),
    ("max_rsa_bits", 1023), ("max_rsa_bits", 32769), ("max_rsa_bits", "8192"),
    ("min_rsa_exponent", 2), ("min_rsa_exponent", 4294967296), ("min_rsa_exponent", "65537"),
]


def _add_invalid_policy_matrix() -> None:
    for index, (field, value) in enumerate(_INVALID_POLICY_VALUES):
        def test(self, field=field, value=value):
            with self.assertRaises(PemCageError) as caught:
                PemPolicy(**{field: value})
            self.assertEqual(caught.exception.code, ERROR["INVALID_POLICY"])

        setattr(TestImmutability, "test_invalid_policy_%02d_%s" % (index, field), test)


_add_invalid_policy_matrix()


_BOOL_FIELDS = (
    "reject_private_keys", "allow_encrypted_pem", "require_san", "allow_self_signed",
    "allow_incomplete_chain", "allow_wildcards", "allow_dsa", "allow_unknown_signature_algorithms", "expect_leaf",
)


def _add_bool_policy_matrix() -> None:
    for index, field in enumerate(_BOOL_FIELDS):
        for wrong_index, wrong in enumerate((1, "true", None)):
            def test(self, field=field, wrong=wrong):
                with self.assertRaises(PemCageError):
                    PemPolicy(**{field: wrong})

            setattr(TestImmutability, "test_policy_bool_%02d_%02d_%s" % (index, wrong_index, field), test)


_add_bool_policy_matrix()


class TestPolicyAndInputs(unittest.TestCase):
    def test_min_rsa_bits_cannot_exceed_max(self):
        with self.assertRaises(PemCageError):
            PemPolicy(min_rsa_bits=4096, max_rsa_bits=2048)

    def test_naive_now_rejected(self):
        with self.assertRaises(PemCageError):
            PemPolicy(now=datetime(2026, 1, 1))

    def test_aware_now_normalized_to_utc(self):
        aware = datetime(2026, 1, 1, 5, 30, tzinfo=timezone.utc)
        self.assertEqual(PemPolicy(now=aware).now, aware)

    def test_wrong_now_type_rejected(self):
        with self.assertRaises(PemCageError):
            PemPolicy(now="2026-01-01")

    def test_allowed_signature_string_rejected(self):
        with self.assertRaises(PemCageError):
            PemPolicy(allowed_signature_oids="1.2.3")

    def test_allowed_signature_empty_string_rejected(self):
        with self.assertRaises(PemCageError):
            PemPolicy(allowed_signature_oids=("1.2.3", ""))

    def test_allowed_signature_non_string_rejected(self):
        with self.assertRaises(PemCageError):
            PemPolicy(allowed_signature_oids=(1, 2))

    def test_allowed_curve_non_string_rejected(self):
        with self.assertRaises(PemCageError):
            PemPolicy(allowed_ec_curves=(None,))

    def test_allowed_oid_duplicates_removed(self):
        policy = PemPolicy(allowed_signature_oids=["1.2.3", "1.2.3"])
        self.assertEqual(policy.allowed_signature_oids, ("1.2.3",))

    def test_get_policy_names(self):
        self.assertIs(get_policy("strict"), STRICT_POLICY)
        self.assertIs(get_policy("mtls"), MTLS_POLICY)
        self.assertIs(get_policy("idp"), IDP_POLICY)
        self.assertIs(get_policy("ca"), CA_POLICY)

    def test_get_policy_case_and_whitespace(self):
        self.assertIs(get_policy("  STRICT  "), STRICT_POLICY)

    def test_get_policy_unknown(self):
        with self.assertRaises(PemCageError):
            get_policy("unknown")

    def test_get_policy_wrong_type(self):
        with self.assertRaises(PemCageError):
            get_policy(None)

    def test_preset_relationships(self):
        self.assertFalse(MTLS_POLICY.allow_wildcards)
        self.assertFalse(IDP_POLICY.require_san)
        self.assertFalse(CA_POLICY.expect_leaf)
        self.assertTrue(CA_POLICY.allow_self_signed)

    def test_pem_released_memoryview(self):
        view = memoryview(bytearray(simple_pem().encode("ascii")))
        view.release()
        report = audit_pem(view)
        self.assertEqual(report.findings[0].code, ERROR["INPUT_RELEASED"])

    def test_pem_noncontiguous_memoryview(self):
        view = memoryview(bytearray(simple_pem().encode("ascii") * 2))[::2]
        report = audit_pem(view)
        self.assertEqual(report.findings[0].code, ERROR["INPUT_NONCONTIGUOUS"])

    def test_pem_multidimensional_memoryview(self):
        raw = bytearray(simple_pem().encode("ascii"))
        raw.extend(b"\x00" * ((4 - len(raw) % 4) % 4))
        view = memoryview(raw).cast("B", [2, len(raw) // 2])
        report = audit_pem(view)
        self.assertEqual(report.findings[0].code, ERROR["INPUT_DIMENSIONS"])

    def test_der_released_memoryview(self):
        view = memoryview(bytearray(b"\x30\x00"))
        view.release()
        from pypemcage import audit_der
        report = audit_der(view)
        self.assertEqual(report.findings[0].code, ERROR["INPUT_RELEASED"])

    def test_bytes_subclass_rejected(self):
        class CustomBytes(bytes):
            pass
        from pypemcage import audit_der
        report = audit_der(CustomBytes(b"\x30\x00"))
        self.assertEqual(report.findings[0].code, ERROR["INVALID_INPUT"])

    def test_pem_bytes_subclass_rejected(self):
        class CustomBytes(bytes):
            pass
        report = audit_pem(CustomBytes(simple_pem().encode("ascii")))
        self.assertEqual(report.findings[0].code, ERROR["INVALID_INPUT"])

    def test_input_not_mutated_by_pem_parse(self):
        backing = bytearray(simple_pem().encode("ascii"))
        before = bytes(backing)
        parse_pem(backing)
        self.assertEqual(bytes(backing), before)

    def test_input_not_mutated_by_der_parse(self):
        backing = bytearray(b"\x30\x00")
        parse_der(backing)
        self.assertEqual(backing, bytearray(b"\x30\x00"))

    def test_max_findings_zero_valid_policy(self):
        policy = PemPolicy(max_findings=0)
        self.assertEqual(policy.max_findings, 0)

    def test_boundary_policy_valid(self):
        policy = PemPolicy(max_depth=1, max_nodes=1, max_findings=0, max_chain_length=1, clock_skew_seconds=0)
        self.assertEqual(policy.max_depth, 1)
        self.assertEqual(policy.max_findings, 0)


if __name__ == "__main__":
    unittest.main()
