"""Focused adversarial regression tests for hardening edge cases."""
from __future__ import annotations

import dataclasses
import unittest
from types import MappingProxyType

from pypemcage import PemCageFinding, PemPolicy, audit_certificate, audit_der, audit_pem, parse_der, parse_pem
from pypemcage.errors import ERROR_CODES as ERROR
from pypemcage.model import plain_value

import helpers
from helpers import FIXED_NOW, aia_extension, basic_constraints, custom_extension, default_leaf, ec_spki, pem_encode, pss_algorithm, rsa_spki, san_extension

FIXED_POLICY = PemPolicy(now=FIXED_NOW)
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"


def codes(report):
    return {finding.code for finding in report.findings}


class TestAdversarialRegressions(unittest.TestCase):
    def test_policy_object_setattr_cannot_inject_new_attribute(self):
        policy = PemPolicy()
        with self.assertRaises(AttributeError):
            object.__setattr__(policy, "injected", True)
        self.assertFalse(hasattr(policy, "injected"))

    def test_finding_object_setattr_cannot_inject_new_attribute(self):
        finding = PemCageFinding("c", "m")
        with self.assertRaises(AttributeError):
            object.__setattr__(finding, "injected", True)

    def test_block_object_setattr_cannot_inject_new_attribute(self):
        block = parse_pem(pem_encode(b"\x30\x00"))[0]
        with self.assertRaises(AttributeError):
            object.__setattr__(block, "injected", True)

    def test_der_node_object_setattr_cannot_inject_new_attribute(self):
        node = parse_der(b"\x30\x00").root
        with self.assertRaises(AttributeError):
            object.__setattr__(node, "injected", True)

    def test_policy_field_object_setattr_still_blocked_with_slots(self):
        policy = PemPolicy()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(policy, "max_depth", 1)
        self.assertEqual(policy.max_depth, 32)

    def test_cyclic_details_do_not_leak_mutable_container(self):
        details = {}
        details["self"] = details
        finding = PemCageFinding("c", "m", details=details)
        self.assertIsInstance(finding.details, MappingProxyType)
        self.assertIsInstance(finding.details["self"], MappingProxyType)
        self.assertEqual(finding.details["self"]["self"], "<cycle>")
        rendered = finding.to_dict()
        self.assertEqual(rendered["details"]["self"]["self"], "<cycle>")

    def test_deep_details_do_not_leak_mutable_container(self):
        value = []
        current = value
        for _ in range(50):
            child = []
            current.append(child)
            current = child
        frozen = PemCageFinding("c", "m", details={"deep": value}).details["deep"]
        self.assertIsInstance(frozen, tuple)
        self.assertIn("<truncated>", repr(frozen))

    def test_mixed_type_frozen_set_can_be_rendered(self):
        finding = PemCageFinding("c", "m", details={"mixed": {1, "a", (2,)}})
        rendered = finding.to_dict()
        self.assertIsInstance(rendered["details"]["mixed"], list)

    def test_plain_value_mixed_set_is_deterministic_enough(self):
        output = plain_value({frozenset({1, "a"})})
        self.assertEqual(len(output), 1)

    def test_encrypted_pem_blank_line_inside_payload_still_rejected(self):
        text = "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAQID\n\nAQID\n-----END CERTIFICATE-----\n"
        policy = PemPolicy(allow_encrypted_pem=True)
        report = audit_pem(text, policy=policy)
        self.assertEqual(report.findings[0].code, ERROR["PEM_NONCANONICAL_LINE"])

    def test_pem_ascii_whitespace_around_boundaries_rejected(self):
        text = " \t-----BEGIN CERTIFICATE----- \t\nMAA=\n \t-----END CERTIFICATE----- \t\n"
        self.assertFalse(audit_pem(text).safe)

    def test_pem_unicode_space_before_boundary_rejected(self):
        report = audit_pem("\u2003-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")
        self.assertEqual(report.findings[0].code, ERROR["PEM_OUTSIDE_TEXT"])

    def test_der_node_buffer_is_zero_copy_for_children(self):
        raw = bytes.fromhex("3003020101")
        result = parse_der(raw)
        self.assertIs(result.root.buffer, result.root.children[0].buffer)
        self.assertEqual(result.root.content, bytes.fromhex("020101"))
        self.assertEqual(result.root.children[0].content, b"\x01")

    def test_certificate_multidimensional_memoryview_fails_typed(self):
        raw = bytearray(default_leaf())
        raw.extend(b"\x00" * ((2 - len(raw) % 2) % 2))
        view = memoryview(raw).cast("B", [2, len(raw) // 2])
        report = audit_certificate(view, policy=FIXED_POLICY)
        self.assertIn(report.findings[0].code, {ERROR["INPUT_DIMENSIONS"], ERROR["INPUT_FORMAT"], ERROR["INPUT_NONCONTIGUOUS"]})

    def test_ecdsa_null_parameters_are_malformed(self):
        algorithm_override = helpers.algorithm(OID_ECDSA_SHA256, True)
        cert = default_leaf(spki=ec_spki(), signature_oid=OID_ECDSA_SHA256, algorithm_override=algorithm_override)
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_rsa_signature_missing_null_parameters_are_malformed(self):
        algorithm_override = helpers.algorithm(helpers.OID_SHA256_RSA, False)
        cert = default_leaf(algorithm_override=algorithm_override)
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_pss_short_salt_rejected(self):
        cert = default_leaf(
            signature_oid=helpers.OID_RSA_PSS,
            algorithm_override=pss_algorithm(helpers.OID_SHA256, 8),
        )
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], codes(report))

    def test_pss_sha384_valid(self):
        cert = default_leaf(
            signature_oid=helpers.OID_RSA_PSS,
            algorithm_override=pss_algorithm(helpers.OID_SHA384, 48),
        )
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_signature_key_mismatch_rejected(self):
        cert = default_leaf(spki=ec_spki(), signature_oid=helpers.OID_SHA256_RSA)
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_nonascii_dns_san_rejected(self):
        san = custom_extension(helpers.OID_SAN, helpers.seq(helpers.context_primitive(2, b"\xff")))
        cert = default_leaf(extensions=[basic_constraints(False, critical=True), san])
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertEqual(report.findings[0].code, ERROR["X509_SAN_MALFORMED"])

    def test_wrong_length_ip_san_rejected(self):
        san = custom_extension(helpers.OID_SAN, helpers.seq(helpers.context_primitive(7, b"\x7f\x00\x01")))
        cert = default_leaf(extensions=[basic_constraints(False, critical=True), san])
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertEqual(report.findings[0].code, ERROR["X509_SAN_MALFORMED"])

    def test_malformed_aia_extension_rejected(self):
        aia = custom_extension(helpers.OID_AIA, b"\x30")
        cert = default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["leaf.example.com"]), aia])
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_rsa_key_exactly_max_boundary_valid(self):
        cert = default_leaf(spki=rsa_spki(8192))
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertNotIn(ERROR["X509_RSA_KEY_TOO_LARGE"], codes(report))

    def test_rsa_key_one_bit_over_max_flagged(self):
        cert = default_leaf(spki=rsa_spki(8193))
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_RSA_KEY_TOO_LARGE"], codes(report))


    def test_ec_compressed_valid_length_accepted(self):
        cert = default_leaf(spki=ec_spki(compressed=True), signature_oid=OID_ECDSA_SHA256)
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_ec_wrong_point_length_rejected(self):
        point = b"\x04" + b"\x01" * 62
        spki = helpers.seq(helpers.seq(helpers.oid(helpers.OID_EC_PUBLIC_KEY), helpers.oid(helpers.OID_P256)), helpers.bit_string(point))
        cert = default_leaf(spki=spki, signature_oid=OID_ECDSA_SHA256)
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertEqual(report.findings[0].code, ERROR["X509_MALFORMED"])

    def test_ed25519_wrong_length_rejected(self):
        spki = helpers.seq(helpers.algorithm(helpers.OID_ED25519, False), helpers.bit_string(b"\x01" * 31))
        cert = default_leaf(spki=spki, signature_oid=helpers.OID_ED25519)
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertEqual(report.findings[0].code, ERROR["X509_MALFORMED"])

    def test_rsa_public_key_missing_null_parameters_rejected(self):
        key = helpers.seq(helpers.integer(2 ** 2047 + 19), helpers.integer(65537))
        spki = helpers.seq(helpers.algorithm(helpers.OID_RSA, False), helpers.bit_string(key))
        cert = default_leaf(spki=spki, signature_oid=helpers.OID_SHA256_RSA)
        report = audit_certificate(cert, policy=FIXED_POLICY)
        self.assertEqual(report.findings[0].code, ERROR["X509_MALFORMED"])

    def test_mtls_policy_rejects_normal_wildcard(self):
        cert = default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["*.example.com"])])
        report = audit_certificate(cert, policy=PemPolicy(now=FIXED_NOW, allow_wildcards=False))
        self.assertIn(ERROR["X509_SAN_WILDCARD_DANGEROUS"], codes(report))

    def test_audit_der_unexpected_input_type_is_report_not_exception(self):
        report = audit_der(object())
        self.assertEqual(report.findings[0].code, ERROR["INVALID_INPUT"])


if __name__ == "__main__":
    unittest.main()
