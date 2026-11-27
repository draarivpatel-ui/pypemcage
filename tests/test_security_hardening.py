"""Regression tests for adversarial audit findings fixed in this hardening round."""
from __future__ import annotations

import unittest

from pypemcage import PemPolicy, audit_certificate, audit_chain, audit_der, audit_pem
from pypemcage.errors import ERROR_CODES as ERROR

import helpers
from helpers import (
    FIXED_NOW,
    aia_extension,
    algorithm,
    basic_constraints,
    bit_string,
    crldp_extension,
    custom_extension,
    default_leaf,
    eku_extension,
    explicit,
    integer,
    key_usage_extension,
    make_cert,
    name,
    octet_string,
    pem_encode,
    rsa_spki,
    san_extension,
    seq,
    aset,
    oid,
    tlv,
    utc_time,
)

FIXED_POLICY = PemPolicy(now=FIXED_NOW)
OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
OID_EMAIL_PROTECTION = "1.3.6.1.5.5.7.3.4"
OID_ANY_EKU = "2.5.29.37.0"


def codes(report):
    return {finding.code for finding in report.findings}


def leaf_with(*extra):
    return default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["leaf.example.com"])] + list(extra))


def custom_cert(*, subject_name_der=None, issuer_name_der=None, extensions=None, tbs_suffix=(), serial_number=1):
    exts = list(extensions) if extensions is not None else [basic_constraints(False, critical=True), san_extension(["leaf.example.com"])]
    tbs = seq(
        explicit(0, integer(2)),
        integer(serial_number),
        algorithm(helpers.OID_SHA256_RSA, True),
        issuer_name_der if issuer_name_der is not None else name("Test Root"),
        seq(utc_time(FIXED_NOW - helpers.timedelta(days=1)), utc_time(FIXED_NOW + helpers.timedelta(days=30))),
        subject_name_der if subject_name_der is not None else name("leaf.example.com"),
        rsa_spki(),
        *tbs_suffix,
        explicit(3, seq(*exts)),
    )
    return seq(tbs, algorithm(helpers.OID_SHA256_RSA, True), bit_string(b"\x2a" * 32))


def ca_without_key_usage():
    return make_cert(
        subject_cn="Test Root",
        issuer_cn="Test Root",
        extensions=[basic_constraints(True, path_length=1, critical=True)],
        not_before=FIXED_NOW - helpers.timedelta(days=10),
        not_after=FIXED_NOW + helpers.timedelta(days=365),
    )


class TestPemAndDerHardening(unittest.TestCase):
    def test_ascii_whitespace_around_begin_boundary_rejected(self):
        text = "  -----BEGIN CERTIFICATE-----  \nMAA=\n-----END CERTIFICATE-----\n"
        self.assertFalse(audit_pem(text).safe)

    def test_ascii_whitespace_around_end_boundary_rejected(self):
        text = "-----BEGIN CERTIFICATE-----\nMAA=\n  -----END CERTIFICATE-----  \n"
        self.assertFalse(audit_pem(text).safe)

    def test_unicode_or_nul_before_boundary_rejected(self):
        for prefix in ("\u2003", "\ufeff", "\x00", "\u202e"):
            with self.subTest(prefix=repr(prefix)):
                self.assertFalse(audit_pem(prefix + "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n").safe)

    def test_universal_reserved_tags_rejected(self):
        for data in (b"\x00\x00", b"\x0f\x00"):
            with self.subTest(data=data.hex()):
                report = audit_der(data)
                self.assertFalse(report.safe)
                self.assertEqual(report.findings[0].code, ERROR["DER_TYPE_MISMATCH"])

    def test_real_zero_is_canonical(self):
        self.assertTrue(audit_der(b"\x09\x00").safe)

    def test_noncanonical_real_encodings_rejected(self):
        nonminimal_exponent = b"\x09\x04\x82\x80\x00\x03"
        noncanonical_decimal = tlv(0x09, b"\x03120.E+0")
        for data in (nonminimal_exponent, noncanonical_decimal):
            with self.subTest(data=data.hex()):
                report = audit_der(data)
                self.assertFalse(report.safe)
                self.assertEqual(report.findings[0].code, ERROR["DER_REAL_NONCANONICAL"])

    def test_universal_string_malformations_rejected(self):
        cases = (tlv(0x0C, b"\xff"), tlv(0x13, b"a\x01"), tlv(0x1E, b"\x00"), tlv(0x1C, b"\x00\x00\xd8\x00"))
        for data in cases:
            with self.subTest(tag=data[0]):
                report = audit_der(data)
                self.assertFalse(report.safe)
                self.assertEqual(report.findings[0].code, ERROR["DER_STRING_MALFORMED"])

    def test_truncated_relative_oid_rejected(self):
        report = audit_der(tlv(0x0D, b"\x85"))
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["DER_OID_MALFORMED"])


class TestCertificateHardening(unittest.TestCase):
    def audit(self, cert, expect_leaf=True):
        return audit_certificate(cert, policy=FIXED_POLICY, expect_leaf=expect_leaf)

    def test_unknown_critical_extension_rejected(self):
        cert = leaf_with(custom_extension("1.2.3.4", b"\x05\x00", critical=True))
        report = self.audit(cert)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_CRITICAL_EXTENSION_UNKNOWN"], codes(report))

    def test_unknown_noncritical_extension_remains_control(self):
        cert = leaf_with(custom_extension("1.2.3.4", b"\x05\x00", critical=False))
        self.assertTrue(self.audit(cert).safe)

    def test_ca_missing_key_usage_rejected(self):
        report = self.audit(ca_without_key_usage(), expect_leaf=False)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_KEY_USAGE_MISUSE"], codes(report))

    def test_ca_key_usage_without_key_cert_sign_rejected(self):
        cert = make_cert(
            subject_cn="Test Root", issuer_cn="Test Root",
            extensions=[basic_constraints(True, path_length=1, critical=True), key_usage_extension([0])],
            not_before=FIXED_NOW - helpers.timedelta(days=10), not_after=FIXED_NOW + helpers.timedelta(days=365),
        )
        self.assertIn(ERROR["X509_KEY_USAGE_MISUSE"], codes(self.audit(cert, expect_leaf=False)))

    def test_leaf_ca_only_key_usage_bits_rejected(self):
        for bits in ([5], [6]):
            with self.subTest(bits=bits):
                self.assertIn(ERROR["X509_KEY_USAGE_MISUSE"], codes(self.audit(leaf_with(key_usage_extension(bits)))))

    def test_leaf_key_usage_without_tls_operation_rejected(self):
        self.assertIn(ERROR["X509_KEY_USAGE_MISUSE"], codes(self.audit(leaf_with(key_usage_extension([8])))))

    def test_leaf_tls_key_usage_controls_safe(self):
        for bits in ([0], [2]):
            with self.subTest(bits=bits):
                self.assertTrue(self.audit(leaf_with(key_usage_extension(bits))).safe)

    def test_leaf_unsuitable_eku_rejected(self):
        for purposes in ([OID_EMAIL_PROTECTION], [OID_ANY_EKU], []):
            with self.subTest(purposes=purposes):
                cert = leaf_with(eku_extension(purposes))
                report = self.audit(cert)
                self.assertFalse(report.safe)

    def test_leaf_server_eku_control_safe(self):
        self.assertTrue(self.audit(leaf_with(eku_extension([OID_SERVER_AUTH]))).safe)

    def test_subject_cn_injection_rejected(self):
        for text in ("good\x00evil", "good\r\nevil", "good\u202eevil"):
            with self.subTest(text=repr(text)):
                cert = custom_cert(subject_name_der=name(text))
                report = self.audit(cert)
                self.assertFalse(report.safe)
                self.assertIn(ERROR["X509_NAME_MALFORMED"], codes(report))

    def test_issuer_cn_nul_injection_rejected(self):
        cert = custom_cert(issuer_name_der=name("root\x00evil"))
        report = self.audit(cert)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_NAME_MALFORMED"], codes(report))

    def test_duplicate_common_name_attributes_rejected(self):
        cn_attr = seq(oid(helpers.OID_CN), helpers.utf8_string("leaf.example.com"))
        duplicate_name = seq(aset(cn_attr), aset(cn_attr))
        report = self.audit(custom_cert(subject_name_der=duplicate_name))
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_NAME_MALFORMED"], codes(report))

    def test_invalid_utf8_name_rejected(self):
        cn_attr = seq(oid(helpers.OID_CN), tlv(0x0C, b"\xff"))
        report = self.audit(custom_cert(subject_name_der=seq(aset(cn_attr))))
        self.assertFalse(report.safe)
        self.assertTrue(codes(report) & {ERROR["X509_NAME_MALFORMED"], ERROR["DER_STRING_MALFORMED"]})

    def test_explicit_false_basic_constraints_rejected(self):
        extension = seq(oid(helpers.OID_BASIC_CONSTRAINTS), octet_string(seq(helpers.boolean(False))))
        report = self.audit(custom_cert(extensions=[extension, san_extension(["leaf.example.com"])]))
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_path_length_without_ca_rejected(self):
        extension = seq(oid(helpers.OID_BASIC_CONSTRAINTS), octet_string(seq(integer(0))))
        report = self.audit(custom_cert(extensions=[extension, san_extension(["leaf.example.com"])]))
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_serial_longer_than_twenty_octets_rejected(self):
        cert = make_cert(serial_number=1 << 159)
        report = self.audit(cert)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_SERIAL_INVALID"], codes(report))

    def test_duplicate_unique_identifier_rejected(self):
        uid = helpers.context_primitive(1, b"\x00\x80")
        report = self.audit(custom_cert(tbs_suffix=(uid, uid)))
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_numeric_ip_form_in_dns_san_rejected(self):
        cert = default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["127.0.0.1"])])
        report = self.audit(cert)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_SAN_MALFORMED"], codes(report))

    def test_wildcard_below_registrable_multi_part_suffix_allowed(self):
        cert = default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["*.example.co.uk"])])
        self.assertTrue(self.audit(cert).safe)


class TestUriAndPrivateKeyHardening(unittest.TestCase):
    def audit(self, cert):
        return audit_certificate(cert, policy=FIXED_POLICY, expect_leaf=True)

    def uri_cert(self, uri, crl=False):
        extension = crldp_extension([uri]) if crl else aia_extension([uri])
        return leaf_with(extension)

    def test_uri_userinfo_and_encoded_controls_rejected(self):
        cases = [
            "https://user@example.com/a",
            "https://example.com/%0a",
            "https://example.com/%zz",
            "https://example.com\\@evil.test/",
        ]
        for uri in cases:
            for crl in (False, True):
                with self.subTest(uri=uri, crl=crl):
                    report = self.audit(self.uri_cert(uri, crl))
                    self.assertFalse(report.safe)
                    self.assertIn((ERROR["X509_CRL_SSRF"] if crl else ERROR["X509_AIA_SSRF"]), codes(report))

    def test_inet_aton_numeric_shorthands_rejected(self):
        for host in ("127.1", "0177.0.0.1", "0x7f000001", "2130706433", "999.999.999.999"):
            for crl in (False, True):
                with self.subTest(host=host, crl=crl):
                    report = self.audit(self.uri_cert("http://" + host + "/", crl))
                    self.assertFalse(report.safe)
                    self.assertIn((ERROR["X509_CRL_SSRF"] if crl else ERROR["X509_AIA_SSRF"]), codes(report))

    def test_ipv6_transition_addresses_rejected(self):
        for host in ("[::ffff:127.0.0.1]", "[2002:7f00:1::]", "[::1]"):
            with self.subTest(host=host):
                report = self.audit(self.uri_cert("http://" + host + "/"))
                self.assertFalse(report.safe)
                self.assertIn(ERROR["X509_AIA_SSRF"], codes(report))

    def test_private_key_der_structures_rejected(self):
        rsa_private = seq(integer(0), *(integer(3) for _ in range(8)))
        pkcs8_private = seq(integer(0), algorithm(helpers.OID_RSA, True), octet_string(b"\x30\x00"))
        encrypted_pkcs8 = seq(algorithm("1.2.840.113549.1.12.1.3", True), octet_string(b"encrypted"))
        sec1_private = seq(integer(1), octet_string(b"\x01" * 32))
        for data in (rsa_private, pkcs8_private, encrypted_pkcs8, sec1_private):
            with self.subTest(data=data.hex()[:20]):
                for source in (data, pem_encode(data)):
                    report = audit_certificate(source, policy=FIXED_POLICY)
                    self.assertFalse(report.safe)
                    self.assertEqual(report.findings[0].code, ERROR["X509_PRIVATE_KEY_MATERIAL"])

    def test_throwing_chain_iterator_is_contained(self):
        class ExplodingChain:
            def __iter__(self):
                raise RuntimeError("hostile iterator")

        report = audit_chain(ExplodingChain(), policy=FIXED_POLICY)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["INVALID_INPUT"])

    def test_chain_consumption_is_bounded(self):
        leaf = default_leaf()
        consumed = 0

        def infinite_chain():
            nonlocal consumed
            while True:
                consumed += 1
                yield leaf

        report = audit_chain(infinite_chain(), policy=FIXED_POLICY)
        self.assertFalse(report.safe)
        self.assertLessEqual(consumed, FIXED_POLICY.max_chain_length + 1)
        self.assertIn(ERROR["MAX_CHAIN_LENGTH"], codes(report))


if __name__ == "__main__":
    unittest.main()
