"""X.509 certificate security audit tests using synthetic DER structures."""
from __future__ import annotations

import hashlib
import ipaddress
import unittest
from datetime import timedelta

from pypemcage import PemCageError, PemPolicy, audit_certificate, is_safe_certificate, parse_pem, validate_certificate
from pypemcage.errors import ERROR_CODES as ERROR

import helpers
from helpers import (
    FIXED_NOW,
    aia_extension,
    basic_constraints,
    crldp_extension,
    custom_extension,
    default_ca,
    default_leaf,
    ec_spki,
    ed25519_spki,
    dsa_spki,
    make_cert,
    pem_encode,
    pss_algorithm,
    rsa_spki,
    san_extension,
)

FIXED_POLICY = PemPolicy(now=FIXED_NOW)
OID_ECDSA_SHA1 = "1.2.840.10045.4.1"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_ECDSA_SHA512 = "1.2.840.10045.4.3.4"
OID_SHA224_RSA = "1.2.840.113549.1.1.14"
OID_SHA384_RSA = "1.2.840.113549.1.1.12"
OID_SHA512_RSA = "1.2.840.113549.1.1.13"
OID_DSA_SHA1 = "1.2.840.10040.4.3"
OID_P192 = "1.2.840.10045.3.1.1"
OID_P384 = "1.3.132.0.34"
OID_P521 = "1.3.132.0.35"


def codes(report):
    return {finding.code for finding in report.findings}


def leaf_with_extension(extension):
    return default_leaf(extensions=[basic_constraints(False, critical=True), extension])


def leaf_with_dns(*names):
    return leaf_with_extension(san_extension(list(names)))


def leaf_with_ip_bytes(*ips):
    return leaf_with_extension(san_extension([], list(ips)))


class TestX509Core(unittest.TestCase):
    def audit(self, source, policy=FIXED_POLICY, expect_leaf=None):
        return audit_certificate(source, policy=policy, expect_leaf=expect_leaf)

    def test_valid_leaf_der_is_safe(self):
        report = self.audit(default_leaf())
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertIsNotNone(report.certificate)

    def test_valid_leaf_pem_text_is_safe(self):
        report = self.audit(pem_encode(default_leaf()))
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_valid_leaf_pem_bytes_is_safe(self):
        report = self.audit(pem_encode(default_leaf()).encode("ascii"))
        self.assertTrue(report.safe)

    def test_valid_leading_whitespace_pem_bytes_is_safe(self):
        report = self.audit(("\n \t" + pem_encode(default_leaf())).encode("ascii"))
        self.assertTrue(report.safe)

    def test_valid_leaf_memoryview_der_is_safe(self):
        report = self.audit(memoryview(default_leaf()))
        self.assertTrue(report.safe)

    def test_valid_leaf_bytearray_der_is_safe(self):
        report = self.audit(bytearray(default_leaf()))
        self.assertTrue(report.safe)

    def test_valid_pem_block_input_is_safe(self):
        block = parse_pem(pem_encode(default_leaf()))[0]
        report = self.audit(block)
        self.assertTrue(report.safe)

    def test_validate_certificate_returns_info(self):
        info = validate_certificate(default_leaf(), policy=FIXED_POLICY)
        self.assertEqual(info.version, 3)
        self.assertEqual(info.public_key_bits, 2048)
        self.assertEqual(info.public_key_exponent, 65537)

    def test_validate_certificate_raises_first_finding(self):
        cert = default_leaf(extensions=[])
        with self.assertRaises(PemCageError) as caught:
            validate_certificate(cert, policy=FIXED_POLICY)
        self.assertEqual(caught.exception.code, ERROR["X509_SAN_MISSING"])

    def test_is_safe_certificate_true(self):
        self.assertTrue(is_safe_certificate(default_leaf(), policy=FIXED_POLICY))

    def test_is_safe_certificate_false(self):
        self.assertFalse(is_safe_certificate(default_leaf(extensions=[]), policy=FIXED_POLICY))

    def test_fingerprint_matches_sha256(self):
        cert = default_leaf()
        report = self.audit(cert)
        self.assertEqual(report.certificate.fingerprint_sha256, hashlib.sha256(cert).hexdigest())

    def test_certificate_to_dict_has_no_raw_key_or_der(self):
        rendered = self.audit(default_leaf()).certificate.to_dict()
        self.assertNotIn("issuer_der", rendered)
        self.assertNotIn("subject_der", rendered)
        self.assertIn("fingerprint_sha256", rendered)

    def test_private_key_pem_is_blocked_before_x509_decode(self):
        text = pem_encode(b"AQID", "RSA PRIVATE KEY")
        report = self.audit(text)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["PEM_PRIVATE_KEY"])
        self.assertNotIn("AQID", report.findings[0].message)

    def test_public_key_pem_is_not_certificate(self):
        report = self.audit(pem_encode(b"\x30\x00", "PUBLIC KEY"))
        self.assertEqual(report.findings[0].code, ERROR["PEM_UNEXPECTED_LABEL"])

    def test_empty_sequence_is_malformed_certificate(self):
        report = self.audit(b"\x30\x00")
        self.assertEqual(report.findings[0].code, ERROR["X509_MALFORMED"])

    def test_trailing_der_garbage_is_rejected(self):
        report = self.audit(default_leaf() + b"\x00")
        self.assertEqual(report.findings[0].code, ERROR["DER_TRAILING_DATA"])

    def test_max_findings_zero_fails_closed(self):
        policy = PemPolicy(now=FIXED_NOW, max_findings=0)
        report = self.audit(default_leaf(extensions=[]), policy=policy)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["MAX_FINDINGS"])

    def test_generalized_time_validity_accepted(self):
        cert = default_leaf(use_generalized_time=True)
        report = self.audit(cert)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_serial_zero_rejected(self):
        report = self.audit(default_leaf(serial_number=0))
        self.assertEqual(report.findings[0].code, ERROR["X509_SERIAL_INVALID"])

    def test_version_two_legacy_detected(self):
        cert = default_leaf(version=2, extensions=[])
        report = self.audit(cert)
        self.assertIn(ERROR["X509_LEGACY_VERSION"], codes(report))

    def test_version_one_with_v3_extensions_is_critical_misuse(self):
        cert = default_leaf(version=1)
        report = self.audit(cert)
        self.assertIn(ERROR["X509_LEGACY_VERSION"], codes(report))
        self.assertIn(ERROR["X509_MALFORMED"], codes(report))

    def test_ca_certificate_valid_in_ca_position(self):
        report = self.audit(default_ca(), expect_leaf=False)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_ca_certificate_not_leaf_when_policy_expects_leaf(self):
        report = self.audit(default_ca(), expect_leaf=True)
        self.assertIn(ERROR["X509_BASIC_CONSTRAINTS_MISUSE"], codes(report))

    def test_signature_bit_string_alignment_enforced(self):
        cert = bytearray(default_leaf())
        cert[-1] = 0x2a
        report = self.audit(bytes(cert))
        self.assertTrue(report.safe)
        raw = default_leaf()
        malformed = raw[:-35] + bytes([raw[-35] + 1]) + raw[-34:]
        report2 = self.audit(malformed)
        self.assertFalse(report2.safe)

    def test_valid_rsa_pss_sha256(self):
        cert = default_leaf(signature_oid=helpers.OID_RSA_PSS, algorithm_override=pss_algorithm())
        report = self.audit(cert)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_null_parameter_pss_uses_sha1_default_and_is_rejected(self):
        cert = default_leaf(signature_oid=helpers.OID_RSA_PSS)
        report = self.audit(cert)
        self.assertIn(ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], codes(report))

    def test_weak_hash_inside_pss_rejected(self):
        cert = default_leaf(
            signature_oid=helpers.OID_RSA_PSS,
            algorithm_override=pss_algorithm(helpers.OID_SHA1_HASH, 20),
        )
        report = self.audit(cert)
        self.assertIn(ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], codes(report))

    def test_policy_can_disallow_otherwise_strong_signature(self):
        policy = PemPolicy(now=FIXED_NOW, allowed_signature_oids=(helpers.OID_SHA256_RSA,))
        cert = default_leaf(signature_oid=OID_SHA384_RSA)
        report = self.audit(cert, policy=policy)
        self.assertIn(ERROR["X509_SIGNATURE_ALGORITHM_DISALLOWED"], codes(report))

    def test_unknown_signature_rejected_by_default(self):
        cert = default_leaf(signature_oid="1.2.3.4")
        report = self.audit(cert)
        self.assertIn(ERROR["X509_SIGNATURE_ALGORITHM_UNKNOWN"], codes(report))

    def test_unknown_signature_can_be_explicitly_allowed(self):
        policy = PemPolicy(now=FIXED_NOW, allow_unknown_signature_algorithms=True)
        cert = default_leaf(signature_oid="1.2.3.4")
        report = self.audit(cert, policy=policy)
        self.assertNotIn(ERROR["X509_SIGNATURE_ALGORITHM_UNKNOWN"], codes(report))


_SIGNATURE_CASES = [
    ("rsa_sha256", helpers.OID_SHA256_RSA, None, None, True),
    ("rsa_sha384", OID_SHA384_RSA, None, None, True),
    ("rsa_sha512", OID_SHA512_RSA, None, None, True),
    ("rsa_md5", helpers.OID_MD5_RSA, None, ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], False),
    ("rsa_sha1", helpers.OID_SHA1_RSA, None, ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], False),
    ("rsa_sha224", OID_SHA224_RSA, None, ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], False),
    ("ecdsa_sha1", OID_ECDSA_SHA1, ec_spki(), ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], False),
    ("dsa_sha1", OID_DSA_SHA1, dsa_spki(), ERROR["X509_SIGNATURE_ALGORITHM_WEAK"], False),
    ("ecdsa_sha256", OID_ECDSA_SHA256, ec_spki(), None, True),
    ("ecdsa_sha384", OID_ECDSA_SHA384, ec_spki(), None, True),
    ("ecdsa_sha512", OID_ECDSA_SHA512, ec_spki(), None, True),
]


def _add_signature_matrix() -> None:
    for index, (name, signature_oid, key, expected, valid) in enumerate(_SIGNATURE_CASES):
        def test(self, signature_oid=signature_oid, key=key, expected=expected, valid=valid):
            kwargs = {"signature_oid": signature_oid}
            if key is not None:
                kwargs["spki"] = key
            report = audit_certificate(default_leaf(**kwargs), policy=FIXED_POLICY)
            if valid:
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            else:
                self.assertIn(expected, codes(report))

        setattr(TestX509Core, "test_signature_matrix_%02d_%s" % (index, name), test)


_add_signature_matrix()


_RSA_BIT_CASES = [512, 1024, 2047, 2048, 2049, 3072, 4096, 8192, 8193, 9216]


def _add_rsa_bits_matrix() -> None:
    for index, bits in enumerate(_RSA_BIT_CASES):
        def test(self, bits=bits):
            cert = default_leaf(spki=rsa_spki(bits))
            report = audit_certificate(cert, policy=FIXED_POLICY)
            found = codes(report)
            if bits < 2048:
                self.assertIn(ERROR["X509_PUBLIC_KEY_WEAK"], found)
            elif bits > 8192:
                self.assertIn(ERROR["X509_RSA_KEY_TOO_LARGE"], found)
            else:
                self.assertNotIn(ERROR["X509_PUBLIC_KEY_WEAK"], found)
                self.assertNotIn(ERROR["X509_RSA_KEY_TOO_LARGE"], found)

        setattr(TestX509Core, "test_rsa_bits_%02d_%d" % (index, bits), test)


_add_rsa_bits_matrix()


_RSA_EXPONENT_CASES = [2, 3, 17, 65535, 65536, 65537, 65539, 1048577]


def _add_rsa_exponent_matrix() -> None:
    for index, exponent in enumerate(_RSA_EXPONENT_CASES):
        def test(self, exponent=exponent):
            cert = default_leaf(spki=rsa_spki(2048, exponent))
            report = audit_certificate(cert, policy=FIXED_POLICY)
            found = codes(report)
            if exponent < 65537 or exponent % 2 == 0:
                self.assertIn(ERROR["X509_RSA_EXPONENT_WEAK"], found)
            else:
                self.assertNotIn(ERROR["X509_RSA_EXPONENT_WEAK"], found)

        setattr(TestX509Core, "test_rsa_exponent_%02d_%d" % (index, exponent), test)


_add_rsa_exponent_matrix()


_KEY_CASES = [
    ("p256", ec_spki(helpers.OID_P256), OID_ECDSA_SHA256, True, None),
    ("p384", ec_spki(OID_P384), OID_ECDSA_SHA256, True, None),
    ("p521", ec_spki(OID_P521), OID_ECDSA_SHA256, True, None),
    ("p192", ec_spki(OID_P192), OID_ECDSA_SHA256, False, ERROR["X509_PUBLIC_KEY_UNSUPPORTED"]),
    ("ed25519", ed25519_spki(), helpers.OID_ED25519, True, None),
    ("dsa", dsa_spki(), OID_DSA_SHA1, False, ERROR["X509_PUBLIC_KEY_UNSUPPORTED"]),
]


def _add_key_matrix() -> None:
    for index, (name, key, sig, valid, expected) in enumerate(_KEY_CASES):
        def test(self, key=key, sig=sig, valid=valid, expected=expected):
            cert = default_leaf(spki=key, signature_oid=sig)
            report = audit_certificate(cert, policy=FIXED_POLICY)
            if valid:
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            else:
                self.assertIn(expected, codes(report))

        setattr(TestX509Core, "test_public_key_matrix_%02d_%s" % (index, name), test)


_add_key_matrix()


def _validity_case(name, before_delta, after_delta, expected):
    return (name, before_delta, after_delta, expected)


_VALIDITY_CASES = [
    _validity_case("valid_30_days", timedelta(days=-1), timedelta(days=30), None),
    _validity_case("expired", timedelta(days=-30), timedelta(seconds=-301), ERROR["X509_EXPIRED"]),
    _validity_case("expired_one_day", timedelta(days=-30), timedelta(days=-1), ERROR["X509_EXPIRED"]),
    _validity_case("not_yet_valid", timedelta(seconds=301), timedelta(days=30), ERROR["X509_NOT_YET_VALID"]),
    _validity_case("future_one_day", timedelta(days=1), timedelta(days=30), ERROR["X509_NOT_YET_VALID"]),
    _validity_case("inverted_same", timedelta(0), timedelta(0), ERROR["X509_VALIDITY_INVERTED"]),
    _validity_case("inverted_reverse", timedelta(days=10), timedelta(days=1), ERROR["X509_VALIDITY_INVERTED"]),
    _validity_case("exactly_398", timedelta(0), timedelta(days=398), None),
    _validity_case("too_long_399", timedelta(0), timedelta(days=399), ERROR["X509_VALIDITY_TOO_LONG"]),
    _validity_case("immortal_20y", timedelta(0), timedelta(days=7300), ERROR["X509_VALIDITY_TOO_LONG"]),
    _validity_case("boundary_skew_before", timedelta(seconds=300), timedelta(days=30), None),
    _validity_case("boundary_skew_after", timedelta(days=-30), timedelta(seconds=-300), None),
]


def _add_validity_matrix() -> None:
    for index, (name, before_delta, after_delta, expected) in enumerate(_VALIDITY_CASES):
        def test(self, before_delta=before_delta, after_delta=after_delta, expected=expected):
            cert = default_leaf(not_before=FIXED_NOW + before_delta, not_after=FIXED_NOW + after_delta)
            report = audit_certificate(cert, policy=FIXED_POLICY)
            if expected is None:
                self.assertNotIn(ERROR["X509_EXPIRED"], codes(report))
                self.assertNotIn(ERROR["X509_NOT_YET_VALID"], codes(report))
                self.assertNotIn(ERROR["X509_VALIDITY_INVERTED"], codes(report))
                self.assertNotIn(ERROR["X509_VALIDITY_TOO_LONG"], codes(report))
            else:
                self.assertIn(expected, codes(report))

        setattr(TestX509Core, "test_validity_matrix_%02d_%s" % (index, name), test)


_add_validity_matrix()


class TestX509Constraints(unittest.TestCase):
    def audit(self, cert, expect_leaf=None, policy=FIXED_POLICY):
        return audit_certificate(cert, policy=policy, expect_leaf=expect_leaf)

    def test_duplicate_basic_constraints_rejected(self):
        extension = basic_constraints(False, critical=True)
        cert = default_leaf(extensions=[extension, extension, san_extension(["leaf.example.com"])])
        report = self.audit(cert)
        self.assertIn(ERROR["X509_DUPLICATE_EXTENSION"], codes(report))

    def test_duplicate_custom_extension_rejected(self):
        extension = custom_extension("1.2.3.4", b"\x05\x00")
        cert = leaf_with_extension(san_extension(["leaf.example.com"]))
        cert = default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["leaf.example.com"]), extension, extension])
        report = self.audit(cert)
        self.assertIn(ERROR["X509_DUPLICATE_EXTENSION"], codes(report))

    def test_leaf_ca_true_rejected(self):
        cert = default_leaf(extensions=[basic_constraints(True, critical=True), san_extension(["leaf.example.com"])])
        report = self.audit(cert, expect_leaf=True)
        self.assertIn(ERROR["X509_BASIC_CONSTRAINTS_MISUSE"], codes(report))

    def test_ca_missing_basic_constraints_rejected(self):
        cert = default_ca(extensions=[])
        report = self.audit(cert, expect_leaf=False)
        self.assertIn(ERROR["X509_CA_CONSTRAINTS_INVALID"], codes(report))

    def test_ca_false_in_ca_position_rejected(self):
        cert = default_ca(extensions=[basic_constraints(False, critical=True)])
        report = self.audit(cert, expect_leaf=False)
        self.assertIn(ERROR["X509_CA_CONSTRAINTS_INVALID"], codes(report))

    def test_ca_noncritical_basic_constraints_rejected(self):
        cert = default_ca(extensions=[basic_constraints(True, critical=False)])
        report = self.audit(cert, expect_leaf=False)
        self.assertIn(ERROR["X509_CA_CONSTRAINTS_INVALID"], codes(report))

    def test_negative_pathlen_rejected(self):
        cert = default_ca(extensions=[basic_constraints(True, path_length=-1, critical=True)])
        report = self.audit(cert, expect_leaf=False)
        self.assertIn(ERROR["X509_CA_CONSTRAINTS_INVALID"], codes(report))

    def test_zero_pathlen_valid_for_ca(self):
        cert = default_ca(extensions=[basic_constraints(True, path_length=0, critical=True)])
        report = self.audit(cert, expect_leaf=False)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_missing_san_on_tls_leaf(self):
        cert = default_leaf(extensions=[basic_constraints(False, critical=True)])
        report = self.audit(cert)
        self.assertIn(ERROR["X509_SAN_MISSING"], codes(report))

    def test_missing_san_allowed_by_idp_policy_shape(self):
        policy = PemPolicy(now=FIXED_NOW, require_san=False)
        cert = default_leaf(extensions=[basic_constraints(False, critical=True)])
        report = self.audit(cert, policy=policy)
        self.assertNotIn(ERROR["X509_SAN_MISSING"], codes(report))


_DNS_CASES = [
    ("leaf.example.com", True, None),
    ("a.example.com", True, None),
    ("a-b.example.com", True, None),
    ("*.example.com", True, None),
    ("*.com", False, ERROR["X509_SAN_WILDCARD_DANGEROUS"]),
    ("*.co.uk", False, ERROR["X509_SAN_WILDCARD_DANGEROUS"]),
    ("*.local", False, ERROR["X509_SAN_WILDCARD_DANGEROUS"]),
    ("*.internal", False, ERROR["X509_SAN_WILDCARD_DANGEROUS"]),
    ("*", False, ERROR["X509_SAN_MALFORMED"]),
    ("*.", False, ERROR["X509_SAN_MALFORMED"]),
    ("foo.*.com", False, ERROR["X509_SAN_MALFORMED"]),
    ("", False, ERROR["X509_SAN_MALFORMED"]),
    ("-bad.example.com", False, ERROR["X509_SAN_MALFORMED"]),
    ("bad-.example.com", False, ERROR["X509_SAN_MALFORMED"]),
    ("bad..example.com", False, ERROR["X509_SAN_MALFORMED"]),
    ("under_score.example.com", False, ERROR["X509_SAN_MALFORMED"]),
    ("a" * 64 + ".example.com", False, ERROR["X509_SAN_MALFORMED"]),
    ("example.com.", True, None),
]


def _add_dns_matrix() -> None:
    for index, (name, valid, expected) in enumerate(_DNS_CASES):
        def test(self, name=name, valid=valid, expected=expected):
            report = audit_certificate(leaf_with_dns(name), policy=FIXED_POLICY)
            if valid:
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            else:
                self.assertIn(expected, codes(report))

        setattr(TestX509Constraints, "test_dns_san_matrix_%02d" % index, test)


_add_dns_matrix()


_IP_CASES = [
    ("8.8.8.8", True),
    ("1.1.1.1", True),
    ("127.0.0.1", False),
    ("127.255.255.255", False),
    ("10.0.0.1", False),
    ("172.16.0.1", False),
    ("192.168.0.1", False),
    ("169.254.1.1", False),
    ("169.254.169.254", False),
    ("169.254.170.23", False),
    ("0.0.0.0", False),
    ("224.0.0.1", False),
    ("192.0.2.1", False),
    ("::1", False),
    ("fc00::1", False),
    ("fe80::1", False),
    ("2001:4860:4860::8888", True),
]


def _add_ip_matrix() -> None:
    for index, (text_address, valid) in enumerate(_IP_CASES):
        def test(self, text_address=text_address, valid=valid):
            packed = ipaddress.ip_address(text_address).packed
            report = audit_certificate(leaf_with_ip_bytes(packed), policy=FIXED_POLICY)
            if valid:
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            else:
                self.assertIn(ERROR["X509_SAN_IP_DANGEROUS"], codes(report))

        setattr(TestX509Constraints, "test_ip_san_matrix_%02d_%s" % (index, text_address.replace(":", "_").replace(".", "_")), test)


_add_ip_matrix()


_URL_CASES = [
    ("https://ca.example.com/ocsp", True),
    ("https://crl.example.com/root.crl", True),
    ("http://crl.example.com/root.crl", False),
    ("http://127.0.0.1/crl", False),
    ("https://127.0.0.1/crl", False),
    ("https://10.0.0.4/crl", False),
    ("https://192.168.1.8/crl", False),
    ("https://169.254.169.254/latest", False),
    ("https://169.254.170.23/latest", False),
    ("https://localhost/crl", False),
    ("https://internal/crl", False),
    ("https://service.local/crl", False),
    ("https://service.internal/crl", False),
    ("https://2130706433/crl", False),
    ("https://0x7f000001/crl", False),
    ("https://127.1/crl", False),
    ("ldap://directory.example.com/crl", False),
    ("ftp://ca.example.com/crl", False),
    ("file:///etc/passwd", False),
    ("", False),
]


def _add_url_matrix() -> None:
    for index, (uri, valid) in enumerate(_URL_CASES):
        def test_aia(self, uri=uri, valid=valid):
            cert = leaf_with_extension(san_extension(["leaf.example.com"]))
            cert = default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["leaf.example.com"]), aia_extension([uri])])
            report = audit_certificate(cert, policy=FIXED_POLICY)
            if valid:
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            else:
                self.assertIn(ERROR["X509_AIA_SSRF"], codes(report))

        def test_crl(self, uri=uri, valid=valid):
            cert = default_leaf(extensions=[basic_constraints(False, critical=True), san_extension(["leaf.example.com"]), crldp_extension([uri])])
            report = audit_certificate(cert, policy=FIXED_POLICY)
            if valid:
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            else:
                self.assertIn(ERROR["X509_CRL_SSRF"], codes(report))

        setattr(TestX509Constraints, "test_aia_url_matrix_%02d" % index, test_aia)
        setattr(TestX509Constraints, "test_crl_url_matrix_%02d" % index, test_crl)


_add_url_matrix()


def _add_input_matrix() -> None:
    for index in range(12):
        def test(self, index=index):
            cert = default_leaf()
            if index % 4 == 0:
                source = cert
            elif index % 4 == 1:
                source = bytearray(cert)
            elif index % 4 == 2:
                source = memoryview(cert)
            else:
                source = pem_encode(cert)
            report = audit_certificate(source, policy=FIXED_POLICY)
            self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

        setattr(TestX509Core, "test_certificate_input_matrix_%02d" % index, test)


_add_input_matrix()


if __name__ == "__main__":
    unittest.main()
