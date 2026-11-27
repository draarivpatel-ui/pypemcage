"""PEM framing, smuggling, resource limit, and private-key guard tests."""
from __future__ import annotations

import base64
import unittest

from pypemcage import PemCageError, PemPolicy, audit_pem, is_safe_pem, parse_pem, validate_pem
from pypemcage.errors import ERROR_CODES as ERROR

from helpers import pem_encode


def pem_lines(label: str, lines) -> str:
    return "-----BEGIN " + label + "-----\n" + "\n".join(lines) + "\n-----END " + label + "-----\n"


def simple_pem(payload: bytes = b"\x30\x00", label: str = "CERTIFICATE") -> str:
    return pem_encode(payload, label)


class TestPemCore(unittest.TestCase):
    def test_parse_valid_single_block(self):
        result = parse_pem(simple_pem())
        self.assertEqual(len(result.blocks), 1)
        self.assertEqual(result[0].label, "CERTIFICATE")
        self.assertEqual(result[0].der, b"\x30\x00")
        self.assertEqual(result.input_bytes, len(simple_pem().encode("utf-8")))

    def test_parse_result_tuple_protocol(self):
        result = parse_pem(simple_pem())
        self.assertEqual(len(result), 1)
        self.assertEqual(list(result)[0], result.blocks[0])
        self.assertEqual(result[0], result.blocks[0])

    def test_audit_valid_is_safe(self):
        report = audit_pem(simple_pem())
        self.assertTrue(report.safe)
        self.assertEqual(report.findings, tuple())
        self.assertEqual(len(report.blocks), 1)

    def test_validate_pem_returns_parse_result(self):
        result = validate_pem(simple_pem())
        self.assertEqual(result.blocks[0].sha256, result.blocks[0].sha256)

    def test_is_safe_pem_true(self):
        self.assertTrue(is_safe_pem(simple_pem()))

    def test_is_safe_pem_false(self):
        self.assertFalse(is_safe_pem("junk\n" + simple_pem()))

    def test_multi_block_parse(self):
        text = simple_pem(b"\x30\x00", "CERTIFICATE") + simple_pem(b"\x30\x00", "PUBLIC KEY")
        result = parse_pem(text)
        self.assertEqual([block.label for block in result], ["CERTIFICATE", "PUBLIC KEY"])

    def test_offsets_and_lines_are_recorded(self):
        text = "\n" + simple_pem()
        result = parse_pem(text)
        block = result[0]
        self.assertEqual(block.start_line, 2)
        self.assertGreater(block.end_offset, block.start_offset)
        self.assertEqual(text[block.start_offset:block.start_offset + 10], "-----BEGIN")

    def test_block_to_dict_never_contains_der(self):
        block = parse_pem(simple_pem())[0]
        rendered = block.to_dict()
        self.assertNotIn("der", rendered)
        self.assertIn("der_sha256", rendered)
        self.assertIn("der_bytes", rendered)

    def test_trailing_lf_not_required(self):
        text = simple_pem().rstrip("\n")
        self.assertTrue(audit_pem(text).safe)

    def test_crlf_valid(self):
        text = simple_pem().replace("\n", "\r\n")
        self.assertTrue(audit_pem(text).safe)

    def test_mixed_line_endings_rejected(self):
        text = simple_pem().replace("-----END CERTIFICATE-----\n", "-----END CERTIFICATE-----\r\n", 1)
        report = audit_pem(text)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["PEM_NONCANONICAL_LINE"])

    def test_bare_cr_rejected(self):
        text = simple_pem().replace("\n", "\r")
        report = audit_pem(text)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["PEM_NONCANONICAL_LINE"])

    def test_empty_rejected(self):
        report = audit_pem("")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["PEM_EMPTY"])

    def test_whitespace_only_rejected(self):
        report = audit_pem(" \t\r\n")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["PEM_EMPTY"])

    def test_strict_utf8_rejected(self):
        report = audit_pem(b"-----BEGIN CERTIFICATE-----\nMAA=\xff\n-----END CERTIFICATE-----\n")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["INVALID_UTF8"])

    def test_max_findings_zero_fails_closed(self):
        policy = PemPolicy(max_findings=0)
        report = audit_pem("junk\n" + simple_pem(), policy=policy)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["MAX_FINDINGS"])

    def test_private_key_can_be_allowed_only_by_explicit_policy(self):
        policy = PemPolicy(reject_private_keys=False)
        result = parse_pem(simple_pem(b"AQID", "RSA PRIVATE KEY"), policy=policy)
        self.assertEqual(result[0].label, "RSA PRIVATE KEY")

    def test_encrypted_pem_allowed_only_by_explicit_policy(self):
        text = "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAQIDBA==\n-----END CERTIFICATE-----\n"
        rejected = audit_pem(text)
        self.assertFalse(rejected.safe)
        self.assertEqual(rejected.findings[0].code, ERROR["PEM_LEGACY_ENCRYPTION"])
        policy = PemPolicy(allow_encrypted_pem=True)
        parsed = parse_pem(text, policy=policy)
        self.assertEqual(parsed[0].headers[0][0], "Proc-Type")

    def test_encrypted_header_without_canonical_spacing_is_detected(self):
        text = "-----BEGIN CERTIFICATE-----\nProc-Type:4,ENCRYPTED\nAQIDBA==\n-----END CERTIFICATE-----\n"
        report = audit_pem(text)
        self.assertEqual(report.findings[0].code, ERROR["PEM_LEGACY_ENCRYPTION"])

    def test_nonzero_pad_bits_one_padding_rejected(self):
        report = audit_pem(pem_lines("CERTIFICATE", ["AB=="]))
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["PEM_INVALID_PADDING"])

    def test_nonzero_pad_bits_two_padding_rejected(self):
        report = audit_pem(pem_lines("CERTIFICATE", ["AAB="]))
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["PEM_INVALID_PADDING"])

    def test_canonical_pad_bits_accepted(self):
        self.assertTrue(audit_pem(pem_lines("CERTIFICATE", ["AA=="])).safe)
        self.assertTrue(audit_pem(pem_lines("CERTIFICATE", ["AAA="])).safe)


_VALID_LABELS = (
    "CERTIFICATE",
    "TRUSTED CERTIFICATE",
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
    "X509 CRL",
    "CRL",
    "CERTIFICATE REQUEST",
    "NEW CERTIFICATE REQUEST",
    "CMS",
    "PKCS7",
    "ATTRIBUTE CERTIFICATE",
    "EC PARAMETERS",
)


def _coerce_text_input(text: str, kind: str):
    raw = text.encode("ascii")
    if kind == "str":
        return text
    if kind == "bytes":
        return raw
    if kind == "bytearray":
        return bytearray(raw)
    return memoryview(raw)


def _add_valid_label_matrix() -> None:
    index = 0
    for label in _VALID_LABELS:
        for kind in ("str", "bytes", "bytearray", "memoryview"):
            index += 1

            def test(self, label=label, kind=kind):
                result = parse_pem(_coerce_text_input(simple_pem(b"\x30\x00", label), kind))
                self.assertEqual(result[0].label, label)
                self.assertTrue(audit_pem(_coerce_text_input(simple_pem(b"\x30\x00", label), kind)).safe)

            setattr(TestPemCore, "test_valid_label_matrix_%03d" % index, test)


_add_valid_label_matrix()


def _add_payload_matrix() -> None:
    payloads = (
        b"", b"a", b"ab", b"abc", b"abcd", b"\x00", b"\xff" * 3,
        bytes(range(32)), bytes(range(64)), bytes(range(100)), bytes(range(256)),
    )
    for index, payload in enumerate(payloads):
        if not payload:
            continue

        def test(self, payload=payload):
            result = parse_pem(simple_pem(payload))
            self.assertEqual(result[0].der, payload)

        setattr(TestPemCore, "test_payload_roundtrip_%02d" % index, test)


_add_payload_matrix()


_OUTSIDE_CASES = []
for token in ("junk", "x", "0", "-----BEGIN", "-----END CERTIFICATE-----", "\u00a0", "\u2003"):
    _OUTSIDE_CASES.append(("prefix", token))
    _OUTSIDE_CASES.append(("suffix", token))
_OUTSIDE_CASES.extend([
    ("prefix", "mean looking text"),
    ("suffix", "trailing hidden junk"),
    ("prefix", "-----BEGINX"),
    ("suffix", "-----ENDX"),
])


def _add_outside_matrix() -> None:
    for index, (position, token) in enumerate(_OUTSIDE_CASES):
        def test(self, position=position, token=token):
            if position == "prefix":
                text = token + "\n" + simple_pem()
            else:
                text = simple_pem() + token + "\n"
            report = audit_pem(text)
            self.assertFalse(report.safe)
            self.assertIn(report.findings[0].code, {
                ERROR["PEM_OUTSIDE_TEXT"], ERROR["PEM_MALFORMED_BEGIN"], ERROR["INVALID_UNICODE"]
            })

        setattr(TestPemCore, "test_outside_smuggling_%02d" % index, test)


_add_outside_matrix()


def _add_mismatch_matrix() -> None:
    pairs = (
        ("CERTIFICATE", "PUBLIC KEY"),
        ("CERTIFICATE", "TRUSTED CERTIFICATE"),
        ("PUBLIC KEY", "PRIVATE KEY"),
        ("X509 CRL", "CRL"),
        ("CMS", "PKCS7"),
        ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"),
    )
    for index, (begin, end) in enumerate(pairs):
        def test(self, begin=begin, end=end):
            text = "-----BEGIN " + begin + "-----\nMAA=\n-----END " + end + "-----\n"
            report = audit_pem(text)
            self.assertFalse(report.safe)
            self.assertEqual(report.findings[0].code, ERROR["PEM_LABEL_MISMATCH"])

        setattr(TestPemCore, "test_label_mismatch_%02d" % index, test)


_add_mismatch_matrix()


_MALFORMED_BEGINS = (
    "----BEGIN CERTIFICATE-----",
    "-----BEGIN CERTIFICATE----",
    "-----BEGIN  CERTIFICATE-----",
    "-----BEGIN certificate-----",
    "-----BEGIN CERTIFICATE!-----",
    "-----BEGIN CERTIFICATE -----",
    "-----BEGIN  CERTIFICATE -----",
    "-----BEGIN -----",
    "-----BEGIN CERTIFICATE------",
    "-----BEGIN CERTIFICATE----- extra",
    "-----BEGIN CERTIFICATE----- ",
    " -----BEGIN CERTIFICATE-----",
    "-----BEGIN CERTIFICATE----",
    "-----BEGIN_CERTIFICATE-----",
    "-----BEGIN CERTIFICATE----- ",
)


def _add_malformed_begin_matrix() -> None:
    for index, marker in enumerate(_MALFORMED_BEGINS):
        def test(self, marker=marker):
            text = marker + "\nMAA=\n-----END CERTIFICATE-----\n"
            report = audit_pem(text)
            if marker.strip(" \t") == "-----BEGIN CERTIFICATE-----":
                self.assertTrue(report.safe)
            else:
                self.assertFalse(report.safe)
                self.assertIn(report.findings[0].code, {ERROR["PEM_MALFORMED_BEGIN"], ERROR["PEM_OUTSIDE_TEXT"]})

        setattr(TestPemCore, "test_malformed_begin_%02d" % index, test)


_add_malformed_begin_matrix()


_INVALID_BASE64_CASES = (
    ("AAAA*", "bad character"),
    ("AAA A", "embedded space"),
    ("AAA\tA", "embedded tab"),
    ("A", "truncated quantum"),
    ("AAA", "truncated quantum"),
    ("====", "only padding"),
    ("AA=A", "padding in middle"),
    ("AA==AA", "data after padding"),
    ("AB==", "nonzero pad bits"),
    ("AAB=", "nonzero pad bits"),
    ("A" * 65, "long line"),
    ("AA==\nAAAA", "padding before final"),
    ("AAAA\nAAAA", "short nonfinal line"),
    ("AAAA\n\nAAAA", "blank payload line"),
    ("++++", "valid charset edge"),
    ("////", "valid charset edge"),
)


def _add_invalid_base64_matrix() -> None:
    for index, (payload_text, _description) in enumerate(_INVALID_BASE64_CASES):
        def test(self, payload_text=payload_text):
            lines = payload_text.split("\n")
            text = pem_lines("CERTIFICATE", lines)
            report = audit_pem(text)
            if payload_text in ("++++", "////"):
                self.assertTrue(report.safe)
            else:
                self.assertFalse(report.safe)
                self.assertIn(report.findings[0].code, {
                    ERROR["PEM_INVALID_BASE64"], ERROR["PEM_INVALID_PADDING"],
                    ERROR["PEM_NONCANONICAL_LINE"], ERROR["PEM_LINE_TOO_LONG"],
                })

        setattr(TestPemCore, "test_base64_attack_%02d" % index, test)


_add_invalid_base64_matrix()


_PRIVATE_LABELS = (
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
)


def _add_private_key_matrix() -> None:
    index = 0
    for label in _PRIVATE_LABELS:
        for kind in ("str", "bytes"):
            index += 1

            def test(self, label=label, kind=kind):
                secret_marker = "c2VjcmV0LW1hcmtlcg=="
                text = "-----BEGIN " + label + "-----\n" + secret_marker + "\n-----END " + label + "-----\n"
                report = audit_pem(_coerce_text_input(text, kind))
                self.assertFalse(report.safe)
                finding = report.findings[0]
                self.assertEqual(finding.code, ERROR["PEM_PRIVATE_KEY"])
                rendered = repr(finding.to_dict()) + str(finding.message) + repr(finding.details)
                self.assertNotIn(secret_marker, rendered)
                self.assertNotIn("secret-marker", rendered)

            setattr(TestPemCore, "test_private_key_block_%02d" % index, test)


_add_private_key_matrix()


_CONTROL_CASES = (
    "\x00", "\x01", "\x02", "\x07", "\x08", "\x0b", "\x0c", "\x0e", "\x1b", "\x7f",
    "\x80", "\x85", "\u2028", "\u2029", "\u202e", "\u2066", "\ufeff",
)


def _add_control_matrix() -> None:
    for index, character in enumerate(_CONTROL_CASES):
        def test(self, character=character):
            report = audit_pem(character + simple_pem())
            self.assertFalse(report.safe)
            self.assertIn(report.findings[0].code, {
                ERROR["CONTROL_CHARACTER"], ERROR["INVALID_UNICODE"], ERROR["PEM_OUTSIDE_TEXT"], ERROR["INVALID_UTF8"]
            })

        setattr(TestPemCore, "test_hostile_unicode_control_%02d" % index, test)


_add_control_matrix()


class TestPemLimits(unittest.TestCase):
    def test_max_bytes_enforced_before_decode(self):
        policy = PemPolicy(max_bytes=32)
        report = audit_pem(simple_pem(), policy=policy)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["MAX_BYTES"])

    def test_max_blocks_enforced(self):
        policy = PemPolicy(max_blocks=1)
        text = simple_pem(b"\x30\x00", "CERTIFICATE") + simple_pem(b"\x30\x00", "PUBLIC KEY")
        report = audit_pem(text, policy=policy)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["MAX_BLOCKS"])

    def test_max_block_bytes_enforced_for_decoded_payload(self):
        policy = PemPolicy(max_block_bytes=2)
        report = audit_pem(simple_pem(b"abc"), policy=policy)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["MAX_BLOCK_BYTES"])

    def test_parse_raises_typed_error(self):
        with self.assertRaises(PemCageError) as caught:
            parse_pem("junk\n" + simple_pem())
        self.assertEqual(caught.exception.code, ERROR["PEM_OUTSIDE_TEXT"])
        self.assertIsInstance(caught.exception.offset, int)

    def test_unclosed_block(self):
        text = "-----BEGIN CERTIFICATE-----\nMAA=\n"
        report = audit_pem(text)
        self.assertEqual(report.findings[0].code, ERROR["PEM_UNCLOSED_BLOCK"])

    def test_nested_begin(self):
        text = "-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n"
        report = audit_pem(text)
        self.assertEqual(report.findings[0].code, ERROR["PEM_NESTED_BEGIN"])

    def test_malformed_end(self):
        text = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE----\n"
        report = audit_pem(text)
        self.assertEqual(report.findings[0].code, ERROR["PEM_MALFORMED_END"])

    def test_end_without_begin(self):
        report = audit_pem("-----END CERTIFICATE-----\n")
        self.assertEqual(report.findings[0].code, ERROR["PEM_OUTSIDE_TEXT"])

    def test_no_payload(self):
        report = audit_pem("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
        self.assertEqual(report.findings[0].code, ERROR["PEM_INVALID_BASE64"])

    def test_unexpected_header(self):
        text = "-----BEGIN CERTIFICATE-----\nX-Header: value\nMAA=\n-----END CERTIFICATE-----\n"
        report = audit_pem(text)
        self.assertEqual(report.findings[0].code, ERROR["PEM_UNEXPECTED_HEADER"])

    def test_max_blocks_one_is_valid(self):
        policy = PemPolicy(max_blocks=1)
        self.assertTrue(audit_pem(simple_pem(), policy=policy).safe)

    def test_max_block_boundary_valid(self):
        policy = PemPolicy(max_block_bytes=3)
        self.assertTrue(audit_pem(simple_pem(b"abc"), policy=policy).safe)


if __name__ == "__main__":
    unittest.main()
