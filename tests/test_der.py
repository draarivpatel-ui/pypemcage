"""Strict iterative ASN.1 DER parser and parser-bomb tests."""
from __future__ import annotations

import array
import unittest

from pypemcage import PemCageError, PemPolicy, audit_der, is_safe_der, parse_der, validate_der
from pypemcage.errors import ERROR_CODES as ERROR

from helpers import bit_string, boolean, generalized_time, integer, length_octets, null, octet_string, oid, seq, tlv, utc_time


def nested_sequence(depth: int) -> bytes:
    value = seq()
    for _ in range(depth - 1):
        value = tlv(0x30, value)
    return value


class TestDerCore(unittest.TestCase):
    def test_empty_sequence_valid(self):
        result = parse_der(b"\x30\x00")
        self.assertEqual(result.root.tag_number, 16)
        self.assertTrue(result.root.constructed)
        self.assertEqual(result.node_count, 1)
        self.assertEqual(result.max_depth_observed, 1)

    def test_nested_sequence_valid(self):
        result = parse_der(seq(integer(1), null()))
        self.assertEqual(result.node_count, 3)
        self.assertEqual(result.max_depth_observed, 2)
        self.assertEqual(len(result.root.children), 2)

    def test_long_form_length_128_valid(self):
        data = bytes([0x04, 0x81, 0x80]) + b"a" * 128
        result = parse_der(data)
        self.assertEqual(result.root.content_length, 128)
        self.assertEqual(result.input_bytes, len(data))

    def test_long_form_length_256_valid(self):
        data = bytes([0x04, 0x82, 0x01, 0x00]) + b"a" * 256
        result = parse_der(data)
        self.assertEqual(result.root.content_length, 256)

    def test_context_constructed_high_tag_valid(self):
        data = bytes([0xBF, 0x1F, 0x00])
        result = parse_der(data)
        self.assertEqual(result.root.tag_number, 31)
        self.assertEqual(result.root.tag_class, 2)

    def test_validate_der_returns_result(self):
        self.assertEqual(validate_der(b"\x30\x00").root.tag_number, 16)

    def test_audit_valid_safe(self):
        report = audit_der(seq(integer(1)))
        self.assertTrue(report.safe)
        self.assertEqual(report.findings, tuple())
        self.assertIsNotNone(report.root)

    def test_is_safe_der_true(self):
        self.assertTrue(is_safe_der(b"\x30\x00"))

    def test_is_safe_der_false(self):
        self.assertFalse(is_safe_der(b"\x30\x80\x00\x00"))

    def test_empty_input_rejected(self):
        report = audit_der(b"")
        self.assertEqual(report.findings[0].code, ERROR["DER_TRUNCATED"])

    def test_trailing_garbage_rejected(self):
        report = audit_der(b"\x30\x00\x00")
        self.assertEqual(report.findings[0].code, ERROR["DER_TRAILING_DATA"])

    def test_parse_raises_typed_error(self):
        with self.assertRaises(PemCageError) as caught:
            parse_der(b"\x30\x00\x00")
        self.assertEqual(caught.exception.code, ERROR["DER_TRAILING_DATA"])
        self.assertEqual(caught.exception.offset, 2)

    def test_max_findings_zero_fails_closed(self):
        policy = PemPolicy(max_findings=0)
        report = audit_der(b"\x30\x00\x00", policy=policy)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["MAX_FINDINGS"])

    def test_der_node_to_dict_is_compact(self):
        result = parse_der(seq(integer(1)))
        rendered = result.root.to_dict()
        self.assertNotIn("content", rendered)
        self.assertEqual(rendered["children"], 1)

    def test_memoryview_valid(self):
        result = parse_der(memoryview(b"\x30\x00"))
        self.assertEqual(result.root.tag_number, 16)

    def test_bytearray_valid_and_not_mutated(self):
        data = bytearray(b"\x30\x00")
        before = bytes(data)
        result = parse_der(data)
        self.assertEqual(result.root.tag_number, 16)
        self.assertEqual(bytes(data), before)

    def test_noncontiguous_memoryview_rejected(self):
        view = memoryview(bytearray(b"\x30\x00\x30\x00"))[::2]
        report = audit_der(view)
        self.assertEqual(report.findings[0].code, ERROR["INPUT_NONCONTIGUOUS"])

    def test_multidimensional_memoryview_rejected(self):
        view = memoryview(bytearray(b"\x30\x00\x30\x00")).cast("B", [2, 2])
        report = audit_der(view)
        self.assertEqual(report.findings[0].code, ERROR["INPUT_DIMENSIONS"])

    def test_wide_format_memoryview_rejected(self):
        view = memoryview(array.array("H", [0x3000, 0x3000]))
        report = audit_der(view)
        self.assertEqual(report.findings[0].code, ERROR["INPUT_FORMAT"])

    def test_str_input_rejected(self):
        report = audit_der("30")
        self.assertEqual(report.findings[0].code, ERROR["INVALID_INPUT"])

    def test_max_bytes_enforced(self):
        policy = PemPolicy(max_bytes=1)
        report = audit_der(b"\x30\x00", policy=policy)
        self.assertEqual(report.findings[0].code, ERROR["MAX_BYTES"])

    def test_max_nodes_enforced(self):
        policy = PemPolicy(max_nodes=2)
        report = audit_der(seq(integer(1), integer(2)), policy=policy)
        self.assertEqual(report.findings[0].code, ERROR["MAX_NODES"])

    def test_max_depth_enforced(self):
        policy = PemPolicy(max_depth=2)
        report = audit_der(nested_sequence(4), policy=policy)
        self.assertEqual(report.findings[0].code, ERROR["MAX_DEPTH"])

    def test_ten_thousand_depth_bomb_is_iteratively_bounded(self):
        hostile = nested_sequence(10000)
        report = audit_der(hostile)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, ERROR["MAX_DEPTH"])

    def test_wide_shallow_node_flood_is_bounded(self):
        policy = PemPolicy(max_nodes=64)
        hostile = seq(*[integer(index) for index in range(256)])
        report = audit_der(hostile, policy=policy)
        self.assertEqual(report.findings[0].code, ERROR["MAX_NODES"])

    def test_constructed_root_closes_exactly(self):
        result = parse_der(nested_sequence(8))
        self.assertEqual(result.max_depth_observed, 8)
        self.assertEqual(result.node_count, 8)


_VALID_PRIMITIVES = []
_VALID_PRIMITIVES.extend([
    ("boolean_false", boolean(False)),
    ("boolean_true", boolean(True)),
    ("integer_zero", integer(0)),
    ("integer_one", integer(1)),
    ("integer_127", integer(127)),
    ("integer_128", integer(128)),
    ("integer_255", integer(255)),
    ("integer_256", integer(256)),
    ("integer_negative_one", integer(-1)),
    ("integer_negative_128", integer(-128)),
    ("null", null()),
    ("octet_empty", octet_string(b"")),
    ("octet_short", octet_string(b"abc")),
    ("bitstring_empty", bit_string(b"")),
    ("bitstring_aligned", bit_string(b"\xaa\x55")),
    ("bitstring_unused_valid", tlv(0x03, b"\x07\x80")),
    ("oid_2_5_4_3", oid("2.5.4.3")),
    ("oid_1_2_840_113549", oid("1.2.840.113549")),
    ("oid_2_999_123", oid("2.999.123")),
])
for year in (25, 49, 50, 99):
    _VALID_PRIMITIVES.append(("utc_time_%02d" % year, utc_time(__import__("datetime").datetime(2000 + year if year < 50 else 1900 + year, 1, 1))))
_VALID_PRIMITIVES.append(("generalized_time", generalized_time(__import__("datetime").datetime(2026, 1, 1))))


def _add_valid_primitive_matrix() -> None:
    for index, (name, data) in enumerate(_VALID_PRIMITIVES):
        def test(self, data=data):
            report = audit_der(data)
            self.assertTrue(report.safe, report.findings[0].to_dict() if report.findings else "no finding")

        setattr(TestDerCore, "test_valid_primitive_%02d_%s" % (index, name), test)


_add_valid_primitive_matrix()


_LENGTH_ATTACKS = [
    ("indefinite_root", bytes.fromhex("30800000"), ERROR["DER_INDEFINITE_LENGTH"]),
    ("indefinite_child", bytes.fromhex("3003028000"), ERROR["DER_INDEFINITE_LENGTH"]),
    ("nonminimal_len1", bytes.fromhex("048105") + b"aaaaa", ERROR["DER_NONMINIMAL_LENGTH"]),
    ("nonminimal_len2", bytes.fromhex("04820080") + b"a" * 128, ERROR["DER_LEADING_ZERO_LENGTH"]),
    ("leading_zero_len3", bytes.fromhex("0483000100") + b"a" * 256, ERROR["DER_LEADING_ZERO_LENGTH"]),
    ("missing_length", bytes.fromhex("04"), ERROR["DER_TRUNCATED"]),
    ("truncated_long_length", bytes.fromhex("0482ff"), ERROR["DER_TRUNCATED"]),
    ("truncated_value", bytes.fromhex("04056162"), ERROR["DER_TRUNCATED"]),
    ("child_overrun", bytes.fromhex("300404056162"), ERROR["DER_TRUNCATED"]),
    ("length_beyond_root", bytes.fromhex("047fffffff"), ERROR["DER_TRUNCATED"]),
]


def _add_length_attack_matrix() -> None:
    for index, (name, data, expected) in enumerate(_LENGTH_ATTACKS):
        def test(self, data=data, expected=expected):
            report = audit_der(data)
            self.assertFalse(report.safe)
            self.assertEqual(report.findings[0].code, expected)

        setattr(TestDerCore, "test_length_attack_%02d_%s" % (index, name), test)


_add_length_attack_matrix()


_BOOLEAN_ATTACKS = [
    b"\x01\x00",
    b"\x01\x01\x01",
    b"\x01\x01\x02",
    b"\x01\x01\xfe",
    b"\x01\x02\x00\x00",
    b"\x01\x02\xff\xff",
]


def _add_boolean_matrix() -> None:
    for index, data in enumerate(_BOOLEAN_ATTACKS):
        def test(self, data=data):
            report = audit_der(data)
            self.assertEqual(report.findings[0].code, ERROR["DER_BOOLEAN_NONCANONICAL"])

        setattr(TestDerCore, "test_boolean_attack_%02d" % index, test)


_add_boolean_matrix()


_INTEGER_ATTACKS = [
    b"\x02\x00",
    bytes.fromhex("02020001"),
    bytes.fromhex("0202007f"),
    bytes.fromhex("020300007f"),
    bytes.fromhex("0202ffff"),
    bytes.fromhex("0202ff80"),
    bytes.fromhex("0203ffff80"),
    bytes.fromhex("0a00"),
    bytes.fromhex("0a020001"),
]


def _add_integer_matrix() -> None:
    for index, data in enumerate(_INTEGER_ATTACKS):
        def test(self, data=data):
            report = audit_der(data)
            self.assertEqual(report.findings[0].code, ERROR["DER_INTEGER_NONCANONICAL"])

        setattr(TestDerCore, "test_integer_attack_%02d" % index, test)


_add_integer_matrix()


_BITSTRING_ATTACKS = [
    b"\x03\x00",
    b"\x03\x01\x08",
    b"\x03\x01\x01",
    bytes.fromhex("03020101"),
    bytes.fromhex("03020203"),
    bytes.fromhex("030207ff"),
    bytes.fromhex("030307ffff"),
]


def _add_bitstring_matrix() -> None:
    for index, data in enumerate(_BITSTRING_ATTACKS):
        def test(self, data=data):
            report = audit_der(data)
            self.assertEqual(report.findings[0].code, ERROR["DER_BITSTRING_NONCANONICAL"])

        setattr(TestDerCore, "test_bitstring_attack_%02d" % index, test)


_add_bitstring_matrix()


_OID_ATTACKS = [
    b"\x06\x00",
    bytes.fromhex("060180"),
    bytes.fromhex("06028585"),
    bytes.fromhex("0602802a"),
    bytes.fromhex("06032a8001"),
    bytes.fromhex("060488808080"),
]


def _add_oid_matrix() -> None:
    for index, data in enumerate(_OID_ATTACKS):
        def test(self, data=data):
            report = audit_der(data)
            self.assertEqual(report.findings[0].code, ERROR["DER_OID_MALFORMED"])

        setattr(TestDerCore, "test_oid_attack_%02d" % index, test)


_add_oid_matrix()


_TYPE_MISMATCHES = [
    bytes.fromhex("1000"),
    bytes.fromhex("1100"),
    bytes.fromhex("2200"),
    bytes.fromhex("2300"),
    bytes.fromhex("050101"),
]


def _add_type_matrix() -> None:
    for index, data in enumerate(_TYPE_MISMATCHES):
        def test(self, data=data):
            report = audit_der(data)
            self.assertIn(report.findings[0].code, {ERROR["DER_TYPE_MISMATCH"]})

        setattr(TestDerCore, "test_type_mismatch_%02d" % index, test)


_add_type_matrix()


_TIME_ATTACKS = [
    bytes.fromhex("1700"),
    bytes.fromhex("170c") + b"250101000000",
    tlv(0x17, b"250101000000+"),
    tlv(0x17, b"25010100000aZ"),
    tlv(0x17, b"250230000000Z"),
    tlv(0x17, b"250101240000Z"),
    bytes.fromhex("1800"),
    tlv(0x18, b"20260230000000Z"),
    tlv(0x18, b"20260101240000Z"),
    tlv(0x18, b"2026010100000aZ"),
]


def _add_time_matrix() -> None:
    for index, data in enumerate(_TIME_ATTACKS):
        def test(self, data=data):
            report = audit_der(data)
            self.assertEqual(report.findings[0].code, ERROR["DER_TIME_MALFORMED"])

        setattr(TestDerCore, "test_time_attack_%02d" % index, test)


_add_time_matrix()


_HIGH_TAG_ATTACKS = [
    bytes.fromhex("3f"),
    bytes.fromhex("3f80"),
    bytes.fromhex("3f8000"),
    bytes.fromhex("3f1e00"),
    bytes.fromhex("3f818080"),
]


def _add_high_tag_matrix() -> None:
    for index, data in enumerate(_HIGH_TAG_ATTACKS):
        def test(self, data=data):
            report = audit_der(data)
            self.assertIn(report.findings[0].code, {ERROR["DER_HIGH_TAG_MALFORMED"], ERROR["DER_TRUNCATED"]})

        setattr(TestDerCore, "test_high_tag_attack_%02d" % index, test)


_add_high_tag_matrix()


def _add_input_type_matrix() -> None:
    valid = seq(integer(1), null())
    for index in range(12):
        def test(self, index=index, valid=valid):
            if index % 3 == 0:
                source = bytes(valid)
            elif index % 3 == 1:
                source = bytearray(valid)
            else:
                source = memoryview(valid)
            result = parse_der(source)
            self.assertEqual(result.input_bytes, len(valid))
            self.assertEqual(result.node_count, 3)

        setattr(TestDerCore, "test_input_copying_matrix_%02d" % index, test)


_add_input_type_matrix()


if __name__ == "__main__":
    unittest.main()
