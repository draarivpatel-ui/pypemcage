"""Leaf-first X.509 chain audit tests."""
from __future__ import annotations

import itertools
import unittest
from datetime import timedelta

from pypemcage import PemCageError, PemPolicy, audit_chain, is_safe_chain, validate_chain
from pypemcage.errors import ERROR_CODES as ERROR

from helpers import FIXED_NOW, basic_constraints, default_ca, default_leaf, pem_encode, san_extension

FIXED_POLICY = PemPolicy(now=FIXED_NOW)


def chain_material():
    root = default_ca("Root", extensions=[basic_constraints(True, path_length=1, critical=True)])
    intermediate = default_ca(
        "Intermediate",
        issuer_cn="Root",
        extensions=[basic_constraints(True, path_length=0, critical=True)],
    )
    leaf = default_leaf(issuer_cn="Intermediate")
    return leaf, intermediate, root


def valid_chain():
    leaf, intermediate, root = chain_material()
    return [leaf, intermediate, root]


def found_codes(report):
    return {finding.code for finding in report.findings}


class TestChainCore(unittest.TestCase):
    def test_valid_three_certificate_chain(self):
        report = audit_chain(valid_chain(), policy=FIXED_POLICY)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        self.assertEqual(len(report.certificates), 3)

    def test_valid_leaf_to_self_signed_root_chain(self):
        root = default_ca("Root")
        leaf = default_leaf(issuer_cn="Root")
        report = audit_chain([leaf, root], policy=FIXED_POLICY)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_validate_chain_returns_certificate_info(self):
        infos = validate_chain(valid_chain(), policy=FIXED_POLICY)
        self.assertEqual(len(infos), 3)
        self.assertFalse(infos[0].is_ca)
        self.assertTrue(infos[1].is_ca)
        self.assertTrue(infos[2].is_ca)

    def test_validate_chain_raises_typed_error(self):
        with self.assertRaises(PemCageError):
            validate_chain([], policy=FIXED_POLICY)

    def test_is_safe_chain_true(self):
        self.assertTrue(is_safe_chain(valid_chain(), policy=FIXED_POLICY))

    def test_is_safe_chain_false(self):
        chain = valid_chain()
        chain.reverse()
        self.assertFalse(is_safe_chain(chain, policy=FIXED_POLICY))

    def test_empty_chain_rejected(self):
        report = audit_chain([], policy=FIXED_POLICY)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["X509_MALFORMED"], found_codes(report))

    def test_non_sequence_input_rejected(self):
        report = audit_chain(default_leaf(), policy=FIXED_POLICY)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["INVALID_INPUT"], found_codes(report))

    def test_incomplete_leaf_only_chain_rejected(self):
        report = audit_chain([default_leaf()], policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_CHAIN_INCOMPLETE"], found_codes(report))

    def test_incomplete_chain_allowed_by_policy(self):
        policy = PemPolicy(now=FIXED_NOW, allow_incomplete_chain=True)
        report = audit_chain([default_leaf()], policy=policy)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_self_signed_leaf_rejected(self):
        leaf = default_leaf(subject_cn="leaf.example.com", issuer_cn="leaf.example.com")
        report = audit_chain([leaf], policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_CHAIN_SELF_SIGNED_LEAF"], found_codes(report))

    def test_self_signed_leaf_allowed_by_policy(self):
        policy = PemPolicy(now=FIXED_NOW, allow_self_signed=True)
        leaf = default_leaf(subject_cn="leaf.example.com", issuer_cn="leaf.example.com")
        report = audit_chain([leaf], policy=policy)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_duplicate_leaf_rejected(self):
        leaf = default_leaf(issuer_cn="Root")
        report = audit_chain([leaf, leaf], policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_CHAIN_DUPLICATE"], found_codes(report))

    def test_duplicate_intermediate_rejected(self):
        leaf, intermediate, root = chain_material()
        report = audit_chain([leaf, intermediate, intermediate, root], policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_CHAIN_DUPLICATE"], found_codes(report))

    def test_non_ca_intermediate_rejected(self):
        root = default_ca("Root")
        fake_intermediate = default_leaf(subject_cn="Intermediate", issuer_cn="Root", extensions=[basic_constraints(False, critical=True), san_extension(["intermediate.example.com"])])
        leaf = default_leaf(issuer_cn="Intermediate")
        report = audit_chain([leaf, fake_intermediate, root], policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_CHAIN_NOT_CA"], found_codes(report))

    def test_expired_intermediate_rejected(self):
        leaf, intermediate, root = chain_material()
        expired_intermediate = default_ca(
            "Intermediate",
            issuer_cn="Root",
            not_before=FIXED_NOW - timedelta(days=30),
            not_after=FIXED_NOW - timedelta(days=1),
            extensions=[basic_constraints(True, path_length=0, critical=True)],
        )
        report = audit_chain([leaf, expired_intermediate, root], policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_EXPIRED"], found_codes(report))

    def test_invalid_middle_certificate_stops_structural_chain_completion(self):
        leaf, _intermediate, root = chain_material()
        report = audit_chain([leaf, b"\x30\x00", root], policy=FIXED_POLICY)
        self.assertIn(ERROR["X509_MALFORMED"], found_codes(report))
        self.assertNotIn(ERROR["X509_CHAIN_INCOMPLETE"], found_codes(report))

    def test_chain_report_to_dict_shape(self):
        rendered = audit_chain(valid_chain(), policy=FIXED_POLICY).to_dict()
        self.assertIn("certificates", rendered)
        self.assertIn("findings", rendered)
        self.assertEqual(len(rendered["certificates"]), 3)

    def test_pem_chain_inputs(self):
        chain = [pem_encode(item) for item in valid_chain()]
        report = audit_chain(chain, policy=FIXED_POLICY)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_mixed_der_pem_bytes_chain_inputs(self):
        chain = valid_chain()
        report = audit_chain([chain[0], pem_encode(chain[1]).encode("ascii"), bytearray(chain[2])], policy=FIXED_POLICY)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_max_chain_length_boundary_valid(self):
        policy = PemPolicy(now=FIXED_NOW, max_chain_length=3)
        report = audit_chain(valid_chain(), policy=policy)
        self.assertTrue(report.safe)

    def test_max_chain_length_exceeded(self):
        policy = PemPolicy(now=FIXED_NOW, max_chain_length=2)
        report = audit_chain(valid_chain(), policy=policy)
        self.assertIn(ERROR["MAX_CHAIN_LENGTH"], found_codes(report))

    def test_max_findings_zero_fails_closed_on_chain(self):
        policy = PemPolicy(now=FIXED_NOW, max_findings=0)
        report = audit_chain([default_leaf()], policy=policy)
        self.assertFalse(report.safe)
        self.assertIn(ERROR["MAX_FINDINGS"], found_codes(report))


_ORDER_PERMUTATIONS = tuple(itertools.permutations((0, 1, 2), 3))


def _add_order_matrix() -> None:
    for case_index, ordering in enumerate(_ORDER_PERMUTATIONS):
        def test(self, ordering=ordering):
            chain = valid_chain()
            reordered = [chain[index] for index in ordering]
            report = audit_chain(reordered, policy=FIXED_POLICY)
            if ordering == (0, 1, 2):
                self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            else:
                self.assertFalse(report.safe)
                self.assertTrue(
                    ERROR["X509_CHAIN_ORDER"] in found_codes(report)
                    or ERROR["X509_BASIC_CONSTRAINTS_MISUSE"] in found_codes(report)
                )

        setattr(TestChainCore, "test_chain_order_permutation_%02d" % case_index, test)


_add_order_matrix()


_PATHLEN_CASES = []
for first_pathlen in (-1, 0, 1):
    for second_pathlen in (-1, 0, 1, 2):
        _PATHLEN_CASES.append((first_pathlen, second_pathlen))


def _four_chain(first_pathlen, second_pathlen):
    root = default_ca("Root", extensions=[basic_constraints(True, path_length=2, critical=True)])
    upper = default_ca(
        "Upper Intermediate",
        issuer_cn="Root",
        extensions=[basic_constraints(True, path_length=second_pathlen, critical=True)],
    )
    lower = default_ca(
        "Lower Intermediate",
        issuer_cn="Upper Intermediate",
        extensions=[basic_constraints(True, path_length=first_pathlen, critical=True)],
    )
    leaf = default_leaf(issuer_cn="Lower Intermediate")
    return [leaf, lower, upper, root]


def _add_pathlen_matrix() -> None:
    for index, (first_pathlen, second_pathlen) in enumerate(_PATHLEN_CASES):
        def test(self, first_pathlen=first_pathlen, second_pathlen=second_pathlen):
            report = audit_chain(_four_chain(first_pathlen, second_pathlen), policy=FIXED_POLICY)
            found = found_codes(report)
            if first_pathlen < 0 or second_pathlen < 0:
                self.assertIn(ERROR["X509_CA_CONSTRAINTS_INVALID"], found)
            elif first_pathlen < 0 or first_pathlen < 0:
                self.assertIn(ERROR["X509_CHAIN_PATHLEN"], found)
            elif second_pathlen < 1:
                self.assertIn(ERROR["X509_CHAIN_PATHLEN"], found)
            else:
                self.assertNotIn(ERROR["X509_CHAIN_PATHLEN"], found)

        setattr(TestChainCore, "test_pathlen_matrix_%02d_%d_%d" % (index, first_pathlen, second_pathlen), test)


_add_pathlen_matrix()


def chain_of_length(length):
    root = default_ca("Root", extensions=[basic_constraints(True, path_length=8, critical=True)])
    intermediate_count = length - 2
    intermediates = []
    for position in range(intermediate_count, 0, -1):
        subject = "I" + str(position)
        if position == intermediate_count:
            issuer = "Root"
        else:
            issuer = "I" + str(position + 1)
        intermediates.append(
            default_ca(subject, issuer_cn=issuer, extensions=[basic_constraints(True, path_length=8, critical=True)])
        )
    intermediates.reverse()
    leaf_issuer = "I1" if intermediates else "Root"
    return [default_leaf(issuer_cn=leaf_issuer)] + intermediates + [root]


def _add_length_matrix() -> None:
    for length in range(2, 9):
        def test(self, length=length):
            chain = chain_of_length(length)
            report = audit_chain(chain, policy=FIXED_POLICY)
            self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
            self.assertEqual(len(report.certificates), length)

        setattr(TestChainCore, "test_valid_chain_length_boundary_%02d" % length, test)


_add_length_matrix()


def _add_input_type_matrix() -> None:
    for index in range(12):
        def test(self, index=index):
            chain = valid_chain()
            mode = index % 4
            if mode == 0:
                sources = chain
            elif mode == 1:
                sources = [bytearray(item) for item in chain]
            elif mode == 2:
                sources = [memoryview(item) for item in chain]
            else:
                sources = [pem_encode(item) for item in chain]
            report = audit_chain(sources, policy=FIXED_POLICY)
            self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

        setattr(TestChainCore, "test_chain_input_type_matrix_%02d" % index, test)


_add_input_type_matrix()


if __name__ == "__main__":
    unittest.main()
