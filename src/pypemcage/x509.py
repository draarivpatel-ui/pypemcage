"""X.509 certificate and chain security auditor built on strict DER parsing."""
from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .der import parse_der
from .errors import ERROR_CODES as ERROR
from .errors import PemCageError
from .model import (
    CertificateAuditReport,
    CertificateExtension,
    CertificateInfo,
    ChainAuditReport,
    DerNode,
    PemBlock,
    PemCageFinding,
)
from .pem import parse_pem
from .policy import PemPolicy, STRICT_POLICY

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_RSA_PSS = "1.2.840.113549.1.1.10"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_ED25519 = "1.3.101.112"
OID_ED448 = "1.3.101.113"
OID_DSA = "1.2.840.10040.4.1"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_SUBJECT_ALT_NAME = "2.5.29.17"
OID_AUTHORITY_INFO_ACCESS = "1.3.6.1.5.5.7.1.1"
OID_CRL_DISTRIBUTION_POINTS = "2.5.29.31"

_SIGNATURE_NAMES = {
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.10040.4.3": "dsaWithSHA1",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    OID_ED25519: "Ed25519",
    OID_ED448: "Ed448",
}
_WEAK_SIGNATURE_OIDS = frozenset({
    "1.2.840.113549.1.1.2",
    "1.2.840.113549.1.1.3",
    "1.2.840.113549.1.1.4",
    "1.2.840.113549.1.1.5",
    "1.2.840.10040.4.3",
    "1.2.840.10045.4.1",
})
_STRONG_SIGNATURE_OIDS = frozenset({
    "1.2.840.113549.1.1.10",
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
    "1.2.840.10045.4.3.2",
    "1.2.840.10045.4.3.3",
    "1.2.840.10045.4.3.4",
    OID_ED25519,
    OID_ED448,
})
_CURVE_NAMES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}
_MULTI_PART_PUBLIC_SUFFIXES = frozenset({
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "com.cn", "net.cn", "org.cn",
    "co.in", "net.in", "org.in", "com.mx", "com.sg", "com.tw", "co.nz",
})
_INTERNAL_SUFFIXES = (
    ".local", ".internal", ".lan", ".corp", ".home", ".intranet", ".test", ".localhost"
)
_METADATA_IPS = frozenset(("169.254.169.254", "169.254.170.23"))
_OID_MGF1 = "1.2.840.113549.1.1.8"
_HASH_DIGEST_LENGTHS = {
    "2.16.840.1.101.3.4.2.1": 32,
    "2.16.840.1.101.3.4.2.2": 48,
    "2.16.840.1.101.3.4.2.3": 64,
}


def _policy(policy: Optional[PemPolicy]) -> PemPolicy:
    if policy is None:
        return STRICT_POLICY
    if type(policy) is not PemPolicy:
        raise PemCageError(ERROR["INVALID_POLICY"], "policy must be a PemPolicy")
    return policy


def _add_finding(
    findings: List[PemCageFinding],
    policy: PemPolicy,
    code: str,
    message: str,
    severity: str = "high",
    offset: Optional[int] = None,
    details: Optional[Mapping[str, Any]] = None,
) -> None:
    if len(findings) >= policy.max_findings:
        if not any(finding.code == ERROR["MAX_FINDINGS"] for finding in findings):
            findings.append(
                PemCageFinding(
                    ERROR["MAX_FINDINGS"],
                    "finding budget exhausted, so the audit failed closed",
                    severity="critical",
                )
            )
        return
    findings.append(PemCageFinding(code, message, severity, offset, dict(details or {})))


def _finding_from_error(error: PemCageError, policy: PemPolicy) -> PemCageFinding:
    if policy.max_findings == 0:
        return PemCageFinding(
            ERROR["MAX_FINDINGS"],
            "max_findings is zero, so the audit failed closed",
            severity="critical",
            offset=error.offset,
        )
    return PemCageFinding(
        error.code,
        error.detail,
        severity="critical",
        offset=error.offset,
        details=dict(error.details),
    )


def _looks_like_pem_bytes(raw: bytes) -> bool:
    return raw.lstrip(b" \t\r\n").startswith(b"-----BEGIN")


def _certificate_from_pem_object(source: object, policy: PemPolicy) -> bytes:
    parsed = parse_pem(source, policy=policy)
    if len(parsed.blocks) != 1:
        raise PemCageError(ERROR["PEM_UNEXPECTED_LABEL"], "certificate input must contain exactly one PEM block")
    block = parsed.blocks[0]
    if block.label not in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
        raise PemCageError(
            ERROR["PEM_UNEXPECTED_LABEL"],
            "PEM block is not a certificate",
            block.start_offset,
            {"label": block.label},
        )
    return bytes(block.der)


def _detect_pem_bytes(source: object, policy: PemPolicy) -> bool:
    if type(source) in (bytes, bytearray):
        size = len(source)
    elif type(source) is memoryview:
        try:
            size = int(source.nbytes)
        except (ValueError, TypeError) as error:
            raise PemCageError(ERROR["INPUT_RELEASED"], "memoryview input is released or unreadable") from error
    else:
        return False
    if size > policy.max_bytes:
        raise PemCageError(
            ERROR["MAX_BYTES"],
            "input exceeds max_bytes",
            None,
            {"limit": policy.max_bytes, "actual": size},
        )
    marker = b"-----BEGIN"
    try:
        index = 0
        while index < size and source[index] in b" \t\r\n":
            index += 1
        if index >= size or size - index < len(marker):
            return False
        return bytes(source[index:index + len(marker)]) == marker
    except NotImplementedError:
        return False
    except (ValueError, TypeError) as error:
        raise PemCageError(ERROR["INPUT_RELEASED"], "bytes-like input could not be inspected safely") from error


def _certificate_der(source: object, policy: PemPolicy) -> bytes:
    if type(source) is PemBlock:
        if source.label not in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
            raise PemCageError(
                ERROR["PEM_UNEXPECTED_LABEL"],
                "PEM block is not a certificate",
                None,
                {"label": source.label},
            )
        if len(source.der) > policy.max_block_bytes:
            raise PemCageError(ERROR["MAX_BLOCK_BYTES"], "certificate exceeds max_block_bytes")
        return bytes(source.der)
    if type(source) is str:
        return _certificate_from_pem_object(source, policy)
    if type(source) in (bytes, bytearray, memoryview):
        if _detect_pem_bytes(source, policy):
            return _certificate_from_pem_object(source, policy)
        from ._input import coerce_bytes

        raw, _count = coerce_bytes(source, policy.max_block_bytes)
        return raw
    raise PemCageError(
        ERROR["INVALID_INPUT"],
        "certificate input must be PEM text, DER bytes, or a PemBlock",
        None,
        {"type": type(source).__name__},
    )


def _decode_oid_content(content: bytes) -> str:
    values: List[int] = []
    value = 0
    in_progress = False
    for octet in content:
        if not in_progress:
            value = 0
        value = (value << 7) | (octet & 0x7F)
        in_progress = bool(octet & 0x80)
        if not in_progress:
            values.append(value)
    if not values:
        raise PemCageError(ERROR["DER_OID_MALFORMED"], "OBJECT IDENTIFIER is empty")
    first_combined = values[0]
    if first_combined < 40:
        arcs = [0, first_combined]
    elif first_combined < 80:
        arcs = [1, first_combined - 40]
    else:
        arcs = [2, first_combined - 80]
    arcs.extend(values[1:])
    return ".".join(str(part) for part in arcs)


def _require_type(node: DerNode, tag_class: int, tag_number: int, constructed: bool, name: str) -> DerNode:
    if node.tag_class != tag_class or node.tag_number != tag_number or node.constructed != constructed:
        raise PemCageError(ERROR["X509_MALFORMED"], name + " has the wrong ASN.1 type", node.offset)
    return node


def _require_sequence(node: DerNode, name: str) -> DerNode:
    return _require_type(node, 0, 16, True, name)


def _positive_integer(node: DerNode, name: str) -> int:
    _require_type(node, 0, 2, False, name)
    if node.content and (node.content[0] & 0x80):
        raise PemCageError(ERROR["X509_SERIAL_INVALID"], name + " is negative", node.offset)
    return int.from_bytes(node.content, "big", signed=False)


def _signed_integer(node: DerNode, name: str) -> int:
    _require_type(node, 0, 2, False, name)
    return int.from_bytes(node.content, "big", signed=True)


def _parse_algorithm_identifier(node: DerNode, name: str) -> Tuple[str, Optional[DerNode]]:
    _require_sequence(node, name)
    if len(node.children) not in (1, 2):
        raise PemCageError(ERROR["X509_MALFORMED"], name + " must contain an OID and optional parameters", node.offset)
    oid_node = node.children[0]
    _require_type(oid_node, 0, 6, False, name + " algorithm OID")
    oid = _decode_oid_content(oid_node.content)
    parameters = node.children[1] if len(node.children) == 2 else None
    return oid, parameters


def _parameter_identity(node: Optional[DerNode]) -> Tuple[int, bool, int, bytes]:
    if node is None:
        return (0, False, -1, b"")
    return (node.tag_class, node.constructed, node.tag_number, node.content)


def _parse_x509_time(node: DerNode) -> datetime:
    if node.tag_class != 0 or node.constructed or node.tag_number not in (23, 24):
        raise PemCageError(ERROR["X509_TIME_INVALID"], "validity time has the wrong ASN.1 type", node.offset)
    try:
        if node.tag_number == 23:
            year_two = int(node.content[0:2])
            year = 1900 + year_two if year_two >= 50 else 2000 + year_two
            return datetime(
                year,
                int(node.content[2:4]),
                int(node.content[4:6]),
                int(node.content[6:8]),
                int(node.content[8:10]),
                int(node.content[10:12]),
                tzinfo=timezone.utc,
            )
        return datetime(
            int(node.content[0:4]),
            int(node.content[4:6]),
            int(node.content[6:8]),
            int(node.content[8:10]),
            int(node.content[10:12]),
            int(node.content[12:14]),
            tzinfo=timezone.utc,
        )
    except (ValueError, IndexError) as error:
        raise PemCageError(ERROR["X509_TIME_INVALID"], "validity time is malformed", node.offset) from error


def _parse_extension_sequence(node: DerNode) -> CertificateExtension:
    _require_sequence(node, "X.509 extension")
    if len(node.children) not in (2, 3):
        raise PemCageError(ERROR["X509_MALFORMED"], "X.509 extension must have two or three fields", node.offset)
    oid_node = node.children[0]
    _require_type(oid_node, 0, 6, False, "extension OID")
    oid = _decode_oid_content(oid_node.content)
    critical = False
    value_index = 1
    if len(node.children) == 3:
        critical_node = node.children[1]
        _require_type(critical_node, 0, 1, False, "extension critical flag")
        critical = critical_node.content == b"\xff"
        value_index = 2
    value_node = node.children[value_index]
    _require_type(value_node, 0, 4, False, "extension value")
    return CertificateExtension(oid, critical, value_node.content)


def _parse_basic_constraints(extension: CertificateExtension) -> Tuple[bool, Optional[int]]:
    try:
        parsed = parse_der(extension.value)
    except PemCageError as error:
        raise PemCageError(ERROR["X509_MALFORMED"], "BasicConstraints extension is not valid DER") from error
    root = _require_sequence(parsed.root, "BasicConstraints")
    if len(root.children) > 2:
        raise PemCageError(ERROR["X509_MALFORMED"], "BasicConstraints has too many fields", root.offset)
    is_ca = False
    path_length: Optional[int] = None
    index = 0
    if index < len(root.children) and root.children[index].tag_number == 1 and root.children[index].universal:
        is_ca = root.children[index].content == b"\xff"
        index += 1
    if index < len(root.children):
        path_length = _signed_integer(root.children[index], "pathLenConstraint")
        index += 1
    if index != len(root.children):
        raise PemCageError(ERROR["X509_MALFORMED"], "BasicConstraints has an unexpected field", root.offset)
    return is_ca, path_length


def _decode_public_key(spki: DerNode) -> Tuple[str, str, int, Optional[int], Optional[str], bytes]:
    _require_sequence(spki, "SubjectPublicKeyInfo")
    if len(spki.children) != 2:
        raise PemCageError(ERROR["X509_MALFORMED"], "SubjectPublicKeyInfo must have algorithm and key fields", spki.offset)
    algorithm_oid, algorithm_parameters = _parse_algorithm_identifier(spki.children[0], "SubjectPublicKeyInfo algorithm")
    key_node = spki.children[1]
    _require_type(key_node, 0, 3, False, "subject public key bit string")
    if not key_node.content or key_node.content[0] != 0:
        raise PemCageError(ERROR["X509_MALFORMED"], "subject public key BIT STRING is not byte aligned", key_node.offset)
    key_bytes = key_node.content[1:]
    exponent: Optional[int] = None
    curve_oid: Optional[str] = None
    if algorithm_oid == OID_RSA_ENCRYPTION:
        algorithm_name = "RSA"
        if algorithm_parameters is None or algorithm_parameters.tag_class != 0 or algorithm_parameters.tag_number != 5 or algorithm_parameters.constructed or algorithm_parameters.content != b"":
            raise PemCageError(ERROR["X509_MALFORMED"], "RSA public key algorithm parameters must be NULL", spki.offset)
        try:
            key_parse = parse_der(key_bytes)
        except PemCageError as error:
            raise PemCageError(ERROR["X509_MALFORMED"], "RSA public key is not valid DER", key_node.offset) from error
        key_root = _require_sequence(key_parse.root, "RSAPublicKey")
        if len(key_root.children) != 2:
            raise PemCageError(ERROR["X509_MALFORMED"], "RSAPublicKey must contain modulus and exponent", key_root.offset)
        modulus = _positive_integer(key_root.children[0], "RSA modulus")
        exponent = _positive_integer(key_root.children[1], "RSA exponent")
        bits = modulus.bit_length()
    elif algorithm_oid == OID_EC_PUBLIC_KEY:
        algorithm_name = "EC"
        parameter_node = spki.children[0].children[1] if len(spki.children[0].children) == 2 else None
        if parameter_node is None or parameter_node.tag_class != 0 or parameter_node.tag_number != 6 or parameter_node.constructed:
            raise PemCageError(ERROR["X509_PUBLIC_KEY_UNSUPPORTED"], "EC public key does not use a named curve OID", spki.offset)
        curve_oid = _decode_oid_content(parameter_node.content)
        algorithm_name = _CURVE_NAMES.get(curve_oid, "EC")
        expected_lengths = {
            "1.2.840.10045.3.1.7": (33, 65),
            "1.3.132.0.34": (49, 97),
            "1.3.132.0.35": (67, 133),
        }
        if curve_oid in expected_lengths:
            compressed_length, uncompressed_length = expected_lengths[curve_oid]
            valid_length = (
                (len(key_bytes) == uncompressed_length and key_bytes[:1] == b"\x04")
                or (len(key_bytes) == compressed_length and key_bytes[:1] in (b"\x02", b"\x03"))
            )
            if not valid_length:
                raise PemCageError(ERROR["X509_MALFORMED"], "EC public key point length or encoding is invalid for the named curve", key_node.offset)
        bits = len(key_bytes) * 8
    elif algorithm_oid == OID_ED25519:
        algorithm_name = "Ed25519"
        if algorithm_parameters is not None or len(key_bytes) != 32:
            raise PemCageError(ERROR["X509_MALFORMED"], "Ed25519 public key must have no parameters and a 32 byte key", spki.offset)
        bits = len(key_bytes) * 8
    elif algorithm_oid == OID_ED448:
        algorithm_name = "Ed448"
        if algorithm_parameters is not None or len(key_bytes) != 57:
            raise PemCageError(ERROR["X509_MALFORMED"], "Ed448 public key must have no parameters and a 57 byte key", spki.offset)
        bits = len(key_bytes) * 8
    elif algorithm_oid == OID_DSA:
        algorithm_name = "DSA"
        bits = len(key_bytes) * 8
    else:
        algorithm_name = "unknown"
        bits = len(key_bytes) * 8
    return algorithm_oid, algorithm_name, bits, exponent, curve_oid, key_bytes


def _decode_certificate(root: DerNode, der: bytes) -> Tuple[CertificateInfo, str, Optional[DerNode], Optional[DerNode]]:
    _require_sequence(root, "certificate")
    if len(root.children) != 3:
        raise PemCageError(ERROR["X509_MALFORMED"], "certificate root must contain exactly three fields", root.offset)
    tbs = root.children[0]
    outer_signature_node = root.children[1]
    signature_value_node = root.children[2]
    _require_sequence(tbs, "TBSCertificate")
    outer_signature_oid, outer_parameters = _parse_algorithm_identifier(outer_signature_node, "certificate signature algorithm")
    _require_type(signature_value_node, 0, 3, False, "certificate signature value")
    if not signature_value_node.content or signature_value_node.content[0] != 0:
        raise PemCageError(ERROR["X509_MALFORMED"], "certificate signature BIT STRING is not byte aligned", signature_value_node.offset)

    index = 0
    version = 1
    if index < len(tbs.children) and tbs.children[index].context_specific and tbs.children[index].tag_number == 0:
        version_wrapper = tbs.children[index]
        if not version_wrapper.constructed:
            raise PemCageError(ERROR["X509_MALFORMED"], "version field must use explicit constructed encoding", version_wrapper.offset)
        try:
            version_parse = parse_der(version_wrapper.content)
        except PemCageError as error:
            raise PemCageError(ERROR["X509_MALFORMED"], "version explicit field is malformed", version_wrapper.offset) from error
        version_value = _positive_integer(version_parse.root, "X.509 version")
        if version_value not in (0, 1, 2):
            raise PemCageError(ERROR["X509_VERSION_UNSUPPORTED"], "X.509 version number is unsupported", version_wrapper.offset)
        version = version_value + 1
        index += 1

    if len(tbs.children) < index + 6:
        raise PemCageError(ERROR["X509_MALFORMED"], "TBSCertificate is missing required fields", tbs.offset)
    serial = _positive_integer(tbs.children[index], "certificate serial number")
    if serial <= 0:
        raise PemCageError(ERROR["X509_SERIAL_INVALID"], "certificate serial number must be positive", tbs.children[index].offset)
    index += 1
    inner_signature_oid, inner_parameters = _parse_algorithm_identifier(tbs.children[index], "TBS signature algorithm")
    index += 1
    issuer_node = tbs.children[index]
    _require_sequence(issuer_node, "issuer name")
    index += 1
    validity_node = tbs.children[index]
    _require_sequence(validity_node, "validity")
    if len(validity_node.children) != 2:
        raise PemCageError(ERROR["X509_MALFORMED"], "validity must contain exactly two times", validity_node.offset)
    not_before = _parse_x509_time(validity_node.children[0])
    not_after = _parse_x509_time(validity_node.children[1])
    index += 1
    subject_node = tbs.children[index]
    _require_sequence(subject_node, "subject name")
    index += 1
    spki = tbs.children[index]
    key_oid, key_name, key_bits, exponent, curve_oid, _key_bytes = _decode_public_key(spki)
    index += 1

    extensions: List[CertificateExtension] = []
    extension_node: Optional[DerNode] = None
    while index < len(tbs.children):
        optional = tbs.children[index]
        if optional.context_specific and optional.tag_number in (1, 2) and not optional.constructed:
            index += 1
            continue
        if optional.context_specific and optional.tag_number == 3 and optional.constructed:
            if extension_node is not None:
                raise PemCageError(ERROR["X509_MALFORMED"], "TBSCertificate contains duplicate extension wrappers", optional.offset)
            extension_node = optional
            index += 1
            continue
        raise PemCageError(ERROR["X509_MALFORMED"], "TBSCertificate contains an unexpected optional field", optional.offset)

    if extension_node is not None:
        try:
            extension_parse = parse_der(extension_node.content)
        except PemCageError as error:
            raise PemCageError(ERROR["X509_MALFORMED"], "extensions wrapper is malformed", extension_node.offset) from error
        extension_root = _require_sequence(extension_parse.root, "extensions")
        for child in extension_root.children:
            extensions.append(_parse_extension_sequence(child))

    is_ca = False
    path_length: Optional[int] = None
    basic_present = False
    basic_critical = False
    san_dns: List[str] = []
    san_ips: List[str] = []
    for extension in extensions:
        if extension.oid == OID_BASIC_CONSTRAINTS and not basic_present:
            basic_present = True
            basic_critical = extension.critical
            is_ca, path_length = _parse_basic_constraints(extension)
        elif extension.oid == OID_SUBJECT_ALT_NAME:
            dns_names, ip_names = _parse_san_extension(extension)
            san_dns.extend(dns_names)
            san_ips.extend(ip_names)

    fingerprint = hashlib.sha256(der).hexdigest()
    return CertificateInfo(
        version=version,
        serial_number=serial,
        signature_algorithm_oid=outer_signature_oid,
        signature_algorithm_name=_SIGNATURE_NAMES.get(outer_signature_oid, "unknown"),
        issuer_der=issuer_node.content,
        subject_der=subject_node.content,
        not_before=not_before,
        not_after=not_after,
        public_key_algorithm_oid=key_oid,
        public_key_algorithm_name=key_name,
        public_key_bits=key_bits,
        public_key_exponent=exponent,
        ec_curve_oid=curve_oid,
        is_ca=is_ca,
        path_length=path_length,
        basic_constraints_present=basic_present,
        basic_constraints_critical=basic_critical,
        extensions=tuple(extensions),
        san_dns=tuple(san_dns),
        san_ips=tuple(san_ips),
        fingerprint_sha256=fingerprint,
        der_bytes=len(der),
    ), inner_signature_oid, inner_parameters, outer_parameters


def _parse_san_extension(extension: CertificateExtension) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    parsed = parse_der(extension.value)
    root = _require_sequence(parsed.root, "SubjectAltName")
    dns_names: List[str] = []
    ip_names: List[str] = []
    for child in root.children:
        if child.context_specific and not child.constructed and child.tag_number == 2:
            try:
                dns_names.append(child.content.decode("ascii", "strict"))
            except UnicodeDecodeError as error:
                raise PemCageError(ERROR["X509_SAN_MALFORMED"], "DNS SAN is not ASCII", child.offset) from error
        elif child.context_specific and not child.constructed and child.tag_number == 7:
            if len(child.content) not in (4, 16):
                raise PemCageError(ERROR["X509_SAN_MALFORMED"], "IP SAN has the wrong length", child.offset)
            ip_names.append(str(ipaddress.ip_address(child.content)))
    return tuple(dns_names), tuple(ip_names)


def _iter_nodes(node: DerNode) -> Iterable[DerNode]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _decode_ia5_uri(node: DerNode) -> Optional[str]:
    if node.context_specific and not node.constructed and node.tag_number == 6:
        try:
            return node.content.decode("ascii", "strict")
        except UnicodeDecodeError:
            return ""
    return None


def _aia_uris(extension: CertificateExtension) -> Tuple[str, ...]:
    parsed = parse_der(extension.value)
    root = _require_sequence(parsed.root, "AuthorityInfoAccess")
    uris: List[str] = []
    for description in root.children:
        _require_sequence(description, "AccessDescription")
        if len(description.children) != 2:
            continue
        uri = _decode_ia5_uri(description.children[1])
        if uri is not None:
            uris.append(uri)
    return tuple(uris)


def _crl_uris(extension: CertificateExtension) -> Tuple[str, ...]:
    parsed = parse_der(extension.value)
    root = _require_sequence(parsed.root, "CRLDistributionPoints")
    uris: List[str] = []
    for node in _iter_nodes(root):
        uri = _decode_ia5_uri(node)
        if uri is not None:
            uris.append(uri)
    return tuple(uris)


def _ip_is_dangerous(address: ipaddress._BaseAddress) -> bool:  # type: ignore[attr-defined]
    text = str(address)
    return bool(
        text in _METADATA_IPS
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or address.is_private
    )


def _parse_ip_literal(host: str) -> Optional[ipaddress._BaseAddress]:  # type: ignore[attr-defined]
    candidate = host.strip().strip("[]")
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    try:
        if candidate.isdigit():
            number = int(candidate, 10)
            if 0 <= number <= 0xFFFFFFFF:
                return ipaddress.ip_address(number)
        if candidate.lower().startswith("0x"):
            number = int(candidate, 16)
            if 0 <= number <= 0xFFFFFFFF:
                return ipaddress.ip_address(number)
    except (ValueError, OverflowError):
        return None
    parts = candidate.split(".")
    if 1 < len(parts) < 4 and all(part.isdigit() for part in parts):
        try:
            numbers = [int(part, 10) for part in parts]
            if all(0 <= part <= 255 for part in numbers[:-1]) and 0 <= numbers[-1] <= 256 ** (5 - len(parts)) - 1:
                value = 0
                for part in numbers[:-1]:
                    value = (value << 8) | part
                value = (value << (8 * (4 - len(parts) + 1))) | numbers[-1]
                return ipaddress.ip_address(value)
        except (ValueError, OverflowError):
            return None
    return None


def _host_is_internal(host: str) -> bool:
    normalized = host.rstrip(".").lower()
    if not normalized:
        return True
    address = _parse_ip_literal(normalized)
    if address is not None:
        return _ip_is_dangerous(address)
    if normalized == "localhost" or normalized.endswith(_INTERNAL_SUFFIXES):
        return True
    if "." not in normalized:
        return True
    return False


def _url_risk(uri: str) -> Tuple[bool, bool, str, str]:
    """Return ssrf, cleartext, scheme, host for one URI without retaining the URI."""
    if not uri:
        return True, False, "", ""
    try:
        parts = urlsplit(uri)
    except ValueError:
        return True, False, "", ""
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    cleartext = scheme in ("http", "ldap", "ftp")
    ssrf = _host_is_internal(host)
    if scheme not in ("http", "https", "ldap"):
        ssrf = True
    return ssrf, cleartext, scheme, host


def _valid_dns_name(name: str) -> bool:
    if not name or len(name) > 253 or "\x00" in name:
        return False
    if name.startswith("*."):
        remainder = name[2:]
    else:
        remainder = name
    if "*" in remainder:
        return False
    labels = remainder.rstrip(".").split(".")
    if any(not label for label in labels):
        return False
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
    for label in labels:
        if len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if any(character not in allowed for character in label):
            return False
    return True


def _dangerous_wildcard(name: str) -> bool:
    if not name.startswith("*."):
        return False
    suffix = name[2:].rstrip(".").lower()
    if not suffix or "." not in suffix:
        return True
    if suffix in _MULTI_PART_PUBLIC_SUFFIXES:
        return True
    labels = suffix.split(".")
    if len(labels) >= 2 and ".".join(labels[-2:]) in _MULTI_PART_PUBLIC_SUFFIXES:
        return True
    if suffix.endswith(_INTERNAL_SUFFIXES) or suffix == "localhost":
        return True
    return False


def _pss_parameters_are_strong(parameters: Optional[DerNode]) -> bool:
    if parameters is None or parameters.tag_class != 0 or parameters.tag_number != 16 or not parameters.constructed:
        return False
    hash_oid: Optional[str] = None
    mgf_hash_oid: Optional[str] = None
    salt_length: Optional[int] = None
    trailer_field: Optional[int] = None
    seen = set()
    for wrapper in parameters.children:
        if not wrapper.context_specific or not wrapper.constructed or wrapper.tag_number in seen:
            return False
        seen.add(wrapper.tag_number)
        try:
            inner = parse_der(wrapper.content).root
            if wrapper.tag_number == 0:
                candidate, _params = _parse_algorithm_identifier(inner, "RSASSA-PSS hash algorithm")
                hash_oid = candidate
            elif wrapper.tag_number == 1:
                mgf_oid, mgf_parameters = _parse_algorithm_identifier(inner, "RSASSA-PSS mask generation algorithm")
                if mgf_oid != _OID_MGF1 or mgf_parameters is None:
                    return False
                mgf_hash_oid, _unused = _parse_algorithm_identifier(mgf_parameters, "RSASSA-PSS MGF hash algorithm")
            elif wrapper.tag_number == 2:
                salt_length = _signed_integer(inner, "RSASSA-PSS salt length")
            elif wrapper.tag_number == 3:
                trailer_field = _signed_integer(inner, "RSASSA-PSS trailer field")
            else:
                return False
        except PemCageError:
            return False
    if hash_oid not in _HASH_DIGEST_LENGTHS or mgf_hash_oid != hash_oid:
        return False
    if salt_length is not None and salt_length < _HASH_DIGEST_LENGTHS[hash_oid]:
        return False
    if trailer_field is not None and trailer_field != 1:
        return False
    return True


def _audit_signature(info: CertificateInfo, policy: PemPolicy, findings: List[PemCageFinding], inner_oid: str, inner_parameters: Optional[DerNode], outer_parameters: Optional[DerNode]) -> None:
    oid = info.signature_algorithm_oid
    if inner_oid != oid or _parameter_identity(inner_parameters) != _parameter_identity(outer_parameters):
        _add_finding(
            findings,
            policy,
            ERROR["X509_MALFORMED"],
            "TBS and outer signature algorithm identifiers differ",
            "critical",
        )
    rsa_signature_oids = {
        "1.2.840.113549.1.1.2", "1.2.840.113549.1.1.3", "1.2.840.113549.1.1.4",
        "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.14",
    }
    parameterless_signature_oids = {
        "1.2.840.10040.4.3", "1.2.840.10045.4.1", "1.2.840.10045.4.3.1",
        "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4",
        OID_ED25519, OID_ED448,
    }
    parameters_invalid = False
    if oid in rsa_signature_oids:
        parameters_invalid = not (
            outer_parameters is not None
            and outer_parameters.tag_class == 0
            and outer_parameters.tag_number == 5
            and not outer_parameters.constructed
            and outer_parameters.content == b""
        )
    elif oid in parameterless_signature_oids:
        parameters_invalid = outer_parameters is not None
    if parameters_invalid:
        _add_finding(
            findings,
            policy,
            ERROR["X509_MALFORMED"],
            "signature algorithm parameters do not match the algorithm specification",
            "critical",
            details={"oid": oid},
        )
    weak_or_obsolete = oid in _WEAK_SIGNATURE_OIDS or oid in ("1.2.840.113549.1.1.14", "1.2.840.10045.4.3.1")
    if oid == OID_RSA_PSS and not _pss_parameters_are_strong(outer_parameters):
        weak_or_obsolete = True
    if weak_or_obsolete:
        _add_finding(
            findings,
            policy,
            ERROR["X509_SIGNATURE_ALGORITHM_WEAK"],
            "certificate uses a weak or obsolete signature algorithm",
            "critical",
            details={"oid": oid, "algorithm": info.signature_algorithm_name},
        )
    elif oid not in _STRONG_SIGNATURE_OIDS:
        if not policy.allow_unknown_signature_algorithms:
            _add_finding(
                findings,
                policy,
                ERROR["X509_SIGNATURE_ALGORITHM_UNKNOWN"],
                "certificate uses an unknown signature algorithm OID",
                "critical",
                details={"oid": oid},
            )
    elif oid not in policy.allowed_signature_oids:
        _add_finding(
            findings,
            policy,
            ERROR["X509_SIGNATURE_ALGORITHM_DISALLOWED"],
            "certificate signature algorithm is not allowed by policy",
            "high",
            details={"oid": oid, "algorithm": info.signature_algorithm_name},
        )


def _audit_public_key(info: CertificateInfo, policy: PemPolicy, findings: List[PemCageFinding]) -> None:
    oid = info.public_key_algorithm_oid
    if oid == OID_RSA_ENCRYPTION:
        if info.public_key_bits < policy.min_rsa_bits:
            _add_finding(
                findings,
                policy,
                ERROR["X509_PUBLIC_KEY_WEAK"],
                "RSA public key is smaller than the policy minimum",
                "critical",
                details={"bits": info.public_key_bits, "minimum": policy.min_rsa_bits},
            )
        if info.public_key_bits > policy.max_rsa_bits:
            _add_finding(
                findings,
                policy,
                ERROR["X509_RSA_KEY_TOO_LARGE"],
                "RSA public key is large enough to create a parsing or verification denial of service risk",
                "high",
                details={"bits": info.public_key_bits, "maximum": policy.max_rsa_bits},
            )
        exponent = info.public_key_exponent or 0
        if exponent < policy.min_rsa_exponent or exponent % 2 == 0:
            _add_finding(
                findings,
                policy,
                ERROR["X509_RSA_EXPONENT_WEAK"],
                "RSA public exponent is too small or even",
                "critical",
                details={"exponent": exponent, "minimum": policy.min_rsa_exponent},
            )
    elif oid == OID_DSA:
        if not policy.allow_dsa:
            _add_finding(
                findings,
                policy,
                ERROR["X509_PUBLIC_KEY_UNSUPPORTED"],
                "DSA public keys are not accepted",
                "critical",
                details={"oid": oid},
            )
    elif oid == OID_EC_PUBLIC_KEY:
        if info.ec_curve_oid not in policy.allowed_ec_curves:
            _add_finding(
                findings,
                policy,
                ERROR["X509_PUBLIC_KEY_UNSUPPORTED"],
                "EC public key uses a weak, explicit, or disallowed curve",
                "critical",
                details={"curve_oid": info.ec_curve_oid or "unknown"},
            )
    elif oid not in (OID_ED25519, OID_ED448):
        _add_finding(
            findings,
            policy,
            ERROR["X509_PUBLIC_KEY_UNSUPPORTED"],
            "certificate uses an unknown public key algorithm",
            "critical",
            details={"oid": oid},
        )


def _audit_validity(info: CertificateInfo, policy: PemPolicy, findings: List[PemCageFinding], expect_leaf: bool) -> None:
    now = policy.now or datetime.now(timezone.utc)
    now = now.astimezone(timezone.utc)
    skew = timedelta(seconds=policy.clock_skew_seconds)
    if info.not_after <= info.not_before:
        _add_finding(
            findings,
            policy,
            ERROR["X509_VALIDITY_INVERTED"],
            "certificate not_after is not later than not_before",
            "critical",
        )
    if info.not_before > now + skew:
        _add_finding(
            findings,
            policy,
            ERROR["X509_NOT_YET_VALID"],
            "certificate is not valid yet",
            "high",
            details={"not_before": info.not_before.isoformat(), "now": now.isoformat()},
        )
    if info.not_after < now - skew:
        _add_finding(
            findings,
            policy,
            ERROR["X509_EXPIRED"],
            "certificate is expired",
            "critical",
            details={"not_after": info.not_after.isoformat(), "now": now.isoformat()},
        )
    lifetime_days = (info.not_after - info.not_before).total_seconds() / 86400.0
    if expect_leaf and not info.is_ca and lifetime_days > policy.max_leaf_validity_days:
        _add_finding(
            findings,
            policy,
            ERROR["X509_VALIDITY_TOO_LONG"],
            "leaf certificate lifetime exceeds the policy maximum",
            "high",
            details={"lifetime_days": round(lifetime_days, 6), "maximum": policy.max_leaf_validity_days},
        )


def _audit_constraints(info: CertificateInfo, policy: PemPolicy, findings: List[PemCageFinding], expect_leaf: bool) -> None:
    if info.version < 3:
        _add_finding(
            findings,
            policy,
            ERROR["X509_LEGACY_VERSION"],
            "X.509 v1 or v2 certificates lack required constraint semantics",
            "high",
            details={"version": info.version},
        )
        if info.extensions:
            _add_finding(
                findings,
                policy,
                ERROR["X509_MALFORMED"],
                "X.509 v1 or v2 certificate contains v3 extensions",
                "critical",
            )
    seen_extension_oids = set()
    duplicate_extension_oids = set()
    for extension in info.extensions:
        if extension.oid in seen_extension_oids:
            duplicate_extension_oids.add(extension.oid)
        seen_extension_oids.add(extension.oid)
    for oid in sorted(duplicate_extension_oids):
        _add_finding(
            findings,
            policy,
            ERROR["X509_DUPLICATE_EXTENSION"],
            "certificate contains duplicate extension OIDs",
            "critical",
            details={"oid": oid},
        )
    if expect_leaf:
        if info.is_ca:
            _add_finding(
                findings,
                policy,
                ERROR["X509_BASIC_CONSTRAINTS_MISUSE"],
                "a certificate expected to be a leaf asserts cA TRUE",
                "critical",
            )
    else:
        if not info.basic_constraints_present:
            _add_finding(
                findings,
                policy,
                ERROR["X509_CA_CONSTRAINTS_INVALID"],
                "CA certificate is missing BasicConstraints",
                "critical",
            )
        elif not info.is_ca:
            _add_finding(
                findings,
                policy,
                ERROR["X509_CA_CONSTRAINTS_INVALID"],
                "certificate in a CA position does not assert cA TRUE",
                "critical",
            )
        elif not info.basic_constraints_critical:
            _add_finding(
                findings,
                policy,
                ERROR["X509_CA_CONSTRAINTS_INVALID"],
                "CA BasicConstraints extension is not critical",
                "high",
            )
    if info.path_length is not None and info.path_length < 0:
        _add_finding(
            findings,
            policy,
            ERROR["X509_CA_CONSTRAINTS_INVALID"],
            "pathLenConstraint is negative",
            "critical",
        )


def _audit_san(info: CertificateInfo, policy: PemPolicy, findings: List[PemCageFinding], expect_leaf: bool) -> None:
    if expect_leaf and policy.require_san and not info.san_dns and not info.san_ips:
        _add_finding(
            findings,
            policy,
            ERROR["X509_SAN_MISSING"],
            "TLS leaf certificate is missing SubjectAltName",
            "high",
        )
    for name in info.san_dns:
        if not _valid_dns_name(name):
            _add_finding(
                findings,
                policy,
                ERROR["X509_SAN_MALFORMED"],
                "DNS SAN is malformed",
                "high",
                details={"name": name},
            )
            continue
        if "*" in name:
            if not policy.allow_wildcards or _dangerous_wildcard(name):
                _add_finding(
                    findings,
                    policy,
                    ERROR["X509_SAN_WILDCARD_DANGEROUS"],
                    "DNS SAN uses a dangerous or policy-prohibited wildcard",
                    "critical",
                    details={"name": name},
                )
    for address_text in info.san_ips:
        try:
            address = ipaddress.ip_address(address_text)
        except ValueError:
            _add_finding(
                findings,
                policy,
                ERROR["X509_SAN_MALFORMED"],
                "IP SAN is malformed",
                "high",
            )
            continue
        if _ip_is_dangerous(address):
            _add_finding(
                findings,
                policy,
                ERROR["X509_SAN_IP_DANGEROUS"],
                "IP SAN points at loopback, private, reserved, or cloud metadata address space",
                "critical",
                details={"address": address_text},
            )


def _audit_url_extensions(info: CertificateInfo, policy: PemPolicy, findings: List[PemCageFinding]) -> None:
    for extension in info.extensions:
        if extension.oid == OID_AUTHORITY_INFO_ACCESS:
            try:
                uris = _aia_uris(extension)
            except PemCageError:
                _add_finding(findings, policy, ERROR["X509_MALFORMED"], "AuthorityInfoAccess extension is malformed", "high")
                continue
            code = ERROR["X509_AIA_SSRF"]
            label = "AuthorityInfoAccess"
        elif extension.oid == OID_CRL_DISTRIBUTION_POINTS:
            try:
                uris = _crl_uris(extension)
            except PemCageError:
                _add_finding(findings, policy, ERROR["X509_MALFORMED"], "CRLDistributionPoints extension is malformed", "high")
                continue
            code = ERROR["X509_CRL_SSRF"]
            label = "CRLDistributionPoints"
        else:
            continue
        for uri in uris:
            ssrf, cleartext, scheme, host = _url_risk(uri)
            if ssrf or cleartext:
                reason = label + " URI points at an internal or unsafe network location"
                if cleartext and not ssrf:
                    reason = label + " URI uses cleartext transport"
                _add_finding(
                    findings,
                    policy,
                    code,
                    reason,
                    "critical" if ssrf else "high",
                    details={"scheme": scheme, "host": host},
                )


def _audit_signature_key_consistency(info: CertificateInfo, policy: PemPolicy, findings: List[PemCageFinding]) -> None:
    signature_oid = info.signature_algorithm_oid
    key_oid = info.public_key_algorithm_oid
    rsa_signatures = {
        "1.2.840.113549.1.1.2", "1.2.840.113549.1.1.3", "1.2.840.113549.1.1.4",
        "1.2.840.113549.1.1.5", "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.11",
        "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.113549.1.1.14",
    }
    ecdsa_signatures = {
        "1.2.840.10045.4.1", "1.2.840.10045.4.3.1", "1.2.840.10045.4.3.2",
        "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4",
    }
    mismatch = False
    if signature_oid in rsa_signatures and key_oid != OID_RSA_ENCRYPTION:
        mismatch = True
    elif signature_oid in ecdsa_signatures and key_oid != OID_EC_PUBLIC_KEY:
        mismatch = True
    elif signature_oid == OID_ED25519 and key_oid != OID_ED25519:
        mismatch = True
    elif signature_oid == OID_ED448 and key_oid != OID_ED448:
        mismatch = True
    elif signature_oid == "1.2.840.10040.4.3" and key_oid != OID_DSA:
        mismatch = True
    if mismatch:
        _add_finding(
            findings,
            policy,
            ERROR["X509_MALFORMED"],
            "signature algorithm does not match the certificate public key algorithm",
            "critical",
            details={"signature_oid": signature_oid, "public_key_oid": key_oid},
        )


def audit_certificate(
    source: object,
    *,
    policy: Optional[PemPolicy] = None,
    expect_leaf: Optional[bool] = None,
) -> CertificateAuditReport:
    """Audit one PEM encoded or DER encoded X.509 certificate."""
    active_policy = _policy(policy)
    leaf = active_policy.expect_leaf if expect_leaf is None else bool(expect_leaf)
    try:
        der = _certificate_der(source, active_policy)
        parsed = parse_der(der, policy=active_policy)
        info, inner_oid, inner_parameters, outer_parameters = _decode_certificate(parsed.root, der)
    except PemCageError as error:
        return CertificateAuditReport(False, (_finding_from_error(error, active_policy),), None)

    findings: List[PemCageFinding] = []
    _audit_signature(info, active_policy, findings, inner_oid, inner_parameters, outer_parameters)
    _audit_public_key(info, active_policy, findings)
    _audit_signature_key_consistency(info, active_policy, findings)
    _audit_validity(info, active_policy, findings, leaf)
    _audit_constraints(info, active_policy, findings, leaf)
    _audit_san(info, active_policy, findings, leaf)
    _audit_url_extensions(info, active_policy, findings)
    safe = not findings
    return CertificateAuditReport(safe, tuple(findings), info)


def validate_certificate(
    source: object,
    *,
    policy: Optional[PemPolicy] = None,
    expect_leaf: Optional[bool] = None,
) -> CertificateInfo:
    """Return decoded certificate information or raise the first audit finding."""
    report = audit_certificate(source, policy=policy, expect_leaf=expect_leaf)
    if report.safe and report.certificate is not None:
        return report.certificate
    first = report.findings[0] if report.findings else PemCageFinding(ERROR["X509_MALFORMED"], "certificate is unsafe", "critical")
    raise PemCageError(first.code, first.message, first.offset, dict(first.details))


def is_safe_certificate(
    source: object,
    *,
    policy: Optional[PemPolicy] = None,
    expect_leaf: Optional[bool] = None,
) -> bool:
    """Return True only when a certificate has no firewall findings."""
    return audit_certificate(source, policy=policy, expect_leaf=expect_leaf).safe


def audit_chain(sources: Sequence[object], *, policy: Optional[PemPolicy] = None) -> ChainAuditReport:
    """Audit a leaf-first X.509 certificate chain."""
    active_policy = _policy(policy)
    if isinstance(sources, (str, bytes, bytearray, memoryview)):
        return ChainAuditReport(
            False,
            (PemCageFinding(ERROR["INVALID_INPUT"], "chain input must be a sequence of certificates", "critical"),),
            tuple(),
        )
    try:
        chain_sources = tuple(sources)
    except TypeError:
        return ChainAuditReport(
            False,
            (PemCageFinding(ERROR["INVALID_INPUT"], "chain input must be a sequence of certificates", "critical"),),
            tuple(),
        )
    findings: List[PemCageFinding] = []
    certificates: List[CertificateInfo] = []
    if not chain_sources:
        _add_finding(findings, active_policy, ERROR["X509_MALFORMED"], "certificate chain is empty", "critical")
        return ChainAuditReport(False, tuple(findings), tuple())
    if len(chain_sources) > active_policy.max_chain_length:
        _add_finding(
            findings,
            active_policy,
            ERROR["MAX_CHAIN_LENGTH"],
            "certificate chain exceeds max_chain_length",
            "critical",
            details={"length": len(chain_sources), "limit": active_policy.max_chain_length},
        )
    for index, source in enumerate(chain_sources[:active_policy.max_chain_length]):
        report = audit_certificate(source, policy=active_policy, expect_leaf=(index == 0))
        if report.certificate is not None:
            certificates.append(report.certificate)
        for finding in report.findings:
            _add_finding(
                findings,
                active_policy,
                finding.code,
                finding.message,
                finding.severity,
                finding.offset,
                dict(finding.details, chain_index=index),
            )

    seen_fingerprints = set()
    for index, certificate in enumerate(certificates):
        if certificate.fingerprint_sha256 in seen_fingerprints:
            _add_finding(
                findings,
                active_policy,
                ERROR["X509_CHAIN_DUPLICATE"],
                "certificate chain contains a duplicate certificate",
                "critical",
                details={"chain_index": index, "fingerprint_sha256": certificate.fingerprint_sha256},
            )
        seen_fingerprints.add(certificate.fingerprint_sha256)
        if index > 0 and not certificate.is_ca:
            _add_finding(
                findings,
                active_policy,
                ERROR["X509_CHAIN_NOT_CA"],
                "a non-leaf chain certificate does not assert cA TRUE",
                "critical",
                details={"chain_index": index},
            )
        if index > 0 and certificate.path_length is not None and certificate.path_length < index - 1:
            _add_finding(
                findings,
                active_policy,
                ERROR["X509_CHAIN_PATHLEN"],
                "pathLenConstraint is violated by the number of subordinate CA certificates",
                "critical",
                details={"chain_index": index, "path_length": certificate.path_length, "required_minimum": index - 1},
            )

    if certificates:
        leaf = certificates[0]
        if leaf.issuer_der == leaf.subject_der and not active_policy.allow_self_signed:
            _add_finding(
                findings,
                active_policy,
                ERROR["X509_CHAIN_SELF_SIGNED_LEAF"],
                "leaf certificate is self-signed",
                "critical",
            )
    decoded_count_matches = len(certificates) == len(chain_sources[:active_policy.max_chain_length])
    if decoded_count_matches:
        for index in range(len(certificates) - 1):
            current = certificates[index]
            issuer = certificates[index + 1]
            if current.issuer_der != issuer.subject_der:
                _add_finding(
                    findings,
                    active_policy,
                    ERROR["X509_CHAIN_ORDER"],
                    "certificate chain is not ordered leaf to issuer",
                    "critical",
                    details={"chain_index": index},
                )
    if decoded_count_matches and len(chain_sources) <= active_policy.max_chain_length and certificates:
        last = certificates[-1]
        if last.issuer_der != last.subject_der and not active_policy.allow_incomplete_chain:
            _add_finding(
                findings,
                active_policy,
                ERROR["X509_CHAIN_INCOMPLETE"],
                "chain does not terminate in a self-signed root",
                "high",
            )
    return ChainAuditReport(not findings, tuple(findings), tuple(certificates))


def validate_chain(sources: Sequence[object], *, policy: Optional[PemPolicy] = None) -> Tuple[CertificateInfo, ...]:
    """Return decoded chain information or raise the first audit finding."""
    report = audit_chain(sources, policy=policy)
    if report.safe:
        return report.certificates
    first = report.findings[0] if report.findings else PemCageFinding(ERROR["X509_MALFORMED"], "certificate chain is unsafe", "critical")
    raise PemCageError(first.code, first.message, first.offset, dict(first.details))


def is_safe_chain(sources: Sequence[object], *, policy: Optional[PemPolicy] = None) -> bool:
    """Return True only when a chain has no firewall findings."""
    return audit_chain(sources, policy=policy).safe
