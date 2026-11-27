"""Synthetic DER and X.509 builders for deterministic tests.

All key material in this module is synthetic public-test structure. No private
keys are generated, embedded, or required by the test suite.
"""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional, Sequence, Tuple

OID_CN = "2.5.4.3"
OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_SHA1_RSA = "1.2.840.113549.1.1.5"
OID_MD5_RSA = "1.2.840.113549.1.1.4"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_P256 = "1.2.840.10045.3.1.7"
OID_ED25519 = "1.3.101.112"
OID_DSA = "1.2.840.10040.4.1"
OID_RSA_PSS = "1.2.840.113549.1.1.10"
OID_MGF1 = "1.2.840.113549.1.1.8"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_SHA384 = "2.16.840.1.101.3.4.2.2"
OID_SHA512 = "2.16.840.1.101.3.4.2.3"
OID_SHA1_HASH = "1.3.14.3.2.26"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_SAN = "2.5.29.17"
OID_AIA = "1.3.6.1.5.5.7.1.1"
OID_CRLDP = "2.5.29.31"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_OCSP = "1.3.6.1.5.5.7.48.1"
OID_CA_ISSUERS = "1.3.6.1.5.5.7.48.2"

FIXED_NOW = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def length_octets(length: int) -> bytes:
    if length < 0:
        raise ValueError("negative length")
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + length_octets(len(content)) + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def aset(*parts: bytes) -> bytes:
    return tlv(0x31, b"".join(parts))


def boolean(value: bool) -> bytes:
    return tlv(0x01, b"\xff" if value else b"\x00")


def integer(value: int) -> bytes:
    if value == 0:
        raw = b"\x00"
    elif value > 0:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
    else:
        length = max(1, (value.bit_length() + 8) // 8)
        while True:
            raw = value.to_bytes(length, "big", signed=True)
            if len(raw) == 1 or not (raw[0] == 0xFF and raw[1] & 0x80):
                break
            length -= 1
    return tlv(0x02, raw)


def null() -> bytes:
    return tlv(0x05, b"")


def octet_string(content: bytes) -> bytes:
    return tlv(0x04, content)


def bit_string(content: bytes, unused: int = 0) -> bytes:
    return tlv(0x03, bytes([unused]) + content)


def utf8_string(text: str) -> bytes:
    return tlv(0x0C, text.encode("utf-8"))


def printable_string(text: str) -> bytes:
    return tlv(0x13, text.encode("ascii"))


def ia5_string(text: str) -> bytes:
    return tlv(0x16, text.encode("ascii"))


def utc_time(value: datetime) -> bytes:
    value = value.astimezone(timezone.utc)
    return tlv(0x17, value.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def generalized_time(value: datetime) -> bytes:
    value = value.astimezone(timezone.utc)
    return tlv(0x18, value.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def encode_oid_value(oid: str) -> bytes:
    arcs = [int(part) for part in oid.split(".")]
    if len(arcs) < 2:
        raise ValueError("oid needs at least two arcs")
    values = [arcs[0] * 40 + arcs[1]] + arcs[2:]
    output = bytearray()
    for value in values:
        if value < 0:
            raise ValueError("negative oid arc")
        encoded = [value & 0x7F]
        value >>= 7
        while value:
            encoded.append(0x80 | (value & 0x7F))
            value >>= 7
        output.extend(reversed(encoded))
    return bytes(output)


def oid(oid_text: str) -> bytes:
    return tlv(0x06, encode_oid_value(oid_text))


def explicit(tag_number: int, content: bytes) -> bytes:
    return tlv(0xA0 + tag_number, content)


def context_primitive(tag_number: int, content: bytes) -> bytes:
    return tlv(0x80 + tag_number, content)


def algorithm(oid_text: str, with_null: bool = True) -> bytes:
    return seq(oid(oid_text), null() if with_null else b"")


def name(cn: str) -> bytes:
    rdn = aset(seq(oid(OID_CN), utf8_string(cn)))
    return seq(rdn)


def rsa_spki(bits: int = 2048, exponent: int = 65537) -> bytes:
    byte_len = max(1, (bits + 7) // 8)
    first = 1 << ((bits - 1) % 8)
    if first == 0:
        first = 0x80
    modulus_bytes = bytes([first]) + bytes((index * 37 + 11) % 256 for index in range(byte_len - 1))
    modulus = int.from_bytes(modulus_bytes, "big")
    key = seq(integer(modulus), integer(exponent))
    return seq(algorithm(OID_RSA, True), bit_string(key))


def ec_spki(curve_oid: str = OID_P256, compressed: bool = False) -> bytes:
    coordinate_lengths = {
        OID_P256: 32,
        "1.3.132.0.34": 48,
        "1.3.132.0.35": 66,
    }
    coordinate_length = coordinate_lengths.get(curve_oid, 32)
    if compressed:
        point = b"\x02" + bytes((index * 11 + 1) % 256 for index in range(coordinate_length))
    else:
        point = b"\x04" + bytes((index * 13 + 7) % 256 for index in range(coordinate_length * 2))
    return seq(seq(oid(OID_EC_PUBLIC_KEY), oid(curve_oid)), bit_string(point))


def ed25519_spki() -> bytes:
    return seq(algorithm(OID_ED25519, False), bit_string(bytes((index * 5 + 3) % 256 for index in range(32))))


def dsa_spki() -> bytes:
    return seq(algorithm(OID_DSA, True), bit_string(b"\x11" * 128))


def san_extension(dns_names: Sequence[str] = (), ips: Sequence[bytes] = (), critical: bool = False) -> bytes:
    names = []
    for dns in dns_names:
        names.append(context_primitive(2, dns.encode("ascii")))
    for ip_bytes in ips:
        names.append(context_primitive(7, ip_bytes))
    value = seq(*names)
    return seq(oid(OID_SAN), boolean(critical) if critical else b"", octet_string(value))


def key_usage_extension(bit_positions, critical: bool = True) -> bytes:
    positions = sorted(set(bit_positions))
    highest = max(positions)
    byte_count = highest // 8 + 1
    unused = byte_count * 8 - highest - 1
    raw = bytearray(byte_count)
    for position in positions:
        raw[position // 8] |= 1 << (7 - (position % 8))
    value = bit_string(bytes(raw), unused)
    return seq(oid(OID_KEY_USAGE), boolean(critical) if critical else b"", octet_string(value))


def eku_extension(purpose_oids, critical: bool = False) -> bytes:
    value = seq(*(oid(item) for item in purpose_oids))
    return seq(oid(OID_EXT_KEY_USAGE), boolean(critical) if critical else b"", octet_string(value))


def basic_constraints(ca: bool, path_length: Optional[int] = None, critical: bool = True) -> bytes:
    content = boolean(ca) if ca else b""
    if path_length is not None:
        content += integer(path_length)
    return seq(oid(OID_BASIC_CONSTRAINTS), boolean(critical) if critical else b"", octet_string(seq(content)))


def aia_extension(uris: Sequence[str], method_oid: str = OID_CA_ISSUERS, critical: bool = False) -> bytes:
    descriptions = []
    for uri in uris:
        descriptions.append(seq(oid(method_oid), context_primitive(6, uri.encode("ascii"))))
    value = seq(*descriptions)
    return seq(oid(OID_AIA), boolean(critical) if critical else b"", octet_string(value))


def crldp_extension(uris: Sequence[str], critical: bool = False) -> bytes:
    points = []
    for uri in uris:
        full_name = explicit(0, context_primitive(6, uri.encode("ascii")))
        points.append(seq(full_name))
    value = seq(*points)
    return seq(oid(OID_CRLDP), boolean(critical) if critical else b"", octet_string(value))


def custom_extension(oid_text: str, value: bytes, critical: bool = False) -> bytes:
    return seq(oid(oid_text), boolean(critical) if critical else b"", octet_string(value))


def make_cert(
    *,
    subject_cn: str = "leaf.example.com",
    issuer_cn: str = "Test Root",
    serial_number: int = 1,
    signature_oid: str = OID_SHA256_RSA,
    spki: Optional[bytes] = None,
    not_before: Optional[datetime] = None,
    not_after: Optional[datetime] = None,
    extensions: Sequence[bytes] = (),
    version: int = 3,
    use_generalized_time: bool = False,
    signature_bytes: bytes = b"\x2a" * 32,
    algorithm_override: Optional[bytes] = None,
) -> bytes:
    if not_before is None:
        not_before = FIXED_NOW - timedelta(days=1)
    if not_after is None:
        not_after = FIXED_NOW + timedelta(days=30)
    if spki is None:
        spki = rsa_spki()
    time_encoder = generalized_time if use_generalized_time else utc_time
    tbs_parts = []
    if version != 1:
        tbs_parts.append(explicit(0, integer(version - 1)))
    tbs_parts.extend(
        [
            integer(serial_number),
            algorithm_override if algorithm_override is not None else algorithm(signature_oid, not signature_oid.startswith("1.2.840.10045.") and signature_oid != OID_ED25519),
            name(issuer_cn),
            seq(time_encoder(not_before), time_encoder(not_after)),
            name(subject_cn),
            spki,
        ]
    )
    if extensions:
        tbs_parts.append(explicit(3, seq(*extensions)))
    tbs = seq(*tbs_parts)
    outer_algorithm = algorithm_override if algorithm_override is not None else algorithm(signature_oid, not signature_oid.startswith("1.2.840.10045.") and signature_oid != OID_ED25519)
    return seq(tbs, outer_algorithm, bit_string(signature_bytes))


def pss_algorithm(hash_oid: str = OID_SHA256, salt_length: int = 32) -> bytes:
    hash_algorithm = algorithm(hash_oid, True)
    mgf = seq(oid(OID_MGF1), hash_algorithm)
    params = seq(
        explicit(0, hash_algorithm),
        explicit(1, mgf),
        explicit(2, integer(salt_length)),
        explicit(3, integer(1)),
    )
    return seq(oid(OID_RSA_PSS), params)


def pem_encode(der: bytes, label: str = "CERTIFICATE", line_length: int = 64) -> str:
    encoded = base64.b64encode(der).decode("ascii")
    lines = [encoded[index:index + line_length] for index in range(0, len(encoded), line_length)]
    return "-----BEGIN " + label + "-----\n" + "\n".join(lines) + "\n-----END " + label + "-----\n"


def default_leaf(**overrides) -> bytes:
    options = {
        "subject_cn": "leaf.example.com",
        "issuer_cn": "Test Root",
        "extensions": [basic_constraints(False, critical=True), san_extension(["leaf.example.com"])],
    }
    options.update(overrides)
    return make_cert(**options)


def default_ca(cn: str = "Test Root", **overrides) -> bytes:
    options = {
        "subject_cn": cn,
        "issuer_cn": cn,
        "extensions": [basic_constraints(True, path_length=1, critical=True)],
        "not_before": FIXED_NOW - timedelta(days=10),
        "not_after": FIXED_NOW + timedelta(days=365),
    }
    options.update(overrides)
    extensions = list(options.get("extensions", ()))
    key_usage_marker = oid(OID_KEY_USAGE)
    if not any(key_usage_marker in extension for extension in extensions):
        extensions.append(key_usage_extension((5, 6), critical=True))
    options["extensions"] = extensions
    return make_cert(**options)
