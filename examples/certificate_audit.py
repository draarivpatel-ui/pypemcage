"""Build a synthetic certificate structure and audit it with pypemcage.

The public key bytes are deterministic test structure, not a real key pair.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from pypemcage import audit_certificate, audit_chain


def length_octets(length: int) -> bytes:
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


def integer(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def boolean(value: bool) -> bytes:
    return tlv(0x01, b"\xff" if value else b"\x00")


def oid_value(text: str) -> bytes:
    arcs = [int(part) for part in text.split(".")]
    values = [arcs[0] * 40 + arcs[1]] + arcs[2:]
    output = bytearray()
    for value in values:
        encoded = [value & 0x7F]
        value >>= 7
        while value:
            encoded.append(0x80 | (value & 0x7F))
            value >>= 7
        output.extend(reversed(encoded))
    return bytes(output)


def oid(text: str) -> bytes:
    return tlv(0x06, oid_value(text))


def null() -> bytes:
    return tlv(0x05, b"")


def algorithm(text: str) -> bytes:
    return seq(oid(text), null())


def name(common_name: str) -> bytes:
    return seq(aset(seq(oid("2.5.4.3"), tlv(0x0C, common_name.encode("utf-8")))))


def utc(value: datetime) -> bytes:
    return tlv(0x17, value.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def rsa_public_key() -> bytes:
    modulus = int.from_bytes(b"\x80" + bytes((index * 37 + 11) % 256 for index in range(255)), "big")
    key = seq(integer(modulus), integer(65537))
    return seq(algorithm("1.2.840.113549.1.1.1"), tlv(0x03, b"\x00" + key))


def extension(oid_text: str, value: bytes, critical: bool = False) -> bytes:
    critical_part = boolean(True) if critical else b""
    return seq(oid(oid_text), critical_part, tlv(0x04, value))


def dns_san(name_text: str) -> bytes:
    return extension("2.5.29.17", seq(tlv(0x82, name_text.encode("ascii"))))


def key_usage(ca_bits) -> bytes:
    highest = max(ca_bits)
    byte_count = highest // 8 + 1
    unused = byte_count * 8 - highest - 1
    raw = bytearray(byte_count)
    for position in ca_bits:
        raw[position // 8] |= 1 << (7 - (position % 8))
    value = tlv(0x03, bytes([unused]) + bytes(raw))
    return extension("2.5.29.15", value, critical=True)


def constraints(ca: bool, path_length=None) -> bytes:
    content = boolean(ca) if ca else b""
    if path_length is not None:
        content += integer(path_length)
    return extension("2.5.29.19", seq(content), critical=True)


def certificate(subject: str, issuer: str, public_key: bytes, days: int, extensions) -> bytes:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    validity = seq(utc(now - timedelta(days=1)), utc(now + timedelta(days=days)))
    tbs = seq(
        tlv(0xA0, integer(2)),
        integer(1001),
        algorithm("1.2.840.113549.1.1.11"),
        name(issuer),
        validity,
        name(subject),
        public_key,
        tlv(0xA3, seq(*extensions)),
    )
    return seq(tbs, algorithm("1.2.840.113549.1.1.11"), tlv(0x03, b"\x00" + b"\x2a" * 32))


leaf = certificate(
    "leaf.example.com",
    "Example Root",
    rsa_public_key(),
    90,
    [constraints(False), dns_san("leaf.example.com")],
)
root = certificate(
    "Example Root",
    "Example Root",
    rsa_public_key(),
    365,
    [constraints(True, path_length=0), key_usage((5, 6))],
)

leaf_report = audit_certificate(leaf)
assert leaf_report.safe, [finding.to_dict() for finding in leaf_report.findings]
chain_report = audit_chain([leaf, root])
assert chain_report.safe, [finding.to_dict() for finding in chain_report.findings]

print("synthetic leaf certificate accepted")
print("fingerprint sha256:", leaf_report.certificate.fingerprint_sha256)
print("synthetic leaf to root chain accepted")
