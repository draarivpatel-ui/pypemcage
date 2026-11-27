"""Demonstrate strict PEM framing and private key leakage protection."""
from __future__ import annotations

import base64

from pypemcage import audit_pem, parse_pem


def make_pem(label: str, payload: bytes) -> str:
    encoded = base64.b64encode(payload).decode("ascii")
    return "-----BEGIN " + label + "-----\n" + encoded + "\n-----END " + label + "-----\n"


public_payload_pem = make_pem("CERTIFICATE", b"\x30\x00")
parsed = parse_pem(public_payload_pem)
assert parsed[0].label == "CERTIFICATE"
assert audit_pem(public_payload_pem).safe

hostile = "visible junk\n" + public_payload_pem
hostile_report = audit_pem(hostile)
assert not hostile_report.safe
assert hostile_report.findings[0].code == "PYPEMCAGE_PEM_OUTSIDE_TEXT"

synthetic_private_label = make_pem("RSA PRIVATE KEY", b"not-a-key")
private_report = audit_pem(synthetic_private_label)
assert not private_report.safe
assert private_report.findings[0].code == "PYPEMCAGE_PEM_PRIVATE_KEY"
assert "not-a-key" not in private_report.findings[0].message

print("safe PEM accepted; smuggling and private key upload rejected")
print("private finding:", private_report.findings[0].message)
