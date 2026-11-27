"""Demonstrate bounded iterative DER parsing."""
from __future__ import annotations

from pypemcage import audit_der, parse_der

valid = bytes.fromhex("30050201010500")
parsed = parse_der(valid)
assert parsed.root.tag_number == 16
assert parsed.node_count == 3

long_form_bomb_encoding = bytes.fromhex("308105020100")
report = audit_der(long_form_bomb_encoding)
assert not report.safe
assert report.findings[0].code in {
    "PYPEMCAGE_DER_NONMINIMAL_LENGTH",
    "PYPEMCAGE_DER_TRUNCATED",
}

nested = b"\x30\x00"
for _ in range(40):
    nested = bytes([0x30, len(nested)]) + nested
deep_report = audit_der(nested)
assert not deep_report.safe
assert deep_report.findings[0].code == "PYPEMCAGE_MAX_DEPTH"

print("canonical DER accepted; non-minimal and deep encodings rejected")
