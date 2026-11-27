# pypemcage

`pypemcage` is a zero dependency Python 3.9+ security firewall for PEM input,
ASN.1 DER structures, and X.509 certificates. It is designed for TLS and mTLS
endpoints, custom domain certificate upload paths, SAML and OIDC identity
provider certificate imports, and CI secret scanning controls.

The library uses only the Python standard library. It does not verify digital
signatures or replace a TLS stack. It is a strict ingress filter that rejects
malformed, hostile, weak, or policy violating input before that input reaches a
parser, trust store, database, or secret-bearing service.

## What it blocks

- PEM smuggling and parser differentials, including text outside PEM framing,
  mismatched labels, nested BEGIN markers, unclosed blocks, hidden whitespace,
  legacy encrypted PEM headers, non-canonical Base64, and padding tricks.
- Private key upload attempts in certificate ingestion paths. Findings and
  errors never echo private key material or Base64 payload lines.
- ASN.1 DER parser bombs and non-canonical encodings, including deep nesting,
  node floods, indefinite lengths, non-minimal lengths, trailing garbage,
  malformed OIDs, bad BOOLEAN values, INTEGER sign padding, BIT STRING
  padding attacks, reserved universal tags, malformed restricted strings, and
  non-canonical REAL values.
- Weak certificate cryptography, including MD2, MD5, SHA-1, RSA keys below
  2048 bits, small or even RSA exponents, DSA keys, unknown algorithms, and
  disallowed elliptic curves.
- X.509 validity and constraint abuse, including expired, not yet valid,
  inverted, very long lived leaf, legacy version, duplicate extension, unknown
  critical extension, BasicConstraints, KeyUsage, and ExtendedKeyUsage misuse,
  missing SAN, dangerous wildcard, loopback or private IP SAN, and cloud
  metadata IP cases.
- Distinguished name injection and ambiguity, including NUL, CRLF, bidi and
  other Unicode format characters in string attributes, malformed string
  encodings, duplicate commonName attributes, non-canonical RDN ordering, and
  invalid unique identifier fields.
- SSRF hints in Authority Information Access and CRL Distribution Points,
  including loopback, private, internal, cleartext, cloud metadata URLs,
  userinfo confusion, encoded control characters, nonstandard numeric IPv4
  forms, and IPv6 transition addresses.
- Chain ordering errors, duplicate certificates, non-CA intermediates,
  pathLenConstraint violations, unexpected self-signed leaf certificates,
  incomplete chains when the policy disallows them, and unbounded consumption
  of lazy chain iterables before the chain length budget is enforced.

## Install for development

```sh
python3 -m pip install .
```

The project has no runtime dependencies.

## Quick start

```python
from pypemcage import audit_pem, is_safe_certificate

pem_report = audit_pem(pem_bytes)
if not pem_report.safe:
    reject_upload(pem_report.findings)

if not is_safe_certificate(pem_bytes):
    reject_certificate()
```

Strict parsing APIs raise typed `PemCageError` exceptions. Audit APIs return
immutable reports instead of throwing for hostile input:

```python
from pypemcage import audit_certificate, audit_chain, get_policy

policy = get_policy("mtls")
report = audit_certificate(pem_bytes, policy=policy)
chain_report = audit_chain([leaf_pem, intermediate_pem, root_pem], policy=policy)
```

## Policies

Built-in immutable presets are:

- `STRICT_POLICY`: strict public TLS leaf validation defaults.
- `MTLS_POLICY`: shorter chains, no wildcards, tighter clock skew.
- `IDP_POLICY`: certificate import posture suitable for many signing-cert
  ingestion paths while retaining cryptographic and DER enforcement.
- `CA_POLICY`: CA-position validation with relaxed leaf requirements.

Use `PemPolicy` to set resource budgets, cryptographic minima, clock skew,
validity length, chain length, wildcard handling, SAN requirements, and whether
private keys are rejected. `max_findings=0` fails closed with a critical
finding rather than silently accepting input.

## Command line

```sh
pypemcage audit certificate.pem --policy strict --json
pypemcage inspect certificate.pem
pypemcage audit-chain leaf.pem intermediate.pem root.pem --policy mtls
pypemcage audit-der object.der --json
```

Every input path also accepts `-` for stdin. Stdin is read with an explicit
byte cap. PEM input is decoded as strict UTF-8 and is never stripped, so
hostile leading or trailing whitespace remains visible to the parser. CLI
output neutralizes terminal control characters, Unicode format characters,
and Unicode line separators.

Exit codes are:

- `0`: no findings
- `1`: security or structural findings
- `2`: usage, input, or policy error

## Python API summary

- `parse_pem`, `audit_pem`, `validate_pem`, `is_safe_pem`
- `parse_der`, `audit_der`, `validate_der`, `is_safe_der`
- `audit_certificate`, `validate_certificate`, `is_safe_certificate`
- `audit_chain`, `validate_chain`, `is_safe_chain`
- `get_policy`, `PemPolicy`, and the four presets

All public report, finding, block, node, policy, extension, and certificate
objects are frozen and hardened against direct and `object.__setattr__` field
replacement. Caller-owned byte containers are copied before use. Memoryview
input must be contiguous, one dimensional, and use a one byte format.

## Security boundary

`pypemcage` intentionally does not implement RSA, ECDSA, or EdDSA signature
verification. Python's standard library does not expose those primitives.
Use a trusted TLS or cryptographic library for signature verification after
`pypemcage` has rejected malformed or policy violating input.

## Development verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 examples/pem_firewall.py
python3 examples/certificate_audit.py
python3 examples/der_firewall.py
python3 -m build
python3 scripts/check_dist.py dist
```
