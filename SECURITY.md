# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities through the repository security
advisory process rather than a public issue. Include a minimal reproducer,
the affected version, the API used, and whether the issue concerns parsing,
resource consumption, cryptographic policy, private key leakage, or output
injection.

Do not include real private keys or secrets in a report. Synthetic malformed
input is enough for parser and policy reproducers.

## Supported versions

Only the latest released version receives security fixes.

## Scope

`pypemcage` is a strict ingress firewall for PEM, ASN.1 DER, and X.509 input.
It does not perform cryptographic signature verification. Signature validation
must be performed by a trusted TLS or cryptographic library after input passes
this firewall.
