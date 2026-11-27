# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pypemcage/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pypemcage version or commit.
- The Python version and operating system.
- A minimal malformed PEM, DER or certificate input or an input-generation script.
- The public API and policy used.
- Whether the issue concerns parsing, resource consumption, cryptographic policy, private key leakage or output injection.

Do not include real private keys, production certificates with sensitive metadata, secrets or personal data in a report. Synthetic malformed input is enough for parser and policy reproducers.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- PEM armor smuggling, duplicate or conflicting blocks, trailing data confusion and label confusion.
- DER length, tag, nesting, integer, time, object identifier or trailing-data parser bypasses.
- X.509 policy bypasses involving weak algorithms, key usage, validity, names, extensions or certificate chain constraints.
- Resource exhaustion caused by hostile input within documented caps.
- Accidental private key leakage through outputs, exceptions or logs.

Out of scope:

- Cryptographic signature verification. pypemcage is an ingress firewall, not a TLS or cryptographic verification library.
- Vulnerabilities in applications that ignore policy failures or place unvalidated input in a trust store.
- Operating system certificate store behavior and TLS stack behavior outside this package.

## Security design notes

pypemcage uses only the Python standard library. It rejects malformed, hostile, weak or policy violating input before that input reaches a parser, trust store, database or secret-bearing service. Signature validation must be performed by a trusted TLS or cryptographic library after input passes this firewall.
