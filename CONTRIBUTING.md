# Contributing

Contributions are welcome. Keep the package zero dependency and support Python
3.9 through 3.13.

## Required checks

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 examples/pem_firewall.py
python3 examples/certificate_audit.py
python3 examples/der_firewall.py
python3 -m build
python3 scripts/check_dist.py dist
```

## Rules for security changes

- Add a regression test for every accepted or rejected byte sequence you change.
- Never commit real private keys, certificates for real infrastructure, or secrets.
- Synthetic test keys must be structurally valid public test data only.
- Do not echo key material, Base64 payload lines, or secret-bearing input in
  findings, errors, logs, or CLI output.
- Keep parsing iterative and bounded. New recursive parsing logic needs an
  explicit justification and a depth budget.
- Preserve strict DER canonicality unless a policy explicitly relaxes it.
- Keep runtime dependencies empty.

## Style

Use only the Python standard library. Prefer small typed functions, immutable
public results, deterministic tests, and stable machine readable error codes.
