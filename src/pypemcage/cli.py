"""Command line interface for pypemcage."""
from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .der import audit_der
from .errors import ERROR_CODES as ERROR
from .errors import PemCageError
from .pem import audit_pem
from .policy import PemPolicy, get_policy
from .x509 import audit_certificate, audit_chain


def neutralize_text(value: str) -> str:
    """Escape terminal control, format, and Unicode line boundary characters."""
    output: List[str] = []
    for character in value:
        codepoint = ord(character)
        category = unicodedata.category(character)
        if category in ("Cc", "Cf") or codepoint in (0x2028, 0x2029) or codepoint == 0x7F:
            output.append("\\u" + format(codepoint, "04x"))
        else:
            output.append(character)
    return "".join(output)


def _neutralize_value(value: Any) -> Any:
    if isinstance(value, str):
        return neutralize_text(value)
    if isinstance(value, dict):
        return {neutralize_text(str(key)): _neutralize_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_neutralize_value(item) for item in value]
    return value


def _json_dump(value: Any) -> str:
    return json.dumps(_neutralize_value(value), ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _read_input(path_text: str, limit: int) -> bytes:
    if path_text == "-":
        data = sys.stdin.buffer.read(limit + 1)
    else:
        try:
            with open(Path(path_text), "rb") as handle:
                data = handle.read(limit + 1)
        except OSError as error:
            raise PemCageError(ERROR["INVALID_INPUT"], "input file cannot be read", None, {"path_type": "file"}) from error
    if len(data) > limit:
        raise PemCageError(ERROR["MAX_BYTES"], "input exceeds max_bytes", None, {"limit": limit})
    return data


def _parse_now(value: Optional[str]) -> Optional[datetime]:
    if value is None:
        return None
    text = value
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as error:
        raise PemCageError(ERROR["INVALID_INPUT"], "--now must be an ISO 8601 datetime") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PemCageError(ERROR["INVALID_INPUT"], "--now must include a timezone")
    return parsed.astimezone(timezone.utc)


def _load_policy(args: argparse.Namespace) -> PemPolicy:
    base = get_policy(args.policy)
    now = _parse_now(args.now)
    if now is None:
        return base
    values: Dict[str, Any] = {field: getattr(base, field) for field in (
        "max_bytes", "max_blocks", "max_block_bytes", "max_depth", "max_nodes", "max_findings",
        "max_chain_length", "reject_private_keys", "allow_encrypted_pem", "clock_skew_seconds",
        "max_leaf_validity_days", "require_san", "allow_self_signed", "allow_incomplete_chain",
        "allow_wildcards", "min_rsa_bits", "max_rsa_bits", "min_rsa_exponent", "allow_dsa",
        "allow_unknown_signature_algorithms", "expect_leaf", "allowed_signature_oids", "allowed_ec_curves",
    )}
    values["now"] = now
    return PemPolicy(**values)


def _print_report(report: Any, json_output: bool) -> None:
    if json_output:
        print(_json_dump(report.to_dict()))
        return
    print("safe: " + ("yes" if report.safe else "no"))
    print("findings: " + str(len(report.findings)))
    for finding in report.findings:
        location = ""
        if finding.offset is not None:
            location = " at byte " + str(finding.offset)
        print("- [" + neutralize_text(finding.severity) + "] " + neutralize_text(finding.code) + location + ": " + neutralize_text(finding.message))


def _print_inspect(report: Any, json_output: bool) -> None:
    if json_output:
        print(_json_dump(report.to_dict()))
        return
    if report.certificate is None:
        _print_report(report, json_output=False)
        return
    info = report.certificate
    rows = (
        ("safe", "yes" if report.safe else "no"),
        ("version", str(info.version)),
        ("serial_number", str(info.serial_number)),
        ("signature_algorithm", info.signature_algorithm_name),
        ("signature_algorithm_oid", info.signature_algorithm_oid),
        ("public_key_algorithm", info.public_key_algorithm_name),
        ("public_key_bits", str(info.public_key_bits)),
        ("public_key_exponent", str(info.public_key_exponent) if info.public_key_exponent is not None else ""),
        ("not_before", info.not_before.isoformat()),
        ("not_after", info.not_after.isoformat()),
        ("is_ca", "yes" if info.is_ca else "no"),
        ("path_length", str(info.path_length) if info.path_length is not None else ""),
        ("fingerprint_sha256", info.fingerprint_sha256),
        ("san_dns", ",".join(info.san_dns)),
        ("san_ips", ",".join(info.san_ips)),
        ("findings", str(len(report.findings))),
    )
    for key, value in rows:
        print(key + ": " + neutralize_text(value))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pypemcage", description="PEM, DER, and X.509 security firewall")
    parser.add_argument("--version", action="version", version="pypemcage " + __version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    def common(subparser: argparse.ArgumentParser) -> None:
        subparser.add_argument("--policy", default="strict", choices=("strict", "mtls", "idp", "ca"))
        subparser.add_argument("--now", default=None)
        subparser.add_argument("--json", action="store_true")

    audit = subparsers.add_parser("audit", help="audit one PEM file or stdin")
    audit.add_argument("input")
    common(audit)

    chain = subparsers.add_parser("audit-chain", help="audit a leaf-first chain")
    chain.add_argument("inputs", nargs="+")
    common(chain)

    inspect_parser = subparsers.add_parser("inspect", help="inspect one X.509 certificate")
    inspect_parser.add_argument("input")
    common(inspect_parser)

    der = subparsers.add_parser("audit-der", help="audit one binary DER file or stdin")
    der.add_argument("input")
    common(der)
    return parser


def run(args: argparse.Namespace) -> int:
    policy = _load_policy(args)
    if args.command == "audit":
        data = _read_input(args.input, policy.max_bytes)
        report = audit_pem(data, policy=policy)
        _print_report(report, args.json)
        return 0 if report.safe else 1
    if args.command == "audit-chain":
        data = [_read_input(path, policy.max_bytes) for path in args.inputs]
        report = audit_chain(data, policy=policy)
        _print_report(report, args.json)
        return 0 if report.safe else 1
    if args.command == "inspect":
        data = _read_input(args.input, policy.max_bytes)
        report = audit_certificate(data, policy=policy)
        _print_inspect(report, args.json)
        return 0 if report.safe else 1
    if args.command == "audit-der":
        data = _read_input(args.input, policy.max_bytes)
        report = audit_der(data, policy=policy)
        _print_report(report, args.json)
        return 0 if report.safe else 1
    return 2


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except PemCageError as error:
        message = error.code + ": " + error.detail
        if error.offset is not None:
            message += " at byte " + str(error.offset)
        print(neutralize_text(message), file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
