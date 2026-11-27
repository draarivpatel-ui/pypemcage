"""Strict RFC 7468 PEM framing, smuggling firewall, and private key guard."""
from __future__ import annotations

import base64
import binascii
import re
from typing import List, Optional, Tuple

from ._input import coerce_text
from .errors import ERROR_CODES as ERROR
from .errors import PemCageError
from .model import PemAuditReport, PemBlock, PemCageFinding, PemParseResult
from .policy import PemPolicy, STRICT_POLICY

_BEGIN_RE = re.compile(r"^-----BEGIN ([A-Z0-9](?:[A-Z0-9 -]{0,62}[A-Z0-9])?)-----$")
_END_RE = re.compile(r"^-----END ([A-Z0-9](?:[A-Z0-9 -]{0,62}[A-Z0-9])?)-----$")
_HEADER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]{0,31}):[ \t]([^\t\r\n]*)$")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]*={0,2}$")
_PRIVATE_LABELS = frozenset({
    "PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "DSA PRIVATE KEY",
    "OPENSSH PRIVATE KEY",
    "PGP PRIVATE KEY BLOCK",
})
_ASCII_OUTSIDE_WHITESPACE = frozenset(" \t\r\n")


def _policy(policy: Optional[PemPolicy]) -> PemPolicy:
    if policy is None:
        return STRICT_POLICY
    if type(policy) is not PemPolicy:
        raise PemCageError(ERROR["INVALID_POLICY"], "policy must be a PemPolicy")
    return policy


def _split_lines(text: str) -> List[Tuple[str, str, int]]:
    lines: List[Tuple[str, str, int]] = []
    offset = 0
    for part in text.splitlines(True):
        if part.endswith("\r\n"):
            body, ending = part[:-2], "\r\n"
        elif part.endswith("\n"):
            body, ending = part[:-1], "\n"
        elif part.endswith("\r"):
            body, ending = part[:-1], "\r"
        else:
            body, ending = part, ""
        lines.append((body, ending, offset))
        offset += len(part)
    if text and not lines:
        lines.append((text, "", 0))
    return lines


def _is_private_label(label: str) -> bool:
    normalized = " ".join(label.upper().split())
    return normalized in _PRIVATE_LABELS or normalized.endswith(" PRIVATE KEY")


def _outside_text(body: str) -> bool:
    return any(character not in _ASCII_OUTSIDE_WHITESPACE for character in body)


def _validate_base64_lines(lines: List[Tuple[str, int, int]], block_offset: int, policy: PemPolicy) -> bytes:
    if not lines:
        raise PemCageError(ERROR["PEM_INVALID_BASE64"], "PEM block contains no base64 payload", block_offset)
    encoded_parts: List[str] = []
    saw_padding = False
    encoded_chars = 0
    newline_styles = set()
    for index, (body, line_number, offset) in enumerate(lines):
        if not body:
            raise PemCageError(ERROR["PEM_NONCANONICAL_LINE"], "PEM payload contains a blank line", offset)
        if len(body) > 64:
            raise PemCageError(ERROR["PEM_LINE_TOO_LONG"], "PEM base64 line exceeds 64 characters", offset)
        if any(character in " \t" for character in body):
            raise PemCageError(ERROR["PEM_INVALID_BASE64"], "PEM base64 contains embedded whitespace", offset)
        if not _BASE64_RE.fullmatch(body):
            raise PemCageError(ERROR["PEM_INVALID_BASE64"], "PEM base64 contains a non-canonical character or padding placement", offset)
        padding = len(body) - len(body.rstrip("="))
        if padding:
            saw_padding = True
            if padding > 2 or not body.endswith("=" * padding):
                raise PemCageError(ERROR["PEM_INVALID_PADDING"], "PEM base64 padding is malformed", offset)
            if index != len(lines) - 1:
                raise PemCageError(ERROR["PEM_INVALID_PADDING"], "PEM base64 padding appears before the final line", offset)
        elif saw_padding:
            raise PemCageError(ERROR["PEM_INVALID_PADDING"], "PEM base64 data appears after padding", offset)
        if len(body) != 64 and index != len(lines) - 1:
            raise PemCageError(ERROR["PEM_NONCANONICAL_LINE"], "a non-final PEM base64 line is shorter than 64 characters", offset)
        if len(body) % 4 != 0:
            raise PemCageError(ERROR["PEM_INVALID_PADDING"], "PEM base64 line length is not a multiple of four", offset)
        encoded_parts.append(body)
        encoded_chars += len(body)
    if encoded_chars % 4 != 0:
        raise PemCageError(ERROR["PEM_INVALID_PADDING"], "PEM base64 payload length is not a multiple of four", block_offset)
    encoded_chars_estimate = encoded_chars + (encoded_chars // 64) * 2
    if encoded_chars_estimate > policy.max_block_bytes * 2:
        raise PemCageError(
            ERROR["MAX_BLOCK_BYTES"],
            "PEM encoded block exceeds max_block_bytes",
            block_offset,
            {"limit": policy.max_block_bytes},
        )
    encoded = "".join(encoded_parts)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    padding_count = len(encoded) - len(encoded.rstrip("="))
    if padding_count:
        values = [alphabet.index(character) if character != "=" else 0 for character in encoded[-4:]]
        if padding_count == 1 and (values[2] & 0x03) != 0:
            raise PemCageError(ERROR["PEM_INVALID_PADDING"], "PEM base64 non-zero pad bits are not canonical", block_offset)
        if padding_count == 2 and (values[1] & 0x0F) != 0:
            raise PemCageError(ERROR["PEM_INVALID_PADDING"], "PEM base64 non-zero pad bits are not canonical", block_offset)
    try:
        decoded = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as error:
        raise PemCageError(ERROR["PEM_INVALID_BASE64"], "PEM base64 payload cannot be decoded canonically", block_offset) from error
    if len(decoded) > policy.max_block_bytes:
        raise PemCageError(
            ERROR["MAX_BLOCK_BYTES"],
            "PEM decoded block exceeds max_block_bytes",
            block_offset,
            {"limit": policy.max_block_bytes, "actual": len(decoded)},
        )
    return decoded


def _parse_block(
    lines: List[Tuple[str, str, int]],
    begin_index: int,
    begin_label: str,
    policy: PemPolicy,
) -> Tuple[PemBlock, int]:
    begin_body, _begin_ending, begin_offset = lines[begin_index]
    if _is_private_label(begin_label) and policy.reject_private_keys:
        raise PemCageError(
            ERROR["PEM_PRIVATE_KEY"],
            "private key material is not accepted by this policy",
            begin_offset,
            {"label": begin_label},
        )
    payload_lines: List[Tuple[str, int, int]] = []
    headers: List[Tuple[str, str]] = []
    saw_payload = False
    saw_header = False
    index = begin_index + 1
    while index < len(lines):
        body, ending, offset = lines[index]
        line_number = index + 1
        if ending == "\r":
            raise PemCageError(ERROR["PEM_NONCANONICAL_LINE"], "PEM uses a bare carriage return line ending", offset)
        boundary_body = body.strip(" \t")
        if boundary_body.startswith("-----BEGIN"):
            raise PemCageError(ERROR["PEM_NESTED_BEGIN"], "a nested BEGIN marker appears inside a PEM block", offset)
        if boundary_body.startswith("-----END"):
            end_match = _END_RE.fullmatch(boundary_body)
            if end_match is None:
                raise PemCageError(ERROR["PEM_MALFORMED_END"], "PEM END marker is malformed", offset)
            end_label = end_match.group(1)
            if end_label != begin_label:
                raise PemCageError(
                    ERROR["PEM_LABEL_MISMATCH"],
                    "PEM BEGIN and END labels do not match",
                    offset,
                    {"begin_label": begin_label, "end_label": end_label},
                )
            der = _validate_base64_lines(payload_lines, begin_offset, policy)
            block = PemBlock(
                label=begin_label,
                der=der,
                start_offset=begin_offset,
                end_offset=offset + len(body) + len(ending),
                start_line=begin_index + 1,
                end_line=line_number,
                headers=tuple(headers),
            )
            return block, index
        legacy_header = None
        if body.startswith("Proc-Type:"):
            legacy_header = "Proc-Type"
        elif body.startswith("DEK-Info:"):
            legacy_header = "DEK-Info"
        if legacy_header is not None and not saw_payload and not policy.allow_encrypted_pem:
            raise PemCageError(
                ERROR["PEM_LEGACY_ENCRYPTION"],
                "legacy encrypted PEM headers are not accepted",
                offset,
                {"header": legacy_header},
            )
        header_match = _HEADER_RE.fullmatch(body)
        if header_match is not None and not saw_payload:
            header_name = header_match.group(1)
            if header_name in ("Proc-Type", "DEK-Info"):
                saw_header = True
                headers.append((header_name, header_match.group(2)))
                index += 1
                continue
            raise PemCageError(
                ERROR["PEM_UNEXPECTED_HEADER"],
                "PEM block contains a non-RFC 7468 header",
                offset,
                {"header": header_name},
            )
        if saw_header and not saw_payload and body == "":
            index += 1
            continue
        saw_payload = True
        payload_lines.append((body, line_number, offset))
        index += 1
    raise PemCageError(ERROR["PEM_UNCLOSED_BLOCK"], "PEM block reaches end of input without an END marker", begin_offset)


def parse_pem(source: object, *, policy: Optional[PemPolicy] = None) -> PemParseResult:
    """Strictly parse RFC 7468 PEM blocks or raise a typed PemCageError."""
    active_policy = _policy(policy)
    text, byte_count = coerce_text(source, active_policy.max_bytes)
    lines = _split_lines(text)
    newline_styles = {ending for _body, ending, _offset in lines if ending}
    if len(newline_styles) > 1:
        raise PemCageError(ERROR["PEM_NONCANONICAL_LINE"], "PEM input mixes line ending styles")
    blocks: List[PemBlock] = []
    index = 0
    newline_styles = set()
    while index < len(lines):
        body, ending, offset = lines[index]
        if ending == "\r":
            raise PemCageError(ERROR["PEM_NONCANONICAL_LINE"], "PEM uses a bare carriage return line ending", offset)
        if ending:
            newline_styles.add(ending)
        boundary_body = body.strip(" \t")
        begin_match = _BEGIN_RE.fullmatch(boundary_body)
        if begin_match is not None:
            if len(blocks) >= active_policy.max_blocks:
                raise PemCageError(
                    ERROR["MAX_BLOCKS"],
                    "input exceeds max_blocks",
                    offset,
                    {"limit": active_policy.max_blocks},
                )
            block, end_index = _parse_block(lines, index, begin_match.group(1), active_policy)
            blocks.append(block)
            index = end_index + 1
            continue
        if boundary_body.startswith("-----BEGIN"):
            raise PemCageError(ERROR["PEM_MALFORMED_BEGIN"], "PEM BEGIN marker is malformed", offset)
        if boundary_body.startswith("-----END"):
            raise PemCageError(ERROR["PEM_OUTSIDE_TEXT"], "PEM END marker appears outside a block", offset)
        if _outside_text(body):
            raise PemCageError(ERROR["PEM_OUTSIDE_TEXT"], "non-whitespace text appears outside PEM boundaries", offset)
        if any(character not in _ASCII_OUTSIDE_WHITESPACE for character in body):
            raise PemCageError(ERROR["PEM_OUTSIDE_TEXT"], "hidden unicode whitespace appears outside PEM boundaries", offset)
        index += 1
    if len(newline_styles) > 1:
        raise PemCageError(ERROR["PEM_NONCANONICAL_LINE"], "PEM input mixes line ending styles")
    if not blocks:
        if not text:
            raise PemCageError(ERROR["PEM_EMPTY"], "input is empty")
        raise PemCageError(ERROR["PEM_EMPTY"], "input contains no PEM block")
    return PemParseResult(tuple(blocks), byte_count)


def _input_size(source: object) -> int:
    if type(source) is str:
        try:
            return len(source.encode("utf-8"))
        except UnicodeEncodeError:
            return len(source)
    if type(source) in (bytes, bytearray):
        return len(source)
    if type(source) is memoryview:
        try:
            return int(source.nbytes)
        except (TypeError, ValueError):
            return 0
    return 0


def _finding_from_error(error: PemCageError, policy: PemPolicy) -> PemCageFinding:
    details = dict(error.details)
    if policy.max_findings == 0:
        return PemCageFinding(
            ERROR["MAX_FINDINGS"],
            "max_findings is zero, so the audit failed closed",
            severity="critical",
            offset=error.offset,
        )
    return PemCageFinding(
        code=error.code,
        message=error.detail,
        severity="critical",
        offset=error.offset,
        details=details,
    )


def audit_pem(source: object, *, policy: Optional[PemPolicy] = None) -> PemAuditReport:
    """Audit PEM input without throwing for hostile framing or encoding."""
    active_policy = _policy(policy)
    byte_count = _input_size(source)
    try:
        result = parse_pem(source, policy=active_policy)
    except PemCageError as error:
        finding = _finding_from_error(error, active_policy)
        return PemAuditReport(False, (finding,), tuple(), byte_count)
    return PemAuditReport(True, tuple(), result.blocks, result.input_bytes)


def validate_pem(source: object, *, policy: Optional[PemPolicy] = None) -> PemParseResult:
    """Return strict PEM parse output or raise the first firewall finding."""
    return parse_pem(source, policy=policy)


def is_safe_pem(source: object, *, policy: Optional[PemPolicy] = None) -> bool:
    """Return True only when strict PEM parsing succeeds without findings."""
    return audit_pem(source, policy=policy).safe
