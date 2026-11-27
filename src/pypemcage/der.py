"""Strict iterative ASN.1 DER parser and parser bomb firewall."""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Tuple

from ._input import coerce_bytes
from .errors import ERROR_CODES as ERROR
from .errors import PemCageError
from .model import DerAuditReport, DerNode, DerParseResult, PemCageFinding
from .policy import PemPolicy, STRICT_POLICY

_UNIVERSAL_PRIMITIVE_TAGS = frozenset((1, 2, 3, 4, 5, 6, 7, 9, 10, 12, 13, 14, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 30))
_UNIVERSAL_CONSTRUCTED_TAGS = frozenset((8, 11, 16, 17, 29))


def _policy(policy: Optional[PemPolicy]) -> PemPolicy:
    if policy is None:
        return STRICT_POLICY
    if type(policy) is not PemPolicy:
        raise PemCageError(ERROR["INVALID_POLICY"], "policy must be a PemPolicy")
    return policy


def _read_tlv_header(data: bytes, offset: int, boundary: int) -> Tuple[int, bool, int, int, int, int, int]:
    """Read one TLV header inside boundary.

    Returns tag_class, constructed, tag_number, header_length, content_offset,
    content_length, and end offset.
    """
    if offset >= boundary:
        raise PemCageError(ERROR["DER_TRUNCATED"], "DER TLV header is truncated", offset)
    first = data[offset]
    tag_class = first >> 6
    constructed = bool(first & 0x20)
    tag_number = first & 0x1F
    cursor = offset + 1
    if tag_number == 0x1F:
        if cursor >= boundary:
            raise PemCageError(ERROR["DER_HIGH_TAG_MALFORMED"], "DER high tag number is truncated", offset)
        tag_number = 0
        first_subidentifier = True
        while True:
            if cursor >= boundary:
                raise PemCageError(ERROR["DER_HIGH_TAG_MALFORMED"], "DER high tag number is truncated", offset)
            octet = data[cursor]
            cursor += 1
            if first_subidentifier and octet == 0x80:
                raise PemCageError(ERROR["DER_HIGH_TAG_MALFORMED"], "DER high tag number is not minimally encoded", offset)
            first_subidentifier = False
            tag_number = (tag_number << 7) | (octet & 0x7F)
            if not (octet & 0x80):
                break
        if tag_number < 31:
            raise PemCageError(ERROR["DER_HIGH_TAG_MALFORMED"], "DER high tag form encodes a low tag number", offset)
    if cursor >= boundary:
        raise PemCageError(ERROR["DER_TRUNCATED"], "DER length octet is missing", cursor)
    length_first = data[cursor]
    cursor += 1
    if length_first < 0x80:
        content_length = length_first
    else:
        length_octets = length_first & 0x7F
        if length_octets == 0:
            raise PemCageError(ERROR["DER_INDEFINITE_LENGTH"], "DER indefinite length encoding is forbidden", cursor - 1)
        if cursor + length_octets > boundary:
            raise PemCageError(ERROR["DER_TRUNCATED"], "DER long form length is truncated", cursor - 1)
        if data[cursor] == 0:
            raise PemCageError(ERROR["DER_LEADING_ZERO_LENGTH"], "DER length has a leading zero octet", cursor)
        content_length = 0
        for index in range(length_octets):
            content_length = (content_length << 8) | data[cursor + index]
        if length_octets == 1 and content_length < 128:
            raise PemCageError(ERROR["DER_NONMINIMAL_LENGTH"], "DER length uses non-minimal long form encoding", cursor - 1)
        cursor += length_octets
    content_offset = cursor
    end = content_offset + content_length
    if end > boundary or end < content_offset:
        raise PemCageError(ERROR["DER_TRUNCATED"], "DER value is truncated", offset)
    header_length = content_offset - offset
    return tag_class, constructed, tag_number, header_length, content_offset, content_length, end


def _validate_integer_content(content: bytes, offset: int, enumerated: bool = False) -> None:
    name = "DER enumerated value" if enumerated else "DER INTEGER"
    if not content:
        raise PemCageError(ERROR["DER_INTEGER_NONCANONICAL"], name + " is empty", offset)
    if len(content) > 1:
        if content[0] == 0x00 and not (content[1] & 0x80):
            raise PemCageError(ERROR["DER_INTEGER_NONCANONICAL"], name + " has non-minimal positive sign padding", offset)
        if content[0] == 0xFF and (content[1] & 0x80):
            raise PemCageError(ERROR["DER_INTEGER_NONCANONICAL"], name + " has non-minimal negative sign padding", offset)


def _validate_oid_content(content: bytes, offset: int) -> None:
    if not content:
        raise PemCageError(ERROR["DER_OID_MALFORMED"], "DER OBJECT IDENTIFIER is empty", offset)
    subidentifiers: List[int] = []
    value = 0
    in_progress = False
    leading_position = offset
    for index, octet in enumerate(content):
        if not in_progress:
            value = 0
            leading_position = offset + index
            if octet == 0x80:
                raise PemCageError(ERROR["DER_OID_MALFORMED"], "DER OID subidentifier is not minimally encoded", leading_position)
        value = (value << 7) | (octet & 0x7F)
        in_progress = bool(octet & 0x80)
        if not in_progress:
            subidentifiers.append(value)
    if in_progress:
        raise PemCageError(ERROR["DER_OID_MALFORMED"], "DER OID subidentifier is truncated", leading_position)
    if not subidentifiers:
        raise PemCageError(ERROR["DER_OID_MALFORMED"], "DER OBJECT IDENTIFIER has no subidentifier", offset)
    first_combined = subidentifiers[0]
    if first_combined < 40:
        first_arc = 0
        second_arc = first_combined
    elif first_combined < 80:
        first_arc = 1
        second_arc = first_combined - 40
    else:
        first_arc = 2
        second_arc = first_combined - 80
    if first_arc in (0, 1) and second_arc > 39:
        raise PemCageError(ERROR["DER_OID_MALFORMED"], "DER OID second arc is invalid for the first arc", offset)


def _validate_relative_oid_content(content: bytes, offset: int) -> None:
    in_progress = False
    leading_position = offset
    for index, octet in enumerate(content):
        if not in_progress:
            leading_position = offset + index
            if octet == 0x80:
                raise PemCageError(ERROR["DER_OID_MALFORMED"], "DER RELATIVE-OID subidentifier is not minimally encoded", leading_position)
        in_progress = bool(octet & 0x80)
    if in_progress:
        raise PemCageError(ERROR["DER_OID_MALFORMED"], "DER RELATIVE-OID subidentifier is truncated", leading_position)


def _minimal_signed_exponent(raw: bytes) -> bool:
    if len(raw) <= 1:
        return True
    if raw[0] == 0x00 and not (raw[1] & 0x80):
        return False
    if raw[0] == 0xFF and (raw[1] & 0x80):
        return False
    return True


def _validate_decimal_real_content(content: bytes, offset: int) -> None:
    if len(content) < 6 or content[0] != 0x03:
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER decimal REAL must use canonical NR3 form", offset)
    start = 2 if len(content) > 1 and content[1] == 0x2D else 1
    cursor = start
    while cursor < len(content) and 0x30 <= content[cursor] <= 0x39:
        cursor += 1
    dot = cursor
    if dot <= start or dot + 2 >= len(content):
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER decimal REAL mantissa is malformed", offset)
    if content[start] == 0x30 or content[dot - 1] == 0x30:
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER decimal REAL mantissa is not canonical", offset)
    if content[dot] != 0x2E or content[dot + 1] != 0x45:
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER decimal REAL must use a full stop and uppercase exponent mark", offset)
    exponent = dot + 2
    if exponent + 2 == len(content) and content[exponent:exponent + 2] == b"+0":
        return
    if exponent >= len(content) or content[exponent] in (0x2B, 0x30):
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER decimal REAL exponent is not canonical", offset)
    cursor = exponent + 1 if content[exponent] == 0x2D else exponent
    if cursor >= len(content) or not 0x31 <= content[cursor] <= 0x39:
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER decimal REAL exponent is malformed", offset)
    while cursor < len(content):
        if not 0x30 <= content[cursor] <= 0x39:
            raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER decimal REAL exponent is malformed", offset)
        cursor += 1


def _validate_real_content(content: bytes, offset: int) -> None:
    if not content:
        return
    if len(content) == 1 and content[0] in (0x40, 0x41, 0x42, 0x43):
        return
    first = content[0]
    if not (first & 0x80):
        if first & 0x40:
            raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER REAL special value is malformed", offset)
        _validate_decimal_real_content(content, offset)
        return
    if first & 0x30 or first & 0x0C:
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER binary REAL must use base two without scaling", offset)
    form = first & 0x03
    if form == 3:
        if len(content) < 3:
            raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER binary REAL long exponent is truncated", offset)
        exponent_length = content[1]
        if exponent_length <= 3:
            raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER binary REAL exponent length is not minimal", offset)
        exponent_offset = 2
    else:
        exponent_length = form + 1
        exponent_offset = 1
    exponent_end = exponent_offset + exponent_length
    if exponent_length == 0 or exponent_end >= len(content):
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER binary REAL exponent or mantissa is missing", offset)
    exponent = content[exponent_offset:exponent_end]
    if not _minimal_signed_exponent(exponent):
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER binary REAL exponent is not minimally encoded", offset)
    mantissa = content[exponent_end:]
    if not mantissa or mantissa[0] == 0 or not (mantissa[-1] & 1):
        raise PemCageError(ERROR["DER_REAL_NONCANONICAL"], "DER binary REAL mantissa is not canonical", offset)


def _validate_string_content(content: bytes, offset: int, tag: int) -> None:
    if tag == 12:
        try:
            content.decode("utf-8", "strict")
        except UnicodeDecodeError as error:
            raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER UTF8String is not valid UTF-8", offset) from error
    elif tag == 18:
        if any(octet not in b"0123456789 " for octet in content):
            raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER NumericString contains a forbidden character", offset)
    elif tag == 19:
        allowed = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?"
        if any(octet not in allowed for octet in content):
            raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER PrintableString contains a forbidden character", offset)
    elif tag == 26:
        if any(octet < 0x20 or octet > 0x7E for octet in content):
            raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER VisibleString contains a non-visible character", offset)
    elif tag == 28:
        if len(content) % 4:
            raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER UniversalString length is not a multiple of four", offset)
        for position in range(0, len(content), 4):
            codepoint = int.from_bytes(content[position:position + 4], "big")
            if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
                raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER UniversalString contains an invalid code point", offset)
    elif tag == 30:
        if len(content) % 2:
            raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER BMPString length is not a multiple of two", offset)
        for position in range(0, len(content), 2):
            codepoint = int.from_bytes(content[position:position + 2], "big")
            if 0xD800 <= codepoint <= 0xDFFF:
                raise PemCageError(ERROR["DER_STRING_MALFORMED"], "DER BMPString contains a surrogate code point", offset)


def _validate_time_content(content: bytes, offset: int, generalized: bool) -> None:
    expected = 15 if generalized else 13
    if len(content) != expected or not content.endswith(b"Z"):
        raise PemCageError(ERROR["DER_TIME_MALFORMED"], "DER time has a non-canonical length or missing Zulu suffix", offset)
    digits = content[:-1]
    if not digits.isdigit():
        raise PemCageError(ERROR["DER_TIME_MALFORMED"], "DER time contains non-digit characters", offset)
    try:
        if generalized:
            datetime(
                int(content[0:4]), int(content[4:6]), int(content[6:8]),
                int(content[8:10]), int(content[10:12]), int(content[12:14])
            )
        else:
            datetime(
                2000 + int(content[0:2]), int(content[2:4]), int(content[4:6]),
                int(content[6:8]), int(content[8:10]), int(content[10:12])
            )
    except ValueError as error:
        raise PemCageError(ERROR["DER_TIME_MALFORMED"], "DER time encodes an invalid calendar value", offset) from error


def _validate_universal_node(node: DerNode) -> None:
    if not node.universal:
        return
    tag = node.tag_number
    if tag in (0, 15) or tag > 30 or tag not in (_UNIVERSAL_PRIMITIVE_TAGS | _UNIVERSAL_CONSTRUCTED_TAGS):
        raise PemCageError(ERROR["DER_TYPE_MISMATCH"], "DER universal tag is reserved or unassigned", node.offset)
    if tag in _UNIVERSAL_CONSTRUCTED_TAGS and not node.constructed:
        raise PemCageError(ERROR["DER_TYPE_MISMATCH"], "DER universal constructed type uses primitive encoding", node.offset)
    if tag not in _UNIVERSAL_CONSTRUCTED_TAGS and node.constructed:
        raise PemCageError(ERROR["DER_TYPE_MISMATCH"], "DER universal primitive type uses constructed encoding", node.offset)
    if node.constructed:
        return
    content = node.content
    if tag == 1:
        if len(content) != 1 or content[0] not in (0x00, 0xFF):
            raise PemCageError(ERROR["DER_BOOLEAN_NONCANONICAL"], "DER BOOLEAN must be exactly 00 or ff", node.offset)
    elif tag == 2:
        _validate_integer_content(content, node.offset)
    elif tag == 3:
        if not content:
            raise PemCageError(ERROR["DER_BITSTRING_NONCANONICAL"], "DER BIT STRING is empty", node.offset)
        unused = content[0]
        if unused > 7:
            raise PemCageError(ERROR["DER_BITSTRING_NONCANONICAL"], "DER BIT STRING unused bit count exceeds seven", node.offset)
        if len(content) == 1 and unused != 0:
            raise PemCageError(ERROR["DER_BITSTRING_NONCANONICAL"], "DER empty BIT STRING has nonzero unused bits", node.offset)
        if unused and len(content) > 1 and (content[-1] & ((1 << unused) - 1)) != 0:
            raise PemCageError(ERROR["DER_BITSTRING_NONCANONICAL"], "DER BIT STRING padding bits are not zero", node.offset)
    elif tag == 5:
        if content:
            raise PemCageError(ERROR["DER_TYPE_MISMATCH"], "DER NULL must have zero length", node.offset)
    elif tag == 6:
        _validate_oid_content(content, node.offset)
    elif tag == 9:
        _validate_real_content(content, node.offset)
    elif tag == 10:
        _validate_integer_content(content, node.offset, enumerated=True)
    elif tag == 13:
        _validate_relative_oid_content(content, node.offset)
    elif tag in (12, 18, 19, 26, 28, 30):
        _validate_string_content(content, node.offset, tag)
    elif tag == 23:
        _validate_time_content(content, node.offset, generalized=False)
    elif tag == 24:
        _validate_time_content(content, node.offset, generalized=True)


def parse_der(source: object, *, policy: Optional[PemPolicy] = None) -> DerParseResult:
    """Parse exactly one canonical DER TLV using an iterative stack."""
    active_policy = _policy(policy)
    data, byte_count = coerce_bytes(source, active_policy.max_bytes)
    if not data:
        raise PemCageError(ERROR["DER_TRUNCATED"], "DER input is empty", 0)
    boundary = len(data)
    root_parts = _read_tlv_header(data, 0, boundary)
    tag_class, constructed, tag_number, header_length, content_offset, content_length, root_end = root_parts
    if root_end < boundary:
        raise PemCageError(ERROR["DER_TRAILING_DATA"], "DER input has trailing garbage after the root TLV", root_end)

    node_count = 1
    max_depth_observed = 1
    if not constructed:
        root = DerNode(
            tag_class=tag_class,
            constructed=constructed,
            tag_number=tag_number,
            offset=0,
            header_length=header_length,
            content_offset=content_offset,
            content_length=content_length,
            end=root_end,
            depth=1,
            buffer=data,
            children=tuple(),
        )
        _validate_universal_node(root)
        return DerParseResult(root, node_count, max_depth_observed, byte_count)

    frames = [
        {
            "tag_class": tag_class,
            "constructed": constructed,
            "tag_number": tag_number,
            "offset": 0,
            "header_length": header_length,
            "content_offset": content_offset,
            "content_length": content_length,
            "end": root_end,
            "depth": 1,
            "children": [],
        }
    ]
    position = content_offset
    root: Optional[DerNode] = None

    while frames:
        frame = frames[-1]
        frame_end = int(frame["end"])
        if position == frame_end:
            finished = frames.pop()
            node = DerNode(
                tag_class=int(finished["tag_class"]),
                constructed=True,
                tag_number=int(finished["tag_number"]),
                offset=int(finished["offset"]),
                header_length=int(finished["header_length"]),
                content_offset=int(finished["content_offset"]),
                content_length=int(finished["content_length"]),
                end=int(finished["end"]),
                depth=int(finished["depth"]),
                buffer=data,
                children=tuple(finished["children"]),
            )
            _validate_universal_node(node)
            if frames:
                frames[-1]["children"].append(node)
            else:
                root = node
            continue
        if position > frame_end:
            raise PemCageError(ERROR["DER_TRUNCATED"], "DER child overruns its constructed parent", position)

        child_parts = _read_tlv_header(data, position, frame_end)
        c_class, c_constructed, c_number, c_header_length, c_content_offset, c_content_length, c_end = child_parts
        node_count += 1
        if node_count > active_policy.max_nodes:
            raise PemCageError(
                ERROR["MAX_NODES"],
                "DER input exceeds max_nodes",
                position,
                {"limit": active_policy.max_nodes},
            )
        depth = len(frames) + 1
        if depth > active_policy.max_depth:
            raise PemCageError(
                ERROR["MAX_DEPTH"],
                "DER input exceeds max_depth",
                position,
                {"limit": active_policy.max_depth},
            )
        max_depth_observed = max(max_depth_observed, depth)
        if c_constructed:
            frames.append(
                {
                    "tag_class": c_class,
                    "constructed": c_constructed,
                    "tag_number": c_number,
                    "offset": position,
                    "header_length": c_header_length,
                    "content_offset": c_content_offset,
                    "content_length": c_content_length,
                    "end": c_end,
                    "depth": depth,
                    "children": [],
                }
            )
            position = c_content_offset
        else:
            node = DerNode(
                tag_class=c_class,
                constructed=False,
                tag_number=c_number,
                offset=position,
                header_length=c_header_length,
                content_offset=c_content_offset,
                content_length=c_content_length,
                end=c_end,
                depth=depth,
                buffer=data,
                children=tuple(),
            )
            _validate_universal_node(node)
            frames[-1]["children"].append(node)
            position = c_end

    if root is None:
        raise PemCageError(ERROR["DER_TRUNCATED"], "DER root TLV is incomplete", 0)
    if root.end != boundary:
        raise PemCageError(ERROR["DER_TRAILING_DATA"], "DER input has trailing garbage after the root TLV", root.end)
    return DerParseResult(root, node_count, max_depth_observed, byte_count)


def _input_size(source: object) -> int:
    if type(source) in (bytes, bytearray):
        return len(source)
    if type(source) is memoryview:
        try:
            return int(source.nbytes)
        except (TypeError, ValueError):
            return 0
    return 0


def _finding_from_error(error: PemCageError, policy: PemPolicy) -> PemCageFinding:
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
        details=dict(error.details),
    )


def audit_der(source: object, *, policy: Optional[PemPolicy] = None) -> DerAuditReport:
    """Audit strict DER input without throwing for hostile encodings."""
    active_policy = _policy(policy)
    byte_count = _input_size(source)
    try:
        result = parse_der(source, policy=active_policy)
    except PemCageError as error:
        return DerAuditReport(False, (_finding_from_error(error, active_policy),), None, 0, 0, byte_count)
    return DerAuditReport(True, tuple(), result.root, result.node_count, result.max_depth_observed, result.input_bytes)


def validate_der(source: object, *, policy: Optional[PemPolicy] = None) -> DerParseResult:
    """Return a strict DER parse result or raise the first firewall error."""
    return parse_der(source, policy=policy)


def is_safe_der(source: object, *, policy: Optional[PemPolicy] = None) -> bool:
    """Return True only when strict canonical DER parsing succeeds."""
    return audit_der(source, policy=policy).safe
