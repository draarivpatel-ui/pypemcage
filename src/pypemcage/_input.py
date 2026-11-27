"""Safe input coercion, byte accounting, and Unicode validation."""
from __future__ import annotations

import unicodedata
from typing import Tuple

from .errors import ERROR_CODES as ERROR
from .errors import PemCageError


def _validate_unicode(text: str) -> None:
    for index, character in enumerate(text):
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            raise PemCageError(
                ERROR["UNPAIRED_SURROGATE"],
                "input contains an unpaired UTF-16 surrogate",
                index,
            )
        category = unicodedata.category(character)
        if category == "Cc" and character not in ("\t", "\n", "\r"):
            raise PemCageError(
                ERROR["CONTROL_CHARACTER"],
                "input contains a disallowed control character",
                index,
                {"codepoint": codepoint},
            )
        if category == "Cf" or codepoint in (0x2028, 0x2029):
            raise PemCageError(
                ERROR["INVALID_UNICODE"],
                "input contains a format, bidirectional, or line boundary control character",
                index,
                {"codepoint": codepoint},
            )


def _memoryview_precheck(source: memoryview, max_bytes: int) -> int:
    try:
        byte_count = int(source.nbytes)
        dimensions = int(source.ndim)
        itemsize = int(source.itemsize)
        contiguous = bool(source.contiguous)
        c_contiguous = bool(source.c_contiguous)
        format_name = str(source.format)
    except (ValueError, TypeError) as error:
        raise PemCageError(ERROR["INPUT_RELEASED"], "memoryview input is released or unreadable") from error
    if byte_count > max_bytes:
        raise PemCageError(
            ERROR["MAX_BYTES"],
            "input exceeds max_bytes",
            None,
            {"limit": max_bytes, "actual": byte_count},
        )
    if dimensions != 1:
        raise PemCageError(
            ERROR["INPUT_DIMENSIONS"],
            "memoryview input must be one dimensional",
            None,
            {"dimensions": dimensions},
        )
    if itemsize != 1 or format_name.lstrip("@=<>!") not in ("B", "b", "c"):
        raise PemCageError(
            ERROR["INPUT_FORMAT"],
            "memoryview input must use a one byte format",
            None,
            {"format": format_name, "itemsize": itemsize},
        )
    if not contiguous or not c_contiguous:
        raise PemCageError(ERROR["INPUT_NONCONTIGUOUS"], "memoryview input must be contiguous")
    return byte_count


def coerce_bytes(source: object, max_bytes: int) -> Tuple[bytes, int]:
    """Copy bytes-like input after enforcing size, format, shape, and contiguity."""
    if type(source) is bytes:
        byte_count = len(source)
        if byte_count > max_bytes:
            raise PemCageError(
                ERROR["MAX_BYTES"],
                "input exceeds max_bytes",
                None,
                {"limit": max_bytes, "actual": byte_count},
            )
        return bytes(source), byte_count
    if type(source) is bytearray:
        byte_count = len(source)
        if byte_count > max_bytes:
            raise PemCageError(
                ERROR["MAX_BYTES"],
                "input exceeds max_bytes",
                None,
                {"limit": max_bytes, "actual": byte_count},
            )
        try:
            raw = bytes(source)
        except (ValueError, TypeError, MemoryError) as error:
            raise PemCageError(ERROR["INVALID_INPUT"], "bytearray input could not be copied safely") from error
    elif type(source) is memoryview:
        byte_count = _memoryview_precheck(source, max_bytes)
        try:
            raw = source.tobytes()
        except ValueError as error:
            raise PemCageError(ERROR["INPUT_RELEASED"], "memoryview input was released before it could be copied") from error
        except (TypeError, MemoryError) as error:
            raise PemCageError(ERROR["INVALID_INPUT"], "memoryview input could not be copied safely") from error
    else:
        raise PemCageError(
            ERROR["INVALID_INPUT"],
            "input must be bytes, bytearray, or memoryview",
            None,
            {"type": type(source).__name__},
        )
    copied_count = len(raw)
    if copied_count != byte_count:
        raise PemCageError(
            ERROR["INVALID_INPUT"],
            "bytes-like input changed size while being copied",
            None,
            {"before": byte_count, "after": copied_count},
        )
    if copied_count > max_bytes:
        raise PemCageError(
            ERROR["MAX_BYTES"],
            "input exceeds max_bytes after copying",
            None,
            {"limit": max_bytes, "actual": copied_count},
        )
    return raw, copied_count


def coerce_text(source: object, max_bytes: int) -> Tuple[str, int]:
    """Copy and validate strict UTF-8 text without stripping hostile whitespace."""
    if type(source) is str:
        text = str(source)
        _validate_unicode(text)
        byte_count = len(text.encode("utf-8"))
        if byte_count > max_bytes:
            raise PemCageError(
                ERROR["MAX_BYTES"],
                "input exceeds max_bytes",
                None,
                {"limit": max_bytes, "actual": byte_count},
            )
        return text, byte_count
    raw, byte_count = coerce_bytes(source, max_bytes)
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise PemCageError(ERROR["INVALID_UTF8"], "input is not valid UTF-8", error.start) from error
    _validate_unicode(text)
    return text, byte_count
