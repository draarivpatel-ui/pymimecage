"""Shared byte, token, Unicode, and terminal-safety helpers."""
from __future__ import annotations

import unicodedata
from typing import Any, Optional, Tuple

from .errors import ERROR_CODES, fail

_TOKEN_SYMBOLS = frozenset("!#$%&'*+-.^_`|~")
_BIDI_CONTROLS = frozenset(
    [0x200E, 0x200F]
    + list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
)


def is_token_char_code(code: int) -> bool:
    if 48 <= code <= 57 or 65 <= code <= 90 or 97 <= code <= 122:
        return True
    return chr(code) in _TOKEN_SYMBOLS if 0 <= code <= 0x7E else False


def is_token(value: str) -> bool:
    return isinstance(value, str) and len(value) > 0 and all(is_token_char_code(ord(char)) for char in value)


def is_c0_or_c1(codepoint: int) -> bool:
    return codepoint < 32 or 127 <= codepoint <= 159


def is_bidi_control(codepoint: int) -> bool:
    return codepoint in _BIDI_CONTROLS


def is_unicode_whitespace(codepoint: int) -> bool:
    return codepoint >= 128 and chr(codepoint).isspace()


def is_format_control(codepoint: int) -> bool:
    return unicodedata.category(chr(codepoint)) == "Cf"


def inspect_header_text(value: str) -> Tuple[Optional[str], int]:
    """Return the first hostile header character class and its offset."""

    for index, char in enumerate(value):
        codepoint = ord(char)
        if codepoint in (10, 13, 0):
            return "injection", index
        if is_c0_or_c1(codepoint):
            return "control", index
        if is_bidi_control(codepoint):
            return "bidi", index
        if is_unicode_whitespace(codepoint):
            return "unicode-whitespace", index
        if codepoint > 126 or 0xD800 <= codepoint <= 0xDFFF:
            return "nonascii", index
    return None, -1


def utf8_length(value: str) -> int:
    return len(value.encode("utf-8"))


def copy_bytes(input_value: object, max_bytes: int) -> bytes:
    """Inspect and copy byte input before any scanner touches it.

    ``memoryview`` metadata is checked before copying: byte count, dimensions,
    format, item size, and contiguity. A caller-owned bytearray is never
    mutated or retained.
    """

    if type(max_bytes) is not int or isinstance(max_bytes, bool) or max_bytes < 1:
        fail(ERROR_CODES["INVALID_POLICY"], "max_bytes must be a positive integer")
    if type(input_value) is bytes:
        byte_count = len(input_value)
        if byte_count > max_bytes:
            fail(ERROR_CODES["BYTES_TOO_LARGE"], "byte input exceeds the configured pre-copy cap", {"byte_count": byte_count, "max_bytes": max_bytes})
        return input_value
    if type(input_value) is bytearray:
        byte_count = len(input_value)
        if byte_count > max_bytes:
            fail(ERROR_CODES["BYTES_TOO_LARGE"], "byte input exceeds the configured pre-copy cap", {"byte_count": byte_count, "max_bytes": max_bytes})
        try:
            return bytes(input_value)
        except (TypeError, ValueError, MemoryError) as error:
            fail(ERROR_CODES["BYTES_INVALID"], "bytearray input could not be copied safely")
    if type(input_value) is memoryview:
        try:
            byte_count = int(input_value.nbytes)
        except (TypeError, ValueError) as error:
            fail(ERROR_CODES["BYTES_INVALID"], "memoryview input is released or unreadable")
        if byte_count > max_bytes:
            fail(ERROR_CODES["BYTES_TOO_LARGE"], "byte input exceeds the configured pre-copy cap", {"byte_count": byte_count, "max_bytes": max_bytes})
        try:
            ndim = input_value.ndim
            itemsize = input_value.itemsize
            format_name = input_value.format
            contiguous = input_value.contiguous
            c_contiguous = input_value.c_contiguous
        except (TypeError, ValueError) as error:
            fail(ERROR_CODES["BYTES_INVALID"], "memoryview input is released or unreadable")
        if ndim != 1:
            fail(ERROR_CODES["BYTES_DIMENSIONS_INVALID"], "memoryview input must be one-dimensional", {"ndim": ndim})
        if itemsize != 1 or format_name not in ("B", "b", "c"):
            fail(ERROR_CODES["BYTES_FORMAT_INVALID"], "memoryview input must use a byte-compatible format", {"format": format_name, "itemsize": itemsize})
        if not contiguous or not c_contiguous:
            fail(ERROR_CODES["BYTES_CONTIGUITY_INVALID"], "memoryview input must be contiguous before copying")
        try:
            return input_value.tobytes()
        except (TypeError, ValueError, MemoryError) as error:
            fail(ERROR_CODES["BYTES_INVALID"], "memoryview input could not be copied safely")
    fail(ERROR_CODES["BYTES_INVALID"], "input must be bytes, bytearray, or memoryview", {"type": type(input_value).__name__})
    raise AssertionError("unreachable")


def bytes_to_ascii(data: bytes, start: int = 0, end: Optional[int] = None) -> str:
    if end is None:
        end = len(data)
    return data[start:end].decode("latin-1")


def ascii_lower_at(data: bytes, start: int, length: int) -> str:
    if start < 0 or start + length > len(data):
        return ""
    return bytes_to_ascii(data, start, start + length).lower()


def mime_matches(value: str, patterns: object) -> bool:
    if patterns is None:
        return True
    mime = value.lower()
    for pattern in patterns:
        normalized = str(pattern).lower()
        if normalized == mime:
            return True
        if normalized.endswith("/*") and mime.startswith(normalized[:-1]):
            return True
    return False


def base_name(filename: str) -> str:
    if not isinstance(filename, str):
        return ""
    return filename.replace("\\", "/").rsplit("/", 1)[-1]


def normalize_extension(filename: str) -> str:
    base = base_name(filename)
    dot = base.rfind(".")
    if dot <= 0 or dot == len(base) - 1:
        return ""
    return base[dot + 1 :].lower()


def neutralize_terminal(value: object) -> str:
    """Neutralize terminal control, ANSI, bidi, Cf, and line-separator text."""

    text = str(value)
    output = []
    for char in text:
        codepoint = ord(char)
        if char == "\t":
            output.append("\\t")
        elif char == "\n":
            output.append("\\n")
        elif char == "\r":
            output.append("\\r")
        elif is_c0_or_c1(codepoint):
            output.append("\\x" + format(codepoint, "02x"))
        elif is_format_control(codepoint) or codepoint in (0x2028, 0x2029):
            if codepoint <= 0xFFFF:
                output.append("\\u" + format(codepoint, "04x"))
            else:
                output.append("\\U" + format(codepoint, "08x"))
        else:
            output.append(char)
    return "".join(output)


def neutralize_object(value: Any) -> Any:
    if isinstance(value, str):
        return neutralize_terminal(value)
    if isinstance(value, dict):
        return {neutralize_object(key): neutralize_object(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [neutralize_object(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(neutralize_object(item) for item in value)
    return value


def bounded_detail(value: object, limit: int = 96) -> str:
    text = neutralize_terminal(value)
    if len(text) <= limit:
        return text
    return text[:limit] + "..."


def assert_integer(value: object, name: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        fail(ERROR_CODES["INVALID_POLICY"], name + " must be an integer from " + str(minimum) + " to " + str(maximum))
    return int(value)
