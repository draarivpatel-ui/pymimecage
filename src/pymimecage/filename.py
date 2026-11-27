"""Filename spoofing inspection and safe filename construction."""
from __future__ import annotations

import re
import unicodedata

from ._util import base_name, is_bidi_control, is_c0_or_c1, is_format_control, utf8_length
from .errors import ERROR_CODES, fail
from .model import FilenameInspection, FilenameSanitizeResult
from .report import finding

EXECUTABLE_EXTENSIONS = frozenset({
    "exe", "dll", "com", "scr", "pif", "bat", "cmd", "msi", "msp", "ps1", "psm1",
    "vbs", "vbe", "jse", "wsf", "wsh", "sh", "bash", "zsh", "php", "phtml", "jar",
    "apk", "app", "deb", "rpm", "wasm", "class", "cpl", "msc", "ws", "wsc",
    "lnk", "url", "application", "gadget",
})

ACTIVE_EXTENSIONS = frozenset({
    "html", "htm", "svg", "xhtml", "xht", "js", "mjs", "cjs", "swf", "xml",
    "hta", "shtml",
})

SAFE_LURE_EXTENSIONS = frozenset({
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "bmp", "txt", "csv", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "zip", "mp3", "mp4",
})

WINDOWS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {"COM" + str(index) for index in range(1, 10)}
    | {"LPT" + str(index) for index in range(1, 10)}
)

_EXTENSION_RE = re.compile(r"(\.[A-Za-z0-9]{1,12})$")


def extension_chain(filename: str) -> tuple:
    base = base_name(filename)
    parts = base.split(".")
    if len(parts) < 2:
        return ()
    if parts[0] == "" and len(parts) == 2:
        return ()
    return tuple(part.lower() for part in parts[1:] if part != "")


def _device_stem(base: str) -> str:
    dot = base.find(".")
    return (base if dot == -1 else base[:dot]).upper()


def _hex_nibble(char: str) -> int:
    codepoint = ord(char)
    if 48 <= codepoint <= 57:
        return codepoint - 48
    if 65 <= codepoint <= 70:
        return codepoint - 55
    if 97 <= codepoint <= 102:
        return codepoint - 87
    return -1


def _percent_decode_once(value: str) -> tuple:
    output = bytearray()
    changed = False
    index = 0
    while index < len(value):
        char = value[index]
        if char == "%" and index + 2 < len(value):
            high = _hex_nibble(value[index + 1])
            low = _hex_nibble(value[index + 2])
            if high != -1 and low != -1:
                output.append(high * 16 + low)
                changed = True
                index += 3
                continue
        output.extend(char.encode("utf-8", "replace"))
        index += 1
    return output.decode("utf-8", "replace"), changed


def _percent_decoded_variants(value: str) -> tuple:
    variants = []
    current = value
    for _ in range(2):
        decoded, changed = _percent_decode_once(current)
        if not changed or decoded == current or decoded in variants:
            break
        variants.append(decoded)
        current = decoded
    return tuple(variants)


def inspect_filename(filename: object, *, max_bytes: int = 120) -> FilenameInspection:
    """Inspect a caller-supplied filename for spoofing and traversal signals."""

    findings = []
    if not isinstance(filename, str):
        findings.append(finding(ERROR_CODES["INVALID_INPUT"], "filename must be a string"))
        return FilenameInspection(tuple(findings), "", ())
    base = base_name(filename)
    chain = extension_chain(filename)
    variants = _percent_decoded_variants(filename)
    all_versions = (filename,) + variants
    if any("/" in item or "\\" in item for item in all_versions):
        findings.append(finding(ERROR_CODES["FILENAME_PATH"], "filename contains a literal or percent-encoded path separator"))
    if any(".." in item for item in all_versions):
        findings.append(finding(ERROR_CODES["PATH_TRAVERSAL"], "filename contains literal or percent-encoded parent traversal text"))
    if any(":" in item for item in all_versions):
        findings.append(finding(ERROR_CODES["FILENAME_PATH"], "filename contains a Windows drive or alternate-data-stream separator"))
    for index, char in enumerate(filename):
        codepoint = ord(char)
        if is_bidi_control(codepoint):
            findings.append(finding(ERROR_CODES["FILENAME_BIDI"], "filename contains a bidirectional control character", None, index))
            break
        if is_c0_or_c1(codepoint) or is_format_control(codepoint) or 0xD800 <= codepoint <= 0xDFFF:
            findings.append(finding(ERROR_CODES["FILENAME_CONTROL"], "filename contains a control, format, or surrogate character", None, index))
            break
    trailing_edge = base.endswith(".") or base.endswith(" ")
    final_dot = base.rfind(".")
    stem_has_hidden_padding = final_dot > 0 and (base[:final_dot].endswith(".") or base[:final_dot].endswith(" "))
    if trailing_edge or stem_has_hidden_padding:
        findings.append(finding(ERROR_CODES["FILENAME_TRAILING"], "filename uses trailing dots or spaces that can hide its real extension"))
    try:
        byte_length = utf8_length(base)
    except UnicodeEncodeError:
        byte_length = max_bytes + 1
    if byte_length > max_bytes:
        findings.append(finding(ERROR_CODES["FILENAME_TOO_LONG"], "filename exceeds the configured byte cap", {"max_bytes": max_bytes}))
    if _device_stem(base) in WINDOWS_DEVICE_NAMES:
        findings.append(finding(ERROR_CODES["FILENAME_RESERVED_DEVICE"], "filename uses a reserved Windows device name"))
    if chain:
        final_extension = chain[-1]
        if final_extension in EXECUTABLE_EXTENSIONS or final_extension in ACTIVE_EXTENSIONS:
            findings.append(
                finding(
                    ERROR_CODES["FILENAME_DANGEROUS_EXTENSION"],
                    "filename ends in an active or executable extension",
                    {"extension": final_extension},
                )
            )
    if len(chain) >= 2:
        final_extension = chain[-1]
        previous_extension = chain[-2]
        dangerous_final = final_extension in EXECUTABLE_EXTENSIONS or final_extension in ACTIVE_EXTENSIONS
        if dangerous_final:
            findings.append(
                finding(
                    ERROR_CODES["DOUBLE_EXTENSION"],
                    "double extension hides an active or executable final extension behind earlier extension text",
                    {"inner": previous_extension, "outer": final_extension},
                )
            )
    return FilenameInspection(tuple(findings), base, chain)


def _remove_traversal_dots(value: str) -> str:
    output = value
    while ".." in output:
        output = output.replace("..", "_")
    return output


def _strip_edge_dots_and_spaces(value: str) -> str:
    return value.strip(". ")


def _truncate_utf8(value: str, max_bytes: int) -> str:
    if utf8_length(value) <= max_bytes:
        return value
    match = _EXTENSION_RE.search(value)
    extension = match.group(1) if match else ""
    stem_source = value[: -len(extension)] if extension else value
    extension_bytes = utf8_length(extension)
    stem_budget = max(1, max_bytes - extension_bytes)
    stem = []
    used = 0
    for char in stem_source:
        size = len(char.encode("utf-8"))
        if used + size > stem_budget:
            break
        stem.append(char)
        used += size
    output = _strip_edge_dots_and_spaces("".join(stem)) + extension
    if output == "" or output == extension:
        output = "file" + extension
    while utf8_length(output) > max_bytes and len(output) > 1:
        output = output[:-1]
    return output


def _apply_reserved_device_guard(value: str) -> str:
    if _device_stem(value) in WINDOWS_DEVICE_NAMES:
        return "file-" + value
    return value


def sanitize_filename(input_value: object, *, max_bytes: int = 120) -> FilenameSanitizeResult:
    """Build traversal-safe Unicode and ASCII filenames without caller mutation."""

    if not isinstance(input_value, str):
        fail(ERROR_CODES["INVALID_INPUT"], "filename must be a string")
    if type(max_bytes) is not int or max_bytes < 16 or max_bytes > 1024:
        fail(ERROR_CODES["INVALID_POLICY"], "max_bytes must be an integer from 16 to 1024")
    normalized = unicodedata.normalize("NFKC", input_value)
    output = []
    for char in normalized:
        codepoint = ord(char)
        if char in ("/", "\\", ":", "*", "?", "<", ">", "|", '"', "'", "`", "%"):
            output.append("_")
        elif is_c0_or_c1(codepoint) or is_bidi_control(codepoint) or is_format_control(codepoint) or 0xD800 <= codepoint <= 0xDFFF:
            output.append("_")
        else:
            output.append(char)
    cleaned = _remove_traversal_dots("".join(output))
    cleaned = _strip_edge_dots_and_spaces(cleaned)
    cleaned = _apply_reserved_device_guard(cleaned)
    cleaned = _truncate_utf8(cleaned, max_bytes)
    if cleaned == "":
        cleaned = "file"

    ascii_parts = []
    previous_underscore = False
    for char in cleaned:
        codepoint = ord(char)
        if 48 <= codepoint <= 57 or 65 <= codepoint <= 90 or 97 <= codepoint <= 122 or char in (".", "-", "_"):
            replacement = char
        elif char == " ":
            replacement = "-"
        else:
            replacement = "_"
        if replacement == "_":
            if not previous_underscore:
                ascii_parts.append(replacement)
            previous_underscore = True
        else:
            ascii_parts.append(replacement)
            previous_underscore = False
    ascii_name = _strip_edge_dots_and_spaces("".join(ascii_parts))
    ascii_name = _apply_reserved_device_guard(ascii_name)
    if len(ascii_name.encode("ascii", "ignore")) > max_bytes:
        ascii_name = ascii_name[:max_bytes]
    ascii_name = _strip_edge_dots_and_spaces(ascii_name)
    if ascii_name == "":
        ascii_name = "file"
    return FilenameSanitizeResult(cleaned, ascii_name, cleaned != input_value or ascii_name != input_value)
