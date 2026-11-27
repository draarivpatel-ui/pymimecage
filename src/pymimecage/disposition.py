"""RFC 6266 and RFC 5987 Content-Disposition security tools."""
from __future__ import annotations

import re
from typing import Optional, Tuple

from ._util import inspect_header_text, is_bidi_control, is_c0_or_c1, is_format_control, is_token, is_token_char_code, mime_matches, normalize_extension, utf8_length
from .constants import INLINE_ACTIVE_MIME_TYPES
from .content_type import parse_content_type
from .errors import ERROR_CODES, MimeCageError, fail
from .filename import ACTIVE_EXTENSIONS, EXECUTABLE_EXTENSIONS, inspect_filename, sanitize_filename
from .model import Finding, ParsedContentDisposition, RFC5987Value
from .policy import resolve_policy
from .report import error_to_finding, finalize_audit_report, finding

_LANGUAGE_RE = re.compile(r"^[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*$")
_ATTR_SYMBOLS = frozenset("!#$&+-.^_`|~")


def _disposition_input_problem(value: str) -> Tuple[Optional[str], int]:
    kind, offset = inspect_header_text(value)
    if kind is None:
        return None, -1
    if kind == "injection":
        return ERROR_CODES["DISPOSITION_INJECTION"], offset
    if kind == "control":
        return ERROR_CODES["DISPOSITION_CONTROL"], offset
    if kind == "bidi":
        return ERROR_CODES["DISPOSITION_BIDI"], offset
    if kind == "unicode-whitespace":
        return ERROR_CODES["DISPOSITION_WHITESPACE"], offset
    return ERROR_CODES["DISPOSITION_INVALID"], offset


def _strip_field_name(value: str) -> str:
    prefix = "content-disposition:"
    if not value.lower().startswith(prefix):
        return value
    output = value[len(prefix) :]
    while output.startswith(" "):
        output = output[1:]
    return output


def _token_at(value: str, start: int, label: str) -> Tuple[str, int]:
    end = start
    while end < len(value) and is_token_char_code(ord(value[end])):
        end += 1
    if end == start:
        fail(ERROR_CODES["DISPOSITION_INVALID"], label + " must start with a valid RFC token character", None, start)
    return value[start:end], end


def _parse_quoted(value: str, start: int) -> Tuple[str, int]:
    index = start + 1
    output = []
    while index < len(value):
        codepoint = ord(value[index])
        if codepoint == 34:
            return "".join(output), index + 1
        if codepoint == 92:
            index += 1
            if index >= len(value):
                fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "quoted-string ends after an escape character", None, index)
            escaped = ord(value[index])
            if escaped < 32 or escaped > 126:
                fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "quoted-string escape is not printable ASCII", None, index)
            output.append(value[index])
            index += 1
            continue
        if codepoint < 32 or codepoint > 126:
            fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "quoted-string must contain printable ASCII only", None, index)
        output.append(value[index])
        index += 1
    fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "quoted-string is not closed", None, start)
    raise AssertionError("unreachable")


def _hex_value(char: str) -> int:
    codepoint = ord(char)
    if 48 <= codepoint <= 57:
        return codepoint - 48
    if 65 <= codepoint <= 70:
        return codepoint - 55
    if 97 <= codepoint <= 102:
        return codepoint - 87
    return -1


def encode_rfc5987_value(value: object) -> str:
    """Percent-encode text as the value part of an RFC 5987 UTF-8 parameter."""

    if not isinstance(value, str):
        fail(ERROR_CODES["INVALID_INPUT"], "RFC 5987 input must be a string")
    try:
        raw = value.encode("utf-8", "strict")
    except UnicodeEncodeError:
        fail(ERROR_CODES["RFC5987_INVALID"], "RFC 5987 input contains an unpaired surrogate")
    output = []
    for byte in raw:
        char = chr(byte)
        alpha = 65 <= byte <= 90 or 97 <= byte <= 122
        digit = 48 <= byte <= 57
        if alpha or digit or char in _ATTR_SYMBOLS:
            output.append(char)
        else:
            output.append("%" + format(byte, "02X"))
    return "".join(output)


def decode_rfc5987_value(value: object) -> RFC5987Value:
    """Strictly decode a UTF-8 RFC 5987 extended parameter value."""

    if not isinstance(value, str):
        fail(ERROR_CODES["RFC5987_INVALID"], "RFC 5987 value must be a string")
    parts = value.split("'")
    if len(parts) != 3:
        fail(ERROR_CODES["RFC5987_INVALID"], "RFC 5987 value must have charset, language, and encoded text fields")
    charset, language, encoded = parts
    if charset.lower() != "utf-8":
        fail(ERROR_CODES["RFC5987_INVALID"], "only UTF-8 RFC 5987 filenames are accepted", charset)
    if language != "" and not _LANGUAGE_RE.match(language):
        fail(ERROR_CODES["RFC5987_INVALID"], "RFC 5987 language tag is malformed")
    output = bytearray()
    index = 0
    while index < len(encoded):
        char = encoded[index]
        codepoint = ord(char)
        if char == "%":
            if index + 2 >= len(encoded):
                fail(ERROR_CODES["RFC5987_INVALID"], "percent escape is truncated", None, index)
            high = _hex_value(encoded[index + 1])
            low = _hex_value(encoded[index + 2])
            if high == -1 or low == -1:
                fail(ERROR_CODES["RFC5987_INVALID"], "percent escape is not hexadecimal", None, index)
            output.append(high * 16 + low)
            index += 3
            continue
        alpha = 65 <= codepoint <= 90 or 97 <= codepoint <= 122
        digit = 48 <= codepoint <= 57
        if not (alpha or digit or char in _ATTR_SYMBOLS):
            fail(ERROR_CODES["RFC5987_INVALID"], "RFC 5987 encoded text contains an unsafe raw character", None, index)
        output.append(codepoint)
        index += 1
    try:
        decoded = bytes(output).decode("utf-8", "strict")
    except UnicodeDecodeError:
        fail(ERROR_CODES["RFC5987_INVALID"], "RFC 5987 filename is not valid UTF-8")
    for index, char in enumerate(decoded):
        codepoint = ord(char)
        if is_c0_or_c1(codepoint) or is_bidi_control(codepoint) or is_format_control(codepoint) or 0xD800 <= codepoint <= 0xDFFF:
            fail(ERROR_CODES["RFC5987_INVALID"], "decoded RFC 5987 filename contains a control, format, or bidi character", None, index)
    return RFC5987Value("utf-8", language, encoded, decoded)


def parse_content_disposition(input_value: object, *, max_length: int = 1024) -> ParsedContentDisposition:
    """Parse Content-Disposition in one bounded linear pass."""

    if not isinstance(input_value, str):
        fail(ERROR_CODES["INVALID_INPUT"], "Content-Disposition value must be a string")
    if len(input_value) == 0:
        fail(ERROR_CODES["DISPOSITION_INVALID"], "Content-Disposition value is empty", None, 0)
    if len(input_value) > max_length:
        fail(ERROR_CODES["DISPOSITION_TOO_LONG"], "Content-Disposition exceeds the configured length cap", {"max_length": max_length})
    code, offset = _disposition_input_problem(input_value)
    if code is not None:
        fail(code, "Content-Disposition contains forbidden header text", None, offset)
    if utf8_length(input_value) > max_length:
        fail(ERROR_CODES["DISPOSITION_TOO_LONG"], "Content-Disposition exceeds the configured length cap", {"max_length": max_length})
    value = _strip_field_name(input_value)
    if len(value) == 0:
        fail(ERROR_CODES["DISPOSITION_INVALID"], "Content-Disposition value is empty after the field name", None, 0)
    index = 0
    type_part, index = _token_at(value, index, "disposition type")
    disposition_type = type_part.lower()
    parameters = {}
    parameter_order = []
    while index < len(value):
        while index < len(value) and value[index] == " ":
            index += 1
        if index >= len(value):
            fail(ERROR_CODES["DISPOSITION_INVALID"], "Content-Disposition ends with whitespace", None, index)
        if value[index] != ";":
            fail(ERROR_CODES["DISPOSITION_INVALID"], "unexpected text after disposition type", None, index)
        index += 1
        while index < len(value) and value[index] == " ":
            index += 1
        if index >= len(value):
            fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "parameter is missing after semicolon", None, index)
        name_offset = index
        name_part, index = _token_at(value, index, "parameter name")
        name = name_part.lower()
        if index >= len(value) or value[index] != "=":
            fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "parameter name must be followed by equals without whitespace", None, index)
        index += 1
        if index >= len(value):
            fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "parameter value is missing", None, index)
        if value[index] == '"':
            parameter_value, index = _parse_quoted(value, index)
        else:
            parameter_value, index = _token_at(value, index, "parameter value")
        if name in parameters:
            fail(ERROR_CODES["DISPOSITION_PARAMETER_DUPLICATE"], "duplicate Content-Disposition parameter", name, name_offset)
        if name.startswith("filename*") and name != "filename*":
            fail(ERROR_CODES["DISPOSITION_PARAMETER_INVALID"], "RFC 5987 filename continuations are not accepted; use one complete filename* parameter", name, name_offset)
        parameters[name] = parameter_value
        parameter_order.append(name)
    filename_star = None
    filename_star_metadata = None
    if "filename*" in parameters:
        filename_star_metadata = decode_rfc5987_value(parameters["filename*"])
        filename_star = filename_star_metadata.value
    return ParsedContentDisposition(
        disposition_type,
        parameters,
        parameter_order,
        parameters.get("filename"),
        filename_star,
        filename_star_metadata,
    )


def _filename_findings(value: str, policy, label: str) -> list:
    info = inspect_filename(value, max_bytes=policy.max_filename_bytes)
    output = []
    for item in info.findings:
        output.append(Finding(item.code, label + ": " + item.message, item.severity, item.detail, item.offset))
    return output


def _active_filename_extension(name: str) -> bool:
    extension = normalize_extension(name)
    return extension in ACTIVE_EXTENSIONS or extension in EXECUTABLE_EXTENSIONS


def audit_content_disposition(header: object, policy=None, *, content_type: object = None) -> object:
    """Audit Content-Disposition for inline active content and filename attacks."""

    resolved = resolve_policy("download" if policy is None else policy)
    findings = []
    parsed = None
    try:
        parsed = parse_content_disposition(header, max_length=resolved.max_header_length)
    except (MimeCageError, TypeError, ValueError) as error:
        findings.append(error_to_finding(error, ERROR_CODES["DISPOSITION_INVALID"], "Content-Disposition could not be parsed"))
    if parsed is not None:
        if resolved.require_attachment and parsed.type != "attachment":
            findings.append(finding(ERROR_CODES["DISPOSITION_ATTACHMENT_REQUIRED"], "download policy requires attachment disposition", parsed.type))
        if parsed.type == "inline":
            parsed_content_type = None
            if isinstance(content_type, str):
                try:
                    parsed_content_type = parse_content_type(content_type, max_length=resolved.max_header_length).media_type
                except MimeCageError:
                    findings.append(finding(ERROR_CODES["CONTENT_TYPE_INVALID"], "inline audit Content-Type option is malformed"))
            active_mime = parsed_content_type is not None and (parsed_content_type in INLINE_ACTIVE_MIME_TYPES or mime_matches(parsed_content_type, resolved.deny_types))
            active_name = (parsed.filename is not None and _active_filename_extension(parsed.filename)) or (parsed.filename_star is not None and _active_filename_extension(parsed.filename_star))
            if not resolved.allow_inline:
                findings.append(finding(ERROR_CODES["DISPOSITION_INLINE_ACTIVE"], "inline disposition is forbidden by policy"))
            elif active_mime or active_name:
                findings.append(
                    finding(
                        ERROR_CODES["DISPOSITION_INLINE_ACTIVE"],
                        "inline disposition can serve active content",
                        {"content_type": parsed_content_type, "filename": parsed.filename, "filename_star": parsed.filename_star},
                    )
                )
        if parsed.filename is not None:
            findings.extend(_filename_findings(parsed.filename, resolved, "filename"))
        if parsed.filename_star is not None:
            findings.extend(_filename_findings(parsed.filename_star, resolved, "filename*"))
        if parsed.filename is not None and parsed.filename_star is not None:
            legacy_extension = normalize_extension(parsed.filename)
            modern_extension = normalize_extension(parsed.filename_star)
            if legacy_extension != modern_extension:
                findings.append(
                    finding(
                        ERROR_CODES["DISPOSITION_FILENAME_DIVERGENCE"],
                        "filename and filename* extensions diverge",
                        {"filename_extension": legacy_extension, "filename_star_extension": modern_extension},
                    )
                )
    return finalize_audit_report(
        "content-disposition",
        resolved.name,
        findings,
        {"disposition": parsed},
        resolved.max_findings,
    )


def build_content_disposition(
    filename: object,
    disposition_type: str = "attachment",
    *,
    max_header_length: int = 512,
    max_filename_bytes: int = 120,
) -> str:
    """Build an injection-proof RFC 6266 header with ASCII and UTF-8 filenames."""

    if disposition_type not in ("attachment", "inline"):
        fail(ERROR_CODES["DISPOSITION_TYPE_INVALID"], "disposition type must be attachment or inline", disposition_type)
    if type(max_header_length) is not int or max_header_length < 128 or max_header_length > 4096:
        fail(ERROR_CODES["INVALID_POLICY"], "max_header_length must be an integer from 128 to 4096")
    if type(max_filename_bytes) is not int or max_filename_bytes < 16 or max_filename_bytes > 1024:
        fail(ERROR_CODES["INVALID_POLICY"], "max_filename_bytes must be an integer from 16 to 1024")
    overhead = len(disposition_type) + len("; filename=\"\"; filename*=UTF-8''")
    encoded_budget = max(16, min(max_filename_bytes, (max_header_length - overhead) // 4))
    safe = sanitize_filename(filename, max_bytes=encoded_budget)
    output = disposition_type + "; filename=\"" + safe.ascii + "\"; filename*=UTF-8''" + encode_rfc5987_value(safe.unicode)
    if len(output) > max_header_length or utf8_length(output) > max_header_length:
        fail(ERROR_CODES["DISPOSITION_TOO_LONG"], "generated Content-Disposition exceeds the configured length cap", {"max_header_length": max_header_length})
    parse_content_disposition(output, max_length=max_header_length)
    return output
