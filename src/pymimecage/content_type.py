"""Strict RFC 9110 Content-Type parsing, formatting, and auditing."""
from __future__ import annotations

from typing import Optional, Tuple

from ._util import bounded_detail, inspect_header_text, is_token, is_token_char_code, mime_matches, utf8_length
from .constants import ACTIVE_MIME_TYPES, DANGEROUS_CHARSETS, EXECUTABLE_MIME_TYPES
from .errors import ERROR_CODES, MimeCageError, fail
from .model import ParsedContentType
from .policy import resolve_policy
from .report import error_to_finding, finalize_audit_report, finding

MAX_PARAMETERS = 32
_MAX_COMPONENT_LENGTH = 127
_BOUNDARY_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'()+_,-./:=?")


def _input_problem(value: str) -> Tuple[Optional[str], int]:
    kind, offset = inspect_header_text(value)
    if kind is None:
        return None, -1
    if kind == "injection":
        return ERROR_CODES["CONTENT_TYPE_INJECTION"], offset
    if kind == "control":
        return ERROR_CODES["CONTENT_TYPE_CONTROL"], offset
    if kind == "bidi":
        return ERROR_CODES["CONTENT_TYPE_BIDI"], offset
    if kind == "unicode-whitespace":
        return ERROR_CODES["CONTENT_TYPE_WHITESPACE"], offset
    return ERROR_CODES["CONTENT_TYPE_INVALID"], offset


def _assert_content_type_input(value: object, max_length: int) -> str:
    if not isinstance(value, str):
        fail(ERROR_CODES["INVALID_INPUT"], "Content-Type value must be a string")
    if len(value) == 0:
        fail(ERROR_CODES["CONTENT_TYPE_MISSING"], "Content-Type value is empty", None, 0)
    if len(value) > max_length:
        fail(ERROR_CODES["CONTENT_TYPE_TOO_LONG"], "Content-Type value exceeds the configured length cap", {"max_length": max_length})
    code, offset = _input_problem(value)
    if code is not None:
        fail(code, "Content-Type contains forbidden header text", None, offset)
    if utf8_length(value) > max_length:
        fail(ERROR_CODES["CONTENT_TYPE_TOO_LONG"], "Content-Type value exceeds the configured length cap", {"max_length": max_length})
    if value[0] == " " or value[-1] == " ":
        fail(ERROR_CODES["CONTENT_TYPE_INVALID"], "Content-Type must not have leading or trailing whitespace", None, 0)
    return value


def _token_at(value: str, start: int, code: str, label: str) -> Tuple[str, int]:
    end = start
    while end < len(value) and is_token_char_code(ord(value[end])):
        end += 1
    if end == start:
        fail(code, label + " must start with a valid RFC token character", None, start)
    return value[start:end], end


def _parse_quoted_string(value: str, start: int) -> Tuple[str, int]:
    index = start + 1
    output = []
    while index < len(value):
        codepoint = ord(value[index])
        if codepoint == 34:
            return "".join(output), index + 1
        if codepoint == 92:
            index += 1
            if index >= len(value):
                fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_VALUE_INVALID"], "quoted-string ends after an escape character", None, index)
            escaped = ord(value[index])
            if escaped < 32 or escaped > 126:
                fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_VALUE_INVALID"], "quoted-string escape is not printable ASCII", None, index)
            output.append(value[index])
            index += 1
            continue
        if codepoint < 32 or codepoint > 126:
            fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_VALUE_INVALID"], "quoted-string must contain printable ASCII only", None, index)
        output.append(value[index])
        index += 1
    fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_VALUE_INVALID"], "quoted-string is not closed", None, start)
    raise AssertionError("unreachable")


def _validate_boundary(boundary: str, offset: int) -> None:
    if len(boundary) < 1 or len(boundary) > 70:
        fail(ERROR_CODES["MULTIPART_BOUNDARY_INVALID"], "multipart boundary must be 1 to 70 characters", None, offset)
    if any(char.isspace() for char in boundary):
        fail(ERROR_CODES["MULTIPART_BOUNDARY_INVALID"], "multipart boundary must not contain whitespace", None, offset)
    for index, char in enumerate(boundary):
        if char not in _BOUNDARY_CHARS:
            fail(ERROR_CODES["MULTIPART_BOUNDARY_INVALID"], "multipart boundary contains a forbidden character", None, offset + index)


def parse_content_type(value: object, *, max_length: int = 1024) -> ParsedContentType:
    """Parse a Content-Type value in one linear pass.

    The grammar is deliberately narrower than a browser's forgiving parser:
    ASCII only, no duplicate parameters, no whitespace around ``=``, no wildcard
    content type, no dangerous stateful charset, and strict multipart boundaries.
    """

    text = _assert_content_type_input(value, max_length)
    index = 0
    type_part, index = _token_at(text, index, ERROR_CODES["CONTENT_TYPE_TYPE_INVALID"], "media type")
    maintype = type_part.lower()
    if len(maintype) > _MAX_COMPONENT_LENGTH or maintype == "*":
        fail(ERROR_CODES["CONTENT_TYPE_TYPE_INVALID"], "media type is invalid", None, 0)
    if index >= len(text) or text[index] != "/":
        fail(ERROR_CODES["CONTENT_TYPE_TYPE_INVALID"], "media type must be followed by a slash", None, index)
    index += 1
    subtype_part, index = _token_at(text, index, ERROR_CODES["CONTENT_TYPE_SUBTYPE_INVALID"], "media subtype")
    subtype = subtype_part.lower()
    if len(subtype) > _MAX_COMPONENT_LENGTH or subtype == "*" or "*" in subtype:
        fail(ERROR_CODES["CONTENT_TYPE_SUBTYPE_INVALID"], "media subtype is invalid", None, index)
    parameters = {}
    parameter_order = []
    parameter_offsets = {}

    while index < len(text):
        while index < len(text) and text[index] == " ":
            index += 1
        if index >= len(text):
            fail(ERROR_CODES["CONTENT_TYPE_INVALID"], "Content-Type ends with whitespace", None, index)
        if text[index] != ";":
            fail(ERROR_CODES["CONTENT_TYPE_INVALID"], "unexpected text after media type", None, index)
        index += 1
        while index < len(text) and text[index] == " ":
            index += 1
        if index >= len(text):
            fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_NAME_INVALID"], "parameter is missing after semicolon", None, index)
        if len(parameter_order) >= MAX_PARAMETERS:
            fail(ERROR_CODES["CONTENT_TYPE_INVALID"], "too many Content-Type parameters", {"max_parameters": MAX_PARAMETERS}, index)
        name_offset = index
        name_part, index = _token_at(text, index, ERROR_CODES["CONTENT_TYPE_PARAMETER_NAME_INVALID"], "parameter name")
        name = name_part.lower()
        if index >= len(text) or text[index] != "=":
            fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_NAME_INVALID"], "parameter name must be followed by equals without whitespace", None, index)
        index += 1
        if index >= len(text):
            fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_VALUE_INVALID"], "parameter value is missing", None, index)
        if text[index] == '"':
            parameter_value, index = _parse_quoted_string(text, index)
        else:
            parameter_value, index = _token_at(text, index, ERROR_CODES["CONTENT_TYPE_PARAMETER_VALUE_INVALID"], "parameter value")
        if name in parameters:
            fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_DUPLICATE"], "duplicate Content-Type parameter", name, name_offset)
        parameters[name] = parameter_value
        parameter_order.append(name)
        parameter_offsets[name] = name_offset

    if "charset" in parameters:
        charset = parameters["charset"].lower()
        if DANGEROUS_CHARSETS.__contains__(charset):
            fail(
                ERROR_CODES["CONTENT_TYPE_CHARSET_DANGEROUS"],
                "charset is associated with cross-site scripting or stateful encoding attacks",
                charset,
                parameter_offsets["charset"],
            )
    if maintype == "multipart":
        boundary = parameters.get("boundary")
        if boundary is None:
            fail(ERROR_CODES["MULTIPART_BOUNDARY_MISSING"], "multipart media types require a boundary parameter")
        _validate_boundary(boundary, parameter_offsets.get("boundary", 0))
    else:
        boundary = parameters.get("boundary")
    return ParsedContentType(maintype, subtype, parameters, parameter_order, boundary)


def _quote_parameter_value(value: str) -> str:
    if is_token(value):
        return value
    output = ['"']
    for index, char in enumerate(value):
        codepoint = ord(char)
        if codepoint < 32 or codepoint > 126:
            fail(ERROR_CODES["CONTENT_TYPE_PARAMETER_VALUE_INVALID"], "cannot format non-ASCII or control parameter text", None, index)
        if char in ('"', "\\"):
            output.append("\\")
        output.append(char)
    output.append('"')
    return "".join(output)


def format_content_type(value: object, *, max_length: int = 1024) -> str:
    """Canonicalize a valid Content-Type value and revalidate the output."""

    if isinstance(value, str):
        parsed = parse_content_type(value, max_length=max_length)
    elif isinstance(value, ParsedContentType):
        parsed = value
    else:
        fail(ERROR_CODES["INVALID_INPUT"], "formatted Content-Type must be text or a ParsedContentType")
    pieces = [parsed.type + "/" + parsed.subtype]
    emitted = set()
    for original_name in parsed.parameter_order:
        name = original_name.lower()
        if name in emitted or name not in parsed.parameters:
            fail(ERROR_CODES["CONTENT_TYPE_INVALID"], "parameter order is inconsistent with parsed parameters", name)
        emitted.add(name)
        pieces.append("; " + name + "=" + _quote_parameter_value(parsed.parameters[name]))
    for name in parsed.parameters:
        lowered = name.lower()
        if lowered not in emitted:
            pieces.append("; " + lowered + "=" + _quote_parameter_value(parsed.parameters[name]))
    output = "".join(pieces)
    parse_content_type(output, max_length=max_length)
    return output


def audit_content_type(value: object, policy=None, *, nosniff: bool = False) -> object:
    """Audit a Content-Type value without mutating or trusting caller state."""

    resolved = resolve_policy(policy)
    findings = []
    parsed = None
    normalized = None
    try:
        parsed = parse_content_type(value, max_length=resolved.max_header_length)
        normalized = format_content_type(parsed, max_length=resolved.max_header_length)
    except (MimeCageError, TypeError, ValueError) as error:
        findings.append(error_to_finding(error, ERROR_CODES["CONTENT_TYPE_INVALID"], "Content-Type could not be parsed"))
    if parsed is not None:
        if mime_matches(parsed.media_type, resolved.deny_types):
            active = parsed.media_type in ACTIVE_MIME_TYPES
            executable = parsed.media_type in EXECUTABLE_MIME_TYPES
            findings.append(
                finding(
                    ERROR_CODES["ACTIVE_TYPE"] if active else ERROR_CODES["EXECUTABLE_TYPE"] if executable else ERROR_CODES["CONTENT_TYPE_DISALLOWED"],
                    "active MIME type is forbidden by policy" if active else "executable MIME type is forbidden by policy" if executable else "MIME type is explicitly denied by policy",
                    parsed.media_type,
                )
            )
        if resolved.allowed_types is not None and not mime_matches(parsed.media_type, resolved.allowed_types):
            findings.append(finding(ERROR_CODES["TYPE_NOT_ALLOWED"], "MIME type is outside the policy allowlist", parsed.media_type))
        if resolved.require_nosniff and nosniff is not True:
            findings.append(finding(ERROR_CODES["NOSNIFF_REQUIRED"], "X-Content-Type-Options nosniff is required by policy"))
    return finalize_audit_report(
        "content-type",
        resolved.name,
        findings,
        {
            "content_type": parsed,
            "normalized": normalized,
            "input_preview": bounded_detail(value) if isinstance(value, str) else None,
        },
        resolved.max_findings,
    )
