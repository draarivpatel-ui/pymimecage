"""Generated RFC 9110 Content-Type security matrix tests."""
from __future__ import annotations

import unittest

from pymimecage import MimeCageError, audit_content_type, format_content_type, parse_content_type
from pymimecage.constants import ACTIVE_MIME_TYPES, EXECUTABLE_MIME_TYPES

from helpers import add_generated_test


class TestContentTypeMatrix(unittest.TestCase):
    pass


VALID_MEDIA_TYPES = [
    "text/plain", "text/csv", "text/markdown", "image/png", "image/jpeg", "image/gif",
    "image/webp", "image/avif", "image/heif", "image/bmp", "image/x-icon", "image/tiff",
    "application/pdf", "application/zip",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/java-archive", "application/vnd.android.package-archive", "application/gzip",
    "application/x-bzip2", "application/x-xz", "application/zstd", "application/x-7z-compressed",
    "application/x-tar", "application/vnd.rar", "audio/mpeg", "video/mp4", "video/webm",
    "video/x-matroska", "application/ogg", "audio/wav", "audio/flac", "application/wasm",
    "application/x-elf", "application/x-mach-binary", "application/x-msdos-program",
    "application/x-java-class", "application/vnd.sqlite3", "application/json", "application/octet-stream",
    "application/vnd.api+json", "application/x-custom",
]


def _make_valid_media(media_type):
    def test(self):
        parsed = parse_content_type(media_type)
        maintype, subtype = media_type.split("/", 1)
        self.assertEqual(parsed.type, maintype)
        self.assertEqual(parsed.subtype, subtype)
        self.assertEqual(parsed.media_type, media_type)
        self.assertEqual(parsed.parameter_order, ())
        self.assertEqual(format_content_type(parsed), media_type)
    return test


for index, media_type in enumerate(VALID_MEDIA_TYPES):
    add_generated_test(TestContentTypeMatrix, "test_valid_media_%02d" % index, _make_valid_media(media_type))


VALID_PARAMETERS = [
    "text/plain; charset=utf-8",
    "text/plain; charset=UTF-8",
    "text/plain; charset=us-ascii",
    "text/plain; charset=iso-8859-1",
    "text/plain; x-a=b",
    "text/plain; x-a=1",
    "text/plain; x-a=!#$%&'*+-.^_`|~",
    'text/plain; x-a="hello world"',
    'text/plain; x-a="a;b"',
    'text/plain; x-a="a=b"',
    'text/plain; x-a="a/b"',
    'text/plain; x-a="a\\"b"',
    'text/plain; x-a="a\\\\b"',
    "text/plain; charset=utf-8; x-a=b; x-c=d",
    "text/plain ; charset=utf-8",
    "text/plain;  charset=utf-8",
    "application/pdf; filename=report.pdf",
    "application/json; charset=utf-8; profile=x",
    "image/png; x-empty=\"\"",
    "text/plain; X-UPPER=Value",
]


def _make_valid_parameter(value):
    def test(self):
        parsed = parse_content_type(value)
        formatted = format_content_type(parsed)
        reparsed = parse_content_type(formatted)
        self.assertEqual(reparsed.media_type, parsed.media_type)
        self.assertEqual(dict(reparsed.parameters.items()), dict(parsed.parameters.items()))
    return test


for index, value in enumerate(VALID_PARAMETERS):
    add_generated_test(TestContentTypeMatrix, "test_valid_parameter_%02d" % index, _make_valid_parameter(value))


STRUCTURAL_ERRORS = [
    ("empty", "", "PYMIMECAGE_CONTENT_TYPE_MISSING"),
    ("slash_missing", "text", "PYMIMECAGE_CONTENT_TYPE_TYPE_INVALID"),
    ("slash_empty_subtype", "text/", "PYMIMECAGE_CONTENT_TYPE_SUBTYPE_INVALID"),
    ("slash_empty_type", "/plain", "PYMIMECAGE_CONTENT_TYPE_TYPE_INVALID"),
    ("double_slash", "text/plain/extra", "PYMIMECAGE_CONTENT_TYPE_INVALID"),
    ("wildcard_all", "*/*", "PYMIMECAGE_CONTENT_TYPE_TYPE_INVALID"),
    ("wildcard_subtype", "text/*", "PYMIMECAGE_CONTENT_TYPE_SUBTYPE_INVALID"),
    ("leading_space", " text/plain", "PYMIMECAGE_CONTENT_TYPE_INVALID"),
    ("trailing_space", "text/plain ", "PYMIMECAGE_CONTENT_TYPE_INVALID"),
    ("extra_token", "text/plain extra", "PYMIMECAGE_CONTENT_TYPE_INVALID"),
    ("lone_semicolon", "text/plain;", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_NAME_INVALID"),
    ("double_semicolon", "text/plain;;x=a", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_NAME_INVALID"),
    ("missing_equals", "text/plain; x", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_NAME_INVALID"),
    ("space_before_equals", "text/plain; x =a", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_NAME_INVALID"),
    ("space_after_equals", "text/plain; x= a", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_VALUE_INVALID"),
    ("missing_value", "text/plain; x=", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_VALUE_INVALID"),
    ("unquoted_space", "text/plain; x=a b", "PYMIMECAGE_CONTENT_TYPE_INVALID"),
    ("unterminated_quote", 'text/plain; x="abc', "PYMIMECAGE_CONTENT_TYPE_PARAMETER_VALUE_INVALID"),
    ("escape_at_end", 'text/plain; x="abc\\', "PYMIMECAGE_CONTENT_TYPE_PARAMETER_VALUE_INVALID"),
    ("nontext_after_quote", 'text/plain; x="a"z', "PYMIMECAGE_CONTENT_TYPE_INVALID"),
    ("parameter_bad_start", "text/plain; =a", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_NAME_INVALID"),
    ("parameter_empty_name", "text/plain; \"x\"=a", "PYMIMECAGE_CONTENT_TYPE_PARAMETER_NAME_INVALID"),
    ("comma_after_type", "text/plain,x=a", "PYMIMECAGE_CONTENT_TYPE_INVALID"),
    ("type_contains_space", "te xt/plain", "PYMIMECAGE_CONTENT_TYPE_TYPE_INVALID"),
    ("subtype_contains_space", "text/pl ain", "PYMIMECAGE_CONTENT_TYPE_INVALID"),
]


def _make_structural_error(name, value, code):
    def test(self):
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(value)
        self.assertEqual(caught.exception.code, code, name)
    return test


for index, (name, value, code) in enumerate(STRUCTURAL_ERRORS):
    add_generated_test(TestContentTypeMatrix, "test_structure_%02d_%s" % (index, name), _make_structural_error(name, value, code))


def _make_long_type(index, kind):
    def test(self):
        if kind == "type":
            value = "a" * 128 + "/plain"
            code = "PYMIMECAGE_CONTENT_TYPE_TYPE_INVALID"
        elif kind == "subtype":
            value = "text/" + "a" * 128
            code = "PYMIMECAGE_CONTENT_TYPE_SUBTYPE_INVALID"
        else:
            value = "text/plain; " + "; ".join("x%02d=v" % item for item in range(33))
            code = "PYMIMECAGE_CONTENT_TYPE_INVALID"
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(value)
        self.assertEqual(caught.exception.code, code)
    return test


for index, kind in enumerate(("type", "subtype", "too_many_parameters")):
    add_generated_test(TestContentTypeMatrix, "test_bound_%02d_%s" % (index, kind), _make_long_type(index, kind))


def _make_control_case(codepoint):
    def test(self):
        char = chr(codepoint)
        value = "text/plain; x=a" + char + "b"
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(value)
        expected = "PYMIMECAGE_CONTENT_TYPE_INJECTION" if codepoint in (0, 10, 13) else "PYMIMECAGE_CONTENT_TYPE_CONTROL"
        self.assertEqual(caught.exception.code, expected)
        self.assertIsInstance(caught.exception.offset, int)
    return test


for codepoint in list(range(0, 32)) + list(range(127, 160)):
    add_generated_test(TestContentTypeMatrix, "test_control_%03d" % codepoint, _make_control_case(codepoint))


UNICODE_WHITESPACE = [0x00A0, 0x1680] + list(range(0x2000, 0x200B)) + [0x2028, 0x2029, 0x202F, 0x205F, 0x3000]


def _make_unicode_whitespace(codepoint):
    def test(self):
        value = "text/plain; x=a" + chr(codepoint) + "b"
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_CONTENT_TYPE_WHITESPACE")
    return test


for codepoint in UNICODE_WHITESPACE:
    add_generated_test(TestContentTypeMatrix, "test_unicode_whitespace_%04x" % codepoint, _make_unicode_whitespace(codepoint))


BIDI_CONTROLS = [0x200E, 0x200F] + list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))


def _make_bidi_case(codepoint):
    def test(self):
        value = "text/plain; x=a" + chr(codepoint) + "b"
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_CONTENT_TYPE_BIDI")
    return test


for codepoint in BIDI_CONTROLS:
    add_generated_test(TestContentTypeMatrix, "test_bidi_%04x" % codepoint, _make_bidi_case(codepoint))


DANGEROUS_CHARSETS = [
    "utf-7", "utf7", "unicode-1-1-utf-7", "x-unicode-2-0-utf-7", "iso-2022-jp",
    "iso-2022-jp-1", "iso-2022-jp-2", "hz-gb-2312", "hz-gb2312",
]


def _make_dangerous_charset(charset, style):
    def test(self):
        if style == "upper":
            value = "text/plain; charset=" + charset.upper()
        elif style == "quoted":
            value = 'text/plain; charset="' + charset + '"'
        else:
            value = "text/plain; charset=" + charset
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_CONTENT_TYPE_CHARSET_DANGEROUS")
    return test


for charset_index, charset in enumerate(DANGEROUS_CHARSETS):
    for style_index, style in enumerate(("plain", "upper", "quoted")):
        add_generated_test(
            TestContentTypeMatrix,
            "test_dangerous_charset_%02d_%d_%s" % (charset_index, style_index, style),
            _make_dangerous_charset(charset, style),
        )


DUPLICATE_PARAMETERS = [
    "text/plain; charset=utf-8; charset=utf-8",
    "text/plain; charset=utf-8; CHARSET=utf-8",
    "text/plain; charset=utf-8; charset=iso-8859-1",
    "text/plain; x=a; x=b",
    "text/plain; x=a; X=a",
    "application/pdf; filename=a.pdf; filename=b.pdf",
    "multipart/form-data; boundary=aa; boundary=bb",
    "text/plain; x=1; y=2; x=3",
    "text/plain; a=1; A=1",
    "text/plain; charset=utf-8; x=1; charset=utf-8",
]


def _make_duplicate(value):
    def test(self):
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_CONTENT_TYPE_PARAMETER_DUPLICATE")
    return test


for index, value in enumerate(DUPLICATE_PARAMETERS):
    add_generated_test(TestContentTypeMatrix, "test_duplicate_parameter_%02d" % index, _make_duplicate(value))


VALID_BOUNDARIES = [
    "a", "0", "abc123", "AaBbCc", "a-b", "a_b", "a.b", "a,b", "a+b", "a'b",
    "a(b)", "a/b", "a:b", "a=b", "a?b", "x" * 70,
]


def _quote_boundary(value):
    return 'multipart/form-data; boundary="' + value + '"'


def _make_valid_boundary(boundary):
    def test(self):
        parsed = parse_content_type(_quote_boundary(boundary))
        self.assertEqual(parsed.boundary, boundary)
    return test


for index, boundary in enumerate(VALID_BOUNDARIES):
    add_generated_test(TestContentTypeMatrix, "test_valid_boundary_%02d" % index, _make_valid_boundary(boundary))


INVALID_BOUNDARIES = [
    "", "x" * 71, "a b", " a", "a ", "a;b", "a#b", "a$b", "a[b", "a]b",
    "a{b", "a}b", "a|b", "a~b",
]


def _make_invalid_boundary(boundary):
    def test(self):
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(_quote_boundary(boundary))
        self.assertEqual(caught.exception.code, "PYMIMECAGE_MULTIPART_BOUNDARY_INVALID")
    return test


for index, boundary in enumerate(INVALID_BOUNDARIES):
    add_generated_test(TestContentTypeMatrix, "test_invalid_boundary_%02d" % index, _make_invalid_boundary(boundary))


MISSING_BOUNDARY_TYPES = ["multipart/form-data", "multipart/mixed", "multipart/byteranges"]


def _make_missing_boundary(media_type):
    def test(self):
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type(media_type)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_MULTIPART_BOUNDARY_MISSING")
    return test


for index, media_type in enumerate(MISSING_BOUNDARY_TYPES):
    add_generated_test(TestContentTypeMatrix, "test_missing_boundary_%02d" % index, _make_missing_boundary(media_type))


ACTIVE_LIST = sorted(ACTIVE_MIME_TYPES)
EXECUTABLE_LIST = sorted(EXECUTABLE_MIME_TYPES)


def _make_active_audit(media_type):
    def test(self):
        value = media_type + "; boundary=abc" if media_type.startswith("multipart/") else media_type
        report = audit_content_type(value, policy="strict")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_ACTIVE_TYPE", {item.code for item in report.findings})
    return test


for index, media_type in enumerate(ACTIVE_LIST):
    add_generated_test(TestContentTypeMatrix, "test_active_type_%02d" % index, _make_active_audit(media_type))


def _make_executable_audit(media_type):
    def test(self):
        report = audit_content_type(media_type, policy="strict")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_EXECUTABLE_TYPE", {item.code for item in report.findings})
    return test


for index, media_type in enumerate(EXECUTABLE_LIST):
    add_generated_test(TestContentTypeMatrix, "test_executable_type_%02d" % index, _make_executable_audit(media_type))


FORMAT_CASES = [
    ("Text/Plain", "text/plain"),
    ("IMAGE/PNG", "image/png"),
    ("text/plain; charset=utf-8", "text/plain; charset=utf-8"),
    ("text/plain; X-A=b", "text/plain; x-a=b"),
    ('text/plain; x-a="a b"', 'text/plain; x-a="a b"'),
    ('text/plain; x-a="a;b"', 'text/plain; x-a="a;b"'),
    ('text/plain; x-a=""', 'text/plain; x-a=""'),
    ("application/pdf; filename=report.pdf", "application/pdf; filename=report.pdf"),
    ("text/plain; charset=utf-8; x-a=b", "text/plain; charset=utf-8; x-a=b"),
    ("application/vnd.api+json; x-y=z", "application/vnd.api+json; x-y=z"),
]


def _make_format_case(value, expected):
    def test(self):
        self.assertEqual(format_content_type(value), expected)
    return test


for index, (value, expected) in enumerate(FORMAT_CASES):
    add_generated_test(TestContentTypeMatrix, "test_format_%02d" % index, _make_format_case(value, expected))


if __name__ == "__main__":
    unittest.main()
