"""Generated RFC 6266 and RFC 5987 Content-Disposition matrix tests."""
from __future__ import annotations

import unittest

from pymimecage import (
    DOWNLOAD_POLICY,
    MimeCageError,
    audit_content_disposition,
    build_content_disposition,
    decode_rfc5987_value,
    encode_rfc5987_value,
    parse_content_disposition,
)

from helpers import add_generated_test


class TestDispositionMatrix(unittest.TestCase):
    pass


RFC5987_VALID_VALUES = [
    "a.txt", "report.pdf", "hello-world.txt", "résumé.txt", "文件.txt", "a b.txt",
    "a/b.txt", "a;b.txt", "a%b.txt", "a+b.txt", "a#b.txt", "a$b.txt", "a&b.txt",
    "quote\"name.txt", "back\\slash.txt", "emoji-😀.txt", "underline_name.txt",
    "tilde~name.txt", "caret^name.txt", "pipe|name.txt",
]


def _make_rfc5987_valid(value):
    def test(self):
        encoded = encode_rfc5987_value(value)
        decoded = decode_rfc5987_value("UTF-8''" + encoded)
        self.assertEqual(decoded.value, value)
        self.assertEqual(decoded.charset, "utf-8")
        self.assertEqual(decoded.language, "")
    return test


for index, value in enumerate(RFC5987_VALID_VALUES):
    add_generated_test(TestDispositionMatrix, "test_rfc5987_valid_%02d" % index, _make_rfc5987_valid(value))


RFC5987_LANGUAGE_TAGS = ["en", "en-US", "fr-CA", "zh-Hant", "en-GB-oed"]


def _make_rfc5987_language(language):
    def test(self):
        decoded = decode_rfc5987_value("UTF-8'" + language + "'report.txt")
        self.assertEqual(decoded.language, language)
        self.assertEqual(decoded.value, "report.txt")
    return test


for index, language in enumerate(RFC5987_LANGUAGE_TAGS):
    add_generated_test(TestDispositionMatrix, "test_rfc5987_language_%02d" % index, _make_rfc5987_language(language))


RFC5987_INVALID_VALUES = [
    "plain", "UTF-8'report.txt", "UTF-8'en'report.txt'extra",
    "UTF-16''report.txt", "iso-8859-1''report.txt", "UTF-8'not_a_lang'report.txt",
    "UTF-8'x-veryverylong'report.txt", "UTF-8''%", "UTF-8''%1", "UTF-8''%zz",
    "UTF-8''%xff", "UTF-8''%c0%af", "UTF-8''report file.txt", "UTF-8''report/file.txt",
    "UTF-8''report;file.txt", "UTF-8''report\"file.txt", "UTF-8''report%0afile.txt",
    "UTF-8''report%00file.txt", "UTF-8''report%e2%80%aefile.txt", "UTF-8''report%ef%bb%bffile.txt",
    "UTF-8''spaces%20are ok.txt", "UTF-8''bad%2g.txt",
]


def _make_rfc5987_invalid(value):
    def test(self):
        with self.assertRaises(MimeCageError) as caught:
            decode_rfc5987_value(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_RFC5987_INVALID", value)
    return test


for index, value in enumerate(RFC5987_INVALID_VALUES):
    add_generated_test(TestDispositionMatrix, "test_rfc5987_invalid_%02d" % index, _make_rfc5987_invalid(value))


VALID_DISPOSITIONS = [
    "attachment",
    "inline",
    "attachment; filename=report.pdf",
    'attachment; filename="report.pdf"',
    'attachment; filename="report file.pdf"',
    "attachment; filename*=UTF-8''report.pdf",
    "attachment; filename=report.pdf; filename*=UTF-8''report.pdf",
    "attachment; x-custom=value; filename=report.pdf",
    "Content-Disposition: attachment; filename=report.pdf",
    "content-disposition: attachment; filename=report.pdf",
    "attachment ; filename=report.pdf",
    "attachment;  filename=report.pdf",
    'attachment; filename="a\\"b.pdf"',
    "x-extension; filename=report.pdf",
]


def _make_valid_disposition(value):
    def test(self):
        parsed = parse_content_disposition(value)
        self.assertTrue(parsed.type)
        reparsed = parse_content_disposition(value)
        self.assertEqual(dict(parsed.parameters.items()), dict(reparsed.parameters.items()))
    return test


for index, value in enumerate(VALID_DISPOSITIONS):
    add_generated_test(TestDispositionMatrix, "test_valid_disposition_%02d" % index, _make_valid_disposition(value))


DISPOSITION_STRUCTURAL_ERRORS = [
    "", "attachment; filename", "attachment; filename=", "attachment; filename =x.txt",
    "attachment; filename= x.txt", 'attachment; filename="x.txt', 'attachment; filename="x\\',
    "attachment; filename=x.txt; filename=y.txt", "attachment; FILENAME=x.txt; filename=y.txt",
    "attachment; x", "attachment; x=", "attachment;; filename=x.txt", "attachment junk",
    "; attachment", "attachment; =x", "attachment; x=a; x=b", "attachment; filename*=UTF-8''x.txt; filename*=UTF-8''y.txt",
]


def _make_disposition_error(value):
    def test(self):
        with self.assertRaises(MimeCageError):
            parse_content_disposition(value)
    return test


for index, value in enumerate(DISPOSITION_STRUCTURAL_ERRORS):
    add_generated_test(TestDispositionMatrix, "test_disposition_structure_%02d" % index, _make_disposition_error(value))


def _make_disposition_injection(codepoint):
    def test(self):
        value = 'attachment; filename="safe' + chr(codepoint) + 'evil.txt"'
        with self.assertRaises(MimeCageError) as caught:
            parse_content_disposition(value)
        if codepoint in (0, 10, 13):
            expected = "PYMIMECAGE_DISPOSITION_INJECTION"
        elif codepoint >= 0x200E:
            expected = "PYMIMECAGE_DISPOSITION_BIDI"
        else:
            expected = "PYMIMECAGE_DISPOSITION_CONTROL"
        self.assertEqual(caught.exception.code, expected)
    return test


INJECTION_CODEPOINTS = [0, 1, 7, 8, 9, 10, 13, 27, 31, 127, 128, 133, 159, 0x202E, 0x202A, 0x2066]
for index, codepoint in enumerate(INJECTION_CODEPOINTS):
    add_generated_test(TestDispositionMatrix, "test_disposition_injection_%02d_%04x" % (index, codepoint), _make_disposition_injection(codepoint))


DIVERGENCE_CASES = [
    ("txt", "html"), ("txt", "exe"), ("pdf", "html"), ("pdf", "exe"), ("png", "svg"),
    ("jpg", "js"), ("csv", "xhtml"), ("zip", "apk"), ("docx", "jar"), ("txt", ""),
    ("", "html"), ("pdf", "PDF"),
]


def _star_name(extension):
    return "evil" + ("." + extension if extension else "") if extension else "evil"


def _make_divergence(legacy_ext, modern_ext):
    def test(self):
        legacy = "safe" + ("." + legacy_ext if legacy_ext else "")
        modern = _star_name(modern_ext)
        header = 'attachment; filename="' + legacy + '"; filename*=UTF-8\'\'' + encode_rfc5987_value(modern)
        report = audit_content_disposition(header)
        codes = {item.code for item in report.findings}
        if legacy_ext.lower() == modern_ext.lower():
            self.assertNotIn("PYMIMECAGE_DISPOSITION_FILENAME_DIVERGENCE", codes)
        else:
            self.assertIn("PYMIMECAGE_DISPOSITION_FILENAME_DIVERGENCE", codes)
    return test


for index, (legacy_ext, modern_ext) in enumerate(DIVERGENCE_CASES):
    add_generated_test(TestDispositionMatrix, "test_divergence_%02d" % index, _make_divergence(legacy_ext, modern_ext))


INLINE_ACTIVE_CASES = [
    ("text/html", "safe.txt"), ("image/svg+xml", "safe.txt"), ("text/javascript", "safe.txt"),
    ("application/xml", "safe.txt"), ("application/xhtml+xml", "safe.txt"), (None, "evil.html"),
    (None, "evil.svg"), (None, "evil.exe"), (None, "evil.js"), ("application/pdf", "evil.html"),
]


def _make_inline_active(content_type, filename):
    def test(self):
        policy = DOWNLOAD_POLICY.replace(allow_inline=True, require_attachment=False)
        header = 'inline; filename="' + filename + '"'
        report = audit_content_disposition(header, policy=policy, content_type=content_type)
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_DISPOSITION_INLINE_ACTIVE", {item.code for item in report.findings})
    return test


for index, (content_type, filename) in enumerate(INLINE_ACTIVE_CASES):
    add_generated_test(TestDispositionMatrix, "test_inline_active_%02d" % index, _make_inline_active(content_type, filename))


INLINE_SAFE_CASES = [
    ("application/pdf", "report.pdf"),
    ("text/plain", "notes.txt"),
    ("image/png", "image.png"),
]


def _make_inline_safe(content_type, filename):
    def test(self):
        policy = DOWNLOAD_POLICY.replace(allow_inline=True, require_attachment=False)
        header = 'inline; filename="' + filename + '"'
        report = audit_content_disposition(header, policy=policy, content_type=content_type)
        self.assertTrue(report.ok, [item.to_dict() for item in report.findings])
    return test


for index, (content_type, filename) in enumerate(INLINE_SAFE_CASES):
    add_generated_test(TestDispositionMatrix, "test_inline_safe_%02d" % index, _make_inline_safe(content_type, filename))


HOSTILE_DISPOSITION_FILENAMES = [
    "../x.txt", "..\\x.txt", "folder/x.txt", "folder\\x.txt", "CON.txt", "x.pdf.exe",
    "x\u202eexe.pdf", "x.txt ", "x.txt.", "x\u200dy.txt",
]


def _make_hostile_disposition_filename(filename):
    def test(self):
        header = 'attachment; filename="' + filename.replace("\\", "\\\\").replace('"', '\\"') + '"'
        report = audit_content_disposition(header)
        self.assertFalse(report.ok)
        if all(ord(char) < 128 for char in filename):
            self.assertTrue(any(item.code.startswith("PYMIMECAGE_FILENAME") or item.code == "PYMIMECAGE_PATH_TRAVERSAL" or item.code == "PYMIMECAGE_DOUBLE_EXTENSION" for item in report.findings), filename)
    return test


for index, filename in enumerate(HOSTILE_DISPOSITION_FILENAMES):
    add_generated_test(TestDispositionMatrix, "test_hostile_disposition_filename_%02d" % index, _make_hostile_disposition_filename(filename))


BUILD_CASES = [
    "report.pdf", "../../report.pdf", "..\\..\\report.pdf", "CON.txt", "résumé.txt",
    "文件.txt", "x.pdf.exe", "quote\"x.txt", "back\\x.txt", "x\u202eexe.pdf",
    "x" * 200 + ".txt", "hello world.txt", "<tag>.txt", "semi;colon.txt", "emoji-😀.txt",
]


def _make_build_case(filename):
    def test(self):
        header = build_content_disposition(filename)
        self.assertNotIn("\r", header)
        self.assertNotIn("\n", header)
        self.assertNotIn("\x00", header)
        self.assertNotIn("\u202e", header)
        parsed = parse_content_disposition(header)
        self.assertEqual(parsed.type, "attachment")
        self.assertIsNotNone(parsed.filename)
        self.assertIsNotNone(parsed.filename_star)
        self.assertTrue(header.startswith('attachment; filename="'))
    return test


for index, filename in enumerate(BUILD_CASES):
    add_generated_test(TestDispositionMatrix, "test_build_%02d" % index, _make_build_case(filename))


class TestDispositionPolicy(unittest.TestCase):
    def test_download_requires_attachment(self):
        report = audit_content_disposition('inline; filename="report.pdf"', content_type="application/pdf")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_DISPOSITION_ATTACHMENT_REQUIRED", {item.code for item in report.findings})

    def test_attachment_passes_download_policy(self):
        report = audit_content_disposition('attachment; filename="report.pdf"', content_type="application/pdf")
        self.assertTrue(report.ok)

    def test_builder_inline_round_trip(self):
        header = build_content_disposition("image.png", "inline")
        parsed = parse_content_disposition(header)
        self.assertEqual(parsed.type, "inline")

    def test_builder_rejects_extension_type(self):
        with self.assertRaises(MimeCageError):
            build_content_disposition("x.txt", "x-extension")


if __name__ == "__main__":
    unittest.main()
