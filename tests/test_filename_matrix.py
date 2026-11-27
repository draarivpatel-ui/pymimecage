"""Generated filename spoofing, traversal, and sanitization matrix tests."""
from __future__ import annotations

import unittest

from pymimecage import inspect_filename, sanitize_filename
from pymimecage.filename import WINDOWS_DEVICE_NAMES

from helpers import add_generated_test


class TestFilenameMatrix(unittest.TestCase):
    pass


SAFE_LURES = ["pdf", "png", "jpg", "jpeg", "gif", "webp", "bmp", "txt", "csv", "docx", "xlsx", "zip"]
DANGEROUS_FINALS = ["exe", "bat", "cmd", "msi", "ps1", "vbs", "sh", "php", "jar", "apk", "html", "svg"]


def _make_double_extension(inner, outer):
    def test(self):
        filename = "invoice." + inner + "." + outer
        info = inspect_filename(filename)
        findings = {item.code for item in info.findings}
        self.assertIn("PYMIMECAGE_DOUBLE_EXTENSION", findings)
        self.assertEqual(info.chain[-2:], (inner, outer))
    return test


case_number = 0
for inner in SAFE_LURES:
    for outer in DANGEROUS_FINALS:
        add_generated_test(TestFilenameMatrix, "test_double_ext_%03d_%s_%s" % (case_number, inner, outer), _make_double_extension(inner, outer))
        case_number += 1


BENIGN_CHAINS = [
    "archive.tar.gz", "backup.tar.bz2", "data.csv.txt", "notes.md.txt", "image.jpeg",
    "report.pdf", "archive.zip", "plain.txt", ".hidden", "no-extension",
]


def _make_benign_chain(filename):
    def test(self):
        info = inspect_filename(filename)
        self.assertNotIn("PYMIMECAGE_DOUBLE_EXTENSION", {item.code for item in info.findings})
    return test


for index, filename in enumerate(BENIGN_CHAINS):
    add_generated_test(TestFilenameMatrix, "test_benign_chain_%02d" % index, _make_benign_chain(filename))


DEVICE_NAMES = sorted(WINDOWS_DEVICE_NAMES)


def _make_device_name(name, with_extension):
    def test(self):
        filename = name + (".txt" if with_extension else "")
        info = inspect_filename(filename)
        self.assertIn("PYMIMECAGE_FILENAME_RESERVED_DEVICE", {item.code for item in info.findings})
        safe = sanitize_filename(filename)
        stem = safe.ascii.split(".", 1)[0].upper()
        self.assertNotIn(stem, WINDOWS_DEVICE_NAMES)
    return test


for index, name in enumerate(DEVICE_NAMES):
    for with_extension in (False, True):
        add_generated_test(
            TestFilenameMatrix,
            "test_device_%02d_%s_%s" % (index, name.lower(), "ext" if with_extension else "plain"),
            _make_device_name(name, with_extension),
        )


RTLO_NAMES = [
    "invoice\u202eexe.pdf",
    "photo\u202ejpg.exe",
    "report\u202esvg.png",
    "\u202einvoice.pdf.exe",
    "invoice.\u202epdf.exe",
    "invoice\u202dtest.pdf",
    "invoice\u202atest.pdf",
    "invoice\u2066test.pdf",
    "invoice\u200etest.pdf",
    "invoice\u200ftest.pdf",
]


def _make_bidi_filename(filename):
    def test(self):
        info = inspect_filename(filename)
        self.assertIn("PYMIMECAGE_FILENAME_BIDI", {item.code for item in info.findings})
        safe = sanitize_filename(filename)
        for char in safe.unicode:
            self.assertNotIn(ord(char), [0x200E, 0x200F] + list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)))
    return test


for index, filename in enumerate(RTLO_NAMES):
    add_generated_test(TestFilenameMatrix, "test_bidi_filename_%02d" % index, _make_bidi_filename(filename))


FORMAT_CONTROL_NAMES = [
    "soft\u00adhyphen.txt",
    "join\u200der.txt",
    "word\u200cjoiner.txt",
    "bom\ufeffname.txt",
    "object\u2060name.txt",
    "inhibit\u2061name.txt",
    "tag\U000e0001name.txt",
    "arabic\u061cmark.txt",
]


def _make_format_control_filename(filename):
    def test(self):
        info = inspect_filename(filename)
        self.assertIn("PYMIMECAGE_FILENAME_CONTROL", {item.code for item in info.findings})
    return test


for index, filename in enumerate(FORMAT_CONTROL_NAMES):
    add_generated_test(TestFilenameMatrix, "test_format_control_filename_%02d" % index, _make_format_control_filename(filename))


def _make_control_filename(codepoint):
    def test(self):
        filename = "safe" + chr(codepoint) + "name.txt"
        info = inspect_filename(filename)
        self.assertIn("PYMIMECAGE_FILENAME_CONTROL", {item.code for item in info.findings})
    return test


for index, codepoint in enumerate([0, 1, 7, 8, 9, 10, 13, 27, 31, 127, 128, 133, 159]):
    add_generated_test(TestFilenameMatrix, "test_control_filename_%02d_%03d" % (index, codepoint), _make_control_filename(codepoint))


TRAILING_NAMES = [
    "safe.txt.", "safe.txt ", "safe.txt..", "safe.txt  ", "safe .txt", "safe. .txt",
    "safe . exe", "safe.", "safe ", "...txt ", "name .pdf", "name. .png", "report .docx",
]


def _make_trailing_filename(filename):
    def test(self):
        info = inspect_filename(filename)
        self.assertIn("PYMIMECAGE_FILENAME_TRAILING", {item.code for item in info.findings})
    return test


for index, filename in enumerate(TRAILING_NAMES):
    add_generated_test(TestFilenameMatrix, "test_trailing_filename_%02d" % index, _make_trailing_filename(filename))


TRAVERSAL_NAMES = [
    "../secret.txt", "..\\secret.txt", "folder/../secret.txt", "folder\\..\\secret.txt",
    "....//secret.txt", "..../secret.txt", "/absolute/path.txt", "C:\\temp\\x.txt",
    "folder/subdir/x.txt", "..x..txt", "....txt", "..\\..\\win.ini",
]


def _make_traversal_filename(filename):
    def test(self):
        info = inspect_filename(filename)
        codes = {item.code for item in info.findings}
        self.assertTrue("PYMIMECAGE_PATH_TRAVERSAL" in codes or "PYMIMECAGE_FILENAME_PATH" in codes, filename)
    return test


for index, filename in enumerate(TRAVERSAL_NAMES):
    add_generated_test(TestFilenameMatrix, "test_traversal_filename_%02d" % index, _make_traversal_filename(filename))


SANITIZE_CASES = [
    "../../etc/passwd",
    "..\\..\\windows\\system32\\x.dll",
    "normal.txt",
    "CON.txt",
    "aux",
    "file\u202eexe.pdf",
    "quote\"name.txt",
    "back\\slash.txt",
    "semi;colon.txt",
    "space name.txt",
    "résumé.txt",
    "x" * 200 + ".txt",
    "...hidden...",
    "   spaced   ",
    "<tag>.txt",
    "pipe|name.txt",
    "question?.txt",
    "star*.txt",
    "colon:name.txt",
    "unicode-文件.txt",
]


def _make_sanitize_case(filename):
    def test(self):
        safe = sanitize_filename(filename)
        self.assertNotIn("..", safe.unicode)
        self.assertNotIn("/", safe.unicode)
        self.assertNotIn("\\", safe.unicode)
        self.assertNotIn('"', safe.unicode)
        self.assertNotIn("\u202e", safe.unicode)
        self.assertLessEqual(len(safe.unicode.encode("utf-8")), 120)
        self.assertTrue(safe.ascii)
        self.assertTrue(all(ord(char) < 128 for char in safe.ascii))
        self.assertNotIn("..", safe.ascii)
    return test


for index, filename in enumerate(SANITIZE_CASES):
    add_generated_test(TestFilenameMatrix, "test_sanitize_%02d" % index, _make_sanitize_case(filename))


class TestFilenameLength(unittest.TestCase):
    def test_utf8_length_cap_is_enforced(self):
        filename = "é" * 61 + ".txt"
        info = inspect_filename(filename, max_bytes=120)
        self.assertIn("PYMIMECAGE_FILENAME_TOO_LONG", {item.code for item in info.findings})

    def test_exact_length_is_accepted(self):
        filename = "a" * 115 + ".txt"
        info = inspect_filename(filename, max_bytes=119)
        self.assertNotIn("PYMIMECAGE_FILENAME_TOO_LONG", {item.code for item in info.findings})

    def test_unicode_truncation_never_splits_utf8(self):
        safe = sanitize_filename("é" * 100 + ".txt", max_bytes=32)
        safe.unicode.encode("utf-8")
        self.assertLessEqual(len(safe.unicode.encode("utf-8")), 32)


if __name__ == "__main__":
    unittest.main()
