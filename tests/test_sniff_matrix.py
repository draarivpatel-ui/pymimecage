"""Generated deterministic magic-byte and polyglot matrix tests."""
from __future__ import annotations

import unittest

from pymimecage import audit_upload, sniff_bytes

from helpers import GIF87, GIF89, HTML, JPEG, PDF, PHP, PNG, SVG, TEXT, XML, ZIP, add_generated_test, ftyp_bytes, pe_bytes, tar_bytes, utf16be_text, utf16le_text, wav_bytes, webp_bytes, zip_like

SNIFF_CASES = [
    ("png", PNG, "png", "image/png", "image"),
    ("jpeg", JPEG, "jpeg", "image/jpeg", "image"),
    ("gif87a", GIF87, "gif", "image/gif", "image"),
    ("gif89a", GIF89, "gif", "image/gif", "image"),
    ("webp", webp_bytes(), "webp", "image/webp", "image"),
    ("avif", ftyp_bytes(b"avif"), "avif", "image/avif", "image"),
    ("heif_heic", ftyp_bytes(b"heic"), "heif", "image/heif", "image"),
    ("heif_mif1", ftyp_bytes(b"mif1"), "heif", "image/heif", "image"),
    ("bmp", b"BM" + b"\x00" * 40, "bmp", "image/bmp", "image"),
    ("ico", b"\x00\x00\x01\x00" + b"\x00" * 20, "ico", "image/x-icon", "image"),
    ("tiff_le", b"II*\x00" + b"\x00" * 20, "tiff", "image/tiff", "image"),
    ("tiff_be", b"MM\x00*" + b"\x00" * 20, "tiff", "image/tiff", "image"),
    ("pdf", PDF, "pdf", "application/pdf", "document"),
    ("zip", ZIP, "zip", "application/zip", "archive"),
    ("zip_empty", b"PK\x05\x06" + b"\x00" * 18, "zip", "application/zip", "archive"),
    ("zip_spanned", b"PK\x07\x08" + b"\x00" * 18, "zip", "application/zip", "archive"),
    ("docx", zip_like(b"word/document.xml"), "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "document"),
    ("xlsx", zip_like(b"xl/workbook.xml"), "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "document"),
    ("pptx", zip_like(b"ppt/presentation.xml"), "pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "document"),
    ("jar", zip_like(b"META-INF/MANIFEST.MF"), "jar", "application/java-archive", "executable"),
    ("apk", zip_like(b"AndroidManifest.xml"), "apk", "application/vnd.android.package-archive", "executable"),
    ("apk_classes", zip_like(b"classes.dex"), "apk", "application/vnd.android.package-archive", "executable"),
    ("gzip", b"\x1f\x8b\x08\x00" + b"\x00" * 20, "gzip", "application/gzip", "archive"),
    ("bzip2", b"BZh9" + b"\x00" * 20, "bzip2", "application/x-bzip2", "archive"),
    ("xz", b"\xfd7zXZ\x00" + b"\x00" * 20, "xz", "application/x-xz", "archive"),
    ("zstd", b"\x28\xb5\x2f\xfd" + b"\x00" * 20, "zstd", "application/zstd", "archive"),
    ("7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 20, "7z", "application/x-7z-compressed", "archive"),
    ("tar", tar_bytes(), "tar", "application/x-tar", "archive"),
    ("rar4", b"Rar!\x1a\x07\x00" + b"\x00" * 20, "rar", "application/vnd.rar", "archive"),
    ("rar5", b"Rar!\x1a\x07\x01\x00" + b"\x00" * 20, "rar", "application/vnd.rar", "archive"),
    ("mp3_id3", b"ID3\x04\x00\x00" + b"\x00" * 20, "mp3", "audio/mpeg", "media"),
    ("mp3_frame", b"\xff\xfb\x90\x64" + b"\x00" * 20, "mp3", "audio/mpeg", "media"),
    ("mp4_isom", ftyp_bytes(b"isom"), "mp4", "video/mp4", "media"),
    ("mp4_mp42", ftyp_bytes(b"mp42"), "mp4", "video/mp4", "media"),
    ("webm", b"\x1a\x45\xdf\xa3" + b"\x00" * 8 + b"webm" + b"\x00" * 12, "webm", "video/webm", "media"),
    ("matroska", b"\x1a\x45\xdf\xa3" + b"\x00" * 8 + b"matroska" + b"\x00" * 12, "matroska", "video/x-matroska", "media"),
    ("ogg", b"OggS\x00\x02" + b"\x00" * 24, "ogg", "application/ogg", "media"),
    ("wav", wav_bytes(), "wav", "audio/wav", "media"),
    ("flac", b"fLaC" + b"\x00" * 24, "flac", "audio/flac", "media"),
    ("wasm", b"\x00asm\x01\x00\x00\x00", "wasm", "application/wasm", "executable"),
    ("elf", b"\x7fELF\x02\x01\x01" + b"\x00" * 24, "elf", "application/x-elf", "executable"),
    ("macho32be", b"\xfe\xed\xfa\xce" + b"\x00" * 24, "macho", "application/x-mach-binary", "executable"),
    ("macho64be", b"\xfe\xed\xfa\xcf" + b"\x00" * 24, "macho", "application/x-mach-binary", "executable"),
    ("macho32le", b"\xce\xfa\xed\xfe" + b"\x00" * 24, "macho", "application/x-mach-binary", "executable"),
    ("macho64le", b"\xcf\xfa\xed\xfe" + b"\x00" * 24, "macho", "application/x-mach-binary", "executable"),
    ("pe", pe_bytes(), "pe", "application/x-msdos-program", "executable"),
    ("java_class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 16, "java-class", "application/x-java-class", "executable"),
    ("sqlite", b"SQLite format 3\x00" + b"\x00" * 32, "sqlite", "application/vnd.sqlite3", "data"),
    ("text_utf8", TEXT, "text", "text/plain", "text"),
    ("text_utf8_bom", b"\xef\xbb\xbf" + TEXT, "text", "text/plain", "text"),
    ("text_utf16le", utf16le_text(), "text", "text/plain", "text"),
    ("text_utf16be", utf16be_text(), "text", "text/plain", "text"),
    ("html_doctype", HTML, "html", "text/html", "markup"),
    ("html_tag", b"<html><body>x</body></html>", "html", "text/html", "markup"),
    ("html_script", b"<script>alert(1)</script>", "html", "text/html", "markup"),
    ("html_iframe", b"<iframe src=\"x\"></iframe>", "html", "text/html", "markup"),
    ("svg", SVG, "svg", "image/svg+xml", "markup"),
    ("xml_svg", b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>", "svg", "image/svg+xml", "markup"),
    ("xml", XML, "xml", "application/xml", "markup"),
    ("php", PHP, "php", "application/x-php", "script"),
    ("shebang", b"#!/bin/sh\necho x\n", "shebang", "text/x-shellscript", "script"),
]


class TestSniffMatrix(unittest.TestCase):
    pass


def _make_sniff_case(name, data, expected_type, expected_mime, expected_family):
    def test(self):
        result = sniff_bytes(data)
        self.assertTrue(result.recognized)
        self.assertEqual(result.type, expected_type)
        self.assertEqual(result.mime, expected_mime)
        self.assertEqual(result.family, expected_family)
        self.assertEqual(result.size, len(data))
        self.assertEqual(result.matches[0].type, expected_type)
        self.assertFalse(result.polyglot.detected, name)
    return test


for index, (name, data, expected_type, expected_mime, expected_family) in enumerate(SNIFF_CASES):
    add_generated_test(TestSniffMatrix, "test_magic_%02d_%s" % (index, name), _make_sniff_case(name, data, expected_type, expected_mime, expected_family))


CORRUPT_CASES = [
    ("png_bad_magic", b"\x89PNG\r\n\x1aX" + b"\x00" * 32),
    ("jpeg_bad_third", b"\xff\xd8\x00" + b"\x00" * 32),
    ("gif_bad_version", b"GIF88a" + b"\x00" * 32),
    ("webp_bad_subtype", b"RIFF\x20\x00\x00\x00WEBQ" + b"\x00" * 24),
    ("wav_bad_subtype", b"RIFF\x20\x00\x00\x00WAVQ" + b"\x00" * 24),
    ("pdf_bad_prefix", b"%PDE-1.7\n"),
    ("zip_bad", b"PK\x03\x05" + b"\x00" * 32),
    ("gzip_bad", b"\x1f\x8c\x08" + b"\x00" * 20),
    ("bzip_bad_digit", b"BZh0" + b"\x00" * 20),
    ("xz_bad", b"\xfd7xXZ\x00" + b"\x00" * 20),
    ("zstd_bad", b"\x28\xb5\x2f\xfe" + b"\x00" * 20),
    ("7z_bad", b"7z\xbc\xaf\x27\x1d" + b"\x00" * 20),
    ("tar_bad", tar_bytes()[:257] + b"ustaq" + tar_bytes()[262:]),
    ("rar_bad", b"Rar!\x1a\x08\x00" + b"\x00" * 20),
    ("wasm_bad", b"\x00asn\x01\x00\x00\x00"),
    ("elf_bad", b"\x7fEMF" + b"\x00" * 20),
    ("sqlite_bad_nul", b"SQLite format 3X" + b"\x00" * 32),
    ("utf16le_odd", b"\xff\xfe" + b"a\x00b"),
]


def _make_corrupt_case(name, data):
    def test(self):
        result = sniff_bytes(data)
        self.assertNotEqual(result.type, name.split("_bad")[0], name)
        if result.type in ("unknown", "empty"):
            self.assertFalse(result.recognized)
    return test


for index, (name, data) in enumerate(CORRUPT_CASES):
    add_generated_test(TestSniffMatrix, "test_corrupt_%02d_%s" % (index, name), _make_corrupt_case(name, data))


POLYGLOT_BASES = [
    ("png", PNG, "image/png", "x.png"),
    ("jpeg", JPEG, "image/jpeg", "x.jpg"),
    ("gif", GIF89, "image/gif", "x.gif"),
    ("pdf", PDF, "application/pdf", "x.pdf"),
    ("zip", ZIP, "application/zip", "x.zip"),
    ("gzip", b"\x1f\x8b\x08\x00" + b"\x00" * 20, "application/gzip", "x.gz"),
    ("bzip2", b"BZh9" + b"\x00" * 20, "application/x-bzip2", "x.bz2"),
    ("xz", b"\xfd7zXZ\x00" + b"\x00" * 20, "application/x-xz", "x.xz"),
    ("zstd", b"\x28\xb5\x2f\xfd" + b"\x00" * 20, "application/zstd", "x.zst"),
    ("7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 20, "application/x-7z-compressed", "x.7z"),
    ("tar", tar_bytes(), "application/x-tar", "x.tar"),
    ("rar", b"Rar!\x1a\x07\x00" + b"\x00" * 20, "application/vnd.rar", "x.rar"),
    ("mp3", b"ID3\x04\x00\x00" + b"\x00" * 20, "audio/mpeg", "x.mp3"),
    ("mp4", ftyp_bytes(b"isom"), "video/mp4", "x.mp4"),
    ("webm", b"\x1a\x45\xdf\xa3" + b"\x00" * 8 + b"webm" + b"\x00" * 12, "video/webm", "x.webm"),
    ("ogg", b"OggS\x00\x02" + b"\x00" * 24, "application/ogg", "x.ogg"),
    ("wav", wav_bytes(), "audio/wav", "x.wav"),
    ("flac", b"fLaC" + b"\x00" * 24, "audio/flac", "x.flac"),
    ("sqlite", b"SQLite format 3\x00" + b"\x00" * 32, "application/vnd.sqlite3", "x.sqlite"),
]

POLYGLOT_PAYLOADS = [
    ("script", b"<script>alert(1)</script>", "html-script"),
    ("html", b"<html><body>x</body></html>", "html-tag"),
    ("svg", b"<svg onload=\"alert(1)\"></svg>", "svg"),
    ("php", b"<?php system($_GET['x']); ?>", "php"),
]


def _make_polyglot_case(base_name, base, payload_name, payload, expected_type):
    def test(self):
        data = base + b"\x00" * 8 + payload
        result = sniff_bytes(data)
        self.assertTrue(result.polyglot.detected, base_name + "+" + payload_name)
        found = {item.type for item in result.polyglot.findings}
        self.assertIn(expected_type, found)
    return test


for base_index, (base_name, base, claimed, filename) in enumerate(POLYGLOT_BASES):
    for payload_index, (payload_name, payload, expected_type) in enumerate(POLYGLOT_PAYLOADS):
        method_name = "test_polyglot_%02d_%s_%s" % (base_index * 10 + payload_index, base_name, payload_name)
        add_generated_test(TestSniffMatrix, method_name, _make_polyglot_case(base_name, base, payload_name, payload, expected_type))


SPECIFIC_POLYGLOTS = [
    ("gifar_gif_zip", GIF89 + b"\x00" * 32 + b"PK\x03\x04" + b"zip", "zip"),
    ("png_zip", PNG + b"\x00" * 8 + b"PK\x03\x04" + b"zip", "zip"),
    ("jpeg_zip", JPEG + b"\x00" * 8 + b"PK\x03\x04" + b"zip", "zip"),
    ("pdf_zip", PDF + b"\x00" * 8 + b"PK\x03\x04" + b"zip", "zip"),
    ("zip_pdf", ZIP + b"\x00" * 8 + b"%PDF-1.7\n", "pdf"),
    ("html_pdf", HTML + b"\x00" * 8 + b"%PDF-1.7\n", "pdf"),
    ("png_elf", PNG + b"\x00" * 8 + b"\x7fELF" + b"\x00" * 16, "elf"),
    ("jpeg_wasm", JPEG + b"\x00" * 8 + b"\x00asm\x01\x00\x00\x00", "wasm"),
    ("gif_java", GIF89 + b"\x00" * 8 + b"\xca\xfe\xba\xbe" + b"\x00" * 16, "java-class"),
    ("pdf_macho", PDF + b"\x00" * 8 + b"\xcf\xfa\xed\xfe" + b"\x00" * 16, "macho64le"),
    ("png_pe", PNG + b"\x00" * 8 + pe_bytes(), "pe"),
    ("gif_png", GIF89 + b"\x00" * 8 + PNG, "png"),
    ("png_gif", PNG + b"\x00" * 8 + GIF89, "gif"),
]


def _make_specific_polyglot(name, data, expected_type):
    def test(self):
        result = sniff_bytes(data)
        self.assertTrue(result.polyglot.detected, name)
        self.assertIn(expected_type, {item.type for item in result.polyglot.findings})
    return test


for index, (name, data, expected_type) in enumerate(SPECIFIC_POLYGLOTS):
    add_generated_test(TestSniffMatrix, "test_specific_polyglot_%02d_%s" % (index, name), _make_specific_polyglot(name, data, expected_type))


class TestPolyglotWindows(unittest.TestCase):
    def test_trailer_signature_is_detected_after_two_window_gap(self):
        data = PNG + (b"\x00" * 9000) + b"PK\x03\x04" + b"zip"
        result = sniff_bytes(data)
        self.assertTrue(result.polyglot.detected)
        self.assertIn("zip", {item.type for item in result.polyglot.findings})
        self.assertEqual(result.polyglot.findings[0].region, "trailer")

    def test_middle_signature_outside_legacy_windows_is_reported_as_body(self):
        window = 256
        data = PNG + (b"\x00" * 1000) + b"PK\x03\x04" + (b"\x00" * 1000)
        result = sniff_bytes(data, polyglot_window_bytes=window)
        self.assertTrue(result.polyglot.detected)
        self.assertIn("zip", {item.type for item in result.polyglot.findings})
        self.assertIn("body", {item.region for item in result.polyglot.findings})

    def test_polyglot_upload_audit_reports_offsets(self):
        data = GIF89 + b"\x00" * 16 + b"PK\x03\x04" + b"zip"
        report = audit_upload(data, content_type="image/gif", filename="x.gif")
        findings = [item for item in report.findings if item.code == "PYMIMECAGE_POLYGLOT"]
        self.assertEqual(len(findings), 1)
        self.assertIsInstance(findings[0].offset, int)
        self.assertGreater(findings[0].offset, 0)

    def test_empty_input_is_not_recognized(self):
        result = sniff_bytes(b"")
        self.assertFalse(result.recognized)
        self.assertEqual(result.type, "empty")
        self.assertEqual(result.size, 0)


if __name__ == "__main__":
    unittest.main()
