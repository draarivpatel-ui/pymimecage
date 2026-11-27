"""Regression tests for adversarial launch-review findings."""
from __future__ import annotations

import io
import unittest
import zipfile
import zlib

from pymimecage import (
    MimeCageError,
    audit_content_disposition,
    audit_content_type,
    audit_upload,
    create_policy,
    inspect_filename,
    parse_content_disposition,
    parse_content_type,
    sanitize_filename,
    sniff_bytes,
)
from pymimecage._frozen import deep_freeze

from helpers import GIF89, JPEG, PNG, pe_bytes


def zip_bytes(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries:
            archive.writestr(name, payload)
    return output.getvalue()


def png_chunk(chunk_type, payload):
    checksum = zlib.crc32(chunk_type + payload) & 0xFFFFFFFF
    return len(payload).to_bytes(4, "big") + chunk_type + payload + checksum.to_bytes(4, "big")


def png_with_chunks(chunks):
    ihdr = (8).to_bytes(4, "big") + (8).to_bytes(4, "big") + bytes((8, 6, 0, 0, 0))
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + b"".join(chunks) + png_chunk(b"IEND", b"")


def utf16le(text):
    return b"\xff\xfe" + text.encode("utf-16-le")


def utf16be(text):
    return b"\xfe\xff" + text.encode("utf-16-be")


def ftyp(box_size, brand, compatible=b"", trailing=b""):
    payload = brand + b"\x00\x00\x00\x00" + compatible
    return box_size.to_bytes(4, "big") + b"ftyp" + payload + trailing


class TestHeaderRegression(unittest.TestCase):
    def test_content_type_length_is_checked_before_hostile_text_scan(self):
        with self.assertRaises(MimeCageError) as caught:
            parse_content_type("text/plain\r" + "x" * 2000, max_length=128)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_CONTENT_TYPE_TOO_LONG")

    def test_disposition_length_is_checked_before_hostile_text_scan(self):
        with self.assertRaises(MimeCageError) as caught:
            parse_content_disposition("attachment\r" + "x" * 2000, max_length=128)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_DISPOSITION_TOO_LONG")

    def test_rfc5987_continuation_filenames_are_not_silently_ignored(self):
        with self.assertRaises(MimeCageError) as caught:
            parse_content_disposition("attachment; filename*0*=UTF-8''%2e%2e%2f; filename*1*=evil.exe")
        self.assertEqual(caught.exception.code, "PYMIMECAGE_DISPOSITION_PARAMETER_INVALID")

    def test_percent_encoded_traversal_is_flagged(self):
        info = inspect_filename("%2e%2e%2fsecret.txt")
        codes = {item.code for item in info.findings}
        self.assertIn("PYMIMECAGE_PATH_TRAVERSAL", codes)
        self.assertIn("PYMIMECAGE_FILENAME_PATH", codes)

    def test_double_percent_encoded_traversal_is_flagged(self):
        info = inspect_filename("%252e%252e%252fsecret.txt")
        codes = {item.code for item in info.findings}
        self.assertIn("PYMIMECAGE_PATH_TRAVERSAL", codes)
        self.assertIn("PYMIMECAGE_FILENAME_PATH", codes)

    def test_windows_drive_relative_and_ads_filenames_are_flagged(self):
        for filename in ("C:evil.exe", "evil.exe:hidden.dll"):
            info = inspect_filename(filename)
            self.assertIn("PYMIMECAGE_FILENAME_PATH", {item.code for item in info.findings}, filename)

    def test_single_dangerous_extension_is_reported(self):
        info = inspect_filename("payload.phtml")
        self.assertIn("PYMIMECAGE_FILENAME_DANGEROUS_EXTENSION", {item.code for item in info.findings})

    def test_sanitize_filename_neutralizes_percent_smuggling(self):
        safe = sanitize_filename("%2e%2e%2fsecret.txt")
        self.assertNotIn("%", safe.unicode)
        self.assertNotIn("%", safe.ascii)

    def test_inline_pdf_is_treated_as_active_download_content(self):
        policy = create_policy("download", {"allow_inline": True, "require_attachment": False})
        report = audit_content_disposition('inline; filename="report.pdf"', policy=policy, content_type="application/pdf")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_DISPOSITION_INLINE_ACTIVE", {item.code for item in report.findings})

    def test_active_container_and_xml_types_are_denied_without_allowlist(self):
        for media_type in (
            "application/rdf+xml",
            "text/xsl",
            "multipart/mixed; boundary=abc",
            "multipart/related; boundary=abc",
            "multipart/alternative; boundary=abc",
            "message/rfc822",
        ):
            report = audit_content_type(media_type, policy="download", nosniff=True)
            self.assertFalse(report.ok, media_type)
            self.assertIn("PYMIMECAGE_ACTIVE_TYPE", {item.code for item in report.findings}, media_type)


class TestSniffRegression(unittest.TestCase):
    def test_macho_fat_variants_are_not_java_or_unknown(self):
        for magic in (
            b"\xca\xfe\xba\xbe\x00\x00\x00\x02",
            b"\xbe\xba\xfe\xca\x02\x00\x00\x00",
            b"\xca\xfe\xba\xbf\x00\x00\x00\x02",
            b"\xbf\xba\xfe\xca\x02\x00\x00\x00",
        ):
            result = sniff_bytes(magic + b"\x00" * 32)
            self.assertEqual(result.type, "macho")
            self.assertEqual(result.family, "executable")

    def test_java_class_magic_still_wins_over_fat_macho_collision(self):
        result = sniff_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\x00" * 32)
        self.assertEqual(result.type, "java-class")

    def test_jsp_server_template_is_script_not_text(self):
        result = sniff_bytes(b"<% response.write(1); %>")
        self.assertEqual(result.type, "jsp")
        self.assertEqual(result.family, "script")

    def test_markup_comments_and_boms_do_not_hide_svg_or_html(self):
        cases = (
            (b"\xef\xbb\xbf \r\n<!--x--><svg xmlns='x'></svg>", "svg"),
            (b"\xef\xbb\xbf\t<!--x--><!DOCTYPE html><html>", "html"),
            (b"  <!--x--><script>alert(1)</script>", "html"),
            (b"<?xml version='1.0'?><!--x--><svg xmlns='x'/>", "svg"),
            (utf16le("  <!--x--><svg xmlns='x'></svg>"), "svg"),
            (utf16be("<!--x--><script>alert(1)</script>"), "html"),
            (utf16le("<?xml version='1.0'?><!--x--><svg xmlns='x'/>"), "svg"),
        )
        for data, expected in cases:
            result = sniff_bytes(data)
            self.assertEqual(result.type, expected, data[:40])
            self.assertEqual(result.family, "markup")

    def test_valid_zip_container_types_are_structurally_disambiguated(self):
        cases = (
            (zip_bytes([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<w/>")]), "docx"),
            (zip_bytes([("[Content_Types].xml", b"<Types/>"), ("xl/workbook.xml", b"<x/>")]), "xlsx"),
            (zip_bytes([("[Content_Types].xml", b"<Types/>"), ("ppt/presentation.xml", b"<p/>")]), "pptx"),
            (zip_bytes([("mimetype", b"application/vnd.oasis.opendocument.text"), ("content.xml", b"<d/>")]), "odt"),
            (zip_bytes([("mimetype", b"application/epub+zip"), ("META-INF/container.xml", b"<c/>")]), "epub"),
            (zip_bytes([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")]), "jar"),
            (zip_bytes([("AndroidManifest.xml", b"x"), ("classes.dex", b"x")]), "apk"),
        )
        for data, expected in cases:
            self.assertEqual(sniff_bytes(data).type, expected)

    def test_executable_zip_markers_beat_document_markers(self):
        data = zip_bytes([("word/document.xml", b"<w/>"), ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")])
        result = sniff_bytes(data)
        self.assertEqual(result.type, "jar")
        self.assertEqual(result.family, "executable")

    def test_malformed_zip_headers_do_not_crash(self):
        for data in (b"PK\x03\x04" + b"\xff" * 8, b"PK\x05\x06" + b"\xff" * 8, b"PK\x07\x08" + b"\x00" * 8):
            result = sniff_bytes(data)
            self.assertIn(result.type, ("zip", "unknown"))

    def test_riff_avi_is_distinguished_from_webp_and_wave(self):
        self.assertEqual(sniff_bytes(b"RIFF\x20\x00\x00\x00AVI " + b"\x00" * 24).type, "avi")
        self.assertEqual(sniff_bytes(b"RIFF\x20\x00\x00\x00WEBP" + b"\x00" * 24).type, "webp")
        self.assertEqual(sniff_bytes(b"RIFF\x20\x00\x00\x00WAVE" + b"\x00" * 24).type, "wav")

    def test_quicktime_brand_is_distinguished(self):
        self.assertEqual(sniff_bytes(ftyp(16, b"qt  ")).type, "mov")

    def test_ftyp_box_length_spoofs_are_rejected(self):
        for data in (
            ftyp(0, b"isom", b"isommp42"),
            ftyp(8, b"isom", b"isommp42"),
            ftyp(4096, b"isom", b"isommp42"),
            ftyp(16, b"zzzz", trailing=b"mp42"),
        ):
            self.assertEqual(sniff_bytes(data).type, "unknown")

    def test_middle_polyglot_is_detected_as_body(self):
        data = PNG + b"\x00" * 5000 + b"PK\x03\x04" + b"\x00" * 5000
        result = sniff_bytes(data)
        self.assertTrue(result.polyglot.detected)
        self.assertIn("zip", {item.type for item in result.polyglot.findings})
        self.assertIn("body", {item.region for item in result.polyglot.findings})

    def test_valid_embedded_pe_is_still_detected(self):
        result = sniff_bytes(PNG + b"\x00" * 20 + pe_bytes())
        self.assertIn("pe", {item.type for item in result.polyglot.findings})

    def test_png_ztxt_compressed_script_is_detected(self):
        compressed = zlib.compress(b"<script>alert(1)</script>")
        data = png_with_chunks([png_chunk(b"zTXt", b"Comment\x00\x00" + compressed)])
        result = sniff_bytes(data)
        self.assertIn("html-script", {item.type for item in result.polyglot.findings})

    def test_png_itxt_compressed_script_is_detected(self):
        compressed = zlib.compress(b"<script>alert(1)</script>")
        data = png_with_chunks([png_chunk(b"iTXt", b"Comment\x00\x01\x00en\x00Translated\x00" + compressed)])
        result = sniff_bytes(data)
        self.assertIn("html-script", {item.type for item in result.polyglot.findings})

    def test_pdf_javascript_names_are_detected(self):
        data = b"%PDF-1.7\n/Type /Action /S /JavaScript /JS (alert(1))\n"
        result = sniff_bytes(data)
        types = {item.type for item in result.polyglot.findings}
        self.assertIn("pdf-javascript", types)
        self.assertIn("pdf-js", types)

    def test_pdf_javascript_names_require_pdf_context(self):
        result = sniff_bytes(PNG + b"\x00" * 64 + b"/JS (not a pdf)")
        self.assertNotIn("pdf-js", {item.type for item in result.polyglot.findings})

    def test_compressed_html_inside_zip_is_detected(self):
        data = zip_bytes([("evil.html", b"<script>alert(1)</script>")])
        result = sniff_bytes(data)
        types = {item.type for item in result.polyglot.findings}
        self.assertIn("zip-active-entry", types)
        self.assertIn("html-script", types)

    def test_zip_bomb_metadata_does_not_crash_scanner(self):
        data = zip_bytes([("zeros.bin", b"\x00" * 1024 * 1024)])
        result = sniff_bytes(data)
        self.assertEqual(result.type, "zip")


class TestCrossCheckAndContainerRegression(unittest.TestCase):
    def test_image_jpg_alias_matches_jpeg_magic(self):
        policy = create_policy("strict", {"allowed_types": None, "deny_types": [], "block_active_content": False, "block_executables": False})
        report = audit_upload(JPEG, content_type="image/jpg", filename="x.jpg", policy=policy)
        self.assertNotIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_middle_polyglot_upload_fails_closed(self):
        data = GIF89 + b"\x00" * 5000 + b"PK\x03\x04" + b"\x00" * 5000
        report = audit_upload(data, content_type="image/gif", filename="x.gif")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_POLYGLOT", {item.code for item in report.findings})

    def test_shared_dag_freeze_is_memoized(self):
        shared = []
        value = [shared, shared]
        for _ in range(24):
            value = [value, value]
        frozen = deep_freeze(value)
        self.assertEqual(len(frozen), 2)

    def test_excessive_container_graph_is_bounded(self):
        value = [[] for _ in range(5000)]
        with self.assertRaises(MimeCageError) as caught:
            deep_freeze(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_CONTAINER_TOO_LARGE")

    def test_policy_nonstring_override_key_is_typed_error(self):
        with self.assertRaises(MimeCageError) as caught:
            create_policy("strict", {1: True})
        self.assertEqual(caught.exception.code, "PYMIMECAGE_INVALID_POLICY")


if __name__ == "__main__":
    unittest.main()
