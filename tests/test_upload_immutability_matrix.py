"""Upload policy, memoryview bounds, spoofing, and immutability tests."""
from __future__ import annotations

import array
import unittest

from pymimecage import Finding, MimePolicy, STRICT_POLICY, MimeCageError, audit_upload, is_safe_upload, sniff_bytes
from pymimecage._frozen import FrozenMap, deep_freeze

from helpers import GIF89, HTML, JPEG, PDF, PHP, PNG, SVG, TEXT, ZIP, pe_bytes, zip_like


class TestUploadMatrix(unittest.TestCase):
    def test_png_claimed_as_jpeg_fails(self):
        report = audit_upload(PNG, content_type="image/jpeg", filename="x.jpg")
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_jpeg_claimed_as_png_fails(self):
        report = audit_upload(JPEG, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_gif_claimed_as_png_fails(self):
        report = audit_upload(GIF89, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_pdf_claimed_as_png_fails(self):
        report = audit_upload(PDF, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_zip_claimed_as_png_fails(self):
        report = audit_upload(ZIP, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_html_claimed_as_jpeg_fails(self):
        report = audit_upload(HTML, content_type="image/jpeg", filename="x.jpg")
        codes = {item.code for item in report.findings}
        self.assertIn("PYMIMECAGE_ACTIVE_TYPE", codes)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", codes)

    def test_svg_claimed_as_png_fails(self):
        report = audit_upload(SVG, content_type="image/png", filename="x.png")
        codes = {item.code for item in report.findings}
        self.assertIn("PYMIMECAGE_ACTIVE_TYPE", codes)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", codes)

    def test_elf_claimed_as_png_fails(self):
        report = audit_upload(b"\x7fELF" + b"\x00" * 32, content_type="image/png", filename="x.png")
        codes = {item.code for item in report.findings}
        self.assertIn("PYMIMECAGE_EXECUTABLE_TYPE", codes)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", codes)

    def test_pe_claimed_as_png_fails(self):
        report = audit_upload(pe_bytes(), content_type="image/png", filename="x.png")
        codes = {item.code for item in report.findings}
        self.assertIn("PYMIMECAGE_EXECUTABLE_TYPE", codes)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", codes)

    def test_wasm_claimed_as_png_fails(self):
        report = audit_upload(b"\x00asm\x01\x00\x00\x00", content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_EXECUTABLE_TYPE", {item.code for item in report.findings})

    def test_php_claimed_as_png_fails(self):
        report = audit_upload(PHP, content_type="image/png", filename="x.png")
        codes = {item.code for item in report.findings}
        self.assertIn("PYMIMECAGE_EXECUTABLE_TYPE", codes)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", codes)

    def test_docx_matches_document_policy(self):
        data = zip_like(b"word/document.xml")
        report = audit_upload(data, content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", filename="x.docx", policy="document")
        self.assertTrue(report.ok, [item.to_dict() for item in report.findings])

    def test_xlsx_matches_document_policy(self):
        data = zip_like(b"xl/workbook.xml")
        report = audit_upload(data, content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", filename="x.xlsx", policy="document")
        self.assertTrue(report.ok)

    def test_pptx_matches_document_policy(self):
        data = zip_like(b"ppt/presentation.xml")
        report = audit_upload(data, content_type="application/vnd.openxmlformats-officedocument.presentationml.presentation", filename="x.pptx", policy="document")
        self.assertTrue(report.ok)

    def test_docx_rejected_by_strict_allowlist(self):
        data = zip_like(b"word/document.xml")
        report = audit_upload(data, content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document", filename="x.docx", policy="strict")
        self.assertIn("PYMIMECAGE_TYPE_NOT_ALLOWED", {item.code for item in report.findings})

    def test_jar_rejected_as_executable(self):
        data = zip_like(b"META-INF/MANIFEST.MF")
        report = audit_upload(data, content_type="application/java-archive", filename="x.jar")
        self.assertIn("PYMIMECAGE_EXECUTABLE_TYPE", {item.code for item in report.findings})

    def test_apk_rejected_as_executable(self):
        data = zip_like(b"AndroidManifest.xml")
        report = audit_upload(data, content_type="application/vnd.android.package-archive", filename="x.apk")
        self.assertIn("PYMIMECAGE_EXECUTABLE_TYPE", {item.code for item in report.findings})

    def test_avatar_rejects_pdf_even_when_magic_matches(self):
        report = audit_upload(PDF, content_type="application/pdf", filename="x.pdf", policy="avatar")
        self.assertIn("PYMIMECAGE_TYPE_NOT_ALLOWED", {item.code for item in report.findings})

    def test_double_extension_upload_is_flagged(self):
        report = audit_upload(PNG, content_type="image/png", filename="invoice.pdf.png.exe")
        self.assertIn("PYMIMECAGE_DOUBLE_EXTENSION", {item.code for item in report.findings})

    def test_rtlo_filename_upload_is_flagged(self):
        report = audit_upload(PNG, content_type="image/png", filename="invoice\u202epng.exe")
        self.assertIn("PYMIMECAGE_FILENAME_BIDI", {item.code for item in report.findings})

    def test_reserved_device_upload_is_flagged(self):
        report = audit_upload(PNG, content_type="image/png", filename="CON.png")
        self.assertIn("PYMIMECAGE_FILENAME_RESERVED_DEVICE", {item.code for item in report.findings})

    def test_trailing_dot_upload_is_flagged(self):
        report = audit_upload(PNG, content_type="image/png", filename="image.png.")
        self.assertIn("PYMIMECAGE_FILENAME_TRAILING", {item.code for item in report.findings})

    def test_path_separator_upload_is_flagged(self):
        report = audit_upload(PNG, content_type="image/png", filename="../image.png")
        codes = {item.code for item in report.findings}
        self.assertIn("PYMIMECAGE_FILENAME_PATH", codes)
        self.assertIn("PYMIMECAGE_PATH_TRAVERSAL", codes)

    def test_missing_extension_upload_is_flagged(self):
        report = audit_upload(PNG, content_type="image/png", filename="image")
        self.assertIn("PYMIMECAGE_EXTENSION_MISMATCH", {item.code for item in report.findings})

    def test_text_csv_content_type_alias(self):
        report = audit_upload(TEXT, content_type="text/csv", filename="data.csv", policy="document")
        self.assertTrue(report.ok)

    def test_utf16_text_upload(self):
        data = b"\xff\xfe" + "hello\n".encode("utf-16-le")
        report = audit_upload(data, content_type="text/plain", filename="x.txt")
        self.assertTrue(report.ok)

    def test_is_safe_upload_never_raises_for_bad_type(self):
        self.assertFalse(is_safe_upload("text", content_type="text/plain", filename="x.txt"))


class TestMemoryviewBounds(unittest.TestCase):
    def test_noncontiguous_memoryview_rejected_precopy(self):
        view = memoryview(bytearray(PNG + b"xx"))[::2]
        report = audit_upload(view, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_BYTES_CONTIGUITY_INVALID", {item.code for item in report.findings})

    def test_nonbyte_format_memoryview_rejected_precopy(self):
        view = memoryview(array.array("H", [0x8950, 0x474E]))
        report = audit_upload(view, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_BYTES_FORMAT_INVALID", {item.code for item in report.findings})

    def test_multidimensional_memoryview_rejected_precopy(self):
        view = memoryview(bytearray(PNG[:32])).cast("B", [4, 8])
        report = audit_upload(view, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_BYTES_DIMENSIONS_INVALID", {item.code for item in report.findings})

    def test_released_memoryview_rejected(self):
        view = memoryview(bytearray(PNG))
        view.release()
        report = audit_upload(view, content_type="image/png", filename="x.png")
        self.assertIn("PYMIMECAGE_BYTES_INVALID", {item.code for item in report.findings})

    def test_oversize_bytearray_rejected_before_copy(self):
        policy = STRICT_POLICY.replace(max_bytes=16)
        report = audit_upload(bytearray(PNG), content_type="image/png", filename="x.png", policy=policy)
        self.assertIn("PYMIMECAGE_BYTES_TOO_LARGE", {item.code for item in report.findings})

    def test_oversize_memoryview_rejected_before_copy(self):
        policy = STRICT_POLICY.replace(max_bytes=16)
        report = audit_upload(memoryview(PNG), content_type="image/png", filename="x.png", policy=policy)
        self.assertIn("PYMIMECAGE_BYTES_TOO_LARGE", {item.code for item in report.findings})

    def test_signed_byte_memoryview_is_byte_compatible(self):
        data = memoryview(bytearray(PNG)).cast("b")
        report = audit_upload(data, content_type="image/png", filename="x.png")
        self.assertTrue(report.ok)


class TestImmutabilityHardening(unittest.TestCase):
    def test_policy_mutable_nested_input_does_not_leak(self):
        allowed = ["image/png"]
        deny = ["text/html"]
        policy = MimePolicy(name="nested", allowed_types=allowed, deny_types=deny)
        allowed.append("image/gif")
        deny.append("application/x-msdos-program")
        self.assertNotIn("image/gif", policy.allowed_types)
        self.assertNotIn("application/x-msdos-program", policy.deny_types)

    def test_finding_detail_deep_freezes_nested_containers(self):
        detail = {"outer": [{"inner": ["value"]}], "set": {"a"}}
        finding = Finding("PYMIMECAGE_INVALID_INPUT", "x", detail=detail)
        detail["outer"][0]["inner"].append("evil")
        detail["set"].add("evil")
        self.assertEqual(finding.detail["outer"][0]["inner"], ("value",))
        self.assertEqual(finding.detail["set"], frozenset({"a"}))

    def test_recursive_list_rejected(self):
        value = []
        value.append(value)
        with self.assertRaises(MimeCageError) as caught:
            deep_freeze(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_RECURSIVE_CONTAINER")

    def test_recursive_dict_rejected(self):
        value = {}
        value["self"] = value
        with self.assertRaises(MimeCageError) as caught:
            deep_freeze(value)
        self.assertEqual(caught.exception.code, "PYMIMECAGE_RECURSIVE_CONTAINER")

    def test_deep_nesting_rejected(self):
        value = []
        current = value
        for _ in range(40):
            child = []
            current.append(child)
            current = child
        with self.assertRaises(MimeCageError):
            deep_freeze(value)

    def test_frozen_map_object_setattr_fails(self):
        mapping = FrozenMap({"a": [1, 2]})
        with self.assertRaises(AttributeError):
            object.__setattr__(mapping, "a", [])
        self.assertEqual(mapping["a"], (1, 2))

    def test_frozen_map_object_setattr_existing_key_fails(self):
        mapping = FrozenMap({"a": 1})
        with self.assertRaises(AttributeError):
            object.__setattr__(mapping, "items", lambda: ())
        self.assertEqual(mapping["a"], 1)

    def test_immutable_record_indexing_is_read_only(self):
        result = sniff_bytes(PNG)
        self.assertEqual(result[1], "png")
        with self.assertRaises(TypeError):
            result[1] = "html"

    def test_audit_details_are_immutable(self):
        report = audit_upload(PNG, content_type="image/png", filename="x.png")
        with self.assertRaises(TypeError):
            report.details["sniff"] = None
        with self.assertRaises(AttributeError):
            object.__setattr__(report.details, "sniff", None)

    def test_policy_equality_and_hash_are_stable(self):
        one = STRICT_POLICY.replace(max_bytes=1024)
        two = STRICT_POLICY.replace(max_bytes=1024)
        self.assertEqual(one, two)
        self.assertEqual(hash(one), hash(two))

    def test_policy_unknown_override_rejected(self):
        with self.assertRaises(MimeCageError):
            STRICT_POLICY.replace(not_a_field=True)

    def test_boolean_policy_type_is_strict(self):
        with self.assertRaises(MimeCageError):
            MimePolicy(name="bad", block_executables=1)

    def test_invalid_mime_pattern_rejected(self):
        with self.assertRaises(MimeCageError):
            MimePolicy(name="bad", allowed_types=["not-a-mime"])


if __name__ == "__main__":
    unittest.main()
