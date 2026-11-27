"""Core public API contract tests."""
from __future__ import annotations

import unittest

from pymimecage import (
    AVATAR_POLICY,
    DOCUMENT_POLICY,
    DOWNLOAD_POLICY,
    MAGIC_SIGNATURES,
    STRICT_POLICY,
    MimeCage,
    MimeCageError,
    MimePolicy,
    audit_content_disposition,
    audit_content_type,
    audit_upload,
    build_content_disposition,
    create_mime_cage,
    get_policy,
    is_safe_upload,
    parse_content_disposition,
    parse_content_type,
    sanitize_filename,
    sniff_bytes,
)

from helpers import GIF89, HTML, PNG, TEXT, ZIP


class TestCoreApi(unittest.TestCase):
    def test_version_is_semver_initial_release(self):
        import pymimecage

        self.assertEqual(pymimecage.__version__, "1.0.0")

    def test_magic_signature_catalog_covers_at_least_thirty_formats(self):
        self.assertGreaterEqual(len(MAGIC_SIGNATURES), 30)
        self.assertGreaterEqual(len({item.type for item in MAGIC_SIGNATURES}), 30)

    def test_safe_png_upload_passes_strict_policy(self):
        report = audit_upload(PNG, content_type="image/png", filename="image.png")
        self.assertTrue(report.ok)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.details["sniff"].type, "png")

    def test_safe_png_upload_passes_avatar_policy(self):
        report = audit_upload(PNG, content_type="image/png", filename="image.png", policy="avatar")
        self.assertTrue(report.ok)

    def test_is_safe_upload_returns_boolean(self):
        self.assertIs(is_safe_upload(PNG, content_type="image/png", filename="image.png"), True)
        self.assertIs(is_safe_upload(HTML, content_type="image/png", filename="image.png"), False)

    def test_mismatching_claimed_type_fails(self):
        report = audit_upload(PNG, content_type="image/gif", filename="image.png")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_mismatching_extension_fails(self):
        report = audit_upload(PNG, content_type="image/png", filename="image.gif")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_EXTENSION_MISMATCH", {item.code for item in report.findings})

    def test_html_bytes_claimed_as_png_fail_active_and_mismatch(self):
        report = audit_upload(HTML, content_type="image/png", filename="image.png")
        codes = {item.code for item in report.findings}
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_ACTIVE_TYPE", codes)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", codes)

    def test_zip_bytes_claimed_as_png_fail_mismatch(self):
        report = audit_upload(ZIP, content_type="image/png", filename="image.png")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_MIME_MISMATCH", {item.code for item in report.findings})

    def test_missing_content_type_fails_closed(self):
        report = audit_upload(PNG, filename="image.png")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_CONTENT_TYPE_MISSING", {item.code for item in report.findings})

    def test_unknown_binary_fails_strict_policy(self):
        report = audit_upload(b"\x00\xff\x00\xff" * 8, content_type="image/png", filename="image.png")
        codes = {item.code for item in report.findings}
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_UNKNOWN_TYPE", codes)

    def test_download_policy_allows_unknown_inert_binary(self):
        report = audit_upload(b"\x00\xff\x00\xff" * 8, content_type="application/octet-stream", filename="blob.bin", policy="download")
        self.assertTrue(report.ok)

    def test_bytearray_input_is_accepted_without_mutation(self):
        data = bytearray(PNG)
        before = bytes(data)
        report = audit_upload(data, content_type="image/png", filename="image.png")
        self.assertTrue(report.ok)
        self.assertEqual(bytes(data), before)

    def test_memoryview_input_is_accepted(self):
        report = audit_upload(memoryview(PNG), content_type="image/png", filename="image.png")
        self.assertTrue(report.ok)

    def test_str_input_is_rejected_as_bytes(self):
        with self.assertRaises(MimeCageError):
            sniff_bytes("not bytes")

    def test_parse_content_type_normalizes_case(self):
        parsed = parse_content_type("TEXT/PLAIN; CHARSET=UTF-8")
        self.assertEqual(parsed.media_type, "text/plain")
        self.assertEqual(parsed.parameters["charset"], "UTF-8")
        self.assertEqual(parsed.parameter_order, ("charset",))

    def test_content_type_audit_accepts_safe_text(self):
        report = audit_content_type("text/plain; charset=utf-8", policy="strict")
        self.assertTrue(report.ok)
        self.assertEqual(report.details["normalized"], "text/plain; charset=utf-8")

    def test_content_type_audit_rejects_html_in_strict(self):
        report = audit_content_type("text/html", policy="strict")
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_ACTIVE_TYPE", {item.code for item in report.findings})

    def test_nosniff_requirement_is_enforced(self):
        missing = audit_content_type("application/octet-stream", policy="download", nosniff=False)
        present = audit_content_type("application/octet-stream", policy="download", nosniff=True)
        self.assertFalse(missing.ok)
        self.assertTrue(present.ok)

    def test_build_content_disposition_round_trips(self):
        header = build_content_disposition("../../CON résumé.txt")
        parsed = parse_content_disposition(header)
        self.assertEqual(parsed.type, "attachment")
        self.assertNotIn("..", parsed.filename)
        self.assertNotIn("/", parsed.filename)
        self.assertNotIn("\\", parsed.filename)
        self.assertEqual(parsed.filename_star_metadata.charset, "utf-8")

    def test_safe_disposition_passes_download_audit(self):
        header = build_content_disposition("report.pdf")
        report = audit_content_disposition(header, content_type="application/pdf")
        self.assertTrue(report.ok)

    def test_divergent_disposition_extensions_fail(self):
        report = audit_content_disposition('attachment; filename="safe.txt"; filename*=UTF-8\'\'evil.html')
        self.assertFalse(report.ok)
        self.assertIn("PYMIMECAGE_DISPOSITION_FILENAME_DIVERGENCE", {item.code for item in report.findings})

    def test_sanitize_filename_strips_rtlo_and_traversal(self):
        safe = sanitize_filename("../../invoice\u202epdf.exe")
        self.assertNotIn("\u202e", safe.unicode)
        self.assertNotIn("..", safe.unicode)
        self.assertNotIn("/", safe.unicode)

    def test_policy_object_setattr_tampering_fails(self):
        with self.assertRaises(AttributeError):
            object.__setattr__(STRICT_POLICY, "max_bytes", 1)

    def test_finding_object_setattr_tampering_fails(self):
        report = audit_upload(HTML, content_type="image/png", filename="x.png")
        with self.assertRaises(AttributeError):
            object.__setattr__(report.findings[0], "code", "SAFE")

    def test_audit_result_object_setattr_tampering_fails(self):
        report = audit_upload(PNG, content_type="image/png", filename="x.png")
        with self.assertRaises(AttributeError):
            object.__setattr__(report, "ok", False)

    def test_sniff_result_object_setattr_tampering_fails(self):
        result = sniff_bytes(PNG)
        with self.assertRaises(AttributeError):
            object.__setattr__(result, "mime", "text/html")

    def test_policy_caller_lists_do_not_leak(self):
        allowed = ["image/png"]
        denied = ["text/html"]
        policy = MimePolicy(name="x", allowed_types=allowed, deny_types=denied)
        allowed.append("text/html")
        denied.clear()
        self.assertNotIn("text/html", policy.allowed_types)
        self.assertIn("text/html", policy.deny_types)

    def test_policy_replace_does_not_mutate_original(self):
        custom = STRICT_POLICY.replace(max_bytes=1024)
        self.assertEqual(custom.max_bytes, 1024)
        self.assertNotEqual(STRICT_POLICY.max_bytes, 1024)

    def test_get_policy_by_name(self):
        self.assertIs(get_policy("strict"), STRICT_POLICY)
        self.assertIs(get_policy("avatar"), AVATAR_POLICY)
        self.assertIs(get_policy("document"), DOCUMENT_POLICY)
        self.assertIs(get_policy("download"), DOWNLOAD_POLICY)

    def test_unknown_policy_fails_typed(self):
        with self.assertRaises(MimeCageError) as caught:
            get_policy("missing")
        self.assertEqual(caught.exception.code, "PYMIMECAGE_INVALID_POLICY")

    def test_max_findings_zero_fails_closed(self):
        policy = STRICT_POLICY.replace(max_findings=0)
        report = audit_upload(HTML, content_type="image/png", filename="x.png", policy=policy)
        self.assertFalse(report.ok)
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].code, "PYMIMECAGE_FINDINGS_TRUNCATED")
        self.assertGreater(report.summary["suppressed"], 0)

    def test_max_findings_cap_records_truncation(self):
        policy = STRICT_POLICY.replace(max_findings=1)
        report = audit_upload(HTML, content_type="image/png", filename="x.png", policy=policy)
        self.assertFalse(report.ok)
        self.assertEqual(report.findings[-1].code, "PYMIMECAGE_FINDINGS_TRUNCATED")

    def test_mapping_upload_input_shape(self):
        report = audit_upload({"bytes": PNG, "content_type": "image/png", "filename": "x.png"})
        self.assertTrue(report.ok)

    def test_claimed_content_type_alias_keyword(self):
        report = audit_upload(PNG, claimed_content_type="image/png", filename="x.png")
        self.assertTrue(report.ok)

    def test_facade_sniff_and_audit(self):
        cage = MimeCage("avatar")
        self.assertEqual(cage.sniff(PNG).type, "png")
        self.assertTrue(cage.audit_upload(PNG, content_type="image/png", filename="x.png").ok)
        self.assertTrue(cage.is_safe_upload(PNG, content_type="image/png", filename="x.png"))

    def test_create_mime_cage(self):
        cage = create_mime_cage("strict")
        self.assertIsInstance(cage, MimeCage)
        self.assertIs(cage.policy, STRICT_POLICY)

    def test_text_upload_matches_text_extension_aliases(self):
        report = audit_upload(TEXT, content_type="text/plain", filename="notes.md")
        self.assertTrue(report.ok)

    def test_audit_result_bool_is_decision(self):
        self.assertTrue(bool(audit_upload(PNG, content_type="image/png", filename="x.png")))
        self.assertFalse(bool(audit_upload(HTML, content_type="image/png", filename="x.png")))

    def test_audit_report_to_dict_is_json_compatible_shape(self):
        report = audit_upload(PNG, content_type="image/png", filename="x.png")
        data = report.to_dict()
        self.assertEqual(data["operation"], "upload")
        self.assertEqual(data["details"]["sniff"]["type"], "png")
        self.assertIsInstance(data["findings"], list)

    def test_gif_upload_extension_and_magic_match(self):
        report = audit_upload(GIF89, content_type="image/gif", filename="x.gif")
        self.assertTrue(report.ok)


if __name__ == "__main__":
    unittest.main()
