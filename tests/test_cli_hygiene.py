"""CLI behavior, terminal neutralization, packaging, and repository hygiene tests."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from pymimecage._util import neutralize_terminal

from helpers import GIF89, HTML, PNG, run_cli

ROOT = Path(__file__).resolve().parents[1]


class TestCli(unittest.TestCase):
    def make_input(self, data: bytes) -> str:
        handle = tempfile.NamedTemporaryFile(delete=False)
        try:
            handle.write(data)
            return handle.name
        finally:
            handle.close()

    def remove_input(self, path: str) -> None:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    def test_version_exits_zero(self):
        result = run_cli(["--version"], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"pymimecage 1.0.0", result.stdout)

    def test_sniff_file_json_success(self):
        path = self.make_input(PNG)
        try:
            result = run_cli(["sniff", path, "--json"], cwd=ROOT)
        finally:
            self.remove_input(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(payload["type"], "png")
        self.assertTrue(payload["recognized"])

    def test_sniff_stdin_success(self):
        result = run_cli(["sniff", "-", "--json"], input_bytes=PNG, cwd=ROOT)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout.decode("utf-8"))["mime"], "image/png")

    def test_sniff_whitespace_only_stdin_is_not_stripped(self):
        result = run_cli(["sniff", "-", "--json"], input_bytes=b"  \n\t", cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(payload["type"], "text")
        self.assertEqual(payload["size"], 4)

    def test_sniff_unknown_exits_one(self):
        result = run_cli(["sniff", "-"], input_bytes=b"\x00\xff\x00\xff\x00", cwd=ROOT)
        self.assertEqual(result.returncode, 1)

    def test_sniff_polyglot_exits_one(self):
        data = GIF89 + b"\x00" * 16 + b"PK\x03\x04" + b"zip"
        result = run_cli(["sniff", "-", "--json"], input_bytes=data, cwd=ROOT)
        self.assertEqual(result.returncode, 1)
        self.assertTrue(json.loads(result.stdout.decode("utf-8"))["polyglot"]["detected"])

    def test_sniff_bounded_input_exits_two(self):
        result = run_cli(["sniff", "-", "--max-bytes", "4"], input_bytes=b"12345", cwd=ROOT)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"INPUT_TOO_LARGE", result.stderr)

    def test_audit_upload_valid_exits_zero(self):
        path = self.make_input(PNG)
        try:
            result = run_cli(["audit-upload", path, "--content-type", "image/png", "--filename", "x.png", "--json"], cwd=ROOT)
        finally:
            self.remove_input(path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout.decode("utf-8"))["ok"])

    def test_audit_upload_html_spoof_exits_one(self):
        path = self.make_input(HTML)
        try:
            result = run_cli(["audit-upload", path, "--content-type", "image/png", "--filename", "x.png", "--json"], cwd=ROOT)
        finally:
            self.remove_input(path)
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        codes = {item["code"] for item in payload["findings"]}
        self.assertIn("PYMIMECAGE_ACTIVE_TYPE", codes)

    def test_audit_upload_missing_content_type_exits_one(self):
        path = self.make_input(PNG)
        try:
            result = run_cli(["audit-upload", path, "--filename", "x.png", "--json"], cwd=ROOT)
        finally:
            self.remove_input(path)
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertIn("PYMIMECAGE_CONTENT_TYPE_MISSING", {item["code"] for item in payload["findings"]})

    def test_audit_upload_invalid_policy_exits_two(self):
        path = self.make_input(PNG)
        try:
            result = run_cli(["audit-upload", path, "--policy", "missing"], cwd=ROOT)
        finally:
            self.remove_input(path)
        self.assertEqual(result.returncode, 2)

    def test_audit_content_type_safe_exits_zero(self):
        result = run_cli(["audit-content-type", "text/plain; charset=utf-8", "--json"], cwd=ROOT)
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout.decode("utf-8"))["ok"])

    def test_audit_content_type_html_exits_one(self):
        result = run_cli(["audit-content-type", "text/html", "--json"], cwd=ROOT)
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertIn("PYMIMECAGE_ACTIVE_TYPE", {item["code"] for item in payload["findings"]})

    def test_audit_content_type_duplicate_charset_exits_one(self):
        result = run_cli(["audit-content-type", "text/plain; charset=utf-8; charset=utf-7"], cwd=ROOT)
        self.assertEqual(result.returncode, 1)

    def test_audit_content_type_nosniff_required(self):
        missing = run_cli(["audit-content-type", "application/octet-stream", "--policy", "download", "--json"], cwd=ROOT)
        present = run_cli(["audit-content-type", "application/octet-stream", "--policy", "download", "--nosniff", "--json"], cwd=ROOT)
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(present.returncode, 0)

    def test_audit_disposition_safe_exits_zero(self):
        result = run_cli(["audit-disposition", 'attachment; filename="report.pdf"', "--content-type", "application/pdf", "--json"], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(json.loads(result.stdout.decode("utf-8"))["ok"])

    def test_audit_disposition_divergence_exits_one(self):
        header = 'attachment; filename="safe.txt"; filename*=UTF-8\'\'evil.html'
        result = run_cli(["audit-disposition", header, "--json"], cwd=ROOT)
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertIn("PYMIMECAGE_DISPOSITION_FILENAME_DIVERGENCE", {item["code"] for item in payload["findings"]})

    def test_safe_disposition_exits_zero_and_neutralizes_input(self):
        result = run_cli(["safe-disposition", "--filename", "../../CON résumé\u202etxt"], cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        output = result.stdout.decode("utf-8")
        self.assertNotIn("\u202e", output)
        self.assertNotIn("..", output.split("filename=", 1)[-1])
        self.assertIn("filename*=UTF-8''", output)

    def test_safe_disposition_json(self):
        result = run_cli(["safe-disposition", "--filename", "report.pdf", "--json"], cwd=ROOT)
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(payload["content_disposition"], 'attachment; filename="report.pdf"; filename*=UTF-8\'\'report.pdf')

    def test_plain_output_escape_control_text(self):
        result = run_cli(["audit-content-type", "text/plain; charset=utf-8"], cwd=ROOT)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn(b"\x1b", result.stdout)
        self.assertNotIn(b"\x00", result.stdout)


class TestTerminalNeutralization(unittest.TestCase):
    def test_ansi_escape_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\x1b[31mb"), "a\\x1b[31mb")

    def test_c0_control_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\x07b"), "a\\x07b")

    def test_c1_control_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\x85b"), "a\\x85b")

    def test_rtlo_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\u202eb"), "a\\u202eb")

    def test_zero_width_joiner_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\u200db"), "a\\u200db")

    def test_unicode_line_separator_is_neutralized(self):
        self.assertEqual(neutralize_terminal("a\u2028b"), "a\\u2028b")
        self.assertEqual(neutralize_terminal("a\u2029b"), "a\\u2029b")


class TestRepositoryHygiene(unittest.TestCase):
    def tracked_files(self):
        try:
            result = subprocess.run(
                ["git", "-C", str(ROOT), "ls-files", "-z"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        except OSError:
            result = None
        if result is not None and result.returncode == 0 and result.stdout:
            return [item.decode("utf-8") for item in result.stdout.split(b"\x00") if item]
        output = []
        for base, dirs, files in os.walk(ROOT):
            dirs[:] = [item for item in dirs if item not in (".git", "__pycache__", "build", "dist") and not item.endswith(".egg-info")]
            for filename in files:
                if filename.endswith((".pyc", ".pyo")):
                    continue
                output.append(str(Path(base, filename).relative_to(ROOT)))
        return output

    def read_tracked(self, relative):
        return (ROOT / relative).read_bytes()

    def test_no_em_or_en_dashes_in_tracked_files(self):
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if b"\xe2\x80\x94" in data or b"\xe2\x80\x93" in data:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_local_user_paths_in_tracked_files(self):
        needle = ("/" + "Users" + "/").encode("utf-8")
        bad = []
        for relative in self.tracked_files():
            if needle in self.read_tracked(relative):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_coauthored_trailer_in_tracked_files(self):
        bad = []
        for relative in self.tracked_files():
            if ("Co-" + "Authored" + "-By:").encode("utf-8") in self.read_tracked(relative):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_personal_mailbox_fragments_in_tracked_files(self):
        fragments = [
            ("someone" + "@gmail.com").encode("utf-8"),
            ("handle-redacted286" + "@gmail.com").encode("utf-8"),
        ]
        bad = []
        for relative in self.tracked_files():
            data = self.read_tracked(relative)
            if any(fragment in data for fragment in fragments):
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_no_tracked_bytecode_or_build_output(self):
        bad = []
        for relative in self.tracked_files():
            normalized = relative.replace("\\", "/")
            if "__pycache__" in normalized or normalized.endswith((".pyc", ".pyo")) or normalized.startswith(("build/", "dist/")) or ".egg-info/" in normalized:
                bad.append(relative)
        self.assertEqual(bad, [])

    def test_pyproject_has_zero_runtime_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)
        self.assertIn('version = "1.0.0"', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('pymimecage = "pymimecage.cli:main"', text)

    def test_publish_workflow_is_release_only_oidc(self):
        text = (ROOT / ".github/workflows/publish.yml").read_text(encoding="utf-8")
        self.assertIn("types: [published]", text)
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertNotIn("workflow_dispatch", text)

    def test_ci_matrix_covers_python_39_through_313(self):
        text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"%s"' % version, text)
        self.assertIn("ubuntu-24.04", text)

    def test_distribution_checker_exists(self):
        self.assertTrue((ROOT / "scripts/check_dist.py").is_file())

    def test_examples_exist(self):
        for name in ("basic_upload.py", "header_security.py", "polyglot_scan.py"):
            self.assertTrue((ROOT / "examples" / name).is_file())


if __name__ == "__main__":
    unittest.main()
