"""Combined byte, filename, and Content-Type upload firewall."""
from __future__ import annotations

from collections.abc import Mapping

from ._util import copy_bytes, mime_matches, normalize_extension
from .constants import ACTIVE_MIME_TYPES, EXECUTABLE_MIME_TYPES
from .content_type import parse_content_type
from .errors import ERROR_CODES, MimeCageError
from .filename import inspect_filename
from .policy import resolve_policy
from .report import error_to_finding, finalize_audit_report, finding
from .sniff import sniff_bytes

_CONTENT_TYPE_ALIASES = {
    "png": {"image/png"},
    "jpeg": {"image/jpeg", "image/jpg", "image/pjpeg"},
    "gif": {"image/gif"},
    "webp": {"image/webp"},
    "avif": {"image/avif"},
    "heif": {"image/heif", "image/heic"},
    "bmp": {"image/bmp", "image/x-ms-bmp"},
    "ico": {"image/x-icon", "image/vnd.microsoft.icon"},
    "tiff": {"image/tiff"},
    "pdf": {"application/pdf"},
    "zip": {"application/zip"},
    "docx": {"application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
    "xlsx": {"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
    "pptx": {"application/vnd.openxmlformats-officedocument.presentationml.presentation"},
    "odt": {"application/vnd.oasis.opendocument.text"},
    "ods": {"application/vnd.oasis.opendocument.spreadsheet"},
    "odp": {"application/vnd.oasis.opendocument.presentation"},
    "epub": {"application/epub+zip"},
    "jar": {"application/java-archive"},
    "apk": {"application/vnd.android.package-archive"},
    "gzip": {"application/gzip", "application/x-gzip"},
    "bzip2": {"application/x-bzip2"},
    "xz": {"application/x-xz"},
    "zstd": {"application/zstd"},
    "7z": {"application/x-7z-compressed"},
    "tar": {"application/x-tar"},
    "rar": {"application/vnd.rar", "application/x-rar-compressed"},
    "mp3": {"audio/mpeg", "audio/mp3"},
    "mp4": {"video/mp4"},
    "mov": {"video/quicktime"},
    "avi": {"video/x-msvideo", "video/vnd.avi"},
    "webm": {"video/webm"},
    "matroska": {"video/x-matroska"},
    "ogg": {"application/ogg", "audio/ogg", "video/ogg"},
    "wav": {"audio/wav", "audio/x-wav", "audio/wave"},
    "flac": {"audio/flac"},
    "wasm": {"application/wasm"},
    "elf": {"application/x-elf", "application/x-executable"},
    "macho": {"application/x-mach-binary"},
    "pe": {"application/x-msdos-program", "application/x-msdownload", "application/x-dosexec"},
    "java-class": {"application/x-java-class"},
    "sqlite": {"application/vnd.sqlite3", "application/x-sqlite3"},
    "text": {"text/plain", "text/csv", "text/markdown"},
    "html": {"text/html", "application/xhtml+xml"},
    "svg": {"image/svg+xml"},
    "xml": {"application/xml", "text/xml"},
    "php": {"application/x-php", "text/x-php"},
    "jsp": {"application/x-jsp", "text/x-jsp"},
    "shebang": {"text/x-shellscript", "application/x-sh"},
}

_EXTENSION_ALIASES = {
    "jpeg": {"jpg", "jpeg", "jfif"},
    "tiff": {"tif", "tiff"},
    "text": {"txt", "text", "csv", "md", "log"},
    "html": {"html", "htm"},
    "pe": {"exe", "dll", "com", "scr"},
    "heif": {"heic", "heif"},
    "ico": {"ico", "cur"},
}


def _compatible_mime(sniff, media_type: str) -> bool:
    if sniff is None or not sniff.recognized:
        return False
    if sniff.mime == media_type:
        return True
    return media_type in _CONTENT_TYPE_ALIASES.get(sniff.type, set())


def _compatible_extension(sniff, extension: str) -> bool:
    if sniff is None or not sniff.recognized or extension == "":
        return False
    if extension in sniff.extensions:
        return True
    return extension in _EXTENSION_ALIASES.get(sniff.type, set())


def _add_mime_policy_findings(findings: list, parsed, policy) -> None:
    if mime_matches(parsed.media_type, policy.deny_types):
        active = parsed.media_type in ACTIVE_MIME_TYPES
        executable = parsed.media_type in EXECUTABLE_MIME_TYPES
        findings.append(
            finding(
                ERROR_CODES["ACTIVE_TYPE"] if active else ERROR_CODES["EXECUTABLE_TYPE"] if executable else ERROR_CODES["CONTENT_TYPE_DISALLOWED"],
                "active MIME type is forbidden by policy" if active else "executable MIME type is forbidden by policy" if executable else "MIME type is explicitly denied by policy",
                parsed.media_type,
            )
        )
    if policy.allowed_types is not None and not mime_matches(parsed.media_type, policy.allowed_types):
        findings.append(finding(ERROR_CODES["TYPE_NOT_ALLOWED"], "MIME type is outside the policy allowlist", parsed.media_type))


def audit_upload(data: object, *, content_type: object = None, filename: object = None, policy=None, claimed_content_type: object = None) -> object:
    """Audit bytes, claimed Content-Type, and filename as one decision.

    Byte input is size-checked and copied before scanning. Caller-owned
    bytearray and memoryview objects are never retained or mutated.
    """

    if isinstance(data, Mapping) and ("bytes" in data or "data" in data):
        payload = data
        data = payload.get("bytes", payload.get("data"))
        if content_type is None:
            content_type = payload.get("content_type", payload.get("contentType"))
        if filename is None:
            filename = payload.get("filename")
        if policy is None:
            policy = payload.get("policy")
    if content_type is None and claimed_content_type is not None:
        content_type = claimed_content_type
    resolved = resolve_policy(policy)
    findings = []
    byte_data = None
    sniff = None
    parsed_content_type = None
    filename_info = None

    try:
        byte_data = copy_bytes(data, resolved.max_bytes)
        sniff = sniff_bytes(byte_data, max_bytes=resolved.max_bytes, polyglot_window_bytes=resolved.polyglot_window_bytes)
    except (MimeCageError, TypeError, ValueError) as error:
        findings.append(error_to_finding(error, ERROR_CODES["BYTES_INVALID"], "upload bytes could not be inspected"))

    if not isinstance(content_type, str) or len(content_type) == 0:
        findings.append(finding(ERROR_CODES["CONTENT_TYPE_MISSING"], "upload is missing a Content-Type value"))
    else:
        try:
            parsed_content_type = parse_content_type(content_type, max_length=resolved.max_header_length)
            _add_mime_policy_findings(findings, parsed_content_type, resolved)
        except (MimeCageError, TypeError, ValueError) as error:
            findings.append(error_to_finding(error, ERROR_CODES["CONTENT_TYPE_INVALID"], "upload Content-Type could not be parsed"))

    if isinstance(filename, str):
        filename_info = inspect_filename(filename, max_bytes=resolved.max_filename_bytes)
        findings.extend(filename_info.findings)
    elif filename is not None:
        findings.append(finding(ERROR_CODES["INVALID_INPUT"], "filename must be a string"))

    if sniff is not None:
        if resolved.block_executables and sniff.family in ("executable", "script"):
            findings.append(finding(ERROR_CODES["EXECUTABLE_TYPE"], "file bytes contain an executable or script type", {"type": sniff.type, "mime": sniff.mime}))
        if resolved.block_active_content and sniff.family == "markup":
            findings.append(finding(ERROR_CODES["ACTIVE_TYPE"], "file bytes contain active markup", {"type": sniff.type, "mime": sniff.mime}))
        if resolved.block_polyglot and sniff.polyglot.detected:
            for item in sniff.polyglot.findings:
                findings.append(
                    finding(
                        ERROR_CODES["POLYGLOT"],
                        "file bytes contain an embedded secondary signature",
                        {"type": item.type, "mime": item.mime, "region": item.region},
                        item.offset,
                    )
                )
        if parsed_content_type is not None and resolved.require_magic_match:
            if not sniff.recognized:
                findings.append(finding(ERROR_CODES["UNKNOWN_TYPE"], "file bytes do not match a recognized safe magic signature", {"claimed": parsed_content_type.media_type}))
            elif not _compatible_mime(sniff, parsed_content_type.media_type):
                findings.append(
                    finding(
                        ERROR_CODES["MIME_MISMATCH"],
                        "claimed Content-Type does not match file magic bytes",
                        {"claimed": parsed_content_type.media_type, "actual": sniff.mime, "actual_type": sniff.type},
                    )
                )
        if filename is not None and resolved.require_extension_match:
            extension = normalize_extension(filename) if isinstance(filename, str) else ""
            if extension == "":
                findings.append(finding(ERROR_CODES["EXTENSION_MISMATCH"], "filename has no extension for strict comparison", {"actual_type": sniff.type}))
            elif sniff.recognized and not _compatible_extension(sniff, extension):
                findings.append(
                    finding(
                        ERROR_CODES["EXTENSION_MISMATCH"],
                        "filename extension does not match file magic bytes",
                        {"extension": extension, "actual_type": sniff.type, "actual_mime": sniff.mime},
                    )
                )

    return finalize_audit_report(
        "upload",
        resolved.name,
        findings,
        {
            "sniff": sniff,
            "content_type": parsed_content_type,
            "filename": None if filename_info is None else {"base": filename_info.base, "extensions": filename_info.chain},
            "byte_count": None if byte_data is None else len(byte_data),
        },
        resolved.max_findings,
    )


def is_safe_upload(data: object, *, content_type: object = None, filename: object = None, policy=None, claimed_content_type: object = None) -> bool:
    """Return only the boolean decision and fail closed on unexpected input."""

    try:
        return audit_upload(data, content_type=content_type, filename=filename, policy=policy, claimed_content_type=claimed_content_type).ok
    except Exception:
        return False
