"""Pure-Python magic-byte sniffing and bounded polyglot detection."""
from __future__ import annotations

from typing import Dict, Optional, Tuple

from ._util import copy_bytes, is_c0_or_c1
from .errors import ERROR_CODES, fail
from .model import PolyglotFinding, PolyglotResult, SniffMatch, SniffResult

_META = {
    "png": ("image/png", "PNG image", "image", ("png",)),
    "jpeg": ("image/jpeg", "JPEG image", "image", ("jpg", "jpeg")),
    "gif": ("image/gif", "GIF image", "image", ("gif",)),
    "webp": ("image/webp", "WebP image", "image", ("webp",)),
    "avif": ("image/avif", "AVIF image", "image", ("avif",)),
    "heif": ("image/heif", "HEIF image", "image", ("heic", "heif")),
    "bmp": ("image/bmp", "BMP image", "image", ("bmp",)),
    "ico": ("image/x-icon", "Windows icon", "image", ("ico",)),
    "tiff": ("image/tiff", "TIFF image", "image", ("tif", "tiff")),
    "pdf": ("application/pdf", "PDF document", "document", ("pdf",)),
    "zip": ("application/zip", "ZIP archive", "archive", ("zip",)),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "DOCX document", "document", ("docx",)),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "XLSX spreadsheet", "document", ("xlsx",)),
    "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "PPTX presentation", "document", ("pptx",)),
    "jar": ("application/java-archive", "Java archive", "executable", ("jar",)),
    "apk": ("application/vnd.android.package-archive", "Android package", "executable", ("apk",)),
    "gzip": ("application/gzip", "gzip compressed data", "archive", ("gz",)),
    "bzip2": ("application/x-bzip2", "bzip2 compressed data", "archive", ("bz2",)),
    "xz": ("application/x-xz", "xz compressed data", "archive", ("xz",)),
    "zstd": ("application/zstd", "zstd compressed data", "archive", ("zst",)),
    "7z": ("application/x-7z-compressed", "7z archive", "archive", ("7z",)),
    "tar": ("application/x-tar", "tar archive", "archive", ("tar",)),
    "rar": ("application/vnd.rar", "RAR archive", "archive", ("rar",)),
    "mp3": ("audio/mpeg", "MP3 audio", "media", ("mp3",)),
    "mp4": ("video/mp4", "MP4 media", "media", ("mp4", "m4v")),
    "webm": ("video/webm", "WebM media", "media", ("webm",)),
    "matroska": ("video/x-matroska", "Matroska media", "media", ("mkv",)),
    "ogg": ("application/ogg", "Ogg media", "media", ("ogg", "oga", "ogv")),
    "wav": ("audio/wav", "WAV audio", "media", ("wav",)),
    "flac": ("audio/flac", "FLAC audio", "media", ("flac",)),
    "wasm": ("application/wasm", "WebAssembly module", "executable", ("wasm",)),
    "elf": ("application/x-elf", "ELF executable", "executable", ("elf", "so", "bin")),
    "macho": ("application/x-mach-binary", "Mach-O executable", "executable", ("macho", "dylib")),
    "pe": ("application/x-msdos-program", "MZ or PE executable", "executable", ("exe", "dll", "com", "scr")),
    "java-class": ("application/x-java-class", "Java class file", "executable", ("class",)),
    "sqlite": ("application/vnd.sqlite3", "SQLite database", "data", ("sqlite", "sqlite3", "db")),
    "text": ("text/plain", "plain text", "text", ("txt", "text", "csv", "md", "log")),
    "html": ("text/html", "HTML document", "markup", ("html", "htm")),
    "svg": ("image/svg+xml", "SVG document", "markup", ("svg",)),
    "xml": ("application/xml", "XML document", "markup", ("xml",)),
    "php": ("application/x-php", "PHP script", "script", ("php", "phtml")),
    "shebang": ("text/x-shellscript", "shebang script", "script", ("sh", "bash", "zsh", "py", "pl", "rb")),
}

MAGIC_SIGNATURES = tuple(
    SniffMatch(type_name, row[0], row[1], row[2], 0)
    for type_name, row in sorted(_META.items())
)


def _meta(type_name: str) -> Tuple[str, str, str, str, Tuple[str, ...]]:
    row = _META[type_name]
    return type_name, row[0], row[1], row[2], row[3]


def _ascii_at(data: bytes, start: int, length: int) -> str:
    if start < 0 or start + length > len(data):
        return ""
    return data[start : start + length].decode("latin-1")


def _find_ascii_ci(data: bytes, needle: str, start: int, end: int) -> int:
    bounded_start = max(0, start)
    bounded_end = min(len(data), end)
    if bounded_start >= bounded_end:
        return -1
    position = data[bounded_start:bounded_end].lower().find(needle.encode("ascii").lower())
    return -1 if position == -1 else bounded_start + position


def _zip_subtype(data: bytes) -> str:
    end = min(len(data), 2048)
    if _find_ascii_ci(data, "androidmanifest.xml", 0, end) != -1 or _find_ascii_ci(data, "classes.dex", 0, end) != -1:
        return "apk"
    if _find_ascii_ci(data, "word/", 0, end) != -1:
        return "docx"
    if _find_ascii_ci(data, "xl/", 0, end) != -1:
        return "xlsx"
    if _find_ascii_ci(data, "ppt/", 0, end) != -1:
        return "pptx"
    if _find_ascii_ci(data, "meta-inf/manifest.mf", 0, end) != -1:
        return "jar"
    return "zip"


def _markup_candidate(data: bytes) -> Optional[str]:
    index = 0
    if data.startswith(b"\xef\xbb\xbf"):
        index = 3
    skipped = 0
    while index < len(data) and skipped < 512 and data[index] in (32, 9, 10, 13):
        index += 1
        skipped += 1
    prefix = data[index : min(len(data), index + 512)].lower()
    if prefix.startswith(b"<?php"):
        return "php"
    if prefix.startswith(b"<?xml"):
        return "svg" if prefix.find(b"<svg") != -1 else "xml"
    if prefix.startswith(b"<svg"):
        return "svg"
    for tag in (b"<!doctype", b"<html", b"<script", b"<iframe"):
        if prefix.startswith(tag):
            return "html"
    return None


def _text_controls_valid(text: str, allow_formfeed: bool = True) -> bool:
    if len(text) == 0:
        return False
    allowed = {9, 10, 13}
    if allow_formfeed:
        allowed.add(12)
    for char in text:
        codepoint = ord(char)
        if is_c0_or_c1(codepoint) and codepoint not in allowed:
            return False
    return True


def _valid_utf16_text(data: bytes, encoding: str) -> bool:
    try:
        text = data.decode(encoding, "strict")
    except UnicodeDecodeError:
        return False
    return _text_controls_valid(text, allow_formfeed=False)


def _valid_utf8_text(data: bytes) -> bool:
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False
    return _text_controls_valid(text, allow_formfeed=True)


def _detect_primary(data: bytes) -> Tuple[str, str, str, str, Tuple[str, ...]]:
    if len(data) == 0:
        return "empty", "application/octet-stream", "empty input", "empty", ()
    markup = _markup_candidate(data)
    if markup is not None:
        return _meta(markup)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return _meta("png")
    if data.startswith(b"\xff\xd8\xff"):
        return _meta("jpeg")
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return _meta("gif")
    if data.startswith(b"RIFF") and _ascii_at(data, 8, 4) == "WEBP":
        return _meta("webp")
    if data.startswith(b"RIFF") and _ascii_at(data, 8, 4) == "WAVE":
        return _meta("wav")
    if _ascii_at(data, 4, 4) == "ftyp":
        brand = _ascii_at(data, 8, 4).lower()
        compatible = data[16:64].decode("latin-1", "ignore").lower() if len(data) >= 16 else ""
        brands = {brand}
        for offset in range(0, max(0, len(compatible) - 3), 4):
            brands.add(compatible[offset : offset + 4])
        if brands & {"avif", "avis"}:
            return _meta("avif")
        if brands & {"heic", "heix", "hevc", "hevx", "mif1", "msf1"}:
            return _meta("heif")
        if brands & {"isom", "iso2", "mp41", "mp42", "m4v ", "mmp4", "avc1"}:
            return _meta("mp4")
    if data.startswith(b"BM"):
        return _meta("bmp")
    if data.startswith(b"\x00\x00\x01\x00"):
        return _meta("ico")
    if data.startswith(b"II*\x00") or data.startswith(b"MM\x00*"):
        return _meta("tiff")
    if data.startswith(b"%PDF-"):
        return _meta("pdf")
    if data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06") or data.startswith(b"PK\x07\x08"):
        return _meta(_zip_subtype(data))
    if data.startswith(b"\x1f\x8b"):
        return _meta("gzip")
    if data.startswith(b"BZh") and len(data) > 3 and 49 <= data[3] <= 57:
        return _meta("bzip2")
    if data.startswith(b"\xfd7zXZ\x00"):
        return _meta("xz")
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return _meta("zstd")
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return _meta("7z")
    if len(data) >= 262 and _ascii_at(data, 257, 5) == "ustar":
        return _meta("tar")
    if data.startswith(b"Rar!") and len(data) >= 7 and data[4] == 0x1A and data[5] == 0x07 and data[6] in (0x00, 0x01):
        return _meta("rar")
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        header = data[:512].lower()
        if b"webm" in header:
            return _meta("webm")
        return _meta("matroska")
    if data.startswith(b"OggS"):
        return _meta("ogg")
    if data.startswith(b"fLaC"):
        return _meta("flac")
    if data.startswith(b"\x00asm"):
        return _meta("wasm")
    if data.startswith(b"\x7fELF"):
        return _meta("elf")
    if data.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
        return _meta("macho")
    if data.startswith(b"MZ"):
        return _meta("pe")
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return _meta("java-class")
    if data.startswith(b"SQLite format 3") and len(data) >= 16 and data[15] == 0:
        return _meta("sqlite")
    if data.startswith(b"#!"):
        return _meta("shebang")
    if data.startswith(b"\xff\xfe") and _valid_utf16_text(data[2:], "utf-16-le"):
        return _meta("text")
    if data.startswith(b"\xfe\xff") and _valid_utf16_text(data[2:], "utf-16-be"):
        return _meta("text")
    if data.startswith(b"ID3") or (len(data) >= 2 and data[0] == 0xFF and (data[1] & 0xE0) == 0xE0 and (data[1] & 0x06) != 0):
        return _meta("mp3")
    if _valid_utf8_text(data):
        return _meta("text")
    return "unknown", "application/octet-stream", "unrecognized binary data", "unknown", ()


_POLYGLOT_NEEDLES = (
    {"id": "html-script", "mime": "text/html", "family": "markup", "needle": b"<script", "insensitive": True},
    {"id": "html-tag", "mime": "text/html", "family": "markup", "needle": b"<html", "insensitive": True},
    {"id": "svg", "mime": "image/svg+xml", "family": "markup", "needle": b"<svg", "insensitive": True},
    {"id": "iframe", "mime": "text/html", "family": "markup", "needle": b"<iframe", "insensitive": True},
    {"id": "doctype", "mime": "text/html", "family": "markup", "needle": b"<!doctype", "insensitive": True},
    {"id": "php", "mime": "application/x-php", "family": "script", "needle": b"<?php", "insensitive": True},
    {"id": "pdf", "mime": "application/pdf", "family": "document", "needle": b"%PDF-", "insensitive": False},
    {"id": "zip", "mime": "application/zip", "family": "archive", "needle": b"PK\x03\x04", "insensitive": False},
    {"id": "elf", "mime": "application/x-elf", "family": "executable", "needle": b"\x7fELF", "insensitive": False},
    {"id": "wasm", "mime": "application/wasm", "family": "executable", "needle": b"\x00asm", "insensitive": False},
    {"id": "java-class", "mime": "application/x-java-class", "family": "executable", "needle": b"\xca\xfe\xba\xbe", "insensitive": False},
    {"id": "pe", "mime": "application/x-msdos-program", "family": "executable", "needle": b"MZ", "insensitive": False, "require_pe_context": True},
    {"id": "macho32be", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xfe\xed\xfa\xce", "insensitive": False},
    {"id": "macho64be", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xfe\xed\xfa\xcf", "insensitive": False},
    {"id": "macho32le", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xce\xfa\xed\xfe", "insensitive": False},
    {"id": "macho64le", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xcf\xfa\xed\xfe", "insensitive": False},
    {"id": "png", "mime": "image/png", "family": "image", "needle": b"\x89PNG\r\n\x1a\n", "insensitive": False},
    {"id": "gif", "mime": "image/gif", "family": "image", "needle": b"GIF89a", "insensitive": False},
)


def _has_pe_context(data: bytes, position: int) -> bool:
    if position + 64 > len(data):
        return False
    pe_offset = data[position + 60] | (data[position + 61] << 8) | (data[position + 62] << 16) | (data[position + 63] << 24)
    if pe_offset > 0 and pe_offset < 1024 and position + pe_offset + 4 <= len(data):
        at = position + pe_offset
        if data[at : at + 4] == b"PE\x00\x00":
            return True
    return data[position : min(len(data), position + 256)].lower().find(b"this program") != -1


def _scan_needle(data: bytes, item: dict, start: int, end: int) -> int:
    needle = item["needle"]
    if item.get("insensitive"):
        position = _find_ascii_ci(data, needle.decode("latin-1"), start, end)
        return position
    bounded_end = min(len(data), end)
    position = data.find(needle, max(0, start), bounded_end)
    while position != -1 and item.get("require_pe_context"):
        if _has_pe_context(data, position):
            return position
        position = data.find(needle, position + 1, bounded_end)
    return position


def _ignore_candidate(primary_type: str, primary_family: str, candidate: dict, position: int) -> bool:
    if position <= 0:
        return True
    if primary_type == candidate["id"]:
        return True
    if primary_family == "archive" and candidate["family"] == "archive":
        return True
    if primary_family == "markup" and candidate["family"] == "markup":
        return True
    if primary_family in ("script", "executable") and candidate["family"] in ("script", "executable"):
        return True
    return False


def _scan_polyglot(data: bytes, primary_type: str, primary_family: str, window_bytes: int) -> Tuple[PolyglotFinding, ...]:
    findings = []
    window = max(16, min(window_bytes, len(data)))
    ranges = [(0, window, "header")]
    if len(data) > window:
        ranges.append((max(window, len(data) - window), len(data), "trailer"))
    seen = set()
    for start, end, region in ranges:
        for item in _POLYGLOT_NEEDLES:
            position = _scan_needle(data, item, start, end)
            if position == -1:
                continue
            if _ignore_candidate(primary_type, primary_family, item, position):
                continue
            key = (item["id"], position)
            if key in seen:
                continue
            seen.add(key)
            findings.append(PolyglotFinding(item["id"], item["mime"], item["family"], position, region))
    findings.sort(key=lambda item: (item.offset, item.type))
    return tuple(findings)


def sniff_bytes(input_value: object, *, max_bytes: int = 10 * 1024 * 1024, polyglot_window_bytes: int = 4096) -> SniffResult:
    """Recognize a file by magic bytes and scan bounded edges for polyglots."""

    if type(max_bytes) is not int or max_bytes < 1:
        fail(ERROR_CODES["INVALID_POLICY"], "max_bytes must be a positive integer")
    if type(polyglot_window_bytes) is not int or polyglot_window_bytes < 16:
        fail(ERROR_CODES["INVALID_POLICY"], "polyglot_window_bytes must be an integer of at least 16")
    data = copy_bytes(input_value, max_bytes)
    primary_type, mime, label, family, extensions = _detect_primary(data)
    recognized = primary_type not in ("unknown", "empty")
    matches = []
    if recognized:
        matches.append(SniffMatch(primary_type, mime, label, family, 0))
        if primary_type in ("docx", "xlsx", "pptx", "jar", "apk"):
            zip_row = _META["zip"]
            matches.append(SniffMatch("zip", zip_row[0], zip_row[1], zip_row[2], 0))
    polyglot_findings = _scan_polyglot(data, primary_type, family, polyglot_window_bytes)
    polyglot = PolyglotResult(len(polyglot_findings) > 0, polyglot_window_bytes, polyglot_findings)
    return SniffResult(
        recognized,
        primary_type,
        mime,
        label,
        family,
        extensions[0] if extensions else "",
        extensions,
        len(data),
        tuple(matches),
        polyglot,
    )
