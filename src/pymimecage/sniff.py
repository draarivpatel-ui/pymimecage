"""Pure-Python magic-byte sniffing and bounded polyglot detection."""
from __future__ import annotations

import re
import zlib
from typing import Optional, Tuple

from ._util import copy_bytes
from .errors import ERROR_CODES, fail
from .model import PolyglotFinding, PolyglotResult, SniffMatch, SniffResult

_CONTROL_TEXT_RE = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")
_CONTROL_TEXT_NO_FORMFEED_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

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
    "odt": ("application/vnd.oasis.opendocument.text", "OpenDocument text", "document", ("odt",)),
    "ods": ("application/vnd.oasis.opendocument.spreadsheet", "OpenDocument spreadsheet", "document", ("ods",)),
    "odp": ("application/vnd.oasis.opendocument.presentation", "OpenDocument presentation", "document", ("odp",)),
    "epub": ("application/epub+zip", "EPUB document", "document", ("epub",)),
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
    "mov": ("video/quicktime", "QuickTime movie", "media", ("mov", "qt")),
    "avi": ("video/x-msvideo", "AVI video", "media", ("avi",)),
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
    "jsp": ("application/x-jsp", "JSP or server-side template", "script", ("jsp", "jspx", "asp", "aspx")),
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


def _u16le(data: bytes, offset: int) -> int:
    return data[offset] | (data[offset + 1] << 8)


def _u32le(data: bytes, offset: int) -> int:
    return data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24)


def _zip_eocd(data: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(data) < 22:
        return None
    signature = b"PK\x05\x06"
    position = data.rfind(signature)
    attempts = 0
    while position != -1 and attempts < 16:
        attempts += 1
        if position + 22 <= len(data):
            comment_length = _u16le(data, position + 20)
            if position + 22 + comment_length <= len(data):
                disk_number = _u16le(data, position + 4)
                central_disk = _u16le(data, position + 6)
                disk_entries = _u16le(data, position + 8)
                total_entries = _u16le(data, position + 10)
                central_size = _u32le(data, position + 12)
                central_offset = _u32le(data, position + 16)
                if (
                    disk_number == 0
                    and central_disk == 0
                    and disk_entries == total_entries
                    and total_entries != 0xFFFF
                    and central_size != 0xFFFFFFFF
                    and central_offset != 0xFFFFFFFF
                    and central_offset <= len(data)
                    and central_size <= len(data)
                    and central_offset + central_size <= len(data)
                    and central_offset + central_size <= position
                ):
                    return position, total_entries, central_offset, central_size
        position = data.rfind(signature, 0, position)
    return None


def _zip_inventory(data: bytes) -> Optional[Tuple[Tuple[bytes, ...], tuple, bool]]:
    located = _zip_eocd(data)
    if located is None:
        return None
    _, total_entries, central_offset, central_size = located
    if central_offset + central_size > len(data):
        return None
    cursor = central_offset
    entries = []
    names = []
    entry_limit = min(total_entries, 2048)
    truncated = total_entries > entry_limit
    for _ in range(entry_limit):
        if cursor + 46 > len(data) or data[cursor : cursor + 4] != b"PK\x01\x02":
            return None
        flags = _u16le(data, cursor + 8)
        method = _u16le(data, cursor + 10)
        compressed_size = _u32le(data, cursor + 20)
        uncompressed_size = _u32le(data, cursor + 24)
        name_length = _u16le(data, cursor + 28)
        extra_length = _u16le(data, cursor + 30)
        comment_length = _u16le(data, cursor + 32)
        local_offset = _u32le(data, cursor + 42)
        end = cursor + 46 + name_length + extra_length + comment_length
        if end > len(data) or end > central_offset + central_size:
            return None
        name = data[cursor + 46 : cursor + 46 + name_length]
        names.append(name)
        entries.append((name, flags, method, compressed_size, uncompressed_size, local_offset, cursor))
        cursor = end
    return tuple(names), tuple(entries), truncated


def _zip_read_entry(data: bytes, entry: tuple, output_cap: int) -> bytes:
    name, flags, method, compressed_size, uncompressed_size, local_offset, _ = entry
    del name, uncompressed_size
    if flags & 1 or method not in (0, 8) or compressed_size > len(data):
        return b""
    if local_offset + 30 > len(data) or data[local_offset : local_offset + 4] != b"PK\x03\x04":
        return b""
    name_length = _u16le(data, local_offset + 26)
    extra_length = _u16le(data, local_offset + 28)
    start = local_offset + 30 + name_length + extra_length
    end = start + compressed_size
    if start > len(data) or end > len(data):
        return b""
    compressed = data[start:end]
    if method == 0:
        return compressed[:output_cap]
    try:
        inflater = zlib.decompressobj(-15)
        return inflater.decompress(compressed, output_cap)
    except (zlib.error, ValueError):
        return b""


def _zip_entry_data_start(data: bytes, entry: tuple) -> int:
    local_offset = entry[5]
    if local_offset + 30 > len(data) or data[local_offset : local_offset + 4] != b"PK\x03\x04":
        return local_offset
    name_length = _u16le(data, local_offset + 26)
    extra_length = _u16le(data, local_offset + 28)
    return min(len(data), local_offset + 30 + name_length + extra_length)


def _zip_subtype(data: bytes) -> str:
    inventory = _zip_inventory(data)
    if inventory is None:
        return "zip"
    names, entries, _ = inventory
    lowered = set(name.lower() for name in names)
    if b"androidmanifest.xml" in lowered or b"classes.dex" in lowered:
        return "apk"
    if b"meta-inf/manifest.mf" in lowered:
        return "jar"
    if any(name.startswith(b"word/") for name in lowered):
        return "docx"
    if any(name.startswith(b"xl/") for name in lowered):
        return "xlsx"
    if any(name.startswith(b"ppt/") for name in lowered):
        return "pptx"
    mimetype_entry = None
    for entry in entries:
        if entry[0].lower() == b"mimetype":
            mimetype_entry = entry
            break
    mimetype = b""
    if mimetype_entry is not None:
        mimetype = _zip_read_entry(data, mimetype_entry, 256).strip().lower()
    if mimetype == b"application/epub+zip" or (b"mimetype" in lowered and b"meta-inf/container.xml" in lowered):
        return "epub"
    if mimetype == b"application/vnd.oasis.opendocument.text":
        return "odt"
    if mimetype == b"application/vnd.oasis.opendocument.spreadsheet":
        return "ods"
    if mimetype == b"application/vnd.oasis.opendocument.presentation":
        return "odp"
    if b"mimetype" in lowered and b"content.xml" in lowered:
        return "odt"
    return "zip"


def _strip_markup_noise(text: str) -> str:
    index = 0
    if text.startswith("\ufeff"):
        index = 1
    while index < len(text):
        while index < len(text) and text[index].isspace():
            index += 1
        if text.startswith("<!--", index):
            end = text.find("-->", index + 4)
            if end == -1:
                return text[index:].lower()
            index = end + 3
            continue
        break
    return text[index:].lower()


def _markup_type_from_text(text: str) -> Optional[str]:
    prefix = _strip_markup_noise(text)
    if prefix.startswith("<?php"):
        return "php"
    if prefix.startswith("<%"):
        return "jsp"
    if prefix.startswith("<?xml"):
        close = prefix.find("?>", 5)
        if close != -1:
            rest = _strip_markup_noise(prefix[close + 2 :])
            if rest.startswith("<svg"):
                return "svg"
            if rest.startswith("<html") or rest.startswith("<script") or rest.startswith("<iframe") or rest.startswith("<!doctype"):
                return "html"
            return "xml"
        return "svg" if "<svg" in prefix[:2048] else "xml"
    if prefix.startswith("<svg"):
        return "svg"
    if prefix.startswith("<!doctype") or prefix.startswith("<html") or prefix.startswith("<script") or prefix.startswith("<iframe"):
        return "html"
    return None


def _markup_candidate(data: bytes) -> Optional[str]:
    prefix_size = min(len(data), 8192)
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        encoding = "utf-16-le" if data.startswith(b"\xff\xfe") else "utf-16-be"
        payload = data[2:prefix_size]
        if len(payload) % 2:
            payload = payload[:-1]
        try:
            text = payload.decode(encoding, "strict")
        except UnicodeDecodeError:
            text = payload.decode(encoding, "ignore")
        return _markup_type_from_text(text)
    payload = data[:prefix_size]
    if payload.startswith(b"\xef\xbb\xbf"):
        payload = payload[3:]
    return _markup_type_from_text(payload.decode("latin-1"))


def _text_controls_valid(text: str, allow_formfeed: bool = True) -> bool:
    if len(text) == 0:
        return False
    pattern = _CONTROL_TEXT_RE if allow_formfeed else _CONTROL_TEXT_NO_FORMFEED_RE
    return pattern.search(text) is None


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


def _iso_bmff_type(data: bytes) -> Optional[str]:
    if len(data) < 16 or _ascii_at(data, 4, 4) != "ftyp":
        return None
    box_size = int.from_bytes(data[0:4], "big")
    if box_size < 16 or box_size > len(data):
        return None
    brand_bytes = data[8:12]
    if any(byte < 32 or byte > 126 for byte in brand_bytes):
        return None
    brand = brand_bytes.decode("latin-1").lower()
    compatible_bytes = data[16:box_size]
    brands = {brand}
    for offset in range(0, len(compatible_bytes) - 3, 4):
        piece = compatible_bytes[offset : offset + 4]
        if any(byte < 32 or byte > 126 for byte in piece):
            continue
        brands.add(piece.decode("latin-1").lower())
    if brands & {"avif", "avis"}:
        return "avif"
    if brands & {"heic", "heix", "hevc", "hevx", "mif1", "msf1"}:
        return "heif"
    if brands & {"qt  "}:
        return "mov"
    if brands & {"isom", "iso2", "mp41", "mp42", "m4v ", "mmp4", "avc1"}:
        return "mp4"
    return None


def _is_macho_fat(data: bytes) -> bool:
    if data.startswith((b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")):
        return True
    if not data.startswith(b"\xca\xfe\xba\xbe") or len(data) < 8:
        return False
    architecture_count = int.from_bytes(data[4:8], "big")
    return 1 <= architecture_count <= 32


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
    if data.startswith(b"RIFF") and _ascii_at(data, 8, 4) == "AVI ":
        return _meta("avi")
    iso_type = _iso_bmff_type(data)
    if iso_type is not None:
        return _meta(iso_type)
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
    if _is_macho_fat(data) or data.startswith((b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")):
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
    {"id": "pdf-javascript", "mime": "application/x-javascript", "family": "script", "needle": b"/JavaScript", "insensitive": False, "require_pdf_context": True},
    {"id": "pdf-js", "mime": "application/x-javascript", "family": "script", "needle": b"/JS", "insensitive": False, "require_pdf_context": True},
    {"id": "pdf", "mime": "application/pdf", "family": "document", "needle": b"%PDF-", "insensitive": False},
    {"id": "zip", "mime": "application/zip", "family": "archive", "needle": b"PK\x03\x04", "insensitive": False},
    {"id": "elf", "mime": "application/x-elf", "family": "executable", "needle": b"\x7fELF", "insensitive": False},
    {"id": "wasm", "mime": "application/wasm", "family": "executable", "needle": b"\x00asm", "insensitive": False},
    {"id": "java-class", "mime": "application/x-java-class", "family": "executable", "needle": b"\xca\xfe\xba\xbe", "insensitive": False},
    {"id": "pe", "mime": "application/x-msdos-program", "family": "executable", "needle": b"PE\x00\x00", "insensitive": False},
    {"id": "macho32be", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xfe\xed\xfa\xce", "insensitive": False},
    {"id": "macho64be", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xfe\xed\xfa\xcf", "insensitive": False},
    {"id": "macho32le", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xce\xfa\xed\xfe", "insensitive": False},
    {"id": "macho64le", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xcf\xfa\xed\xfe", "insensitive": False},
    {"id": "macho-fat", "mime": "application/x-mach-binary", "family": "executable", "needle": b"\xca\xfe\xba\xbe", "insensitive": False},
    {"id": "png", "mime": "image/png", "family": "image", "needle": b"\x89PNG\r\n\x1a\n", "insensitive": False},
    {"id": "gif", "mime": "image/gif", "family": "image", "needle": b"GIF89a", "insensitive": False},
)


def _scan_needle(data: bytes, item: dict, start: int, end: int, lowered_data: bytes = None) -> int:
    needle = item["needle"]
    bounded_end = min(len(data), end)
    bounded_start = max(0, start)
    if bounded_start >= bounded_end:
        return -1
    if item.get("insensitive"):
        haystack = lowered_data if lowered_data is not None and len(lowered_data) == len(data) else data.lower()
        position = haystack.find(needle.lower(), bounded_start, bounded_end)
        return position
    position = data.find(needle, bounded_start, bounded_end)
    if not item.get("require_pdf_context"):
        return position
    pdf_position = data.find(b"%PDF-", bounded_start, bounded_end)
    if pdf_position == -1:
        return -1
    if position != -1 and position > pdf_position:
        return position
    return data.find(needle, pdf_position + 1, bounded_end)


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


def _region_for(position: int, size: int, window: int) -> str:
    if position < window:
        return "header"
    if position >= max(window, size - window):
        return "trailer"
    return "body"


def _png_compressed_text_payloads(data: bytes) -> Tuple[Tuple[bytes, int], ...]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ()
    output = []
    total_output = 0
    offset = 8
    chunks = 0
    while chunks < 256 and offset + 12 <= len(data):
        length = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        payload_start = offset + 8
        payload_end = payload_start + length
        if length < 0 or payload_end + 4 > len(data):
            break
        payload = data[payload_start:payload_end]
        compressed = None
        if chunk_type == b"zTXt":
            separator = payload.find(b"\x00")
            if separator != -1 and separator + 2 < len(payload) and payload[separator + 1] == 0:
                compressed = payload[separator + 2 :]
        elif chunk_type == b"iTXt":
            separator = payload.find(b"\x00")
            if separator != -1 and separator + 3 < len(payload) and payload[separator + 1] == 1 and payload[separator + 2] == 0:
                rest = separator + 3
                language_end = payload.find(b"\x00", rest)
                if language_end != -1:
                    translated_end = payload.find(b"\x00", language_end + 1)
                    if translated_end != -1:
                        compressed = payload[translated_end + 1 :]
        if compressed:
            try:
                inflater = zlib.decompressobj()
                expanded = inflater.decompress(compressed, min(65536, max(1, 262144 - total_output)))
                if expanded:
                    total_output += len(expanded)
                    output.append((expanded, payload_start))
            except (zlib.error, ValueError):
                pass
        if total_output >= 262144:
            break
        offset = payload_end + 4
        chunks += 1
    return tuple(output)


def _zip_embedded_candidates(data: bytes) -> Tuple[Tuple[dict, int], ...]:
    if not data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return ()
    inventory = _zip_inventory(data)
    if inventory is None:
        return ()
    _, entries, _ = inventory
    output = []
    total_output = 0
    active_extensions = (b".html", b".htm", b".xhtml", b".xht", b".svg", b".js", b".mjs")
    for index, entry in enumerate(entries[:64]):
        name = entry[0].lower()
        if name.endswith(active_extensions):
            position = data.find(entry[0])
            output.append(({"id": "zip-active-entry", "mime": "text/html", "family": "markup"}, max(0, position)))
        if index >= 32 or total_output >= 262144:
            continue
        payload = _zip_read_entry(data, entry, min(65536, max(1, 262144 - total_output)))
        if not payload:
            continue
        total_output += len(payload)
        data_start = _zip_entry_data_start(data, entry)
        lowered_payload = payload.lower()
        for item in _POLYGLOT_NEEDLES:
            position = _scan_needle(payload, item, 0, len(payload), lowered_payload)
            if position != -1:
                output.append((item, data_start + position))
        if len(output) >= 64:
            break
    return tuple(output[:64])


def _scan_polyglot(data: bytes, primary_type: str, primary_family: str, window_bytes: int) -> Tuple[PolyglotFinding, ...]:
    findings = []
    window = max(16, min(window_bytes, len(data)))
    seen = set()

    def accept(item: dict, position: int) -> None:
        if position == -1 or _ignore_candidate(primary_type, primary_family, item, position):
            return
        key = (item["id"], position)
        if key in seen or len(findings) >= 96:
            return
        seen.add(key)
        findings.append(PolyglotFinding(item["id"], item["mime"], item["family"], position, _region_for(position, len(data), window)))

    lowered_data = data.lower()
    for item in _POLYGLOT_NEEDLES:
        accept(item, _scan_needle(data, item, 0, len(data), lowered_data))
    for payload, payload_offset in _png_compressed_text_payloads(data):
        lowered_payload = payload.lower()
        for item in _POLYGLOT_NEEDLES:
            if _scan_needle(payload, item, 0, len(payload), lowered_payload) != -1:
                accept(item, payload_offset)
    for item, position in _zip_embedded_candidates(data):
        accept(item, position)
    findings.sort(key=lambda item: (item.offset, item.type))
    return tuple(findings)


def sniff_bytes(input_value: object, *, max_bytes: int = 10 * 1024 * 1024, polyglot_window_bytes: int = 4096) -> SniffResult:
    """Recognize a file by magic bytes and scan bounded input for polyglots."""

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
        if primary_type in ("docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "jar", "apk"):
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
