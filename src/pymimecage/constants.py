"""Shared security constants for pymimecage."""
from __future__ import annotations

VERSION = "1.0.0"

ACTIVE_MIME_TYPES = frozenset({
    "text/html",
    "application/xhtml+xml",
    "image/svg+xml",
    "text/xml",
    "application/xml",
    "application/javascript",
    "text/javascript",
    "application/ecmascript",
    "text/ecmascript",
    "application/x-javascript",
    "application/x-shockwave-flash",
})

EXECUTABLE_MIME_TYPES = frozenset({
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-executable",
    "application/x-elf",
    "application/x-mach-binary",
    "application/x-dosexec",
    "application/wasm",
    "application/java-archive",
    "application/vnd.android.package-archive",
    "application/x-java-class",
    "application/x-sh",
    "application/x-php",
    "text/x-php",
    "text/x-shellscript",
})

DANGEROUS_CHARSETS = frozenset({
    "utf-7",
    "utf7",
    "unicode-1-1-utf-7",
    "x-unicode-2-0-utf-7",
    "iso-2022-jp",
    "iso-2022-jp-1",
    "iso-2022-jp-2",
    "hz-gb-2312",
    "hz-gb2312",
})
