# pymimecage

`pymimecage` is a zero-dependency Python 3.9+ security library for file upload
and download boundaries. It combines strict RFC 9110 Content-Type parsing,
pure-Python magic-byte recognition, bounded polyglot detection, filename
spoofing checks, and RFC 6266/RFC 5987 Content-Disposition auditing.

It is designed for FastAPI, Django, Flask, storage bucket ingestion, CDN
origin validation, and download APIs that must not trust a browser-supplied
MIME type or filename.

## What it blocks

- MIME-sniffing XSS and active content uploads, including HTML, SVG, XML,
  JavaScript, and Flash types.
- File-type spoofing where `image/png` is claimed but the bytes are HTML,
  an executable, PDF, ZIP, or another type.
- Polyglot files such as GIFAR-style GIF+ZIP, PNG+PHP, JPEG+HTML or ZIP,
  PDFs hidden behind a leading binary preamble, active script hidden in
  compressed PNG text chunks or compressed ZIP entries, and PDF JavaScript
  action names.
- Duplicate Content-Type parameters such as two conflicting `charset` values.
- UTF-7, ISO-2022-JP, and HZ-GB-2312 charset XSS and stateful encoding attacks.
- Multipart boundary smuggling and missing multipart boundaries.
- CRLF, NUL, C0/C1 control, bidi control, Unicode whitespace, and oversized
  header injection attempts.
- Literal and percent-encoded path traversal, Windows drive and alternate-data-stream
  separators, double-extension names such as `invoice.pdf.exe`, trailing dots and spaces,
  Windows device names, and RTLO filename reversal.
- `filename`/`filename*` divergence attacks in Content-Disposition.
- Inline serving of active or executable download types when policy forbids it.

## Install

```bash
python3 -m pip install pymimecage
```

For source checkout development:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Quick start

```python
from pymimecage import audit_upload, is_safe_upload

png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

report = audit_upload(
    png,
    content_type="image/png",
    filename="avatar.png",
    policy="avatar",
)
assert report.ok
assert is_safe_upload(png, content_type="image/png", filename="avatar.png", policy="avatar")

hostile = b"GIF89a" + b"\x00" * 24 + b"PK\x03\x04" + b"zip payload"
report = audit_upload(hostile, content_type="image/gif", filename="avatar.gif")
assert not report.ok
for item in report.findings:
    print(item.code, item.message, item.offset)
```

## Content-Type API

```python
from pymimecage import audit_content_type, format_content_type, parse_content_type

parsed = parse_content_type('Text/Plain; Charset=UTF-8; x-note="a b"')
assert parsed.media_type == "text/plain"
assert format_content_type(parsed) == 'text/plain; charset=UTF-8; x-note="a b"'

report = audit_content_type("text/html", policy="strict")
assert not report.ok
```

The parser is deliberately strict. It is ASCII-only, bounded, linear, rejects
duplicate parameters, rejects malformed quoted strings, rejects wildcard
content types, and does not accept whitespace around `=`.

## Magic-byte API

```python
from pymimecage import sniff_bytes

result = sniff_bytes(b"%PDF-1.7\n")
assert result.type == "pdf"
assert result.mime == "application/pdf"
assert result.family == "document"
```

The recognizer covers common raster images, documents, ZIP-derived formats,
compressed archives, audio and video containers, executables, scripts, SQLite,
and UTF-8/UTF-16 text. ZIP-derived documents are disambiguated from executable
JAR/APK containers by structural central-directory entries rather than raw
substring matches. Polyglot scanning is linear over the caller-bounded input,
with finding regions reported as header, body, or trailer. Decompression of
PNG textual chunks and ZIP entries is bounded for memory and output size; this
is a conservative container boundary, not a complete parser or decompression
oracle for those formats.

## Content-Disposition API

```python
from pymimecage import audit_content_disposition, build_content_disposition

header = build_content_disposition("../../CON résumé.txt")
print(header)

report = audit_content_disposition(
    'attachment; filename="safe.txt"; filename*=UTF-8\'\'evil.html',
    content_type="text/plain",
)
assert not report.ok
```

`build_content_disposition` removes or neutralizes path separators, literal and
percent-encoded traversal text, Windows drive and alternate-data-stream separators,
control characters, bidi controls, quote and backslash smuggling, Windows device
names, trailing dots and spaces, and overlong names. RFC 5987 continuation
parameters are rejected rather than partially ignored. It emits both an
ASCII fallback `filename` and an RFC 5987 UTF-8 `filename*`.

## Policies

The four built-in immutable policies are:

- `STRICT_POLICY`: images, PDF, and plain text with exact magic and extension checks.
- `AVATAR_POLICY`: PNG, JPEG, GIF, and WebP with a small size cap.
- `DOCUMENT_POLICY`: PDF, text, CSV, DOCX, XLSX, and PPTX.
- `DOWNLOAD_POLICY`: broad download inspection with nosniff and attachment required.

Use `get_policy(name)` or pass the name as `policy=`. Use `policy.replace(...)`
to derive a custom immutable policy. `max_findings=0` is supported as a
zero-detail fail-closed mode: any underlying finding produces an explicit
truncation error instead of a pass.

## CLI

```bash
pymimecage sniff upload.bin --json
pymimecage audit-upload upload.bin --content-type image/png --filename avatar.png --policy avatar --json
pymimecage audit-content-type 'text/plain; charset=utf-8' --json
pymimecage audit-disposition 'attachment; filename="report.pdf"' --json
pymimecage safe-disposition --filename '../../report.pdf'
```

Input files and stdin are read with a hard byte cap. Stdin bytes are not stripped,
so hostile leading or trailing whitespace remains visible to the detector. CLI
output is terminal-neutralized for ANSI control, C0/C1 control, Unicode format
characters, bidi controls, and Unicode line separators.

## Immutability and memory safety model

Public policies, findings, parse results, sniff results, and audit results are
tuple-backed immutable objects. They have no instance dictionary or hidden
writable backing field, so direct `object.__setattr__` tampering fails. Nested
lists, dicts, and sets are recursively copied into tuples, immutable maps, or
frozensets. Recursive containers and excessive nesting are rejected.

`bytes`, `bytearray`, and one-dimensional contiguous byte-format `memoryview`
inputs are length-checked before copying. Non-byte formats, multidimensional
views, non-contiguous views, and inputs above the policy cap are rejected before
the scanner touches them. Caller-owned containers are never mutated or retained.

## Security boundary

No magic-byte library can prove that a complex file format is benign. This
library is a strict boundary control, not an antivirus engine or a full parser
for every container. Use it with defense in depth: store uploads outside the
web root, serve them from a separate host when possible, always send
`X-Content-Type-Options: nosniff`, use Content-Disposition correctly, and run
format-specific validators for formats you fully parse.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
python3 examples/basic_upload.py
python3 examples/header_security.py
python3 examples/polyglot_scan.py
python3 -m build
python3 scripts/check_dist.py dist
```

The package has zero runtime dependencies. Building distribution artifacts uses
the standard `build` frontend in development only.
