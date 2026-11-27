# Changelog

## 1.0.0 - 2026-11-27

Initial release.

- Strict RFC 9110 Content-Type parser, formatter, and audit API.
- Pure-Python magic-byte recognition for images, documents, archives, media,
  executables, scripts, databases, and text, with structural ZIP container
  disambiguation and strict ISO-BMFF brand validation.
- Linear full-buffer polyglot detection with bounded decoding of PNG textual
  chunks and ZIP entries, plus PDF JavaScript action detection.
- Combined upload audit across bytes, claimed MIME type, and filename.
- RFC 6266 and RFC 5987 Content-Disposition parser, auditor, and safe builder.
- Immutable tuple-backed policies, findings, parse results, and audit reports.
- Strict, avatar, document, and download policy presets.
- Zero-dependency CLI with bounded input reads and terminal-safe output.
