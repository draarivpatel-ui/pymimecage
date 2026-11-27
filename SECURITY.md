# Security Policy

## Supported versions

Security fixes are applied to the latest release line.

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Reporting a vulnerability

Please do not open a public issue for a vulnerability that can plausibly be
exploited in a production upload or download boundary. Report it privately
through the repository's GitHub Security Advisories page.

Include a minimal reproducer, the claimed header values, the filename, the
relevant bytes or a byte-generation script, the policy used, and the impact.
Do not include real secrets, personal data, or third-party private data.

## Scope

The security boundary covers MIME type confusion, magic-byte spoofing,
polyglot construction, header injection, filename spoofing, Content-Type
parameter confusion, and Content-Disposition divergence. Format-specific
semantic exploits inside a fully parsed file format may require a dedicated
format validator in addition to this boundary library.
