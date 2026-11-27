# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pymimecage/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pymimecage version or commit.
- The Python version and operating system.
- A minimal reproducer, claimed header values, filename and relevant bytes or byte-generation script.
- The policy used, expected security property and observed result.
- A short assessment of impact and any preconditions.

Do not include real secrets, personal data, customer data or third-party private data in a report.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

The security boundary covers MIME type confusion, magic-byte spoofing, polyglot construction, header injection, filename spoofing, Content-Type parameter confusion and Content-Disposition divergence.

In scope:

- Bypasses that make a hostile file appear to be an allowed type.
- Polyglot or magic-byte confusion not detected within documented input limits.
- Header injection, parameter confusion or Unicode filename spoofing.
- Divergence between sniffed type, declared type and disposition that defeats the audit result.
- Crashes, unbounded memory use or uncaught exceptions caused by hostile input.

Out of scope:

- Format-specific semantic exploits inside a fully parsed file format that require a dedicated format validator.
- Vulnerabilities in applications that ignore audit failures or use attacker-controlled metadata after rejection.
- Filesystem, storage bucket or CDN behavior outside the documented boundary checks.

## Security design notes

pymimecage is a boundary library. It does not trust browser-supplied MIME types or filenames, and it does not execute or render file content.
