"""Finding construction and fail-closed audit report finalization."""
from __future__ import annotations

from typing import Iterable, Optional

from ._frozen import deep_freeze
from .errors import ERROR_CODES, MimeCageError
from .model import AuditResult, Finding


def finding(code: str, message: str, detail=None, offset: Optional[int] = None, severity: str = "error") -> Finding:
    return Finding(code, message, severity, detail, offset)


def error_to_finding(error: BaseException, fallback_code: str, fallback_message: str) -> Finding:
    if isinstance(error, MimeCageError):
        message = str(error)
        prefix = error.code + ": "
        if message.startswith(prefix):
            message = message[len(prefix) :]
        return Finding(error.code, message, "error", error.detail, error.offset)
    return Finding(fallback_code, fallback_message)


def finalize_audit_report(operation: str, policy_name: str, findings: Iterable[Finding], extra: dict = None, max_findings: int = 100) -> AuditResult:
    """Cap detail volume while never letting suppression turn into a pass.

    A zero cap means zero retained detail. If anything was found, one explicit
    truncation error is retained so the result still fails closed.
    """

    if type(max_findings) is not int or max_findings < 0:
        max_findings = 100
    incoming = list(findings)
    stored = []
    suppressed = 0
    for item in incoming:
        if len(stored) < max_findings:
            stored.append(item)
        else:
            suppressed += 1
    total_suppressed = suppressed
    if max_findings == 0 and incoming:
        total_suppressed = len(incoming)
    if (max_findings == 0 and incoming) or suppressed > 0:
        stored.append(
            Finding(
                ERROR_CODES["FINDINGS_TRUNCATED"],
                "detailed findings were suppressed; failing closed",
                "error",
                {"suppressed": total_suppressed},
            )
        )
    errors = sum(1 for item in stored if item.severity == "error")
    warnings = sum(1 for item in stored if item.severity == "warning")
    ok = errors == 0 and warnings == 0
    summary = {"errors": errors, "warnings": warnings, "suppressed": total_suppressed}
    details = deep_freeze({} if extra is None else extra)
    return AuditResult(operation, policy_name, ok, tuple(stored), summary, details)
