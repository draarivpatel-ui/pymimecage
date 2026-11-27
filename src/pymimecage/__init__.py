"""pymimecage: zero-dependency MIME, magic-byte, and header security."""
from __future__ import annotations

__version__ = "1.0.0"
PYMIMECAGE_VERSION = __version__

from .constants import ACTIVE_MIME_TYPES, DANGEROUS_CHARSETS, EXECUTABLE_MIME_TYPES, INLINE_ACTIVE_MIME_TYPES
from .content_type import audit_content_type, format_content_type, parse_content_type
from .disposition import (
    audit_content_disposition,
    build_content_disposition,
    decode_rfc5987_value,
    encode_rfc5987_value,
    parse_content_disposition,
)
from .errors import CODE, ERROR_CODES, PYMIMECAGE_ERROR_CODES, MimeCageError
from .filename import inspect_filename, sanitize_filename
from .model import (
    AuditResult,
    FilenameInspection,
    FilenameSanitizeResult,
    Finding,
    ParsedContentDisposition,
    ParsedContentType,
    PolyglotFinding,
    PolyglotResult,
    RFC5987Value,
    SniffMatch,
    SniffResult,
)
from .policy import (
    AVATAR_POLICY,
    DEFAULT_POLICY,
    DOCUMENT_POLICY,
    DOWNLOAD_POLICY,
    MIME_POLICIES,
    STRICT_POLICY,
    MimePolicy,
    create_policy,
    get_policy,
    resolve_policy,
)
from .sniff import MAGIC_SIGNATURES, sniff_bytes
from .upload import audit_upload, is_safe_upload


class MimeCage:
    """Reusable policy-bound facade for upload and header audits."""

    def __init__(self, policy=None) -> None:
        self.policy = resolve_policy(policy)

    def sniff(self, data, **options) -> SniffResult:
        options.setdefault("max_bytes", self.policy.max_bytes)
        options.setdefault("polyglot_window_bytes", self.policy.polyglot_window_bytes)
        return sniff_bytes(data, **options)

    def audit_upload(self, data, *, content_type=None, filename=None, **overrides) -> AuditResult:
        policy = self.policy.replace(**overrides) if overrides else self.policy
        return audit_upload(data, content_type=content_type, filename=filename, policy=policy)

    def is_safe_upload(self, data, *, content_type=None, filename=None, **overrides) -> bool:
        policy = self.policy.replace(**overrides) if overrides else self.policy
        return is_safe_upload(data, content_type=content_type, filename=filename, policy=policy)

    def audit_content_type(self, value, **options) -> AuditResult:
        return audit_content_type(value, policy=self.policy, **options)

    def audit_content_disposition(self, value, **options) -> AuditResult:
        return audit_content_disposition(value, policy=self.policy, **options)


def create_mime_cage(policy=None) -> MimeCage:
    return MimeCage(policy)


__all__ = (
    "__version__",
    "PYMIMECAGE_VERSION",
    "PYMIMECAGE_ERROR_CODES",
    "ERROR_CODES",
    "CODE",
    "ACTIVE_MIME_TYPES",
    "EXECUTABLE_MIME_TYPES",
    "INLINE_ACTIVE_MIME_TYPES",
    "DANGEROUS_CHARSETS",
    "MimeCageError",
    "MimePolicy",
    "STRICT_POLICY",
    "AVATAR_POLICY",
    "DOCUMENT_POLICY",
    "DOWNLOAD_POLICY",
    "DEFAULT_POLICY",
    "MIME_POLICIES",
    "get_policy",
    "create_policy",
    "resolve_policy",
    "Finding",
    "AuditResult",
    "SniffMatch",
    "SniffResult",
    "PolyglotFinding",
    "PolyglotResult",
    "ParsedContentType",
    "ParsedContentDisposition",
    "RFC5987Value",
    "FilenameInspection",
    "FilenameSanitizeResult",
    "MAGIC_SIGNATURES",
    "sniff_bytes",
    "audit_upload",
    "is_safe_upload",
    "parse_content_type",
    "format_content_type",
    "audit_content_type",
    "parse_content_disposition",
    "audit_content_disposition",
    "build_content_disposition",
    "encode_rfc5987_value",
    "decode_rfc5987_value",
    "inspect_filename",
    "sanitize_filename",
    "MimeCage",
    "create_mime_cage",
)
