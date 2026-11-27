"""Immutable public data model for pymimecage."""
from __future__ import annotations

import builtins as _builtins
from typing import Any, Optional, Tuple

from ._frozen import FrozenMap, ImmutableRecord, deep_freeze, record_new
from .errors import ERROR_CODES, MimeCageError


def _immutable_property(index: int) -> property:
    return property(lambda self, index=index: self[index])


def _tuple_of_type(value: object, item_type: type, label: str) -> Tuple[Any, ...]:
    if not isinstance(value, (tuple, list)):
        raise TypeError(label + " must be a tuple or list")
    output = tuple(value)
    for item in output:
        if not isinstance(item, item_type):
            raise TypeError(label + " contains an invalid item type")
    return output


def plainify(value: Any) -> Any:
    """Convert immutable public objects into plain JSON-compatible values."""

    if hasattr(value, "to_dict") and callable(value.to_dict):
        return value.to_dict()
    if isinstance(value, FrozenMap):
        return {key: plainify(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [plainify(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(plainify(item) for item in value)
    if isinstance(value, bytes):
        return value.hex()
    return value


class Finding(ImmutableRecord):
    """One immutable machine-readable security finding."""

    __slots__ = ()
    _fields = ("code", "message", "severity", "detail", "offset")

    def __new__(cls, code: str, message: str, severity: str = "error", detail: Any = None, offset: Optional[int] = None) -> "Finding":
        if not isinstance(code, str) or not code.startswith("PYMIMECAGE_"):
            raise ValueError("finding code must be a PYMIMECAGE_* string")
        if not isinstance(message, str) or not message:
            raise ValueError("finding message must be non-empty text")
        if severity not in ("error", "warning", "info"):
            raise ValueError("finding severity must be error, warning, or info")
        if offset is not None and (_builtins.type(offset) is not int or offset < 0):
            raise ValueError("finding offset must be a non-negative integer")
        return record_new(cls, (code, message, severity, deep_freeze(detail), offset))

    code = _immutable_property(0)
    message = _immutable_property(1)
    severity = _immutable_property(2)
    detail = _immutable_property(3)
    offset = _immutable_property(4)

    def to_dict(self) -> dict:
        output = {"code": self.code, "message": self.message, "severity": self.severity}
        if self.detail is not None:
            output["detail"] = plainify(self.detail)
        if self.offset is not None:
            output["offset"] = self.offset
        return output


class AuditResult(ImmutableRecord):
    """Immutable audit result for upload and header checks."""

    __slots__ = ()
    _fields = ("operation", "policy", "ok", "findings", "summary", "details")

    def __new__(
        cls,
        operation: str,
        policy: str,
        ok: bool,
        findings: object = (),
        summary: object = None,
        details: object = None,
    ) -> "AuditResult":
        if not isinstance(operation, str) or not operation:
            raise ValueError("audit operation must be non-empty text")
        if not isinstance(policy, str) or not policy:
            raise ValueError("audit policy must be non-empty text")
        if type(ok) is not bool:
            raise TypeError("audit ok must be boolean")
        frozen_findings = _tuple_of_type(findings, Finding, "audit findings")
        frozen_summary = deep_freeze({} if summary is None else summary)
        frozen_details = deep_freeze({} if details is None else details)
        return record_new(cls, (operation, policy, ok, frozen_findings, frozen_summary, frozen_details))

    operation = _immutable_property(0)
    policy = _immutable_property(1)
    ok = _immutable_property(2)
    findings = _immutable_property(3)
    summary = _immutable_property(4)
    details = _immutable_property(5)

    def __bool__(self) -> bool:
        return self.ok

    def to_dict(self) -> dict:
        return {
            "operation": self.operation,
            "policy": self.policy,
            "ok": self.ok,
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": plainify(self.summary),
            "details": plainify(self.details),
        }


class SniffMatch(ImmutableRecord):
    """One recognized magic-byte signature."""

    __slots__ = ()
    _fields = ("type", "mime", "label", "family", "offset")

    def __new__(cls, type: str, mime: str, label: str, family: str, offset: int = 0) -> "SniffMatch":
        if _builtins.type(offset) is not int or offset < 0:
            raise ValueError("sniff match offset must be a non-negative integer")
        values = (type, mime, label, family, offset)
        if not all(isinstance(item, str) and item for item in values[:4]):
            raise ValueError("sniff match text fields must be non-empty")
        return record_new(cls, values)

    type = _immutable_property(0)
    mime = _immutable_property(1)
    label = _immutable_property(2)
    family = _immutable_property(3)
    offset = _immutable_property(4)

    def to_dict(self) -> dict:
        return {"type": self.type, "mime": self.mime, "label": self.label, "family": self.family, "offset": self.offset}


class PolyglotFinding(ImmutableRecord):
    """One embedded secondary signature inside a file."""

    __slots__ = ()
    _fields = ("type", "mime", "family", "offset", "region")

    def __new__(cls, type: str, mime: str, family: str, offset: int, region: str) -> "PolyglotFinding":
        if _builtins.type(offset) is not int or offset < 0:
            raise ValueError("polyglot offset must be a non-negative integer")
        if region not in ("header", "body", "trailer"):
            raise ValueError("polyglot region must be header, body, or trailer")
        values = (type, mime, family, offset, region)
        if not all(isinstance(item, str) and item for item in (type, mime, family)):
            raise ValueError("polyglot text fields must be non-empty")
        return record_new(cls, values)

    type = _immutable_property(0)
    mime = _immutable_property(1)
    family = _immutable_property(2)
    offset = _immutable_property(3)
    region = _immutable_property(4)

    def to_dict(self) -> dict:
        return {"type": self.type, "mime": self.mime, "family": self.family, "offset": self.offset, "region": self.region}


class PolyglotResult(ImmutableRecord):
    """Bounded full-input polyglot scan result."""

    __slots__ = ()
    _fields = ("detected", "window_bytes", "findings")

    def __new__(cls, detected: bool, window_bytes: int, findings: object = ()) -> "PolyglotResult":
        if type(detected) is not bool:
            raise TypeError("polyglot detected must be boolean")
        if type(window_bytes) is not int or window_bytes < 1:
            raise ValueError("polyglot window size must be positive")
        frozen = _tuple_of_type(findings, PolyglotFinding, "polyglot findings")
        return record_new(cls, (detected, window_bytes, frozen))

    detected = _immutable_property(0)
    window_bytes = _immutable_property(1)
    findings = _immutable_property(2)

    def to_dict(self) -> dict:
        return {"detected": self.detected, "window_bytes": self.window_bytes, "findings": [item.to_dict() for item in self.findings]}


class SniffResult(ImmutableRecord):
    """Immutable magic-byte sniffing result."""

    __slots__ = ()
    _fields = (
        "recognized",
        "type",
        "mime",
        "label",
        "family",
        "extension",
        "extensions",
        "size",
        "matches",
        "polyglot",
    )

    def __new__(
        cls,
        recognized: bool,
        type: str,
        mime: str,
        label: str,
        family: str,
        extension: str,
        extensions: object,
        size: int,
        matches: object,
        polyglot: PolyglotResult,
    ) -> "SniffResult":
        if _builtins.type(recognized) is not bool:
            raise TypeError("recognized must be boolean")
        if _builtins.type(size) is not int or size < 0:
            raise ValueError("sniffed size must be a non-negative integer")
        if not isinstance(polyglot, PolyglotResult):
            raise TypeError("polyglot must be a PolyglotResult")
        frozen_extensions = tuple(extensions)
        if not all(isinstance(item, str) for item in frozen_extensions):
            raise TypeError("sniff extensions must be strings")
        frozen_matches = _tuple_of_type(matches, SniffMatch, "sniff matches")
        values = (recognized, type, mime, label, family, extension, frozen_extensions, size, frozen_matches, polyglot)
        if not all(isinstance(item, str) for item in (type, mime, label, family, extension)):
            raise TypeError("sniff text fields must be strings")
        return record_new(cls, values)

    recognized = _immutable_property(0)
    type = _immutable_property(1)
    mime = _immutable_property(2)
    label = _immutable_property(3)
    family = _immutable_property(4)
    extension = _immutable_property(5)
    extensions = _immutable_property(6)
    size = _immutable_property(7)
    matches = _immutable_property(8)
    polyglot = _immutable_property(9)

    def to_dict(self) -> dict:
        return {
            "recognized": self.recognized,
            "type": self.type,
            "mime": self.mime,
            "label": self.label,
            "family": self.family,
            "extension": self.extension,
            "extensions": list(self.extensions),
            "size": self.size,
            "matches": [item.to_dict() for item in self.matches],
            "polyglot": self.polyglot.to_dict(),
        }


class ParsedContentType(ImmutableRecord):
    """Strictly parsed RFC 9110 Content-Type value."""

    __slots__ = ()
    _fields = ("type", "subtype", "media_type", "parameters", "parameter_order", "boundary")

    def __new__(cls, type: str, subtype: str, parameters: object, parameter_order: object, boundary: Optional[str] = None) -> "ParsedContentType":
        if not isinstance(type, str) or not isinstance(subtype, str) or not type or not subtype:
            raise ValueError("content type components must be non-empty strings")
        frozen_parameters = deep_freeze(parameters)
        if not isinstance(frozen_parameters, FrozenMap):
            raise TypeError("content type parameters must be a mapping")
        order = tuple(parameter_order)
        if not all(isinstance(item, str) for item in order):
            raise TypeError("parameter order must contain strings")
        if boundary is not None and not isinstance(boundary, str):
            raise TypeError("boundary must be a string or None")
        return record_new(cls, (type, subtype, type + "/" + subtype, frozen_parameters, order, boundary))

    type = _immutable_property(0)
    subtype = _immutable_property(1)
    media_type = _immutable_property(2)
    parameters = _immutable_property(3)
    parameter_order = _immutable_property(4)
    boundary = _immutable_property(5)

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "subtype": self.subtype,
            "media_type": self.media_type,
            "parameters": plainify(self.parameters),
            "parameter_order": list(self.parameter_order),
            "boundary": self.boundary,
        }


class RFC5987Value(ImmutableRecord):
    """Decoded RFC 5987 extended parameter value."""

    __slots__ = ()
    _fields = ("charset", "language", "encoded", "value")

    def __new__(cls, charset: str, language: str, encoded: str, value: str) -> "RFC5987Value":
        values = (charset, language, encoded, value)
        if not all(isinstance(item, str) for item in values):
            raise TypeError("RFC 5987 fields must be strings")
        return record_new(cls, values)

    charset = _immutable_property(0)
    language = _immutable_property(1)
    encoded = _immutable_property(2)
    value = _immutable_property(3)

    def to_dict(self) -> dict:
        return {"charset": self.charset, "language": self.language, "encoded": self.encoded, "value": self.value}


class ParsedContentDisposition(ImmutableRecord):
    """Strictly parsed RFC 6266 Content-Disposition value."""

    __slots__ = ()
    _fields = ("type", "parameters", "parameter_order", "filename", "filename_star", "filename_star_metadata")

    def __new__(cls, type: str, parameters: object, parameter_order: object, filename: Optional[str], filename_star: Optional[str], filename_star_metadata: Optional[RFC5987Value]) -> "ParsedContentDisposition":
        if not isinstance(type, str) or not type:
            raise ValueError("disposition type must be non-empty text")
        frozen_parameters = deep_freeze(parameters)
        if not isinstance(frozen_parameters, FrozenMap):
            raise TypeError("disposition parameters must be a mapping")
        order = tuple(parameter_order)
        if filename is not None and not isinstance(filename, str):
            raise TypeError("filename must be a string or None")
        if filename_star is not None and not isinstance(filename_star, str):
            raise TypeError("filename_star must be a string or None")
        if filename_star_metadata is not None and not isinstance(filename_star_metadata, RFC5987Value):
            raise TypeError("filename star metadata has the wrong type")
        return record_new(cls, (type, frozen_parameters, order, filename, filename_star, filename_star_metadata))

    type = _immutable_property(0)
    parameters = _immutable_property(1)
    parameter_order = _immutable_property(2)
    filename = _immutable_property(3)
    filename_star = _immutable_property(4)
    filename_star_metadata = _immutable_property(5)

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "parameters": plainify(self.parameters),
            "parameter_order": list(self.parameter_order),
            "filename": self.filename,
            "filename_star": self.filename_star,
            "filename_star_metadata": None if self.filename_star_metadata is None else self.filename_star_metadata.to_dict(),
        }


class FilenameInspection(ImmutableRecord):
    """Filename security inspection output."""

    __slots__ = ()
    _fields = ("findings", "base", "chain")

    def __new__(cls, findings: object, base: str, chain: object) -> "FilenameInspection":
        frozen_findings = _tuple_of_type(findings, Finding, "filename findings")
        if not isinstance(base, str):
            raise TypeError("filename base must be a string")
        frozen_chain = tuple(chain)
        if not all(isinstance(item, str) for item in frozen_chain):
            raise TypeError("filename chain must contain strings")
        return record_new(cls, (frozen_findings, base, frozen_chain))

    findings = _immutable_property(0)
    base = _immutable_property(1)
    chain = _immutable_property(2)

    def to_dict(self) -> dict:
        return {"findings": [item.to_dict() for item in self.findings], "base": self.base, "chain": list(self.chain)}


class FilenameSanitizeResult(ImmutableRecord):
    """Safe Unicode and ASCII filenames used by the disposition builder."""

    __slots__ = ()
    _fields = ("unicode", "ascii", "changed")

    def __new__(cls, unicode: str, ascii: str, changed: bool) -> "FilenameSanitizeResult":
        if not isinstance(unicode, str) or not isinstance(ascii, str):
            raise TypeError("sanitized filenames must be strings")
        if _builtins.type(changed) is not bool:
            raise TypeError("changed must be boolean")
        return record_new(cls, (unicode, ascii, changed))

    unicode = _immutable_property(0)
    ascii = _immutable_property(1)
    changed = _immutable_property(2)

    def to_dict(self) -> dict:
        return {"unicode": self.unicode, "ascii": self.ascii, "changed": self.changed}
