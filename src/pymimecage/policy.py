"""Immutable upload and download security policies."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from ._frozen import FrozenMap, ImmutableRecord, record_new
from ._util import assert_integer, inspect_header_text, is_token
from .constants import ACTIVE_MIME_TYPES, EXECUTABLE_MIME_TYPES
from .errors import ERROR_CODES, fail

_POLICY_FIELDS = (
    "name",
    "allowed_types",
    "deny_types",
    "block_executables",
    "block_active_content",
    "require_magic_match",
    "require_extension_match",
    "block_polyglot",
    "require_nosniff",
    "require_attachment",
    "allow_inline",
    "max_bytes",
    "max_header_length",
    "max_filename_bytes",
    "max_findings",
    "polyglot_window_bytes",
)

_BOOLEAN_FIELDS = (
    "block_executables",
    "block_active_content",
    "require_magic_match",
    "require_extension_match",
    "block_polyglot",
    "require_nosniff",
    "require_attachment",
    "allow_inline",
)


def _valid_mime_pattern(value: object) -> bool:
    if not isinstance(value, str) or len(value) < 3 or len(value) > 255:
        return False
    if inspect_header_text(value)[0] is not None:
        return False
    if value.count("/") != 1:
        return False
    maintype, subtype = value.split("/", 1)
    if not maintype or not subtype or maintype == "*":
        return False
    if not is_token(maintype):
        return False
    if subtype == "*":
        return True
    return "*" not in subtype and is_token(subtype)


def _freeze_mime_list(value: object, key: str, allow_none: bool = False) -> Optional[frozenset]:
    if value is None and allow_none:
        return None
    if not isinstance(value, (tuple, list, set, frozenset)):
        fail(ERROR_CODES["INVALID_POLICY"], key + " must be a list, tuple, set, or frozenset of MIME patterns")
    output = []
    for item in value:
        if not _valid_mime_pattern(item):
            fail(ERROR_CODES["INVALID_POLICY"], key + " contains an invalid MIME pattern", item)
        output.append(str(item).lower())
    return frozenset(output)


class MimePolicy(ImmutableRecord):
    """Immutable security policy. Tuple-backed fields cannot be overwritten."""

    __slots__ = ()
    _fields = _POLICY_FIELDS

    def __new__(
        cls,
        *,
        name: str = "custom",
        allowed_types: object = frozenset(),
        deny_types: object = frozenset(),
        block_executables: bool = True,
        block_active_content: bool = True,
        require_magic_match: bool = True,
        require_extension_match: bool = True,
        block_polyglot: bool = True,
        require_nosniff: bool = False,
        require_attachment: bool = False,
        allow_inline: bool = False,
        max_bytes: int = 10 * 1024 * 1024,
        max_header_length: int = 1024,
        max_filename_bytes: int = 120,
        max_findings: int = 100,
        polyglot_window_bytes: int = 4096,
    ) -> "MimePolicy":
        if not isinstance(name, str) or len(name) < 1 or len(name) > 40 or inspect_header_text(name)[0] is not None:
            fail(ERROR_CODES["INVALID_POLICY"], "policy name must be short header-safe text")
        frozen_allowed = _freeze_mime_list(allowed_types, "allowed_types", allow_none=True)
        frozen_deny = _freeze_mime_list(deny_types, "deny_types")
        booleans = (
            block_executables,
            block_active_content,
            require_magic_match,
            require_extension_match,
            block_polyglot,
            require_nosniff,
            require_attachment,
            allow_inline,
        )
        if any(type(item) is not bool for item in booleans):
            fail(ERROR_CODES["INVALID_POLICY"], "policy switches must be boolean")
        values = (
            name,
            frozen_allowed,
            frozen_deny,
            block_executables,
            block_active_content,
            require_magic_match,
            require_extension_match,
            block_polyglot,
            require_nosniff,
            require_attachment,
            allow_inline,
            assert_integer(max_bytes, "max_bytes", 1, 1024 * 1024 * 1024),
            assert_integer(max_header_length, "max_header_length", 64, 16384),
            assert_integer(max_filename_bytes, "max_filename_bytes", 16, 1024),
            assert_integer(max_findings, "max_findings", 0, 1000),
            assert_integer(polyglot_window_bytes, "polyglot_window_bytes", 256, 65536),
        )
        return record_new(cls, values)

    name = property(lambda self: self[0])
    allowed_types = property(lambda self: self[1])
    deny_types = property(lambda self: self[2])
    block_executables = property(lambda self: self[3])
    block_active_content = property(lambda self: self[4])
    require_magic_match = property(lambda self: self[5])
    require_extension_match = property(lambda self: self[6])
    block_polyglot = property(lambda self: self[7])
    require_nosniff = property(lambda self: self[8])
    require_attachment = property(lambda self: self[9])
    allow_inline = property(lambda self: self[10])
    max_bytes = property(lambda self: self[11])
    max_header_length = property(lambda self: self[12])
    max_filename_bytes = property(lambda self: self[13])
    max_findings = property(lambda self: self[14])
    polyglot_window_bytes = property(lambda self: self[15])

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "allowed_types": None if self.allowed_types is None else sorted(self.allowed_types),
            "deny_types": sorted(self.deny_types),
            "block_executables": self.block_executables,
            "block_active_content": self.block_active_content,
            "require_magic_match": self.require_magic_match,
            "require_extension_match": self.require_extension_match,
            "block_polyglot": self.block_polyglot,
            "require_nosniff": self.require_nosniff,
            "require_attachment": self.require_attachment,
            "allow_inline": self.allow_inline,
            "max_bytes": self.max_bytes,
            "max_header_length": self.max_header_length,
            "max_filename_bytes": self.max_filename_bytes,
            "max_findings": self.max_findings,
            "polyglot_window_bytes": self.polyglot_window_bytes,
        }

    def replace(self, **overrides: Any) -> "MimePolicy":
        unknown = sorted(set(overrides) - set(_POLICY_FIELDS))
        if unknown:
            fail(ERROR_CODES["INVALID_POLICY"], "unknown policy override", unknown[0])
        values = self.to_dict()
        values.update(overrides)
        if values["allowed_types"] is not None and isinstance(values["allowed_types"], list):
            values["allowed_types"] = frozenset(values["allowed_types"])
        values["deny_types"] = frozenset(values["deny_types"])
        return MimePolicy(**values)


_IMAGE_AND_DOCUMENT_TYPES = frozenset({
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
    "image/avif",
    "image/heif",
    "image/bmp",
    "image/x-icon",
    "image/tiff",
    "application/pdf",
    "text/plain",
})

_OOXML_TYPES = frozenset({
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
})

_DEFAULT_DENY = frozenset(ACTIVE_MIME_TYPES | EXECUTABLE_MIME_TYPES)

STRICT_POLICY = MimePolicy(
    name="strict",
    allowed_types=_IMAGE_AND_DOCUMENT_TYPES,
    deny_types=_DEFAULT_DENY,
    max_bytes=10 * 1024 * 1024,
    max_filename_bytes=120,
)

AVATAR_POLICY = MimePolicy(
    name="avatar",
    allowed_types=frozenset({"image/png", "image/jpeg", "image/webp", "image/gif"}),
    deny_types=_DEFAULT_DENY,
    max_bytes=2 * 1024 * 1024,
    max_filename_bytes=100,
)

DOCUMENT_POLICY = MimePolicy(
    name="document",
    allowed_types=frozenset({"application/pdf", "text/plain", "text/csv"} | _OOXML_TYPES),
    deny_types=_DEFAULT_DENY,
    max_bytes=25 * 1024 * 1024,
    max_filename_bytes=140,
)

DOWNLOAD_POLICY = MimePolicy(
    name="download",
    allowed_types=None,
    deny_types=_DEFAULT_DENY,
    require_magic_match=False,
    require_extension_match=False,
    require_nosniff=True,
    require_attachment=True,
    allow_inline=False,
    max_bytes=100 * 1024 * 1024,
    max_filename_bytes=120,
)

MIME_POLICIES = FrozenMap({
    "strict": STRICT_POLICY,
    "avatar": AVATAR_POLICY,
    "document": DOCUMENT_POLICY,
    "download": DOWNLOAD_POLICY,
})

DEFAULT_POLICY = STRICT_POLICY


def get_policy(name: str) -> MimePolicy:
    if not isinstance(name, str):
        fail(ERROR_CODES["INVALID_POLICY"], "policy preset name must be a string")
    key = name.lower()
    if key not in MIME_POLICIES:
        fail(ERROR_CODES["INVALID_POLICY"], "unknown policy preset", name)
    return MIME_POLICIES[key]


def create_policy(base: object = "strict", overrides: object = None) -> MimePolicy:
    if isinstance(base, MimePolicy):
        base_policy = base
    elif isinstance(base, str):
        base_policy = get_policy(base)
    elif isinstance(base, Mapping) and overrides is None:
        base_policy = STRICT_POLICY
        overrides = base
    else:
        fail(ERROR_CODES["INVALID_POLICY"], "policy base must be a preset name or MimePolicy")
    if overrides is None:
        return base_policy
    if not isinstance(overrides, Mapping):
        fail(ERROR_CODES["INVALID_POLICY"], "policy overrides must be a mapping")
    if any(not isinstance(key, str) for key in overrides.keys()):
        fail(ERROR_CODES["INVALID_POLICY"], "policy override names must be strings")
    unknown = sorted(set(overrides.keys()) - set(_POLICY_FIELDS))
    if unknown:
        fail(ERROR_CODES["INVALID_POLICY"], "unknown policy override", unknown[0])
    values = base_policy.to_dict()
    values.update(dict(overrides))
    if values["allowed_types"] is not None and isinstance(values["allowed_types"], list):
        values["allowed_types"] = frozenset(values["allowed_types"])
    values["deny_types"] = frozenset(values["deny_types"])
    return MimePolicy(**values)


def resolve_policy(value: object = None) -> MimePolicy:
    if value is None:
        return STRICT_POLICY
    if isinstance(value, MimePolicy):
        return value
    if isinstance(value, str):
        return get_policy(value)
    if isinstance(value, Mapping):
        return create_policy(value)
    fail(ERROR_CODES["INVALID_POLICY"], "policy must be a preset name, mapping, or MimePolicy")
    raise AssertionError("unreachable")
