"""Tuple-backed immutable records and recursive container freezing."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Iterator, Tuple

from .errors import ERROR_CODES, MimeCageError

_IMMUTABLE_SCALARS = (type(None), bool, int, float, str, bytes)
_MAX_FREEZE_DEPTH = 32
_MAX_FREEZE_CONTAINERS = 4096


class FrozenMap(tuple):
    """A small immutable mapping stored as tuple entries.

    The class deliberately does not use instance attributes or a backing dict.
    There is therefore no writable hidden field for ``object.__setattr__`` to
    replace, and no mutable mapping is aliased after construction.
    """

    __slots__ = ()

    def __new__(cls, entries: Any = ()) -> "FrozenMap":
        if isinstance(entries, FrozenMap):
            return entries
        if isinstance(entries, Mapping):
            raw_items = list(entries.items())
        else:
            try:
                raw_items = list(entries)
            except TypeError as error:
                raise TypeError("FrozenMap entries must be a mapping or iterable of pairs") from error
        seen = set()
        frozen_items = []
        for pair in raw_items:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise TypeError("FrozenMap entries must be key/value pairs")
            key, value = pair
            if not isinstance(key, _IMMUTABLE_SCALARS):
                raise TypeError("FrozenMap keys must be immutable scalar values")
            if key in seen:
                raise ValueError("FrozenMap entries contain a duplicate key")
            seen.add(key)
            frozen_items.append((key, deep_freeze(value)))
        return tuple.__new__(cls, tuple(frozen_items))

    def __getitem__(self, key: Any) -> Any:
        for item_key, item_value in tuple.__iter__(self):
            if item_key == key:
                return item_value
        raise KeyError(key)

    def __iter__(self) -> Iterator[Any]:
        for item_key, _ in tuple.__iter__(self):
            yield item_key

    def __len__(self) -> int:
        return tuple.__len__(self)

    def __contains__(self, key: object) -> bool:
        return any(item_key == key for item_key, _ in tuple.__iter__(self))

    def keys(self) -> Tuple[Any, ...]:
        return tuple(item_key for item_key, _ in tuple.__iter__(self))

    def values(self) -> Tuple[Any, ...]:
        return tuple(item_value for _, item_value in tuple.__iter__(self))

    def items(self) -> Tuple[Tuple[Any, Any], ...]:
        return tuple(tuple.__iter__(self))

    def get(self, key: Any, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __eq__(self, other: object) -> bool:
        if isinstance(other, FrozenMap):
            return tuple.__eq__(self, other)
        if isinstance(other, Mapping):
            return dict(self.items()) == dict(other.items())
        return False

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:
        return hash((FrozenMap, tuple(tuple.__iter__(self))))

    def __repr__(self) -> str:
        body = ", ".join(repr(key) + ": " + repr(value) for key, value in tuple.__iter__(self))
        return "FrozenMap({" + body + "})"


try:
    Mapping.register(FrozenMap)
except AttributeError:
    pass


def deep_freeze(value: Any, _seen: set = None, _depth: int = 0, _memo: dict = None, _count: list = None) -> Any:
    """Recursively copy mutable containers into immutable containers.

    Cycles and excessive nesting are rejected instead of being silently
    truncated, because either one can hide a mutable alias or exhaust a caller.
    Shared acyclic containers are copied once through a memo so a deep DAG
    cannot amplify into exponential recursive work.
    """

    if isinstance(value, _IMMUTABLE_SCALARS) or isinstance(value, (FrozenMap, ImmutableRecord)):
        return value
    if _depth > _MAX_FREEZE_DEPTH:
        raise MimeCageError(
            ERROR_CODES["RECURSIVE_CONTAINER"],
            "container nesting exceeds the immutable-copy depth bound",
            {"limit": _MAX_FREEZE_DEPTH},
        )
    if _seen is None:
        _seen = set()
    if _memo is None:
        _memo = {}
    if _count is None:
        _count = [0]
    if not isinstance(value, (Mapping, list, tuple, set, frozenset)):
        raise TypeError("unsupported mutable or opaque value in an immutable security object: " + type(value).__name__)
    identity = id(value)
    if identity in _seen:
        raise MimeCageError(ERROR_CODES["RECURSIVE_CONTAINER"], "recursive containers are rejected")
    if identity in _memo:
        return _memo[identity]
    _count[0] += 1
    if _count[0] > _MAX_FREEZE_CONTAINERS:
        raise MimeCageError(
            ERROR_CODES["CONTAINER_TOO_LARGE"],
            "container graph exceeds the immutable-copy container bound",
            {"limit": _MAX_FREEZE_CONTAINERS},
        )
    _seen.add(identity)
    try:
        if isinstance(value, Mapping):
            items = []
            for key, item in value.items():
                if not isinstance(key, _IMMUTABLE_SCALARS):
                    raise TypeError("security report mapping keys must be immutable scalar values")
                items.append((key, deep_freeze(item, _seen, _depth + 1, _memo, _count)))
            frozen = FrozenMap(items)
        elif isinstance(value, (list, tuple)):
            frozen = tuple(deep_freeze(item, _seen, _depth + 1, _memo, _count) for item in value)
        else:
            frozen = frozenset(deep_freeze(item, _seen, _depth + 1, _memo, _count) for item in value)
        _memo[identity] = frozen
        return frozen
    finally:
        _seen.discard(identity)


class ImmutableRecord(tuple):
    """Tuple-backed immutable record base used by public pymimecage objects."""

    __slots__ = ()
    _fields: Tuple[str, ...] = ()

    def __repr__(self) -> str:
        pieces = []
        for index, name in enumerate(self._fields):
            pieces.append(name + "=" + repr(self[index]))
        return type(self).__name__ + "(" + ", ".join(pieces) + ")"

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return False
        return tuple.__eq__(self, other)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:
        return hash((type(self), tuple(self)))

    def as_tuple(self) -> Tuple[Any, ...]:
        return tuple(self)


def record_new(cls: type, values: Tuple[Any, ...]) -> ImmutableRecord:
    """Construct an immutable tuple record without invoking tuple mutation APIs."""

    return tuple.__new__(cls, tuple(values))
