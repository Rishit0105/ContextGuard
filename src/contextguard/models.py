"""Typed domain models for ContextGuard's authorization boundary.

v0.2.2 introduces recursive immutable JSON representations (H-03): action
arguments and context metadata are deeply frozen at construction, so nested
dictionaries and arrays cannot be mutated after an action or context leaves
the trust boundary. Deterministic canonical serialization is preserved for
signing and fingerprinting.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Decision(StrEnum):
    ALLOW = "allow"
    REVIEW = "review"
    DENY = "deny"


class DataClass(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    SENSITIVE = "sensitive"


class FrozenDict(Mapping):
    """Deeply immutable JSON object (H-03).

    Recursively freezes nested dictionaries and arrays. Supports deterministic
    equality, hashing, and canonical JSON serialization. Any attempt to mutate
    it (directly or via a nested value) raises.
    """

    __slots__ = ("_data", "_plain", "_hash")

    def __init__(self, data: Mapping[str, Any] | None = None) -> None:
        plain: dict[str, Any] = {}
        for key, value in (data or {}).items():
            if not isinstance(key, str):
                raise ValueError(f"JSON keys must be strings, got {type(key).__name__}")
            plain[key] = freeze(value)
        self._data = plain
        self._plain = thaw(plain)
        self._hash = hash(canonical_json(plain))

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Any:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, FrozenDict):
            return self._plain == other._plain
        if isinstance(other, Mapping):
            return self._plain == thaw(dict(other))
        return NotImplemented

    def __hash__(self) -> int:
        return self._hash

    def __repr__(self) -> str:
        return f"FrozenDict({self._plain!r})"


def freeze(value: Any) -> Any:
    """Deep-freeze a JSON value; reject anything that is not JSON-serializable."""
    if isinstance(value, FrozenDict):
        return value
    if isinstance(value, dict):
        return FrozenDict(value)
    if isinstance(value, (list, tuple)):
        return tuple(freeze(item) for item in value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (str, int, float)):
        return value
    raise ValueError(f"Unsupported JSON type: {type(value).__name__}")


def thaw(value: Any) -> Any:
    """Convert a frozen/immutable representation back to plain JSON-able data."""
    if isinstance(value, FrozenDict):
        return {key: thaw(item) for key, item in value._data.items()}
    if isinstance(value, (tuple, list)):
        return [thaw(item) for item in value]
    if isinstance(value, DataClass):
        return value.value
    if isinstance(value, (set, frozenset)):
        return sorted(thaw(item) for item in value)
    if isinstance(value, dict):
        return {key: thaw(item) for key, item in value.items()}
    return value


def canonical_json(value: Any) -> str:
    """Deterministic canonical serialization (sorted keys, compact separators)."""
    return json.dumps(thaw(value), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class TaskContext:
    """User-approved task envelope; do not populate this from agent-generated text."""
    task_id: str
    user_id: str
    user_goal: str
    allowed_tools: frozenset[str]
    allowed_resources: frozenset[str] = frozenset()
    approved_recipients: frozenset[str] = frozenset()
    allowed_data_classes: frozenset[DataClass] = frozenset({DataClass.PUBLIC, DataClass.INTERNAL})
    require_review_for_external: bool = True
    # False + an empty allowlist means no filesystem access. This explicit
    # escape hatch prevents an empty allowlist from silently meaning "any".
    allow_unrestricted_resources: bool = False
    metadata: Mapping[str, Any] = field(default_factory=lambda: FrozenDict({}))

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "metadata", freeze(self.metadata))
        except ValueError as exc:
            raise ValueError(f"Metadata must be JSON-serializable: {exc}") from exc


@dataclass(frozen=True, slots=True)
class ActionRequest:
    """Normalized proposed action."""
    action_id: str
    task_id: str
    user_id: str
    tool: str
    operation: str
    resource: str | None = None
    recipient: str | None = None
    recipients: frozenset[str] = frozenset()
    provenance_ids: frozenset[str] = frozenset()
    data_classes: frozenset[DataClass] = frozenset()
    external: bool = False
    destructive: bool = False
    source: str = "agent"
    schema_version: int | None = None
    arguments: Mapping[str, Any] = field(default_factory=lambda: FrozenDict({}))

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "arguments", freeze(self.arguments))
        except ValueError as exc:
            raise ValueError(f"Arguments must be JSON-serializable: {exc}") from exc


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision: Decision
    reasons: tuple[str, ...]
    policy_version: str = "0.3.1"
    risk_score: int = 0
    action: ActionRequest | None = None
    trusted_classification: Any | None = None

    @property
    def permitted(self) -> bool:
        return self.decision == Decision.ALLOW
