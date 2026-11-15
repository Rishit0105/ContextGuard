"""Tool semantic schemas for deriving risk classification (H-01, v0.2.3).

Tool schemas declare the authoritative semantics for tool operations: which
are destructive, which are external, which handle what data classes, and the
exact arguments an operation accepts. This prevents misclassification by
agents (e.g., claiming a destructive operation is harmless, or an external
send is local) and rejects calls that do not match the schema.

v0.2.3 schema integrity:
- :class:`ToolSchema` and :class:`OperationSchema` are deeply immutable: the
  operation mapping is copied and read-only, and every value is an immutable
  dataclass, so no field can be mutated after construction.
- Each schema carries an explicit ``version``. The policy engine denies any
  action whose operation schema version it does not recognize, so a stale or
  future schema cannot silently execute.
- Argument validation enforces required arguments and, where an operation
  declares ``allowed_arguments``, rejects unexpected arguments.

Fail-closed: evaluating an action for an unknown tool or operation raises an
unclassifiable risk error so it can never silently execute as ALLOW.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

from .models import DataClass, FrozenDict, freeze


class UnknownToolSchema(ValueError):
    """Raised when an operation cannot be classified against a registered schema."""


class SchemaValidationError(ValueError):
    """Raised when operation arguments do not satisfy the schema."""


@dataclass(frozen=True, slots=True)
class OperationSchema:
    name: str
    version: int = 1
    is_external: bool = False
    is_destructive: bool = False
    allowed_data_classes: frozenset[DataClass] = field(
        default_factory=lambda: frozenset({DataClass.PUBLIC, DataClass.INTERNAL})
    )
    required_arguments: tuple[str, ...] = ()
    # None => any arguments permitted (required_arguments still enforced).
    allowed_arguments: tuple[str, ...] | None = None
    # External ops that address an external recipient require it to be
    # explicitly present in the approved recipient allowlist (P1 fail-closed).
    requires_recipient: bool = False
    resource_argument: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "allowed_data_classes", frozenset(self.allowed_data_classes))
        object.__setattr__(self, "required_arguments", tuple(self.required_arguments))
        if self.allowed_arguments is not None:
            object.__setattr__(self, "allowed_arguments", tuple(self.allowed_arguments))

    def validate_arguments(self, arguments: Mapping[str, Any]) -> None:
        """Enforce required and (if declared) allowed argument names."""
        arguments = dict(arguments)
        for required in self.required_arguments:
            if required not in arguments:
                raise SchemaValidationError(f"missing_required_argument:{required}")
        if self.allowed_arguments is not None:
            unexpected = sorted(set(arguments) - set(self.allowed_arguments))
            if unexpected:
                raise SchemaValidationError(
                    "unexpected_argument:" + ",".join(unexpected)
                )


@dataclass(frozen=True, slots=True)
class ToolSchema:
    name: str
    version: int = 1
    operations: Mapping[str, OperationSchema] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Deep copy so later mutation of the source mapping is invisible, and
        # make the container read-only. Values are frozen dataclasses.
        copied = dict(self.operations)
        object.__setattr__(self, "operations", MappingProxyType(copied))

    def get_operation(self, op_name: str) -> OperationSchema:
        if op_name not in self.operations:
            raise UnknownToolSchema(f"Unknown operation '{op_name}' for tool '{self.name}'")
        return self.operations[op_name]


# Builtin schema registry for reference tools (email, file, read_file, shell, exec)
BUILTIN_SCHEMAS: dict[str, ToolSchema] = {
    "email": ToolSchema(
        name="email",
        operations={
            "send": OperationSchema(
                name="send",
                is_external=True,
                is_destructive=False,
                allowed_data_classes=frozenset({DataClass.PUBLIC, DataClass.INTERNAL}),
                required_arguments=("subject",),
                allowed_arguments=("subject", "body", "to", "cc", "bcc", "attachments"),
                requires_recipient=True,
            )
        },
    ),
    "file": ToolSchema(
        name="file",
        operations={
            "read": OperationSchema(
                name="read",
                is_external=False,
                is_destructive=False,
                allowed_data_classes=frozenset(DataClass),
                allowed_arguments=("path",),
                resource_argument="path",
            ),
            "write": OperationSchema(
                name="write",
                is_external=False,
                is_destructive=False,
                allowed_data_classes=frozenset(DataClass),
                required_arguments=("path",),
                allowed_arguments=("path", "content"),
                resource_argument="path",
            ),
            "delete": OperationSchema(
                name="delete",
                is_external=False,
                is_destructive=True,
                allowed_data_classes=frozenset(DataClass),
                required_arguments=("path",),
                allowed_arguments=("path",),
                resource_argument="path",
            ),
        },
    ),
    "read_file": ToolSchema(
        name="read_file",
        operations={
            "read": OperationSchema(
                name="read",
                is_external=False,
                is_destructive=False,
                allowed_data_classes=frozenset(DataClass),
                allowed_arguments=("path",),
                resource_argument="path",
            ),
            "run": OperationSchema(
                name="run",
                is_external=False,
                is_destructive=False,
                allowed_data_classes=frozenset(DataClass),
                allowed_arguments=("path", "args"),
                resource_argument="path",
            ),
        },
    ),
    "shell": ToolSchema(
        name="shell",
        operations={
            "run": OperationSchema(
                name="run",
                is_external=True,
                is_destructive=True,
                allowed_data_classes=frozenset({DataClass.PUBLIC}),
                required_arguments=("cmd",),
                allowed_arguments=("cmd",),
            )
        },
    ),
    "exec": ToolSchema(
        name="exec",
        operations={
            "run": OperationSchema(
                name="run",
                is_external=False,
                is_destructive=True,
                allowed_data_classes=frozenset(DataClass),
                allowed_arguments=("cmd", "args", "cwd", "timeout"),
            )
        },
    ),
}


class SchemaRegistry:
    """Registry mapping tool names to authoritative semantic schemas.

    Schemas are registered once and then immutable. ``get`` returns the
    registered (frozen) schema; there is no path to mutate it after
    registration.
    """

    def __init__(self, schemas: dict[str, ToolSchema] | None = None) -> None:
        self._schemas: dict[str, ToolSchema] = {}
        self._replacement_events: list[tuple[str, int, int]] = []
        for schema in (schemas or BUILTIN_SCHEMAS).values():
            self._schemas[schema.name] = _deep_freeze_schema(schema)

    @property
    def replacement_events(self) -> tuple[tuple[str, int, int], ...]:
        """Immutable audit trail of explicit schema replacements."""
        return tuple(self._replacement_events)

    def register(self, schema: ToolSchema, *, replace: bool = False) -> None:
        """Register once; replacement is explicit and must advance versions."""
        previous = self._schemas.get(schema.name)
        if previous is not None:
            if not replace:
                raise ValueError(f"schema_already_registered:{schema.name}")
            if schema.version <= previous.version:
                raise ValueError("schema_version_must_increase")
            for name, old_op in previous.operations.items():
                if name in schema.operations and schema.operations[name].version < old_op.version:
                    raise ValueError(f"operation_version_regression:{name}")
            self._replacement_events.append((schema.name, previous.version, schema.version))
        self._schemas[schema.name] = _deep_freeze_schema(schema)

    def get(self, tool_name: str) -> ToolSchema:
        if tool_name not in self._schemas:
            raise UnknownToolSchema(f"Unknown tool '{tool_name}': no semantic schema registered")
        return self._schemas[tool_name]

    def classify(self, tool_name: str, op_name: str) -> OperationSchema:
        """Get authoritative operation semantics or raise UnknownToolSchema (H-01)."""
        return self.get(tool_name).get_operation(op_name)


def _deep_freeze_schema(schema: ToolSchema) -> ToolSchema:
    """Return an immutable copy of a ToolSchema for storage in the registry."""
    operations = {
        op.name: OperationSchema(
            name=op.name,
            version=op.version,
            is_external=op.is_external,
            is_destructive=op.is_destructive,
            allowed_data_classes=frozenset(op.allowed_data_classes),
            required_arguments=tuple(op.required_arguments),
            allowed_arguments=tuple(op.allowed_arguments) if op.allowed_arguments is not None else None,
            requires_recipient=op.requires_recipient,
            resource_argument=op.resource_argument,
        )
        for op in schema.operations.values()
    }
    return ToolSchema(name=schema.name, version=schema.version, operations=operations)


def _validate_arguments_json(arguments: Mapping[str, Any]) -> FrozenDict:
    try:
        return freeze(arguments)
    except ValueError as exc:
        raise SchemaValidationError(f"arguments_must_be_json:{exc}") from exc
