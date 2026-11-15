"""Fail-closed derivation and canonicalization of filesystem resources."""
from __future__ import annotations

import os
from pathlib import Path

from .models import TaskContext


class ResourceValidationError(ValueError):
    """The effective filesystem resource cannot be safely authorized."""


def canonical_path(value: object) -> str:
    """Resolve a local path, including existing symlinks, without string-prefix checks."""
    if not isinstance(value, str) or not value:
        raise ResourceValidationError("resource_path_required")
    # A UNC path and a drive-qualified path are meaningful only on Windows.
    # Reject them on other hosts rather than applying ambiguous interpretation.
    if os.name != "nt" and (value.startswith("\\\\") or _has_windows_drive(value)):
        raise ResourceValidationError("foreign_windows_path")
    try:
        return os.path.normcase(str(Path(value).resolve(strict=False)))
    except (OSError, RuntimeError, ValueError) as exc:
        raise ResourceValidationError("resource_canonicalization_failed") from exc


def validated_resource(action_resource: str | None, argument_path: object, context: TaskContext) -> str:
    """Return the canonical executor path only when it matches approved scope."""
    effective = canonical_path(argument_path)
    if action_resource is None:
        raise ResourceValidationError("resource_required")
    declared = canonical_path(action_resource)
    if declared != effective:
        raise ResourceValidationError("resource_argument_mismatch")
    if context.allow_unrestricted_resources:
        return effective
    if not context.allowed_resources:
        raise ResourceValidationError("resource_access_not_authorized")
    roots = [canonical_path(resource) for resource in context.allowed_resources]
    for root in roots:
        # Existing directories authorize descendants. A non-existent allowlist
        # member is an exact-resource grant, avoiding accidental broadening.
        if effective == root:
            return effective
        if Path(root).is_dir() and _within(effective, root):
            return effective
    raise ResourceValidationError("resource_outside_approved_scope")


def _within(candidate: str, root: str) -> bool:
    try:
        return os.path.commonpath((candidate, root)) == root
    except ValueError:  # e.g. different Windows drives
        return False


def _has_windows_drive(value: str) -> bool:
    return len(value) >= 2 and value[1] == ":" and value[0].isalpha()
