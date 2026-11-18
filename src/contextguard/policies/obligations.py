"""Fail-closed enforcement handlers for contextual-policy obligations."""
from __future__ import annotations

from ..models import ActionRequest, TaskContext
from ..recipients import validated_recipients
from ..resources import validated_resource
from .engine import PolicyEvaluationContext


class ObligationError(PermissionError):
    pass


class PolicyObligationRegistry:
    """All accepted obligation names map to a real gateway enforcement step."""
    _SUPPORTED = frozenset({
        "require_human_approval", "require_audit_logging", "restrict_resource_scope",
        "restrict_recipients", "enforce_data_classification",
    })

    def enforce(self, obligations: tuple[str, ...], context: PolicyEvaluationContext, *, audit_available: bool) -> bool:
        needs_approval = False
        for obligation in obligations:
            if obligation not in self._SUPPORTED:
                raise ObligationError(f"unknown_policy_obligation:{obligation}")
            if obligation == "require_human_approval":
                needs_approval = True
            elif obligation == "require_audit_logging" and not audit_available:
                raise ObligationError("audit_logging_unavailable")
            elif obligation == "restrict_resource_scope":
                self._resource(context.action, context.task)
            elif obligation == "restrict_recipients":
                self._recipients(context.action, context.task)
            elif obligation == "enforce_data_classification" and context.classification.name in {"UNKNOWN", "RESTRICTED"}:
                raise ObligationError("untrusted_or_restricted_data_classification")
        return needs_approval

    @staticmethod
    def _resource(action: ActionRequest, task: TaskContext) -> None:
        path = action.arguments.get("path")
        if path is None:
            raise ObligationError("resource_required")
        try:
            validated_resource(action.resource, path, task)
        except Exception as exc:
            raise ObligationError(str(exc)) from exc

    @staticmethod
    def _recipients(action: ActionRequest, task: TaskContext) -> None:
        try:
            validated_recipients(action.arguments, action.recipient, task.approved_recipients)
        except Exception as exc:
            raise ObligationError(str(exc)) from exc
