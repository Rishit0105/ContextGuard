"""Tool execution gateway: policy evaluation always precedes tool invocation."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .audit import JsonlAuditLogger
from .models import ActionRequest, Decision, TaskContext
from .policy import PolicyEngine
from .tokens import ExpiredToken, InvalidToken, TokenPayload, TokenReplay
from .policies.engine import ContextualPolicyEngine, PolicyEvaluationContext
from .policies.models import PolicyEffect


class ActionBlocked(RuntimeError):
    """Policy denied the action, or approval was required and not provided."""


class ApprovalError(ActionBlocked):
    """An approval token failed validation."""


class InvalidApprovalToken(ApprovalError):
    """Token was malformed, unknown, or did not match the presented action."""


class ExpiredApprovalToken(ApprovalError):
    """Token was past its expiration timestamp."""


class ReplayDetected(ApprovalError):
    """Token was already consumed or revoked."""


class ExecutionGateway:
    """Enforces policy before invoking a registered tool.

    v0.2.2 safe approval consumption (H-04):
    1. Policy evaluates the presented action and context. DENY is never
       overridable and consumes nothing.
    2. For REVIEW, the token is INSPECTED (signature + expiry) without
       consumption.
    3. The signed payload is verified against the exact presented action and
       full trusted context fingerprint. A failed match raises WITHOUT
       consuming the token, so a mismatched attempt cannot burn a valid
       approval.
    4. Only after the match succeeds is the token atomically consumed
       (single UPDATE ... WHERE used = 0), and the tool executes exclusively
       from the policy's canonical immutable action.
    """

    def __init__(self, policy: PolicyEngine | None = None, audit: JsonlAuditLogger | None = None, contextual_policy: ContextualPolicyEngine | None = None) -> None:
        self.policy = policy or PolicyEngine()
        self.audit = audit or JsonlAuditLogger()
        self.contextual_policy = contextual_policy
        self._tools: dict[tuple[str, str], Callable[[str, Any], Any]] = {}

    def register_tool(
        self, name: str, operation: str, executor: Callable[[str, Any], Any]
    ) -> None:
        """Register an operation-specific adapter receiving immutable inputs."""
        key = (name, operation)
        if key in self._tools:
            raise ValueError(f"Operation already registered: {name}.{operation}")
        self._tools[key] = executor

    def execute(self, action: ActionRequest, context: TaskContext, *,
                approval_token: str | None = None) -> Any:
        result = self.policy.evaluate(action, context)

        contextual = None
        if self.contextual_policy is not None:
            contextual = self.contextual_policy.evaluate(PolicyEvaluationContext(action, context))
            self.contextual_policy.assert_current(contextual)
            if contextual.effect == PolicyEffect.DENY:
                self.audit.record(action, result, "contextual_policy_blocked")
                raise ActionBlocked("contextual_policy_denied:" + ";".join(contextual.reason_codes))

        if result.decision == Decision.DENY:
            self.audit.record(action, result, "blocked")
            raise ActionBlocked(";".join(result.reasons))

        final_action = result.action or action
        if result.decision == Decision.REVIEW or (contextual is not None and contextual.effect == PolicyEffect.REVIEW):
            if not approval_token:
                self.audit.record(action, result, "awaiting_approval")
                raise ActionBlocked("approval_required:" + ";".join(result.reasons))
            self._acquire_approval(action, context, approval_token)

        executor = self._tools.get((final_action.tool, final_action.operation))
        if executor is None:
            self.audit.record(final_action, result, "tool_not_registered")
            raise ActionBlocked("tool_not_registered")

        self.audit.record(final_action, result, "approved_for_execution")
        return executor(final_action.operation, final_action.arguments)

    def _acquire_approval(
        self, action: ActionRequest, context: TaskContext, raw_token: str
    ) -> None:
        """Inspect, verify, then consume. Verification failures do not consume."""
        store = self._token_store()
        try:
            payload = store.inspect(raw_token)
        except ExpiredToken as exc:
            raise ExpiredApprovalToken(str(exc)) from exc
        except InvalidToken as exc:
            raise InvalidApprovalToken(str(exc)) from exc
        except TokenReplay as exc:
            raise ReplayDetected(str(exc)) from exc

        # Verify BEFORE consuming (H-04): a mismatched action must not burn the
        # approval.
        self._verify_payload_matches(payload, action, context)

        try:
            store.redeem(raw_token)
        except (ExpiredToken, InvalidToken) as exc:
            raise InvalidApprovalToken(str(exc)) from exc
        except TokenReplay as exc:
            raise ReplayDetected(str(exc)) from exc

        # The token validates human approval of the submitted action. Execution
        # uses the policy's canonical action, never raw token/caller arguments.

    def _token_store(self):
        """The token store shared with the approval authority (C-01 / H-04)."""
        return self.policy.token_store

    def _verify_payload_matches(self, payload: TokenPayload, action: ActionRequest, context: TaskContext) -> None:
        """Ensure the signed payload describes exactly the presented action/context."""
        from .tokens import _snapshot_context

        p_action = payload.action
        for field in ("action_id", "user_id", "task_id", "tool", "operation", "resource",
                      "recipient", "recipients", "external", "destructive"):
            if getattr(p_action, field) != getattr(action, field):
                raise InvalidApprovalToken(f"token_{field}_mismatch")

        # Source check: strict match (H-02).
        if p_action.source != action.source:
            raise InvalidApprovalToken("token_source_mismatch")

        if p_action.data_classes != action.data_classes:
            raise InvalidApprovalToken("token_data_classes_mismatch")
        if p_action.arguments != action.arguments:
            raise InvalidApprovalToken("token_arguments_mismatch")

        p_ctx = payload.task_context_snapshot
        current_ctx_snap = _snapshot_context(context)
        if p_ctx != current_ctx_snap:
            raise InvalidApprovalToken("token_context_fingerprint_mismatch")
