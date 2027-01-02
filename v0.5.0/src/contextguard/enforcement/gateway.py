"""Central execution boundary with immediate revalidation and auditable outcomes."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable
from uuid import uuid4

from ..audit.events import AuditEvent
from ..core.decision import AuthorizationDecision, AuthorizationStatus, EvaluatorResult
from ..core.engine import AuthorizationEngine
from ..core.request import ActionRequest, AuthorizationRequest
from .result import EnforcementResult, ExecutionStage, ExecutionStatus


def _error_decision(
    decision: AuthorizationDecision, reason: str, exc: Exception
) -> AuthorizationDecision:
    result = EvaluatorResult(
        evaluator_name="gateway",
        status=AuthorizationStatus.ERROR,
        reason_codes=(reason,),
        evidence={"exception_type": type(exc).__name__},
        mandatory=True,
    )
    return decision.model_copy(
        update={
            "decision_id": str(uuid4()),
            "status": AuthorizationStatus.ERROR,
            "reason_codes": decision.reason_codes + (reason,),
            "evaluator_results": decision.evaluator_results + (result,),
        }
    )


def _denial_decision(
    decision: AuthorizationDecision, reason: str
) -> AuthorizationDecision:
    result = EvaluatorResult(
        evaluator_name="gateway_revalidation",
        status=AuthorizationStatus.DENY,
        reason_codes=(reason,),
        evidence={"revalidation_failed": True},
        mandatory=True,
    )
    return decision.model_copy(
        update={
            "decision_id": str(uuid4()),
            "status": AuthorizationStatus.DENY,
            "reason_codes": decision.reason_codes + (reason,),
            "evaluator_results": decision.evaluator_results + (result,),
        }
    )


def _decision_error_type(decision: AuthorizationDecision) -> str:
    for result in reversed(decision.evaluator_results):
        if result.status == AuthorizationStatus.ERROR:
            value = result.evidence.get("exception_type")
            if isinstance(value, str):
                return value
    return "AuthorizationInfrastructureError"


class Guard:
    """Enforces the final decision and calls a protected executor at most once."""

    def __init__(
        self,
        engine: AuthorizationEngine,
        *,
        audit_repository=None,
        approval_service=None,
        consistency_repository=None,
    ):
        self.engine = engine
        self.audit_repository = audit_repository
        self.approval_service = approval_service
        self.consistency_repository = consistency_repository
        # Serializes SDK-mediated revocation/policy mutations with authorization
        # through the executor call. This is process-local; see limitations.
        self.execution_lock = asyncio.Lock()
        # Policy evaluators share one refreshed PolicyEngine. Keep a complete
        # evaluator pass on one in-memory policy snapshot per Guard instance.
        self.authorization_lock = asyncio.Lock()

    async def _write_audit(
        self,
        request: AuthorizationRequest,
        event_type: str,
        decision: AuthorizationDecision,
        execution_status: str | None = None,
    ) -> None:
        if self.audit_repository is None:
            return
        await self.audit_repository.append(
            AuditEvent(
                event_id=str(uuid4()),
                request_id=request.request_id,
                event_type=event_type,
                agent_id=request.agent.agent_id,
                principal_id=request.principal.principal_id,
                task_id=request.task.task_id,
                decision=decision,
                reason_codes=decision.reason_codes,
                policy_version=decision.policy_version,
                policy_snapshot_id=decision.policy_snapshot_id,
                execution_status=execution_status,
            )
        )

    async def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        async with self.authorization_lock:
            decision = await self.engine.authorize(request)
            try:
                await self._write_audit(request, "authorization_decision", decision)
            except Exception as exc:  # noqa: BLE001 - audit failures must stop authorization
                return _error_decision(decision, "audit_write_failed", exc)
            return decision

    async def execute(
        self,
        *,
        request: AuthorizationRequest,
        executor: Callable[[ActionRequest], object],
    ) -> EnforcementResult:
        await self.execution_lock.acquire()
        held = True

        def release() -> None:
            nonlocal held
            if held:
                held = False
                self.execution_lock.release()

        try:
            return await self._execute_locked(
                request=request,
                executor=executor,
                release_before_executor=release,
            )
        finally:
            release()

    async def _execute_locked(
        self,
        *,
        request: AuthorizationRequest,
        executor: Callable[[ActionRequest], object],
        release_before_executor: Callable[[], None],
    ) -> EnforcementResult:
        decision = await self.authorize(request)
        if decision.status == AuthorizationStatus.ERROR:
            return EnforcementResult(
                decision=decision,
                execution_status=ExecutionStatus.INTERRUPTED,
                executor_invoked=False,
                failure_stage=ExecutionStage.AUTHORIZATION,
                error_type=_decision_error_type(decision),
                error_message="authorization_or_audit_failed",
            )
        if decision.status != AuthorizationStatus.ALLOW:
            return EnforcementResult(
                decision=decision,
                execution_status=ExecutionStatus.NOT_ATTEMPTED,
                executor_invoked=False,
            )

        expected_revision = None
        revalidation_exc: Exception | None = None
        refreshed = None
        async with self.authorization_lock:
            if self.consistency_repository is not None:
                try:
                    expected_revision = (
                        await self.consistency_repository.security_revision()
                    )
                except Exception as exc:  # noqa: BLE001 - consistency errors fail closed
                    failed = _error_decision(decision, "security_revision_failed", exc)
                    return EnforcementResult(
                        decision=failed,
                        execution_status=ExecutionStatus.INTERRUPTED,
                        executor_invoked=False,
                        failure_stage=ExecutionStage.REVALIDATION,
                        error_type=type(exc).__name__,
                        error_message="authorization_state_unavailable",
                    )

            try:
                refreshed = await self.engine.authorize(request)
            except Exception as exc:  # noqa: BLE001 - revalidation failures fail closed
                revalidation_exc = exc
        if revalidation_exc is not None or refreshed is None:
            failure_exc = revalidation_exc or RuntimeError(
                "authorization_revalidation_failed"
            )
            return EnforcementResult(
                decision=_error_decision(decision, "revalidation_failed", failure_exc),
                execution_status=ExecutionStatus.INTERRUPTED,
                executor_invoked=False,
                failure_stage=ExecutionStage.REVALIDATION,
                error_type=type(failure_exc).__name__,
                error_message="authorization_revalidation_failed",
            )
        if refreshed.status != AuthorizationStatus.ALLOW:
            status = (
                ExecutionStatus.INTERRUPTED
                if refreshed.status == AuthorizationStatus.ERROR
                else ExecutionStatus.NOT_ATTEMPTED
            )
            return EnforcementResult(
                decision=refreshed,
                execution_status=status,
                executor_invoked=False,
                failure_stage=ExecutionStage.REVALIDATION
                if status == ExecutionStatus.INTERRUPTED
                else None,
                error_type=_decision_error_type(refreshed)
                if status == ExecutionStatus.INTERRUPTED
                else None,
                error_message="authorization_changed_before_execution"
                if status == ExecutionStatus.INTERRUPTED
                else None,
            )
        decision = refreshed
        if not request.integrity_valid() or not request.action.fingerprint_valid():
            decision = _denial_decision(decision, "request_changed_before_execution")
            return EnforcementResult(
                decision=decision,
                execution_status=ExecutionStatus.NOT_ATTEMPTED,
                executor_invoked=False,
            )

        if decision.approval_reference and self.consistency_repository is None:
            if self.approval_service is None:
                failed = _error_decision(
                    decision, "approval_service_unavailable", RuntimeError()
                )
                return EnforcementResult(
                    decision=failed,
                    execution_status=ExecutionStatus.INTERRUPTED,
                    executor_invoked=False,
                    failure_stage=ExecutionStage.APPROVAL_CONSUMPTION,
                    error_type="ApprovalServiceUnavailable",
                    error_message="approval_verification_unavailable",
                )
            try:
                consumed = await self.approval_service.consume_for_request(
                    request,
                    decision.approval_reference,
                    policy_version=decision.policy_version,
                )
            except Exception as exc:  # noqa: BLE001 - storage failure prevents execution
                failed = _error_decision(decision, "approval_storage_failure", exc)
                return EnforcementResult(
                    decision=failed,
                    execution_status=ExecutionStatus.INTERRUPTED,
                    executor_invoked=False,
                    failure_stage=ExecutionStage.APPROVAL_CONSUMPTION,
                    error_type=type(exc).__name__,
                    error_message="approval_consumption_failed",
                )
            if not consumed:
                denied = _denial_decision(decision, "approval_replayed_or_revoked")
                return EnforcementResult(
                    decision=denied,
                    execution_status=ExecutionStatus.NOT_ATTEMPTED,
                    executor_invoked=False,
                )

        try:
            await self._write_audit(request, "execution_started", decision, "STARTED")
        except Exception as exc:  # noqa: BLE001 - audit failure prevents execution
            failed = _error_decision(
                decision, "audit_write_failed_before_execution", exc
            )
            return EnforcementResult(
                decision=failed,
                execution_status=ExecutionStatus.INTERRUPTED,
                executor_invoked=False,
                failure_stage=ExecutionStage.AUDIT,
                error_type=type(exc).__name__,
                error_message="execution_audit_failed",
            )

        if self.consistency_repository is not None:
            try:
                fence = await self.consistency_repository.commit_execution_fence(
                    expected_revision,
                    approval_id=decision.approval_reference,
                    now=self.approval_service.clock()
                    if decision.approval_reference and self.approval_service
                    else None,
                )
            except Exception as exc:  # noqa: BLE001 - storage errors fail closed
                failed = _error_decision(decision, "execution_fence_failed", exc)
                audit_error = None
                try:
                    await self._write_audit(
                        request, "execution_aborted", failed, "INTERRUPTED"
                    )
                except Exception as audit_exc:  # noqa: BLE001 - preserve fence error
                    audit_error = type(audit_exc).__name__
                return EnforcementResult(
                    decision=failed,
                    execution_status=ExecutionStatus.INTERRUPTED,
                    executor_invoked=False,
                    failure_stage=ExecutionStage.REVALIDATION,
                    error_type=type(exc).__name__,
                    error_message="execution_fence_unavailable",
                    post_execution_error=audit_error,
                )
            if fence == "STALE":
                failed = _error_decision(
                    decision,
                    "security_state_changed_before_execution",
                    RuntimeError("stale_authorization_snapshot"),
                )
                audit_error = None
                try:
                    await self._write_audit(
                        request, "execution_aborted", failed, "INTERRUPTED"
                    )
                except Exception as exc:  # noqa: BLE001 - preserve primary fence error
                    audit_error = type(exc).__name__
                return EnforcementResult(
                    decision=failed,
                    execution_status=ExecutionStatus.INTERRUPTED,
                    executor_invoked=False,
                    failure_stage=ExecutionStage.REVALIDATION,
                    error_type="StaleAuthorizationSnapshot",
                    error_message="security_state_changed_before_execution",
                    post_execution_error=audit_error,
                )
            if fence == "APPROVAL_INVALID":
                denied = _denial_decision(decision, "approval_replayed_or_revoked")
                try:
                    await self._write_audit(
                        request, "execution_aborted", denied, "NOT_ATTEMPTED"
                    )
                except Exception as exc:  # noqa: BLE001 - audit failure is an ERROR
                    failed = _error_decision(
                        denied, "audit_write_failed_after_approval_rejection", exc
                    )
                    return EnforcementResult(
                        decision=failed,
                        execution_status=ExecutionStatus.INTERRUPTED,
                        executor_invoked=False,
                        failure_stage=ExecutionStage.AUDIT,
                        error_type=type(exc).__name__,
                        error_message="execution_abort_audit_failed",
                    )
                return EnforcementResult(
                    decision=denied,
                    execution_status=ExecutionStatus.NOT_ATTEMPTED,
                    executor_invoked=False,
                )

        try:
            # Establish ordering through the actual executor call boundary. Release
            # before awaiting it so nested guarded MCP hops cannot deadlock.
            release_before_executor()
            value = executor(request.action)
            if inspect.isawaitable(value):
                value = await value
        except asyncio.CancelledError as exc:
            try:
                await asyncio.shield(
                    self._write_audit(
                        request, "execution_cancelled", decision, "INTERRUPTED"
                    )
                )
            except Exception as audit_exc:  # noqa: BLE001 - preserve cancellation
                exc.add_note(f"execution cancellation audit failed: {type(audit_exc).__name__}")
            raise
        except Exception as exc:  # noqa: BLE001 - executor errors are execution outcomes, not policy denials
            try:
                await self._write_audit(request, "execution_failed", decision, "FAILED")
                audit_error = None
            except Exception as audit_exc:  # noqa: BLE001 - retain executor failure as primary
                audit_error = type(audit_exc).__name__
            return EnforcementResult(
                decision=decision,
                execution_status=ExecutionStatus.FAILED,
                executor_invoked=True,
                error_type=type(exc).__name__,
                error_message="executor_failed",
                failure_stage=ExecutionStage.EXECUTOR,
                post_execution_error=audit_error,
            )
        try:
            await self._write_audit(
                request, "execution_completed", decision, "SUCCEEDED"
            )
            audit_error = None
        except Exception as exc:  # noqa: BLE001 - report post-execution audit failure
            audit_error = type(exc).__name__
        return EnforcementResult(
            decision=decision,
            execution_status=ExecutionStatus.SUCCEEDED,
            executor_invoked=True,
            value=value,
            post_execution_error=audit_error,
        )
