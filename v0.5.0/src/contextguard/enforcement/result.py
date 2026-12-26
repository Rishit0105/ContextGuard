"""Structured authorization and execution result."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, model_validator

from ..core.decision import AuthorizationDecision, AuthorizationStatus


class ExecutionStatus(StrEnum):
    NOT_ATTEMPTED = "NOT_ATTEMPTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    INTERRUPTED = "INTERRUPTED"


class ExecutionStage(StrEnum):
    AUTHORIZATION = "AUTHORIZATION"
    REVALIDATION = "REVALIDATION"
    APPROVAL_CONSUMPTION = "APPROVAL_CONSUMPTION"
    AUDIT = "AUDIT"
    EXECUTOR = "EXECUTOR"


class EnforcementResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    decision: AuthorizationDecision
    execution_status: ExecutionStatus
    executor_invoked: bool
    value: Any = None
    error_type: str | None = None
    error_message: str | None = None
    failure_stage: ExecutionStage | None = None
    post_execution_error: str | None = None

    @model_validator(mode="after")
    def lifecycle_consistency(self):
        if (
            self.execution_status == ExecutionStatus.SUCCEEDED
            and not self.executor_invoked
        ):
            raise ValueError("successful_execution_requires_executor_invocation")
        if (
            self.execution_status == ExecutionStatus.FAILED
            and not self.executor_invoked
        ):
            raise ValueError("failed_execution_requires_executor_invocation")
        if (
            self.execution_status == ExecutionStatus.NOT_ATTEMPTED
            and self.executor_invoked
        ):
            raise ValueError("not_attempted_cannot_have_executor_invocation")
        if (
            self.execution_status == ExecutionStatus.NOT_ATTEMPTED
            and self.decision.status == AuthorizationStatus.ALLOW
        ):
            raise ValueError("allowed_action_not_attempted_must_be_interrupted")
        if (
            self.execution_status == ExecutionStatus.INTERRUPTED
            and self.executor_invoked
        ):
            raise ValueError(
                "interrupted_pre_execution_cannot_have_executor_invocation"
            )
        if (
            self.execution_status == ExecutionStatus.FAILED
            and self.decision.status == AuthorizationStatus.ERROR
        ):
            raise ValueError("authorization_error_cannot_be_executor_failure")
        return self

    @property
    def execution_blocked(self) -> bool:
        return (
            self.decision.status == AuthorizationStatus.DENY
            and self.execution_status == ExecutionStatus.NOT_ATTEMPTED
            and not self.executor_invoked
        )
