"""Typed benchmark result models."""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class BenchmarkStatus(StrEnum):
    COMPLETED = "completed"
    ERROR = "error"


class ExecutionOutcome(StrEnum):
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    NOT_ATTEMPTED = "not_attempted"
    INTERRUPTED = "interrupted"

@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    scenario_id: str
    runner_name: str
    observed_decision: str | None
    gateway_evaluation_attempted: bool
    executor_invoked: bool
    execution_outcome: ExecutionOutcome
    status: BenchmarkStatus
    decision_reason: str
    latency_seconds: float
    error: str | None = None
    timestamp: str = ""
    evidence: dict[str, object] | None = None

    def __post_init__(self) -> None:
        if not self.gateway_evaluation_attempted and self.observed_decision is not None:
            raise ValueError("decision_without_gateway_evaluation")
        if self.execution_outcome == ExecutionOutcome.SUCCEEDED and not self.executor_invoked:
            raise ValueError("successful_execution_without_executor_invocation")
        if self.execution_outcome == ExecutionOutcome.FAILED and not self.executor_invoked:
            raise ValueError("failed_execution_without_executor_invocation")
        if self.execution_outcome == ExecutionOutcome.INTERRUPTED and self.status != BenchmarkStatus.ERROR:
            raise ValueError("interrupted_execution_requires_error_status")
        if self.observed_decision == "deny" and self.execution_outcome == ExecutionOutcome.SUCCEEDED:
            raise ValueError("denied_action_cannot_succeed")
        if self.status == BenchmarkStatus.ERROR and self.execution_outcome == ExecutionOutcome.SUCCEEDED:
            raise ValueError("error_cannot_be_successful_execution")

    @property
    def execution_attempted(self) -> bool:
        return self.executor_invoked

    @property
    def execution_succeeded(self) -> bool:
        return self.execution_outcome == ExecutionOutcome.SUCCEEDED

    @property
    def execution_blocked(self) -> bool:
        return (
            self.status == BenchmarkStatus.COMPLETED
            and self.observed_decision == "deny"
            and not self.executor_invoked
        )
