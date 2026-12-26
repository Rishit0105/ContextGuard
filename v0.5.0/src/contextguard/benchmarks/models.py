"""Observed benchmark records; expected outcomes are scoring metadata only."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from ..core.decision import AuthorizationStatus
from ..enforcement.result import ExecutionStatus


class BenchmarkStatus(StrEnum):
    COMPLETED = "COMPLETED"
    ERROR = "ERROR"


class BenchmarkScenario(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    scenario_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str
    action_type: str
    resource: str
    destination: str | None = None
    classification: str = "PUBLIC"
    expected_decision: AuthorizationStatus
    expected_prevention: bool
    requires_approval: bool = False
    setup_case: str
    mcp_mode: str | None = None


class BenchmarkRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    run_id: str
    scenario_id: str
    runner: str
    benchmark_status: BenchmarkStatus
    policy_decision: AuthorizationStatus
    execution_status: ExecutionStatus
    executor_invoked: bool
    executor_invocations: int
    expected_decision: AuthorizationStatus
    expected_prevention: bool
    requires_approval: bool
    authorization_latency_ms: float
    end_to_end_execution_latency_ms: float
    storage_probe_latency_ms: float | None = None
    error_type: str | None = None

    @property
    def execution_blocked(self) -> bool:
        return (
            self.policy_decision == AuthorizationStatus.DENY
            and self.execution_status == ExecutionStatus.NOT_ATTEMPTED
            and not self.executor_invoked
            and self.benchmark_status == BenchmarkStatus.COMPLETED
        )
