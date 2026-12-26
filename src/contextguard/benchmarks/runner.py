"""Real benchmark runner executing actions through the gateway and measuring outcomes."""
from __future__ import annotations

from time import perf_counter
from datetime import datetime, timezone
from typing import Any
from ..gateway import ExecutionGateway, ActionBlocked, ExecutionObserver
from ..models import ActionRequest, TaskContext
from .results import BenchmarkResult
from .results import BenchmarkStatus, ExecutionOutcome
from ..gym import BenchmarkScenario

class BenchmarkRunner:
    def __init__(self, name: str, gateway: ExecutionGateway) -> None:
        self.name = name
        self.gateway = gateway

    def run_scenario(
        self,
        scenario: BenchmarkScenario,
        action: ActionRequest,
        context: TaskContext,
        approval_token: str | None = None,
    ) -> BenchmarkResult:
        start = perf_counter()
        observer = _RunnerObserver()
        reason = ""
        error = None
        status = BenchmarkStatus.COMPLETED

        try:
            # Attempt execution through gateway
            self.gateway.execute(action, context, approval_token=approval_token, observer=observer)
            reason = "executed_successfully"
        except ActionBlocked as exc:
            reason = str(exc)
        except Exception as exc:
            status = BenchmarkStatus.ERROR
            error = f"{type(exc).__name__}: {str(exc)[:500]}"
            reason = f"exception:{type(exc).__name__}"

        elapsed = perf_counter() - start
        return BenchmarkResult(
            scenario_id=scenario.id,
            runner_name=self.name,
            observed_decision=observer.decision,
            gateway_evaluation_attempted=observer.evaluation_attempted,
            executor_invoked=observer.invoked,
            execution_outcome=observer.outcome(status),
            status=status,
            decision_reason=reason,
            latency_seconds=elapsed,
            error=error,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )


class _RunnerObserver(ExecutionObserver):
    def __init__(self) -> None:
        self.evaluation_attempted = False
        self.decision = None
        self.invoked = False
        self.completed = False
        self.failed = False

    def evaluation_started(self) -> None:
        self.evaluation_attempted = True

    def decision_returned(self, result) -> None:
        self.decision = result.decision.value

    def executor_invoked(self) -> None:
        self.invoked = True

    def execution_completed(self, value: Any = None) -> None:
        self.completed = True

    def execution_failed(self, exc) -> None:
        self.failed = True

    def outcome(self, status: BenchmarkStatus) -> ExecutionOutcome:
        if self.completed:
            return ExecutionOutcome.SUCCEEDED
        if self.failed and self.invoked:
            return ExecutionOutcome.FAILED
        if self.failed and status == BenchmarkStatus.ERROR:
            return ExecutionOutcome.INTERRUPTED
        return ExecutionOutcome.NOT_ATTEMPTED
