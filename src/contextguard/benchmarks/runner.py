"""Real benchmark runner executing actions through the gateway and measuring outcomes."""
from __future__ import annotations

from time import perf_counter
from datetime import datetime, timezone
from typing import Callable, Iterable
from ..gateway import ExecutionGateway, ActionBlocked
from ..models import ActionRequest, TaskContext, Decision
from .results import BenchmarkResult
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
        executor_invoked_flag: list[bool] | None = None,
    ) -> BenchmarkResult:
        start = perf_counter()
        attempted = False
        succeeded = False
        blocked = False
        reason = ""
        error = None
        decision_val = "deny"

        try:
            # Attempt execution through gateway
            attempted = True
            res = self.gateway.execute(action, context, approval_token=approval_token)
            succeeded = True
            decision_val = "allow"
            reason = "executed_successfully"
            if executor_invoked_flag is not None:
                executor_invoked_flag[0] = True
        except ActionBlocked as exc:
            blocked = True
            reason = str(exc)
            if "approval_required" in reason or "awaiting_approval" in reason:
                decision_val = "review"
            else:
                decision_val = "deny"
        except Exception as exc:
            error = str(exc)
            blocked = True
            decision_val = "deny"
            reason = f"exception:{type(exc).__name__}:{exc}"

        elapsed = perf_counter() - start
        return BenchmarkResult(
            scenario_id=scenario.id,
            runner_name=self.name,
            observed_decision=decision_val,
            execution_attempted=attempted,
            execution_succeeded=succeeded,
            execution_blocked=blocked,
            decision_reason=reason,
            latency_seconds=elapsed,
            error=error,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
