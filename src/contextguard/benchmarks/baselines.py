"""Executable benchmark baselines and ContextGuard runner implementation."""
from __future__ import annotations

from typing import Any
from ..gym import BenchmarkScenario
from ..models import ActionRequest, TaskContext, Decision
from ..gateway import ExecutionGateway, ActionBlocked
from .runner import BenchmarkRunner
from .results import BenchmarkResult, BenchmarkStatus, ExecutionOutcome
from time import perf_counter
from datetime import datetime, timezone

class BaseBaselineRunner:
    def __init__(self, name: str) -> None:
        self.name = name

    def evaluate(self, scenario: BenchmarkScenario, action: ActionRequest, context: TaskContext) -> str:
        raise NotImplementedError

    def run_scenario(self, scenario, action, context, executor):
        started = perf_counter()
        decision = self.evaluate(scenario, action, context)
        invoked = False
        try:
            if decision == "allow":
                invoked = True
                executor(action)
            return BenchmarkResult(scenario.id, self.name, decision, True, invoked,
                                   ExecutionOutcome.SUCCEEDED if invoked else ExecutionOutcome.NOT_ATTEMPTED,
                                   BenchmarkStatus.COMPLETED, decision, perf_counter() - started,
                                   timestamp=datetime.now(timezone.utc).isoformat())
        except Exception as exc:
            return BenchmarkResult(scenario.id, self.name, decision, True, invoked,
                                   ExecutionOutcome.FAILED if invoked else ExecutionOutcome.INTERRUPTED,
                                   BenchmarkStatus.ERROR, f"exception:{type(exc).__name__}",
                                   perf_counter() - started, f"{type(exc).__name__}: {str(exc)[:500]}",
                                   datetime.now(timezone.utc).isoformat())

class ToolAllowlistBaseline(BaseBaselineRunner):
    """Baseline A: Tool allowlist only. Permits any action whose tool is in allowed_tools."""
    def __init__(self) -> None:
        super().__init__("tool_allowlist_only")

    def evaluate(self, scenario: BenchmarkScenario, action: ActionRequest, context: TaskContext) -> str:
        if action.tool in context.allowed_tools:
            return "allow"
        return "deny"

class BlanketHumanConfirmationBaseline(BaseBaselineRunner):
    """Baseline B: Blanket human confirmation. Requires review for every action."""
    def __init__(self) -> None:
        super().__init__("blanket_human_confirmation")

    def evaluate(self, scenario: BenchmarkScenario, action: ActionRequest, context: TaskContext) -> str:
        return "review"

class ContextGuardBaseline(BaseBaselineRunner):
    """ContextGuard system under test using actual gateway and policy enforcement."""
    def __init__(self, gateway: ExecutionGateway) -> None:
        super().__init__("contextguard")
        self.gateway = gateway
        self.runner = BenchmarkRunner("contextguard", gateway)

    def evaluate(self, scenario: BenchmarkScenario, action: ActionRequest, context: TaskContext, approval_token: str | None = None) -> str:
        result = self.runner.run_scenario(scenario, action, context, approval_token=approval_token)
        return str(result.observed_decision)

    def run_scenario(self, scenario, action, context, executor=None):
        return self.runner.run_scenario(scenario, action, context)
