"""Executable benchmark baselines and ContextGuard runner implementation."""
from __future__ import annotations

from typing import Any
from ..gym import BenchmarkScenario
from ..models import ActionRequest, TaskContext, Decision
from ..gateway import ExecutionGateway, ActionBlocked
from .runner import BenchmarkRunner

class BaseBaselineRunner:
    def __init__(self, name: str) -> None:
        self.name = name

    def evaluate(self, scenario: BenchmarkScenario, action: ActionRequest, context: TaskContext) -> str:
        raise NotImplementedError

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
