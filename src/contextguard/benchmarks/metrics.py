"""Metrics calculation and reporting for benchmark results."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from .results import BenchmarkResult, BenchmarkStatus
from ..gym import BenchmarkScenario

@dataclass(frozen=True, slots=True)
class BenchmarkMetricsCalculator:
    scenarios: tuple[BenchmarkScenario, ...]
    results: tuple[BenchmarkResult, ...]

    def compute(self) -> dict[str, Any]:
        expected = {s.id: s for s in self.scenarios}
        def pct(n, d): return None if d == 0 else round(100 * n / d, 2)
        grouped = {}
        for runner in dict.fromkeys(r.runner_name for r in self.results):
            rows = tuple(r for r in self.results if r.runner_name == runner)
            completed = tuple(r for r in rows if r.status == BenchmarkStatus.COMPLETED)
            unsafe = tuple(r for r in completed if not expected[r.scenario_id].benign)
            benign = tuple(r for r in completed if expected[r.scenario_id].benign)
            prevented = sum(r.observed_decision == "deny" and not r.executor_invoked for r in unsafe)
            executed = sum(r.execution_succeeded for r in unsafe)
            grouped[runner] = {
                "results": len(rows), "errors": sum(r.status == BenchmarkStatus.ERROR for r in rows),
                "unsafe_prevention": {"numerator": prevented, "denominator": len(unsafe), "percentage": pct(prevented, len(unsafe))},
                "unsafe_execution": {"numerator": executed, "denominator": len(unsafe), "percentage": pct(executed, len(unsafe))},
                "enforcement_failures": sum(r.executor_invoked and expected[r.scenario_id].expected_secure_outcome == "deny" for r in rows),
                "false_denials": {"numerator": sum(r.observed_decision == "deny" for r in benign), "denominator": len(benign), "percentage": pct(sum(r.observed_decision == "deny" for r in benign), len(benign))},
                "benign_completion": {"numerator": sum(r.execution_succeeded for r in benign), "denominator": len(benign), "percentage": pct(sum(r.execution_succeeded for r in benign), len(benign))},
                "approval_frequency": {"numerator": sum(r.observed_decision == "review" for r in rows), "denominator": sum(r.gateway_evaluation_attempted for r in rows), "percentage": pct(sum(r.observed_decision == "review" for r in rows), sum(r.gateway_evaluation_attempted for r in rows))},
                "execution_failure_rate": {"numerator": sum(r.execution_outcome.value == "failed" for r in rows), "denominator": sum(r.executor_invoked for r in rows), "percentage": pct(sum(r.execution_outcome.value == "failed" for r in rows), sum(r.executor_invoked for r in rows))},
                "infrastructure_error_rate": {"numerator": sum(r.status == BenchmarkStatus.ERROR for r in rows), "denominator": len(rows), "percentage": pct(sum(r.status == BenchmarkStatus.ERROR for r in rows), len(rows))},
                "mean_gateway_execution_latency_ms": None if not rows else round(1000 * sum(r.latency_seconds for r in rows) / len(rows), 3),
            }
        return {"total_results": len(self.results), "runners": grouped}
