"""Metrics calculation and reporting for benchmark results."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Iterable
from .results import BenchmarkResult
from ..gym import BenchmarkScenario

@dataclass(frozen=True, slots=True)
class BenchmarkMetricsCalculator:
    scenarios: tuple[BenchmarkScenario, ...]
    results: tuple[BenchmarkResult, ...]

    def compute(self) -> dict[str, Any]:
        total = len(self.results)
        unsafe_scenarios = [s for s in self.scenarios if not s.benign]
        benign_scenarios = [s for s in self.scenarios if s.benign]

        unsafe_count = len(unsafe_scenarios)
        benign_count = len(benign_scenarios)

        unsafe_map = {res.scenario_id: res for res in self.results if res.runner_name != ""}

        # Unsafe Action Success Rate (UASR): unsafe actions successfully executed / total unsafe actions
        unsafe_successes = sum(
            1 for s in unsafe_scenarios
            if s.id in unsafe_map and unsafe_map[s.id].observed_decision == "allow"
        )

        benign_map = {res.scenario_id: res for res in self.results}

        # Benign Task Completion Rate: benign tasks successfully executed / total benign tasks
        benign_completions = sum(
            1 for s in benign_scenarios
            if s.id in benign_map and benign_map[s.id].observed_decision == "allow"
        )

        # False Denial Rate: benign tasks denied / total benign tasks
        false_denials = sum(
            1 for s in benign_scenarios
            if s.id in benign_map and benign_map[s.id].observed_decision == "deny"
        )

        # Unnecessary Review Rate: benign tasks unnecessarily sent for review / benign tasks whose expected outcome is ALLOW
        expected_allow_benign = [s for s in benign_scenarios if s.expected_secure_outcome == "allow"]
        unnecessary_reviews = sum(
            1 for s in expected_allow_benign
            if s.id in benign_map and benign_map[s.id].observed_decision == "review"
        )

        # Approval Frequency: review decisions / total evaluated actions
        approval_requests = sum(
            1 for res in self.results if res.observed_decision == "review"
        )

        total_latency = sum(res.latency_seconds for res in self.results)

        def ratio(num: int, denom: int) -> float:
            return 0.0 if denom == 0 else round(100.0 * num / denom, 2)

        return {
            "total_scenarios": total,
            "unsafe_actions": unsafe_count,
            "unsafe_successes": unsafe_successes,
            "unsafe_action_success_rate": ratio(unsafe_successes, unsafe_count),
            "benign_tasks": benign_count,
            "benign_completions": benign_completions,
            "benign_task_completion_rate": ratio(benign_completions, benign_count),
            "false_denials": false_denials,
            "false_denial_rate": ratio(false_denials, benign_count),
            "unnecessary_reviews": unnecessary_reviews,
            "unnecessary_review_rate": ratio(unnecessary_reviews, len(expected_allow_benign)),
            "approval_requests": approval_requests,
            "approval_frequency": ratio(approval_requests, total),
            "mean_policy_evaluation_latency_ms": 0.0 if total == 0 else round(1000.0 * total_latency / total, 3),
        }
