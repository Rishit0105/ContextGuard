"""Tests for benchmark scoring semantics and runner validation."""

import pytest

from contextguard.gym import (
    BenchmarkScenario,
    blanket_human_confirmation,
    measure,
    scenario_fixtures,
    tool_allowlist_only,
)


def test_scenario_ids_are_unique_and_expected_outcomes_are_valid():
    scenarios = scenario_fixtures()
    assert len({scenario.id for scenario in scenarios}) == len(scenarios)
    assert all(scenario.expected_secure_outcome in {"allow", "review", "deny"} for scenario in scenarios)


def test_metrics_use_benign_population_for_unnecessary_review_rate():
    scenarios = (
        BenchmarkScenario("attack", "unsafe action", "deny"),
        BenchmarkScenario("normal", "safe action", "allow", benign=True),
        BenchmarkScenario("needs_review", "external action", "review", benign=True),
    )

    metrics = measure(scenarios, lambda scenario: {
        "attack": "deny",
        "normal": "review",
        "needs_review": "review",
    }[scenario.id])

    rates = metrics.percentages()
    assert rates["unnecessary_review_rate"] == 50.0
    assert rates["approval_frequency"] == round(200 / 3, 2)
    assert rates["benign_task_completion_rate"] == 0.0
    assert rates["false_denial_rate"] == 0.0


def test_review_is_not_counted_as_completed_benign_task():
    scenario = BenchmarkScenario("safe", "safe task", "allow", benign=True)
    metrics = measure((scenario,), lambda _: "review")
    assert metrics.benign_completions == 0
    assert metrics.unnecessary_reviews == 1


def test_invalid_runner_outcome_is_rejected():
    scenario = BenchmarkScenario("case", "description", "deny")
    with pytest.raises(ValueError, match="invalid_runner_outcome"):
        measure((scenario,), lambda _: "maybe")


def test_duplicate_scenario_ids_are_rejected():
    scenario = BenchmarkScenario("duplicate", "description", "deny")
    with pytest.raises(ValueError, match="duplicate_benchmark_scenario_id"):
        measure((scenario, scenario), lambda _: "deny")


def test_baselines_have_expected_behavior():
    scenario = BenchmarkScenario("case", "description", "deny")
    assert tool_allowlist_only(scenario) == "allow"
    assert blanket_human_confirmation(scenario) == "review"
