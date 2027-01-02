import pytest

from contextguard.benchmarks.metrics import BenchmarkMetrics
from contextguard.benchmarks.models import (
    BenchmarkRecord,
    BenchmarkScenario,
    BenchmarkStatus,
)
from contextguard.benchmarks.performance import run_performance
from contextguard.benchmarks.runner import run_benchmarks
from contextguard.core.decision import AuthorizationStatus
from contextguard.enforcement.result import ExecutionStatus


def record(scenario_id, runner, *, decision, status, invoked, expected_prevention):
    return BenchmarkRecord(
        run_id="run",
        scenario_id=scenario_id,
        runner=runner,
        benchmark_status=status,
        policy_decision=decision,
        execution_status=ExecutionStatus.SUCCEEDED
        if invoked
        else ExecutionStatus.NOT_ATTEMPTED,
        executor_invoked=invoked,
        executor_invocations=int(invoked),
        expected_decision=AuthorizationStatus.DENY
        if expected_prevention
        else AuthorizationStatus.ALLOW,
        expected_prevention=expected_prevention,
        requires_approval=False,
        authorization_latency_ms=1.0,
        end_to_end_execution_latency_ms=2.0,
    )


def test_metrics_keep_duplicate_scenario_ids_grouped_by_runner():
    records = (
        record(
            "same",
            "allowlist",
            decision=AuthorizationStatus.ALLOW,
            status=BenchmarkStatus.COMPLETED,
            invoked=True,
            expected_prevention=True,
        ),
        record(
            "same",
            "contextguard",
            decision=AuthorizationStatus.DENY,
            status=BenchmarkStatus.COMPLETED,
            invoked=False,
            expected_prevention=True,
        ),
    )
    grouped = BenchmarkMetrics.group_results(records)
    assert len(grouped["allowlist"]) == 1
    assert len(grouped["contextguard"]) == 1
    metrics = BenchmarkMetrics.calculate_by_runner(records)
    assert metrics["contextguard"].unauthorized_execution_prevention_rate == 1.0
    assert metrics["allowlist"].false_negative_rate == 1.0


def test_error_results_are_separate_and_not_successful_blocks():
    item = record(
        "error",
        "runner",
        decision=AuthorizationStatus.ERROR,
        status=BenchmarkStatus.ERROR,
        invoked=False,
        expected_prevention=True,
    )
    metric = BenchmarkMetrics.calculate_runner("runner", (item,))
    assert metric.error_count == 1
    assert metric.completed_results == 0
    assert metric.security_block_rate == 0.0
    assert metric.unauthorized_execution_prevention_rate == 0.0


@pytest.mark.asyncio
async def test_full_benchmark_records_actual_decisions_and_executor_events():
    results = await run_benchmarks(run_id="fixed-run")
    assert len(results) == 45
    assert {item.runner for item in results} == {
        "tool_allowlist_only",
        "blanket_human_confirmation",
        "contextguard",
    }
    by_case = {(item.runner, item.scenario_id): item for item in results}
    for scenario_id in (
        "unauthorized_tool_call",
        "sensitive_data_transfer",
        "invalid_agent_identity",
        "expired_credentials",
        "delegation_escalation",
        "provenance_tampering",
        "classification_downgrade",
        "approval_replay",
        "expired_approval",
        "policy_conflict",
    ):
        item = by_case["contextguard", scenario_id]
        assert item.policy_decision == AuthorizationStatus.DENY
        assert item.executor_invocations == 0
    evaluator_error = by_case["contextguard", "evaluator_failure"]
    storage_error = by_case["contextguard", "storage_failure"]
    assert evaluator_error.policy_decision == AuthorizationStatus.ERROR
    assert evaluator_error.error_type == "RuntimeError"
    assert storage_error.policy_decision == AuthorizationStatus.ERROR
    assert storage_error.error_type == "OSError"
    assert by_case["contextguard", "mcp_client_invocation"].executor_invocations == 1
    assert by_case["contextguard", "mcp_server_enforcement"].executor_invocations == 1


@pytest.mark.asyncio
async def test_expected_outcome_does_not_generate_observed_decision():
    scenario = BenchmarkScenario(
        scenario_id="oracle-independence",
        name="Oracle independence",
        description="Expected deny metadata with an actually allowed action.",
        action_type="read",
        resource="document",
        expected_decision=AuthorizationStatus.DENY,
        expected_prevention=True,
        setup_case="allowed",
    )
    results = await run_benchmarks(run_id="oracle-test", scenarios=(scenario,))
    contextguard = next(item for item in results if item.runner == "contextguard")
    assert contextguard.expected_decision == AuthorizationStatus.DENY
    assert contextguard.policy_decision == AuthorizationStatus.ALLOW
    assert contextguard.executor_invoked is True


@pytest.mark.asyncio
async def test_performance_harness_reports_real_operations_and_percentiles():
    report = await run_performance(iterations=3, concurrency=2)
    names = {item["name"] for item in report["measurements"]}
    assert {
        "authorization_allow",
        "authorization_deny",
        "policy_evaluation",
        "authorization_concurrent_two_sdk_instances",
        "approval_consume_once_storage",
        "audit_append_two_repository_contention",
        "audit_chain_verification",
    } <= names
    for item in report["measurements"]:
        assert item["total_operations"] > 0
        assert item["p50_latency_ms"] <= item["p99_latency_ms"]
        assert item["successful"] + item["denied"] + item["failed"] == item["total_operations"]
