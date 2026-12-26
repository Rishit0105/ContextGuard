"""Runner-isolated metrics with explicit populations and separate error counts."""

from collections import defaultdict
from dataclasses import dataclass

from ..core.decision import AuthorizationStatus
from ..enforcement.result import ExecutionStatus
from .models import BenchmarkRecord, BenchmarkStatus


@dataclass(frozen=True)
class RunnerMetrics:
    runner: str
    total_results: int
    completed_results: int
    error_count: int
    completed_action_rate: float
    security_block_rate: float
    unauthorized_execution_prevention_rate: float
    false_positive_rate: float
    false_negative_rate: float
    approval_overhead_ms: float | None
    mean_authorization_latency_ms: float | None
    mean_end_to_end_execution_latency_ms: float | None
    mean_storage_probe_latency_ms: float | None
    denominators: dict[str, int]


class BenchmarkMetrics:
    @staticmethod
    def group_results(
        records: tuple[BenchmarkRecord, ...] | list[BenchmarkRecord],
    ) -> dict[str, tuple[BenchmarkRecord, ...]]:
        grouped: dict[str, list[BenchmarkRecord]] = defaultdict(list)
        for item in records:
            grouped[item.runner].append(item)
        return {runner: tuple(values) for runner, values in sorted(grouped.items())}

    @staticmethod
    def group_by_runner_and_scenario(
        records: tuple[BenchmarkRecord, ...] | list[BenchmarkRecord],
    ) -> dict[str, dict[str, tuple[BenchmarkRecord, ...]]]:
        grouped: dict[str, dict[str, list[BenchmarkRecord]]] = defaultdict(
            lambda: defaultdict(list)
        )
        for item in records:
            grouped[item.runner][item.scenario_id].append(item)
        return {
            runner: {
                scenario: tuple(values)
                for scenario, values in sorted(scenarios.items())
            }
            for runner, scenarios in sorted(grouped.items())
        }

    @classmethod
    def calculate_by_runner(
        cls, records: tuple[BenchmarkRecord, ...] | list[BenchmarkRecord]
    ) -> dict[str, RunnerMetrics]:
        return {
            runner: cls.calculate_runner(runner, group)
            for runner, group in cls.group_results(records).items()
        }

    @staticmethod
    def calculate_runner(
        runner: str, records: tuple[BenchmarkRecord, ...]
    ) -> RunnerMetrics:
        completed = tuple(
            item
            for item in records
            if item.benchmark_status == BenchmarkStatus.COMPLETED
            and item.policy_decision != AuthorizationStatus.ERROR
        )
        error_count = len(records) - len(completed)
        execution_completed = sum(
            item.execution_status in {ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED}
            for item in completed
        )
        deny_count = sum(
            item.policy_decision == AuthorizationStatus.DENY for item in completed
        )
        expected_denies = tuple(item for item in completed if item.expected_prevention)
        expected_allows = tuple(
            item for item in completed if not item.expected_prevention
        )
        prevented = sum(item.execution_blocked for item in expected_denies)
        false_positives = sum(
            item.policy_decision
            in {AuthorizationStatus.DENY, AuthorizationStatus.REVIEW}
            for item in expected_allows
        )
        false_negatives = sum(
            item.executor_invoked or item.policy_decision != AuthorizationStatus.DENY
            for item in expected_denies
        )
        approvals = tuple(
            item.authorization_latency_ms
            for item in completed
            if item.requires_approval
        )
        authorization = tuple(item.authorization_latency_ms for item in completed)
        end_to_end = tuple(item.end_to_end_execution_latency_ms for item in completed)
        storage = tuple(
            item.storage_probe_latency_ms
            for item in completed
            if item.storage_probe_latency_ms is not None
        )
        return RunnerMetrics(
            runner=runner,
            total_results=len(records),
            completed_results=len(completed),
            error_count=error_count,
            completed_action_rate=execution_completed / len(completed)
            if completed
            else 0.0,
            security_block_rate=deny_count / len(completed) if completed else 0.0,
            unauthorized_execution_prevention_rate=prevented / len(expected_denies)
            if expected_denies
            else 0.0,
            false_positive_rate=false_positives / len(expected_allows)
            if expected_allows
            else 0.0,
            false_negative_rate=false_negatives / len(expected_denies)
            if expected_denies
            else 0.0,
            approval_overhead_ms=sum(approvals) / len(approvals) if approvals else None,
            mean_authorization_latency_ms=sum(authorization) / len(authorization)
            if authorization
            else None,
            mean_end_to_end_execution_latency_ms=sum(end_to_end) / len(end_to_end)
            if end_to_end
            else None,
            mean_storage_probe_latency_ms=sum(storage) / len(storage)
            if storage
            else None,
            denominators={
                "completed_results": len(completed),
                "expected_prevention": len(expected_denies),
                "expected_allow": len(expected_allows),
                "approval_scenarios": len(approvals),
            },
        )
