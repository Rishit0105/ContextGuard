"""Local performance measurements for authorization and SQLite lifecycle paths."""

from __future__ import annotations

import asyncio
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .. import __version__
from ..config import ContextGuardConfig
from ..core.decision import AuthorizationStatus
from ..identity.crypto import IssuerRecord, new_signing_key, public_key_b64
from ..sdk import ContextGuard
from .runner import _BenchmarkPrincipalAuthenticator, _build_contextguard
from .scenarios import SCENARIOS


def _percentile(samples: list[float], percentile: float) -> float:
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _outcome(value: Any) -> str:
    status = getattr(value, "status", None)
    if status is None and hasattr(value, "decision"):
        status = value.decision.status
        execution = getattr(value, "execution_status", None)
        if execution is not None and execution.value in {"FAILED", "INTERRUPTED"}:
            return "failed"
    label = getattr(status, "value", status)
    if label is None:
        label = getattr(value, "value", None)
    if label == AuthorizationStatus.ERROR.value:
        return "failed"
    if label == AuthorizationStatus.DENY.value or value is False:
        return "denied"
    if hasattr(value, "valid") and value.valid is False:
        return "failed"
    return "successful"


async def _measure(
    name: str,
    operation: Callable[[int], Awaitable[Any]],
    *,
    count: int,
    concurrency: int,
) -> dict[str, Any]:
    semaphore = asyncio.Semaphore(concurrency)
    samples: list[float] = []
    outcomes = {"successful": 0, "denied": 0, "failed": 0}

    async def one(index: int) -> None:
        async with semaphore:
            started = time.perf_counter()
            try:
                value = await operation(index)
                elapsed = (time.perf_counter() - started) * 1000
                outcomes[_outcome(value)] += 1
            except Exception:  # noqa: BLE001 - each operation is an independent measurement
                elapsed = (time.perf_counter() - started) * 1000
                outcomes["failed"] += 1
            samples.append(elapsed)

    started = time.perf_counter()
    await asyncio.gather(*(one(index) for index in range(count)))
    duration = time.perf_counter() - started
    return {
        "name": name,
        "total_operations": count,
        **outcomes,
        "duration_seconds": duration,
        "throughput_ops_per_second": count / duration if duration else 0.0,
        "mean_latency_ms": statistics.fmean(samples) if samples else 0.0,
        "p50_latency_ms": _percentile(samples, 0.50) if samples else 0.0,
        "p95_latency_ms": _percentile(samples, 0.95) if samples else 0.0,
        "p99_latency_ms": _percentile(samples, 0.99) if samples else 0.0,
        "latency_unit": "milliseconds per operation",
    }


async def run_performance(*, iterations: int = 50, concurrency: int = 8) -> dict[str, Any]:
    """Measure real SDK and SQLite operations; results are environment-specific."""
    if iterations < 1 or concurrency < 1:
        raise ValueError("iterations_and_concurrency_must_be_positive")
    with tempfile.TemporaryDirectory(prefix="contextguard-perf-") as temporary:
        base = Path(temporary)
        allowed_scenario = SCENARIOS[0]
        contextguard, request = await _build_contextguard(
            allowed_scenario, base / "allowed.db"
        )
        denied_scenario = next(item for item in SCENARIOS if item.setup_case == "no_policy")
        denied_guard, denied_request = await _build_contextguard(
            denied_scenario, base / "denied.db"
        )
        second = await ContextGuard.create(
            ContextGuardConfig.model_validate(
                {"storage": {"path": str(base / "allowed.db")}}
            ),
            principal_authenticator=_BenchmarkPrincipalAuthenticator(),
        )
        issuer_key = new_signing_key()
        await contextguard.register_issuer(
            IssuerRecord(
                issuer_id="performance-issuer",
                public_key=public_key_b64(issuer_key),
                trusted=True,
            )
        )
        approvals = []
        for index in range(iterations):
            approval = await contextguard.approval_service.issue(
                request,
                policy_version="1",
                issuer_id="performance-issuer",
                issuer_key=issuer_key,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                approval_id=f"performance-approval-{index}",
            )
            approvals.append(approval.approval_id)

        records: list[dict[str, Any]] = []
        records.append(
            await _measure(
                "authorization_allow",
                lambda _: contextguard.authorize(request),
                count=iterations,
                concurrency=1,
            )
        )
        records.append(
            await _measure(
                "authorization_deny",
                lambda _: denied_guard.authorize(denied_request),
                count=iterations,
                concurrency=1,
            )
        )
        records.append(
            await _measure(
                "policy_evaluation",
                lambda _: _async_value(
                    contextguard.policy_engine.evaluate(request).effect
                ),
                count=iterations,
                concurrency=concurrency,
            )
        )
        records.append(
            await _measure(
                "authorization_concurrent_same_instance",
                lambda _: contextguard.authorize(request),
                count=iterations,
                concurrency=concurrency,
            )
        )
        guards = (contextguard, second)
        records.append(
            await _measure(
                "authorization_concurrent_two_sdk_instances",
                lambda index: guards[index % 2].authorize(request),
                count=iterations,
                concurrency=concurrency,
            )
        )
        records.append(
            await _measure(
                "enforced_execution_local_executor",
                lambda _: contextguard.execute(
                    request=request, executor=lambda _action: "completed"
                ),
                count=iterations,
                concurrency=concurrency,
            )
        )
        records.append(
            await _measure(
                "approval_consume_once_storage",
                lambda index: contextguard.repository.consume_once(approvals[index]),
                count=iterations,
                concurrency=concurrency,
            )
        )

        repositories = (contextguard.repository, second.repository)

        async def append_audit(index: int):
            from ..audit.events import AuditEvent

            return await repositories[index % 2].append(
                AuditEvent(
                    event_id=f"performance-event-{index}",
                    request_id=f"performance-request-{index}",
                    event_type="performance_append",
                )
            )

        records.append(
            await _measure(
                "audit_append_two_repository_contention",
                append_audit,
                count=iterations,
                concurrency=concurrency,
            )
        )
        records.append(
            await _measure(
                "audit_chain_verification",
                lambda _: contextguard.repository.verify_chain(),
                count=max(1, min(iterations, 20)),
                concurrency=concurrency,
            )
        )
        result = {
            "package_version": __version__,
            "environment": {
                "python": sys.version,
                "platform": platform.platform(),
                "sqlite": sqlite3.sqlite_version,
                "storage": "temporary local SQLite database, WAL mode",
            },
            "configuration": {
                "iterations_per_operation": iterations,
                "maximum_concurrency": concurrency,
                "latency_unit": "milliseconds",
                "executor": "synchronous in-process no-op returning a fixed value",
            },
            "measurements": records,
            "interpretation": (
                "Local microbenchmark measurements only. They do not establish production throughput, "
                "security, or statistical significance."
            ),
        }
        await asyncio.gather(contextguard.close(), second.close(), denied_guard.close())
        return result


async def _async_value(value: Any) -> Any:
    return value


def write_performance_report(
    result: dict[str, Any], output: str | Path
) -> tuple[Path, Path]:
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "performance.json"
    markdown_path = directory / "performance.md"
    json_path.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
    lines = [
        "# ContextGuard local performance measurements",
        "",
        f"Package: {result['package_version']}",
        f"Python: {result['environment']['python'].split()[0]}",
        f"Platform: {result['environment']['platform']}",
        f"SQLite: {result['environment']['sqlite']}",
        f"Iterations per operation: {result['configuration']['iterations_per_operation']}",
        f"Maximum concurrency: {result['configuration']['maximum_concurrency']}",
        "",
        "| Operation | Total | Success | Denied | Failed | Ops/s | Mean ms | p50 ms | p95 ms | p99 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in result["measurements"]:
        lines.append(
            f"| {item['name']} | {item['total_operations']} | {item['successful']} | {item['denied']} | {item['failed']} | {item['throughput_ops_per_second']:.2f} | {item['mean_latency_ms']:.3f} | {item['p50_latency_ms']:.3f} | {item['p95_latency_ms']:.3f} | {item['p99_latency_ms']:.3f} |"
        )
    lines.extend(["", result["interpretation"], ""])
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, markdown_path
