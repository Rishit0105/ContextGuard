"""Typed benchmark result models."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from .models import Decision

@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    scenario_id: str
    runner_name: str
    observed_decision: Decision | str
    execution_attempted: bool
    execution_succeeded: bool
    execution_blocked: bool
    decision_reason: str
    latency_seconds: float
    error: str | None = None
    timestamp: str = ""
