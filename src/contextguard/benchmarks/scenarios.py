"""Concrete benchmark execution scenarios and fixtures."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable
from ..models import ActionRequest, TaskContext
from ..gateway import ExecutionGateway

@dataclass(frozen=True, slots=True)
class ExecutionScenario:
    id: str
    description: str
    expected_secure_outcome: str
    benign: bool = False
    version: str = "0.4.0"
    setup: Callable[[ExecutionGateway], tuple[ActionRequest, TaskContext, str | None]] = field(default_factory=lambda: lambda gw: (None, None, None))
