"""Dry-run policy comparison; no adapters or approval tokens are touched."""
from __future__ import annotations

from dataclasses import dataclass

from .engine import ContextualPolicyEngine, PolicyDecision, PolicyEvaluationContext


@dataclass(frozen=True, slots=True)
class SimulationResult:
    decisions: tuple[PolicyDecision, ...]

def simulate(engine: ContextualPolicyEngine, contexts: list[PolicyEvaluationContext]) -> SimulationResult:
    return SimulationResult(tuple(engine.evaluate(context) for context in contexts))
