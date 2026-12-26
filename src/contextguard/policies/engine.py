"""Deterministic deny-overrides contextual policy evaluation."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from ..models import ActionRequest, TaskContext
from ..provenance.models import ProvenanceClassification
from .models import PolicyEffect, PolicySet
from .registry import PolicyRegistry


@dataclass(frozen=True, slots=True)
class PolicyEvaluationContext:
    action: ActionRequest
    task: TaskContext
    classification: ProvenanceClassification = ProvenanceClassification.UNKNOWN
    environment_trust_level: str | None = None
    provenance_ids: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    decision_id: str
    effect: PolicyEffect
    policy_set_version: int
    applicable_policy_ids: tuple[str, ...]
    matched_rule_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]
    obligations: tuple[str, ...]
    evaluation_timestamp: str
    trace: tuple[str, ...]


class ContextualPolicyEngine:
    def __init__(self, policy_set: PolicySet | PolicyRegistry) -> None:
        self.registry = policy_set if isinstance(policy_set, PolicyRegistry) else PolicyRegistry(policy_set)

    @property
    def policy_set(self) -> PolicySet:
        return self.registry.active

    def evaluate(self, context: PolicyEvaluationContext) -> PolicyDecision:
        matches = []
        for policy in self.policy_set.policies:
            if policy.active:
                for rule in policy.rules:
                    if all(_match(condition.field, condition.operator, condition.value, context) for condition in rule.conditions):
                        matches.append((policy, rule))
        effects = {rule.effect for _, rule in matches}
        effect = PolicyEffect.DENY if PolicyEffect.DENY in effects else PolicyEffect.REVIEW if PolicyEffect.REVIEW in effects else PolicyEffect.ALLOW if PolicyEffect.ALLOW in effects else PolicyEffect.DENY
        selected = [(policy, rule) for policy, rule in matches if rule.effect == effect]
        return PolicyDecision(str(uuid4()), effect, self.policy_set.version, tuple(sorted({policy.id for policy, _ in selected})), tuple(rule.id for _, rule in selected), tuple(f"rule:{rule.id}" for _, rule in selected) or ("default_deny",), tuple(sorted({item for _, rule in selected for item in rule.obligations})), datetime.now(UTC).isoformat(), tuple(f"{policy.id}:{rule.id}:{rule.effect}" for policy, rule in matches))

    def assert_current(self, decision: PolicyDecision) -> None:
        if decision.policy_set_version != self.policy_set.version: raise PermissionError("stale_policy_decision")


def _match(field: str, operator: str, expected: object | None, context: PolicyEvaluationContext) -> bool:
    value = _value(field, context)
    if value is None and operator != "exists": return False
    if operator == "exists": return (value is not None) == expected
    if operator == "eq": return value == expected
    if operator == "neq": return value != expected
    if operator == "in": return value in expected
    if operator == "not_in": return value not in expected
    if operator == "contains": return expected in value
    if operator == "greater_than": return value > expected
    if operator == "less_than": return value < expected
    if operator == "starts_with": return isinstance(value, str) and value.startswith(str(expected))
    return False


def _value(field: str, ctx: PolicyEvaluationContext) -> object:
    values = {"user.id": ctx.task.user_id, "task.id": ctx.task.task_id, "task.goal": ctx.task.user_goal, "action.tool": ctx.action.tool, "action.operation": ctx.action.operation, "action.resource": ctx.action.resource, "action.recipient": ctx.action.recipient, "data.classification": ctx.classification.name, "data.provenance": ctx.provenance_ids, "environment.trust_level": ctx.environment_trust_level}
    return values[field]
