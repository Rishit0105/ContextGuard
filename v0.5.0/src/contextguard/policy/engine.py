"""Deterministic deny-overrides policy evaluation and structured traces."""

import hashlib
import json
from dataclasses import dataclass
from fnmatch import fnmatchcase

from ..core.request import AuthorizationRequest
from .models import Policy, PolicyEffect


@dataclass(frozen=True)
class PolicyEvaluation:
    effect: PolicyEffect
    matched: tuple[Policy, ...]
    reason_codes: tuple[str, ...]
    approval_required: bool
    obligations: tuple[str, ...]


class PolicyEngine:
    def __init__(
        self,
        policies: tuple[Policy, ...],
        *,
        default_effect: PolicyEffect = PolicyEffect.DENY,
    ):
        if len({p.policy_id for p in policies}) != len(policies):
            raise ValueError("duplicate_policy_id")
        self.policies = policies
        self.default_effect = default_effect
        self.snapshot_id = self._snapshot_id(policies)

    def replace_policies(self, policies: tuple[Policy, ...]) -> None:
        if len({p.policy_id for p in policies}) != len(policies):
            raise ValueError("duplicate_policy_id")
        self.policies = policies
        self.snapshot_id = self._snapshot_id(policies)

    @staticmethod
    def _snapshot_id(policies: tuple[Policy, ...]) -> str:
        payload = []
        for policy in sorted(policies, key=lambda item: item.policy_id):
            conditions = policy.conditions
            payload.append(
                {
                    "policy_id": policy.policy_id,
                    "policy_version": policy.policy_version,
                    "description": policy.description,
                    "enabled": policy.enabled,
                    "priority": policy.priority,
                    "conditions": {
                        name: sorted(getattr(conditions, name))
                        for name in (
                            "agent_ids",
                            "capabilities",
                            "action_types",
                            "resources",
                            "task_types",
                            "destinations",
                            "classifications",
                        )
                    },
                    "approval_required": policy.approval_required,
                    "obligations": sorted(policy.obligations),
                    "decision": policy.decision.value,
                }
            )
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def evaluate(
        self, request: AuthorizationRequest, *, classification: str = "unknown"
    ) -> PolicyEvaluation:
        matched = tuple(
            sorted(
                (
                    p
                    for p in self.policies
                    if p.enabled and self._matches(p, request, classification)
                ),
                key=lambda p: (-p.priority, p.policy_id),
            )
        )
        if not matched:
            return PolicyEvaluation(
                self.default_effect, (), ("no_applicable_policy",), False, ()
            )
        denies = tuple(p for p in matched if p.decision == PolicyEffect.DENY)
        reviews = tuple(p for p in matched if p.decision == PolicyEffect.REVIEW)
        if denies:
            effect = PolicyEffect.DENY
            reasons = tuple(f"policy_denied:{p.policy_id}" for p in denies)
        elif reviews:
            effect = PolicyEffect.REVIEW
            reasons = tuple(f"policy_review:{p.policy_id}" for p in reviews)
        else:
            effect = PolicyEffect.ALLOW
            reasons = tuple(
                f"policy_allowed:{p.policy_id}"
                for p in matched
                if p.decision == PolicyEffect.ALLOW
            )
        return PolicyEvaluation(
            effect,
            matched,
            reasons,
            any(p.approval_required for p in matched),
            tuple(sorted({o for p in matched for o in p.obligations})),
        )

    @staticmethod
    def _matches(
        policy: Policy, request: AuthorizationRequest, classification: str
    ) -> bool:
        c = policy.conditions
        values = (
            (c.agent_ids, request.agent.agent_id),
            (c.action_types, request.action.action_type),
            (c.resources, request.action.resource),
            (c.task_types, request.task.task_type),
            (c.destinations, request.action.destination or ""),
            (c.classifications, classification),
        )
        if any(
            expected and not any(fnmatchcase(actual, pattern) for pattern in expected)
            for expected, actual in values
        ):
            return False
        return not c.capabilities or c.capabilities.issubset(request.agent.capabilities)
