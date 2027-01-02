"""Security tests for policy engine determinism, conflict resolution, and failure modes."""

from __future__ import annotations

import json
import sqlite3

import pytest

from contextguard import (
    Policy,
    PolicyConditions,
    PolicyEffect,
    PolicyEngine,
)
from contextguard.core.decision import AuthorizationStatus
from contextguard.enforcement.result import ExecutionStatus
from contextguard.policy.parser import parse_policy
from tests.helpers import production_contextguard, request


def _policy(policy_id: str, effect: PolicyEffect, *, priority: int = 0, **kwargs) -> Policy:
    return Policy(
        policy_id=policy_id,
        policy_version=kwargs.pop("policy_version", "1"),
        description="policy test",
        priority=priority,
        decision=effect,
        **kwargs,
    )


def test_conflicting_policies_follow_deny_over_review_over_allow():
    item = request()
    review_and_allow = PolicyEngine(
        (
            _policy("allow", PolicyEffect.ALLOW, priority=100),
            _policy("review", PolicyEffect.REVIEW, priority=1),
        )
    )
    assert review_and_allow.evaluate(item).effect == PolicyEffect.REVIEW

    all_three = PolicyEngine(
        (
            _policy("allow", PolicyEffect.ALLOW, priority=100),
            _policy("review", PolicyEffect.REVIEW, priority=50),
            _policy("deny", PolicyEffect.DENY, priority=-10),
        )
    )
    evaluated = all_three.evaluate(item)
    assert evaluated.effect == PolicyEffect.DENY
    assert evaluated.reason_codes == ("policy_denied:deny",)


@pytest.mark.parametrize(
    "yaml_text",
    [
        "not: valid: yaml: [",
        "policy_id: p\npolicy_version: '1'\ndescription: d\ndecision: MAYBE\n",
        "policy_id: p\ndescription: missing version\ndecision: ALLOW\n",
        "policy_id: p\npolicy_version: '1'\ndescription: d\ndecision: ALLOW\nextra: 1\n",
    ],
)
def test_malformed_and_invalid_policy_documents_are_rejected(yaml_text):
    with pytest.raises(ValueError):
        parse_policy(yaml_text)


def test_duplicate_policy_id_rejected_on_init_and_replace():
    first = _policy("dup", PolicyEffect.ALLOW)
    second = _policy("dup", PolicyEffect.DENY)
    with pytest.raises(ValueError, match="duplicate_policy_id"):
        PolicyEngine((first, second))
    engine = PolicyEngine((first,))
    with pytest.raises(ValueError, match="duplicate_policy_id"):
        engine.replace_policies((first, second))


@pytest.mark.asyncio
async def test_missing_and_inactive_policies_deny_and_change_snapshot(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "inactive-policy.db")
    initial_decision = await guard.authorize(item)
    assert initial_decision.status == AuthorizationStatus.ALLOW
    initial_snapshot = initial_decision.policy_snapshot_id

    # Deactivate existing policy via SDK activate=False
    existing = await guard.repository.get_policy("policy")
    assert existing is not None
    await guard.register_policy(existing, activate=False)
    after_deactivation = await guard.authorize(item)
    assert after_deactivation.status == AuthorizationStatus.DENY
    assert "no_applicable_policy" in after_deactivation.reason_codes
    assert after_deactivation.policy_version == "none"
    assert after_deactivation.policy_snapshot_id != initial_snapshot

    # Disabled policy is ignored even when activate=True
    await guard.register_policy(
        _policy(
            "disabled-allow",
            PolicyEffect.ALLOW,
            enabled=False,
            conditions=PolicyConditions(
                action_types=frozenset({"read"}), resources=frozenset({"doc"})
            ),
        ),
        activate=True,
    )
    still_denied = await guard.authorize(item)
    assert still_denied.status == AuthorizationStatus.DENY
    await guard.close()


@pytest.mark.asyncio
async def test_policy_version_and_snapshot_recorded_in_audit_evidence(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "policy-audit.db")
    decision = await guard.authorize(item)
    assert decision.status == AuthorizationStatus.ALLOW
    assert decision.policy_version == "1"
    assert decision.policy_snapshot_id is not None
    with sqlite3.connect(guard.repository.path) as db:
        rows = db.execute("SELECT payload FROM audit_events ORDER BY seq").fetchall()
    assert len(rows) == 1
    payload = json.loads(rows[0][0])
    assert payload["policy_version"] == "1"
    assert payload["policy_snapshot_id"] == decision.policy_snapshot_id
    assert payload["decision"]["policy_snapshot_id"] == decision.policy_snapshot_id
    await guard.close()


@pytest.mark.asyncio
async def test_policy_repository_failure_fails_closed_as_error(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "policy-repo-fail.db")
    policy_eval = next(e for e in guard.engine.evaluators if e.name == "policy")

    class BrokenPolicyRepo:
        async def list_policies(self):
            raise RuntimeError("policy backend outage")

    policy_eval.policy_repository = BrokenPolicyRepo()
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.executor_invoked is False
    assert calls == []
    await guard.close()
