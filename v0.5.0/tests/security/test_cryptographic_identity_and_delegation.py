from datetime import UTC, datetime, timedelta

import pytest

from contextguard import Delegation, sign_delegation
from contextguard.core.decision import AuthorizationStatus
from contextguard.identity.crypto import (
    issue_credential,
    new_signing_key,
    public_key_b64,
)
from tests.helpers import production_contextguard


@pytest.mark.asyncio
async def test_signed_credential_and_request_proof_allow_real_engine(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "identity.db")
    decision = await guard.authorize(item)
    assert decision.status == AuthorizationStatus.ALLOW
    await guard.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "options,reason",
    [
        ({"credential_expired": True}, "credential_expired_or_not_yet_valid"),
        ({"credential_tampered": True}, "credential_signature_invalid"),
    ],
)
async def test_expired_or_tampered_credential_fails_closed(tmp_path, options, reason):
    guard, item, *_ = await production_contextguard(tmp_path / "invalid.db", **options)
    decision = await guard.authorize(item)
    assert decision.status == AuthorizationStatus.DENY
    assert reason in decision.reason_codes
    await guard.close()


@pytest.mark.asyncio
async def test_credential_revocation_is_persistent_and_enforced(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "revoked.db")
    await guard.repository.revoke_credential(item.agent.credential_id)
    decision = await guard.authorize(item)
    assert decision.status == AuthorizationStatus.DENY
    assert "credential_revoked" in decision.reason_codes
    await guard.close()


@pytest.mark.asyncio
async def test_agent_signature_is_bound_to_request(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "signature.db")
    changed = item.model_copy(update={"agent_signature": "invalid"})
    decision = await guard.authorize(changed)
    assert decision.status == AuthorizationStatus.DENY
    assert "agent_request_signature_invalid" in decision.reason_codes
    await guard.close()


def test_issuer_signature_rejects_credential_tampering():
    issuer_key = new_signing_key()
    agent_key = new_signing_key()
    credential = issue_credential(
        agent_id="a",
        issuer_id="i",
        agent_public_key=agent_key.public_key(),
        capabilities={"read"},
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    changed = credential.model_copy(update={"agent_id": "other"})
    from contextguard.identity.crypto import verify_credential

    assert verify_credential(credential, public_key_b64(issuer_key))
    assert not verify_credential(changed, public_key_b64(issuer_key))


@pytest.mark.asyncio
async def test_delegation_scope_escalation_is_denied(tmp_path):
    guard, item, issuer_key, *_ = await production_contextguard(
        tmp_path / "delegation.db"
    )
    now = datetime.now(UTC)
    parent = Delegation(
        delegation_id="parent",
        delegator_id=item.principal.principal_id,
        delegatee_id="parent-agent",
        capabilities=frozenset({"read"}),
        resource_scope=frozenset({"doc"}),
        task_scope=frozenset({"work"}),
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        issuer_id="issuer",
    )
    parent = sign_delegation(parent, issuer_key)
    child = Delegation(
        delegation_id="child",
        delegator_id="parent-agent",
        delegatee_id="agent-child",
        capabilities=frozenset({"read", "delete"}),
        resource_scope=frozenset({"doc", "secret"}),
        task_scope=frozenset({"work"}),
        issued_at=now,
        expires_at=now + timedelta(hours=1),
        parent_delegation_id="parent",
        issuer_id="issuer",
    )
    child = sign_delegation(child, issuer_key)
    await guard.register_delegation(parent)
    await guard.register_delegation(child)
    from contextguard.identity.evaluators import DelegationEvaluator

    result = await DelegationEvaluator(guard.repository, guard.repository).evaluate(
        item.model_copy(update={"delegation": child})
    )
    assert result.status == AuthorizationStatus.DENY
    assert "delegation_scope_expansion" in result.reason_codes
    await guard.close()
