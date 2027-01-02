from datetime import UTC, datetime, timedelta

import pytest

from contextguard import Delegation, IssuerRecord, sign_delegation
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


def test_cryptographic_material_requires_canonical_base64url():
    from contextguard.identity.crypto import (
        decode_b64url,
        sign_request_hash,
        verify_credential,
        verify_request_hash,
    )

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
    with pytest.raises(ValueError, match="invalid_base64url_encoding"):
        decode_b64url("%%%not-base64%%")
    with pytest.raises(ValueError, match="invalid_ed25519_public_key"):
        IssuerRecord(issuer_id="bad", public_key="%%%")
    assert not verify_credential(
        credential.model_copy(update={"signature": "%%%"}),
        public_key_b64(issuer_key),
    )
    signature = sign_request_hash("digest", agent_key)
    assert verify_request_hash("digest", signature, public_key_b64(agent_key))
    assert not verify_request_hash("digest", "%%%", public_key_b64(agent_key))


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


@pytest.mark.asyncio
async def test_untrusted_inactive_and_unknown_issuer_are_denied(tmp_path):
    guard, item, issuer_key, *_ = await production_contextguard(tmp_path / "issuer-states.db")
    pub = public_key_b64(issuer_key)
    await guard.repository.put_issuer(
        IssuerRecord(issuer_id="issuer", public_key=pub, trusted=False, status="active")
    )
    untrusted = await guard.authorize(item)
    assert untrusted.status == AuthorizationStatus.DENY
    assert "issuer_untrusted" in untrusted.reason_codes

    await guard.repository.put_issuer(
        IssuerRecord(issuer_id="issuer", public_key=pub, trusted=True, status="inactive")
    )
    inactive = await guard.authorize(item)
    assert inactive.status == AuthorizationStatus.DENY
    assert "issuer_untrusted" in inactive.reason_codes

    import sqlite3

    with sqlite3.connect(guard.repository.path) as db:
        db.execute("DELETE FROM issuers WHERE id='issuer'")
    unknown = await guard.authorize(item)
    assert unknown.status == AuthorizationStatus.DENY
    assert "issuer_untrusted" in unknown.reason_codes
    await guard.close()


def test_malformed_keys_and_invalid_credential_payloads_rejected():
    from pydantic import ValidationError

    from contextguard.identity.crypto import (
        AgentCredential,
        decode_b64url,
        private_key_b64,
    )

    issuer_key = new_signing_key()
    agent_key = new_signing_key()
    now = datetime.now(UTC)

    # Padded base64url rejected as non-canonical
    padded = public_key_b64(agent_key) + "="
    with pytest.raises(ValueError, match="noncanonical_base64url_encoding|invalid_base64url_encoding"):
        decode_b64url(padded)

    # Wrong key length rejected
    with pytest.raises(ValueError, match="invalid_ed25519_public_key"):
        IssuerRecord(issuer_id="short", public_key="AAAA")

    # Unsupported algorithm / naive timestamp / inverted window
    with pytest.raises(ValidationError, match="unsupported_credential_algorithm"):
        AgentCredential(
            credential_id="c1",
            agent_id="a1",
            issuer_id="i1",
            public_key=public_key_b64(agent_key),
            algorithm="RS256",
            issued_at=now,
            expires_at=now + timedelta(hours=1),
        )
    with pytest.raises(ValidationError, match="credential_times_must_be_timezone_aware"):
        AgentCredential(
            credential_id="c2",
            agent_id="a1",
            issuer_id="i1",
            public_key=public_key_b64(agent_key),
            issued_at=datetime.now(),
            expires_at=datetime.now() + timedelta(hours=1),
        )
    with pytest.raises(ValidationError, match="credential_expiration_must_follow_issue"):
        AgentCredential(
            credential_id="c3",
            agent_id="a1",
            issuer_id="i1",
            public_key=public_key_b64(agent_key),
            issued_at=now,
            expires_at=now,
        )
    # Private key material is never leaked by failed verification
    cred = issue_credential(
        agent_id="a",
        issuer_id="i",
        agent_public_key=agent_key.public_key(),
        capabilities={"read"},
        issuer_key=issuer_key,
        expires_at=now + timedelta(hours=1),
    )
    assert private_key_b64(issuer_key) not in cred.model_dump_json()


@pytest.mark.asyncio
async def test_credential_row_substitution_and_delegation_checks(tmp_path):
    import sqlite3

    from contextguard import AuthorizationRequest, sign_request

    guard, item, issuer_key, _agent_key, _ = await production_contextguard(
        tmp_path / "substitution.db"
    )
    # Substitute a different valid credential payload under the original row id
    other_agent_key = new_signing_key()
    other_cred = issue_credential(
        credential_id="other-cred",
        agent_id="other-agent",
        issuer_id="issuer",
        agent_public_key=other_agent_key.public_key(),
        capabilities={"read"},
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    with sqlite3.connect(guard.repository.path) as db:
        db.execute(
            "UPDATE credentials SET payload=? WHERE id=?",
            (other_cred.model_dump_json(), item.agent.credential_id),
        )
    substituted = await guard.authorize(item)
    assert substituted.status == AuthorizationStatus.DENY
    assert "credential_binding_mismatch" in substituted.reason_codes
    await guard.close()

    # Unregistered leaf delegation, invalid signature, and expired delegation denied
    g2, req2, ik2, ak2, _ = await production_contextguard(tmp_path / "del-checks.db")
    now = datetime.now(UTC)
    unregistered = sign_delegation(
        Delegation(
            delegation_id="unregistered-del",
            delegator_id=req2.principal.principal_id,
            delegatee_id=req2.agent.agent_id,
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=10),
            issuer_id="issuer",
        ),
        ik2,
    )
    data = req2.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    data["delegation"] = unregistered
    d_unreg = await g2.authorize(
        sign_request(AuthorizationRequest.model_validate(data), ak2)
    )
    assert d_unreg.status == AuthorizationStatus.DENY
    assert "delegation_not_registered_or_substituted" in d_unreg.reason_codes

    # Invalid signature & revoked parent delegation
    parent = sign_delegation(
        Delegation(
            delegation_id="parent-del",
            delegator_id=req2.principal.principal_id,
            delegatee_id="mid-agent",
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=10),
            issuer_id="issuer",
        ),
        ik2,
    )
    child = sign_delegation(
        Delegation(
            delegation_id="child-del",
            delegator_id="mid-agent",
            delegatee_id=req2.agent.agent_id,
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=10),
            parent_delegation_id="parent-del",
            issuer_id="issuer",
        ),
        ik2,
    )
    await g2.register_delegation(parent)
    await g2.register_delegation(child)
    await g2.revoke_delegation("parent-del")
    data["delegation"] = child
    d_revoked = await g2.authorize(
        sign_request(AuthorizationRequest.model_validate(data), ak2)
    )
    assert d_revoked.status == AuthorizationStatus.DENY
    assert "delegation_revoked" in d_revoked.reason_codes

    expired = sign_delegation(
        Delegation(
            delegation_id="expired-del",
            delegator_id=req2.principal.principal_id,
            delegatee_id=req2.agent.agent_id,
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now - timedelta(hours=2),
            expires_at=now - timedelta(hours=1),
            issuer_id="issuer",
        ),
        ik2,
    )
    await g2.register_delegation(expired)
    data["delegation"] = expired
    d_exp = await g2.authorize(
        sign_request(AuthorizationRequest.model_validate(data), ak2)
    )
    assert d_exp.status == AuthorizationStatus.DENY
    assert "delegation_expired_or_not_yet_valid" in d_exp.reason_codes

    bad_sig = unregistered.model_copy(update={"signature": "invalid"})
    await g2.register_delegation(bad_sig)
    data["delegation"] = bad_sig
    d_sig = await g2.authorize(
        sign_request(AuthorizationRequest.model_validate(data), ak2)
    )
    assert d_sig.status == AuthorizationStatus.DENY
    assert "delegation_issuer_or_signature_invalid" in d_sig.reason_codes
    await g2.close()
