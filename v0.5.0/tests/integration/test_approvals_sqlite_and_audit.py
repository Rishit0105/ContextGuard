import asyncio
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from contextguard import ApprovalState, AuthorizationRequest
from contextguard.core.decision import AuthorizationStatus
from contextguard.identity.crypto import sign_request
from contextguard.storage.sqlite import SQLiteRepository
from tests.helpers import production_contextguard


def attach_approval(request, approval_id, agent_key):
    data = request.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    data["approval_reference"] = approval_id
    return sign_request(AuthorizationRequest.model_validate(data), agent_key)


@pytest.mark.asyncio
async def test_approval_is_bound_consumed_once_and_replay_is_denied(tmp_path):
    guard, request, issuer_key, agent_key, _ = await production_contextguard(
        tmp_path / "approval.db", approval_required=True
    )
    initial = await guard.authorize(request)
    assert initial.status == AuthorizationStatus.REVIEW
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    approved_request = attach_approval(request, approval.approval_id, agent_key)
    calls = []
    first = await guard.execute(
        request=approved_request,
        executor=lambda _: calls.append("once") or "done",
    )
    second = await guard.execute(
        request=approved_request,
        executor=lambda _: calls.append("twice") or "done",
    )
    assert first.decision.status == AuthorizationStatus.ALLOW
    assert first.execution_status.value == "SUCCEEDED"
    assert second.decision.status == AuthorizationStatus.DENY
    assert calls == ["once"]
    assert await guard.repository.is_approval_consumed(approval.approval_id)
    assert (
        await guard.approval_service.state(approval.approval_id)
        == __import__("contextguard").ApprovalState.REPLAYED
    )
    await guard.close()


@pytest.mark.asyncio
async def test_concurrent_consume_once_has_exactly_one_winner(tmp_path):
    guard, request, issuer_key, _, _ = await production_contextguard(
        tmp_path / "race.db", approval_required=True
    )
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    outcomes = await asyncio.gather(
        guard.approval_service.consume_for_request(
            request, approval.approval_id, policy_version="1"
        ),
        guard.approval_service.consume_for_request(
            request, approval.approval_id, policy_version="1"
        ),
    )
    assert sorted(outcomes) == [False, True]
    await guard.close()


@pytest.mark.asyncio
async def test_approval_policy_version_mismatch_is_rejected(tmp_path):
    guard, request, issuer_key, agent_key, _ = await production_contextguard(
        tmp_path / "version.db", approval_required=True
    )
    approval = await guard.approval_service.issue(
        request,
        policy_version="old",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    decision = await guard.authorize(
        attach_approval(request, approval.approval_id, agent_key)
    )
    assert decision.status == AuthorizationStatus.DENY
    await guard.close()


@pytest.mark.asyncio
async def test_approval_lifecycle_exposes_required_issued_revoked_and_expired_states(
    tmp_path,
):
    guard, request, issuer_key, _, _ = await production_contextguard(
        tmp_path / "states.db", approval_required=True
    )
    assert await guard.approval_service.state(None) == ApprovalState.REQUIRED
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    assert (
        await guard.approval_service.state(approval.approval_id) == ApprovalState.ISSUED
    )
    await guard.approval_service.revoke(approval.approval_id)
    assert (
        await guard.approval_service.state(approval.approval_id)
        == ApprovalState.REVOKED
    )
    old = datetime.now(UTC) - timedelta(minutes=5)
    guard.approval_service.clock = lambda: old
    expired = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=old + timedelta(minutes=1),
    )
    guard.approval_service.clock = lambda: datetime.now(UTC)
    assert (
        await guard.approval_service.state(expired.approval_id) == ApprovalState.EXPIRED
    )
    await guard.close()


@pytest.mark.asyncio
async def test_sqlite_repositories_persist_and_audit_chain_verifies(tmp_path):
    path = tmp_path / "durable.db"
    guard, request, *_ = await production_contextguard(path)
    decision = await guard.authorize(request)
    assert decision.status == AuthorizationStatus.ALLOW
    assert await guard.repository.verify_chain()
    await guard.close()

    reopened = SQLiteRepository(path)
    await reopened.initialize()
    assert await reopened.get_task_context(request.task.task_id) == request.task
    assert await reopened.get_credential(request.agent.credential_id) is not None
    assert await reopened.verify_chain()
    await reopened.close()


@pytest.mark.asyncio
async def test_audit_chain_detects_local_payload_tampering(tmp_path):
    path = tmp_path / "audit-tamper.db"
    guard, request, *_ = await production_contextguard(path)
    await guard.authorize(request)
    assert await guard.repository.verify_chain()
    await guard.close()
    with sqlite3.connect(path) as connection:
        connection.execute("UPDATE audit_events SET payload='{}' WHERE seq=1")
    reopened = SQLiteRepository(path)
    await reopened.initialize()
    assert not await reopened.verify_chain()
    await reopened.close()


@pytest.mark.asyncio
async def test_sqlite_schema_version_one_migrates_approval_replay_state(tmp_path):
    path = tmp_path / "schema-v1.db"
    with sqlite3.connect(path) as connection:
        connection.execute("CREATE TABLE schema_meta(version INTEGER NOT NULL)")
        connection.execute("INSERT INTO schema_meta(version) VALUES (1)")
        connection.execute(
            "CREATE TABLE approvals(id TEXT PRIMARY KEY, payload TEXT NOT NULL, consumed INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0)"
        )
    repository = SQLiteRepository(path)
    await repository.initialize()
    with sqlite3.connect(path) as connection:
        version = connection.execute("SELECT version FROM schema_meta").fetchone()[0]
        columns = {row[1] for row in connection.execute("PRAGMA table_info(approvals)")}
    assert version == 3
    assert "replayed" in columns
    assert "token_id" in columns
    await repository.close()
