"""Failure-injection and resilience tests ensuring fail-closed execution."""

from __future__ import annotations

import multiprocessing
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from contextguard import (
    AuthorizationRequest,
    Delegation,
    sign_delegation,
)
from contextguard.audit.events import AuditEvent
from contextguard.core.decision import AuthorizationStatus
from contextguard.enforcement.result import ExecutionStage, ExecutionStatus
from contextguard.identity.crypto import sign_request
from contextguard.storage.sqlite import SQLiteRepository
from tests.helpers import production_contextguard


def _attach_approval(request, approval_id, agent_key):
    data = request.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    data["approval_reference"] = approval_id
    return sign_request(AuthorizationRequest.model_validate(data), agent_key)


def _child_uncommitted_write(path: str, ready, abort) -> None:
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("BEGIN IMMEDIATE")
    db.execute(
        "UPDATE security_state SET revision=revision+99 WHERE id=1"
    )
    ready.put(True)
    abort.wait(10)
    db.rollback()
    db.close()


@pytest.mark.asyncio
async def test_corrupt_non_sqlite_database_fails_closed(tmp_path):
    bad_file = tmp_path / "corrupt.db"
    bad_file.write_bytes(b"this is definitely not a sqlite database file")
    repo = SQLiteRepository(bad_file)
    with pytest.raises(sqlite3.DatabaseError):
        await repo.initialize()
    await repo.close()

    # Passing a directory path as DB file also fails cleanly
    repo_dir = SQLiteRepository(tmp_path)
    with pytest.raises(sqlite3.OperationalError):
        await repo_dir.initialize()
    await repo_dir.close()


@pytest.mark.asyncio
async def test_locked_database_causes_error_and_never_executes(tmp_path):
    path = tmp_path / "locked-exec.db"
    guard, item, *_ = await production_contextguard(path)
    locked_repo = SQLiteRepository(path, timeout=0.05)
    guard.guard.consistency_repository = locked_repo
    holder = sqlite3.connect(path, timeout=0.05, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    calls = []
    try:
        # Read works under WAL, write fence must fail on exclusive write lock
        result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    finally:
        holder.rollback()
        holder.close()
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.executor_invoked is False
    assert calls == []
    assert await guard.repository.verify_chain()
    await locked_repo.close()
    await guard.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "table,column",
    [
        ("policies", "id='policy'"),
        ("tasks", "id='task'"),
        ("issuers", "id='issuer'"),
        ("provenance", "id='prov'"),
    ],
)
async def test_corrupt_json_in_security_tables_fails_closed(tmp_path, table, column):
    guard, item, *_ = await production_contextguard(tmp_path / f"corrupt-{table}.db")
    with sqlite3.connect(guard.repository.path) as db:
        db.execute(f"UPDATE {table} SET payload='{{bad-json' WHERE {column}")
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.executor_invoked is False
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_corrupt_approval_and_delegation_json_fail_closed(tmp_path):
    guard, item, issuer_key, agent_key, _ = await production_contextguard(
        tmp_path / "corrupt-approval.db", approval_required=True
    )
    approval = await guard.approval_service.issue(
        item,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    approved = _attach_approval(item, approval.approval_id, agent_key)
    with sqlite3.connect(guard.repository.path) as db:
        db.execute(
            "UPDATE approvals SET payload='{broken' WHERE id=?",
            (approval.approval_id,),
        )
    calls = []
    result = await guard.execute(request=approved, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.executor_invoked is False
    assert calls == []
    await guard.close()

    g2, req2, ik2, ak2, _ = await production_contextguard(tmp_path / "corrupt-del.db")
    now = datetime.now(UTC)
    delegation = sign_delegation(
        Delegation(
            delegation_id="d1",
            delegator_id=req2.principal.principal_id,
            delegatee_id=req2.agent.agent_id,
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
            issuer_id="issuer",
        ),
        ik2,
    )
    await g2.register_delegation(delegation)
    data = req2.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    data["delegation"] = delegation
    delegated_req = sign_request(AuthorizationRequest.model_validate(data), ak2)
    with sqlite3.connect(g2.repository.path) as db:
        db.execute("UPDATE delegations SET payload='{broken' WHERE id='d1'")
    calls2 = []
    res2 = await g2.execute(request=delegated_req, executor=lambda _: calls2.append(1))
    assert res2.decision.status == AuthorizationStatus.ERROR
    assert res2.execution_status == ExecutionStatus.INTERRUPTED
    assert res2.executor_invoked is False
    assert calls2 == []
    await g2.close()


@pytest.mark.asyncio
async def test_audit_failure_on_execution_started_blocks_executor(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "audit-start-fail.db")
    original = guard.guard.audit_repository

    class FailOnStart:
        async def append(self, event: AuditEvent):
            if event.event_type == "execution_started":
                raise OSError("disk full")
            await original.append(event)

    guard.guard.audit_repository = FailOnStart()
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.failure_stage == ExecutionStage.AUDIT
    assert result.executor_invoked is False
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_post_execution_audit_failure_reports_error_without_retry(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "audit-post-fail.db")
    original = guard.guard.audit_repository

    class FailOnCompleted:
        async def append(self, event: AuditEvent):
            if event.event_type == "execution_completed":
                raise OSError("audit sink unreachable")
            await original.append(event)

    guard.guard.audit_repository = FailOnCompleted()
    calls = []
    result = await guard.execute(
        request=item, executor=lambda _: calls.append("side-effect") or "ok"
    )
    assert result.execution_status == ExecutionStatus.SUCCEEDED
    assert result.executor_invoked is True
    assert result.value == "ok"
    assert result.post_execution_error == "OSError"
    assert calls == ["side-effect"]
    await guard.close()


@pytest.mark.asyncio
async def test_revoked_approval_and_delegation_between_authorize_and_execute_deny(
    tmp_path,
):
    guard, item, issuer_key, agent_key, _ = await production_contextguard(
        tmp_path / "approval-between.db", approval_required=True
    )
    approval = await guard.approval_service.issue(
        item,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    approved = _attach_approval(item, approval.approval_id, agent_key)
    assert (await guard.authorize(approved)).status == AuthorizationStatus.ALLOW
    await guard.approval_service.revoke(approval.approval_id)
    calls = []
    res = await guard.execute(request=approved, executor=lambda _: calls.append(1))
    assert res.decision.status == AuthorizationStatus.DENY
    assert res.execution_status == ExecutionStatus.NOT_ATTEMPTED
    assert calls == []
    await guard.close()

    g2, req2, ik2, ak2, _ = await production_contextguard(tmp_path / "del-between.db")
    now = datetime.now(UTC)
    delegation = sign_delegation(
        Delegation(
            delegation_id="d2",
            delegator_id=req2.principal.principal_id,
            delegatee_id=req2.agent.agent_id,
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
            issuer_id="issuer",
        ),
        ik2,
    )
    await g2.register_delegation(delegation)
    data = req2.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    data["delegation"] = delegation
    delegated_req = sign_request(AuthorizationRequest.model_validate(data), ak2)
    assert (await g2.authorize(delegated_req)).status == AuthorizationStatus.ALLOW
    await g2.revoke_delegation("d2")
    calls2 = []
    res2 = await g2.execute(request=delegated_req, executor=lambda _: calls2.append(1))
    assert res2.decision.status == AuthorizationStatus.DENY
    assert res2.execution_status == ExecutionStatus.NOT_ATTEMPTED
    assert calls2 == []
    await g2.close()


@pytest.mark.asyncio
async def test_interrupted_child_transaction_leaves_parent_db_consistent(tmp_path):
    path = tmp_path / "interrupted-tx.db"
    guard, item, *_ = await production_contextguard(path)
    before_rev = await guard.repository.security_revision()
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Queue()
    abort = ctx.Event()
    proc = ctx.Process(target=_child_uncommitted_write, args=(str(path), ready, abort))
    proc.start()
    assert ready.get(timeout=10) is True
    abort.set()
    proc.join(timeout=10)
    assert proc.exitcode == 0
    assert await guard.repository.security_revision() == before_rev
    assert (await guard.authorize(item)).status == AuthorizationStatus.ALLOW
    assert await guard.repository.verify_chain()
    await guard.close()


@pytest.mark.asyncio
async def test_repository_close_is_idempotent(tmp_path):
    repo = SQLiteRepository(":memory:")
    await repo.initialize()
    await repo.close()
    await repo.close()
    file_repo = SQLiteRepository(tmp_path / "close.db")
    await file_repo.initialize()
    await file_repo.close()
    await file_repo.close()
