"""Adversarial checks for multiple SDK/repository objects on one SQLite file."""

from __future__ import annotations

import asyncio
import hashlib
import json
import multiprocessing
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from contextguard import (
    AuthorizationRequest,
    ContextGuard,
    ContextGuardConfig,
    Delegation,
    Policy,
    PolicyConditions,
    PolicyEffect,
    PolicyEngine,
    sign_delegation,
)
from contextguard.audit.events import AuditEvent
from contextguard.core.decision import AuthorizationStatus
from contextguard.identity.crypto import sign_request
from contextguard.sdk import ApprovalService
from contextguard.storage.sqlite import SQLiteRepository
from tests.helpers import DemoPrincipalAuthenticator, production_contextguard


def _process_consume_once(path: str, approval_id: str, ready, start, output) -> None:
    async def consume():
        repository = SQLiteRepository(path)
        await repository.initialize()
        ready.put(True)
        if not start.wait(10):
            output.put("barrier_timeout")
        else:
            output.put(await repository.consume_once(approval_id))
        await repository.close()

    asyncio.run(consume())


def _process_revoke_approval(path: str, approval_id: str, ready, start, output) -> None:
    async def revoke():
        repository = SQLiteRepository(path)
        await repository.initialize()
        ready.put(True)
        if not start.wait(10):
            output.put("barrier_timeout")
        else:
            await repository.revoke_approval(approval_id)
            output.put("revoked")
        await repository.close()

    asyncio.run(revoke())


def _process_append_audit(path: str, prefix: str, count: int, ready, start, output) -> None:
    async def append_many():
        repository = SQLiteRepository(path)
        await repository.initialize()
        ready.put(True)
        if not start.wait(10):
            output.put("barrier_timeout")
        else:
            for index in range(count):
                await repository.append(
                    AuditEvent(
                        event_id=f"{prefix}-{index}",
                        request_id=f"req-{prefix}-{index}",
                        event_type="process_audit",
                    )
                )
            output.put("ok")
        await repository.close()

    asyncio.run(append_many())


def _process_initialize_db(path: str, ready, start, output) -> None:
    async def init():
        repository = SQLiteRepository(path, timeout=10.0)
        ready.put(True)
        if not start.wait(10):
            output.put("barrier_timeout")
        else:
            await repository.initialize()
            output.put(await repository.security_revision())
        await repository.close()

    asyncio.run(init())


def _attach_approval(request, approval_id, agent_key):
    payload = request.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    payload["approval_reference"] = approval_id
    return sign_request(AuthorizationRequest.model_validate(payload), agent_key)


async def _second_sdk(path):
    return await ContextGuard.create(
        ContextGuardConfig.model_validate({"storage": {"path": str(path)}}),
        principal_authenticator=DemoPrincipalAuthenticator(),
    )


async def _assert_mutation_before_executor_is_fenced(first, second, request, mutate):
    original_audit = first.guard.audit_repository

    class MutateAtExecutionStart:
        async def append(self, event):
            await original_audit.append(event)
            if event.event_type == "execution_started":
                await mutate()

    first.guard.audit_repository = MutateAtExecutionStart()
    calls = []
    result = await first.execute(request=request, executor=lambda _: calls.append(1))
    assert calls == []
    assert result.executor_invoked is False
    assert result.execution_status.value == "INTERRUPTED"
    assert await first.repository.verify_chain()
    events = await first.repository.verify_chain_report()
    assert events.valid
    with sqlite3.connect(first.repository.path) as connection:
        audit_types = [
            json.loads(row[0])["event_type"]
            for row in connection.execute(
                "SELECT payload FROM audit_events ORDER BY seq"
            )
        ]
    assert "execution_started" in audit_types
    assert "execution_aborted" in audit_types
    return result


@pytest.mark.asyncio
async def test_independent_repositories_consume_one_approval_once(tmp_path):
    path = tmp_path / "independent-approval.db"
    guard, request, issuer_key, *_ = await production_contextguard(
        path, approval_required=True
    )
    second = SQLiteRepository(path)
    await second.initialize()
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    other_service = ApprovalService(second, second)
    barrier = asyncio.Barrier(2)

    async def consume(service):
        await barrier.wait()
        return await service.repository.consume_once(approval.approval_id)

    outcomes = await asyncio.wait_for(
        asyncio.gather(consume(guard.approval_service), consume(other_service)),
        timeout=5,
    )
    assert sorted(outcomes) == [False, True]
    assert await guard.repository.is_approval_consumed(approval.approval_id)
    assert await second.is_approval_consumed(approval.approval_id)
    assert not await second.consume_once(approval.approval_id)
    assert await guard.repository.is_approval_replayed(approval.approval_id)
    await second.close()
    await guard.close()


@pytest.mark.asyncio
async def test_processes_consume_one_approval_with_one_winner(tmp_path):
    path = tmp_path / "process-approval.db"
    guard, request, issuer_key, *_ = await production_contextguard(
        path, approval_required=True
    )
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    context = multiprocessing.get_context("spawn")
    ready = context.Queue()
    output = context.Queue()
    start = context.Event()
    processes = [
        context.Process(
            target=_process_consume_once,
            args=(str(path), approval.approval_id, ready, start, output),
        )
        for _ in range(2)
    ]
    for process in processes:
        process.start()
    assert ready.get(timeout=10) is True
    assert ready.get(timeout=10) is True
    start.set()
    results = [output.get(timeout=10), output.get(timeout=10)]
    for process in processes:
        process.join(timeout=10)
        if process.is_alive():
            process.terminate()
            process.join(timeout=2)
            pytest.fail("approval consumer process exceeded bounded join")
        assert process.exitcode == 0
    assert sorted(results) == [False, True]
    assert await guard.repository.is_approval_consumed(approval.approval_id)
    await guard.close()


@pytest.mark.asyncio
async def test_independent_approval_revocation_race_is_serializable(tmp_path):
    path = tmp_path / "approval-revoke-race.db"
    guard, request, issuer_key, *_ = await production_contextguard(
        path, approval_required=True
    )
    second = SQLiteRepository(path)
    await second.initialize()
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    barrier = asyncio.Barrier(2)

    async def consume():
        await barrier.wait()
        return await guard.repository.consume_once(approval.approval_id)

    async def revoke():
        await barrier.wait()
        await second.revoke_approval(approval.approval_id)

    result, _ = await asyncio.wait_for(
        asyncio.gather(consume(), revoke()), timeout=5
    )
    assert result in {True, False}
    assert await guard.repository.is_approval_revoked(approval.approval_id)
    assert not await second.consume_once(approval.approval_id)
    await second.close()
    await guard.close()


@pytest.mark.asyncio
async def test_independent_audit_writers_preserve_every_chain_link(tmp_path):
    path = tmp_path / "audit-writers.db"
    first = SQLiteRepository(path)
    second = SQLiteRepository(path)
    await asyncio.gather(first.initialize(), second.initialize())
    barrier = asyncio.Barrier(2)

    async def append_many(repository, prefix):
        await barrier.wait()
        for index in range(20):
            await repository.append(
                AuditEvent(
                    event_id=f"{prefix}-{index}",
                    request_id=f"request-{prefix}-{index}",
                    event_type="concurrent_test",
                )
            )

    await asyncio.wait_for(
        asyncio.gather(append_many(first, "a"), append_many(second, "b")),
        timeout=10,
    )
    assert await first.verify_chain()
    with sqlite3.connect(path) as connection:
        rows = connection.execute(
            "SELECT seq,payload,previous_hash,event_hash FROM audit_events ORDER BY seq"
        ).fetchall()
    assert len(rows) == 40
    previous = "0" * 64
    for sequence, payload, previous_hash, event_hash in rows:
        assert sequence >= 1
        assert previous_hash == previous
        assert hashlib.sha256((previous + payload).encode()).hexdigest() == event_hash
        previous = event_hash
        assert json.loads(payload)["event_type"] == "concurrent_test"
    await asyncio.gather(first.close(), second.close())


@pytest.mark.asyncio
async def test_busy_database_write_fails_without_changing_security_state(tmp_path):
    path = tmp_path / "busy-state.db"
    guard, request, *_ = await production_contextguard(path)
    blocked = SQLiteRepository(path, timeout=0.05)
    connection = sqlite3.connect(path, timeout=0.05, isolation_level=None)
    connection.execute("BEGIN IMMEDIATE")
    before = await guard.repository.security_revision()
    try:
        with pytest.raises(sqlite3.OperationalError):
            await blocked.revoke_credential(request.agent.credential_id)
    finally:
        connection.rollback()
        connection.close()
    assert await guard.repository.security_revision() == before
    assert not await guard.repository.is_credential_revoked(
        request.agent.credential_id
    )
    await blocked.close()
    await guard.close()


@pytest.mark.asyncio
async def test_policy_update_from_second_sdk_is_seen_before_execution(tmp_path):
    path = tmp_path / "independent-policy.db"
    first, request, *_ = await production_contextguard(path)
    config = ContextGuardConfig.model_validate({"storage": {"path": str(path)}})
    second = await ContextGuard.create(
        config, principal_authenticator=DemoPrincipalAuthenticator()
    )
    await second.register_policy(
        Policy(
            policy_id="cross-instance-deny",
            policy_version="2",
            description="deny read from second instance",
            conditions=PolicyConditions(action_types=frozenset({"read"})),
            decision=PolicyEffect.DENY,
        )
    )
    calls = []
    result = await first.execute(request=request, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.DENY
    assert result.decision.policy_snapshot_id is not None
    assert len(result.decision.policy_snapshot_id) == 64
    assert calls == []
    await second.close()
    await first.close()


def test_policy_snapshot_id_tracks_content_not_only_version_labels():
    base = Policy(
        policy_id="one",
        policy_version="same-label",
        description="allow read",
        conditions=PolicyConditions(action_types=frozenset({"read"})),
        decision=PolicyEffect.ALLOW,
    )
    changed = base.model_copy(
        update={"description": "deny read", "decision": PolicyEffect.DENY}
    )
    engine = PolicyEngine((base,))
    original = engine.snapshot_id
    engine.replace_policies((changed,))
    assert engine.snapshot_id != original


@pytest.mark.asyncio
async def test_cross_instance_revocation_after_final_revalidation_blocks_executor(
    tmp_path,
):
    """Revocation committed at the audit barrier is before executor invocation."""
    path = tmp_path / "credential-invoke-race.db"
    first, request, *_ = await production_contextguard(path)
    config = ContextGuardConfig.model_validate({"storage": {"path": str(path)}})
    second = await ContextGuard.create(
        config, principal_authenticator=DemoPrincipalAuthenticator()
    )
    original_audit = first.guard.audit_repository

    class RevokeAtExecutionStart:
        async def append(self, event):
            await original_audit.append(event)
            if event.event_type == "execution_started":
                await second.revoke_credential(request.agent.credential_id)

    first.guard.audit_repository = RevokeAtExecutionStart()
    calls = []
    result = await first.execute(request=request, executor=lambda _: calls.append(1))
    assert calls == []
    assert result.executor_invoked is False
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_delegation_revocation_after_final_validation_is_fenced(tmp_path):
    path = tmp_path / "delegation-invoke-race.db"
    first, request, issuer_key, agent_key, *_ = await production_contextguard(path)
    now = datetime.now(UTC)
    delegation = sign_delegation(
        Delegation(
            delegation_id="cross-instance-delegation",
            delegator_id=request.principal.principal_id,
            delegatee_id=request.agent.agent_id,
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
            issuer_id="issuer",
        ),
        issuer_key,
    )
    await first.register_delegation(delegation)
    payload = request.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    payload["delegation"] = delegation
    request = sign_request(AuthorizationRequest.model_validate(payload), agent_key)
    second = await _second_sdk(path)
    result = await _assert_mutation_before_executor_is_fenced(
        first,
        second,
        request,
        lambda: second.revoke_delegation(delegation.delegation_id),
    )
    assert result.decision.status == AuthorizationStatus.ERROR
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_policy_update_after_final_validation_is_fenced(tmp_path):
    path = tmp_path / "policy-invoke-race.db"
    first, request, *_ = await production_contextguard(path)
    second = await _second_sdk(path)
    result = await _assert_mutation_before_executor_is_fenced(
        first,
        second,
        request,
        lambda: second.register_policy(
            Policy(
                policy_id="late-deny-cross-instance",
                policy_version="2",
                description="deny read",
                conditions=PolicyConditions(action_types=frozenset({"read"})),
                decision=PolicyEffect.DENY,
            )
        ),
    )
    assert result.decision.status == AuthorizationStatus.ERROR
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_approval_revocation_after_final_validation_is_fenced(tmp_path):
    path = tmp_path / "approval-invoke-race.db"
    first, request, issuer_key, agent_key, *_ = await production_contextguard(
        path, approval_required=True
    )
    approval = await first.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    request = _attach_approval(request, approval.approval_id, agent_key)
    second = await _second_sdk(path)
    result = await _assert_mutation_before_executor_is_fenced(
        first,
        second,
        request,
        lambda: second.approval_service.revoke(approval.approval_id),
    )
    assert result.decision.status == AuthorizationStatus.ERROR
    assert await first.repository.is_approval_consumed(approval.approval_id) is False
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_task_context_replacement_after_final_validation_is_fenced(tmp_path):
    path = tmp_path / "task-invoke-race.db"
    first, request, *_ = await production_contextguard(path)
    second = await _second_sdk(path)
    changed = request.task.model_copy(update={"task_type": "unrelated-task"})
    result = await _assert_mutation_before_executor_is_fenced(
        first,
        second,
        request,
        lambda: second.register_task_context(changed),
    )
    assert result.decision.status == AuthorizationStatus.ERROR
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_concurrent_execute_same_approval_across_two_sdks_marks_replay(tmp_path):
    path = tmp_path / "exec-approval-replay.db"
    first, request, issuer_key, agent_key, _ = await production_contextguard(
        path, approval_required=True
    )
    approval = await first.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    approved = _attach_approval(request, approval.approval_id, agent_key)
    second = await _second_sdk(path)
    barrier = asyncio.Barrier(2)
    calls = []

    async def run_one(sdk, label):
        await barrier.wait()
        return await sdk.execute(
            request=approved, executor=lambda _: calls.append(label) or label
        )

    results = await asyncio.wait_for(
        asyncio.gather(run_one(first, "first"), run_one(second, "second")),
        timeout=10,
    )
    succeeded = [r for r in results if r.execution_status.value == "SUCCEEDED"]
    denied = [r for r in results if r.decision.status == AuthorizationStatus.DENY]
    assert len(succeeded) == 1
    assert len(denied) == 1
    assert {
        "approval_replayed_or_revoked",
        "approval_invalid_expired_revoked_or_replayed",
    } & set(denied[0].decision.reason_codes)
    assert denied[0].executor_invoked is False
    assert len(calls) == 1
    assert await first.repository.is_approval_consumed(approval.approval_id) is True
    assert await first.repository.is_approval_replayed(approval.approval_id) is True
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_concurrent_execute_same_approval_at_fence_boundary_marks_replay(
    tmp_path,
):
    path = tmp_path / "exec-approval-fence-replay.db"
    first, request, issuer_key, agent_key, _ = await production_contextguard(
        path, approval_required=True
    )
    approval = await first.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    approved = _attach_approval(request, approval.approval_id, agent_key)
    second = await _second_sdk(path)
    barrier = asyncio.Barrier(2)
    calls = []

    def wrap_audit(sdk):
        original = sdk.guard.audit_repository

        class PauseAtExecutionStart:
            async def append(self, event):
                await original.append(event)
                if event.event_type == "execution_started":
                    await barrier.wait()

        sdk.guard.audit_repository = PauseAtExecutionStart()

    wrap_audit(first)
    wrap_audit(second)

    results = await asyncio.wait_for(
        asyncio.gather(
            first.execute(
                request=approved, executor=lambda _: calls.append("first") or "first"
            ),
            second.execute(
                request=approved, executor=lambda _: calls.append("second") or "second"
            ),
        ),
        timeout=10,
    )
    succeeded = [r for r in results if r.execution_status.value == "SUCCEEDED"]
    denied = [r for r in results if r.decision.status == AuthorizationStatus.DENY]
    assert len(succeeded) == 1
    assert len(denied) == 1
    assert "approval_replayed_or_revoked" in denied[0].decision.reason_codes
    assert denied[0].executor_invoked is False
    assert len(calls) == 1
    assert await first.repository.is_approval_consumed(approval.approval_id) is True
    assert await first.repository.is_approval_replayed(approval.approval_id) is True
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_execute_revalidation_holds_authorization_lock_against_concurrent_authorize(
    tmp_path,
):
    path = tmp_path / "revalidation-auth-lock.db"
    guard, request, *_ = await production_contextguard(path)
    policy_eval = next(e for e in guard.engine.evaluators if e.name == "policy")
    original = policy_eval.evaluate
    entered = asyncio.Event()
    release = asyncio.Event()
    call_count = 0

    async def pause_on_revalidation(req):
        nonlocal call_count
        call_count += 1
        result = await original(req)
        if call_count == 2:
            entered.set()
            await release.wait()
        return result

    policy_eval.evaluate = pause_on_revalidation
    exec_task = asyncio.create_task(
        guard.execute(request=request, executor=lambda _: "ok")
    )
    await asyncio.wait_for(entered.wait(), timeout=3)
    auth_task = asyncio.create_task(guard.authorize(request))
    await asyncio.sleep(0)
    assert not auth_task.done()
    release.set()
    exec_res, auth_res = await asyncio.wait_for(
        asyncio.gather(exec_task, auth_task), timeout=5
    )
    assert exec_res.execution_status.value == "SUCCEEDED"
    assert auth_res.status == AuthorizationStatus.ALLOW
    await guard.close()


@pytest.mark.asyncio
async def test_approval_expiring_before_execution_fence_is_denied(tmp_path):
    path = tmp_path / "approval-expiry-race.db"
    base = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)
    guard, request, issuer_key, agent_key, _ = await production_contextguard(
        path, approval_required=True
    )
    now_value = [datetime.now(UTC)]
    guard.approval_service.clock = lambda: now_value[0]
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=now_value[0] + timedelta(seconds=30),
    )
    approved = _attach_approval(request, approval.approval_id, agent_key)
    original_audit = guard.guard.audit_repository

    class ExpireAtExecutionStart:
        async def append(self, event):
            await original_audit.append(event)
            if event.event_type == "execution_started":
                now_value[0] = now_value[0] + timedelta(seconds=60)

    guard.guard.audit_repository = ExpireAtExecutionStart()
    calls = []
    result = await guard.execute(request=approved, executor=lambda _: calls.append(1))
    assert base.tzinfo is not None
    assert calls == []
    assert result.executor_invoked is False
    assert result.decision.status == AuthorizationStatus.DENY
    assert "approval_replayed_or_revoked" in result.decision.reason_codes
    assert await guard.repository.is_approval_consumed(approval.approval_id) is False
    await guard.close()


@pytest.mark.asyncio
async def test_processes_approval_revoke_race_is_serializable(tmp_path):
    path = tmp_path / "process-approval-revoke.db"
    guard, request, issuer_key, *_ = await production_contextguard(
        path, approval_required=True
    )
    approval = await guard.approval_service.issue(
        request,
        policy_version="1",
        issuer_id="issuer",
        issuer_key=issuer_key,
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Queue()
    output = ctx.Queue()
    start = ctx.Event()
    consumer = ctx.Process(
        target=_process_consume_once,
        args=(str(path), approval.approval_id, ready, start, output),
    )
    revoker = ctx.Process(
        target=_process_revoke_approval,
        args=(str(path), approval.approval_id, ready, start, output),
    )
    consumer.start()
    revoker.start()
    assert ready.get(timeout=10) is True
    assert ready.get(timeout=10) is True
    start.set()
    results = [output.get(timeout=10), output.get(timeout=10)]
    for proc in (consumer, revoker):
        proc.join(timeout=10)
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=2)
            pytest.fail("approval revoke race process exceeded join timeout")
        assert proc.exitcode == 0
    assert "revoked" in results
    consume_outcome = next(r for r in results if r != "revoked")
    assert consume_outcome in {True, False}
    assert await guard.repository.is_approval_revoked(approval.approval_id) is True
    assert await guard.repository.consume_once(approval.approval_id) is False
    await guard.close()


@pytest.mark.asyncio
async def test_processes_concurrent_audit_writers_keep_valid_chain(tmp_path):
    path = tmp_path / "process-audit.db"
    repo = SQLiteRepository(path)
    await repo.initialize()
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Queue()
    output = ctx.Queue()
    start = ctx.Event()
    procs = [
        ctx.Process(
            target=_process_append_audit,
            args=(str(path), prefix, 15, ready, start, output),
        )
        for prefix in ("p1", "p2")
    ]
    for proc in procs:
        proc.start()
    assert ready.get(timeout=10) is True
    assert ready.get(timeout=10) is True
    start.set()
    assert [output.get(timeout=15), output.get(timeout=15)] == ["ok", "ok"]
    for proc in procs:
        proc.join(timeout=10)
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=2)
            pytest.fail("audit writer process exceeded join timeout")
        assert proc.exitcode == 0
    report = await repo.verify_chain_report()
    assert report.valid is True
    assert report.events_checked == 30
    await repo.close()


@pytest.mark.asyncio
async def test_processes_concurrent_database_initialization_succeeds(tmp_path):
    path = tmp_path / "process-init.db"
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Queue()
    output = ctx.Queue()
    start = ctx.Event()
    procs = [
        ctx.Process(
            target=_process_initialize_db,
            args=(str(path), ready, start, output),
        )
        for _ in range(3)
    ]
    for proc in procs:
        proc.start()
    for _ in range(3):
        assert ready.get(timeout=10) is True
    start.set()
    revisions = [output.get(timeout=15) for _ in range(3)]
    for proc in procs:
        proc.join(timeout=10)
        if proc.is_alive():
            proc.terminate()
            proc.join(timeout=2)
            pytest.fail("db init process exceeded join timeout")
        assert proc.exitcode == 0
    assert revisions == [0, 0, 0]
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT version FROM schema_meta").fetchone()[0] == 4


@pytest.mark.asyncio
async def test_concurrent_credential_and_delegation_revocation_across_sdks(tmp_path):
    path = tmp_path / "concurrent-cred-del-revocation.db"
    first, request, issuer_key, agent_key, _ = await production_contextguard(path)
    now = datetime.now(UTC)
    delegation = sign_delegation(
        Delegation(
            delegation_id="race-delegation",
            delegator_id=request.principal.principal_id,
            delegatee_id=request.agent.agent_id,
            capabilities=frozenset({"read"}),
            resource_scope=frozenset({"doc"}),
            task_scope=frozenset({"work"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=5),
            issuer_id="issuer",
        ),
        issuer_key,
    )
    await first.register_delegation(delegation)
    data = request.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    data["delegation"] = delegation
    delegated = sign_request(AuthorizationRequest.model_validate(data), agent_key)
    second = await _second_sdk(path)
    barrier = asyncio.Barrier(2)

    async def authorize():
        await barrier.wait()
        return await first.authorize(delegated)

    async def revoke():
        await barrier.wait()
        await second.revoke_delegation(delegation.delegation_id)
        await second.revoke_credential(request.agent.credential_id)

    decision, _ = await asyncio.wait_for(asyncio.gather(authorize(), revoke()), timeout=5)
    assert decision.status in {AuthorizationStatus.ALLOW, AuthorizationStatus.DENY}
    # After both revocations committed, subsequent authorization must deny.
    after = await first.authorize(delegated)
    assert after.status == AuthorizationStatus.DENY
    assert "credential_revoked" in after.reason_codes
    assert "delegation_revoked" in after.reason_codes
    await second.close()
    await first.close()


@pytest.mark.asyncio
async def test_concurrent_policy_updates_and_inactive_policy_across_sdks(tmp_path):
    path = tmp_path / "concurrent-policy-writers.db"
    first, request, *_ = await production_contextguard(path)
    second = await _second_sdk(path)
    existing = await first.repository.get_policy("policy")
    assert existing is not None
    await second.register_policy(existing, activate=False)
    assert (await first.authorize(request)).status == AuthorizationStatus.DENY
    await second.register_policy(existing, activate=True)
    assert (await first.authorize(request)).status == AuthorizationStatus.ALLOW

    # Deny-overrides across independent writers with higher-priority allow
    await first.register_policy(
        Policy(
            policy_id="high-allow",
            policy_version="2",
            description="high priority allow",
            priority=100,
            conditions=PolicyConditions(action_types=frozenset({"read"})),
            decision=PolicyEffect.ALLOW,
        )
    )
    await second.register_policy(
        Policy(
            policy_id="low-deny",
            policy_version="2",
            description="low priority deny overrides",
            priority=1,
            conditions=PolicyConditions(action_types=frozenset({"read"})),
            decision=PolicyEffect.DENY,
        )
    )
    decision = await first.authorize(request)
    assert decision.status == AuthorizationStatus.DENY
    assert "policy_denied:low-deny" in decision.reason_codes
    await second.close()
    await first.close()
