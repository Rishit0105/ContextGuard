import pytest

from contextguard import ContextGuard, ContextGuardConfig, EnforcementResult
from contextguard.core.decision import AuthorizationStatus
from contextguard.enforcement.result import ExecutionStatus
from contextguard.policy import Policy, PolicyConditions, PolicyEffect
from tests.helpers import production_contextguard


@pytest.mark.asyncio
async def test_real_sdk_executes_allowed_action_exactly_once(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "execute.db")
    calls = []
    result = await guard.execute(
        request=item, executor=lambda action: calls.append(action.action_id) or "ok"
    )
    assert result.decision.status == AuthorizationStatus.ALLOW
    assert result.executor_invoked is True
    assert result.execution_status == ExecutionStatus.SUCCEEDED
    assert calls == ["action"]
    await guard.close()


@pytest.mark.asyncio
async def test_executor_exception_is_failed_and_does_not_change_policy_decision(
    tmp_path,
):
    guard, item, *_ = await production_contextguard(tmp_path / "executor-error.db")
    calls = []

    def fail(action):
        calls.append(action.action_id)
        raise RuntimeError("secret payload should not be returned")

    result = await guard.execute(request=item, executor=fail)
    assert result.decision.status == AuthorizationStatus.ALLOW
    assert result.executor_invoked is True
    assert result.execution_status == ExecutionStatus.FAILED
    assert result.error_type == "RuntimeError"
    assert "secret payload" not in (result.error_message or "")
    assert calls == ["action"]
    await guard.close()


@pytest.mark.asyncio
async def test_executor_timeout_is_failed_and_never_retried(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "executor-timeout.db")
    calls = []

    async def timed_out(_action):
        calls.append(1)
        raise TimeoutError("remote operation outcome unknown")

    result = await guard.execute(request=item, executor=timed_out)
    assert result.execution_status == ExecutionStatus.FAILED
    assert result.executor_invoked is True
    assert result.error_type == "TimeoutError"
    assert calls == [1]
    await guard.close()


@pytest.mark.asyncio
async def test_executor_cancellation_records_interrupted_audit_and_propagates(tmp_path):
    import asyncio
    import json
    import sqlite3

    guard, item, *_ = await production_contextguard(tmp_path / "executor-cancel.db")
    entered = asyncio.Event()
    hold = asyncio.Event()

    async def blocked(_action):
        entered.set()
        await hold.wait()

    execution = asyncio.create_task(guard.execute(request=item, executor=blocked))
    await asyncio.wait_for(entered.wait(), timeout=3)
    execution.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(execution, timeout=3)
    with sqlite3.connect(guard.repository.path) as connection:
        events = [
            json.loads(row[0])["event_type"]
            for row in connection.execute(
                "SELECT payload FROM audit_events ORDER BY seq"
            )
        ]
    assert "execution_started" in events
    assert "execution_cancelled" in events
    assert "execution_completed" not in events
    assert await guard.repository.verify_chain()
    await guard.close()


@pytest.mark.asyncio
async def test_stale_task_context_blocks_execution_during_revalidation(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "stale.db")
    count = 0
    task_evaluator = next(e for e in guard.engine.evaluators if e.name == "task_scope")
    original = task_evaluator.evaluate

    async def expire_after_initial(request):
        nonlocal count
        count += 1
        if count == 1:
            return await original(request)
        from contextguard.core.decision import AuthorizationStatus, EvaluatorResult

        return EvaluatorResult(
            evaluator_name="task_scope",
            status=AuthorizationStatus.DENY,
            reason_codes=("task_revoked_during_test",),
        )

    task_evaluator.evaluate = expire_after_initial
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.DENY
    assert result.execution_status == ExecutionStatus.NOT_ATTEMPTED
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_credential_revocation_between_authorize_and_execute_blocks_tool(
    tmp_path,
):
    guard, item, *_ = await production_contextguard(tmp_path / "revoke-between.db")
    assert (await guard.authorize(item)).status == AuthorizationStatus.ALLOW
    await guard.revoke_credential(item.agent.credential_id)
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.DENY
    assert result.execution_status == ExecutionStatus.NOT_ATTEMPTED
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_policy_update_before_final_revalidation_blocks_execution(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "policy-race.db")
    repository = guard.guard.audit_repository

    class PolicyChangingAudit:
        changed = False

        async def append(self, event):
            await repository.append(event)
            if event.event_type == "authorization_decision" and not self.changed:
                self.changed = True
                # Simulate an independent repository writer (outside the
                # process-local SDK mutation lock).
                await repository.put_policy(
                    Policy(
                        policy_id="late-deny",
                        policy_version="2",
                        description="deny after initial authorization",
                        conditions=PolicyConditions(action_types=frozenset({"read"})),
                        decision=PolicyEffect.DENY,
                    )
                )

    guard.guard.audit_repository = PolicyChangingAudit()
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.DENY
    assert result.execution_status == ExecutionStatus.NOT_ATTEMPTED
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_sdk_revocation_is_ordered_at_executor_invocation_boundary(tmp_path):
    import asyncio

    guard, item, *_ = await production_contextguard(tmp_path / "serialized-revoke.db")
    entered = asyncio.Event()
    release = asyncio.Event()
    calls = []

    async def executor(_action):
        calls.append("started")
        entered.set()
        await release.wait()
        return "done"

    execution = asyncio.create_task(guard.execute(request=item, executor=executor))
    await entered.wait()
    revocation = asyncio.create_task(guard.revoke_credential(item.agent.credential_id))
    await asyncio.wait_for(revocation, timeout=1)
    release.set()
    result = await execution
    await revocation
    assert result.execution_status == ExecutionStatus.SUCCEEDED
    assert calls == ["started"]
    assert (await guard.authorize(item)).status == AuthorizationStatus.DENY
    await guard.close()


@pytest.mark.asyncio
async def test_policy_repository_updates_refresh_existing_sdk_cache(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "refresh-policy.db")
    assert (await guard.authorize(item)).status == AuthorizationStatus.ALLOW
    await guard.repository.put_policy(
        Policy(
            policy_id="external-update-deny",
            policy_version="external-2",
            description="updated through another repository client",
            conditions=PolicyConditions(action_types=frozenset({"read"})),
            decision=PolicyEffect.DENY,
        )
    )
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.DENY
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_audit_write_failure_is_error_and_never_calls_executor(tmp_path):
    guard, item, *_ = await production_contextguard(tmp_path / "audit-failure.db")

    class BrokenAudit:
        async def append(self, event):
            raise OSError("database unavailable")

    guard.guard.audit_repository = BrokenAudit()
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.failure_stage.value == "AUTHORIZATION"
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_execution_fence_failure_records_interrupted_audit_lifecycle(tmp_path):
    import json
    import sqlite3

    guard, item, *_ = await production_contextguard(tmp_path / "fence-failure.db")

    class BrokenFence:
        async def security_revision(self):
            return await guard.repository.security_revision()

        async def commit_execution_fence(self, *args, **kwargs):
            raise OSError("database unavailable")

    guard.guard.consistency_repository = BrokenFence()
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.executor_invoked is False
    assert calls == []
    with sqlite3.connect(guard.repository.path) as connection:
        events = [
            json.loads(row[0])["event_type"]
            for row in connection.execute(
                "SELECT payload FROM audit_events ORDER BY seq"
            )
        ]
    assert events[-2:] == ["execution_started", "execution_aborted"]
    assert await guard.repository.verify_chain()
    await guard.close()


@pytest.mark.asyncio
async def test_corrupt_credential_payload_is_error_and_never_executes(tmp_path):
    import sqlite3

    guard, item, *_ = await production_contextguard(tmp_path / "corrupt-record.db")
    with sqlite3.connect(guard.repository.path) as connection:
        connection.execute(
            "UPDATE credentials SET payload=? WHERE id=?",
            ("{invalid-json", item.agent.credential_id),
        )
    calls = []
    result = await guard.execute(request=item, executor=lambda _: calls.append(1))
    assert result.decision.status == AuthorizationStatus.ERROR
    assert result.execution_status == ExecutionStatus.INTERRUPTED
    assert result.executor_invoked is False
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_policy_snapshot_is_stable_during_concurrent_authorization(tmp_path):
    import asyncio

    guard, item, *_ = await production_contextguard(tmp_path / "policy-snapshot-lock.db")
    policy = next(e for e in guard.engine.evaluators if e.name == "policy")
    original = policy.evaluate
    entered = asyncio.Event()
    release = asyncio.Event()
    first_call = True

    async def pause_after_policy(request):
        nonlocal first_call
        result = await original(request)
        if first_call:
            first_call = False
            entered.set()
            await release.wait()
        return result

    policy.evaluate = pause_after_policy
    first = asyncio.create_task(guard.authorize(item))
    await asyncio.wait_for(entered.wait(), timeout=3)
    update = asyncio.create_task(
        guard.register_policy(
            Policy(
                policy_id="concurrent-deny",
                policy_version="2",
                description="deny after authorization snapshot",
                conditions=PolicyConditions(action_types=frozenset({"read"})),
                decision=PolicyEffect.DENY,
            )
        )
    )
    await asyncio.sleep(0)
    assert not update.done()
    release.set()
    initial = await asyncio.wait_for(first, timeout=3)
    await asyncio.wait_for(update, timeout=3)
    final = await guard.authorize(item)
    assert initial.status == AuthorizationStatus.ALLOW
    assert final.status == AuthorizationStatus.DENY
    await guard.close()


@pytest.mark.asyncio
async def test_self_asserted_principal_boolean_is_not_authentication(tmp_path):
    config = ContextGuardConfig.model_validate(
        {"storage": {"path": str(tmp_path / "no-auth.db")}}
    )
    guard = await ContextGuard.create(config)
    signed_guard, item, *_ = await production_contextguard(tmp_path / "source.db")
    decision = await guard.authorize(item)
    assert decision.status == AuthorizationStatus.DENY
    await guard.close()
    await signed_guard.close()


@pytest.mark.asyncio
async def test_mandatory_policy_deny_cannot_be_overridden_by_approval(tmp_path):
    guard, item, *_ = await production_contextguard(
        tmp_path / "mandatory-deny.db", approval_required=True
    )
    await guard.register_policy(
        Policy(
            policy_id="mandatory-deny",
            policy_version="1",
            description="mandatory deny",
            conditions=PolicyConditions(action_types=frozenset({"read"})),
            approval_required=True,
            decision=PolicyEffect.DENY,
        )
    )
    decision = await guard.authorize(item)
    assert decision.status == AuthorizationStatus.DENY
    await guard.close()


def test_enforcement_result_rejects_inconsistent_lifecycle():
    from pydantic import ValidationError

    from contextguard import AuthorizationDecision
    from contextguard.core.decision import AuthorizationStatus

    decision = AuthorizationDecision(
        decision_id="d",
        request_id="r",
        status=AuthorizationStatus.ALLOW,
        evaluator_results=(),
    )
    with pytest.raises(
        ValidationError, match="successful_execution_requires_executor_invocation"
    ):
        EnforcementResult(
            decision=decision,
            execution_status=ExecutionStatus.SUCCEEDED,
            executor_invoked=False,
        )
