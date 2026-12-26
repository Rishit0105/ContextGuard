import pytest

from contextguard.authorization.evaluators import MockEvaluator
from contextguard.core.decision import AuthorizationStatus
from contextguard.core.engine import AuthorizationEngine
from contextguard.enforcement.gateway import Guard
from contextguard.enforcement.result import ExecutionStatus
from tests.helpers import request


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "status",
    [AuthorizationStatus.DENY, AuthorizationStatus.REVIEW, AuthorizationStatus.ERROR],
)
async def test_non_allow_never_executes(status):
    calls = []
    result = await Guard(AuthorizationEngine((MockEvaluator("test", status),))).execute(
        request=request(), executor=lambda _: calls.append(1)
    )
    assert (
        calls == []
        and not result.executor_invoked
        and result.execution_status
        == (
            ExecutionStatus.INTERRUPTED
            if status == AuthorizationStatus.ERROR
            else ExecutionStatus.NOT_ATTEMPTED
        )
    )


@pytest.mark.asyncio
async def test_allow_executes_once_and_executor_error_is_separate():
    calls = []
    guard = Guard(AuthorizationEngine((MockEvaluator("allow"),)))
    result = await guard.execute(
        request=request(),
        executor=lambda action: calls.append(action.action_id) or "ok",
    )
    assert calls == ["x"] and result.execution_status == ExecutionStatus.SUCCEEDED
    failed = await guard.execute(
        request=request(), executor=lambda _: (_ for _ in ()).throw(ValueError("tool"))
    )
    assert (
        failed.decision.status == AuthorizationStatus.ALLOW
        and failed.execution_status == ExecutionStatus.FAILED
    )
