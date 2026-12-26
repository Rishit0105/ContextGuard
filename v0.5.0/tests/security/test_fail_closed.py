import pytest

from contextguard.authorization.evaluators import (
    MockAgentIdentityEvaluator,
    MockPrincipalAuthenticationEvaluator,
    MockRequestIntegrityEvaluator,
)
from contextguard.core.decision import AuthorizationStatus
from contextguard.core.engine import AuthorizationEngine
from tests.helpers import request


@pytest.mark.asyncio
async def test_cg001_unauthenticated_and_cg002_unverified_deny():
    item = request(
        principal=request().principal.model_copy(update={"authenticated": False})
    )
    assert (
        await AuthorizationEngine((MockPrincipalAuthenticationEvaluator(),)).authorize(
            item
        )
    ).status == AuthorizationStatus.DENY
    item = request()
    assert (
        await AuthorizationEngine((MockAgentIdentityEvaluator(),)).authorize(item)
    ).status == AuthorizationStatus.DENY


@pytest.mark.asyncio
async def test_integrity_valid_does_not_authenticate_agent():
    item = request()
    assert item.integrity_valid()
    assert (
        await AuthorizationEngine(
            (MockRequestIntegrityEvaluator(), MockAgentIdentityEvaluator())
        ).authorize(item)
    ).status == AuthorizationStatus.DENY


def test_storage_contracts_do_not_depend_on_sqlite():
    import inspect

    from contextguard.storage import interfaces

    assert "sqlite" not in inspect.getsource(interfaces).lower()
    assert hasattr(interfaces.ApprovalRepository, "consume_once")
