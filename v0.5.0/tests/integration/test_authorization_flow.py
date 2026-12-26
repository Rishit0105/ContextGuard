import pytest

from contextguard import AuthorizationEngine, Guard
from contextguard.authorization.evaluators import (
    MockAgentIdentityEvaluator,
    MockPrincipalAuthenticationEvaluator,
    MockRequestIntegrityEvaluator,
)
from contextguard.core.decision import AuthorizationStatus
from tests.helpers import request


@pytest.mark.asyncio
async def test_complete_mock_authorization_flow():
    guard = Guard(
        AuthorizationEngine(
            (
                MockRequestIntegrityEvaluator(),
                MockPrincipalAuthenticationEvaluator(),
                MockAgentIdentityEvaluator(frozenset({"a"})),
            )
        )
    )
    result = await guard.execute(
        request=request(), executor=lambda action: action.resource
    )
    assert result.decision.status == AuthorizationStatus.ALLOW
    assert result.value == "doc"
