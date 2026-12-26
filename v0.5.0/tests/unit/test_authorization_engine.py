import pytest

from contextguard.authorization.evaluators import (
    MockAgentIdentityEvaluator,
    MockEvaluator,
    MockPrincipalAuthenticationEvaluator,
)
from contextguard.core.decision import AuthorizationStatus
from contextguard.core.engine import AuthorizationEngine
from tests.helpers import request


@pytest.mark.asyncio
async def test_mandatory_deny_and_unverified_identity_fail_closed():
    engine = AuthorizationEngine(
        (
            MockEvaluator("allow"),
            MockEvaluator(
                "deny", AuthorizationStatus.DENY, reason_codes=("mandatory",)
            ),
        )
    )
    assert (await engine.authorize(request())).status == AuthorizationStatus.DENY
    untrusted = await AuthorizationEngine(
        (MockPrincipalAuthenticationEvaluator(), MockAgentIdentityEvaluator())
    ).authorize(request())
    trusted = await AuthorizationEngine(
        (
            MockPrincipalAuthenticationEvaluator(),
            MockAgentIdentityEvaluator(frozenset({"a"})),
        )
    ).authorize(request())
    assert untrusted.status == AuthorizationStatus.DENY
    assert trusted.status == AuthorizationStatus.ALLOW


@pytest.mark.asyncio
async def test_review_and_error_precedence_and_all_evaluators_run():
    engine = AuthorizationEngine(
        (MockEvaluator("review", AuthorizationStatus.REVIEW), MockEvaluator("allow"))
    )
    decision = await engine.authorize(request())
    assert decision.status == AuthorizationStatus.REVIEW
    assert [x.evaluator_name for x in decision.evaluator_results] == ["review", "allow"]


@pytest.mark.asyncio
async def test_evaluator_exception_becomes_error():
    class Broken:
        name = "broken"
        mandatory = True

        async def evaluate(self, request):
            raise RuntimeError("failure")

    decision = await AuthorizationEngine((Broken(),)).authorize(request())
    assert decision.status == AuthorizationStatus.ERROR
    assert decision.evaluator_results[0].evidence["exception_type"] == "RuntimeError"


@pytest.mark.asyncio
async def test_order_and_evidence_match_actual_evaluator_execution():
    seen = []

    class Observed:
        mandatory = True

        def __init__(self, name):
            self.name = name

        async def evaluate(self, request):
            seen.append(self.name)
            result = await MockEvaluator(self.name, evidence={"ran": True}).evaluate(
                request
            )
            return result

    decision = await AuthorizationEngine(
        (Observed("first"), Observed("second"))
    ).authorize(request())
    assert seen == ["first", "second"]
    assert [result.evidence["ran"] for result in decision.evaluator_results] == [
        True,
        True,
    ]


def test_decision_is_immutable():
    from contextguard.core.decision import AuthorizationDecision

    d = AuthorizationDecision(
        decision_id="d",
        request_id="r",
        status=AuthorizationStatus.DENY,
        evaluator_results=(),
    )
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        d.status = AuthorizationStatus.ALLOW
