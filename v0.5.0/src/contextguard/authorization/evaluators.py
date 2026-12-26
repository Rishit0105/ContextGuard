"""Evaluator protocol and explicit non-production mock evaluators."""

from typing import Protocol

from ..core.decision import AuthorizationStatus, EvaluatorResult
from ..core.request import AuthorizationRequest


class Evaluator(Protocol):
    name: str
    mandatory: bool

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult: ...


class MockEvaluator:
    """Test-only static evaluator. Never authenticates or verifies real data."""

    def __init__(
        self,
        name: str,
        status: AuthorizationStatus = AuthorizationStatus.ALLOW,
        *,
        reason_codes: tuple[str, ...] = (),
        evidence: dict | None = None,
        obligations: tuple[str, ...] = (),
        mandatory: bool = True,
    ):
        self.name, self.status, self.reason_codes = name, status, reason_codes
        self.evidence, self.obligations, self.mandatory = (
            evidence or {},
            obligations,
            mandatory,
        )

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        return EvaluatorResult(
            evaluator_name=self.name,
            status=self.status,
            reason_codes=self.reason_codes,
            evidence=self.evidence,
            obligations=self.obligations,
            mandatory=self.mandatory,
        )


class MockRequestIntegrityEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__(
            "request_integrity", evidence={"implementation": "mock_test_evaluator"}
        )

    async def evaluate(self, request):
        valid = request.integrity_valid()
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW if valid else AuthorizationStatus.DENY,
            reason_codes=() if valid else ("request_integrity_invalid",),
            evidence={
                "integrity_valid": valid,
                "implementation": "mock_test_evaluator",
            },
        )


class MockPrincipalAuthenticationEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__("principal_authentication")

    async def evaluate(self, request):
        ok = request.principal.authenticated
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW if ok else AuthorizationStatus.DENY,
            reason_codes=() if ok else ("principal_unauthenticated",),
            evidence={"authenticated": ok, "implementation": "mock_test_evaluator"},
        )


class MockAgentIdentityEvaluator(MockEvaluator):
    def __init__(self, verified_agent_ids: frozenset[str] = frozenset()):
        super().__init__("agent_identity")
        self.verified_agent_ids = verified_agent_ids

    async def evaluate(self, request):
        ok = request.agent.agent_id in self.verified_agent_ids
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW if ok else AuthorizationStatus.DENY,
            reason_codes=() if ok else ("agent_identity_unverified",),
            evidence={
                "verified_by_mock_trust_set": ok,
                "implementation": "mock_test_evaluator",
            },
        )


class MockDelegationEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__(
            "delegation", evidence={"implementation": "mock_test_evaluator"}
        )


class MockTaskScopeEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__(
            "task_scope", evidence={"implementation": "mock_test_evaluator"}
        )


class MockProvenanceEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__(
            "provenance", evidence={"implementation": "mock_test_evaluator"}
        )


class MockInformationFlowEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__(
            "information_flow", evidence={"implementation": "mock_test_evaluator"}
        )


class MockPolicyEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__("policy", evidence={"implementation": "mock_test_evaluator"})


class MockApprovalEvaluator(MockEvaluator):
    def __init__(self):
        super().__init__("approval", evidence={"implementation": "mock_test_evaluator"})
