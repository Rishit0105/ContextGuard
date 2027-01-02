"""Authorization evaluator adapter for the policy engine and approval service."""

from ..core.decision import AuthorizationStatus, EvaluatorResult
from ..core.request import AuthorizationRequest
from ..provenance.service import ProvenanceError
from .engine import PolicyEngine
from .models import PolicyEffect


class PolicyEvaluator:
    name = "policy"
    mandatory = True

    def __init__(
        self, engine: PolicyEngine, *, provenance_service=None, approval_service=None,
        policy_repository=None,
    ):
        self.engine = engine
        self.provenance_service = provenance_service
        self.approval_service = approval_service
        self.policy_repository = policy_repository

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        if self.policy_repository is not None:
            # Reload authoritative active policy rows for every evaluation, including
            # the gateway's pre-execution revalidation.
            self.engine.replace_policies(await self.policy_repository.list_policies())
        classification = "unknown"
        if self.provenance_service is not None and request.provenance.provenance_ids:
            try:
                value, _ = await self.provenance_service.resolve(
                    request.provenance.provenance_ids
                )
            except ProvenanceError as exc:
                return EvaluatorResult(
                    evaluator_name=self.name,
                    status=AuthorizationStatus.DENY,
                    reason_codes=("provenance_verification_failed",),
                    evidence={"exception_type": type(exc).__name__},
                )
            classification = value.name
        evaluated = self.engine.evaluate(request, classification=classification)
        snapshot_id = self.engine.snapshot_id
        status = {
            PolicyEffect.ALLOW: AuthorizationStatus.ALLOW,
            PolicyEffect.DENY: AuthorizationStatus.DENY,
            PolicyEffect.REVIEW: AuthorizationStatus.REVIEW,
        }[evaluated.effect]
        approval_reference = None
        extra_reasons: tuple[str, ...] = ()
        if evaluated.approval_required and status == AuthorizationStatus.ALLOW:
            if request.approval_reference is None:
                status = AuthorizationStatus.REVIEW
                extra_reasons = ("approval_required",)
            elif (
                self.approval_service is None
                or not await self.approval_service.verify_for_request(
                    request,
                    request.approval_reference,
                    policy_version=policy_version(evaluated.matched),
                    policy_snapshot_id=snapshot_id,
                )
            ):
                status = AuthorizationStatus.DENY
                extra_reasons = ("approval_invalid_or_unbound",)
            elif status == AuthorizationStatus.ALLOW:
                approval_reference = request.approval_reference
        return EvaluatorResult(
            evaluator_name=self.name,
            status=status,
            reason_codes=evaluated.reason_codes + extra_reasons,
            evidence={
                "matched_policy_ids": [p.policy_id for p in evaluated.matched],
                "policy_version": ",".join(
                    sorted({p.policy_version for p in evaluated.matched})
                )
                or "none",
                "policy_snapshot_id": snapshot_id,
                "classification": classification,
            },
            obligations=evaluated.obligations,
            approval_reference=approval_reference,
        )


class ApprovalRequirementEvaluator:
    name = "approval"
    mandatory = True

    def __init__(
        self, policy_engine: PolicyEngine, approval_service, *, provenance_service=None
    ):
        self.policy_engine = policy_engine
        self.approval_service = approval_service
        self.provenance_service = provenance_service

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        classification = "unknown"
        if self.provenance_service is not None and request.provenance.provenance_ids:
            try:
                value, _ = await self.provenance_service.resolve(
                    request.provenance.provenance_ids
                )
            except ProvenanceError as exc:
                return EvaluatorResult(
                    evaluator_name=self.name,
                    status=AuthorizationStatus.DENY,
                    reason_codes=("provenance_verification_failed",),
                    evidence={"exception_type": type(exc).__name__},
                )
            classification = value.name
        policy = self.policy_engine.evaluate(request, classification=classification)
        snapshot_id = self.policy_engine.snapshot_id
        if not policy.approval_required:
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.ALLOW,
                evidence={
                    "approval_required": False,
                    "policy_snapshot_id": snapshot_id,
                },
            )
        if request.approval_reference is None:
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.REVIEW,
                reason_codes=("approval_required",),
                evidence={
                    "approval_required": True,
                    "policy_snapshot_id": snapshot_id,
                },
            )
        if not await self.approval_service.verify_for_request(
            request,
            request.approval_reference,
            policy_version=policy_version(policy.matched),
            policy_snapshot_id=snapshot_id,
        ):
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.DENY,
                reason_codes=("approval_invalid_expired_revoked_or_replayed",),
                evidence={
                    "approval_verified": False,
                    "policy_snapshot_id": snapshot_id,
                },
            )
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW,
            evidence={
                "approval_verified": True,
                "policy_snapshot_id": snapshot_id,
            },
            approval_reference=request.approval_reference,
        )


def policy_version(policies) -> str:
    return ",".join(sorted({p.policy_version for p in policies})) or "none"


class ObligationResolutionEvaluator:
    name = "obligation_resolution"
    mandatory = True

    def __init__(
        self,
        policy_engine: PolicyEngine,
        *,
        supported: frozenset[str] = frozenset({"audit"}),
        provenance_service=None,
    ):
        self.policy_engine = policy_engine
        self.supported = supported
        self.provenance_service = provenance_service

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        classification = "unknown"
        if self.provenance_service is not None and request.provenance.provenance_ids:
            try:
                value, _ = await self.provenance_service.resolve(
                    request.provenance.provenance_ids
                )
            except ProvenanceError as exc:
                return EvaluatorResult(
                    evaluator_name=self.name,
                    status=AuthorizationStatus.DENY,
                    reason_codes=("provenance_verification_failed",),
                    evidence={"exception_type": type(exc).__name__},
                )
            classification = value.name
        policy = self.policy_engine.evaluate(request, classification=classification)
        snapshot_id = self.policy_engine.snapshot_id
        unresolved = tuple(sorted(set(policy.obligations) - self.supported))
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.REVIEW
            if unresolved
            else AuthorizationStatus.ALLOW,
            reason_codes=("obligation_unresolved",) if unresolved else (),
            evidence={
                "unresolved_obligations": list(unresolved),
                "policy_snapshot_id": snapshot_id,
            },
        )
