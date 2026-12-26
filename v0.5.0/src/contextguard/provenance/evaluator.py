"""Information-flow enforcement using resolved provenance and trusted destinations."""

from ..core.decision import AuthorizationStatus, EvaluatorResult
from ..core.request import AuthorizationRequest
from .models import Classification
from .service import ProvenanceError


class InformationFlowEvaluator:
    name = "information_flow"
    mandatory = True

    def __init__(
        self,
        provenance_service,
        *,
        protected_destinations: frozenset[str] = frozenset(),
        unknown_sensitive_actions: frozenset[str] = frozenset(
            {"send", "upload", "export"}
        ),
    ):
        self.provenance_service = provenance_service
        self.protected_destinations = protected_destinations
        self.unknown_sensitive_actions = unknown_sensitive_actions

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        destination = request.action.destination
        try:
            classification, records = await self.provenance_service.resolve(
                request.provenance.provenance_ids
            )
        except ProvenanceError as exc:
            status = AuthorizationStatus.DENY
            return EvaluatorResult(
                evaluator_name=self.name,
                status=status,
                reason_codes=("provenance_unavailable_or_invalid",),
                evidence={
                    "exception_type": type(exc).__name__,
                    "classification": "unknown",
                },
            )
        except Exception as exc:  # noqa: BLE001 - repository failures are infrastructure errors
            status = AuthorizationStatus.ERROR
            return EvaluatorResult(
                evaluator_name=self.name,
                status=status,
                reason_codes=("provenance_unavailable_or_invalid",),
                evidence={
                    "exception_type": type(exc).__name__,
                    "classification": "unknown",
                },
            )
        external = destination not in self.protected_destinations
        blocked = (
            classification >= Classification.CONFIDENTIAL
            and external
            and request.action.action_type in self.unknown_sensitive_actions
        )
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.DENY if blocked else AuthorizationStatus.ALLOW,
            reason_codes=("confidential_data_to_untrusted_destination",)
            if blocked
            else (),
            evidence={
                "classification": classification.name,
                "destination": destination,
                "destination_trusted": not external,
                "lineage_records": len(records),
            },
        )


class ProvenanceEvaluator:
    name = "provenance"
    mandatory = True

    def __init__(self, provenance_service, *, require_sources: bool = True):
        self.provenance_service = provenance_service
        self.require_sources = require_sources

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        if not request.provenance.provenance_ids:
            valid = not self.require_sources
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.ALLOW if valid else AuthorizationStatus.DENY,
                reason_codes=() if valid else ("provenance_required",),
                evidence={"provenance_ids": 0},
            )
        try:
            classification, records = await self.provenance_service.resolve(
                request.provenance.provenance_ids
            )
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.ALLOW,
                evidence={
                    "provenance_ids": len(request.provenance.provenance_ids),
                    "lineage_records": len(records),
                    "effective_classification": classification.name,
                },
            )
        except ProvenanceError as exc:
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.DENY,
                reason_codes=("provenance_verification_failed",),
                evidence={"exception_type": type(exc).__name__},
            )
        except Exception as exc:  # noqa: BLE001 - repository failures are infrastructure errors
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.ERROR,
                reason_codes=("provenance_repository_failure",),
                evidence={"exception_type": type(exc).__name__},
            )
