"""Single authorization entry point with deterministic evaluator precedence."""

from collections.abc import Iterable
from uuid import uuid4

from ..authorization.evaluators import Evaluator
from .decision import AuthorizationDecision, AuthorizationStatus, EvaluatorResult
from .request import AuthorizationRequest

_PRECEDENCE = {
    AuthorizationStatus.ALLOW: 0,
    AuthorizationStatus.REVIEW: 1,
    AuthorizationStatus.DENY: 2,
    AuthorizationStatus.ERROR: 3,
}


class AuthorizationEngine:
    def __init__(
        self,
        evaluators: tuple[Evaluator, ...],
        *,
        required_evaluators: Iterable[str] = (),
    ):
        if not evaluators:
            raise ValueError("at_least_one_evaluator_required")
        if any(
            not isinstance(getattr(e, "name", None), str) or not e.name
            for e in evaluators
        ):
            raise ValueError("evaluator_name_required")
        if any(not isinstance(getattr(e, "mandatory", None), bool) for e in evaluators):
            raise ValueError("evaluator_mandatory_flag_required")
        if len({e.name for e in evaluators}) != len(evaluators):
            raise ValueError("duplicate_evaluator_name")
        self.required_evaluators = frozenset(required_evaluators)
        mandatory_names = {e.name for e in evaluators if e.mandatory}
        missing = self.required_evaluators - mandatory_names
        if missing:
            raise ValueError(f"required_evaluators_missing:{','.join(sorted(missing))}")
        self.evaluators = evaluators

    async def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        results: list[EvaluatorResult] = []
        for evaluator in self.evaluators:
            try:
                result = await evaluator.evaluate(request)
                if not isinstance(result, EvaluatorResult):
                    raise TypeError("evaluator_returned_invalid_result")
                if result.evaluator_name != evaluator.name:
                    raise ValueError("evaluator_name_mismatch")
                if result.mandatory != evaluator.mandatory:
                    raise ValueError("evaluator_mandatory_flag_mismatch")
            except Exception as exc:  # noqa: BLE001 - evaluator failures must fail closed
                result = EvaluatorResult(
                    evaluator_name=evaluator.name,
                    status=AuthorizationStatus.ERROR,
                    reason_codes=("evaluator_exception",),
                    evidence={"exception_type": type(exc).__name__},
                    mandatory=evaluator.mandatory,
                )
            results.append(result)
        for missing in sorted(
            self.required_evaluators - {r.evaluator_name for r in results}
        ):
            results.append(
                EvaluatorResult(
                    evaluator_name=missing,
                    status=AuthorizationStatus.ERROR,
                    reason_codes=("required_evaluator_missing",),
                    evidence={"configured_mandatory": True},
                )
            )
        status = max(
            (r.status for r in results if r.mandatory),
            key=lambda x: _PRECEDENCE[x],
            default=AuthorizationStatus.DENY,
        )
        evaluated_policies: list[str] = []
        for result in results:
            matched = result.evidence.get("matched_policy_ids", ())
            if result.evaluator_name == "policy" and isinstance(matched, (tuple, list)):
                evaluated_policies.extend(
                    item for item in matched if isinstance(item, str)
                )
        return AuthorizationDecision(
            decision_id=str(uuid4()),
            request_id=request.request_id,
            status=status,
            reason_codes=tuple(
                code for r in results if r.status == status for code in r.reason_codes
            ),
            evaluated_policies=tuple(evaluated_policies),
            evaluator_results=tuple(results),
            obligations=tuple(sorted({o for r in results for o in r.obligations})),
            approval_reference=next(
                (r.approval_reference for r in results if r.approval_reference), None
            ),
            policy_version=next(
                (
                    str(r.evidence["policy_version"])
                    for r in results
                    if r.evaluator_name == "policy" and "policy_version" in r.evidence
                ),
                None,
            ),
            policy_snapshot_id=next(
                (
                    str(r.evidence["policy_snapshot_id"])
                    for r in results
                    if r.evaluator_name == "policy"
                    and "policy_snapshot_id" in r.evidence
                ),
                None,
            ),
        )
