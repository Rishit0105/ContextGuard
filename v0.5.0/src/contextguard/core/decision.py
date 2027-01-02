"""Immutable authorization decisions and evaluator observations."""

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .immutable import freeze_json
from .request import JSONValue


class AuthorizationStatus(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REVIEW = "REVIEW"
    ERROR = "ERROR"


class EvaluatorResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    evaluator_name: str = Field(min_length=1)
    status: AuthorizationStatus
    reason_codes: tuple[str, ...] = ()
    evidence: dict[str, JSONValue] = Field(default_factory=dict)
    obligations: tuple[str, ...] = ()
    mandatory: bool = True
    approval_reference: str | None = None

    def model_post_init(self, __context, /):
        object.__setattr__(self, "evidence", freeze_json(self.evidence))


class AuthorizationDecision(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    decision_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    status: AuthorizationStatus
    reason_codes: tuple[str, ...] = ()
    evaluated_policies: tuple[str, ...] = ()
    evaluator_results: tuple[EvaluatorResult, ...]
    obligations: tuple[str, ...] = ()
    approval_reference: str | None = None
    policy_version: str | None = None
    policy_snapshot_id: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None

    @model_validator(mode="after")
    def validate_decision(self):
        if self.created_at.tzinfo is None:
            raise ValueError("decision_time_must_be_timezone_aware")
        if self.expires_at is not None and self.expires_at <= self.created_at:
            raise ValueError("decision_expiration_must_follow_creation")
        if self.evaluator_results:
            precedence = {
                AuthorizationStatus.ALLOW: 0,
                AuthorizationStatus.REVIEW: 1,
                AuthorizationStatus.DENY: 2,
                AuthorizationStatus.ERROR: 3,
            }
            observed = max(
                (item.status for item in self.evaluator_results if item.mandatory),
                key=lambda status: precedence[status],
                default=AuthorizationStatus.DENY,
            )
            if self.status != observed:
                raise ValueError("decision_status_does_not_match_mandatory_results")
        return self
