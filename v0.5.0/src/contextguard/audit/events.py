"""Typed audit event payload; persistence and tamper evidence are adapters."""

from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..core.decision import AuthorizationDecision


class AuditEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    event_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    agent_id: str | None = None
    principal_id: str | None = None
    task_id: str | None = None
    decision: AuthorizationDecision | None = None
    reason_codes: tuple[str, ...] = ()
    policy_version: str | None = None
    evidence_references: tuple[str, ...] = ()
    execution_status: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def timestamp_is_aware(self):
        if self.timestamp.tzinfo is None:
            raise ValueError("audit_timestamp_must_be_timezone_aware")
        return self
