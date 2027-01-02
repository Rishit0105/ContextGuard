"""Signed approvals bound to one exact authorization action and policy version."""

from __future__ import annotations

import json
from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ApprovalState(StrEnum):
    REQUIRED = "REQUIRED"
    ISSUED = "ISSUED"
    VALID = "VALID"
    CONSUMED = "CONSUMED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    REPLAYED = "REPLAYED"
    INVALID = "INVALID"


class Approval(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    approval_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    action_fingerprint: str = Field(min_length=1)
    destination: str | None = None
    resource_scope: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    policy_snapshot_id: str | None = None
    issuer_id: str = Field(min_length=1)
    issued_at: datetime
    expires_at: datetime
    token_id: str = Field(min_length=1)
    signature: str = ""

    @model_validator(mode="after")
    def validate_window(self):
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("approval_times_must_be_timezone_aware")
        if self.expires_at <= self.issued_at:
            raise ValueError("approval_expiration_must_follow_issue")
        return self

    def signing_payload(self) -> bytes:
        payload = self.model_dump(mode="json", exclude={"signature"})
        # Preserve signatures issued by the v0.5 schema, which did not contain
        # this optional snapshot field.
        if self.policy_snapshot_id is None:
            payload.pop("policy_snapshot_id", None)
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
