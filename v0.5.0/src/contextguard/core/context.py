"""Task authorization context."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator


class TaskContext(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    task_id: str = Field(min_length=1)
    task_type: str = Field(min_length=1)
    authorized_scope: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    issuer_id: str = Field(min_length=1)
    signature: str = ""

    @model_validator(mode="after")
    def valid_window(self):
        if self.expires_at <= self.issued_at:
            raise ValueError("task_expiration_must_follow_issue")
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("task_times_must_be_timezone_aware")
        return self

    def signing_payload(self) -> bytes:
        import json

        return json.dumps(
            self.model_dump(mode="json", exclude={"signature"}),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
