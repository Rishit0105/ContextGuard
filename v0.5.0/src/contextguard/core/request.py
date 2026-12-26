"""Canonical authorization request and deterministic integrity fingerprints."""

import json
from datetime import datetime
from hashlib import sha256

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..identity.delegation import Delegation
from ..identity.models import AgentIdentity, Principal
from .context import TaskContext
from .immutable import freeze_json

type JSONValue = (
    str
    | int
    | float
    | bool
    | None
    | list[JSONValue]
    | tuple[JSONValue, ...]
    | dict[str, JSONValue]
)


def canonical(value: object) -> str:
    if isinstance(value, BaseModel):
        value = value.model_dump(
            mode="json", exclude={"action_fingerprint", "request_integrity_hash"}
        )
    value = freeze_json(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def fingerprint(value: object) -> str:
    return sha256(canonical(value).encode("utf-8")).hexdigest()


class ActionRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    action_id: str = Field(min_length=1)
    action_type: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    parameters: dict[str, JSONValue]
    destination: str | None = None
    action_fingerprint: str = ""

    @field_validator("parameters", mode="before")
    @classmethod
    def validate_json_parameters(cls, value):
        frozen = freeze_json(value)
        if not isinstance(frozen, dict):
            raise TypeError("action_parameters_must_be_json_object")
        return frozen

    @model_validator(mode="after")
    def fingerprint_action(self):
        object.__setattr__(self, "parameters", freeze_json(self.parameters))
        expected = self.compute_fingerprint()
        if self.action_fingerprint and self.action_fingerprint != expected:
            raise ValueError("action_fingerprint_mismatch")
        object.__setattr__(self, "action_fingerprint", expected)
        return self

    def compute_fingerprint(self) -> str:
        data = self.model_dump(mode="json", exclude={"action_fingerprint"})
        return fingerprint(data)

    def fingerprint_valid(self) -> bool:
        return self.action_fingerprint == self.compute_fingerprint()


class ProvenanceContext(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    provenance_ids: frozenset[str] = frozenset()


class EnvironmentContext(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    environment_id: str = Field(min_length=1)
    timestamp: datetime
    attributes: dict[str, JSONValue] = Field(default_factory=dict)

    @field_validator("attributes", mode="before")
    @classmethod
    def validate_json_attributes(cls, value):
        frozen = freeze_json(value)
        if not isinstance(frozen, dict):
            raise TypeError("environment_attributes_must_be_json_object")
        return frozen

    @model_validator(mode="after")
    def freeze_attributes(self):
        object.__setattr__(self, "attributes", freeze_json(self.attributes))
        return self


class AuthorizationRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    request_id: str = Field(min_length=1)
    principal: Principal
    agent: AgentIdentity
    delegation: Delegation | None = None
    task: TaskContext
    action: ActionRequest
    provenance: ProvenanceContext
    environment: EnvironmentContext
    requested_at: datetime
    request_integrity_hash: str = ""
    agent_signature: str = ""
    approval_reference: str | None = None

    @model_validator(mode="after")
    def fingerprint_request(self):
        if self.requested_at.tzinfo is None:
            raise ValueError("requested_at_must_be_timezone_aware")
        expected = self.compute_integrity_hash()
        if self.request_integrity_hash and self.request_integrity_hash != expected:
            raise ValueError("request_integrity_hash_mismatch")
        object.__setattr__(self, "request_integrity_hash", expected)
        return self

    def compute_integrity_hash(self) -> str:
        data = self.model_dump(
            mode="json", exclude={"request_integrity_hash", "agent_signature"}
        )
        return fingerprint(data)

    def integrity_valid(self) -> bool:
        return self.request_integrity_hash == self.compute_integrity_hash()
