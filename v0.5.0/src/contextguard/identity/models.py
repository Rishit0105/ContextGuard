"""Validated identity records; agent identity claims are not authentication."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class PrincipalType(StrEnum):
    HUMAN = "human"
    AGENT = "agent"
    SERVICE = "service"


class Principal(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    principal_id: str = Field(min_length=1)
    principal_type: PrincipalType
    authenticated: bool
    authentication_method: str = Field(min_length=1)
    authentication_evidence_ref: str | None = None


class AgentIdentity(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    agent_id: str = Field(min_length=1)
    credential_id: str = Field(min_length=1)
    issuer_id: str = Field(min_length=1)
    capabilities: frozenset[str] = frozenset()
