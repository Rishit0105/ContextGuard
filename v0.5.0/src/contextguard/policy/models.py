"""Typed policy documents with explicit match conditions."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class PolicyEffect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REVIEW = "REVIEW"


class PolicyConditions(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    agent_ids: frozenset[str] = frozenset()
    capabilities: frozenset[str] = frozenset()
    action_types: frozenset[str] = frozenset()
    resources: frozenset[str] = frozenset()
    task_types: frozenset[str] = frozenset()
    destinations: frozenset[str] = frozenset()
    classifications: frozenset[str] = frozenset()


class Policy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    policy_id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    description: str
    enabled: bool = True
    priority: int = 0
    conditions: PolicyConditions = Field(default_factory=PolicyConditions)
    approval_required: bool = False
    obligations: tuple[str, ...] = ()
    decision: PolicyEffect
