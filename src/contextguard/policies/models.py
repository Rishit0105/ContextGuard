"""Pydantic models for externally supplied policy YAML."""
from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator
from ..models import freeze


class PolicyEffect(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REVIEW = "REVIEW"


class PolicyCondition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    field: str
    operator: str
    value: object | None = None

    @field_validator("value")
    @classmethod
    def freeze_operand(cls, value: object | None) -> object | None:
        return freeze(value)


class PolicyRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    priority: int = 0
    effect: PolicyEffect
    conditions: tuple[PolicyCondition, ...] = ()
    obligations: tuple[str, ...] = ()


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    version: int = Field(ge=1)
    description: str = ""
    priority: int = 0
    active: bool = True
    rules: tuple[PolicyRule, ...]

    @field_validator("rules")
    @classmethod
    def unique_rules(cls, rules: tuple[PolicyRule, ...]) -> tuple[PolicyRule, ...]:
        if len({rule.id for rule in rules}) != len(rules):
            raise ValueError("duplicate_rule_id")
        return rules


class PolicySet(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str
    version: int = Field(ge=1)
    policies: tuple[Policy, ...]

    @field_validator("policies")
    @classmethod
    def unique_policies(cls, policies: tuple[Policy, ...]) -> tuple[Policy, ...]:
        if len({policy.id for policy in policies}) != len(policies):
            raise ValueError("duplicate_policy_id")
        return policies
