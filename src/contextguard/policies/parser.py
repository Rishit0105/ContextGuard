"""Strict safe-YAML policy parser; it never evaluates executable expressions."""
from __future__ import annotations

from typing import Any

import yaml
from pydantic import ValidationError

from .models import Policy, PolicyCondition, PolicySet

_OPERATORS = {"eq", "neq", "in", "not_in", "contains", "exists", "greater_than", "less_than", "starts_with"}
_FIELDS = {"user.id", "task.id", "task.goal", "action.tool", "action.operation", "action.resource", "action.recipient", "data.classification", "data.provenance", "environment.trust_level"}


class PolicyParseError(ValueError): pass


def parse_policy_set(text: str, *, set_id: str = "default", version: int = 1) -> PolicySet:
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyParseError("invalid_yaml") from exc
    policies = loaded.get("policies") if isinstance(loaded, dict) and "policies" in loaded else [loaded]
    if not isinstance(policies, list): raise PolicyParseError("policies_must_be_list")
    try:
        parsed = tuple(_policy(item) for item in policies)
        return PolicySet(id=set_id, version=version, policies=parsed)
    except (ValidationError, TypeError, KeyError, ValueError) as exc:
        raise PolicyParseError(str(exc)) from exc


def _policy(value: Any) -> Policy:
    if not isinstance(value, dict): raise PolicyParseError("policy_must_be_mapping")
    copied = dict(value)
    rules = []
    for rule in copied.get("rules", []):
        rule = dict(rule)
        rule["conditions"] = _conditions(rule.get("conditions", []))
        rules.append(rule)
    copied["rules"] = rules
    return Policy.model_validate(copied)


def _conditions(value: Any) -> list[PolicyCondition]:
    if isinstance(value, list): raw = value
    elif isinstance(value, dict):
        raw = [{"field": field, "operator": operator, "value": operand} for field, ops in value.items() for operator, operand in ops.items()]
    else: raise PolicyParseError("conditions_must_be_list_or_mapping")
    result = []
    for condition in raw:
        parsed = PolicyCondition.model_validate(condition)
        if parsed.field not in _FIELDS: raise PolicyParseError(f"unknown_condition_field:{parsed.field}")
        if parsed.operator not in _OPERATORS: raise PolicyParseError(f"unsupported_operator:{parsed.operator}")
        result.append(parsed)
    return result
