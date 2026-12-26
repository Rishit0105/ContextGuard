"""Strict safe-YAML policy parser; it never evaluates executable expressions."""
from __future__ import annotations

from typing import Any

import yaml
from pydantic import ValidationError

from .models import Policy, PolicyCondition, PolicySet

_OPERATORS = {"eq", "neq", "in", "not_in", "contains", "exists", "greater_than", "less_than", "starts_with"}
_FIELDS = {"user.id", "task.id", "task.goal", "action.tool", "action.operation", "action.resource", "action.recipient", "data.classification", "data.provenance", "environment.trust_level"}


class PolicyParseError(ValueError):
    """Machine-readable parse failure without exposing YAML implementation data."""
    def __init__(self, code: str, detail: str = "") -> None:
        self.code, self.detail = code, detail
        super().__init__(f"{code}:{detail}" if detail else code)


def parse_policy_set(text: str, *, set_id: str = "default", version: int = 1) -> PolicySet:
    try:
        loaded = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyParseError("invalid_yaml") from exc
    if not isinstance(loaded, dict):
        raise PolicyParseError("policy_set_must_be_mapping")
    unknown_set_keys = set(loaded) - {"policies"}
    policies = loaded.get("policies") if "policies" in loaded else [loaded]
    if not isinstance(policies, list): raise PolicyParseError("policies_must_be_list")
    try:
        parsed = tuple(_policy(item) for item in policies)
        return PolicySet(id=set_id, version=version, policies=parsed)
    except PolicyParseError:
        raise
    except (ValidationError, TypeError, KeyError, ValueError, AttributeError) as exc:
        raise PolicyParseError("invalid_policy", str(exc)) from exc


def _policy(value: Any) -> Policy:
    if not isinstance(value, dict): raise PolicyParseError("policy_must_be_mapping")
    copied = dict(value)
    rules = []
    if not isinstance(copied.get("rules"), list):
        raise PolicyParseError("rules_must_be_list")
    for rule in copied["rules"]:
        if not isinstance(rule, dict):
            raise PolicyParseError("rule_must_be_mapping")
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
        if not isinstance(condition, dict):
            raise PolicyParseError("condition_must_be_mapping")
        parsed = PolicyCondition.model_validate(condition)
        if parsed.field not in _FIELDS: raise PolicyParseError(f"unknown_condition_field:{parsed.field}")
        if parsed.operator not in _OPERATORS: raise PolicyParseError(f"unsupported_operator:{parsed.operator}")
        _validate_operand(parsed.operator, parsed.value)
        result.append(parsed)
    return result


def _validate_operand(operator: str, value: object | None) -> None:
    if operator == "exists" and not isinstance(value, bool):
        raise PolicyParseError("exists_requires_boolean")
    if operator in {"in", "not_in"} and not isinstance(value, tuple):
        raise PolicyParseError("membership_requires_sequence")
    if operator == "contains" and not isinstance(value, (str, int, float, bool)):
        raise PolicyParseError("contains_requires_scalar")
    if operator in {"greater_than", "less_than"} and not isinstance(value, (int, float)):
        raise PolicyParseError("comparison_requires_number")
