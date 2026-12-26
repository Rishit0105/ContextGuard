"""Strict YAML policy loading with duplicate-key and unknown-field rejection."""

from pathlib import Path

import yaml

from ..yamlutil import safe_load_unique
from .models import Policy


def parse_policy(data: str | bytes) -> Policy:
    try:
        value = safe_load_unique(data)
    except yaml.YAMLError as exc:
        raise ValueError("malformed_policy_yaml") from exc
    if not isinstance(value, dict):
        raise TypeError("policy_document_must_be_mapping")
    try:
        return Policy.model_validate(value)
    except Exception as exc:
        raise ValueError("invalid_policy_document") from exc


def load_policies(path: str | Path) -> tuple[Policy, ...]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        value = safe_load_unique(text)
    except yaml.YAMLError as exc:
        raise ValueError("malformed_policy_yaml") from exc
    raw = (
        value.get("policies")
        if isinstance(value, dict) and set(value) == {"policies"}
        else value
    )
    if not isinstance(raw, list):
        raise TypeError("policy_file_must_contain_policy_list")
    policies = tuple(Policy.model_validate(item) for item in raw)
    if len({policy.policy_id for policy in policies}) != len(policies):
        raise ValueError("duplicate_policy_id")
    return policies
