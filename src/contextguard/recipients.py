"""Canonical external-recipient derivation from executor arguments."""
from __future__ import annotations

from collections.abc import Mapping
from email.utils import getaddresses
from typing import Any


class RecipientValidationError(ValueError):
    """Recipient arguments do not describe an unambiguous approved delivery."""


def validated_recipients(arguments: Mapping[str, Any], declared: str | None, approved: frozenset[str]) -> tuple[frozenset[str], dict[str, Any]]:
    """Normalize to/cc/bcc and require every actual target to be approved."""
    normalized_args = dict(arguments)
    recipients: set[str] = set()
    for field in ("to", "cc", "bcc"):
        if field not in arguments:
            continue
        values = _values(arguments[field])
        parsed = tuple(_normalize(value) for _, value in getaddresses(values))
        if not parsed or any(not value for value in parsed):
            raise RecipientValidationError(f"invalid_recipient:{field}")
        normalized_args[field] = parsed
        recipients.update(parsed)
    if not recipients:
        raise RecipientValidationError("recipient_required")
    if declared is None:
        raise RecipientValidationError("recipient_required")
    declared_normalized = _normalize(declared)
    if declared_normalized not in recipients:
        raise RecipientValidationError("recipient_argument_mismatch")
    if not recipients <= {_normalize(item) for item in approved}:
        raise RecipientValidationError("recipient_not_approved")
    return frozenset(recipients), normalized_args


def _values(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (tuple, list)) and all(isinstance(item, str) for item in value):
        return list(value)
    raise RecipientValidationError("invalid_recipient_type")


def _normalize(value: str) -> str:
    address = value.strip().casefold()
    if not address or "@" not in address or address.count("@") != 1:
        raise RecipientValidationError("invalid_recipient")
    local, domain = address.split("@")
    if not local or not domain or any(char.isspace() for char in address):
        raise RecipientValidationError("invalid_recipient")
    return address
