"""Issuer-signed, scope-reducing delegation chains."""

import base64
import json
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Delegation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    delegation_id: str = Field(min_length=1)
    delegator_id: str = Field(min_length=1)
    delegatee_id: str = Field(min_length=1)
    capabilities: frozenset[str]
    resource_scope: frozenset[str]
    task_scope: frozenset[str]
    issued_at: datetime
    expires_at: datetime
    parent_delegation_id: str | None = None
    issuer_id: str = Field(min_length=1)
    signature: str = ""
    revoked: bool = False

    @model_validator(mode="after")
    def valid_window(self):
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("delegation_times_must_be_timezone_aware")
        if self.expires_at <= self.issued_at:
            raise ValueError("delegation_expiration_must_follow_issue")
        if self.delegator_id == self.delegatee_id:
            raise ValueError("delegation_cycle")
        return self

    def signing_payload(self) -> bytes:
        return json.dumps(
            self.model_dump(mode="json", exclude={"signature"}),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")


def sign_delegation(value: Delegation, issuer_key: Ed25519PrivateKey) -> Delegation:
    signature = (
        base64.urlsafe_b64encode(issuer_key.sign(value.signing_payload()))
        .decode("ascii")
        .rstrip("=")
    )
    return value.model_copy(update={"signature": signature})


def verify_delegation(value: Delegation, issuer_public_key: str) -> bool:
    if not value.signature:
        return False
    try:
        signature = base64.urlsafe_b64decode(
            value.signature + "=" * (-len(value.signature) % 4)
        )
        key = base64.urlsafe_b64decode(
            issuer_public_key + "=" * (-len(issuer_public_key) % 4)
        )
        Ed25519PublicKey.from_public_bytes(key).verify(
            signature, value.signing_payload()
        )
        return True
    except (InvalidSignature, ValueError):
        return False
