"""Ed25519 helpers for issuer-signed credentials and agent request proofs."""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Iterable
from datetime import UTC, datetime
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, model_validator


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    if len(value) % 4 == 1:
        raise ValueError("invalid_base64url_encoding")
    try:
        decoded = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid_base64url_encoding") from exc
    if _b64(decoded) != value:
        raise ValueError("noncanonical_base64url_encoding")
    return decoded


def decode_b64url(value: str) -> bytes:
    """Decode the canonical unpadded URL-safe encoding used by signed models."""
    return _unb64(value)


def _canonical(model: BaseModel) -> bytes:
    return json.dumps(
        model.model_dump(mode="json", exclude={"signature"}),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


class AgentCredential(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    credential_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    issuer_id: str = Field(min_length=1)
    public_key: str = Field(min_length=1)
    algorithm: str = "Ed25519"
    capabilities: frozenset[str] = frozenset()
    issued_at: datetime
    expires_at: datetime
    status: str = "active"
    signature: str = ""

    @model_validator(mode="after")
    def valid_credential(self):
        if self.algorithm != "Ed25519":
            raise ValueError("unsupported_credential_algorithm")
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("credential_times_must_be_timezone_aware")
        if self.expires_at <= self.issued_at:
            raise ValueError("credential_expiration_must_follow_issue")
        if self.status not in {"active", "revoked"}:
            raise ValueError("invalid_credential_status")
        try:
            public_key = _unb64(self.public_key)
        except ValueError as exc:
            raise ValueError("invalid_ed25519_public_key") from exc
        if len(public_key) != 32:
            raise ValueError("invalid_ed25519_public_key")
        return self

    def signing_payload(self) -> bytes:
        return _canonical(self)


class IssuerRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    issuer_id: str = Field(min_length=1)
    public_key: str = Field(min_length=1)
    trusted: bool = True
    status: str = "active"

    @model_validator(mode="after")
    def valid_public_key(self):
        try:
            public_key = _unb64(self.public_key)
        except ValueError as exc:
            raise ValueError("invalid_ed25519_public_key") from exc
        if len(public_key) != 32:
            raise ValueError("invalid_ed25519_public_key")
        return self


def new_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_key_b64(key: Ed25519PublicKey | Ed25519PrivateKey) -> str:
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    raw = public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return _b64(raw)


def private_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return _b64(raw)


def load_private_key(value: str) -> Ed25519PrivateKey:
    raw = _unb64(value)
    if len(raw) != 32:
        raise ValueError("invalid_ed25519_private_key")
    return Ed25519PrivateKey.from_private_bytes(raw)


def sign_credential(
    credential: AgentCredential, issuer_key: Ed25519PrivateKey
) -> AgentCredential:
    return credential.model_copy(
        update={"signature": _b64(issuer_key.sign(credential.signing_payload()))}
    )


def verify_credential(credential: AgentCredential, issuer_public_key: str) -> bool:
    if not credential.signature:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(_unb64(issuer_public_key)).verify(
            _unb64(credential.signature), credential.signing_payload()
        )
        return True
    except (InvalidSignature, ValueError):
        return False


def issue_credential(
    *,
    agent_id: str,
    issuer_id: str,
    agent_public_key: Ed25519PublicKey | str,
    capabilities: Iterable[str],
    issuer_key: Ed25519PrivateKey,
    expires_at: datetime,
    issued_at: datetime | None = None,
    credential_id: str | None = None,
) -> AgentCredential:
    encoded_key = (
        agent_public_key
        if isinstance(agent_public_key, str)
        else public_key_b64(agent_public_key)
    )
    unsigned = AgentCredential(
        credential_id=credential_id or str(uuid4()),
        agent_id=agent_id,
        issuer_id=issuer_id,
        public_key=encoded_key,
        capabilities=frozenset(capabilities),
        issued_at=issued_at or datetime.now(UTC),
        expires_at=expires_at,
    )
    return sign_credential(unsigned, issuer_key)


def sign_request_hash(request_hash: str, agent_key: Ed25519PrivateKey) -> str:
    return _b64(agent_key.sign(request_hash.encode("ascii")))


def sign_request(request, agent_key: Ed25519PrivateKey):
    """Return a request whose immutable integrity digest has an Ed25519 agent proof."""
    return request.model_copy(
        update={
            "agent_signature": sign_request_hash(
                request.request_integrity_hash, agent_key
            )
        }
    )


def verify_request_hash(
    request_hash: str, signature: str, agent_public_key: str
) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(_unb64(agent_public_key)).verify(
            _unb64(signature), request_hash.encode("ascii")
        )
        return True
    except (InvalidSignature, ValueError):
        return False
