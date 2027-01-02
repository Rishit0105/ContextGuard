"""Typed audit event payload, export format, and optional signed checkpoints."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..core.decision import AuthorizationDecision
from ..identity.crypto import decode_b64url


class AuditEvent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    event_schema_version: int = Field(default=1, ge=1)
    event_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    agent_id: str | None = None
    principal_id: str | None = None
    task_id: str | None = None
    decision: AuthorizationDecision | None = None
    reason_codes: tuple[str, ...] = ()
    policy_version: str | None = None
    policy_snapshot_id: str | None = None
    evidence_references: tuple[str, ...] = ()
    execution_status: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def timestamp_is_aware(self):
        if self.timestamp.tzinfo is None:
            raise ValueError("audit_timestamp_must_be_timezone_aware")
        return self


class AuditVerificationReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    valid: bool
    events_checked: int = Field(ge=0)
    first_invalid_sequence: int | None = Field(default=None, ge=1)
    failure_reason: str | None = None
    head_hash: str = "0" * 64
    last_sequence: int | None = Field(default=None, ge=1)
    checkpoint_verified: bool | None = None


class AuditRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    seq: int = Field(ge=1)
    event: AuditEvent
    previous_hash: str = Field(min_length=64, max_length=64)
    event_hash: str = Field(min_length=64, max_length=64)


class AuditCheckpoint(BaseModel):
    """Externally retained Ed25519-signed anchor over an audit chain head."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    checkpoint_schema_version: int = Field(default=1, ge=1)
    checkpoint_id: str = Field(min_length=1)
    issuer_id: str = Field(min_length=1)
    key_id: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_count: int = Field(ge=0)
    last_sequence: int | None = Field(default=None, ge=1)
    head_hash: str = Field(min_length=64, max_length=64)
    signature: str = ""

    @model_validator(mode="after")
    def valid_checkpoint(self):
        if self.created_at.tzinfo is None:
            raise ValueError("checkpoint_timestamp_must_be_timezone_aware")
        if (self.event_count == 0) != (self.last_sequence is None):
            raise ValueError("checkpoint_count_and_sequence_mismatch")
        return self

    def signing_payload(self) -> bytes:
        return json.dumps(
            self.model_dump(mode="json", exclude={"signature"}),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")


class AuditExport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    export_schema_version: int = Field(default=1, ge=1)
    exported_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_count: int = Field(ge=0)
    last_sequence: int | None = Field(default=None, ge=1)
    head_hash: str = "0" * 64
    verification: AuditVerificationReport
    records: tuple[AuditRecord, ...] = ()

    @model_validator(mode="after")
    def timestamp_is_aware(self):
        if self.exported_at.tzinfo is None:
            raise ValueError("audit_export_timestamp_must_be_timezone_aware")
        return self

    def to_jsonl(self) -> str:
        lines = [
            json.dumps(
                {
                    "seq": record.seq,
                    "event": record.event.model_dump(mode="json"),
                    "previous_hash": record.previous_hash,
                    "event_hash": record.event_hash,
                },
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
            for record in self.records
        ]
        return ("\n".join(lines) + "\n") if lines else ""


def create_audit_checkpoint(
    source: AuditVerificationReport | AuditExport,
    *,
    issuer_id: str,
    key_id: str,
    signing_key: Ed25519PrivateKey,
    checkpoint_id: str | None = None,
    created_at: datetime | None = None,
) -> AuditCheckpoint:
    """Sign a checkpoint over a verified audit chain head for external storage."""
    if isinstance(source, AuditExport):
        if not source.verification.valid:
            raise ValueError("cannot_checkpoint_invalid_audit_chain")
        event_count = source.event_count
        last_sequence = source.last_sequence
        head_hash = source.head_hash
    else:
        if not source.valid:
            raise ValueError("cannot_checkpoint_invalid_audit_chain")
        event_count = source.events_checked
        last_sequence = source.last_sequence
        head_hash = source.head_hash
    checkpoint = AuditCheckpoint(
        checkpoint_id=checkpoint_id or str(uuid4()),
        issuer_id=issuer_id,
        key_id=key_id,
        created_at=created_at or datetime.now(UTC),
        event_count=event_count,
        last_sequence=last_sequence,
        head_hash=head_hash,
    )
    signature = (
        base64.urlsafe_b64encode(signing_key.sign(checkpoint.signing_payload()))
        .decode("ascii")
        .rstrip("=")
    )
    return checkpoint.model_copy(update={"signature": signature})


def verify_audit_checkpoint(checkpoint: AuditCheckpoint, public_key: str) -> bool:
    """Verify an Ed25519-signed audit checkpoint against a trusted public key."""
    if not checkpoint.signature:
        return False
    try:
        signature = decode_b64url(checkpoint.signature)
        key = decode_b64url(public_key)
        Ed25519PublicKey.from_public_bytes(key).verify(
            signature, checkpoint.signing_payload()
        )
        return True
    except (InvalidSignature, ValueError):
        return False
