"""Signed provenance records and monotonic classification labels."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from enum import IntEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Classification(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3

    @classmethod
    def join(
        cls, values: tuple[Classification, ...] | list[Classification]
    ) -> Classification:
        return max(values, default=cls.PUBLIC)


class ProvenanceRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    provenance_id: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    classification: Classification
    parent_ids: tuple[str, ...] = ()
    transformation: str = Field(min_length=1)
    issuer_id: str = Field(min_length=1)
    created_at: datetime
    integrity_hash: str = ""
    signature: str = ""
    declassification_authorized: bool = False

    @model_validator(mode="after")
    def verify_integrity_field(self):
        if self.created_at.tzinfo is None:
            raise ValueError("provenance_time_must_be_timezone_aware")
        expected = self.compute_integrity_hash()
        if self.integrity_hash and self.integrity_hash != expected:
            raise ValueError("provenance_integrity_mismatch")
        object.__setattr__(self, "integrity_hash", expected)
        if (
            len(set(self.parent_ids)) != len(self.parent_ids)
            or self.provenance_id in self.parent_ids
        ):
            raise ValueError("invalid_provenance_parent_ids")
        return self

    def unsigned_payload(self) -> dict[str, object]:
        return self.model_dump(mode="json", exclude={"integrity_hash", "signature"})

    def compute_integrity_hash(self) -> str:
        payload = json.dumps(
            self.unsigned_payload(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode()
        return hashlib.sha256(payload).hexdigest()

    def signing_payload(self) -> bytes:
        return f"{self.compute_integrity_hash()}".encode("ascii")
