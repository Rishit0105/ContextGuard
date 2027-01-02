"""Recursive provenance verification and classification propagation."""

from __future__ import annotations

import base64
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..identity.crypto import IssuerRecord, decode_b64url
from .models import Classification, ProvenanceRecord


class ProvenanceError(ValueError):
    """Raised when signed provenance cannot be safely resolved."""


class ProvenanceService:
    def __init__(
        self,
        repository,
        issuers,
        *,
        trusted_declassifiers: frozenset[str] = frozenset(),
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self.repository = repository
        self.issuers = issuers
        self.trusted_declassifiers = trusted_declassifiers
        self.clock = clock

    @staticmethod
    def create_record(
        *,
        source_type: str,
        source_id: str,
        classification: Classification,
        parent_ids: tuple[str, ...],
        transformation: str,
        issuer_id: str,
        issuer_key: Ed25519PrivateKey,
        declassification_authorized: bool = False,
        provenance_id: str | None = None,
        created_at: datetime | None = None,
    ) -> ProvenanceRecord:
        record = ProvenanceRecord(
            provenance_id=provenance_id or str(uuid4()),
            source_type=source_type,
            source_id=source_id,
            classification=classification,
            parent_ids=parent_ids,
            transformation=transformation,
            issuer_id=issuer_id,
            created_at=created_at or datetime.now(UTC),
            declassification_authorized=declassification_authorized,
        )
        signature = (
            base64.urlsafe_b64encode(issuer_key.sign(record.signing_payload()))
            .decode("ascii")
            .rstrip("=")
        )
        return record.model_copy(update={"signature": signature})

    async def resolve(
        self, provenance_ids: frozenset[str]
    ) -> tuple[Classification, tuple[ProvenanceRecord, ...]]:
        if not provenance_ids:
            raise ProvenanceError("provenance_missing")
        visited: dict[str, ProvenanceRecord] = {}
        active: set[str] = set()

        async def visit(provenance_id: str) -> Classification:
            if provenance_id in active:
                raise ProvenanceError("provenance_cycle")
            if provenance_id in visited:
                return visited[provenance_id].classification
            active.add(provenance_id)
            record = await self.repository.get_provenance(provenance_id)
            if record is None:
                raise ProvenanceError("provenance_parent_missing")
            if (
                not isinstance(record, ProvenanceRecord)
                or record.compute_integrity_hash() != record.integrity_hash
            ):
                raise ProvenanceError("provenance_integrity_invalid")
            if record.provenance_id != provenance_id:
                raise ProvenanceError("provenance_record_substitution")
            issuer = await self.issuers.get_issuer(record.issuer_id)
            if (
                issuer is None
                or issuer.issuer_id != record.issuer_id
                or not issuer.trusted
                or issuer.status != "active"
            ):
                raise ProvenanceError("provenance_issuer_untrusted")
            if not self._verify(record, issuer):
                raise ProvenanceError("provenance_signature_invalid")
            parent_classifications = [
                await visit(parent_id) for parent_id in record.parent_ids
            ]
            parent_max = max(parent_classifications, default=record.classification)
            if (
                record.parent_ids
                and record.classification < parent_max
                and not (
                    record.declassification_authorized
                    and record.issuer_id in self.trusted_declassifiers
                )
            ):
                raise ProvenanceError("classification_downgrade")
            active.remove(provenance_id)
            visited[provenance_id] = record
            return record.classification

        top = [await visit(item) for item in sorted(provenance_ids)]
        return max(top), tuple(visited[k] for k in sorted(visited))

    @staticmethod
    def _verify(record: ProvenanceRecord, issuer: IssuerRecord) -> bool:
        try:
            sig = decode_b64url(record.signature)
            pub = decode_b64url(issuer.public_key)
            Ed25519PublicKey.from_public_bytes(pub).verify(
                sig, record.signing_payload()
            )
            return True
        except (InvalidSignature, ValueError):
            return False
