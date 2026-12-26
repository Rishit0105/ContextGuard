"""Explicit trusted declassification; ordinary agent actions have no path here."""
from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from ..approval import AuthenticatedHuman
from ..audit import JsonlAuditLogger
from .models import DataProvenance, ProvenanceClassification
from .store import ProvenanceStore


@dataclass(frozen=True, slots=True)
class AuthorizedDeclassifier:
    human: AuthenticatedHuman
    can_declassify: bool = False


class DeclassificationService:
    def __init__(self, store: ProvenanceStore, audit: JsonlAuditLogger | None = None) -> None:
        self._store = store
        self._audit = audit

    def declassify(self, record: DataProvenance, target: ProvenanceClassification, reason: str, principal: AuthorizedDeclassifier, nonce: str | None = None) -> DataProvenance:
        if not principal.can_declassify or not reason:
            raise PermissionError("trusted_declassification_authorization_required")
        if target > record.classification:
            raise ValueError("declassification_cannot_raise_restriction")
        event_nonce = nonce or str(uuid4())
        result = DataProvenance(origin_resource=record.origin_resource, origin_tool="declassification", origin_operation="declassify", classification=target, source_identity=principal.human.subject_id, parent_ids=(record.provenance_id,), transformations=record.transformations + (f"declassified:{record.classification.name}->{target.name}",), metadata=record.metadata)
        self._store._add_verified(result, declassification_authorized=True)
        self._store.record_declassification(record.provenance_id, record.classification, target, reason, principal.human.subject_id, event_nonce)
        if self._audit is not None:
            self._audit.record_declassification(record.provenance_id, record.classification.name, target.name, reason, principal.human.subject_id)
        return result
