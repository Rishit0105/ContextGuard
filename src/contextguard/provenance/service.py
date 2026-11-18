"""Trusted creation boundary for authoritative provenance records."""
from __future__ import annotations

from typing import Mapping

from ..models import FrozenDict
from .classification import DataClassificationService
from .models import DataProvenance, ProvenanceClassification
from .store import ProvenanceStore


class TrustedProvenanceService:
    """Creates records from trusted classification metadata, never agent claims."""

    def __init__(self, store: ProvenanceStore, classifier: DataClassificationService) -> None:
        self._store = store
        self._classifier = classifier

    def create(
        self, *, origin_resource: str, origin_tool: str, origin_operation: str,
        source_identity: str | None = None, parent_ids: tuple[str, ...] = (),
        transformations: tuple[str, ...] = (), metadata: Mapping[str, object] | None = None,
        agent_claim: ProvenanceClassification | None = None,
    ) -> DataProvenance:
        # agent_claim is intentionally accepted only to make its non-authority
        # explicit to callers; DataClassificationService ignores it.
        trusted = self._classifier.classify(origin_resource, agent_claim)
        inherited = self._store.resolve_classification(parent_ids) if parent_ids else ProvenanceClassification.PUBLIC
        classification = max(trusted.classification, inherited)
        record = DataProvenance(
            origin_resource=origin_resource, origin_tool=origin_tool,
            origin_operation=origin_operation, classification=classification,
            source_identity=source_identity, parent_ids=parent_ids,
            transformations=transformations, metadata=FrozenDict(metadata or {}),
        )
        return self._store._add_verified(record)
