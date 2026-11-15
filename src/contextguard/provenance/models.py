"""Immutable trusted provenance records."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum
from uuid import uuid4

from ..models import FrozenDict, freeze


class ProvenanceClassification(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3
    UNKNOWN = 4


@dataclass(frozen=True, slots=True)
class DataProvenance:
    """One immutable record of trusted data origin and transformations."""

    origin_resource: str
    origin_tool: str
    origin_operation: str
    classification: ProvenanceClassification
    provenance_id: str = field(default_factory=lambda: str(uuid4()))
    source_identity: str | None = None
    parent_ids: tuple[str, ...] = ()
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    transformations: tuple[str, ...] = ()
    metadata: FrozenDict = field(default_factory=FrozenDict)
    integrity_fingerprint: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "parent_ids", tuple(self.parent_ids))
        object.__setattr__(self, "transformations", tuple(self.transformations))
        object.__setattr__(self, "metadata", freeze(self.metadata))


def aggregate_classification(records: list[DataProvenance]) -> ProvenanceClassification:
    """Mixed content is as restrictive as its most restrictive trusted input."""
    return max((record.classification for record in records), default=ProvenanceClassification.UNKNOWN)
