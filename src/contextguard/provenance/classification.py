"""Trusted classification resolution; agent claims never lower a classification."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .models import ProvenanceClassification


@dataclass(frozen=True, slots=True)
class TrustedClassification:
    classification: ProvenanceClassification
    source: str


class ClassificationAdapter(Protocol):
    def classify(self, resource: str) -> TrustedClassification | None: ...


class DataClassificationService:
    """Resolves only configured metadata/adapters; missing trust is UNKNOWN."""

    def __init__(self, resource_policies: dict[str, ProvenanceClassification] | None = None, adapters: tuple[ClassificationAdapter, ...] = ()) -> None:
        self._resource_policies = dict(resource_policies or {})
        self._adapters = tuple(adapters)

    def classify(self, resource: str, agent_claim: ProvenanceClassification | None = None) -> TrustedClassification:
        """Ignore an agent claim unless a trusted source independently supplies it."""
        if resource in self._resource_policies:
            return TrustedClassification(self._resource_policies[resource], "resource_policy")
        for adapter in self._adapters:
            result = adapter.classify(resource)
            if result is not None:
                return result
        return TrustedClassification(ProvenanceClassification.UNKNOWN, "missing_trusted_metadata")

    @staticmethod
    def aggregate(values: list[ProvenanceClassification]) -> ProvenanceClassification:
        return max(values, default=ProvenanceClassification.UNKNOWN)
