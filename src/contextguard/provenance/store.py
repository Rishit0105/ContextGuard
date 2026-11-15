"""SQLite persistence with parent integrity and content fingerprints."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import asdict, replace
from pathlib import Path

from ..models import canonical_json, thaw
from .models import DataProvenance, ProvenanceClassification


class ProvenanceIntegrityError(ValueError):
    """A persisted provenance record was missing or modified."""


class ProvenanceStore:
    def __init__(self, path: str | Path = ":memory:") -> None:
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("CREATE TABLE IF NOT EXISTS provenance (id TEXT PRIMARY KEY, payload TEXT NOT NULL, fingerprint TEXT NOT NULL)")
        self._conn.execute("CREATE TABLE IF NOT EXISTS declassifications (event_id TEXT PRIMARY KEY, provenance_id TEXT NOT NULL, original TEXT NOT NULL, resulting TEXT NOT NULL, reason TEXT NOT NULL, principal TEXT NOT NULL, nonce TEXT UNIQUE NOT NULL)")
        self._conn.commit()

    def add(self, record: DataProvenance) -> DataProvenance:
        payload = _payload(record)
        fingerprint = _fingerprint(payload)
        with self._conn:
            for parent in record.parent_ids:
                if self._conn.execute("SELECT 1 FROM provenance WHERE id = ?", (parent,)).fetchone() is None:
                    raise ProvenanceIntegrityError(f"missing_parent:{parent}")
            self._conn.execute("INSERT INTO provenance VALUES (?, ?, ?)", (record.provenance_id, canonical_json(payload), fingerprint))
        return replace(record, integrity_fingerprint=fingerprint)

    def get(self, provenance_id: str) -> DataProvenance:
        row = self._conn.execute("SELECT payload, fingerprint FROM provenance WHERE id = ?", (provenance_id,)).fetchone()
        if row is None:
            raise ProvenanceIntegrityError(f"missing_provenance:{provenance_id}")
        payload = json.loads(row["payload"])
        if _fingerprint(payload) != row["fingerprint"]:
            raise ProvenanceIntegrityError("provenance_integrity_mismatch")
        return _from_payload(payload, row["fingerprint"])

    def resolve(self, provenance_ids: frozenset[str]) -> list[DataProvenance]:
        if not provenance_ids:
            raise ProvenanceIntegrityError("missing_provenance")
        return [self.get(item) for item in sorted(provenance_ids)]

    def record_declassification(self, provenance_id: str, original: ProvenanceClassification, resulting: ProvenanceClassification, reason: str, principal: str, nonce: str) -> None:
        with self._conn:
            self._conn.execute("INSERT INTO declassifications VALUES (lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?)", (provenance_id, original.name, resulting.name, reason, principal, nonce))


def _payload(record: DataProvenance) -> dict[str, object]:
    data = asdict(record)
    data.pop("integrity_fingerprint", None)
    data["classification"] = record.classification.name
    data["metadata"] = thaw(record.metadata)
    return data


def _fingerprint(payload: dict[str, object]) -> str:
    return hashlib.sha256(canonical_json(payload).encode()).hexdigest()


def _from_payload(data: dict[str, object], fingerprint: str) -> DataProvenance:
    return DataProvenance(origin_resource=str(data["origin_resource"]), origin_tool=str(data["origin_tool"]), origin_operation=str(data["origin_operation"]), classification=ProvenanceClassification[str(data["classification"])], provenance_id=str(data["provenance_id"]), source_identity=data.get("source_identity") and str(data["source_identity"]), parent_ids=tuple(data["parent_ids"]), created_at=str(data["created_at"]), transformations=tuple(data["transformations"]), metadata=data["metadata"], integrity_fingerprint=fingerprint)
