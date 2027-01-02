"""Security tests for audit hash chain, canonical verification, export, and checkpoints."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from contextguard import (
    AuditEvent,
    create_audit_checkpoint,
    new_signing_key,
    verify_audit_checkpoint,
)
from contextguard.identity.crypto import public_key_b64
from contextguard.storage.sqlite import SQLiteRepository


def _make_event(index: int, event_type: str = "authorization_decision") -> AuditEvent:
    return AuditEvent(
        event_id=f"evt-{index}",
        request_id=f"req-{index}",
        event_type=event_type,
        agent_id="agent-1",
        principal_id="principal-1",
        task_id="task-1",
        policy_version="1",
        policy_snapshot_id="a" * 64,
        timestamp=datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC) + timedelta(seconds=index),
    )


async def _populate(path, count: int = 4) -> SQLiteRepository:
    repo = SQLiteRepository(path)
    await repo.initialize()
    for index in range(count):
        await repo.append(_make_event(index))
    return repo


@pytest.mark.asyncio
async def test_audit_chain_detects_payload_hash_and_link_tampering(tmp_path):
    path = tmp_path / "tamper.db"
    repo = await _populate(path, 3)
    await repo.close()

    with sqlite3.connect(path) as db:
        row = db.execute("SELECT payload FROM audit_events WHERE seq=2").fetchone()
        mutated = json.loads(row[0])
        mutated["event_type"] = "forged"
        db.execute(
            "UPDATE audit_events SET payload=? WHERE seq=2",
            (json.dumps(mutated, sort_keys=True, separators=(",", ":")),),
        )
    repo = SQLiteRepository(path)
    report = await repo.verify_chain_report()
    assert report.valid is False
    assert report.first_invalid_sequence == 2
    assert report.failure_reason == "hash_link_or_payload_mismatch"
    await repo.close()

    path2 = tmp_path / "hash-tamper.db"
    repo2 = await _populate(path2, 3)
    await repo2.close()
    with sqlite3.connect(path2) as db:
        db.execute("UPDATE audit_events SET event_hash=? WHERE seq=1", ("f" * 64,))
    repo2 = SQLiteRepository(path2)
    report2 = await repo2.verify_chain_report()
    assert report2.valid is False
    assert report2.first_invalid_sequence == 1
    assert report2.failure_reason == "hash_link_or_payload_mismatch"
    await repo2.close()


@pytest.mark.asyncio
async def test_audit_chain_detects_deletion_insertion_and_reordering(tmp_path):
    # Delete first event
    p_first = tmp_path / "del-first.db"
    repo = await _populate(p_first, 3)
    await repo.close()
    with sqlite3.connect(p_first) as db:
        db.execute("DELETE FROM audit_events WHERE seq=1")
    repo = SQLiteRepository(p_first)
    r = await repo.verify_chain_report()
    assert r.valid is False
    assert r.first_invalid_sequence == 2
    await repo.close()

    # Insert forged row into chain
    p_ins = tmp_path / "insert.db"
    repo = await _populate(p_ins, 2)
    await repo.close()
    with sqlite3.connect(p_ins) as db:
        first_hash = db.execute(
            "SELECT event_hash FROM audit_events WHERE seq=1"
        ).fetchone()[0]
        payload = json.dumps(
            _make_event(99).model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256((first_hash + payload).encode("utf-8")).hexdigest()
        db.execute(
            "INSERT INTO audit_events(seq,payload,previous_hash,event_hash) VALUES(99,?,?,?)",
            (payload, first_hash, digest),
        )
    # Chain of 1 -> 2 -> 99 breaks because 99 points to 1 instead of 2
    repo = SQLiteRepository(p_ins)
    r = await repo.verify_chain_report()
    assert r.valid is False
    assert r.first_invalid_sequence == 99
    await repo.close()

    # Reorder rows by swapping payloads/hashes between seq 1 and 2
    p_swap = tmp_path / "reorder.db"
    repo = await _populate(p_swap, 3)
    await repo.close()
    with sqlite3.connect(p_swap) as db:
        r1 = db.execute(
            "SELECT payload,previous_hash,event_hash FROM audit_events WHERE seq=1"
        ).fetchone()
        r2 = db.execute(
            "SELECT payload,previous_hash,event_hash FROM audit_events WHERE seq=2"
        ).fetchone()
        db.execute(
            "UPDATE audit_events SET payload=?,previous_hash=?,event_hash=? WHERE seq=1",
            (r2[0], r2[1], "1" * 64),
        )
        db.execute(
            "UPDATE audit_events SET payload=?,previous_hash=?,event_hash=? WHERE seq=2",
            (r1[0], r1[1], "2" * 64),
        )
        db.execute(
            "UPDATE audit_events SET event_hash=? WHERE seq=1",
            (r2[2],),
        )
        db.execute(
            "UPDATE audit_events SET event_hash=? WHERE seq=2",
            (r1[2],),
        )
    repo = SQLiteRepository(p_swap)
    r = await repo.verify_chain_report()
    assert r.valid is False
    assert r.first_invalid_sequence == 1
    await repo.close()


@pytest.mark.asyncio
async def test_audit_chain_rejects_corrupt_and_noncanonical_payload_even_with_valid_hashes(
    tmp_path,
):
    path = tmp_path / "noncanonical.db"
    repo = SQLiteRepository(path)
    await repo.initialize()
    event = _make_event(0)
    # Valid JSON & valid SHA-256 hash, but non-canonical whitespace
    noncanonical = json.dumps(event.model_dump(mode="json"), sort_keys=True, indent=2)
    digest = hashlib.sha256((("0" * 64) + noncanonical).encode("utf-8")).hexdigest()
    with sqlite3.connect(path) as db:
        db.execute(
            "INSERT INTO audit_events(payload,previous_hash,event_hash) VALUES(?,?,?)",
            (noncanonical, "0" * 64, digest),
        )
    report = await repo.verify_chain_report()
    assert report.valid is False
    assert report.first_invalid_sequence == 1
    assert report.failure_reason == "noncanonical_event_payload"
    await repo.close()

    path2 = tmp_path / "corrupt-schema.db"
    repo2 = SQLiteRepository(path2)
    await repo2.initialize()
    bad_payload = '{"not":"an-audit-event"}'
    bad_digest = hashlib.sha256((("0" * 64) + bad_payload).encode("utf-8")).hexdigest()
    with sqlite3.connect(path2) as db:
        db.execute(
            "INSERT INTO audit_events(payload,previous_hash,event_hash) VALUES(?,?,?)",
            (bad_payload, "0" * 64, bad_digest),
        )
    report2 = await repo2.verify_chain_report()
    assert report2.valid is False
    assert report2.first_invalid_sequence == 1
    assert report2.failure_reason == "corrupt_event_payload"
    await repo2.close()


@pytest.mark.asyncio
async def test_audit_append_failure_rolls_back_and_preserves_chain(tmp_path):
    path = tmp_path / "rollback.db"
    repo = await _populate(path, 2)
    locked = SQLiteRepository(path, timeout=0.05)
    holder = sqlite3.connect(path, timeout=0.05, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(sqlite3.OperationalError):
            await locked.append(_make_event(2))
    finally:
        holder.rollback()
        holder.close()
    await repo.append(_make_event(3))
    report = await repo.verify_chain_report()
    assert report.valid is True
    assert report.events_checked == 3
    await locked.close()
    await repo.close()


@pytest.mark.asyncio
async def test_audit_export_and_jsonl_include_schema_and_chain_metadata(tmp_path):
    path = tmp_path / "export.db"
    repo = await _populate(path, 3)
    export = await repo.export_audit_log()
    assert export.export_schema_version == 1
    assert export.event_count == 3
    assert export.last_sequence == 3
    assert export.verification.valid is True
    assert len(export.records) == 3
    lines = [line for line in export.to_jsonl().splitlines() if line]
    assert len(lines) == 3
    first = json.loads(lines[0])
    assert first["seq"] == 1
    assert first["previous_hash"] == "0" * 64
    assert first["event"]["event_schema_version"] == 1
    assert first["event"]["policy_snapshot_id"] == "a" * 64
    await repo.close()


@pytest.mark.asyncio
async def test_external_signed_checkpoint_detects_truncation_rewrite_and_rotation(
    tmp_path,
):
    path = tmp_path / "checkpoint.db"
    repo = await _populate(path, 3)
    key_v1 = new_signing_key()
    pub_v1 = public_key_b64(key_v1)
    key_v2 = new_signing_key()
    pub_v2 = public_key_b64(key_v2)

    export = await repo.export_audit_log()
    cp1 = create_audit_checkpoint(
        export,
        issuer_id="audit-anchor",
        key_id="k1",
        signing_key=key_v1,
    )
    assert verify_audit_checkpoint(cp1, pub_v1) is True
    assert verify_audit_checkpoint(cp1, pub_v2) is False
    assert verify_audit_checkpoint(cp1.model_copy(update={"head_hash": "0" * 64}), pub_v1) is False

    # Valid at exact checkpoint
    r_exact = await repo.verify_chain_report(
        checkpoint=cp1, checkpoint_public_key=pub_v1
    )
    assert r_exact.valid is True
    assert r_exact.checkpoint_verified is True

    # Missing public key fails closed when checkpoint is provided
    r_missing_key = await repo.verify_chain_report(checkpoint=cp1)
    assert r_missing_key.valid is False
    assert r_missing_key.failure_reason == "checkpoint_signature_invalid"

    # Still valid after appending more events beyond cp1
    await repo.append(_make_event(3))
    r_extended = await repo.verify_chain_report(
        checkpoint=cp1, checkpoint_public_key=pub_v1
    )
    assert r_extended.valid is True
    assert r_extended.events_checked == 4
    assert r_extended.checkpoint_verified is True

    # Key rotation: issue cp2 under key_v2
    cp2 = create_audit_checkpoint(
        await repo.verify_chain_report(),
        issuer_id="audit-anchor",
        key_id="k2",
        signing_key=key_v2,
    )
    r_rot = await repo.verify_chain_report(
        checkpoint=cp2, checkpoint_public_key=pub_v2
    )
    assert r_rot.valid is True
    assert r_rot.checkpoint_verified is True
    await repo.close()

    # Tail truncation below checkpoint is detected!
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM audit_events WHERE seq >= 3")
    repo = SQLiteRepository(path)
    # Without checkpoint, local chain looks valid
    assert (await repo.verify_chain_report()).valid is True
    # With cp1 (3 events), truncation is caught
    r_trunc = await repo.verify_chain_report(
        checkpoint=cp1, checkpoint_public_key=pub_v1
    )
    assert r_trunc.valid is False
    assert r_trunc.failure_reason == "audit_tail_truncated_before_checkpoint"
    assert r_trunc.checkpoint_verified is False
    await repo.close()

    # Full-DB rewrite with valid recomputed hashes is caught by cp1!
    rewritten = tmp_path / "rewritten.db"
    repo_rw = SQLiteRepository(rewritten)
    await repo_rw.initialize()
    for index in range(3):
        await repo_rw.append(_make_event(index + 100, event_type="rewritten"))
    r_rw = await repo_rw.verify_chain_report(
        checkpoint=cp1, checkpoint_public_key=pub_v1
    )
    assert r_rw.valid is False
    assert r_rw.failure_reason == "checkpoint_head_mismatch"
    assert r_rw.checkpoint_verified is False
    await repo_rw.close()


@pytest.mark.asyncio
async def test_cannot_create_checkpoint_over_invalid_chain(tmp_path):
    path = tmp_path / "invalid-cp.db"
    repo = await _populate(path, 2)
    await repo.close()
    with sqlite3.connect(path) as db:
        db.execute("UPDATE audit_events SET payload='{}' WHERE seq=1")
    repo = SQLiteRepository(path)
    report = await repo.verify_chain_report()
    assert report.valid is False
    with pytest.raises(ValueError, match="cannot_checkpoint_invalid_audit_chain"):
        create_audit_checkpoint(
            report,
            issuer_id="audit-anchor",
            key_id="k1",
            signing_key=new_signing_key(),
        )
    await repo.close()
