"""SQLite repository implementation with schema versioning and atomic approval use."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Literal, TypeVar

from pydantic import BaseModel

from ..approval.models import Approval
from ..audit.events import (
    AuditCheckpoint,
    AuditEvent,
    AuditExport,
    AuditRecord,
    AuditVerificationReport,
    verify_audit_checkpoint,
)
from ..core.context import TaskContext
from ..identity.crypto import AgentCredential, IssuerRecord
from ..identity.delegation import Delegation
from ..identity.models import AgentIdentity, Principal
from ..policy.models import Policy
from ..provenance.models import ProvenanceRecord

T = TypeVar("T", bound=BaseModel)


class _ClosingConnection(sqlite3.Connection):
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


class SQLiteRepository:
    """One durable repository object implementing the framework's repository protocols."""

    schema_version = 4

    def __init__(self, path: str | Path, *, timeout: float = 10.0):
        self.path = str(path)
        self.timeout = timeout
        self._uri = self.path == ":memory:"
        self._dsn = (
            f"file:contextguard-{uuid.uuid4()}?mode=memory&cache=shared"
            if self._uri
            else self.path
        )
        self._anchor = (
            sqlite3.connect(self._dsn, uri=self._uri, check_same_thread=False)
            if self._uri
            else None
        )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self._dsn,
            uri=self._uri,
            timeout=self.timeout,
            isolation_level=None,
            factory=_ClosingConnection,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute(f"PRAGMA busy_timeout={max(1, int(self.timeout * 1000))}")
        return connection

    async def initialize(self) -> None:
        await asyncio.to_thread(self._initialize)

    def _initialize(self) -> None:
        if not self._uri:
            Path(self.path).expanduser().resolve().parent.mkdir(
                parents=True, exist_ok=True
            )
        with self._connect() as db:
            deadline = time.monotonic() + self.timeout
            while True:
                try:
                    db.execute("PRAGMA journal_mode=WAL")
                    db.executescript("""
                        CREATE TABLE IF NOT EXISTS schema_meta(version INTEGER NOT NULL);
                        CREATE TABLE IF NOT EXISTS security_state(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL);
                        CREATE TABLE IF NOT EXISTS principals(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS issuers(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS credentials(id TEXT PRIMARY KEY, payload TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
                        CREATE TABLE IF NOT EXISTS delegations(id TEXT PRIMARY KEY, payload TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
                        CREATE TABLE IF NOT EXISTS tasks(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS policies(id TEXT PRIMARY KEY, version TEXT NOT NULL, payload TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
                        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS provenance(id TEXT PRIMARY KEY, payload TEXT NOT NULL);
                        CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY, payload TEXT NOT NULL, token_id TEXT NOT NULL UNIQUE, consumed INTEGER NOT NULL DEFAULT 0, revoked INTEGER NOT NULL DEFAULT 0, replayed INTEGER NOT NULL DEFAULT 0);
                        CREATE TABLE IF NOT EXISTS audit_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, payload TEXT NOT NULL, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE);
                    """)
                    # Serialize initialization and migration decisions across repository
                    # instances/processes. The DDL above is idempotent; this transaction
                    # makes the schema version/state-row decision single-writer.
                    db.execute("BEGIN IMMEDIATE")
                    try:
                        db.execute(
                            "INSERT OR IGNORE INTO security_state(id,revision) VALUES(1,0)"
                        )
                        row = db.execute(
                            "SELECT version FROM schema_meta LIMIT 1"
                        ).fetchone()
                        if row is None:
                            db.execute(
                                "INSERT INTO schema_meta(version) VALUES (?)",
                                (self.schema_version,),
                            )
                        elif row["version"] in {1, 2, 3}:
                            columns = {
                                item["name"]
                                for item in db.execute("PRAGMA table_info(approvals)")
                            }
                            if row["version"] in {1, 2} and "replayed" not in columns:
                                db.execute(
                                    "ALTER TABLE approvals ADD COLUMN replayed INTEGER NOT NULL DEFAULT 0"
                                )
                            if row["version"] in {1, 2} and "token_id" not in columns:
                                db.execute("ALTER TABLE approvals ADD COLUMN token_id TEXT")
                                for approval_row in db.execute(
                                    "SELECT id,payload FROM approvals"
                                ):
                                    approval = Approval.model_validate_json(
                                        approval_row["payload"]
                                    )
                                    db.execute(
                                        "UPDATE approvals SET token_id=? WHERE id=?",
                                        (approval.token_id, approval_row["id"]),
                                    )
                            if row["version"] in {1, 2}:
                                db.execute(
                                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_approvals_token_id ON approvals(token_id)"
                                )
                            db.execute(
                                "UPDATE schema_meta SET version=?",
                                (self.schema_version,),
                            )
                        elif row["version"] != self.schema_version:
                            raise RuntimeError(
                                f"unsupported_schema_version:{row['version']}"
                            )
                        db.execute("COMMIT")
                    except Exception:
                        if db.in_transaction:
                            db.execute("ROLLBACK")
                        raise
                    break
                except sqlite3.OperationalError as exc:
                    if db.in_transaction:
                        db.execute("ROLLBACK")
                    if (
                        "locked" not in str(exc).lower()
                        and "busy" not in str(exc).lower()
                    ) or time.monotonic() >= deadline:
                        raise
                    time.sleep(min(0.01, max(0, deadline - time.monotonic())))

    @staticmethod
    def _dump(value: BaseModel) -> str:
        return json.dumps(
            value.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )

    async def _run(self, function, *args):
        return await asyncio.to_thread(function, *args)

    async def security_revision(self) -> int:
        def read():
            with self._connect() as db:
                row = db.execute(
                    "SELECT revision FROM security_state WHERE id=1"
                ).fetchone()
                if row is None:
                    raise RuntimeError("security_revision_uninitialized")
                return int(row["revision"])

        return await self._run(read)

    async def commit_execution_fence(
        self,
        expected_revision: int,
        *,
        approval_id: str | None = None,
        now: datetime | None = None,
    ) -> str:
        """Atomically compare security state and consume approval before invocation.

        A successful commit is the local authorization-to-invocation linearization
        point. It cannot make a remote side effect transactional or cancellable.
        """

        def commit():
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                state = db.execute(
                    "SELECT revision FROM security_state WHERE id=1"
                ).fetchone()
                row = None
                if approval_id is not None:
                    row = db.execute(
                        "SELECT payload,consumed,revoked FROM approvals WHERE id=?",
                        (approval_id,),
                    ).fetchone()
                    if row is not None and row["consumed"]:
                        db.execute(
                            "UPDATE approvals SET replayed=1 WHERE id=?",
                            (approval_id,),
                        )
                        db.execute(
                            "UPDATE security_state SET revision=revision+1 WHERE id=1"
                        )
                        return "APPROVAL_INVALID"
                if state is None or int(state["revision"]) != expected_revision:
                    return "STALE"
                if approval_id is not None:
                    if row is None or row["revoked"]:
                        return "APPROVAL_INVALID"
                    approval = Approval.model_validate_json(row["payload"])
                    current = now or datetime.now(UTC)
                    if not approval.issued_at <= current < approval.expires_at:
                        return "APPROVAL_INVALID"
                    cursor = db.execute(
                        "UPDATE approvals SET consumed=1 WHERE id=? AND consumed=0 AND revoked=0",
                        (approval_id,),
                    )
                    if cursor.rowcount != 1:
                        return "APPROVAL_INVALID"
                    db.execute(
                        "UPDATE security_state SET revision=revision+1 WHERE id=1"
                    )
                return "COMMITTED"

        return await self._run(commit)

    async def _get(self, table: str, key: str, model: type[T]) -> T | None:
        def read():
            with self._connect() as db:
                row = db.execute(
                    f"SELECT payload FROM {table} WHERE id=?", (key,)
                ).fetchone()
                return (
                    None if row is None else model.model_validate_json(row["payload"])
                )

        return await self._run(read)

    async def _put(
        self, table: str, key: str, value: BaseModel, extra: tuple = ()
    ) -> None:
        def write():
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                if table == "policies":
                    db.execute(
                        "INSERT INTO policies(id,version,payload,active) VALUES(?,?,?,1) ON CONFLICT(id) DO UPDATE SET version=excluded.version,payload=excluded.payload,active=1",
                        (key, value.policy_version, self._dump(value)),
                    )
                elif table == "approvals":
                    db.execute(
                        "INSERT INTO approvals(id,payload,token_id) VALUES(?,?,?)",
                        (key, self._dump(value), value.token_id),
                    )
                elif table in {"credentials", "delegations"}:
                    db.execute(
                        f"INSERT INTO {table}(id,payload) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                        (key, self._dump(value)),
                    )
                else:
                    db.execute(
                        f"INSERT INTO {table}(id,payload) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                        (key, self._dump(value)),
                    )
                db.execute(
                    "UPDATE security_state SET revision=revision+1 WHERE id=1"
                )

        await self._run(write)

    async def get_principal(self, principal_id: str) -> Principal | None:
        return await self._get("principals", principal_id, Principal)

    async def put_principal(self, principal: Principal) -> None:
        await self._put("principals", principal.principal_id, principal)

    async def get_agent(self, agent_id: str) -> AgentIdentity | None:
        return await self._get("agents", agent_id, AgentIdentity)

    async def put_agent(self, agent: AgentIdentity) -> None:
        await self._put("agents", agent.agent_id, agent)

    async def get_issuer(self, issuer_id: str) -> IssuerRecord | None:
        return await self._get("issuers", issuer_id, IssuerRecord)

    async def put_issuer(self, issuer: IssuerRecord) -> None:
        await self._put("issuers", issuer.issuer_id, issuer)

    async def get_credential(self, credential_id: str) -> AgentCredential | None:
        return await self._get("credentials", credential_id, AgentCredential)

    async def put_credential(self, credential: AgentCredential) -> None:
        await self._put("credentials", credential.credential_id, credential)

    async def is_credential_revoked(self, credential_id: str) -> bool:
        return await self._flag("credentials", credential_id, "revoked")

    async def revoke_credential(self, credential_id: str) -> None:
        await self._set_flag("credentials", credential_id, "revoked")

    async def get_delegation(self, delegation_id: str) -> Delegation | None:
        return await self._get("delegations", delegation_id, Delegation)

    async def put_delegation(self, delegation: Delegation) -> None:
        await self._put("delegations", delegation.delegation_id, delegation)

    async def is_delegation_revoked(self, delegation_id: str) -> bool:
        return await self._flag("delegations", delegation_id, "revoked")

    async def revoke_delegation(self, delegation_id: str) -> None:
        await self._set_flag("delegations", delegation_id, "revoked")

    async def _flag(self, table: str, key: str, column: str) -> bool:
        def read():
            with self._connect() as db:
                row = db.execute(
                    f"SELECT {column} FROM {table} WHERE id=?", (key,)
                ).fetchone()
                return bool(row and row[column])

        return await self._run(read)

    async def _set_flag(self, table: str, key: str, column: str) -> None:
        def update():
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                cursor = db.execute(f"UPDATE {table} SET {column}=1 WHERE id=?", (key,))
                if cursor.rowcount != 1:
                    raise KeyError(f"record_not_found:{key}")
                db.execute(
                    "UPDATE security_state SET revision=revision+1 WHERE id=1"
                )

        await self._run(update)

    async def get_task_context(self, task_id: str) -> TaskContext | None:
        return await self._get("tasks", task_id, TaskContext)

    async def put_task_context(self, task: TaskContext) -> None:
        await self._put("tasks", task.task_id, task)

    async def get_policy(self, policy_id: str) -> Policy | None:
        return await self._get("policies", policy_id, Policy)

    async def list_policies(self) -> tuple[Policy, ...]:
        def read():
            with self._connect() as db:
                rows = db.execute(
                    "SELECT payload FROM policies WHERE active=1 ORDER BY id"
                ).fetchall()
                return tuple(Policy.model_validate_json(row["payload"]) for row in rows)

        return await self._run(read)

    async def active_version(self) -> str:
        policies = await self.list_policies()
        return ",".join(sorted({p.policy_version for p in policies})) or "none"

    async def put_policy(self, policy: Policy, *, activate: bool = True) -> None:
        def write():
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(
                    "INSERT INTO policies(id,version,payload,active) VALUES(?,?,?,?) "
                    "ON CONFLICT(id) DO UPDATE SET version=excluded.version,payload=excluded.payload,active=excluded.active",
                    (
                        policy.policy_id,
                        policy.policy_version,
                        self._dump(policy),
                        int(activate and policy.enabled),
                    ),
                )
                db.execute(
                    "UPDATE security_state SET revision=revision+1 WHERE id=1"
                )

        await self._run(write)

    async def get_provenance(self, provenance_id: str) -> ProvenanceRecord | None:
        return await self._get("provenance", provenance_id, ProvenanceRecord)

    async def put_provenance(self, record: ProvenanceRecord) -> None:
        await self._put("provenance", record.provenance_id, record)

    async def get_approval(self, approval_id: str) -> Approval | None:
        return await self._get("approvals", approval_id, Approval)

    async def put_approval(self, approval: Approval) -> None:
        await self._put("approvals", approval.approval_id, approval)

    async def is_approval_consumed(self, approval_id: str) -> bool:
        return await self._flag("approvals", approval_id, "consumed")

    async def is_approval_revoked(self, approval_id: str) -> bool:
        return await self._flag("approvals", approval_id, "revoked")

    async def is_approval_replayed(self, approval_id: str) -> bool:
        return await self._flag("approvals", approval_id, "replayed")

    async def mark_approval_replayed(self, approval_id: str) -> None:
        await self._set_flag("approvals", approval_id, "replayed")

    async def revoke_approval(self, approval_id: str) -> None:
        await self._set_flag("approvals", approval_id, "revoked")

    async def consume_once(self, approval_id: str, now: datetime | None = None) -> bool:
        def consume():
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT payload,consumed,revoked FROM approvals WHERE id=?",
                    (approval_id,),
                ).fetchone()
                current = now or datetime.now(UTC)
                if row is None or row["revoked"]:
                    return False
                if row["consumed"]:
                    db.execute(
                        "UPDATE approvals SET replayed=1 WHERE id=?", (approval_id,)
                    )
                    db.execute(
                        "UPDATE security_state SET revision=revision+1 WHERE id=1"
                    )
                    return False
                approval = Approval.model_validate_json(row["payload"])
                if not approval.issued_at <= current < approval.expires_at:
                    return False
                cursor = db.execute(
                    "UPDATE approvals SET consumed=1 WHERE id=? AND consumed=0 AND revoked=0",
                    (approval_id,),
                )
                if cursor.rowcount == 1:
                    db.execute(
                        "UPDATE security_state SET revision=revision+1 WHERE id=1"
                    )
                return cursor.rowcount == 1

        return await self._run(consume)

    async def append(self, event: AuditEvent) -> None:
        payload = self._dump(event)

        def write():
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                previous = row["event_hash"] if row else "0" * 64
                digest = hashlib.sha256(
                    (previous + payload).encode("utf-8")
                ).hexdigest()
                db.execute(
                    "INSERT INTO audit_events(payload,previous_hash,event_hash) VALUES(?,?,?)",
                    (payload, previous, digest),
                )

        await self._run(write)

    @classmethod
    def _verify_rows(
        cls,
        rows: list[sqlite3.Row],
        *,
        checkpoint: AuditCheckpoint | None = None,
        checkpoint_public_key: str | None = None,
        collect_records: bool = False,
    ) -> tuple[AuditVerificationReport, tuple[AuditRecord, ...]]:
        previous = "0" * 64
        last_seq: int | None = None
        positions: dict[int, tuple[int, str]] = {}
        records: list[AuditRecord] = []
        checkpoint_flag = False if checkpoint is not None else None
        for index, row in enumerate(rows, start=1):
            seq = int(row["seq"])
            payload = row["payload"]
            expected = hashlib.sha256(
                (previous + payload).encode("utf-8")
            ).hexdigest()
            if row["previous_hash"] != previous or row["event_hash"] != expected:
                return (
                    AuditVerificationReport(
                        valid=False,
                        events_checked=index - 1,
                        first_invalid_sequence=seq,
                        failure_reason="hash_link_or_payload_mismatch",
                        head_hash=previous,
                        last_sequence=last_seq,
                        checkpoint_verified=checkpoint_flag,
                    ),
                    tuple(records),
                )
            try:
                parsed = AuditEvent.model_validate_json(payload)
            except Exception:  # noqa: BLE001 - corrupt payload reported cleanly
                return (
                    AuditVerificationReport(
                        valid=False,
                        events_checked=index - 1,
                        first_invalid_sequence=seq,
                        failure_reason="corrupt_event_payload",
                        head_hash=previous,
                        last_sequence=last_seq,
                        checkpoint_verified=checkpoint_flag,
                    ),
                    tuple(records),
                )
            if cls._dump(parsed) != payload:
                return (
                    AuditVerificationReport(
                        valid=False,
                        events_checked=index - 1,
                        first_invalid_sequence=seq,
                        failure_reason="noncanonical_event_payload",
                        head_hash=previous,
                        last_sequence=last_seq,
                        checkpoint_verified=checkpoint_flag,
                    ),
                    tuple(records),
                )
            previous = expected
            last_seq = seq
            positions[index] = (seq, expected)
            if collect_records:
                records.append(
                    AuditRecord(
                        seq=seq,
                        event=parsed,
                        previous_hash=row["previous_hash"],
                        event_hash=row["event_hash"],
                    )
                )

        if checkpoint is not None:
            if checkpoint_public_key is None or not verify_audit_checkpoint(
                checkpoint, checkpoint_public_key
            ):
                return (
                    AuditVerificationReport(
                        valid=False,
                        events_checked=len(rows),
                        failure_reason="checkpoint_signature_invalid",
                        head_hash=previous,
                        last_sequence=last_seq,
                        checkpoint_verified=False,
                    ),
                    tuple(records),
                )
            if checkpoint.event_count == 0:
                if (
                    checkpoint.last_sequence is not None
                    or checkpoint.head_hash != "0" * 64
                ):
                    return (
                        AuditVerificationReport(
                            valid=False,
                            events_checked=len(rows),
                            failure_reason="checkpoint_head_mismatch",
                            head_hash=previous,
                            last_sequence=last_seq,
                            checkpoint_verified=False,
                        ),
                        tuple(records),
                    )
            elif len(rows) < checkpoint.event_count:
                return (
                    AuditVerificationReport(
                        valid=False,
                        events_checked=len(rows),
                        first_invalid_sequence=last_seq,
                        failure_reason="audit_tail_truncated_before_checkpoint",
                        head_hash=previous,
                        last_sequence=last_seq,
                        checkpoint_verified=False,
                    ),
                    tuple(records),
                )
            else:
                seq_at, hash_at = positions[checkpoint.event_count]
                if (
                    seq_at != checkpoint.last_sequence
                    or hash_at != checkpoint.head_hash
                ):
                    return (
                        AuditVerificationReport(
                            valid=False,
                            events_checked=len(rows),
                            first_invalid_sequence=seq_at,
                            failure_reason="checkpoint_head_mismatch",
                            head_hash=previous,
                            last_sequence=last_seq,
                            checkpoint_verified=False,
                        ),
                        tuple(records),
                    )
            return (
                AuditVerificationReport(
                    valid=True,
                    events_checked=len(rows),
                    head_hash=previous,
                    last_sequence=last_seq,
                    checkpoint_verified=True,
                ),
                tuple(records),
            )

        return (
            AuditVerificationReport(
                valid=True,
                events_checked=len(rows),
                head_hash=previous,
                last_sequence=last_seq,
                checkpoint_verified=None,
            ),
            tuple(records),
        )

    async def verify_chain(self) -> bool:
        return (await self.verify_chain_report()).valid

    async def verify_chain_report(
        self,
        *,
        checkpoint: AuditCheckpoint | None = None,
        checkpoint_public_key: str | None = None,
    ) -> AuditVerificationReport:
        def verify():
            with self._connect() as db:
                db.execute("BEGIN")
                rows = db.execute(
                    "SELECT seq,payload,previous_hash,event_hash FROM audit_events ORDER BY seq"
                ).fetchall()
                report, _ = self._verify_rows(
                    rows,
                    checkpoint=checkpoint,
                    checkpoint_public_key=checkpoint_public_key,
                    collect_records=False,
                )
                return report

        return await self._run(verify)

    async def export_audit_log(
        self,
        *,
        checkpoint: AuditCheckpoint | None = None,
        checkpoint_public_key: str | None = None,
    ) -> AuditExport:
        def export():
            with self._connect() as db:
                db.execute("BEGIN")
                rows = db.execute(
                    "SELECT seq,payload,previous_hash,event_hash FROM audit_events ORDER BY seq"
                ).fetchall()
                report, records = self._verify_rows(
                    rows,
                    checkpoint=checkpoint,
                    checkpoint_public_key=checkpoint_public_key,
                    collect_records=True,
                )
                return AuditExport(
                    event_count=report.events_checked,
                    last_sequence=report.last_sequence,
                    head_hash=report.head_hash,
                    verification=report,
                    records=records,
                )

        return await self._run(export)

    async def close(self) -> None:
        if self._anchor is not None:
            await asyncio.to_thread(self._anchor.close)
