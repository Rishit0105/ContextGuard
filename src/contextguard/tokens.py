"""Cryptographically bound approval tokens with single-use enforcement.

v0.2.2 separates token inspection from token consumption (H-04):
- `inspect(raw_token)`: Verifies HMAC signature and expiration, returns the signed payload WITHOUT consuming the token.
- `redeem(raw_token)`: Atomically consumes the token after verification.
"""
from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any

from .models import ActionRequest, DataClass, TaskContext, thaw

_TOKEN_PREFIX = "dgc."


@dataclass(frozen=True, slots=True)
class TokenPayload:
    """Signed data bound to an approval."""

    token_id: str
    user_id: str
    issued_at: float
    expires_at: float
    action: ActionRequest
    task_context_snapshot: dict[str, Any]

    def canonical(self) -> str:
        """Deterministic JSON used as the HMAC message."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "user_id": self.user_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "action": asdict(self.action, dict_factory=_normalize_dict),
            "task_context_snapshot": self.task_context_snapshot,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TokenPayload:
        action_data = dict(data["action"])
        action_data["data_classes"] = frozenset(
            DataClass(v) for v in action_data.get("data_classes", [])
        )
        action_data["recipients"] = frozenset(action_data.get("recipients", []))
        action_data["provenance_ids"] = frozenset(action_data.get("provenance_ids", []))
        return cls(
            token_id=data["token_id"],
            user_id=data["user_id"],
            issued_at=float(data["issued_at"]),
            expires_at=float(data["expires_at"]),
            action=ActionRequest(**action_data),
            task_context_snapshot=dict(data["task_context_snapshot"]),
        )


def _normalize_dict(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if isinstance(value, (frozenset, set)):
            out[key] = sorted(v.value if isinstance(v, DataClass) else str(v) for v in value)
        elif isinstance(value, DataClass):
            out[key] = value.value
        else:
            out[key] = thaw(value)
    return out


class TokenError(ValueError):
    """Base error for token failures."""


class InvalidToken(TokenError):
    """Token is malformed, has a bad signature, or is unknown."""


class ExpiredToken(TokenError):
    """Token is past its expiration timestamp."""


class TokenReplay(TokenError):
    """Token was already consumed (or revoked)."""


@dataclass(frozen=True, slots=True)
class ApprovalToken:
    """Minted approval token handed to human."""

    token_id: str
    signature: str
    payload: TokenPayload

    @property
    def raw_token(self) -> str:
        return f"{_TOKEN_PREFIX}{self.token_id}.{self.signature}"


class TokenStore:
    """SQLite-backed single-use token store."""

    def __init__(self, path: str | Path = ":memory:", secret_key: bytes | None = None) -> None:
        self._path = str(path)
        self._secret_key = secret_key or secrets.token_bytes(32)
        self._shared_conn: sqlite3.Connection | None = None
        if self._path == ":memory:":
            self._shared_conn = sqlite3.connect(":memory:", check_same_thread=False)
            self._shared_conn.row_factory = sqlite3.Row
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self._shared_conn is not None:
            return self._shared_conn
        conn = sqlite3.connect(self._path)
        conn.row_factory = sqlite3.Row
        return conn

    def _close_if_needed(self, conn: sqlite3.Connection) -> None:
        if conn is not self._shared_conn:
            conn.close()

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS approval_tokens (
                    token_id      TEXT PRIMARY KEY,
                    signature     TEXT NOT NULL,
                    payload_json  TEXT NOT NULL,
                    issued_at     REAL NOT NULL,
                    expires_at    REAL NOT NULL,
                    revoked       INTEGER NOT NULL DEFAULT 0,
                    used          INTEGER NOT NULL DEFAULT 0,
                    used_at       REAL
                )
                """
            )
            conn.commit()
        finally:
            self._close_if_needed(conn)

    def issue(
        self,
        action: ActionRequest,
        context: TaskContext,
        ttl_seconds: int = 3600,
    ) -> ApprovalToken:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")

        now = datetime.now(timezone.utc).timestamp()
        payload = TokenPayload(
            token_id=secrets.token_urlsafe(24),
            user_id=context.user_id,
            issued_at=now,
            expires_at=now + ttl_seconds,
            action=action,
            task_context_snapshot=_snapshot_context(context),
        )
        signature = self._sign(payload)

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO approval_tokens
                    (token_id, signature, payload_json, issued_at, expires_at, revoked, used)
                VALUES (?, ?, ?, ?, ?, 0, 0)
                """,
                (
                    payload.token_id,
                    signature,
                    payload.canonical(),
                    payload.issued_at,
                    payload.expires_at,
                ),
            )
            conn.commit()
        finally:
            self._close_if_needed(conn)

        return ApprovalToken(payload.token_id, signature, payload)

    def inspect(self, raw_token: str) -> TokenPayload:
        """Inspect token validity and payload without consuming it (H-04)."""
        token_id, signature = self._parse(raw_token)
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM approval_tokens WHERE token_id = ?", (token_id,)
            ).fetchone()
            if row is None:
                raise InvalidToken("unknown_token_id")

            expected = hmac.new(self._secret_key, row["payload_json"].encode("utf-8"), sha256).hexdigest()
            if not hmac.compare_digest(expected, signature):
                raise InvalidToken("signature_mismatch")

            payload = TokenPayload.from_dict(json.loads(row["payload_json"]))
            now = datetime.now(timezone.utc).timestamp()
            if payload.expires_at <= now:
                raise ExpiredToken("token_expired")

            if row["used"]:
                raise TokenReplay("token_already_used")
            if row["revoked"]:
                raise TokenReplay("token_revoked")

            return payload
        finally:
            self._close_if_needed(conn)

    def redeem(self, raw_token: str) -> TokenPayload:
        """Validate and atomically consume a token (H-04)."""
        payload = self.inspect(raw_token)
        token_id, _ = self._parse(raw_token)
        now = datetime.now(timezone.utc).timestamp()

        conn = self._connect()
        try:
            cur = conn.execute(
                """
                UPDATE approval_tokens
                SET used = 1, used_at = ?
                WHERE token_id = ?
                  AND used = 0
                  AND revoked = 0
                  AND expires_at > ?
                """,
                (now, token_id, now),
            )
            conn.commit()
            if cur.rowcount != 1:
                state = conn.execute(
                    "SELECT used, revoked FROM approval_tokens WHERE token_id = ?", (token_id,)
                ).fetchone()
                if state and state["revoked"]:
                    raise TokenReplay("token_revoked")
                raise TokenReplay("token_already_used")

            return payload
        finally:
            self._close_if_needed(conn)

    def is_used(self, token_id: str) -> bool:
        conn = self._connect()
        try:
            row = conn.execute("SELECT used FROM approval_tokens WHERE token_id = ?", (token_id,)).fetchone()
            return bool(row and row["used"])
        finally:
            self._close_if_needed(conn)

    def is_revoked(self, token_id: str) -> bool:
        conn = self._connect()
        try:
            row = conn.execute("SELECT revoked FROM approval_tokens WHERE token_id = ?", (token_id,)).fetchone()
            return bool(row and row["revoked"])
        finally:
            self._close_if_needed(conn)

    def revoke(self, token_id: str) -> None:
        conn = self._connect()
        try:
            conn.execute("UPDATE approval_tokens SET revoked = 1 WHERE token_id = ?", (token_id,))
            conn.commit()
        finally:
            self._close_if_needed(conn)

    def _sign(self, payload: TokenPayload) -> str:
        return hmac.new(self._secret_key, payload.canonical().encode("utf-8"), sha256).hexdigest()

    @staticmethod
    def _parse(raw_token: str) -> tuple[str, str]:
        if not raw_token.startswith(_TOKEN_PREFIX):
            raise InvalidToken("malformed_token")
        body = raw_token[len(_TOKEN_PREFIX):]
        token_id, _, signature = body.partition(".")
        if not token_id or not signature:
            raise InvalidToken("malformed_token")
        return token_id, signature


def _snapshot_context(context: TaskContext) -> dict[str, Any]:
    return {
        "task_id": context.task_id,
        "user_id": context.user_id,
        "user_goal": context.user_goal,
        "allowed_tools": sorted(context.allowed_tools),
        "allowed_resources": sorted(context.allowed_resources),
        "approved_recipients": sorted(context.approved_recipients),
        "allow_unrestricted_resources": context.allow_unrestricted_resources,
        "allowed_data_classes": sorted(dc.value for dc in context.allowed_data_classes),
        "require_review_for_external": context.require_review_for_external,
        "metadata": thaw(context.metadata),
    }
