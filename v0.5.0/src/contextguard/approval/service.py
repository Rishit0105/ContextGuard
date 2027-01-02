"""Signed, request-bound approvals with persistent atomic replay prevention."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..core.request import AuthorizationRequest
from ..identity.crypto import IssuerRecord, decode_b64url
from .models import Approval, ApprovalState


class ApprovalService:
    def __init__(
        self,
        repository,
        issuers,
        *,
        clock=lambda: datetime.now(UTC),
        policy_snapshot_provider=None,
    ):
        self.repository = repository
        self.issuers = issuers
        self.clock = clock
        self.policy_snapshot_provider = policy_snapshot_provider

    async def issue(
        self,
        request: AuthorizationRequest,
        *,
        policy_version: str,
        issuer_id: str,
        issuer_key: Ed25519PrivateKey,
        expires_at: datetime,
        approval_id: str | None = None,
        policy_snapshot_id: str | None = None,
    ) -> Approval:
        value = Approval(
            approval_id=approval_id or str(uuid4()),
            request_id=request.request_id,
            agent_id=request.agent.agent_id,
            task_id=request.task.task_id,
            action_fingerprint=request.action.action_fingerprint,
            destination=request.action.destination,
            resource_scope=request.action.resource,
            policy_version=policy_version,
            policy_snapshot_id=(
                policy_snapshot_id
                if policy_snapshot_id is not None
                else self.policy_snapshot_provider()
                if self.policy_snapshot_provider is not None
                else None
            ),
            issuer_id=issuer_id,
            issued_at=self.clock(),
            expires_at=expires_at,
            token_id=str(uuid4()),
        )
        signature = (
            base64.urlsafe_b64encode(issuer_key.sign(value.signing_payload()))
            .decode("ascii")
            .rstrip("=")
        )
        signed = value.model_copy(update={"signature": signature})
        await self.repository.put_approval(signed)
        return signed

    async def verify_for_request(
        self,
        request: AuthorizationRequest,
        approval_id: str,
        *,
        policy_version: str | None = None,
        policy_snapshot_id: str | None = None,
    ) -> bool:
        if policy_snapshot_id is None and self.policy_snapshot_provider is not None:
            policy_snapshot_id = self.policy_snapshot_provider()
        approval = await self.repository.get_approval(approval_id)
        if (
            approval is None
            or approval.approval_id != approval_id
            or await self.repository.is_approval_revoked(approval_id)
        ):
            return False
        if await self.repository.is_approval_consumed(approval_id):
            await self.repository.mark_approval_replayed(approval_id)
            return False
        issuer: IssuerRecord | None = await self.issuers.get_issuer(approval.issuer_id)
        now = self.clock()
        if (
            issuer is None
            or issuer.issuer_id != approval.issuer_id
            or not issuer.trusted
            or issuer.status != "active"
            or not approval.issued_at <= now < approval.expires_at
        ):
            return False
        bound = (
            approval.request_id == request.request_id
            and approval.agent_id == request.agent.agent_id
            and approval.task_id == request.task.task_id
            and approval.action_fingerprint == request.action.action_fingerprint
            and approval.destination == request.action.destination
            and approval.resource_scope == request.action.resource
            and (policy_version is None or approval.policy_version == policy_version)
            and (
                policy_snapshot_id is None
                or approval.policy_snapshot_id == policy_snapshot_id
            )
        )
        if not bound:
            return False
        try:
            signature = decode_b64url(approval.signature)
            public = decode_b64url(issuer.public_key)
            Ed25519PublicKey.from_public_bytes(public).verify(
                signature, approval.signing_payload()
            )
            return True
        except (InvalidSignature, ValueError):
            return False

    async def consume_for_request(
        self,
        request: AuthorizationRequest,
        approval_id: str,
        *,
        policy_version: str | None = None,
    ) -> bool:
        if await self.repository.is_approval_consumed(approval_id):
            await self.repository.mark_approval_replayed(approval_id)
            return False
        if not await self.verify_for_request(
            request, approval_id, policy_version=policy_version
        ):
            if await self.repository.is_approval_consumed(approval_id):
                await self.repository.mark_approval_replayed(approval_id)
            return False
        return await self.repository.consume_once(approval_id, self.clock())

    async def state(
        self, approval_id: str | None, request: AuthorizationRequest | None = None
    ) -> ApprovalState:
        if approval_id is None:
            return ApprovalState.REQUIRED
        approval = await self.repository.get_approval(approval_id)
        if approval is None:
            return ApprovalState.INVALID
        if await self.repository.is_approval_revoked(approval_id):
            return ApprovalState.REVOKED
        if await self.repository.is_approval_replayed(approval_id):
            return ApprovalState.REPLAYED
        if await self.repository.is_approval_consumed(approval_id):
            return ApprovalState.CONSUMED
        now = self.clock()
        if now >= approval.expires_at:
            return ApprovalState.EXPIRED
        if request is None:
            return ApprovalState.ISSUED
        if await self.verify_for_request(request, approval_id):
            return ApprovalState.VALID
        return ApprovalState.INVALID

    async def revoke(self, approval_id: str) -> None:
        await self.repository.revoke_approval(approval_id)
