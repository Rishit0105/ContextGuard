"""Production identity, task, and delegation evaluators backed by trusted repositories."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Protocol

from ..core.decision import AuthorizationStatus, EvaluatorResult
from ..core.request import AuthorizationRequest
from .crypto import (
    AgentCredential,
    IssuerRecord,
    decode_b64url,
    verify_credential,
    verify_request_hash,
)
from .delegation import Delegation, verify_delegation


class CredentialRepository(Protocol):
    async def get_credential(self, credential_id: str) -> AgentCredential | None: ...

    async def is_credential_revoked(self, credential_id: str) -> bool: ...


class IssuerRepository(Protocol):
    async def get_issuer(self, issuer_id: str) -> IssuerRecord | None: ...


class DelegationRepository(Protocol):
    async def get_delegation(self, delegation_id: str) -> Delegation | None: ...

    async def is_delegation_revoked(self, delegation_id: str) -> bool: ...


class TaskRepository(Protocol):
    async def get_task_context(self, task_id: str): ...


class PrincipalAuthenticator(Protocol):
    async def verify(self, request: AuthorizationRequest) -> bool: ...


class CredentialIdentityEvaluator:
    name = "agent_identity"
    mandatory = True

    def __init__(
        self,
        credentials: CredentialRepository,
        issuers: IssuerRepository,
        *,
        clock=lambda: datetime.now(UTC),
    ):
        self.credentials = credentials
        self.issuers = issuers
        self.clock = clock

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        credential = await self.credentials.get_credential(request.agent.credential_id)
        issuer = await self.issuers.get_issuer(request.agent.issuer_id)
        reasons: list[str] = []
        if credential is None:
            reasons.append("credential_not_found")
        if (
            issuer is None
            or not issuer.trusted
            or issuer.status != "active"
            or issuer.issuer_id != request.agent.issuer_id
        ):
            reasons.append("issuer_untrusted")
        if credential is not None:
            if (
                credential.credential_id != request.agent.credential_id
                or credential.agent_id != request.agent.agent_id
                or credential.issuer_id != request.agent.issuer_id
            ):
                reasons.append("credential_binding_mismatch")
            if (
                credential.status != "active"
                or await self.credentials.is_credential_revoked(
                    credential.credential_id
                )
            ):
                reasons.append("credential_revoked")
            now = self.clock()
            if not credential.issued_at <= now < credential.expires_at:
                reasons.append("credential_expired_or_not_yet_valid")
            if not request.agent.capabilities.issubset(credential.capabilities):
                reasons.append("agent_claims_exceed_credential")
            if issuer is not None and not verify_credential(
                credential, issuer.public_key
            ):
                reasons.append("credential_signature_invalid")
            if not request.agent_signature or not verify_request_hash(
                request.request_integrity_hash,
                request.agent_signature,
                credential.public_key,
            ):
                reasons.append("agent_request_signature_invalid")
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.DENY if reasons else AuthorizationStatus.ALLOW,
            reason_codes=tuple(reasons),
            evidence={
                "credential_verified": not reasons,
                "issuer_id": request.agent.issuer_id,
            },
        )


class PrincipalAuthenticationEvaluator:
    name = "principal_authentication"
    mandatory = True

    def __init__(self, authenticator: PrincipalAuthenticator):
        self.authenticator = authenticator

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        authenticated = await self.authenticator.verify(request)
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW
            if authenticated
            else AuthorizationStatus.DENY,
            reason_codes=() if authenticated else ("principal_authentication_failed",),
            evidence={"trusted_authenticator_verified": authenticated},
        )


class RequestIntegrityEvaluator:
    name = "request_integrity"
    mandatory = True

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        valid = request.integrity_valid() and request.action.fingerprint_valid()
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW if valid else AuthorizationStatus.DENY,
            reason_codes=() if valid else ("request_integrity_invalid",),
            evidence={"request_and_action_fingerprints_valid": valid},
        )


class TaskScopeEvaluator:
    name = "task_scope"
    mandatory = True

    def __init__(
        self,
        issuers: IssuerRepository,
        tasks: TaskRepository | None = None,
        *,
        clock=lambda: datetime.now(UTC),
    ):
        self.issuers = issuers
        self.tasks = tasks
        self.clock = clock

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        task = request.task
        issuer = await self.issuers.get_issuer(task.issuer_id)
        stored_task = (
            await self.tasks.get_task_context(task.task_id)
            if self.tasks is not None
            else task
        )
        valid = bool(
            stored_task == task
            and issuer
            and issuer.issuer_id == task.issuer_id
            and issuer.trusted
            and issuer.status == "active"
            and task.signature
            and task.issued_at <= request.requested_at < task.expires_at
            and task.issued_at <= self.clock() < task.expires_at
        )
        if valid and issuer:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )

            try:
                sig = decode_b64url(task.signature)
                pub = decode_b64url(issuer.public_key)
                Ed25519PublicKey.from_public_bytes(pub).verify(
                    sig, task.signing_payload()
                )
            except (InvalidSignature, ValueError):
                valid = False
        scope_ok = request.action.action_type in task.authorized_scope and (
            request.action.resource in task.authorized_scope
            or "*" in task.authorized_scope
        )
        valid = valid and scope_ok
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW if valid else AuthorizationStatus.DENY,
            reason_codes=() if valid else ("task_signature_expiry_or_scope_invalid",),
            evidence={"task_issuer": task.issuer_id, "scope_match": scope_ok},
        )


class DelegationEvaluator:
    name = "delegation"
    mandatory = True

    def __init__(
        self,
        delegations: DelegationRepository,
        issuers: IssuerRepository,
        *,
        clock=lambda: datetime.now(UTC),
    ):
        self.delegations = delegations
        self.issuers = issuers
        self.clock = clock

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        value = request.delegation
        if value is None:
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.ALLOW,
                evidence={"delegation_present": False},
            )
        reasons: list[str] = []
        now = self.clock()
        visited: set[str] = set()
        current: Delegation | None = value
        child: Delegation | None = None
        depth = 0
        while current is not None:
            depth += 1
            if depth > 16 or current.delegation_id in visited:
                reasons.append("delegation_cycle_or_depth_exceeded")
                break
            visited.add(current.delegation_id)
            if current is value:
                stored = await self.delegations.get_delegation(current.delegation_id)
                if (
                    stored is None
                    or stored != current
                    or stored.delegation_id != current.delegation_id
                ):
                    reasons.append("delegation_not_registered_or_substituted")
            issuer = await self.issuers.get_issuer(current.issuer_id)
            if (
                issuer is None
                or issuer.issuer_id != current.issuer_id
                or not issuer.trusted
                or issuer.status != "active"
                or not verify_delegation(current, issuer.public_key)
            ):
                reasons.append("delegation_issuer_or_signature_invalid")
            if current.revoked or await self.delegations.is_delegation_revoked(
                current.delegation_id
            ):
                reasons.append("delegation_revoked")
            if not current.issued_at <= now < current.expires_at:
                reasons.append("delegation_expired_or_not_yet_valid")
            if child is not None:
                if child.delegator_id != current.delegatee_id:
                    reasons.append("delegation_parent_binding_invalid")
                if (
                    not child.capabilities.issubset(current.capabilities)
                    or not child.resource_scope.issubset(current.resource_scope)
                    or not child.task_scope.issubset(current.task_scope)
                ):
                    reasons.append("delegation_scope_expansion")
            if current.parent_delegation_id is None:
                if current.delegator_id != request.principal.principal_id:
                    reasons.append("delegation_root_not_principal")
                break
            parent = await self.delegations.get_delegation(current.parent_delegation_id)
            if parent is None or parent.delegation_id != current.parent_delegation_id:
                reasons.append("delegation_parent_missing")
                break
            child, current = current, parent
        if value.delegatee_id != request.agent.agent_id:
            reasons.append("delegation_delegatee_mismatch")
        if (
            request.action.action_type not in value.capabilities
            or request.action.resource not in value.resource_scope
            or request.task.task_type not in value.task_scope
        ):
            reasons.append("delegation_scope_denied")
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.DENY if reasons else AuthorizationStatus.ALLOW,
            reason_codes=tuple(dict.fromkeys(reasons)),
            evidence={"chain_depth": depth},
        )
