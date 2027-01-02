"""High-level ContextGuard SDK composition root."""

from __future__ import annotations

from .approval import ApprovalService
from .authorization.evaluators import Evaluator
from .config import ContextGuardConfig
from .core.context import TaskContext
from .core.decision import AuthorizationDecision
from .core.engine import AuthorizationEngine
from .core.request import AuthorizationRequest
from .enforcement.gateway import Guard
from .identity.crypto import AgentCredential, IssuerRecord
from .identity.delegation import Delegation
from .identity.evaluators import (
    CredentialIdentityEvaluator,
    DelegationEvaluator,
    PrincipalAuthenticationEvaluator,
    PrincipalAuthenticator,
    RequestIntegrityEvaluator,
    TaskScopeEvaluator,
)
from .identity.models import AgentIdentity
from .policy import Policy, PolicyEngine, PolicyEvaluator
from .policy.evaluator import (
    ApprovalRequirementEvaluator,
    ObligationResolutionEvaluator,
)
from .provenance.evaluator import InformationFlowEvaluator, ProvenanceEvaluator
from .provenance.service import ProvenanceService
from .storage.sqlite import SQLiteRepository


class _RejectAllPrincipalAuthenticator:
    async def verify(self, request: AuthorizationRequest) -> bool:
        return False


class ContextGuard:
    """Production SDK. Empty trust stores and missing authenticators deny by default."""

    def __init__(
        self,
        config: ContextGuardConfig,
        repository: SQLiteRepository,
        engine: AuthorizationEngine,
        guard: Guard,
        policy_engine: PolicyEngine,
        provenance_service: ProvenanceService,
        approval_service: ApprovalService,
    ):
        self.config = config
        self.repository = repository
        self.engine = engine
        self.guard = guard
        self.policy_engine = policy_engine
        self.provenance_service = provenance_service
        self.approval_service = approval_service

    @classmethod
    async def create(
        cls,
        config: ContextGuardConfig,
        *,
        principal_authenticator: PrincipalAuthenticator | None = None,
        evaluators: tuple[Evaluator, ...] | None = None,
        repository: SQLiteRepository | None = None,
        trusted_declassifiers: frozenset[str] = frozenset(),
    ) -> ContextGuard:
        store = repository or SQLiteRepository(config.storage.path)
        await store.initialize()
        policy_engine = PolicyEngine(await store.list_policies())
        provenance_service = ProvenanceService(
            store, store, trusted_declassifiers=trusted_declassifiers
        )
        approval_service = ApprovalService(
            store, store, policy_snapshot_provider=lambda: policy_engine.snapshot_id
        )
        if evaluators is None:
            auth = principal_authenticator or _RejectAllPrincipalAuthenticator()
            evaluators = (
                RequestIntegrityEvaluator(),
                PrincipalAuthenticationEvaluator(auth),
                CredentialIdentityEvaluator(store, store),
                DelegationEvaluator(store, store),
                TaskScopeEvaluator(store, store),
                ProvenanceEvaluator(
                    provenance_service,
                    require_sources=config.provenance.require_trusted_sources,
                ),
                InformationFlowEvaluator(
                    provenance_service,
                    protected_destinations=config.information_flow.protected_destinations,
                ),
                PolicyEvaluator(
                    policy_engine,
                    provenance_service=provenance_service,
                    approval_service=approval_service,
                    policy_repository=store,
                ),
                ApprovalRequirementEvaluator(
                    policy_engine,
                    approval_service,
                    provenance_service=provenance_service,
                ),
                ObligationResolutionEvaluator(
                    policy_engine,
                    supported=frozenset({"audit"})
                    if config.audit.enabled
                    else frozenset(),
                    provenance_service=provenance_service,
                ),
            )
        required = frozenset(
            {
                "request_integrity",
                "principal_authentication",
                "agent_identity",
                "delegation",
                "task_scope",
                "provenance",
                "information_flow",
                "policy",
                "approval",
                "obligation_resolution",
            }
        )
        engine = AuthorizationEngine(evaluators, required_evaluators=required)
        guard = Guard(
            engine,
            audit_repository=store if config.audit.enabled else None,
            approval_service=approval_service,
            consistency_repository=store,
        )
        return cls(
            config,
            store,
            engine,
            guard,
            policy_engine,
            provenance_service,
            approval_service,
        )

    async def authorize(self, request: AuthorizationRequest) -> AuthorizationDecision:
        return await self.guard.authorize(request)

    async def execute(self, *, request: AuthorizationRequest, executor):
        return await self.guard.execute(request=request, executor=executor)

    async def register_issuer(self, issuer: IssuerRecord) -> None:
        async with self.guard.execution_lock:
            await self.repository.put_issuer(issuer)

    async def register_agent(
        self, agent: AgentIdentity, credential: AgentCredential
    ) -> None:
        if (
            agent.agent_id != credential.agent_id
            or agent.credential_id != credential.credential_id
            or agent.issuer_id != credential.issuer_id
        ):
            raise ValueError("agent_credential_binding_mismatch")
        async with self.guard.execution_lock:
            await self.repository.put_agent(agent)
            await self.repository.put_credential(credential)

    async def revoke_credential(self, credential_id: str) -> None:
        async with self.guard.execution_lock:
            await self.repository.revoke_credential(credential_id)

    async def register_delegation(self, delegation: Delegation) -> None:
        async with self.guard.execution_lock:
            await self.repository.put_delegation(delegation)

    async def revoke_delegation(self, delegation_id: str) -> None:
        async with self.guard.execution_lock:
            await self.repository.revoke_delegation(delegation_id)

    async def register_task_context(self, task: TaskContext) -> None:
        async with self.guard.execution_lock:
            await self.repository.put_task_context(task)

    async def register_policy(self, policy: Policy, *, activate: bool = True) -> None:
        async with self.guard.execution_lock, self.guard.authorization_lock:
            await self.repository.put_policy(policy, activate=activate)
            self.policy_engine.replace_policies(await self.repository.list_policies())

    async def register_provenance(self, record) -> None:
        async with self.guard.execution_lock:
            await self.repository.put_provenance(record)

    async def close(self) -> None:
        await self.repository.close()


def sign_task(task: TaskContext, issuer_key) -> TaskContext:
    import base64

    signature = (
        base64.urlsafe_b64encode(issuer_key.sign(task.signing_payload()))
        .decode("ascii")
        .rstrip("=")
    )
    return task.model_copy(update={"signature": signature})
