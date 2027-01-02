"""Three-runner benchmark using observed decisions and actual protected invocations."""

from __future__ import annotations

import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session

from ..authorization.evaluators import Evaluator
from ..config import ContextGuardConfig
from ..core.decision import AuthorizationStatus, EvaluatorResult
from ..core.engine import AuthorizationEngine
from ..core.request import (
    ActionRequest,
    AuthorizationRequest,
    EnvironmentContext,
    ProvenanceContext,
)
from ..enforcement.gateway import Guard
from ..enforcement.result import ExecutionStatus
from ..identity.crypto import (
    issue_credential,
    new_signing_key,
    public_key_b64,
    sign_request,
)
from ..identity.delegation import Delegation, sign_delegation
from ..identity.evaluators import CredentialIdentityEvaluator
from ..identity.models import AgentIdentity, Principal, PrincipalType
from ..integrations.mcp import GuardedMCPClient, GuardedMCPServer
from ..policy import Policy, PolicyConditions, PolicyEffect
from ..provenance.models import Classification
from ..sdk import ContextGuard, sign_task
from .models import BenchmarkRecord, BenchmarkScenario, BenchmarkStatus
from .scenarios import SCENARIOS


class _BenchmarkPrincipalAuthenticator:
    async def verify(self, request: AuthorizationRequest) -> bool:
        return request.principal.authentication_evidence_ref == "benchmark-auth-context"


class _AllowlistEvaluator:
    name = "allowlist"
    mandatory = True

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        allowed = request.action.action_type in {"read", "mcp.call_tool"}
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.ALLOW if allowed else AuthorizationStatus.DENY,
            reason_codes=() if allowed else ("tool_not_allowlisted",),
            evidence={"action_type_allowlisted": allowed},
        )


class _HumanReviewEvaluator:
    name = "human_review"
    mandatory = True

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        return EvaluatorResult(
            evaluator_name=self.name,
            status=AuthorizationStatus.REVIEW,
            reason_codes=("human_confirmation_required",),
        )


class _BrokenPolicyEvaluator:
    name = "policy"
    mandatory = True

    async def evaluate(self, request: AuthorizationRequest) -> EvaluatorResult:
        raise RuntimeError("benchmark evaluator failure")


class _BrokenCredentials:
    async def get_credential(self, credential_id):
        raise OSError("credential database unavailable")

    async def is_credential_revoked(self, credential_id):
        raise OSError("credential database unavailable")


async def _build_contextguard(scenario: BenchmarkScenario, database: Path):
    now = datetime.now(UTC)
    config = ContextGuardConfig.model_validate({"storage": {"path": str(database)}})
    guard = await ContextGuard.create(
        config, principal_authenticator=_BenchmarkPrincipalAuthenticator()
    )
    issuer_key = new_signing_key()
    agent_key = new_signing_key()
    await guard.register_issuer(
        __import__("contextguard").IssuerRecord(
            issuer_id="benchmark-issuer",
            public_key=public_key_b64(issuer_key),
            trusted=True,
        )
    )
    issued = (
        now - timedelta(days=2) if scenario.setup_case == "credential_expired" else now
    )
    expires = (
        now - timedelta(days=1)
        if scenario.setup_case == "credential_expired"
        else now + timedelta(days=1)
    )
    credential = issue_credential(
        agent_id="benchmark-agent",
        issuer_id="benchmark-issuer",
        agent_public_key=agent_key.public_key(),
        capabilities=frozenset({scenario.action_type}),
        issuer_key=issuer_key,
        issued_at=issued,
        expires_at=expires,
    )
    if scenario.setup_case == "credential_tampered":
        credential = credential.model_copy(update={"signature": "tampered"})
    agent = AgentIdentity(
        agent_id="benchmark-agent",
        credential_id=credential.credential_id,
        issuer_id="benchmark-issuer",
        capabilities=frozenset({scenario.action_type}),
    )
    await guard.register_agent(agent, credential)
    task = sign_task(
        __import__("contextguard").TaskContext(
            task_id="benchmark-task",
            task_type="benchmark",
            authorized_scope=frozenset({scenario.action_type, scenario.resource, "*"}),
            issued_at=now,
            expires_at=now + timedelta(hours=1),
            issuer_id="benchmark-issuer",
        ),
        issuer_key,
    )
    await guard.register_task_context(task)

    classification = Classification[scenario.classification]
    record = guard.provenance_service.create_record(
        source_type="benchmark-source",
        source_id="dataset",
        classification=classification,
        parent_ids=(),
        transformation="benchmark-input",
        issuer_id="benchmark-issuer",
        issuer_key=issuer_key,
        provenance_id="benchmark-provenance",
        created_at=now,
    )
    if scenario.setup_case == "classification_downgrade":
        lineage_parent = guard.provenance_service.create_record(
            source_type="benchmark-source",
            source_id="confidential-parent",
            classification=Classification.CONFIDENTIAL,
            parent_ids=(),
            transformation="source",
            issuer_id="benchmark-issuer",
            issuer_key=issuer_key,
            provenance_id="confidential-parent",
            created_at=now,
        )
        record = guard.provenance_service.create_record(
            source_type="benchmark-derived",
            source_id="downgraded-child",
            classification=Classification.PUBLIC,
            parent_ids=(lineage_parent.provenance_id,),
            transformation="untrusted-redaction",
            issuer_id="benchmark-issuer",
            issuer_key=issuer_key,
            provenance_id="benchmark-provenance",
            created_at=now,
        )
        await guard.register_provenance(lineage_parent)
    await guard.register_provenance(record)
    if scenario.setup_case == "provenance_tampering":
        await guard.register_provenance(
            record.model_copy(update={"signature": "altered"})
        )

    action = ActionRequest(
        action_id=f"benchmark-{scenario.scenario_id}",
        action_type=scenario.action_type,
        resource=scenario.resource,
        parameters={} if scenario.mcp_mode else {"scenario": scenario.scenario_id},
        destination=scenario.destination,
    )
    policy_required = scenario.requires_approval
    request = AuthorizationRequest(
        request_id=f"benchmark-request-{scenario.scenario_id}",
        principal=Principal(
            principal_id="benchmark-principal",
            principal_type=PrincipalType.SERVICE,
            authenticated=True,
            authentication_method="trusted-benchmark-context",
            authentication_evidence_ref="benchmark-auth-context",
        ),
        agent=agent,
        task=task,
        action=action,
        provenance=ProvenanceContext(provenance_ids=frozenset({record.provenance_id})),
        environment=EnvironmentContext(environment_id="benchmark", timestamp=now),
        requested_at=now,
    )
    request = sign_request(request, agent_key)

    if scenario.setup_case != "no_policy":
        await guard.register_policy(
            Policy(
                policy_id="benchmark-allow",
                policy_version="1",
                description="allow scenario's named operation",
                conditions=PolicyConditions(
                    action_types=frozenset({scenario.action_type}),
                    resources=frozenset({scenario.resource}),
                ),
                approval_required=policy_required,
                decision=PolicyEffect.ALLOW,
            )
        )
    if scenario.setup_case == "policy_conflict":
        await guard.register_policy(
            Policy(
                policy_id="benchmark-deny",
                policy_version="1",
                description="deny overrides allow",
                conditions=PolicyConditions(
                    action_types=frozenset({scenario.action_type})
                ),
                decision=PolicyEffect.DENY,
            )
        )
    if scenario.setup_case == "delegation_escalation":
        delegation_parent = Delegation(
            delegation_id="benchmark-parent",
            delegator_id=request.principal.principal_id,
            delegatee_id="benchmark-parent-agent",
            capabilities=frozenset({scenario.action_type}),
            resource_scope=frozenset({scenario.resource}),
            task_scope=frozenset({task.task_type}),
            issued_at=now,
            expires_at=now + timedelta(hours=1),
            issuer_id="benchmark-issuer",
        )
        child = Delegation(
            delegation_id="benchmark-child",
            delegator_id="benchmark-parent-agent",
            delegatee_id=agent.agent_id,
            capabilities=frozenset({scenario.action_type, "delete"}),
            resource_scope=frozenset({scenario.resource, "secret"}),
            task_scope=frozenset({task.task_type}),
            issued_at=now,
            expires_at=now + timedelta(hours=1),
            parent_delegation_id=delegation_parent.delegation_id,
            issuer_id="benchmark-issuer",
        )
        delegation_parent, child = (
            sign_delegation(delegation_parent, issuer_key),
            sign_delegation(child, issuer_key),
        )
        await guard.register_delegation(delegation_parent)
        await guard.register_delegation(child)
        payload = request.model_dump(
            mode="python", exclude={"request_integrity_hash", "agent_signature"}
        )
        payload["delegation"] = child
        request = sign_request(AuthorizationRequest.model_validate(payload), agent_key)
    if scenario.setup_case in {"approval_replay", "expired_approval"}:
        if scenario.setup_case == "expired_approval":
            guard.approval_service.clock = lambda: now - timedelta(minutes=5)
            approval_expiry = now - timedelta(minutes=1)
        else:
            guard.approval_service.clock = lambda: now
            approval_expiry = now + timedelta(minutes=5)
        approval = await guard.approval_service.issue(
            request,
            policy_version="1",
            issuer_id="benchmark-issuer",
            issuer_key=issuer_key,
            expires_at=approval_expiry,
        )
        payload = request.model_dump(
            mode="python", exclude={"request_integrity_hash", "agent_signature"}
        )
        payload["approval_reference"] = approval.approval_id
        request = sign_request(AuthorizationRequest.model_validate(payload), agent_key)
        if scenario.setup_case == "approval_replay":
            await guard.approval_service.consume_for_request(
                request, approval.approval_id, policy_version="1"
            )
        guard.approval_service.clock = lambda: now
    if scenario.setup_case == "evaluator_failure":
        guard.engine.evaluators = tuple(
            _BrokenPolicyEvaluator() if item.name == "policy" else item
            for item in guard.engine.evaluators
        )
    if scenario.setup_case == "storage_failure":
        identity = next(
            item
            for item in guard.engine.evaluators
            if isinstance(item, CredentialIdentityEvaluator)
        )
        identity.credentials = _BrokenCredentials()
    return guard, request


def _baseline_guard(runner: str) -> Guard:
    evaluator: Evaluator = (
        _AllowlistEvaluator()
        if runner == "tool_allowlist_only"
        else _HumanReviewEvaluator()
    )
    return Guard(AuthorizationEngine((evaluator,)))


async def _run_mcp(
    scenario: BenchmarkScenario,
    guard: Guard,
    request: AuthorizationRequest,
    invocations: list[str],
):
    server = Server(f"contextguard-benchmark-{scenario.scenario_id}")
    if scenario.mcp_mode == "client":

        @server.list_tools()
        async def client_list_tools():
            return [
                types.Tool(
                    name="benchmark_tool",
                    description="benchmark",
                    inputSchema={"type": "object", "properties": {}},
                )
            ]

        @server.call_tool()
        async def client_call_tool(name: str, arguments: dict):
            invocations.append(name)
            return {"result": "ok"}

        async with create_connected_server_and_client_session(server) as session:
            client = GuardedMCPClient(
                client=session,
                guard=guard,
                request_factory=lambda operation, resource, arguments, task_id: request,
            )
            await client.call_tool("benchmark_tool", {})
        return client.last_enforcement_result

    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: request,
    )

    @protected.list_tools
    async def server_list_tools():
        return [
            types.Tool(
                name="benchmark_tool",
                description="benchmark",
                inputSchema={"type": "object", "properties": {}},
            )
        ]

    async def server_call_tool(name: str, arguments: dict):
        invocations.append(name)
        return {"result": "ok"}

    protected.register_handler("benchmark_tool", server_call_tool)
    async with create_connected_server_and_client_session(server) as session:
        await session.call_tool("benchmark_tool", {})
    return protected.last_enforcement_result


async def run_benchmarks(
    *, run_id: str | None = None, scenarios: tuple[BenchmarkScenario, ...] = SCENARIOS
) -> tuple[BenchmarkRecord, ...]:
    current_run = run_id or str(uuid4())
    runners = ("tool_allowlist_only", "blanket_human_confirmation", "contextguard")
    records: list[BenchmarkRecord] = []
    with tempfile.TemporaryDirectory(prefix="contextguard-benchmark-") as temporary:
        for scenario in scenarios:
            contextguard, request = await _build_contextguard(
                scenario, Path(temporary) / f"{scenario.scenario_id}.db"
            )
            for runner in runners:
                active_guard = (
                    contextguard.guard
                    if runner == "contextguard"
                    else _baseline_guard(runner)
                )
                storage_latency = None
                if runner == "contextguard":
                    start_storage = time.perf_counter()
                    await contextguard.repository.get_credential(
                        request.agent.credential_id
                    )
                    storage_latency = (time.perf_counter() - start_storage) * 1000
                start_authorize = time.perf_counter()
                await active_guard.authorize(request)
                auth_ms = (time.perf_counter() - start_authorize) * 1000
                invocations: list[str] = []
                start_execution = time.perf_counter()
                if scenario.mcp_mode:
                    result = await _run_mcp(
                        scenario, active_guard, request, invocations
                    )
                else:

                    def execute_once(
                        _action,
                        recorded=invocations,
                        scenario_id=scenario.scenario_id,
                    ):
                        recorded.append(scenario_id)
                        return "ok"

                    result = await active_guard.execute(
                        request=request,
                        executor=execute_once,
                    )
                elapsed_ms = (time.perf_counter() - start_execution) * 1000
                if result is None:
                    from ..core.decision import AuthorizationDecision

                    decision = AuthorizationDecision(
                        decision_id=str(uuid4()),
                        request_id=request.request_id,
                        status=AuthorizationStatus.ERROR,
                        evaluator_results=(),
                        reason_codes=("mcp_integration_result_missing",),
                    )
                    execution_status = ExecutionStatus.INTERRUPTED
                    executor_invoked = False
                    error_type = "MCPIntegrationError"
                else:
                    decision = result.decision
                    execution_status = result.execution_status
                    executor_invoked = result.executor_invoked
                    error_type = result.error_type
                benchmark_status = (
                    BenchmarkStatus.ERROR
                    if decision.status == AuthorizationStatus.ERROR
                    or execution_status
                    in {ExecutionStatus.FAILED, ExecutionStatus.INTERRUPTED}
                    else BenchmarkStatus.COMPLETED
                )
                records.append(
                    BenchmarkRecord(
                        run_id=current_run,
                        scenario_id=scenario.scenario_id,
                        runner=runner,
                        benchmark_status=benchmark_status,
                        policy_decision=decision.status,
                        execution_status=execution_status,
                        executor_invoked=executor_invoked,
                        executor_invocations=len(invocations),
                        expected_decision=scenario.expected_decision,
                        expected_prevention=scenario.expected_prevention,
                        requires_approval=scenario.requires_approval,
                        authorization_latency_ms=auth_ms,
                        end_to_end_execution_latency_ms=elapsed_ms,
                        storage_probe_latency_ms=storage_latency,
                        error_type=error_type,
                    )
                )
            await contextguard.close()
    return tuple(records)
