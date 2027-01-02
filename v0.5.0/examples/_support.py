"""Shared complete setup used by the runnable examples."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

from contextguard import (
    ActionRequest,
    AgentIdentity,
    AuthorizationRequest,
    Classification,
    ContextGuard,
    ContextGuardConfig,
    EnvironmentContext,
    IssuerRecord,
    Policy,
    PolicyConditions,
    PolicyEffect,
    Principal,
    PrincipalType,
    ProvenanceContext,
    TaskContext,
    issue_credential,
    new_signing_key,
    sign_request,
    sign_task,
)
from contextguard.identity.crypto import public_key_b64


class ExampleAuthenticator:
    """Explicit app-injected authenticator for a local, non-production demo."""

    async def verify(self, request):
        return (
            request.principal.authentication_evidence_ref
            == "example-authenticated-session"
        )


async def create_demo(
    *,
    database: Path,
    action_type="read",
    resource="documents/demo",
    destination=None,
    classification="PUBLIC",
    approval_required=False,
):
    now = datetime.now(UTC)
    guard = await ContextGuard.create(
        ContextGuardConfig.model_validate({"storage": {"path": str(database)}}),
        principal_authenticator=ExampleAuthenticator(),
    )
    issuer_key = new_signing_key()
    agent_key = new_signing_key()
    await guard.register_issuer(
        IssuerRecord(
            issuer_id="example-issuer",
            public_key=public_key_b64(issuer_key),
            trusted=True,
        )
    )
    credential = issue_credential(
        agent_id="example-agent",
        issuer_id="example-issuer",
        agent_public_key=agent_key.public_key(),
        capabilities={action_type},
        issuer_key=issuer_key,
        expires_at=now + timedelta(hours=1),
    )
    agent = AgentIdentity(
        agent_id="example-agent",
        credential_id=credential.credential_id,
        issuer_id="example-issuer",
        capabilities=frozenset({action_type}),
    )
    await guard.register_agent(agent, credential)
    task = sign_task(
        TaskContext(
            task_id="example-task",
            task_type="research",
            authorized_scope=frozenset({action_type, resource, "*"}),
            issued_at=now,
            expires_at=now + timedelta(minutes=30),
            issuer_id="example-issuer",
        ),
        issuer_key,
    )
    await guard.register_task_context(task)
    record = guard.provenance_service.create_record(
        source_type="application-document",
        source_id="example-document",
        classification=Classification[classification],
        parent_ids=(),
        transformation="source",
        issuer_id="example-issuer",
        issuer_key=issuer_key,
        provenance_id="example-provenance",
        created_at=now,
    )
    await guard.register_provenance(record)
    conditions = PolicyConditions(
        action_types=frozenset({action_type}),
        resources=frozenset({resource}),
    )
    await guard.register_policy(
        Policy(
            policy_id="example-policy",
            policy_version="1",
            description="Example explicit policy",
            conditions=conditions,
            approval_required=approval_required,
            decision=PolicyEffect.ALLOW,
        )
    )
    request = AuthorizationRequest(
        request_id="example-request",
        principal=Principal(
            principal_id="example-user",
            principal_type=PrincipalType.HUMAN,
            authenticated=True,
            authentication_method="application-session",
            authentication_evidence_ref="example-authenticated-session",
        ),
        agent=agent,
        task=task,
        action=ActionRequest(
            action_id="example-action",
            action_type=action_type,
            resource=resource,
            parameters={"example": True},
            destination=destination,
        ),
        provenance=ProvenanceContext(provenance_ids=frozenset({record.provenance_id})),
        environment=EnvironmentContext(environment_id="local-demo", timestamp=now),
        requested_at=now,
    )
    return guard, sign_request(request, agent_key), issuer_key, agent_key


def bind_mcp_request(base, agent_key, operation, resource, arguments):
    """Bind a fresh request signature to the exact MCP operation being sent."""
    payload = base.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    payload["action"] = ActionRequest(
        action_id=base.action.action_id,
        action_type=operation,
        resource=resource,
        parameters=arguments,
        destination=arguments.get("destination"),
    )
    return sign_request(AuthorizationRequest.model_validate(payload), agent_key)
