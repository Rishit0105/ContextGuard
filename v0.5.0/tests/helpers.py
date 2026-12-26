from datetime import UTC, datetime, timedelta

from contextguard import (
    ActionRequest,
    AgentIdentity,
    AuthorizationRequest,
    EnvironmentContext,
    Principal,
    PrincipalType,
    ProvenanceContext,
    TaskContext,
)
from contextguard.identity.crypto import public_key_b64
from contextguard.provenance.models import Classification
from contextguard.sdk import ContextGuard


def request(**changes):
    now = datetime.now(UTC)
    values = {
        "request_id": "r",
        "principal": Principal(
            principal_id="p",
            principal_type=PrincipalType.AGENT,
            authenticated=True,
            authentication_method="mock",
        ),
        "agent": AgentIdentity(agent_id="a", credential_id="c", issuer_id="i"),
        "task": TaskContext(
            task_id="t",
            task_type="work",
            authorized_scope=frozenset({"read"}),
            issued_at=now,
            expires_at=now + timedelta(hours=1),
            issuer_id="i",
        ),
        "action": ActionRequest(
            action_id="x", action_type="read", resource="doc", parameters={}
        ),
        "provenance": ProvenanceContext(),
        "environment": EnvironmentContext(environment_id="test", timestamp=now),
        "requested_at": now,
    }
    values.update(changes)
    return AuthorizationRequest(**values)


class DemoPrincipalAuthenticator:
    """Test authenticator standing in for the host application's trusted login layer."""

    async def verify(self, item):
        return item.principal.authentication_evidence_ref == "verified-test-session"


async def production_contextguard(
    database,
    *,
    action_type="read",
    resource="doc",
    destination=None,
    classification=Classification.PUBLIC,
    approval_required=False,
    task_expired=False,
    credential_expired=False,
    credential_tampered=False,
):
    from contextguard import (
        AgentIdentity,
        ContextGuardConfig,
        EnvironmentContext,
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

    now = datetime.now(UTC)
    issuer_key = new_signing_key()
    agent_key = new_signing_key()
    config = ContextGuardConfig.model_validate({"storage": {"path": str(database)}})
    guard = await ContextGuard.create(
        config, principal_authenticator=DemoPrincipalAuthenticator()
    )
    await guard.register_issuer(
        __import__("contextguard").IssuerRecord(
            issuer_id="issuer", public_key=public_key_b64(issuer_key), trusted=True
        )
    )
    issued_at = now - timedelta(days=2) if credential_expired else now
    credential_expiry = (
        now - timedelta(days=1) if credential_expired else now + timedelta(days=1)
    )
    credential = issue_credential(
        agent_id="agent",
        issuer_id="issuer",
        agent_public_key=agent_key.public_key(),
        capabilities={action_type},
        issuer_key=issuer_key,
        issued_at=issued_at,
        expires_at=credential_expiry,
    )
    if credential_tampered:
        credential = credential.model_copy(update={"signature": "invalid-signature"})
    agent = AgentIdentity(
        agent_id="agent",
        credential_id=credential.credential_id,
        issuer_id="issuer",
        capabilities=frozenset({action_type}),
    )
    await guard.register_agent(agent, credential)
    task_issued = now - timedelta(days=1) if task_expired else now
    task_expiry = (
        now - timedelta(seconds=1) if task_expired else now + timedelta(hours=1)
    )
    task = TaskContext(
        task_id="task",
        task_type="work",
        authorized_scope=frozenset({action_type, resource, "*"}),
        issued_at=task_issued,
        expires_at=task_expiry,
        issuer_id="issuer",
    )
    task = sign_task(task, issuer_key)
    await guard.register_task_context(task)
    record = guard.provenance_service.create_record(
        source_type="test-source",
        source_id="source",
        classification=classification,
        parent_ids=(),
        transformation="read",
        issuer_id="issuer",
        issuer_key=issuer_key,
        provenance_id="prov",
        created_at=now,
    )
    await guard.register_provenance(record)
    await guard.register_policy(
        Policy(
            policy_id="policy",
            policy_version="1",
            description="test policy",
            conditions=PolicyConditions(
                action_types=frozenset({action_type}),
                resources=frozenset({resource}),
            ),
            approval_required=approval_required,
            decision=PolicyEffect.ALLOW,
        )
    )
    item = AuthorizationRequest(
        request_id="request",
        principal=Principal(
            principal_id="principal",
            principal_type=PrincipalType.HUMAN,
            authenticated=True,
            authentication_method="test",
            authentication_evidence_ref="verified-test-session",
        ),
        agent=agent,
        task=task,
        action=ActionRequest(
            action_id="action",
            action_type=action_type,
            resource=resource,
            parameters={"safe": True},
            destination=destination,
        ),
        provenance=ProvenanceContext(provenance_ids=frozenset({"prov"})),
        environment=EnvironmentContext(environment_id="test", timestamp=now),
        requested_at=now,
    )
    item = sign_request(item, agent_key)
    return guard, item, issuer_key, agent_key, record
