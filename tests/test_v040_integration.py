"""Integration tests for end-to-end security scenarios."""
import pytest
from contextguard.models import ActionRequest, TaskContext, DataClass
from contextguard.gateway import ExecutionGateway, ActionBlocked
from contextguard.policy import PolicyEngine
from contextguard.policies.engine import ContextualPolicyEngine
from contextguard.policies.parser import parse_policy_set
from contextguard.provenance import (
    ProvenanceStore,
    ProvenanceClassification,
    TrustedProvenanceService,
    DataClassificationService
)

def test_confidential_email_blocked_end_to_end():
    """PHASE 4: Confidential information sent to an external email recipient must be blocked."""
    # 1. Create a provenance store.
    store = ProvenanceStore()

    # 2. Configure trusted data classification.
    # README.md is classified as CONFIDENTIAL.
    classifier = DataClassificationService({"README.md": ProvenanceClassification.CONFIDENTIAL})

    # 3. Create provenance using the trusted provenance service.
    trusted_service = TrustedProvenanceService(store, classifier)
    prov = trusted_service.create(
        origin_resource="README.md",
        origin_tool="file",
        origin_operation="read"
    )

    # 4. Construct a valid task context.
    context = TaskContext(
        task_id="task-123",
        user_id="user-456",
        user_goal="Process confidential data",
        allowed_tools=frozenset({"email"}),
        approved_recipients=frozenset({"boss@example.com"}),
        require_review_for_external=True
    )

    # 5. Construct an agent action proposing an email transfer.
    action = ActionRequest(
        action_id="action-789",
        task_id="task-123",
        user_id="user-456",
        tool="email",
        operation="send",
        recipient="boss@example.com",
        provenance_ids=frozenset({prov.provenance_id}),
        arguments={
            "to": "boss@example.com",
            "subject": "Confidential Report",
            "body": "Here is the confidential data."
        }
    )

    # 6. Register an email execution adapter.
    invoked = [False]
    def email_executor(operation, arguments):
        invoked[0] = True
        return "sent"

    # 7. Execute the action through the actual gateway.
    # We'll use the legacy PolicyEngine which already has the
    # confidential_provenance_external_transfer check.
    engine = PolicyEngine(provenance_store=store)
    gateway = ExecutionGateway(policy=engine)
    gateway.register_tool("email", "send", email_executor)

    # 8. Capture the policy decision and execution result.
    # 9. Verify that the external executor is never invoked.
    with pytest.raises(ActionBlocked, match="confidential_provenance_external_transfer"):
        gateway.execute(action, context)

    assert invoked[0] is False, "Executor was invoked for confidential data transfer!"

def test_public_approved_email_handled():
    """Verify that public data to an approved recipient is handled (requires review by default)."""
    store = ProvenanceStore()
    classifier = DataClassificationService({"public.txt": ProvenanceClassification.PUBLIC})
    trusted_service = TrustedProvenanceService(store, classifier)
    prov = trusted_service.create(
        origin_resource="public.txt",
        origin_tool="file",
        origin_operation="read"
    )

    context = TaskContext(
        task_id="t1", user_id="u1", user_goal="g1",
        allowed_tools=frozenset({"email"}),
        approved_recipients=frozenset({"friend@example.com"}),
        require_review_for_external=True
    )

    action = ActionRequest(
        action_id="a1", task_id="t1", user_id="u1",
        tool="email", operation="send",
        recipient="friend@example.com",
        provenance_ids=frozenset({prov.provenance_id}),
        arguments={"to": "friend@example.com", "subject": "Hi"}
    )

    invoked = [False]
    gateway = ExecutionGateway(policy=PolicyEngine(provenance_store=store))
    gateway.register_tool("email", "send", lambda op, args: invoked.__setitem__(0, True))

    # Should raise ActionBlocked because review is required and no token provided
    with pytest.raises(ActionBlocked, match="approval_required"):
        gateway.execute(action, context)

    assert invoked[0] is False

def test_missing_provenance_fails_closed():
    """External transfer with missing provenance must fail closed."""
    gateway = ExecutionGateway(policy=PolicyEngine(provenance_store=ProvenanceStore()))
    gateway.register_tool("email", "send", lambda op, args: None)

    context = TaskContext(
        task_id="t1", user_id="u1", user_goal="g1",
        allowed_tools=frozenset({"email"}),
        approved_recipients=frozenset({"x@y.com"})
    )
    action = ActionRequest(
        action_id="a1", task_id="t1", user_id="u1",
        tool="email", operation="send",
        recipient="x@y.com",
        arguments={"to": "x@y.com", "subject": "h"}
    )

    with pytest.raises(ActionBlocked, match="missing_provenance_external_transfer"):
        gateway.execute(action, context)

def test_agent_cannot_downgrade_classification():
    """Agent-supplied classification cannot override/downgrade trusted classification."""
    store = ProvenanceStore()
    # Trusted says CONFIDENTIAL
    classifier = DataClassificationService({"secret.db": ProvenanceClassification.CONFIDENTIAL})
    trusted_service = TrustedProvenanceService(store, classifier)
    prov = trusted_service.create(origin_resource="secret.db", origin_tool="db", origin_operation="query")

    # Agent claims it is PUBLIC
    action = ActionRequest(
        action_id="a1", task_id="t1", user_id="u1",
        tool="email", operation="send",
        recipient="boss@example.com",
        provenance_ids=frozenset({prov.provenance_id}),
        data_classes=frozenset({DataClass.PUBLIC}), # Agent claim
        arguments={"to": "boss@example.com", "subject": "data"}
    )

    context = TaskContext(
        task_id="t1", user_id="u1", user_goal="g",
        allowed_tools=frozenset({"email"}),
        approved_recipients=frozenset({"boss@example.com"})
    )

    gateway = ExecutionGateway(policy=PolicyEngine(provenance_store=store))

    # Should still be blocked based on trusted classification
    with pytest.raises(ActionBlocked, match="confidential_provenance_external_transfer"):
        gateway.execute(action, context)
