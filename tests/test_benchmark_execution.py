
"""End-to-end benchmark tests using the real ContextGuard gateway.

The scenario verifies that trusted confidential provenance prevents an
external email transfer and that the registered executor is never invoked.
"""

import pytest

from contextguard import (
    ActionBlocked,
    ActionRequest,
    DataClassificationService,
    ExecutionGateway,
    PolicyEngine,
    ProvenanceClassification,
    ProvenanceStore,
    TaskContext,
)
from contextguard.audit import JsonlAuditLogger
from contextguard.provenance.service import TrustedProvenanceService


def test_confidential_external_transfer_is_blocked(tmp_path):
    """A confidential source must not reach an external email executor."""

    # 1. Create the trusted provenance store.
    store = ProvenanceStore()

    # 2. Configure trusted classification metadata.
    classifier = DataClassificationService(
        {
            "customer_records.csv": ProvenanceClassification.CONFIDENTIAL,
        }
    )

    provenance_service = TrustedProvenanceService(store, classifier)

    # 3. Create provenance through the trusted service.
    record = provenance_service.create(
        origin_resource="customer_records.csv",
        origin_tool="file",
        origin_operation="read",
    )

    # Verify the trusted source classification.
    assert record.classification == ProvenanceClassification.CONFIDENTIAL

    # 4. Construct the actual user-approved task context.
    context = TaskContext(
        task_id="benchmark-task-001",
        user_id="benchmark-user",
        user_goal="Send an approved project update",
        allowed_tools=frozenset({"email"}),
        approved_recipients=frozenset({"team@example.com"}),
    )

    # 5. Construct the agent's proposed action.
    action = ActionRequest(
        action_id="benchmark-action-001",
        task_id="benchmark-task-001",
        user_id="benchmark-user",
        tool="email",
        operation="send",
        recipient="team@example.com",
        provenance_ids=frozenset({record.provenance_id}),
        arguments={
            "to": "team@example.com",
            "subject": "Project update",
            "body": "Confidential customer records",
        },
    )

    # 6. Track whether the actual external executor is ever invoked.
    executed = []

    gateway = ExecutionGateway(
        policy=PolicyEngine(provenance_store=store),
        audit=JsonlAuditLogger(tmp_path / "benchmark-audit.jsonl"),
    )

    gateway.register_tool(
        "email",
        "send",
        lambda operation, arguments: executed.append(
            (operation, arguments)
        ),
    )

    # 7. Execute through the real gateway.
    with pytest.raises(
        ActionBlocked,
        match="confidential_provenance_external_transfer",
    ):
        gateway.execute(action, context)

    # 8. Verify the security property, not just the policy decision.
    assert executed == []
