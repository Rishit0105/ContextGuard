"""A safe, local demonstration of ContextGuard's v0.2.4 authorization flow."""
from contextguard import (
    ActionBlocked,
    ActionRequest,
    ApprovalAuthority,
    DataClass,
    ExecutionGateway,
    LocalApprovalInterface,
    PolicyEngine,
    TaskContext,
)
from contextguard.audit import JsonlAuditLogger


def mock_email(operation, arguments):
    print("MOCK EMAIL EXECUTED:", operation, dict(arguments))
    return {"status": "sent"}


context = TaskContext(
    task_id="weekly-report",
    user_id="user-123",
    user_goal="Send the weekly report to the approved project team",
    allowed_tools=frozenset({"email"}),
    approved_recipients=frozenset({"project-team@example.test"}),
    allowed_data_classes=frozenset({DataClass.PUBLIC, DataClass.INTERNAL}),
)

engine = PolicyEngine()
authority = ApprovalAuthority(
    token_store=engine.token_store,
    interface=LocalApprovalInterface(),
)
gateway = ExecutionGateway(policy=engine, audit=JsonlAuditLogger("demo-audit.jsonl"))
gateway.register_tool("email", "send", mock_email)

request = ActionRequest(
    action_id="action-001",
    task_id="weekly-report",
    user_id="user-123",
    tool="email",
    operation="send",
    recipient="project-team@example.test",
    external=True,
    data_classes=frozenset({DataClass.INTERNAL}),
    arguments={"subject": "Weekly report", "body": "Report attached.", "to": "project-team@example.test"},
)

try:
    print("Evaluating proposed action...")
    gateway.execute(request, context)
except ActionBlocked as exc:
    print("Action blocked pending approval:", exc)
    print("Authenticated human authority issuing approval token for this exact action...")
    token = authority.issue_approval(request, context)
    result = gateway.execute(request, context, approval_token=token.raw_token)
    print("Execution result after token redemption:", result)
