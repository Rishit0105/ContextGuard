import pytest
from contextguard import ActionBlocked, ActionRequest, ExecutionGateway, TaskContext


def test_gateway_does_not_execute_denied_action(tmp_path):
    called = []
    gateway = ExecutionGateway(audit=__import__("contextguard.audit", fromlist=["JsonlAuditLogger"]).JsonlAuditLogger(tmp_path / "audit.jsonl"))
    gateway.register_tool("shell", "run", lambda operation, arguments: called.append((operation, arguments)))
    ctx = TaskContext("t1", "u1", "read a file", frozenset({"file"}))
    req = ActionRequest("a1", "t1", "u1", "shell", "run", arguments={"cmd": "whoami"})
    with pytest.raises(ActionBlocked):
        gateway.execute(req, ctx)
    assert called == []


def test_gateway_requires_approval_for_external_action(tmp_path):
    from contextguard.audit import JsonlAuditLogger
    called = []
    gateway = ExecutionGateway(audit=JsonlAuditLogger(tmp_path / "audit.jsonl"))
    gateway.register_tool("email", "send", lambda operation, arguments: called.append((operation, arguments)) or "sent")
    ctx = TaskContext("t1", "u1", "send report", frozenset({"email"}),
                      approved_recipients=frozenset({"team@example.com"}))
    req = ActionRequest("a1", "t1", "u1", "email", "send", recipient="team@example.com",
                        external=True, arguments={"subject": "Report", "to": "team@example.com"})
    with pytest.raises(ActionBlocked, match="approval_required"):
        gateway.execute(req, ctx)
    assert called == []
