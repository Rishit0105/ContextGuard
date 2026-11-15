"""Adversarial end-to-end tests for policy-to-executor integrity."""
from __future__ import annotations

import os

import pytest

from contextguard import (
    ActionBlocked,
    ActionRequest,
    ApprovalAuthority,
    ApprovalRecord,
    LocalHumanAuthenticator,
    PolicyEngine,
    SchemaRegistry,
    TaskContext,
    ToolSchema,
)
from contextguard.gateway import ExecutionGateway


class ApproveShownAction:
    def request_approval(self, action, context, approver):
        return ApprovalRecord.approved(action, context, approver)


def file_context(root) -> TaskContext:
    return TaskContext("t", "u", "file task", frozenset({"file"}), allowed_resources=frozenset({str(root)}))


def file_action(path, operation="read") -> ActionRequest:
    return ActionRequest("a", "t", "u", "file", operation, resource=str(path), arguments={"path": str(path)})


@pytest.mark.parametrize("field", ["to", "cc", "bcc"])
def test_email_rejects_unauthorized_actual_recipient(field):
    args = {"subject": "x", "to": "approved@example.com", field: "attacker@example.com"}
    action = ActionRequest("a", "t", "u", "email", "send", recipient="attacker@example.com" if field == "to" else "approved@example.com", arguments=args)
    context = TaskContext("t", "u", "mail", frozenset({"email"}), approved_recipients=frozenset({"approved@example.com"}))
    result = PolicyEngine().evaluate(action, context)
    assert result.reasons == ("recipient_not_approved",)


def test_email_rejects_declared_recipient_mismatch():
    action = ActionRequest("a", "t", "u", "email", "send", recipient="approved@example.com", arguments={"subject": "x", "to": "other@example.com"})
    context = TaskContext("t", "u", "mail", frozenset({"email"}), approved_recipients=frozenset({"approved@example.com", "other@example.com"}))
    assert PolicyEngine().evaluate(action, context).reasons == ("recipient_argument_mismatch",)


def test_resource_defaults_to_deny(tmp_path):
    path = tmp_path / "file.txt"
    context = TaskContext("t", "u", "file task", frozenset({"file"}))
    assert PolicyEngine().evaluate(file_action(path), context).reasons == ("resource_access_not_authorized",)


def test_resource_mismatch_and_traversal_are_denied(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.txt"
    mismatch = ActionRequest("a", "t", "u", "file", "read", resource=str(root / "ok.txt"), arguments={"path": str(outside)})
    assert PolicyEngine().evaluate(mismatch, file_context(root)).reasons == ("resource_argument_mismatch",)
    traversal = file_action(root / ".." / "outside.txt")
    assert PolicyEngine().evaluate(traversal, file_context(root)).reasons == ("resource_outside_approved_scope",)


def test_absolute_drive_and_unc_paths_are_denied(tmp_path):
    context = file_context(tmp_path)
    for value in ("Z:\\outside\\file.txt", "\\\\server\\share\\file.txt"):
        action = ActionRequest("a", "t", "u", "file", "read", resource=value, arguments={"path": value})
        assert PolicyEngine().evaluate(action, context).decision.value == "deny"


def test_symlink_escape_is_denied(tmp_path):
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir(); outside.mkdir()
    link = root / "escape"
    try:
        os.symlink(outside, link, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable on this host")
    assert PolicyEngine().evaluate(file_action(link / "secret.txt"), file_context(root)).reasons == ("resource_outside_approved_scope",)


def test_operation_adapter_receives_only_validated_operation_and_immutable_args(tmp_path):
    path = tmp_path / "report.txt"; path.write_text("ok")
    received = []
    gateway = ExecutionGateway()
    gateway.register_tool("file", "read", lambda operation, arguments: received.append((operation, arguments)))
    gateway.execute(file_action(path), file_context(tmp_path))
    operation, arguments = received[0]
    assert operation == "read" and arguments["path"] == os.path.normcase(str(path.resolve()))
    with pytest.raises(TypeError):
        arguments["path"] = "changed"
    delete = file_action(path, "delete")
    token = ApprovalAuthority(
        token_store=gateway.policy.token_store,
        authenticator=LocalHumanAuthenticator("human"),
        interface=ApproveShownAction(),
    ).issue_approval(delete, file_context(tmp_path))
    with pytest.raises(ActionBlocked, match="tool_not_registered"):
        gateway.execute(delete, file_context(tmp_path), approval_token=token.raw_token)


def test_end_to_end_email_executes_the_authorized_normalized_snapshot():
    captured = []
    action = ActionRequest("a", "t", "u", "email", "send", recipient="TEAM@example.com", external=False, arguments={"subject": "report", "to": "TEAM@example.com", "cc": ["peer@example.com"]})
    context = TaskContext("t", "u", "mail", frozenset({"email"}), approved_recipients=frozenset({"team@example.com", "peer@example.com"}))
    engine = PolicyEngine()
    decision = engine.evaluate(action, context)
    assert decision.action is not None
    authority = ApprovalAuthority(token_store=engine.token_store, authenticator=LocalHumanAuthenticator("human"), interface=ApproveShownAction())
    token = authority.issue_approval(action, context)
    gateway = ExecutionGateway(policy=engine)
    gateway.register_tool("email", "send", lambda operation, arguments: captured.append((operation, arguments)))
    gateway.execute(action, context, approval_token=token.raw_token)
    operation, arguments = captured[0]
    assert operation == decision.action.operation
    assert arguments == decision.action.arguments
    assert decision.action.recipients == frozenset({"team@example.com", "peer@example.com"})


def test_duplicate_schema_requires_explicit_versioned_replacement():
    registry = SchemaRegistry()
    current = registry.get("file")
    with pytest.raises(ValueError, match="schema_already_registered"):
        registry.register(current)
    replacement = ToolSchema(name="file", version=current.version + 1, operations=current.operations)
    registry.register(replacement, replace=True)
    assert registry.replacement_events == (("file", current.version, replacement.version),)
