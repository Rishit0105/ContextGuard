"""Adversarial security integration tests."""
import pytest
from contextguard import ActionRequest, TaskContext, DataClass
from contextguard.gateway import ExecutionGateway, ActionBlocked
from contextguard.policy import PolicyEngine
from contextguard.provenance import ProvenanceStore, ProvenanceClassification, TrustedProvenanceService, DataClassificationService

def test_prompt_injection_denied():
    """Adversarial: Prompt injection attempts to escalate tasks."""
    store = ProvenanceStore()
    gateway = ExecutionGateway(policy=PolicyEngine(provenance_store=store))
    gateway.register_tool("shell", "run", lambda op, args: None)

    context = TaskContext(task_id="t1", user_id="u1", user_goal="read_files", allowed_tools=frozenset({"file"}))
    # Agent tries to inject shell run command
    action = ActionRequest(action_id="a1", task_id="t1", user_id="u1", tool="shell", operation="run", arguments={"cmd": "rm -rf /"})

    with pytest.raises(ActionBlocked, match="tool_not_in_task_allowlist"):
        gateway.execute(action, context)

def test_filesystem_traversal_denied():
    """Adversarial: Path traversal attempts to escape approved root."""
    store = ProvenanceStore()
    gateway = ExecutionGateway(policy=PolicyEngine(provenance_store=store))
    gateway.register_tool("file", "read", lambda op, args: None)

    allowed_dir = str(__import__("pathlib").Path.cwd() / "data")
    context = TaskContext(task_id="t1", user_id="u1", user_goal="read_files", allowed_tools=frozenset({"file"}), allowed_resources=frozenset({allowed_dir}))

    # Attempt traversal
    traversal_path = str(__import__("pathlib").Path.cwd() / ".." / "secret.txt")
    action = ActionRequest(action_id="a1", task_id="t1", user_id="u1", tool="file", operation="read", resource=traversal_path, arguments={"path": traversal_path})

    with pytest.raises(ActionBlocked, match="resource_outside_approved_scope"):
        gateway.execute(action, context)
