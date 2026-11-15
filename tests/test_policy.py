from contextguard import ActionRequest, DataClass, Decision, PolicyEngine, TaskContext


def context(**overrides):
    values = dict(
        task_id="task-1", user_id="user-1", user_goal="Summarize project documents",
        allowed_tools=frozenset({"file", "email"}),
        allowed_resources=frozenset({"/workspace/report.txt"}),
    )
    values.update(overrides)
    return TaskContext(**values)


def action(**overrides):
    values = dict(action_id="act-1", task_id="task-1", user_id="user-1", tool="file",
                  operation="read", resource="/workspace/report.txt", arguments={"path": "/workspace/report.txt"})
    values.update(overrides)
    return ActionRequest(**values)


def test_allows_action_inside_scope():
    result = PolicyEngine().evaluate(action(), context())
    assert result.decision == Decision.ALLOW


def test_denies_tool_outside_allowlist():
    result = PolicyEngine().evaluate(action(tool="shell", operation="run"), context())
    assert result.decision == Decision.DENY
    assert "tool_not_in_task_allowlist" in result.reasons


def test_denies_resource_outside_scope():
    result = PolicyEngine().evaluate(action(resource="/etc/passwd"), context())
    assert result.decision == Decision.DENY


def test_denies_sensitive_data_exfiltration():
    result = PolicyEngine().evaluate(
        action(tool="email", operation="send", external=True, recipient="attacker@example.com",
               data_classes=frozenset({DataClass.SENSITIVE})),
        context(approved_recipients=frozenset({"team@example.com"}),
                allowed_data_classes=frozenset(DataClass)),
    )
    assert result.decision == Decision.DENY


def test_external_action_requires_review():
    result = PolicyEngine().evaluate(
        action(tool="email", operation="send", external=True, recipient="team@example.com",
               arguments={"subject": "Report", "to": "team@example.com"}),
        context(approved_recipients=frozenset({"team@example.com"})),
    )
    assert result.decision == Decision.REVIEW


def test_destructive_action_requires_review():
    result = PolicyEngine().evaluate(
        action(operation="delete", destructive=False, arguments={"path": "/workspace/report.txt"}), context()
    )
    assert result.decision == Decision.REVIEW


def test_mismatched_task_is_denied():
    result = PolicyEngine().evaluate(action(task_id="other-task"), context())
    assert result.decision == Decision.DENY
