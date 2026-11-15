import pytest
import concurrent.futures
from dataclasses import FrozenInstanceError
from contextguard import (
    ActionBlocked,
    ActionRequest,
    ApprovalAuthority,
    ApprovalError,
    ApprovalRecord,
    AuthenticatedHuman,
    DataClass,
    ExecutionGateway,
    ExpiredToken,
    FrozenDict,
    InvalidApprovalToken,
    InvalidToken,
    LocalHumanAuthenticator,
    PolicyEngine,
    ReplayDetected,
    SchemaRegistry,
    TaskContext,
    TokenStore,
    ToolSchema,
    OperationSchema,
    UnknownToolSchema,
    freeze,
)


class ApprovePresentedAction:
    """Test-only operator UI: returns a record for the exact displayed input."""

    def request_approval(self, action, context, approver):
        return ApprovalRecord.approved(action, context, approver)

@pytest.fixture
def auth():
    store = TokenStore(secret_key=b"0123456789abcdef0123456789abcdef")
    authenticator = LocalHumanAuthenticator(subject_id="human-1")
    return ApprovalAuthority(
        token_store=store, authenticator=authenticator, interface=ApprovePresentedAction()
    )

@pytest.fixture
def gateway(auth):
    engine = PolicyEngine()
    engine._token_store = auth._service._token_store
    gw = ExecutionGateway(policy=engine)
    gw.register_tool("file", "delete", lambda operation, arguments: "file-ok")
    gw.register_tool("file", "read", lambda operation, arguments: "file-ok")
    gw.register_tool("file", "write", lambda operation, arguments: "file-ok")
    gw.register_tool("email", "send", lambda operation, arguments: "email-ok")
    return gw

def test_approval_spoofing_denied(auth):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}), allow_unrestricted_resources=True)
    req = ActionRequest("a1", "t1", "u1", "file", "delete", source="agent", arguments={"path": "a.txt"})
    with pytest.raises(ApprovalError, match="does not authenticate a human"):
        auth.issue_approval(req, ctx, approver="agent")  # type: ignore

def test_agent_direct_approval_issuance(auth):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}), allow_unrestricted_resources=True)
    req = ActionRequest("a1", "t1", "u1", "file", "delete", arguments={"path": "a.txt"})
    service = auth._service
    with pytest.raises(ApprovalError, match="approver must be an AuthenticatedHuman"):
        service.issue(req, ctx, record=None)  # type: ignore


def test_approval_without_authenticated_interaction_is_denied():
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}))
    req = ActionRequest("a1", "t1", "u1", "file", "delete", arguments={"path": "a.txt"})
    authority = ApprovalAuthority(authenticator=LocalHumanAuthenticator(subject_id="human-1"))
    with pytest.raises(ApprovalError, match="ApprovalInterface is required"):
        authority.issue_approval(req, ctx)


def test_boolean_consent_is_not_an_approval_api(auth):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}))
    req = ActionRequest("a1", "t1", "u1", "file", "delete", arguments={"path": "a.txt"})
    with pytest.raises(TypeError):
        auth.issue_approval(req, ctx, explicit_user_consent=True)  # type: ignore[call-arg]


def test_approval_record_is_bound_to_exact_action_and_context(auth):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}))
    req = ActionRequest("a1", "t1", "u1", "file", "delete", arguments={"path": "a.txt"})
    human = LocalHumanAuthenticator(subject_id="human-1").authenticate()
    record = ApprovalRecord.approved(req, ctx, human)
    changed = ActionRequest("a1", "t1", "u1", "file", "delete", arguments={"path": "other.txt"})
    with pytest.raises(ApprovalError, match="exact action"):
        auth._service.issue(changed, ctx, record)

def test_schema_mutation_attempts():
    schema = BUILTIN_SCHEMAS = SchemaRegistry().get("file")
    with pytest.raises(FrozenInstanceError):
        schema.name = "malicious"  # type: ignore[misc]
    with pytest.raises(TypeError):
        schema.operations["read"] = None  # type: ignore[index]

def test_schema_version_mismatch(gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}))
    req = ActionRequest("a1", "t1", "u1", "file", "read", schema_version=99, arguments={"path": "a.txt"})
    result = PolicyEngine().evaluate(req, ctx)
    assert result.decision.value == "deny"
    assert "schema_version_mismatch" in result.reasons[0]

def test_missing_required_arguments(gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}))
    req = ActionRequest("a1", "t1", "u1", "file", "delete", arguments={})
    result = PolicyEngine().evaluate(req, ctx)
    assert result.decision.value == "deny"
    assert "missing_required_argument:path" in result.reasons[0]

def test_unexpected_arguments(gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}))
    req = ActionRequest("a1", "t1", "u1", "file", "read", arguments={"path": "a.txt", "unsupported": 123})
    result = PolicyEngine().evaluate(req, ctx)
    assert result.decision.value == "deny"
    assert "unexpected_argument" in result.reasons[0]

def test_destructive_misclassification(gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}), allow_unrestricted_resources=True)
    req = ActionRequest("a1", "t1", "u1", "file", "delete", resource="a.txt", destructive=False, arguments={"path": "a.txt"})
    assert gateway.policy.evaluate(req, ctx).decision.value == "review"

def test_external_misclassification(gateway):
    ctx = TaskContext(
        "t1", "u1", "goal", frozenset({"email"}), approved_recipients=frozenset({"a@b.com"})
    )
    req = ActionRequest(
        "a1", "t1", "u1", "email", "send", external=False, recipient="a@b.com",
        arguments={"subject": "test", "to": "a@b.com"},
    )
    result = gateway.policy.evaluate(req, ctx)
    assert result.decision.value == "review"
    assert result.action and result.action.external is True

def test_empty_recipient_allowlist(gateway):
    # Empty approved_recipients must not imply unrestricted external access (P1)
    ctx = TaskContext("t1", "u1", "goal", frozenset({"email"}), approved_recipients=frozenset())
    req = ActionRequest("a1", "t1", "u1", "email", "send", external=True, recipient="outsider@example.com", arguments={"subject": "test", "to": "outsider@example.com"})
    result = PolicyEngine().evaluate(req, ctx)
    assert result.decision.value == "deny"
    assert "recipient_not_approved" in result.reasons[0]

def test_unauthorized_recipient(gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"email"}), approved_recipients=frozenset({"allowed@example.com"}))
    req = ActionRequest("a1", "t1", "u1", "email", "send", external=True, recipient="outsider@example.com", arguments={"subject": "test", "to": "outsider@example.com"})
    result = PolicyEngine().evaluate(req, ctx)
    assert result.decision.value == "deny"
    assert "recipient_not_approved" in result.reasons[0]

def test_unknown_tool_schema_fails_closed(gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"unknown"}))
    req = ActionRequest("a1", "t1", "u1", "unknown", "run")
    with pytest.raises(ActionBlocked, match="unclassifiable_action"):
        gateway.execute(req, ctx)

def test_deep_immutable_mutation():
    args = {"nest": {"a": 1}}
    req = ActionRequest("a1", "t1", "u1", "file", "write", arguments=args)
    with pytest.raises((TypeError, AttributeError)):
        req.arguments["nest"]["a"] = 2  # type: ignore[index]

def test_modified_source_fails_match(auth, gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}), allow_unrestricted_resources=True)
    req = ActionRequest("a1", "t1", "u1", "file", "delete", resource="a.txt", source="user", destructive=True, arguments={"path": "a.txt"})
    token = auth.issue_approval(req, ctx)
    tampered_req = ActionRequest("a1", "t1", "u1", "file", "delete", resource="a.txt", source="agent", destructive=True, arguments={"path": "a.txt"})
    with pytest.raises(InvalidApprovalToken, match="token_source_mismatch"):
        gateway.execute(tampered_req, ctx, approval_token=token.raw_token)

def test_failed_matching_does_not_consume(auth, gateway):
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}), allow_unrestricted_resources=True)
    req = ActionRequest("a1", "t1", "u1", "file", "delete", resource="a.txt", destructive=True, arguments={"path": "a.txt"})
    token = auth.issue_approval(req, ctx)

    wrong_req = ActionRequest("a1", "t1", "u1", "file", "delete", resource="other.txt", destructive=True, arguments={"path": "other.txt"})
    with pytest.raises(InvalidApprovalToken):
        gateway.execute(wrong_req, ctx, approval_token=token.raw_token)

    assert not auth._service._token_store.is_used(token.token_id)
    gateway.execute(req, ctx, approval_token=token.raw_token)
    assert auth._service._token_store.is_used(token.token_id)

def test_concurrency_and_exactly_once(auth):
    import tempfile
    from pathlib import Path
    secret = b"0123456789abcdef0123456789abcdef"

    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "tokens.db"
        store = TokenStore(path=db_path, secret_key=secret)
        ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}))
        req = ActionRequest("a1", "t1", "u1", "file", "delete", destructive=True, arguments={"path": "a.txt"})
        token = store.issue(req, ctx)

        def redeem_task():
            sub_store = TokenStore(path=db_path, secret_key=secret)
            try:
                sub_store.redeem(token.raw_token)
                return True
            except Exception:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futs = [executor.submit(redeem_task) for _ in range(20)]
            results = [f.result() for f in futs]

        assert results.count(True) == 1


def test_concurrent_gateway_execution_consumes_once(tmp_path):
    """Independent connections may race; exactly one reaches the executor."""
    db_path = tmp_path / "tokens.db"
    secret = b"0123456789abcdef0123456789abcdef"
    store = TokenStore(path=db_path, secret_key=secret)
    ctx = TaskContext("t1", "u1", "goal", frozenset({"file"}), allow_unrestricted_resources=True)
    req = ActionRequest("a1", "t1", "u1", "file", "delete", resource="a.txt", arguments={"path": "a.txt"})
    approval = ApprovalAuthority(
        token_store=store,
        authenticator=LocalHumanAuthenticator(subject_id="human-1"),
        interface=ApprovePresentedAction(),
    ).issue_approval(req, ctx)
    executions = 0
    lock = __import__("threading").Lock()

    def invoke():
        nonlocal executions
        # Each caller has an independent SQLite connection and gateway.
        gateway = ExecutionGateway(policy=PolicyEngine(token_store=TokenStore(db_path, secret)))
        gateway.register_tool("file", "delete", lambda operation, arguments: count_execution())
        try:
            gateway.execute(req, ctx, approval_token=approval.raw_token)
            return True
        except ActionBlocked:
            return False

    def count_execution():
        nonlocal executions
        with lock:
            executions += 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as executor:
        outcomes = list(executor.map(lambda _: invoke(), range(24)))

    assert outcomes.count(True) == 1
    assert executions == 1
    assert store.is_used(approval.token_id)
