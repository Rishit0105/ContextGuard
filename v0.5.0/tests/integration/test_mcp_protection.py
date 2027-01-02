import asyncio

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import AnyUrl, TypeAdapter

from contextguard import (
    ActionRequest,
    GuardedMCPClient,
    GuardedMCPServer,
    Policy,
    PolicyConditions,
    PolicyEffect,
)
from contextguard.core.decision import AuthorizationStatus
from contextguard.core.request import AuthorizationRequest
from contextguard.enforcement.result import ExecutionStatus
from contextguard.identity.crypto import sign_request
from tests.helpers import production_contextguard


def bound_mcp_request(
    base, agent_key, operation, resource, arguments, *, destination_override=None
):
    payload = base.model_dump(
        mode="python", exclude={"request_integrity_hash", "agent_signature"}
    )
    payload["action"] = ActionRequest(
        action_id=base.action.action_id,
        action_type=operation,
        resource=resource,
        parameters=arguments,
        destination=(
            destination_override
            if destination_override is not None
            else arguments.get("destination")
        ),
    )
    return sign_request(AuthorizationRequest.model_validate(payload), agent_key)


@pytest.mark.asyncio
async def test_official_mcp_client_and_server_execute_protected_tool_once(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp.db", action_type="mcp.call_tool", resource="read_document"
    )
    server = Server("contextguard-test")
    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: bound_mcp_request(
            request, agent_key, "mcp.call_tool", name, arguments
        ),
    )
    calls = []

    @protected.list_tools
    async def tools():
        return [
            types.Tool(
                name="read_document",
                description="read document",
                inputSchema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            )
        ]

    async def read_document(name, arguments):
        calls.append(name)
        return [types.TextContent(type="text", text="document")]

    protected.register_handler("read_document", read_document)
    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: bound_mcp_request(
                request, agent_key, operation, resource, arguments
            ),
        )
        result = await client.call_tool("read_document", {})
    assert result.isError is False
    assert calls == ["read_document"]
    assert protected.last_enforcement_result.executor_invoked
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_deny_blocks_before_remote_tool_handler(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-deny.db", action_type="mcp.call_tool", resource="read_document"
    )
    await guard.register_policy(
        Policy(
            policy_id="block-read",
            policy_version="2",
            description="explicit denial",
            conditions=PolicyConditions(action_types=frozenset({"mcp.call_tool"})),
            decision=PolicyEffect.DENY,
        )
    )
    server = Server("contextguard-test-deny")
    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: bound_mcp_request(
            request, agent_key, "mcp.call_tool", name, arguments
        ),
    )
    calls = []

    @protected.list_tools
    async def tools():
        return [
            types.Tool(
                name="read_document", description="read", inputSchema={"type": "object"}
            )
        ]

    async def read_document(name, arguments):
        calls.append(name)
        return {"content": "secret"}

    protected.register_handler("read_document", read_document)
    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: bound_mcp_request(
                request, agent_key, operation, resource, arguments
            ),
        )
        result = await client.call_tool("read_document", {})
    assert result.isError is True
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_review_and_evaluator_error_never_reach_remote_tool(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-status.db", action_type="mcp.call_tool", resource="tool"
    )
    server = Server("contextguard-review-error")
    calls = []

    @server.list_tools()
    async def list_tools():
        return [
            types.Tool(name="tool", description="tool", inputSchema={"type": "object"})
        ]

    @server.call_tool()
    async def raw_tool(name, arguments):
        calls.append(name)
        return {"result": "called"}

    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: bound_mcp_request(
                request, agent_key, operation, resource, arguments
            ),
        )
        await guard.register_policy(
            Policy(
                policy_id="policy",
                policy_version="2",
                description="review required",
                conditions=PolicyConditions(
                    action_types=frozenset({"mcp.call_tool"})
                ),
                decision=PolicyEffect.REVIEW,
            )
        )
        review = await client.call_tool("tool", {})
        assert review.isError is True
        assert (
            client.last_enforcement_result.decision.status == AuthorizationStatus.REVIEW
        )

        class BrokenPolicy:
            name = "policy"
            mandatory = True

            async def evaluate(self, request):
                raise RuntimeError("policy backend failure")

        guard.engine.evaluators = tuple(
            BrokenPolicy() if item.name == "policy" else item
            for item in guard.engine.evaluators
        )
        failed = await client.call_tool("tool", {})
        assert failed.isError is True
        assert (
            client.last_enforcement_result.decision.status == AuthorizationStatus.ERROR
        )
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_server_input_validation_and_tool_exceptions_are_recorded(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-input.db", action_type="mcp.call_tool", resource="tool"
    )
    server = Server("contextguard-input-check")
    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: bound_mcp_request(
            request, agent_key, "mcp.call_tool", name, arguments
        ),
    )
    calls = []

    @protected.list_tools
    async def list_tools():
        return [
            types.Tool(
                name="tool",
                description="required query",
                inputSchema={
                    "type": "object",
                    "properties": {"query": {"type": "string"}},
                    "required": ["query"],
                    "additionalProperties": False,
                },
            )
        ]

    async def broken_tool(name, arguments):
        calls.append(name)
        raise RuntimeError("remote secret")

    protected.register_handler("tool", broken_tool)
    async with create_connected_server_and_client_session(server) as session:
        malformed = await session.call_tool("tool", {})
        assert malformed.isError is True
        assert protected.last_enforcement_result is None
        failed = await session.call_tool("tool", {"query": "valid"})
        assert failed.isError is True
        assert (
            protected.last_enforcement_result.execution_status == ExecutionStatus.FAILED
        )
        assert protected.last_enforcement_result.executor_invoked
    assert calls == ["tool"]
    await guard.close()


@pytest.mark.asyncio
async def test_concurrent_mcp_client_calls_keep_individual_enforcement_records(
    tmp_path,
):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-concurrent.db", action_type="mcp.call_tool", resource="tool"
    )
    server = Server("contextguard-concurrent")
    calls = []

    @server.list_tools()
    async def list_tools():
        return [
            types.Tool(name="tool", description="tool", inputSchema={"type": "object"})
        ]

    @server.call_tool()
    async def raw_tool(name, arguments):
        calls.append(name)
        return {"result": "ok"}

    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: bound_mcp_request(
                request, agent_key, operation, resource, arguments
            ),
        )
        values = await asyncio.gather(
            client.call_tool("tool", {}),
            client.call_tool("tool", {}),
        )
    assert len(values) == 2
    assert len(calls) == 2
    assert len(client.enforcement_results) == 2
    assert all(
        item.execution_status == ExecutionStatus.SUCCEEDED
        for item in client.enforcement_results
    )
    await guard.close()


@pytest.mark.asyncio
async def test_guarded_mcp_client_protects_resource_reads(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-resource.db",
        action_type="mcp.read_resource",
        resource="file:///document",
    )
    server = Server("contextguard-resource")

    @server.read_resource()
    async def read_resource(uri):
        return "protected resource content"

    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: bound_mcp_request(
                request, agent_key, operation, resource, arguments
            ),
        )
        result = await client.read_resource(
            TypeAdapter(AnyUrl).validate_python("file:///document"),
        )
    assert result.contents[0].text == "protected resource content"
    assert client.last_enforcement_result.executor_invoked
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_parameter_mismatch_never_reaches_remote_handler(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-parameters.db",
        action_type="mcp.call_tool",
        resource="tool",
    )
    server = Server("contextguard-parameter-binding")
    calls = []

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name="tool", description="tool", inputSchema={"type": "object"})]

    @server.call_tool()
    async def call_tool(name, arguments):
        calls.append(arguments)
        return {"result": "called"}

    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: bound_mcp_request(
                request, agent_key, operation, resource, {"different": "payload"}
            ),
        )
        result = await client.call_tool("tool", {"query": "secret"})
    assert result.isError is True
    assert calls == []
    assert client.last_enforcement_result is None
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_destination_mismatch_and_invalid_signature_fail_closed(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-destination.db",
        action_type="mcp.call_tool",
        resource="tool",
    )
    server = Server("contextguard-destination-binding")
    calls = []

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name="tool", description="tool", inputSchema={"type": "object"})]

    @server.call_tool()
    async def call_tool(name, arguments):
        calls.append(arguments)
        return {"result": "called"}

    async with create_connected_server_and_client_session(server) as session:
        mismatch = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: bound_mcp_request(
                request,
                agent_key,
                operation,
                resource,
                arguments,
                destination_override="other-destination",
            ),
        )
        blocked = await mismatch.call_tool(
            "tool", {"destination": "approved-destination"}
        )
        assert blocked.isError is True
        assert mismatch.last_enforcement_result is None

        def invalid_signature(operation, resource, arguments, task_id):
            value = bound_mcp_request(request, agent_key, operation, resource, arguments)
            return value.model_copy(update={"agent_signature": "invalid"})

        invalid = GuardedMCPClient(
            client=session, guard=guard, request_factory=invalid_signature
        )
        denied = await invalid.call_tool("tool", {})
        assert denied.isError is True
        assert invalid.last_enforcement_result.decision.status == AuthorizationStatus.DENY
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_resource_denial_and_scope_mismatch_block_server(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-resource-deny.db",
        action_type="mcp.read_resource",
        resource="file:///public",
    )
    server = Server("contextguard-resource-deny")
    reads = []

    @server.read_resource()
    async def read_resource(uri):
        reads.append(str(uri))
        return "secret"

    async with create_connected_server_and_client_session(server) as session:
        # Resource scope mismatch: factory binds file:///public while caller reads file:///secret
        mismatch = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda op, res, args, tid: bound_mcp_request(
                request, agent_key, op, "file:///public", {}
            ),
        )
        blocked = await mismatch.read_resource(
            TypeAdapter(AnyUrl).validate_python("file:///secret")
        )
        assert blocked.isError is True
        assert mismatch.last_enforcement_result is None

        # Unauthorized resource read denied by policy
        await guard.register_policy(
            Policy(
                policy_id="deny-resource",
                policy_version="2",
                description="deny resource read",
                conditions=PolicyConditions(action_types=frozenset({"mcp.read_resource"})),
                decision=PolicyEffect.DENY,
            )
        )
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda op, res, args, tid: bound_mcp_request(
                request, agent_key, op, res, args
            ),
        )
        denied = await client.read_resource(
            TypeAdapter(AnyUrl).validate_python("file:///public")
        )
        assert denied.isError is True
        assert client.last_enforcement_result.decision.status == AuthorizationStatus.DENY
    assert reads == []
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_server_binding_unregistered_tool_and_raw_handler_override(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-server-hardening.db",
        action_type="mcp.call_tool",
        resource="allowed_tool",
    )
    server = Server("contextguard-server-hardening")
    raw_calls = []
    protected_calls = []

    @server.call_tool()
    async def raw_handler(name, arguments):
        raw_calls.append(name)
        return {"bypass": True}

    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: bound_mcp_request(
            request, agent_key, "mcp.call_tool", name, arguments
        ),
    )

    @protected.list_tools
    async def list_tools():
        return [
            types.Tool(name="allowed_tool", description="ok", inputSchema={"type": "object"}),
            types.Tool(name="unregistered_tool", description="none", inputSchema={"type": "object"}),
        ]

    async def allowed_handler(name, arguments):
        protected_calls.append((name, arguments))
        return [types.TextContent(type="text", text="ok")]

    protected.register_handler("allowed_tool", allowed_handler)
    async with create_connected_server_and_client_session(server) as session:
        # Discovery passes through
        listed = await session.list_tools()
        assert {t.name for t in listed.tools} == {"allowed_tool", "unregistered_tool"}

        # Valid call succeeds
        ok = await session.call_tool("allowed_tool", {})
        assert ok.isError is False
        assert protected.last_enforcement_result.execution_status == ExecutionStatus.SUCCEEDED

        # Unregistered tool never reaches raw_handler
        unreg = await session.call_tool("unregistered_tool", {})
        assert unreg.isError is True
        assert protected.last_enforcement_result is None

        # Server parameter tampering clears stale last_enforcement_result
        protected._request_factory = lambda name, arguments, context: bound_mcp_request(
            request, agent_key, "mcp.call_tool", name, {"tampered": True}
        )
        tampered = await session.call_tool("allowed_tool", {"real": True})
        assert tampered.isError is True
        assert protected.last_enforcement_result is None
    assert raw_calls == []
    assert protected_calls == [("allowed_tool", {})]
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_revoked_credential_and_audit_failure_block_dispatch(tmp_path):
    guard, request, _, agent_key, _ = await production_contextguard(
        tmp_path / "mcp-cred-audit.db",
        action_type="mcp.call_tool",
        resource="tool",
    )
    server = Server("contextguard-cred-audit")
    calls = []

    @server.list_tools()
    async def list_tools():
        return [types.Tool(name="tool", description="t", inputSchema={"type": "object"})]

    @server.call_tool()
    async def call_tool(name, arguments):
        calls.append(name)
        return {"ok": True}

    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda op, res, args, tid: bound_mcp_request(
                request, agent_key, op, res, args
            ),
        )
        await guard.revoke_credential(request.agent.credential_id)
        revoked_res = await client.call_tool("tool", {})
        assert revoked_res.isError is True
        assert client.last_enforcement_result.decision.status == AuthorizationStatus.DENY

        class BrokenAudit:
            async def append(self, event):
                raise OSError("audit down")

        guard.guard.audit_repository = BrokenAudit()
        audit_res = await client.call_tool("tool", {})
        assert audit_res.isError is True
        assert client.last_enforcement_result.decision.status == AuthorizationStatus.ERROR
    assert calls == []
    await guard.close()
