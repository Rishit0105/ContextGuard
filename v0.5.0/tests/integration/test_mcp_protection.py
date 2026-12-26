import asyncio

import pytest
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import AnyUrl, TypeAdapter

from contextguard import (
    GuardedMCPClient,
    GuardedMCPServer,
    Policy,
    PolicyConditions,
    PolicyEffect,
)
from contextguard.core.decision import AuthorizationStatus
from contextguard.enforcement.result import ExecutionStatus
from tests.helpers import production_contextguard


@pytest.mark.asyncio
async def test_official_mcp_client_and_server_execute_protected_tool_once(tmp_path):
    guard, request, *_ = await production_contextguard(tmp_path / "mcp.db")
    server = Server("contextguard-test")
    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: request,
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
            request_factory=lambda operation, resource, arguments, task_id: request,
        )
        result = await client.call_tool("read_document", {})
    assert result.isError is False
    assert calls == ["read_document"]
    assert protected.last_enforcement_result.executor_invoked
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_deny_blocks_before_remote_tool_handler(tmp_path):
    guard, request, *_ = await production_contextguard(tmp_path / "mcp-deny.db")
    await guard.register_policy(
        Policy(
            policy_id="block-read",
            policy_version="2",
            description="explicit denial",
            conditions=PolicyConditions(action_types=frozenset({"read"})),
            decision=PolicyEffect.DENY,
        )
    )
    server = Server("contextguard-test-deny")
    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: request,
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
            request_factory=lambda operation, resource, arguments, task_id: request,
        )
        result = await client.call_tool("read_document", {})
    assert result.isError is True
    assert calls == []
    await guard.close()


@pytest.mark.asyncio
async def test_mcp_review_and_evaluator_error_never_reach_remote_tool(tmp_path):
    guard, request, *_ = await production_contextguard(tmp_path / "mcp-status.db")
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
            request_factory=lambda operation, resource, arguments, task_id: request,
        )
        await guard.register_policy(
            Policy(
                policy_id="policy",
                policy_version="2",
                description="review required",
                conditions=PolicyConditions(action_types=frozenset({"read"})),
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
    guard, request, *_ = await production_contextguard(tmp_path / "mcp-input.db")
    server = Server("contextguard-input-check")
    protected = GuardedMCPServer(
        server=server,
        guard=guard,
        request_factory=lambda name, arguments, context: request,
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
    guard, request, *_ = await production_contextguard(tmp_path / "mcp-concurrent.db")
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
            request_factory=lambda operation, resource, arguments, task_id: request,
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
    guard, request, *_ = await production_contextguard(tmp_path / "mcp-resource.db")
    server = Server("contextguard-resource")

    @server.read_resource()
    async def read_resource(uri):
        return "protected resource content"

    async with create_connected_server_and_client_session(server) as session:
        client = GuardedMCPClient(
            client=session,
            guard=guard,
            request_factory=lambda operation, resource, arguments, task_id: request,
        )
        result = await client.read_resource(
            TypeAdapter(AnyUrl).validate_python("file:///document"),
        )
    assert result.contents[0].text == "protected resource content"
    assert client.last_enforcement_result.executor_invoked
    await guard.close()
