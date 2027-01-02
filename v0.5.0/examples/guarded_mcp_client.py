"""Protect an official MCP ClientSession tool call before remote invocation."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import bind_mcp_request, create_demo
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session

from contextguard import GuardedMCPClient


async def main():
    with TemporaryDirectory(prefix="contextguard-mcp-client-") as folder:
        guard, request, _, agent_key = await create_demo(
            database=Path(folder) / "mcp.db",
            action_type="mcp.call_tool",
            resource="read_document",
        )
        server = Server("example-mcp-server")

        @server.list_tools()
        async def list_tools():
            return [
                types.Tool(
                    name="read_document",
                    description="Read one document",
                    inputSchema={"type": "object", "properties": {}},
                )
            ]

        @server.call_tool()
        async def call_tool(name: str, arguments: dict):
            return [types.TextContent(type="text", text="protected MCP result")]

        async with create_connected_server_and_client_session(server) as session:
            client = GuardedMCPClient(
                client=session,
                guard=guard,
                request_factory=lambda operation, resource, arguments, task_id: bind_mcp_request(
                    request, agent_key, operation, resource, arguments
                ),
            )
            result = await client.call_tool("read_document", {})
            print(result.isError, client.last_enforcement_result.execution_status.value)
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())
