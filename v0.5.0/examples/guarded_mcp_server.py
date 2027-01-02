"""Protect the actual official MCP server tool dispatch boundary."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from _support import bind_mcp_request, create_demo
from mcp import types
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_connected_server_and_client_session

from contextguard import GuardedMCPServer


async def main():
    with TemporaryDirectory(prefix="contextguard-mcp-server-") as folder:
        guard, request, _, agent_key = await create_demo(
            database=Path(folder) / "mcp.db",
            action_type="mcp.call_tool",
            resource="read_document",
        )
        server = Server("example-protected-server")
        protected = GuardedMCPServer(
            server=server,
            guard=guard,
            request_factory=lambda tool_name, arguments, trusted_transport_context: bind_mcp_request(
                request,
                agent_key,
                "mcp.call_tool",
                tool_name,
                arguments,
            ),
        )

        @protected.list_tools
        async def list_tools():
            return [
                types.Tool(
                    name="read_document",
                    description="Read one document",
                    inputSchema={"type": "object", "properties": {}},
                )
            ]

        async def read_document(tool_name: str, arguments: dict):
            return {"result": "protected MCP server result"}

        protected.register_handler("read_document", read_document)
        async with create_connected_server_and_client_session(server) as session:
            result = await session.call_tool("read_document", {})
            print(
                result.isError, protected.last_enforcement_result.execution_status.value
            )
        await guard.close()


if __name__ == "__main__":
    asyncio.run(main())
