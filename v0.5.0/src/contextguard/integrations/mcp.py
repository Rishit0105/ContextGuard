"""Protected adapters around the official MCP Python SDK session and low-level server."""

from __future__ import annotations

import inspect
from collections.abc import Callable
from copy import deepcopy

from mcp import types
from mcp.client.session import ClientSession
from mcp.server.lowlevel import Server

from ..core.request import AuthorizationRequest, canonical
from ..enforcement.result import EnforcementResult, ExecutionStatus


def _blocked_result(message: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=message)], isError=True
    )


def _validate_request_binding(
    request: AuthorizationRequest,
    *,
    action_type: str,
    resource: str,
    arguments: dict,
) -> None:
    if not isinstance(request, AuthorizationRequest):
        raise TypeError("mcp_authorization_request_invalid_type")
    if not request.integrity_valid() or not request.action.fingerprint_valid():
        raise ValueError("mcp_authorization_request_integrity_invalid")
    if (
        request.action.action_type != action_type
        or request.action.resource != resource
        or canonical(request.action.parameters) != canonical(arguments)
    ):
        raise ValueError("mcp_authorization_request_binding_mismatch")
    if "destination" in arguments and (
        not isinstance(arguments["destination"], (str, type(None)))
        or request.action.destination != arguments["destination"]
    ):
        raise ValueError("mcp_authorization_destination_mismatch")


class GuardedMCPClient:
    """Calls a real MCP ClientSession only after a request factory and Guard authorize."""

    def __init__(self, *, client: ClientSession, guard, request_factory: Callable):
        self._client = client
        self._guard = guard
        self._request_factory = request_factory
        self.last_enforcement_result: EnforcementResult | None = None
        self.enforcement_results: list[EnforcementResult] = []

    async def list_tools(self, cursor: str | None = None):
        return await self._client.list_tools(cursor=cursor)

    async def _request(
        self, operation: str, resource: str, arguments: dict, task_id: str | None
    ):
        value = self._request_factory(operation, resource, arguments, task_id)
        return await value if inspect.isawaitable(value) else value

    async def call_tool(
        self,
        name: str,
        arguments: dict | None = None,
        *,
        task_id: str | None = None,
        **kwargs,
    ):
        args = deepcopy(arguments or {})
        self.last_enforcement_result = None
        try:
            request = await self._request(
                "mcp.call_tool", name, deepcopy(args), task_id
            )
            _validate_request_binding(
                request,
                action_type="mcp.call_tool",
                resource=name,
                arguments=args,
            )
        except Exception as exc:  # noqa: BLE001 - malformed request context must fail closed
            return _blocked_result(
                f"ContextGuard request construction failed ({type(exc).__name__})"
            )
        self.last_enforcement_result = await self._guard.execute(
            request=request,
            executor=lambda _action: self._client.call_tool(
                name, arguments=args, **kwargs
            ),
        )
        self.enforcement_results.append(self.last_enforcement_result)
        result = self.last_enforcement_result
        if result.execution_status == ExecutionStatus.SUCCEEDED:
            return result.value
        decision = result.decision.status.value
        return _blocked_result(
            f"ContextGuard blocked or failed MCP tool call ({decision})"
        )

    async def read_resource(self, uri, *, task_id: str | None = None):
        resource = str(uri)
        self.last_enforcement_result = None
        try:
            request = await self._request("mcp.read_resource", resource, {}, task_id)
            _validate_request_binding(
                request,
                action_type="mcp.read_resource",
                resource=resource,
                arguments={},
            )
        except Exception as exc:  # noqa: BLE001 - malformed request context must fail closed
            return _blocked_result(
                f"ContextGuard request construction failed ({type(exc).__name__})"
            )
        self.last_enforcement_result = await self._guard.execute(
            request=request,
            executor=lambda _action: self._client.read_resource(uri),
        )
        self.enforcement_results.append(self.last_enforcement_result)
        result = self.last_enforcement_result
        if result.execution_status == ExecutionStatus.SUCCEEDED:
            return result.value
        return _blocked_result(
            f"ContextGuard blocked or failed MCP resource read ({result.decision.status.value})"
        )


class GuardedMCPServer:
    """Registers a single guarded MCP call_tool dispatch boundary on the official Server."""

    def __init__(self, *, server: Server, guard, request_factory: Callable):
        self._server = server
        self._guard = guard
        self._request_factory = request_factory
        self.last_enforcement_result: EnforcementResult | None = None
        self.enforcement_results: list[EnforcementResult] = []
        self._protected_handlers: dict[str, Callable] = {}
        self._server.call_tool()(self._dispatch)

    def list_tools(self, handler: Callable):
        """Register tool metadata using the SDK's standard list_tools decorator."""
        return self._server.list_tools()(handler)

    async def _dispatch(self, name: str, arguments: dict | None):
        args = deepcopy(arguments or {})
        self.last_enforcement_result = None
        try:
            context = self._server.request_context
            request = self._request_factory(name, deepcopy(args), context)
            if inspect.isawaitable(request):
                request = await request
            _validate_request_binding(
                request,
                action_type="mcp.call_tool",
                resource=name,
                arguments=args,
            )
        except Exception as exc:  # noqa: BLE001 - malformed transport context must fail closed
            return _blocked_result(
                f"ContextGuard request construction failed ({type(exc).__name__})"
            )

        handler = self._protected_handlers.get(name)
        if handler is None:
            return _blocked_result(
                "ContextGuard has no registered protected handler for this tool"
            )
        self.last_enforcement_result = await self._guard.execute(
            request=request,
            executor=lambda _action: handler(name, args),
        )
        self.enforcement_results.append(self.last_enforcement_result)
        result = self.last_enforcement_result
        if result.execution_status == ExecutionStatus.SUCCEEDED:
            return result.value
        return _blocked_result(
            f"ContextGuard blocked or failed MCP tool call ({result.decision.status.value})"
        )

    def register_handler(self, name: str, handler: Callable) -> None:
        if not name or name in self._protected_handlers:
            raise ValueError("duplicate_or_empty_protected_tool_name")
        self._protected_handlers[name] = handler

    async def run(self, *args, **kwargs):
        # Register last so the MCP SDK routes CallToolRequest through this boundary.
        self._server.call_tool()(self._dispatch)
        return await self._server.run(*args, **kwargs)
