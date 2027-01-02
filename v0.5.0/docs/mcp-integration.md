# MCP integration

The adapters wrap the official MCP Python SDK (`ClientSession` and low-level `Server`). Both require a `request_factory`; it must build a canonical request from trusted application identity and task state. Tool arguments and tool descriptions are not authentication evidence. Before authorization and dispatch, the adapter validates that the returned value is an `AuthorizationRequest` with valid request/action integrity digests, exact operation type, tool name/resource URI, and canonical argument mapping sent to MCP. If arguments include `destination`, it must be `str | None` and match `action.destination`. Each call resets `last_enforcement_result` to `None` before running the request factory so a failed binding check never leaves a stale prior outcome. Mutable argument dictionaries are copied before the factory and executor see them. Factories that reused a generic unrelated `ActionRequest` must build and sign an operation-specific request.

```python
guarded = GuardedMCPClient(
    client=session,
    guard=guard,
    request_factory=build_request_from_authenticated_session,
)
result = await guarded.call_tool("search", {"query": "..."}, task_id="task-1")
```

`GuardedMCPClient.list_tools` uses the session for discovery. `call_tool` and `read_resource` require authorization. Client actions must use `mcp.call_tool` or `mcp.read_resource` as `action_type`; `resource` must equal the exact tool name or URI; and `parameters` must equal the exact tool argument mapping (empty for resource reads). The request must be agent-signed after those fields are set. This binding is checked by the adapter and then verified by the normal authorization engine.

For a server, construct `GuardedMCPServer` with an official `Server`, register tool descriptions with `list_tools`, and register business handlers with `register_handler`. Its dispatcher passes each actual `CallToolRequest` to Guard before calling the handler. Install the wrapper after any raw server call handler registrations and route serving through `GuardedMCPServer.run`; do not expose an unguarded call handler as an alternate path.

Coverage is limited to these paths:

- Client `call_tool` and client `read_resource` calls routed through `GuardedMCPClient` are authorized.
- Client `list_tools` discovery is passed through without authorization; it reveals whatever the remote server exposes.
- Server tool calls routed through the wrapper's registered dispatcher are authorized.
- Server-side resource reads, prompts, sampling, roots, subscriptions/notifications, and other MCP capabilities are not implemented by this guard and must not be described as protected.
- Server tool discovery is registered through the official `list_tools` decorator but is not an authorization-gated operation.

The application must serve through the wrapper and must not register or expose a parallel raw handler. This library cannot prove the absence of an alternate server path. Transport authentication must be verified by the application request factory. MCP result errors intentionally contain only a generic ContextGuard status.
