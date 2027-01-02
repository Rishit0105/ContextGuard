# Migrating from v0.5 to v0.6

## Package and configuration

The package version is `0.6.0`. Newly constructed `ContextGuardConfig` values default to configuration version `"0.6"`; existing YAML files with version `"0.5"` remain accepted. No configuration option has been removed.

The MCP adapters now enforce request binding. Request factories must produce and sign an `AuthorizationRequest` whose action type is `mcp.call_tool` or `mcp.read_resource`, whose resource is the exact tool name or URI, and whose parameters equal the exact tool arguments (empty for resource reads). When tool arguments include `destination`, it must equal the action destination. Update generic MCP request factories using the helper pattern in `examples/_support.py`.

## SQLite

Schema version 4 adds a durable security revision. Initialization creates the revision table and migrates v1, v2, and v3 databases in place. Migration is idempotent for the schema objects. Keep a normal database backup before changing package versions; ContextGuard does not provide an automated backup/restore workflow.

No approval signature change is required for existing v0.5 approvals: the optional policy snapshot field is omitted from the signing payload when absent. Newly issued approvals include and sign the policy snapshot identifier.

## Execution semantics

The SDK's SQLite repository now fences repository-backed authorization changes committed before the local executor invocation boundary. Direct SQL edits bypass the revision. The fence does not make remote effects transactional and cannot revoke an operation after the fence. See [storage backends](storage-backends.md) and the [security model](v0.6.0-security-model.md).
