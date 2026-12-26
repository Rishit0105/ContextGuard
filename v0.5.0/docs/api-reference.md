# API reference

Public package exports include:

- `ContextGuardConfig.from_file(path)` and `ContextGuard.create(config, principal_authenticator=...)`.
- `ContextGuard.authorize(request)` and `ContextGuard.execute(request=..., executor=...)`.
- Immutable request, task, identity, decision, policy, provenance, and approval models.
- `issue_credential`, `sign_request`, `sign_task`, and `sign_delegation` signing helpers.
- `SQLiteRepository` as a persistent implementation of the repository contracts.
- `GuardedMCPClient` and `GuardedMCPServer` for the documented MCP tool/resource paths.
- `python -m contextguard.benchmarks run --all --output PATH` and the `contextguard benchmark run` console command.

`ContextGuard.create` owns repository initialization. Call `await guard.close()` on shutdown. It accepts an application authenticator, a repository instance, or a full evaluator tuple for controlled integrations. The production evaluator names are required even when a tuple is injected, and each must remain mandatory. Lower-level `AuthorizationEngine` can be composed independently, so callers of that API are responsible for configuring equivalent mandatory checks.

Execution results distinguish policy decision from invocation and execution status. Error text is generic; exception classes and stages are retained. `EnforcementResult.execution_blocked` is true only for completed DENY plus no executor call.
