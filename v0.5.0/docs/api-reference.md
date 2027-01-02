# API reference

Public package exports include:

- `ContextGuardConfig.from_file(path)` and `ContextGuard.create(config, principal_authenticator=...)`.
- `ContextGuard.authorize(request)` and `ContextGuard.execute(request=..., executor=...)`.
- Immutable request, task, identity, decision, policy, provenance, and approval models.
- `issue_credential`, `sign_request`, `sign_task`, and `sign_delegation` signing helpers.
- `SQLiteRepository` as a persistent implementation of the repository contracts, including `verify_chain_report(...)` and `export_audit_log(...)`.
- `AuditEvent`, `AuditRecord`, `AuditExport`, `AuditVerificationReport`, `AuditCheckpoint`, `create_audit_checkpoint`, and `verify_audit_checkpoint`.
- `GuardedMCPClient` and `GuardedMCPServer` for the documented MCP tool/resource paths.
- `python -m contextguard.benchmarks run --all --output PATH`, `python -m contextguard.benchmarks performance --iterations N --concurrency M --output PATH`, and the `contextguard benchmark` console command.

`ContextGuard.create` owns repository initialization. Call `await guard.close()` on shutdown. It accepts an application authenticator, a repository instance, or a full evaluator tuple for controlled integrations. The production evaluator names are required even when a tuple is injected, and each must remain mandatory. Lower-level `AuthorizationEngine` can be composed independently, so callers of that API are responsible for configuring equivalent mandatory checks.

Execution results distinguish policy decision from invocation and execution status. Error text is generic; exception classes and stages are retained. `EnforcementResult.execution_blocked` is true only for completed DENY plus no executor call.
