# Changelog

## 0.6.0

- Added a durable SQLite security revision and execution fence. Repository-backed credential, delegation, task, issuer, provenance, policy, and approval mutations that commit before the fence invalidate the authorization snapshot across independent connections and processes.
- Made approval verification and consumption part of the same execution-fence transaction when using the SDK's SQLite repository.
- Added cross-instance and spawned-process concurrency tests for approval use, revocation races, audit writers, policy updates, database contention, and execution fencing.
- Added content-addressed policy snapshot evidence, approval binding to policy snapshots, and serialized per-Guard policy evaluation passes.
- Bound MCP tool names, resource URIs, arguments, and applicable destinations to signed authorization requests.
- Added explicit audit verification reports (in a consistent read transaction with schema and canonical JSON checks), `export_audit_log()` / JSONL export, opt-in external Ed25519 signed checkpoints (`AuditCheckpoint`, `create_audit_checkpoint`, `verify_audit_checkpoint`), and execution-aborted/cancelled evidence for interrupted lifecycle paths.
- Hardened `Guard._execute_locked` to capture `security_state.revision` and run final revalidation under `authorization_lock`; updated `commit_execution_fence` to mark `replayed=1` and return `APPROVAL_INVALID` on concurrent approval replay; extended bounded lock/busy retry across full SQLite initialization (WAL, DDL, migrations).
- Enforced record-ID and issuer-ID consistency across credential, task, delegation, approval, and provenance lookups, plus leaf-delegation registration/substitution checks and `ContextGuard.register_policy(..., activate=...)`.
- Hardened MCP adapters to validate request type, integrity digests, and `destination` type, and reset `last_enforcement_result` before each call.
- Added migration, security model, audit integrity, performance, release notes, and updated MCP/concurrency documentation.
- Preserved v0.5 configuration files and approval signature payloads where the optional policy snapshot field is absent.
- This release does not provide a transaction around remote side effects, a default external audit-checkpoint authority, or protection for unsupported MCP operations.

## 0.5.0

- Added an Ed25519 signed credential and agent request-proof flow.
- Added signed delegation and provenance models, lineage validation, and classification propagation.
- Added strict YAML policies, deterministic deny-overrides evaluation, and request-bound approvals with atomic SQLite replay prevention.
- Added versioned SQLite repositories, tamper-evident local audit sequencing, immediate authorization revalidation, and an SDK composition root.
- Added protected adapters around the official MCP Python SDK `ClientSession` and low-level `Server`.
- Added benchmark records and JSON, CSV, and Markdown reports for three runners.
- Documented integration trust boundaries and known limitations.
