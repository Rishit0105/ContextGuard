# ContextGuard v0.6.0 Release Notes

## Overview

ContextGuard v0.6.0 focuses on **security consistency, concurrency safety, authorization integrity, and adversarial resilience** across independent SDK instances, repository connections, and processes sharing a SQLite database.

> **Disclaimer:** This release reflects source review and local/CI automated testing. It is **not** an independently audited, formally verified, or certified production security product.

## Highlights

- **Cross-instance & cross-process execution fence (SQLite schema v4):** Monotonic `security_state.revision` incremented inside every supported repository mutation transaction. `Guard.execute` captures the revision under `authorization_lock` during final revalidation and verifies it in a `BEGIN IMMEDIATE` execution fence before calling the executor.
- **Atomic single-use approvals with concurrent replay tracking:** Approval validity, consumption, and durable `replayed=1` marking execute inside the SQLite execution fence. Concurrent `Guard.execute` calls across SDK instances produce exactly one execution and one `DENY` with `replayed=1`.
- **Consistent policy snapshots:** Active policies reload from SQLite on each pass with a content-addressed SHA-256 `policy_snapshot_id` recorded in decisions, audit events, and newly issued approvals. `Guard.authorization_lock` protects both initial authorization and final revalidation against interleaved policy swaps.
- **Audit integrity, export, and opt-in signed checkpoints:** `verify_chain_report()` runs in a consistent read transaction and checks SHA-256 linkage, Pydantic `AuditEvent` schema validity, and canonical JSON round-trips. Added `export_audit_log()` (with `to_jsonl()`) and opt-in external Ed25519 checkpoint helpers (`AuditCheckpoint`, `create_audit_checkpoint`, `verify_audit_checkpoint`) to detect tail truncation and full-DB rewrites when retained externally.
- **Identity, delegation, provenance, and approval substitution checks:** Enforced issuer-ID and record-ID consistency across credential, task, delegation, approval, and provenance lookups, plus leaf-delegation registration/substitution verification and canonical unpadded Base64 URL decoding.
- **Hardened MCP client/server adapters:** Exact operation-type, tool name/resource URI, canonical argument, destination type/value, and request/action integrity checks before authorization and dispatch. Clears `last_enforcement_result` before each call so failed binding checks never expose stale prior results.
- **Concurrent SQLite initialization retry:** Full WAL + DDL + schema-migration initialization retries bounded `locked`/`busy` errors across simultaneous processes.
- **Expanded test suite:** 134 tests (21 unit, 43 integration, 70 security), including spawned-process tests for approval consumption, revocation races, concurrent audit writers, concurrent DB initialization, and interrupted transactions.

## Breaking / Migration Notes

- Default `ContextGuardConfig.version` is now `"0.6"`; `"0.5"` remains accepted.
- SQLite schema migrates v1, v2, and v3 databases to v4 automatically on initialization (take a backup first).
- MCP request factories must return a valid signed `AuthorizationRequest` bound to the exact tool/resource/arguments/destination being invoked.
- Existing v0.5 approvals without `policy_snapshot_id` remain compatible with their original signing payload.
- See [`docs/migration-v0.6.md`](migration-v0.6.md) for full upgrade instructions.

## Known Limitations

- SQLite is the only backend; the execution fence is a local commitment point, not a distributed transaction with external executors.
- Direct SQL edits bypass `security_state.revision`.
- Audit storage is not WORM or tamper-proof against a database administrator without an independently retained external checkpoint.
- MCP protection applies only to client `call_tool`/`read_resource` and wrapped server `call_tool` handlers.
- See [`docs/limitations.md`](limitations.md) and [`docs/v0.6.0-security-model.md`](v0.6.0-security-model.md).

## Verification

- `python -m pytest -q`: **134 passed** (21 unit, 43 integration, 70 security).
- `ruff check .`: **All checks passed**.
- `mypy src`: **Success: no issues found in 48 source files**.
- Scenario benchmark: **45 records (15 scenarios × 3 runners)** — ContextGuard `prevention=1.000`, `false_positive=0.000`, `false_negative=0.000`, 2 intentional error scenarios reported as `ERROR`.
- Examples: All 9 runnable examples passed.
