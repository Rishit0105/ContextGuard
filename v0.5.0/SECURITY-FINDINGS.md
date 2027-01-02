# ContextGuard v0.6.0 security findings

Scope: implementation review and local tests on `develop/v0.6.0`. This report is not an independent security audit, formal verification, production deployment review, or security certification.

## Fixed findings

### Medium — authorization state could change after final validation in another SDK or process

- **Affected components:** `Guard`, `ContextGuard`, and `SQLiteRepository`.
- **Reproduction evidence:** `test_cross_instance_revocation_after_final_revalidation_blocks_executor`, `test_delegation_revocation_after_final_validation_is_fenced`, `test_policy_update_after_final_validation_is_fenced`, `test_approval_revocation_after_final_validation_is_fenced`, `test_task_context_replacement_after_final_validation_is_fenced`, and `test_processes_consume_one_approval_with_one_winner` use a second SDK/repository or spawned process.
- **Root cause:** v0.5's process-local lock could not coordinate independent writers, and final evaluator reads alone left a stale-state window before executor invocation.
- **Remediation:** schema v4 adds a monotonic `security_state.revision`. Supported repository mutations advance it in the same transaction. `Guard.execute` captures the revision before final authorization and uses `BEGIN IMMEDIATE` to compare it at the execution fence. Approval validity and single-use consumption share that fence transaction.
- **Remaining limitation:** The fence transaction ends before the executor call. Writes after fence commit cannot cancel or roll back a remote effect. Direct SQL or external authorities can bypass revision updates. An external executor requiring stronger ordering must validate its own fencing token.

### Medium — concurrent policy evaluation could use an interleaved shared cache

- **Affected components:** policy evaluators and `PolicyEngine`.
- **Reproduction evidence:** `test_policy_snapshot_is_stable_during_concurrent_authorization` pauses one real authorization pass while another SDK policy update attempts to replace its cache; the update waits until the first pass completes. `test_policy_update_from_second_sdk_is_seen_before_execution` verifies a second SDK's repository update is observed.
- **Root cause:** policy, approval, and obligation evaluators use one mutable engine and previously had no per-Guard full-pass synchronization.
- **Remediation:** policy evaluations reload active repository rows and compute a content-addressed snapshot ID. `Guard.authorization_lock` holds one policy evaluator pass on one engine snapshot. New approvals bind that snapshot ID; legacy approvals without it retain the v0.5 signing payload.
- **Remaining limitation:** A policy update committed after an authorization's policy read can make an advisory `authorize` result stale. `execute` detects supported writes before its fence and refuses invocation. Direct SQL remains outside the contract.

### Medium — MCP request factories could authorize parameters different from those sent

- **Affected component:** `integrations/mcp.py`.
- **Reproduction evidence:** real MCP SDK tests `test_mcp_parameter_mismatch_never_reaches_remote_handler`, `test_mcp_destination_mismatch_and_invalid_signature_fail_closed`, `test_official_mcp_client_and_server_execute_protected_tool_once`, and `test_guarded_mcp_client_protects_resource_reads` exercise actual client/server dispatch.
- **Root cause:** the adapter previously trusted request-factory output without comparing it to the actual dispatched operation.
- **Remediation:** adapters check exact operation type, tool name/resource URI, canonical arguments, and matching `destination` when supplied, before Guard authorization and dispatch.
- **Remaining limitation:** the server wrapper cannot prove that an application has no separate raw handler. Server-side resource access, prompts, sampling, roots, subscriptions, and other unsupported operations remain unprotected.

### Low — signing material accepted permissive Base64 URL encodings

- **Affected components:** credential, task, delegation, provenance, approval, and request-signature verification.
- **Reproduction evidence:** `test_cryptographic_material_requires_canonical_base64url` rejects invalid encodings and verifies valid canonical signatures.
- **Root cause:** standard URL-safe decoder behavior can accept noncanonical or ignored characters.
- **Remediation:** shared decoding validates the URL-safe alphabet and canonical unpadded encoding; issuer and credential public keys are validated as 32-byte Ed25519 keys.
- **Remaining limitation:** cryptographic trust still depends on correct issuer onboarding, private-key custody, and host administration.

### Low — failed execution-fence acquisition could leave only a started audit event

- **Affected components:** gateway and audit lifecycle.
- **Reproduction evidence:** `test_execution_fence_failure_records_interrupted_audit_lifecycle` injects a fence storage error and verifies `execution_started` followed by `execution_aborted`, an `ERROR` decision, and zero executor calls.
- **Root cause:** the gateway wrote the start event before the final atomic fence but did not previously record the failed transition.
- **Remediation:** stale and failed fence outcomes attempt an explicit abort event. A failure to append that event is retained in structured post-execution error information.
- **Remaining limitation:** process termination or a failed audit store can still leave an incomplete lifecycle. Audit evidence cannot establish the eventual state of a remote effect.

## Confirmed limitations and accepted risks

### Informational — local audit chain is not anchored outside SQLite

- **Affected component:** SQLite audit repository.
- **Evidence:** audit tests cover payload tampering, interior deletion, independent concurrent writers, and the tail-truncation limitation.
- **Remediation:** `verify_chain_report()` supplies structured failure diagnostics; documentation states the trust boundary.
- **Remaining limitation:** a database writer can rewrite every event and hash or truncate the tail. There is no external signed checkpoint or WORM store.

### Informational — identity trust and key custody are host responsibilities

- **Affected components:** principal authentication, issuer registry, credential/delegation revocation, and signing keys.
- **Evidence:** the default SDK authenticator rejects principals, and tests verify self-asserted authentication is not accepted.
- **Remediation:** the security model documents application-provided authentication, explicit issuer enrollment, and repository-backed revocation.
- **Remaining limitation:** ContextGuard does not supply a CA, principal identity provider, administrator authorization, or key vault.

### Informational — authorization-to-execution does not transact with a remote side effect

- **Affected components:** gateway and external executor.
- **Evidence:** revision-fence tests prove writes that commit before the fence prevent invocation. `test_sdk_revocation_is_ordered_at_executor_invocation_boundary` and the cancellation test exercise the local boundary.
- **Remediation:** the local fence is documented as the invocation commitment point; the gateway does not retry failed or cancelled operations.
- **Remaining limitation:** after fence commit, revocation cannot cancel an operation already entering a remote executor. A process crash can leave an unknown external outcome.

### Informational — policy snapshot serialization costs throughput

- **Affected components:** `Guard.authorization_lock` and policy evaluation.
- **Evidence:** a same-harness 30-operation local comparison measured concurrent same-instance throughput at 25.39 ops/s on v0.5.0 and 11.52 ops/s on v0.6.0, under Python 3.13.5, Windows 11, SQLite 3.49.1, concurrency 4.
- **Remediation:** retain a per-Guard evaluator lock so one authorization pass uses a consistent policy snapshot; performance report makes the tradeoff visible.
- **Remaining limitation:** this small local sample is not statistically significant. Optimize only with a replacement snapshot design that preserves the tested consistency property.

## Additional findings fixed during final v0.6.0 hardening

### Medium — execution revalidation read revision and ran evaluators outside `authorization_lock`

- **Affected component:** `enforcement/gateway.py` (`Guard._execute_locked`).
- **Reproduction evidence:** `test_execute_revalidation_holds_authorization_lock_against_concurrent_authorize` pauses final revalidation and verifies a concurrent `authorize()` waits until revalidation releases `authorization_lock`.
- **Root cause:** Initial `authorize()` acquired `authorization_lock`, but `execute()`'s `security_revision()` read and `refreshed = await engine.authorize(request)` did not, leaving a window for a concurrent `authorize()` on the same instance to replace `PolicyEngine.policies`.
- **Remediation:** Wrapped both `security_revision()` and final `engine.authorize(request)` inside `async with self.authorization_lock:` (lock order `execution_lock -> authorization_lock`, matching `ContextGuard.register_policy`).

### Medium — concurrent `execute()` approval replay reported `STALE` without setting `replayed=1`

- **Affected component:** `storage/sqlite.py` (`SQLiteRepository.commit_execution_fence`).
- **Reproduction evidence:** `test_concurrent_execute_same_approval_across_two_sdks_marks_replay` and `test_concurrent_execute_same_approval_at_fence_boundary_marks_replay` launch two SDK instances against the same approval via a barrier and assert one `SUCCEEDED`, one `DENY`, and `is_approval_replayed(...) is True` (with the fence-boundary test deterministically asserting `approval_replayed_or_revoked`).
- **Root cause:** Checking `security_state.revision != expected_revision` before checking `approvals.consumed == 1` caused racing replays to return `STALE` (`ERROR`) instead of recording replay state.
- **Remediation:** Inside `BEGIN IMMEDIATE`, check `row["consumed"]` first, mark `replayed=1`, increment revision, and return `APPROVAL_INVALID`. Unconsumed revoked approvals continue to hit the revision check (`STALE`/`ERROR`).

### Medium — database initialization retried locks only for `PRAGMA journal_mode=WAL`

- **Affected component:** `storage/sqlite.py` (`SQLiteRepository._initialize`).
- **Reproduction evidence:** `test_processes_concurrent_database_initialization_succeeds` spawns three processes calling `initialize()` simultaneously on a new database file.
- **Remediation:** Wrapped WAL pragma, idempotent DDL, and `BEGIN IMMEDIATE` schema/state migration inside a bounded retry loop for `locked`/`busy` `OperationalError`s up to `self.timeout`.

### Low — record-substitution checks lacked explicit ID consistency assertions

- **Affected components:** `identity/evaluators.py`, `approval/service.py`, `provenance/service.py`.
- **Reproduction evidence:** `test_credential_row_substitution_and_delegation_checks` and `test_missing_unknown_untrusted_and_substituted_provenance_rejected`.
- **Remediation:** Verified returned record and issuer IDs match requested IDs across credential, task, delegation, approval, and provenance lookups, and verified leaf delegations are registered and match stored payloads.

### Low — MCP failed binding checks could leave stale `last_enforcement_result`

- **Affected component:** `integrations/mcp.py`.
- **Reproduction evidence:** `test_mcp_server_binding_unregistered_tool_and_raw_handler_override` and `test_mcp_resource_denial_and_scope_mismatch_block_server`.
- **Remediation:** Reset `last_enforcement_result = None` before request construction and verify `AuthorizationRequest` type, request/action integrity digests, and `destination` type (`str | None`).

### Low — audit verifier checked hash links without validating event schema or canonical JSON

- **Affected components:** `audit/events.py`, `storage/sqlite.py`.
- **Reproduction evidence:** `test_audit_chain_rejects_corrupt_and_noncanonical_payload_even_with_valid_hashes`, `test_audit_export_and_jsonl_include_schema_and_chain_metadata`, and `test_external_signed_checkpoint_detects_truncation_rewrite_and_rotation`.
- **Remediation:** `verify_chain_report()` runs in a read transaction and validates hash links, `AuditEvent` schema, and canonical JSON round-trips. Added `export_audit_log()` (with `to_jsonl()`) and opt-in external Ed25519 checkpoint helpers (`AuditCheckpoint`, `create_audit_checkpoint`, `verify_audit_checkpoint`).

## Validation evidence

- Full suite: **134 passed** (21 unit, 43 integration, 70 security).
- Concurrency/process tests: spawned-process approval consume-once, approval revoke race, concurrent audit writers, concurrent DB initialization, interrupted transaction rollback, and two-SDK execution fence tests all passed.
- Audit integrity tests: payload/hash/link tampering, deletion/insertion/reordering, corrupt/non-canonical JSON, rollback on lock contention, JSONL export, and external signed checkpoint truncation/rewrite/rotation all passed.
- Ruff: passed. Mypy: passed for 48 source files.
- Scenario benchmark: 45 records (15 scenarios × 3 runners); ContextGuard `prevention=1.000`, `false_positive=0.000`, `false_negative=0.000`.
- Performance benchmark: measured on Python 3.13.5, Windows 11, SQLite 3.49.1; see [docs/performance.md](docs/performance.md).
- Examples: all 9 runnable examples passed.

All test evidence above is local and does not establish production-grade security or independent certification.
