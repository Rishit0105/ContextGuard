# Audit integrity, export, and signed checkpoints

ContextGuard stores typed `AuditEvent` records (`event_schema_version = 1`) in SQLite. Each append uses `BEGIN IMMEDIATE`, reads the previous event hash, serializes the event to canonical JSON (`sort_keys=True`, `separators=(",", ":")`, `allow_nan=False`), computes `SHA-256(previous_hash + payload)`, and inserts the payload, previous hash, and event hash in one write transaction. Concurrent writers using independent repository instances or separate processes are serialized by SQLite's writer lock.

## Verification and export

- `verify_chain()` returns a boolean for backward compatibility.
- `verify_chain_report(*, checkpoint=None, checkpoint_public_key=None)` runs inside a single read transaction (`BEGIN`) and returns an `AuditVerificationReport` with `valid`, `events_checked`, `first_invalid_sequence`, `failure_reason`, `head_hash`, `last_sequence`, and `checkpoint_verified`.
- For every stored row, verification checks:
  1. `previous_hash` and SHA-256 `event_hash` continuity (`hash_link_or_payload_mismatch`).
  2. Pydantic `AuditEvent` schema validity (`corrupt_event_payload`).
  3. Canonical JSON serialization round-trip (`noncanonical_event_payload`).
- `export_audit_log(*, checkpoint=None, checkpoint_public_key=None)` returns a versioned `AuditExport` (`export_schema_version = 1`) containing the verification report, event count, sequence/hash head metadata, and typed `AuditRecord` entries. Call `export.to_jsonl()` to emit canonical JSON lines for external archival or offline inspection.

Without an external checkpoint, the verifier detects modified payloads, altered hashes/links, corrupt or non-canonical payloads, forged insertions that break linkage, reordering, and interior event deletion when a later event remains.

## Opt-in external signed checkpoints

The local SHA-256 chain begins from an all-zero predecessor and resides in the same SQLite database as its events. Without an external anchor, tail truncation yields a shorter chain that still verifies, and a database administrator with write access can rewrite every payload and hash.

To detect tail truncation and full-database rewrites, ContextGuard provides opt-in Ed25519 checkpoint helpers (`AuditCheckpoint`, `create_audit_checkpoint`, `verify_audit_checkpoint`):

- **Signing authority:** An external checkpoint service or operator process distinct from the SQLite database writer. ContextGuard does not provision a signing service or default key.
- **Key ownership:** The operator owns the Ed25519 checkpoint signing private key outside the SQLite database and agent runtime. Private keys must never be stored in audit rows, requests, or repository configuration.
- **Public-key trust:** Verifiers obtain the trusted checkpoint public key (canonical unpadded Base64 URL-encoded 32-byte Ed25519 key) from an out-of-band configuration or trust store, not from the database being audited.
- **Checkpoint creation:** Call `create_audit_checkpoint(report_or_export, issuer_id=..., key_id=..., signing_key=...)` over a valid `AuditVerificationReport` or `AuditExport`. Creation refuses invalid chains (`cannot_checkpoint_invalid_audit_chain`). Store the resulting signed `AuditCheckpoint` outside the database (for example, append-only object storage or an external log).
- **Checkpoint rotation:** Tag each checkpoint with its `key_id`. To rotate keys, generate a new Ed25519 keypair, sign a fresh checkpoint over the verified chain head with the new `key_id`, retain historical public keys mapped by `key_id` for verifying older checkpoints, and retire the old signing key once superseded.
- **Verification:** Pass `checkpoint=` and `checkpoint_public_key=` to `verify_chain_report()` or `export_audit_log()`. The verifier checks the Ed25519 signature (`checkpoint_signature_invalid`), confirms the chain was not truncated before `checkpoint.event_count` (`audit_tail_truncated_before_checkpoint`), and confirms the event at `checkpoint.event_count` matches `checkpoint.last_sequence` and `checkpoint.head_hash` (`checkpoint_head_mismatch`). Additional events appended *after* a valid checkpoint remain accepted.
- **Missing checkpoint handling:** When `checkpoint` is omitted, `checkpoint_verified` is `None` and verification establishes local chain consistency only. When `checkpoint` is provided without `checkpoint_public_key` (or with an invalid signature), verification fails closed with `valid=False`, `checkpoint_verified=False`, and `failure_reason="checkpoint_signature_invalid"`.
- **Compromised key limitations:** If the checkpoint signing private key is compromised, an attacker who also controls the SQLite database can rewrite the database and forge matching checkpoints. Signed checkpoints do not make the SQLite file immutable (WORM) and cannot protect against a compromised host controlling both the database and the checkpoint signing key.

## Execution lifecycle evidence

Execution audit events distinguish `authorization_decision`, `execution_started`, `execution_completed`, `execution_failed`, `execution_aborted`, and `execution_cancelled` where the gateway can persist them. A hard process crash or audit storage outage can still leave an incomplete lifecycle; audit records describe local observations and do not prove a remote external system's final state.
