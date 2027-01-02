# Changelog

All notable changes to this project will be documented in this file.

## [0.6.0] - 2027-01-02

- Added cross-instance SQLite revision fencing (schema v4) for authorization-to-invocation consistency, concurrent approval replay marking, and full-initialization lock retry.
- Added policy snapshot identifiers, serialized per-Guard authorization and revalidation locking, and `register_policy(..., activate=...)`.
- Added canonical audit verification diagnostics, JSONL export (`export_audit_log()`), and opt-in external Ed25519 signed checkpoints (`create_audit_checkpoint` / `verify_audit_checkpoint`).
- Added record/issuer ID substitution checks, leaf-delegation verification, canonical Base64 URL checks, and stricter MCP request binding.
- Expanded test suite to 134 passing tests (21 unit, 43 integration, 70 security), including spawned-process concurrency, failure-injection, audit integrity, policy hardening, and adversarial MCP tests.
- Release notes: [`v0.5.0/docs/release-notes-v0.6.0.md`](v0.5.0/docs/release-notes-v0.6.0.md). Not pushed or tagged yet pending release acceptance.

## [0.3.1] - 2026-11-16

### Added
- Trusted provenance creation through `TrustedProvenanceService`; direct `ProvenanceStore.add` is no longer an authority-creation path.
- Recursive lineage validation for provenance classification, including missing-parent, corruption, cycle, multi-parent, and downgrade checks.
- Gateway propagation of verified classification and provenance identifiers into contextual policy evaluation.
- Fail-closed `PolicyObligationRegistry`, immutable policy snapshots, policy history/activation/deactivation/rollback, and structured parser failures.
- Twelve versioned research-gym fixtures, three baseline decision runners, and raw-count/percentage metrics.

### Changed
- Policy operands are recursively frozen and restricted to JSON-compatible values; `exists` now tests presence rather than truthiness.
- Documentation distinguishes architectural separation from process isolation and simulated benchmarks from real agent experiments.

## [0.3.0] - 2026-11-16

### Added
- Deterministic YAML contextual policies, typed Pydantic parsing, supported-field/operator validation, deny-overrides composition, structured decisions, version checks, obligations, and dry-run simulation.
- ContextGuard Agent Gym scenario foundation with fixed adversarial scenarios; no benchmark results are claimed.

### Changed
- The gateway can enforce a configured contextual policy in addition to the established contextual authorization engine.

## [0.2.5] - 2026-11-16

### Added
- Trusted classification service, immutable provenance records, SQLite lineage storage, integrity fingerprints, restrictive aggregation, and explicit declassification authorization.
- Provenance-aware outbound information-flow checks: missing, unknown, restricted, and confidential provenance fail closed for external transfer.

## [0.2.4] - 2026-11-16

### Added
- Derived and normalized email recipient sets from `to`, `cc`, and `bcc`; every actual recipient is allowlist-checked and bound into the canonical action.
- Canonical filesystem resource validation with relative/traversal, drive, UNC, and symlink-escape rejection, plus explicit resource-access defaults.
- Operation-aware adapters and end-to-end tests that verify exact executor inputs.
- Duplicate schema registration protection, versioned explicit replacement, and replacement audit events.

### Changed
- `ExecutionGateway.register_tool` now requires `(tool, operation, executor)` and adapters receive immutable validated arguments.
- Empty `allowed_resources` now denies resource operations; `allow_unrestricted_resources=True` is the explicit migration escape hatch.

## [0.2.3] - 2026-11-16

### Added
- Separated `HumanAuthenticator`, `ApprovalInterface`, `ApprovalService`, and `ApprovalAuthority`; approval records now fingerprint the exact action and task context presented to the human.
- Added a trusted local interactive approval adapter for research use, schema argument/version validation, fail-closed recipient authorization, and concurrent gateway exactly-once tests.
- Documented the in-process trust boundary, audit-log limits, production controls, and migration path.

### Changed
- Removed caller-supplied identity strings and standalone boolean consent from approval issuance.
- Registered operation schemas, rather than caller labels, now determine external and destructive classification.
- Stopped exposing the approval service/token store through the authority's public facade.

## [0.2.2] - 2026-11-14

### Added
- **Trusted Human Approval Authority**: Created a separate `ApprovalAuthority` component to decouple policy evaluation from approval issuance (C-01).
- **Tool Semantic Schemas**: Introduced `SchemaRegistry` to derive risk (destructive, external) from authoritative tool definitions rather than trusting agent claims (H-01).
- **Deep Immutable Context**: Implemented `FrozenDict` for recursive immutable JSON representations of action arguments and context metadata (H-03).
- **Safe Approval Consumption**: Separated token `inspect` (verification) from `redeem` (atomic consumption) to prevent burning valid tokens on mismatched action attempts (H-04).
- **Comprehensive Adversarial Tests**: Added tests for approval spoofing, risk misclassification, unclassified tools, and nested mutation.

### Changed
- **Strict Source Verification**: Replaced placeholder source tests with strict assertions that modifying source after approval causes rejection (H-02).
- **Execution from Snapshot**: Gateway now executes strictly using the immutable snapshot from the signed payload.

## [0.2.1] - 2026-11-13

### Added
- **Adversarial Security Tests**: Added 12 regression/adversarial test cases covering token tampering, replays, and bypasses.
- **User Identity Binding**: `user_id` is now a first-class field in both context and action models, cryptographically bound into approval tokens (H-02).
- **Deep Immutability & JSON Validation**: Enforced JSON-serializability and deep copying for action arguments and metadata (H-03).
- **Trusted Approval Authority**: Explicit separation between policy evaluation and token issuance (H-01).

### Changed
- **Removed Authorization Bypass**: Deleted the legacy `approved=True` parameter; all `REVIEW` decisions now require a valid token (C-01).
- **Hardened Signature Verification**: Fixed verification to check presented signature against computed HMAC using constant-time comparison (C-02).
- **Improved Execution Integrity**: Execution now uses validated snapshots from token payloads rather than caller-provided objects to prevent TOCTOU (H-04).
- **Hardened Secret Management**: Enforced 32-byte minimum secret key strength (D-03).

## [0.2.0] - 2026-11-13

### Added
- **Cryptographic Approval Tokens**: Introduced single-use HMAC-SHA256 tokens for `REVIEW` decisions.
- **Single-Use Enforcement**: Atomic redemption logic via SQLite store to prevent token replay attacks.
- **Execution Gateway (v2)**: Enhanced `ExecutionGateway` to validate tokens against exact action payloads (args, resource, task context).
- **Task Context Immutability**: Defensive copying of task context state during token issuance.
- **Expiration Support**: TTL enforcement for approval tokens.
- **Cross-Platform Secret Management**: Secure storage for signing keys on Windows and POSIX systems.

### Changed
- Refactored `PolicyEngine` to emit `approval_token` on review-required decisions.
- Updated `ExecutionGateway` to enforce token redemption for `REVIEW` outcomes.

## [0.1.0] - 2026-11-12

### Added
- Initial research prototype.
- Typed `ActionRequest` and `TaskContext` models.
- Fail-closed deterministic policy engine.
- Tool allowlists and resource scope checks.
- Audit logging (JSONL).
