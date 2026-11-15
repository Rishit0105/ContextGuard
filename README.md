# ContextGuard

**Context-aware runtime authorization for autonomous AI agents.**

ContextGuard is an independent open-source research and engineering project exploring how an agent's proposed tool actions can be checked against the user's original task, resource scope, data-sharing constraints, and contextual rules *before* execution.

> Status: early research prototype (v0.3.0). Not production security software.

## Why it exists

Tool permissions answer whether an agent can call a tool. ContextGuard explores whether a particular action is appropriate for the current task and context. It is motivated by research on contextual integrity and contextual agent security, including:

- [Google Research: Open and Emergent Problems in Agentic Privacy and Security: A Contextual Angle](https://research.google/blog/open-and-emergent-problems-in-agentic-privacy-and-security-a-contextual-angle/)
- [Contextual Agent Security: A Policy for Every Purpose (HOTOS 2025)](https://research.google/pubs/context-is-key-for-agent-security/)

This project is an independent implementation inspired by public research. It is not affiliated with or endorsed by Google, and it does not reproduce Google's internal systems.

## Current prototype (v0.3.0)

- Typed task and action models with deep immutability (`FrozenDict`).
- Deterministic, fail-closed policy evaluation using tool semantic schemas.
- **Trusted local approval flow**: `HumanAuthenticator`, `ApprovalInterface`, `ApprovalService`, and `ApprovalAuthority` have distinct roles. A bare identity string or a boolean cannot issue approval.
- **Cryptographic approval tokens (HMAC-SHA256)** bound to exact action snapshots and task context fingerprints.
- **Inspect vs Consume separation**: token verification does not burn valid approvals on mismatched action attempts.
- **Atomic single-use token redemption** via SQLite store.
- Operation-aware execution adapters receive the exact validated operation and immutable arguments.
- Email recipients are derived from normalized `to`/`cc`/`bcc` arguments; every actual recipient must be approved.
- Filesystem paths are canonicalized, checked against approved directory boundaries, and passed to adapters only after validation.
- Trusted SQLite provenance tracks source, transformations, parent lineage, restrictive classification aggregation, and integrity fingerprints.
- Optional YAML contextual policies use a deterministic, default-deny, deny-overrides condition language and can impose gateway review obligations.
- Append-only JSONL audit events (not tamper-evident logging).
- Full adversarial test suite covering token tampering, replays, misclassification, and concurrency.

## Quick start

Requires Python 3.13+.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
python examples/basic_usage.py
```

## Security design principles

1. **Fail closed:** missing or mismatched task context or unclassifiable tool schemas must not authorize an action.
2. **Independent enforcement:** the agent's explanation and self-proclaimed risk classifications are not authorization evidence.
3. **Least agency:** task-specific tool and resource scopes are explicit.
4. **Approval is narrow & trusted:** human approval applies to one exact proposed action and must be issued by a trusted authority.
5. **Auditability:** policy decisions and execution outcomes are recorded.
6. **No false security claims:** this prototype does not provide OS-level sandboxing, race-free filesystem isolation, or production-grade external identity authentication.

## Security assumptions and limitations

The local authenticator and console approval adapter trust the interactive local OS session. They are suitable only for a single-operator research prototype. They do not provide MFA, SSO, out-of-band confirmation, or a security boundary against arbitrary code in the same Python process. In particular, Python object separation does not prevent in-process code from bypassing the gateway or inspecting private state.

Audit records are appended to a JSONL file. “Append-only” describes the writer's normal behavior only: a user or compromised process can alter, truncate, or replace the file. ContextGuard does not currently implement or claim cryptographic audit integrity. See [trust assumptions](docs/TRUST_ASSUMPTIONS.md) and the [threat model](docs/THREAT_MODEL.md).

## Migration notes for v0.2.5 and v0.3.0

- Replace `issue_approval(..., approver_id=..., explicit_user_consent=True)` with an `ApprovalAuthority` configured with an `ApprovalInterface`, then call `issue_approval(action, context)`.
- Custom approval UIs must return an `ApprovalRecord.approved(action, context, authenticated_human)` only after showing that exact action and context to the authenticated operator.
- `ActionRequest.external` and `.destructive` are no longer trusted classifications; registered operation schemas determine those facts.
- Register adapters as `gateway.register_tool(tool, operation, executor)`. The executor receives `(operation, immutable_arguments)`, not caller-controlled keyword arguments.
- File operations require both `ActionRequest.resource` and `arguments["path"]` to identify the same canonical path. Empty `allowed_resources` denies filesystem access; use `allow_unrestricted_resources=True` only for an explicit migration exception.
- Email actions must put all destinations in `to`, `cc`, and `bcc`; `ActionRequest.recipient` must name one of them. All are normalized and checked against `approved_recipients`.
- Use `ActionRequest.provenance_ids` only with records created by `ProvenanceStore`. When a provenance store is configured, outbound actions without valid provenance fail closed.
- Parse YAML with `contextguard.policies.parse_policy_set` and supply `ContextualPolicyEngine` to `ExecutionGateway(contextual_policy=...)` to enforce its deny/review effects.

## Roadmap

- [ ] Formal threat model and security invariants
- [ ] Policy schema and YAML policy loader
- [x] Approval tokens bound to action hashes and expiry (v0.2.0)
- [x] Security remediation, adversarial testing, and identity binding (v0.2.1)
- [x] Trust-bound approvals, schema integrity, recipient fail-closed rules, and concurrency verification (v0.2.3)
- [x] Execution-integrity binding for recipients, paths, and operation-aware adapters (v0.2.4)
- [x] Trusted provenance and information-flow controls (v0.2.5)
- [x] Deterministic YAML contextual policy engine and simulation foundation (v0.3.0)
- [ ] Tool adapter interface and FastAPI integration
- [ ] Simulated agent environment and adversarial benchmark scenarios
- [ ] Baselines: tool allowlist only, blanket confirmation, contextual policy
- [ ] Metrics: attack success rate, benign task completion, false-positive review rate, latency
- [ ] Reproducible benchmark reports and documentation

## Important limitation

The current gateway is an in-process reference implementation. It is only effective when all tool execution is forced through it. Path resolution follows existing symlinks but cannot eliminate post-validation filesystem races in a generic Python adapter. Production adapters must use OS-supported symlink-safe handles (for example `openat`/`O_NOFOLLOW` where available), and production deployment must isolate the executor, constrain filesystem and network access at the OS/container layer, authenticate and sign approvals out of process, and prevent alternate execution paths.

Classification is metadata and policy driven, not perfect semantic analysis of arbitrary natural-language content. Generated text is not automatically public. See [architecture](docs/ARCHITECTURE.md), [provenance](docs/DATA_PROVENANCE.md), and [policy language](docs/POLICY_LANGUAGE.md).

## License

Apache-2.0. See `LICENSE`.
