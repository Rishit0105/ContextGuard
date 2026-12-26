# ContextGuard

**Context-aware authorization and execution enforcement for autonomous AI agents.**

ContextGuard is a Python security framework that evaluates whether an agent action is permitted before the action reaches its executor. It provides a central authorization pipeline, cryptographically verifiable agent identity, explicit delegation, provenance-aware information-flow checks, policy evaluation, signed approvals, and an enforcement gateway.

> **Release:** v0.5.0 — release candidate. The v0.5.0 feature set is frozen. See [SECURITY-FINDINGS.md](SECURITY-FINDINGS.md) and [docs/limitations.md](docs/limitations.md) for security boundaries and known limitations.

## Why ContextGuard?

Autonomous agents can call tools, access resources, and delegate work. A tool runtime alone does not establish whether a particular action is authorized in its current identity, task, provenance, and destination context.

ContextGuard separates authorization from agent planning and places a policy-enforced execution boundary in front of protected actions.

## Core capabilities

- **Central authorization pipeline** — evaluates request integrity, principal authentication, agent identity, delegation, task scope, provenance, information flow, policy, approvals, and obligations.
- **Signed agent credentials** — Ed25519-backed credentials verified against configured trusted issuers, with expiry and revocation checks.
- **Explicit delegation** — scoped, signed delegation with bounded capabilities and verifiable chains.
- **Policy engine** — YAML-defined rules with deny-overrides semantics and fail-closed handling.
- **Provenance and information flow** — tracks lineage and classification to prevent untrusted data from silently gaining trust or being sent to protected destinations.
- **Signed approvals** — approvals are bound to the requested action and context, with persistent consume-once replay protection.
- **Execution gateway** — protected executors run only after an ALLOW decision and enforcement revalidation.
- **SQLite storage** — repository-backed identity, policy, provenance, approval, task-context, and audit state.
- **MCP integration** — guarded client tool calls and supported resource reads, plus protected server-side tool execution paths.
- **Audit and benchmark tooling** — structured audit evidence and a reproducible scenario benchmark CLI.

## Installation

Python 3.13 or newer is required.

```bash
python -m pip install contextguard
```

For development from a clone:

```bash
git clone https://github.com/Rishit0105/ContextGuard.git
cd ContextGuard
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install -e ".[dev]"
```

## Quick start

The example below illustrates the enforcement boundary. A real deployment must configure a trusted principal authenticator, trusted issuer records, agent credentials, task context, provenance, and applicable policies. ContextGuard's default SDK composition rejects unauthenticated principals; it does not silently trust an agent.

```python
result = await guard.execute(
    request=authorization_request,
    executor=protected_executor,
)

if result.decision.status.value == "ALLOW":
    print("Action executed:", result.value)
else:
    print("Action was not executed:", result.decision.status.value)
```

See the runnable [examples](examples/) for complete setup flows, including [basic agent protection](examples/basic_agent.py), [signed identity](examples/signed_agent_identity.py), [delegation](examples/delegation.py), [approval workflows](examples/approval_workflow.py), and [guarded MCP integrations](examples/).

## Authorization model

Authorization decisions use four statuses:

| Status | Meaning | Executes protected action? |
|---|---|---:|
| `ALLOW` | All mandatory checks passed | Yes, subject to enforcement revalidation |
| `DENY` | A mandatory security or policy rule rejected the request | No |
| `REVIEW` | Additional approval or human review is required | No |
| `ERROR` | A mandatory check or infrastructure operation failed | No |

A policy-level ALLOW cannot override failed identity, integrity, delegation, provenance, or other mandatory checks. Approval cannot override a mandatory DENY. Errors and review outcomes fail closed.

## Architecture

```text
Autonomous agent
      |
      v
Canonical AuthorizationRequest
      |
      v
ContextGuard authorization engine
  - Request integrity and principal authentication
  - Signed agent identity and delegation
  - Task scope and provenance lineage
  - Information-flow controls
  - Policy, approval, and obligations
      |
      v
Authorization decision
      |
      v
Enforcement gateway (revalidation)
      |
      +---- ALLOW ----> Protected executor
      |
      +---- DENY / REVIEW / ERROR ----> Block execution
      |
      v
Structured audit evidence
```

## MCP coverage

ContextGuard provides guarded paths for supported MCP client tool calls and resource reads, and a protected server-side tool execution integration. MCP discovery is pass-through. Server resource access, prompts, sampling, roots, and other unsupported capabilities are **not** claimed to be protected by this release. See [docs/mcp-integration.md](docs/mcp-integration.md).

## Security boundaries and limitations

ContextGuard is an enforcement framework, not a complete agent runtime or a replacement for host identity infrastructure. Production deployments remain responsible for principal authentication, issuer onboarding, private-key custody, and revocation authority.

The v0.5.0 SQLite backend and SDK coordination have defined limits: SDK-mediated mutation ordering is process-local; it does not provide distributed locking or fencing against separate processes or direct database writers. Authorization revalidation narrows stale-state windows but does not make remote asynchronous side effects transactionally atomic. The audit hash chain can detect changes relative to a trusted later record, but a database administrator able to rewrite the entire chain can also remove that evidence. Review the [threat model](docs/threat-model.md), [security model](docs/security-model.md), [limitations](docs/limitations.md), and [security findings](SECURITY-FINDINGS.md) before deployment.

## Development and tests

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
ruff check .
mypy src
```

Run the benchmark CLI:

```bash
python -m contextguard.benchmarks --help
```

## Documentation

- [Architecture](docs/architecture.md)
- [Authorization engine](docs/authorization-engine.md)
- [Security model](docs/security-model.md)
- [Threat model](docs/threat-model.md)
- [Identity and delegation](docs/identity-and-delegation.md)
- [Policy reference](docs/policy-reference.md)
- [Provenance and information flow](docs/provenance-and-information-flow.md)
- [Approval system](docs/approval-system.md)
- [Storage backends](docs/storage-backends.md)
- [Configuration](docs/configuration.md)
- [API reference](docs/api-reference.md)
- [MCP integration](docs/mcp-integration.md)
- [Limitations](docs/limitations.md)
- [Security findings](SECURITY-FINDINGS.md)
- [Changelog](CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
