# ContextGuard

**Context-aware authorization and execution enforcement for autonomous AI agents.**

ContextGuard is a Python security framework that evaluates whether an agent action is permitted before the action reaches its executor. It provides a central authorization pipeline, cryptographically verifiable agent identity, explicit delegation, provenance-aware information-flow checks, policy evaluation, signed approvals, and an enforcement gateway.

> **Development:** v0.6.0 on `develop/v0.6.0`. The source package remains in [`v0.5.0/`](v0.5.0/) during development. See the [v0.6.0 security model](v0.5.0/docs/v0.6.0-security-model.md), [audit integrity](v0.5.0/docs/audit-integrity.md), and [limitations](v0.5.0/docs/limitations.md). This branch is not an independently audited or certified release.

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

## Installation from source

The current package source, metadata, examples, tests, and documentation are maintained together in [`v0.5.0/`](v0.5.0/) during v0.6.0 development.

```bash
git clone https://github.com/Rishit0105/ContextGuard.git
cd ContextGuard/v0.5.0
python -m venv .venv
# Activate the virtual environment, then:
python -m pip install -e ".[dev]"
```

Python 3.13 or newer is required. The root-level `pyproject.toml` belongs to the earlier repository baseline; use `v0.5.0/pyproject.toml` for this release.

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

See the runnable [examples](v0.5.0/examples/) for complete setup flows, including [basic agent protection](v0.5.0/examples/basic_agent.py), [signed identity](v0.5.0/examples/signed_agent_identity.py), [delegation](v0.5.0/examples/delegation.py), [approval workflows](v0.5.0/examples/approval_workflow.py), and [guarded MCP integrations](v0.5.0/examples/).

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

ContextGuard provides guarded paths for supported MCP client tool calls and resource reads, and a protected server-side tool execution integration. MCP discovery is pass-through. Server resource access, prompts, sampling, roots, and other unsupported capabilities are **not** claimed to be protected by this release. See [MCP integration](v0.5.0/docs/mcp-integration.md).

## Security boundaries and limitations

ContextGuard is an enforcement framework, not a complete agent runtime or a replacement for host identity infrastructure. Production deployments remain responsible for principal authentication, issuer onboarding, private-key custody, and revocation authority.

The v0.6.0 SQLite execution fence checks a durable security revision across independent repository connections and processes. It orders supported repository mutations that commit before the fence; changes after the fence cannot stop an executor already entering a remote side effect. Direct database edits bypass the revision. The audit chain has no external anchor, so a database administrator able to rewrite or truncate the entire chain can erase evidence. Review the [v0.6.0 security model](v0.5.0/docs/v0.6.0-security-model.md), [threat model](v0.5.0/docs/threat-model.md), [limitations](v0.5.0/docs/limitations.md), and [security findings](v0.5.0/SECURITY-FINDINGS.md) before deployment.

## Development and tests

Run these commands from the `v0.5.0/` directory:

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

- [Architecture](v0.5.0/docs/architecture.md)
- [Authorization engine](v0.5.0/docs/authorization-engine.md)
- [Security model](v0.5.0/docs/security-model.md)
- [v0.6.0 security model](v0.5.0/docs/v0.6.0-security-model.md)
- [Audit integrity](v0.5.0/docs/audit-integrity.md)
- [Performance measurements](v0.5.0/docs/performance.md)
- [v0.6 migration guide](v0.5.0/docs/migration-v0.6.md)
- [Threat model](v0.5.0/docs/threat-model.md)
- [Identity and delegation](v0.5.0/docs/identity-and-delegation.md)
- [Policy reference](v0.5.0/docs/policy-reference.md)
- [Provenance and information flow](v0.5.0/docs/provenance-and-information-flow.md)
- [Approval system](v0.5.0/docs/approval-system.md)
- [Storage backends](v0.5.0/docs/storage-backends.md)
- [Configuration](v0.5.0/docs/configuration.md)
- [API reference](v0.5.0/docs/api-reference.md)
- [MCP integration](v0.5.0/docs/mcp-integration.md)
- [Limitations](v0.5.0/docs/limitations.md)
- [Security findings](v0.5.0/SECURITY-FINDINGS.md)
- [Changelog](v0.5.0/CHANGELOG.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
