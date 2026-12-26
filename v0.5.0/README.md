# ContextGuard v0.5.0

ContextGuard is a Python framework for context-aware authorization and execution enforcement. A protected operation reaches its executor only after the central engine returns `ALLOW` and the gateway repeats authorization immediately before invocation.

## Install

From the repository root:

```powershell
cd v0.5.0
python -m pip install .
```

For development:

```powershell
python -m pip install -e ".[dev]"
```

Python 3.13 or newer is required.

The runnable examples are `basic_agent.py`, `signed_agent_identity.py`, `delegation.py`, `policy_enforcement.py`, `provenance_tracking.py`, `information_flow.py`, `approval_workflow.py`, `guarded_mcp_client.py`, and `guarded_mcp_server.py`. Run them from the release directory with `python examples/<name>.py`. They generate temporary signing keys and local databases; the supplied principal authenticator is explicitly a local demo implementation.

## Minimal protected flow

The SDK uses SQLite, signed Ed25519 credentials, signed task context, verified provenance, a strict YAML policy engine, and a host supplied principal authenticator. Empty trust stores and a missing authenticator fail closed. See [`examples/basic_agent.py`](examples/basic_agent.py) for a runnable setup.

```python
decision = await guard.authorize(request)
result = await guard.execute(request=request, executor=tool_executor)
if result.execution_status == "SUCCEEDED":
    consume(result.value)
```

`Principal.authenticated` is a caller claim. Production authorization uses the injected `PrincipalAuthenticator`; it never treats that boolean as proof.

## Policy file

```yaml
policies:
  - policy_id: public-read
    policy_version: "1"
    description: Allow reads of public documents
    enabled: true
    priority: 10
    conditions:
      action_types: [read]
      resources: [documents/*]
      classifications: [PUBLIC]
    decision: ALLOW
```

The policy loader rejects duplicate YAML keys and unknown security fields. Any applicable `DENY` wins over `ALLOW`; the default is `DENY`.

## Benchmark

Run the full 15-scenario, three-runner suite and create JSON, CSV, and Markdown reports:

```powershell
python -m contextguard.benchmarks run --all --output benchmark_reports
```

Observed decisions and executor events are measured by the implementation. Expected outcomes are used only to score the resulting records. Read [`docs/limitations.md`](docs/limitations.md) before interpreting the results.

## Security scope

The package provides authorization primitives and enforcement boundaries. It is not an authentication provider, key-management service, production deployment, or proof that an integrating application has no bypass path. See the [threat model](docs/threat-model.md), [security model](docs/security-model.md), and [limitations](docs/limitations.md).

## License

Apache License 2.0. See [`LICENSE`](LICENSE).
