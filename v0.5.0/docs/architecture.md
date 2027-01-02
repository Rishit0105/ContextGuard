# Architecture

```mermaid
flowchart TD
  A[Agent application] --> SDK[ContextGuard SDK]
  SDK --> G[Enforcement gateway]
  G --> E[Authorization engine]
  E --> I[Identity and delegation]
  E --> C[Task and request integrity]
  E --> P[Provenance and information flow]
  E --> Y[YAML policy and approval]
  E --> R[Obligation resolution]
  I --> DB[(SQLite repositories)]
  P --> DB
  Y --> DB
  G --> X[Protected executor or MCP adapter]
  G --> AU[Audit repository]
  AU --> DB
```

`ContextGuard.create` is the production composition root. It wires the SQLite repository into the credential, delegation, task, provenance, policy, approval, and audit components. The caller supplies principal authentication because the framework cannot authenticate an application's users by itself. An empty policy set, empty identity trust store, or missing principal authenticator denies.

The engine executes configured evaluators in a fixed tuple order and records each result. Mandatory evaluator configuration comes from the evaluator object, not the result it returns. Aggregation is `ERROR > DENY > REVIEW > ALLOW`. A mandatory evaluator exception becomes `ERROR`; a verified but disallowed action becomes `DENY`.

The gateway calls the engine, requires `ALLOW`, reruns authorization immediately before execution, rechecks request/action digests, writes an execution-start audit event, and commits a durable SQLite revision fence that also consumes any approval. Only after the fence commits does it call the executor once. Executor exceptions remain execution failures; they do not rewrite the policy decision.

## Trust boundaries

- Application authentication and issuer onboarding are external administrative responsibilities.
- ContextGuard verifies signed evidence against configured issuer records; it does not choose whom to trust.
- SQLite is local persistent storage. Its revision fence coordinates repository writes across local processes sharing one database file, but it is not a distributed transaction with external authorities or an executor.
- MCP wrappers enforce only calls routed through their protected boundary.
