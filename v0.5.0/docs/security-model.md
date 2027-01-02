# Security model

ContextGuard permits protected execution only when its configured mandatory evaluators produce `ALLOW`, the action and request fingerprints still validate, and the second authorization pass still allows the action. `REVIEW`, `DENY`, and `ERROR` do not execute.

## Trusted evidence

- Principal authentication must come from an application supplied `PrincipalAuthenticator`. The `Principal.authenticated` field is an input claim and is not trusted by the production evaluator.
- Agent identity is established by an issuer-signed Ed25519 credential plus an agent signature over the canonical request digest.
- Task contexts are issuer signed, time bounded, and checked against both action type and resource.
- Delegation records are issuer signed and every child scope must be a subset of its parent.
- Provenance records are issuer signed, have integrity hashes, and resolve through complete acyclic lineage.
- Policy and approval records are validated models. Approval signatures bind the request, agent, task, action fingerprint, destination, resource, and policy version.

Request and action hashes detect changes. They do not establish authenticity. Ed25519 proves possession of a registered key for the signed bytes; issuer trust still comes from the application's trusted registry.

## Fail closed behavior

Mandatory evaluator errors aggregate to `ERROR`. A verified policy denial, untrusted identity, invalid signature, expired task, or failed provenance check denies. Approval cannot override a deny. Approval consumption uses an immediate SQLite transaction and is one use only. Audit writes before executor invocation are required when audit is enabled.

## Scope

This v0.5-era summary is retained for compatibility. See [v0.6.0 security model](v0.6.0-security-model.md) for the current execution fence, policy snapshot, MCP, audit, and limitation details. Neither document proves that an application has no alternate executor, compromised host, unsafe issuer onboarding, or unprotected MCP server path.
