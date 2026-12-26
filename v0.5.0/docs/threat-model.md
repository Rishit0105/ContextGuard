# Threat model

## In scope

- Agent-supplied identity, provenance, scope, and approval fields are untrusted.
- Request and action mutation between creation and execution.
- Invalid, expired, revoked, or tampered issuer-signed credentials.
- Delegation cycles, parent mismatch, and scope escalation.
- Missing, cyclic, tampered, or downgraded provenance.
- Conflicting policies and evaluator exceptions.
- Approval action substitution, expiry, revocation, and concurrent replay.
- SQLite availability errors and local audit record edits.
- Tool calls that bypass a client-side MCP adapter.

## Assumptions

- Issuer and principal-authentication trust is provisioned by the integrating application.
- Private keys are protected outside the package.
- The host, Python runtime, dependencies, filesystem, and database are not compromised.
- All protected operations are routed through the Guard or protected MCP server dispatch.
- Resource/destination labels supplied by the application correspond to real target identities.

## Out of scope

Compromised hosts, compromised issuer keys, distributed revocation consistency, external approval UX, authorization over unwrapped MCP server resources or prompts, and application-specific side effects are not solved by this library. See [limitations](limitations.md).
