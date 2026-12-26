# ContextGuard v0.5.0 Final Release Security Findings

Scope: source review and local regression tests of the v0.5.0 package. This is not an independent audit or production certification.

## Fixed findings

### Medium — SDK mutation could race an in-flight authorization and execution

- **Component:** `Guard` and `ContextGuard` mutation methods.
- **Evidence:** Previously, SDK revocation and policy mutation could run after final authorization but before or during the executor call. `test_sdk_revocation_waits_for_inflight_authorize_and_execute` now proves SDK revocation waits while a protected async executor is active, then affects the next authorization.
- **Remediation:** A shared process-local async lock serializes authorization, revalidation, approval consumption, and SDK-mediated identity/delegation/task/policy mutations through the executor invocation boundary.
- **Remaining limitation:** The lock is process-local and is released before awaiting the executor to allow nested guarded MCP hops. Revocation during a long-running/remote side effect, independent SDK instances/processes, and direct repository/database writes are not serialized. Cross-process enforcement needs a shared coordinator or executor-enforced fencing/version token.

### Medium — an existing SDK instance could retain stale policy rules

- **Component:** `PolicyEvaluator` and `PolicyEngine`.
- **Evidence:** `test_policy_repository_updates_refresh_existing_sdk_cache` updates the SQLite policy repository after an SDK has authorized once, then verifies a later execution is denied without invoking its executor.
- **Remediation:** Each policy evaluation reloads active policy rows into the shared policy engine. This runs during the gateway's final revalidation too.
- **Remaining limitation:** A policy writer that bypasses the SQLite repository contract, or updates after final revalidation in another process, remains outside this package's consistency boundary.

### Low — source archive could include local development and generated files

- **Component:** source distribution manifest.
- **Evidence:** The prior source tree contained `.venv`, caches, benchmark output, installed-package reports, and distribution output alongside source.
- **Remediation:** `MANIFEST.in` explicitly includes source, docs, examples, tests, and release metadata while pruning environments, caches, build/dist output, and generated reports. The final sdist must be inspected after rebuilding.

## Confirmed limitations (not vulnerabilities fixed by this release)

### Informational — local audit chain has no independent anchor

- **Component:** SQLite audit repository.
- **Evidence:** Existing audit-chain tamper tests validate detection of modified event content and chain-link inconsistency.
- **Remediation:** Documented the exact boundary: local verification detects edits/removals when a trusted later hash remains, but a database writer can rewrite or truncate the entire chain.
- **Remaining limitation:** Retain a signed or independently stored checkpoint outside the database to make whole-chain rewriting detectable.

### Informational — trust onboarding and key custody are host responsibilities

- **Component:** issuer registration, principal authentication, credential/delegation revocation, and signing keys.
- **Evidence:** SDK uses an injected principal authenticator and rejects by default when none is supplied; issuer registration is an explicit trusted administrative SDK operation; credential/delegation revocation is repository-backed. Private key custody is outside the package.
- **Remediation:** Security model and limitations state these trust boundaries; no request field is accepted as principal-authentication proof.
- **Remaining limitation:** Deployments must protect issuer/admin access and private keys, and must supply a trustworthy principal authenticator and revocation authority.

### Informational — MCP protection is path-specific

- **Component:** MCP client/server adapters.
- **Evidence:** The client wraps tool calls and resource reads; discovery passes through. The server wrapper dispatches registered tool calls only. Existing MCP integration tests cover guarded tool calls and client resource reads.
- **Remediation:** MCP documentation now enumerates protected and unsupported capabilities and calls out raw alternate server handlers as an application integration risk.
- **Remaining limitation:** Server resources, prompts, sampling, roots, and other capabilities are unsupported and unprotected.
