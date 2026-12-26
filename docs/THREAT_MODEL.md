# ContextGuard Threat Model (Draft)

## Assets
- User data accessible to an agent (files, messages, records, credentials).
- User-approved task intent and constraints.
- Tool capabilities and external destinations.
- Approval decisions and audit records.

## Trust boundaries
1. User/task definition -> agent planner.
2. Agent -> ContextGuard gateway.
3. ContextGuard -> tool executor / operating system.
4. Local workspace -> external recipient or service.
5. Parent agent -> delegated sub-agent.

## Adversaries and failure sources
- Malicious or compromised content retrieved from files, webpages, tickets, or messages.
- A prompt injection attempting to change the task goal or induce data exfiltration.
- A compromised or misbehaving agent proposing out-of-scope actions.
- Confused-deputy behavior where the agent uses the user's privileges for an unrelated recipient or purpose.
- A malicious or compromised tool adapter (partially mitigated by semantic schemas and operation-aware registration in v0.2.4).
- Accidental policy misconfiguration or stale task context.

## Security invariants
- I1: No tool executes before a policy decision is made.
- I2: A task-id mismatch never authorizes an action.
- I3: A tool not explicitly permitted by the task is denied.
- I4: Data classes not authorized by the task are denied.
- I5: An external transfer of confidential or sensitive data is denied by default.
- I6: A review decision cannot execute without an explicit approval bound to that exact action (v0.2.3: issued by AuthenticatedHuman authority, never raw strings).
- I7: A deny decision cannot be overridden by a generic approval flag.
- I8: The executor must consume the same canonical action that was evaluated (enforced by signed snapshot consumption).
- I9: Failure to evaluate policy, load context, or write required audit evidence fails closed.
- I10: The agent's natural-language explanation is never sufficient authorization evidence.
- I11: Immutable task context and arguments protect against TOCTOU/mutation.
- I12 (v0.2.3): Empty approved recipient allowlist fails closed, requiring explicit recipient authorization for external actions.
- I13 (v0.2.3): Approval records bind the authenticated human's decision to canonical fingerprints of the exact action and task context shown by the approval interface.
- I14 (v0.2.4): Every email recipient derived from `to`, `cc`, and `bcc` is normalized and must be explicitly approved; the adapter receives that normalized set.
- I15 (v0.2.4): The canonical filesystem path derived from executor arguments must equal the declared resource and fall inside an approved boundary.
- I16 (v0.2.4): An adapter is registered for exactly one operation and receives only that operation with immutable canonical arguments.
- I17 (v0.2.5): Agent-supplied classification is never trusted to lower a resource's classification; mixed lineage aggregates to its most restrictive trusted parent.
- I18 (v0.2.5): When provenance enforcement is configured, missing or invalid provenance blocks external transfer.
- I19 (v0.3.0): Contextual-policy composition is deterministic and deny-overrides; a matching allow cannot override any matching deny.
- I20 (v0.3.0): A configured contextual review obligation is enforced by the gateway through the existing approval-token path.

## Audit-log integrity

The JSONL logger appends events when used normally. This is **not** tamper-evident logging: it has no hash chain, signature, WORM storage, or remote witness. Anyone able to modify the log path can rewrite or truncate records. Cryptographic audit integrity is not implemented or claimed.

## Out of scope for v0.3.0
- Protection from a compromised host OS or Python interpreter (see `TRUST_ASSUMPTIONS.md`).
- Protection when an agent can bypass the gateway and invoke tools directly.
- Complete semantic detection of sensitive information or prompt injection.
- Production-grade multi-tenant identity and key management.
- Elimination of filesystem TOCTOU races in arbitrary third-party adapters; production adapters need OS-level symlink-safe handles.
- Perfect semantic detection of arbitrary sensitive natural-language content.

## Required production controls
- Run tools in a separate, least-privilege process/container.
- Restrict filesystem paths with canonicalization, symlink-safe opens, and OS permissions.
- Restrict network egress at the OS/container/network layer.
- Authenticate policy/context provenance and prevent agent mutation of user-approved context (addressed by v0.2.2 immutability and v0.2.3 identity binding).
- Perform approval authentication and token signing out of process, with keys inaccessible to agent and tool-worker processes.
- Make audit storage tamper-evident and define retention/privacy controls.
- Treat tool metadata, tool outputs, retrieved documents, and peer-agent messages as untrusted.
# v0.3.1 additions

Agent-controlled provenance labels are not authoritative: the trusted creation service derives classification from configured trusted metadata. External transfer resolves the complete lineage and fails closed when it cannot verify it. Policy inputs use canonical action fields and verified provenance, so a caller's original labels cannot override schema or provenance facts.

Remaining threats include a malicious same-process caller, compromise of SQLite/audit storage, post-validation filesystem races, and a compromised local operator session. Production deployment requires out-of-process authentication, approval signing, provenance authority, isolated executors, and OS-enforced resource boundaries.

