# Storage backends

`storage.interfaces` defines asynchronous protocols for identities, credentials, issuers, delegations, policy, provenance, approvals, tasks, and audit events. The engine and evaluators depend on these interfaces. `SQLiteRepository` is the initial persistent backend and can be replaced by another implementation of the same contracts.

Initialization creates schema version 3. It migrates version 1 and 2 approval tables by adding persisted replay state and a unique token-ID index. An unknown schema version raises explicitly. SQLite calls run in worker threads and open connections per operation. Approval consumption and audit append use write transactions (`BEGIN IMMEDIATE`) so concurrent writers serialize. Approval consume-once updates only a record that is present, unconsumed, unrevoked, and still in its validity window.

Audit events are stored in sequence with a SHA-256 link to the previous payload. `verify_chain` detects accidental or unsophisticated local edits. The chain is not externally anchored and cannot prove integrity against an attacker who can rewrite the database and recompute every hash.

Repository exceptions propagate to evaluators or the gateway and become explicit ERROR outcomes. There is no silent in-memory production fallback.
