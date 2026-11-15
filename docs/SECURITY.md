# Security Notes

Trusted classifications originate only from configured resource policies or trusted adapters. Agent labels are claims and do not lower classification. Missing trusted provenance is `UNKNOWN`; when a provenance store is configured, unknown or missing provenance blocks external transfer.

SQLite provenance records include parent references and a deterministic integrity fingerprint. This detects modification of stored payloads, but is not a hardware-backed tamper-proof ledger. Declassification requires an authenticated, explicitly authorized principal and records a non-reusable event nonce.

Production requires separate processes for the agent, approval/authentication service, signing key, and tool workers. Filesystem adapters additionally need OS-backed symlink-safe handles to prevent post-validation races.
