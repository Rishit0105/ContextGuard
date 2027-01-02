# Configuration

`ContextGuardConfig.from_file` loads strict YAML with a required `contextguard` root. Unknown fields are rejected. New configuration defaults to version `"0.6"`; `"0.5"` remains accepted for an in-place upgrade. Storage supports SQLite only. `CONTEXTGUARD_STORAGE_PATH` can override the configured database path.

```yaml
contextguard:
  version: "0.6"
  identity:
    enabled: true
    algorithm: Ed25519
    require_signed_credentials: true
  authorization:
    default_decision: DENY
    deny_overrides_allow: true
  storage:
    backend: sqlite
    path: ./contextguard.db
  provenance:
    require_trusted_sources: true
    verify_lineage: true
  information_flow:
    enforce_classification: true
    protected_destinations: [internal-vault]
  approvals:
    enabled: true
    replay_protection: true
  audit:
    enabled: true
    redact_secrets: true
  integrations:
    mcp:
      enabled: true
```

The YAML contains no private keys. ContextGuard defaults to empty trust and policy repositories; applications must provision trusted issuers and policy through administrative code before an action can be allowed. A missing principal authenticator denies every principal.
