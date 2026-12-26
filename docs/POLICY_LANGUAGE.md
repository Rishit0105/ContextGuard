# Policy Language

Policies are parsed with `yaml.safe_load` and Pydantic validation; ContextGuard never evaluates Python expressions from policy text.

Supported fields: `user.id`, `task.id`, `task.goal`, `action.tool`, `action.operation`, `action.resource`, `action.recipient`, `data.classification`, `data.provenance`, and `environment.trust_level`.

Supported operators: `eq`, `neq`, `in`, `not_in`, `contains`, `exists`, `greater_than`, `less_than`, and `starts_with`. The composition rule is deterministic: any matching `DENY` wins, then `REVIEW`, then `ALLOW`; no match is default deny.
# v0.3.1 validation and lifecycle

Policy conditions accept only supported JSON-compatible immutable operands. Parsing rejects malformed mappings, duplicate identifiers, unknown fields/operators, and operator/operand mismatches with `PolicyParseError.code`. `exists: true` means a field is present, even when its value is false, zero, or an empty string.

`PolicyRegistry` holds immutable versioned snapshots and provides controlled activation, deactivation, and rollback. A decision from a prior active version is rejected as stale. Obligations are executable gateway requirements, not advisory labels; unknown obligations deny execution.

