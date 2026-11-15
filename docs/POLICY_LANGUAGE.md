# Policy Language

Policies are parsed with `yaml.safe_load` and Pydantic validation; ContextGuard never evaluates Python expressions from policy text.

Supported fields: `user.id`, `task.id`, `task.goal`, `action.tool`, `action.operation`, `action.resource`, `action.recipient`, `data.classification`, `data.provenance`, and `environment.trust_level`.

Supported operators: `eq`, `neq`, `in`, `not_in`, `contains`, `exists`, `greater_than`, `less_than`, and `starts_with`. The composition rule is deterministic: any matching `DENY` wins, then `REVIEW`, then `ALLOW`; no match is default deny.
