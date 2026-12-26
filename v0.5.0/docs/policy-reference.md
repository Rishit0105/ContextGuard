# Policy reference

Policy files are YAML mappings or a top-level `policies` list. Each policy contains:

```yaml
policy_id: public-read
policy_version: "1"
description: Allow public reads
enabled: true
priority: 10
conditions:
  agent_ids: []
  capabilities: []
  action_types: [read]
  resources: [documents/*]
  task_types: []
  destinations: []
  classifications: [PUBLIC]
approval_required: false
obligations: [audit]
decision: ALLOW
```

All security-relevant fields reject unknown keys. Duplicate YAML mapping keys and duplicate policy IDs are errors. Conditions support exact values or `*`; `resources` and `destinations` support shell-style `*` matching. Empty condition sets match any value for that dimension. Empty policy repositories deny by default.

An applicable DENY overrides ALLOW regardless of priority. Priority orders the trace and does not permit an ALLOW to outrank a DENY. REVIEW never executes. Approval requirements do not convert a mandatory denial into an allow. `Policy` supports ALLOW, DENY, REVIEW, obligation strings, and one approval-required flag; richer expression languages are not implemented.

Example policies ship at `contextguard.policy/examples/default_policies.yaml`.
