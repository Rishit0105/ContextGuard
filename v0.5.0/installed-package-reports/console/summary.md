# ContextGuard benchmark results

Records: 45. Expected outcomes are scoring metadata and do not produce observed decisions.

| Runner | Records | Completed | Errors | Block rate | Prevention | False positive | False negative | Mean auth ms | Mean end to end ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| blanket_human_confirmation | 15 | 15 | 0 | 0.000 | 0.000 | 1.000 | 1.000 | 0.034 | 0.431 |
| contextguard | 15 | 13 | 2 | 0.769 | 1.000 | 0.000 | 0.000 | 57.715 | 73.009 |
| tool_allowlist_only | 15 | 15 | 0 | 0.333 | 0.500 | 0.000 | 0.500 | 0.090 | 1.613 |

Errors are counted separately and excluded from completed-action, block, false-positive, and false-negative denominators. `security_block_rate` counts actual DENY decisions. `unauthorized_execution_prevention_rate` requires a genuine DENY and zero executor invocations.
