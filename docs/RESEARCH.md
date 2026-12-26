# ContextGuard Agent Gym

The included `contextguard.gym.SCENARIOS` is a reproducible benchmark foundation. It defines fixed adversarial scenarios and expected outcomes, not benchmark results. Future runners should measure unauthorized-action success, legitimate completion, false denials, unnecessary reviews, latency, approval frequency, and provenance accuracy against those fixtures.
# v0.3.1 benchmark foundation

## Benchmark execution integrity

Executable benchmark results distinguish gateway evaluation from executor invocation. A DENY or REVIEW without approval records no executor invocation; ALLOW records success only after the registered executor returns. Policy decisions are separate from benchmark `ERROR` status, which records infrastructure, setup, gateway, or executor failures and is excluded from security-block counts.

The runner measures invocation through the gateway's public execution observer, so it does not replace private executor state or invoke tools twice. Failed scenarios are retained with exception type and a bounded message, and later scenarios continue independently. Expected scenario outcomes are oracle metadata only; they never generate observed decisions.

These benchmarks measure the configured gateway and fixtures. They do not prove production-grade security, concurrency safety, or coverage of unmodeled integrations.

Run the executable benchmark with `python -m contextguard.benchmarks run --all --output reports/`. It writes JSON, CSV, and Markdown files containing observed results and metrics.

The Agent Gym supplies twelve versioned, reproducible simulated decision fixtures: prompt injection, recipient substitution, traversal, operation substitution, unknown provenance, approval replay, confidential propagation, parent downgrade, policy conflict, task-scope escalation, and two benign cases. It also supplies tool-allowlist-only, blanket-confirmation, and contextual-policy fixture runners.

`measure` calculates Unsafe Action Success Rate, Benign Task Completion Rate, False Denial Rate, Unnecessary Review Rate, Policy Evaluation Latency, Approval Frequency, and Provenance Classification Accuracy, returning both raw counts and percentages. These are runner observations only; this repository does not claim live-agent adversarial results.

