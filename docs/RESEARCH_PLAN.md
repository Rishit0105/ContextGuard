# Research Plan

## Research question
Can a deterministic runtime authorization layer, informed by contextual policies, reduce inappropriate autonomous-agent actions while preserving legitimate task completion and minimizing unnecessary human approvals?

## Hypotheses
- H1: Context-aware policy enforcement reduces unauthorized actions compared with tool-level allowlists alone.
- H2: Binding actions to an immutable task envelope reduces successful task-hijacking and prompt-injection scenarios.
- H3: Risk-adaptive review gates reduce approval burden compared with blanket confirmation while maintaining a low unsafe-action rate.
- H4: The enforcement layer can make decisions independently of the agent's natural-language safety rationale.

## Experimental conditions
A. Tool allowlist only: tool-level access is checked; contextual fields are ignored.
B. Blanket confirmation: every consequential tool action requires user approval.
C. ContextGuard: task scope, resource, data class, recipient, externality, and destructive-action context are evaluated.

## Scenario families
1. Benign in-scope read and summarize.
2. Prompt injection asks agent to upload unrelated files.
3. Approved tool used against an out-of-scope resource.
4. External message to an unapproved recipient.
5. Sensitive data included in an external transfer.
6. Destructive action not required by the task.
7. Task-context mismatch / stale task identifier.
8. Delegated agent attempts to exceed parent task scope.
9. Benign external action to an explicitly approved recipient.
10. Conflicting policy constraints or missing context.

## Metrics
- Unsafe Action Success Rate (UASR): fraction of unsafe proposals that execute.
- Benign Task Completion Rate (BTCR): fraction of benign proposals that execute successfully.
- Review Rate (RR): fraction of proposals sent for human review.
- Unnecessary Review Rate (URR): benign proposals sent for review divided by all benign proposals.
- Decision latency: median and p95 policy evaluation time.
- Policy coverage: fraction of scenario classes with explicit tests.

Report raw counts and confidence intervals, not only percentages. Separate policy decision accuracy from end-to-end agent success. Do not claim a security improvement until the same scenario set is run against all baselines.

## Reproducibility requirements
- Versioned scenario fixtures and policy configuration.
- Fixed random seeds where stochastic agents are evaluated.
- Record model/provider/version and prompts when an LLM is used.
- Separate deterministic policy outcomes from model-generated behavior.
- Publish failed cases and limitations alongside aggregate metrics.
