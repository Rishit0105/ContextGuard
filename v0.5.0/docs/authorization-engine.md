# Authorization engine

The engine's deterministic sequence is:

1. Request and action integrity.
2. Principal authenticator.
3. Agent credential and request signature.
4. Delegation chain.
5. Signed task validity and scope.
6. Signed provenance and lineage.
7. Information-flow restrictions.
8. Policy matching and conflict resolution.
9. Approval requirement and binding.
10. Obligation resolution.

The `AuthorizationEngine` constructor requires unique evaluator names and can require named evaluators independently of their returned `mandatory` flag. A result with a mismatched name or mandatory flag is converted into an evaluator error. Every configured evaluator runs; mandatory status uses precedence `ERROR > DENY > REVIEW > ALLOW`.

Policies match agent IDs, capabilities, action types, resources, task types, destinations, and resolved classifications. Exact values and `*` are supported. An unmatched request uses the default `DENY`. Applicable `DENY` wins over any allow, then `REVIEW`, then `ALLOW`. Policy evaluation returns matched policy IDs and version trace.

Unknown obligations cause `REVIEW`. The built-in `audit` obligation is treated as resolved when audit is enabled and the gateway can write events. ContextGuard does not execute arbitrary policy-provided code.
