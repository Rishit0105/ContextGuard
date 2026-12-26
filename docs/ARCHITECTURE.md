# Architecture

ContextGuard separates agent proposals from trusted context resolution, provenance resolution, deterministic policy evaluation, human approval, and operation-aware execution. `PolicyEngine` remains the contextual baseline. The v0.3 `ContextualPolicyEngine` is an optional YAML-driven layer with deny-overrides composition.

For a consequential external operation, the gateway evaluates task scope, schema semantics, canonical resources/recipients, trusted provenance, and optionally the configured contextual policy. It validates an approval token if review is required, then calls only the registered `(tool, operation)` adapter with immutable canonical arguments.

This is architectural separation, not isolation from arbitrary Python code in the same process.
# v0.3.1 integrity additions

Authoritative provenance creation is confined to `TrustedProvenanceService`, which obtains classification only from configured resource policy or trusted adapters. `ProvenanceStore` persists and verifies records but rejects direct public insertion. Recursive resolution validates the whole ancestor graph before its classification reaches policy evaluation. This is an architectural boundary inside the prototype, not a security boundary against arbitrary code in the same process.

The execution sequence is: normalize action; validate semantic schema and task scope; resolve verified provenance; evaluate contextual policy using the canonical action; enforce every obligation; obtain/validate approval when required; consume the token atomically; execute the immutable canonical arguments; record audit evidence. A DENY from either policy layer stops the sequence.

