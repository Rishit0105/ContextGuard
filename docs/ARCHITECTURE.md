# Architecture

ContextGuard separates agent proposals from trusted context resolution, provenance resolution, deterministic policy evaluation, human approval, and operation-aware execution. `PolicyEngine` remains the contextual baseline. The v0.3 `ContextualPolicyEngine` is an optional YAML-driven layer with deny-overrides composition.

For a consequential external operation, the gateway evaluates task scope, schema semantics, canonical resources/recipients, trusted provenance, and optionally the configured contextual policy. It validates an approval token if review is required, then calls only the registered `(tool, operation)` adapter with immutable canonical arguments.

This is architectural separation, not isolation from arbitrary Python code in the same process.
