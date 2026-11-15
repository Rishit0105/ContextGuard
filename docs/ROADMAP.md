# Engineering Roadmap

## Phase 0 — Core reference implementation (current)
- [x] Typed task/action models
- [x] Deterministic policy evaluator
- [x] Tool execution gateway
- [x] JSONL audit log
- [x] Initial unit tests

## Phase 1 — Security correctness
- [ ] Replace boolean approval with one-time signed approval tokens bound to canonical action hashes
- [ ] Canonical action serialization and immutable task-context provenance
- [ ] Tool adapter contract that derives resource/recipient/data labels from actual execution arguments
- [ ] Path traversal and symlink tests
- [ ] Fail-closed behavior for policy/audit subsystem errors
- [ ] Property-based and mutation tests

## Phase 2 — Policy authoring
- [ ] Versioned YAML policy schema
- [ ] Policy compiler and validation
- [ ] Explicit conflict resolution and deny-overrides semantics
- [ ] Human-readable decision explanations
- [ ] Policy simulation / dry-run CLI

## Phase 3 — Agent integration
- [ ] Framework-neutral tool adapter interface
- [ ] FastAPI service and authenticated client
- [ ] Optional LangChain / MCP adapters
- [ ] Capability leases and revocation
- [ ] Delegation and parent-child scope inheritance

## Phase 4 — Agent Gym
- [ ] Deterministic simulated tools and isolated filesystem
- [ ] Versioned benign and adversarial scenarios
- [ ] Baseline implementations A/B/C
- [ ] Metrics exporter and reproducible report generator
- [ ] Red-team test suite

## Phase 5 — Production hardening
- [ ] Container/process isolation
- [ ] Network egress controls
- [ ] OS-enforced filesystem restrictions
- [ ] Tamper-evident audit chain
- [ ] Multi-tenant identity and key management
- [ ] Security review and external testing
