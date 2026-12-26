# Changelog

## 0.5.0

- Added an Ed25519 signed credential and agent request-proof flow.
- Added signed delegation and provenance models, lineage validation, and classification propagation.
- Added strict YAML policies, deterministic deny-overrides evaluation, and request-bound approvals with atomic SQLite replay prevention.
- Added versioned SQLite repositories, tamper-evident local audit sequencing, immediate authorization revalidation, and an SDK composition root.
- Added protected adapters around the official MCP Python SDK `ClientSession` and low-level `Server`.
- Added benchmark records and JSON, CSV, and Markdown reports for three runners.
- Documented integration trust boundaries and known limitations.
