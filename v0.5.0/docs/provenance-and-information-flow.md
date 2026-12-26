# Provenance and information flow

`ProvenanceRecord` binds a source, classification, parent IDs, transformation, issuer, timestamp, integrity digest, and Ed25519 signature. `ProvenanceService.resolve` recursively loads parents, verifies trusted issuer and signatures, rejects missing or cyclic ancestry, and calculates the classification join. Invalid evidence is not accepted from request fields as a trust assertion.

Classification order is `PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`. A child cannot be assigned below its highest parent classification unless its signed record sets the declassification marker and its issuer ID is included in the SDK's explicit `trusted_declassifiers` configuration. The issuer's signature establishes who issued the marker; trust in that issuer remains an administrator decision.

`InformationFlowEvaluator` denies confidential or restricted data sent by `send`, `upload`, or `export` to a destination not in `protected_destinations`. Missing or invalid provenance is denied by the provenance evaluator. Repository failures become `ERROR` and do not become policy denials.

Destination matching is an exact identifier comparison. The framework does not discover destination identities or independently verify transport encryption.
