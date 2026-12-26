# Data Provenance

`DataProvenance` records the origin resource/tool/operation, trusted classification, parents, transformations, and integrity fingerprint. Mixed content inherits the most restrictive parent classification. Natural-language sensitivity cannot be perfectly inferred; unregistered data is `UNKNOWN`, not public.

Retention is controlled by the application owning the SQLite database. This prototype provides no automatic deletion process because deleting a provenance graph requires a product-specific retention and legal policy.
# v0.3.1 provenance authority and inheritance

`TrustedProvenanceService` is the supported creation API. It ignores a caller's requested classification and consults `DataClassificationService`. Transformations retain parent identifiers and inherit the most restrictive classification across all ancestors. Missing records, fingerprint mismatches, cycles, and children less restrictive than a parent fail closed. Authorized declassification is separately recorded and is the only permitted downgrade path.

The SQLite fingerprint detects modification only while its database and process remain trustworthy. It is not an external attestation service or a security boundary for arbitrary in-process code.

