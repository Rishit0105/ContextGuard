# Data Provenance

`DataProvenance` records the origin resource/tool/operation, trusted classification, parents, transformations, and integrity fingerprint. Mixed content inherits the most restrictive parent classification. Natural-language sensitivity cannot be perfectly inferred; unregistered data is `UNKNOWN`, not public.

Retention is controlled by the application owning the SQLite database. This prototype provides no automatic deletion process because deleting a provenance graph requires a product-specific retention and legal policy.
