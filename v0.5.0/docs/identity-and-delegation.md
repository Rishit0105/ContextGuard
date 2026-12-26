# Identity and delegation

An issuer holds an Ed25519 private key outside ContextGuard and signs `AgentCredential` values with `issue_credential`. Credentials contain the agent public key, issuer and agent IDs, capabilities, and validity interval. ContextGuard stores only the signed credential and issuer public key. Runtime verification checks issuer trust, signature, binding, expiry, revocation, algorithm, and request proof.

The agent signs the canonical `request_integrity_hash` after request construction. `sign_request(request, agent_private_key)` returns the signed immutable request. The credential signature alone does not prove that the caller controls the agent key.

For rotation, register a newly issued credential for the agent, update the application's `AgentIdentity` to use it, then revoke the old credential. Private keys are not stored in repository records or YAML.

Delegations include capability, resource, and task scopes. Each record is signed by a trusted issuer. Chains are bounded to 16 records, reject cycles and missing parents, require parent/delegatee linkage, and reject a child that expands any of the three scopes. The root delegator must match the principal and the leaf delegatee must match the agent.

Issuer enrollment and private-key custody are deployment tasks. The library does not provide a certificate authority, hardware key store, issuer discovery, or automatic key rotation workflow.
