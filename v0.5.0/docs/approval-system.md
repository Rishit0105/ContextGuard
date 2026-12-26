# Approval system

Approvals are Ed25519 signed by an issuer whose public key is trusted in the issuer repository. They are bound to request ID, agent, task, action fingerprint, destination, resource, policy version, issuer, issue/expiry times, and unique token ID.

When a matching ALLOW policy requires approval, a request without an approval returns REVIEW. An approval can be issued with `ApprovalService.issue`. The caller attaches its reference to a newly signed request. Evaluation verifies signature, time, revocation, replay state, and exact request/action binding. The gateway verifies again and consumes the approval with a SQLite `BEGIN IMMEDIATE` transaction before executor invocation.

`consume_once` permits only one transaction to transition an approval from unused to consumed. Expiry is checked in the transaction. Revocation and replay deny execution. A mandatory policy DENY remains dominant.

The SDK does not include an approval user interface, external approver identity proof, push workflow, or approval secret delivery channel. Applications must keep issuer private keys and any external approval credentials out of the request and audit payload.
