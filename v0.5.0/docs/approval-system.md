# Approval system

Approvals are Ed25519 signed by an issuer whose public key is trusted in the issuer repository. They are bound to request ID, agent, task, action fingerprint, destination, resource, policy version, policy snapshot ID, issuer, issue/expiry times, and unique token ID. Legacy approvals without the optional snapshot field retain the v0.5 signing payload.

When a matching ALLOW policy requires approval, a request without an approval returns REVIEW. An approval can be issued with `ApprovalService.issue`. The caller attaches its reference to a newly signed request. Evaluation verifies signature, time, revocation, replay state, and exact request/action/policy-snapshot binding. The gateway verifies again and consumes the approval in the same SQLite execution-fence transaction before executor invocation.

`consume_once` permits only one transaction to transition an approval from unused to consumed. Expiry is checked in the transaction. For SDK execution, the fence checks the durable security revision, approval revocation/consumption/expiry, and conditional consume in one transaction. Revocation committed before the fence invalidates the authorization snapshot or approval; revocation after the fence cannot undo the already committed invocation boundary. A mandatory policy DENY remains dominant.

The SDK does not include an approval user interface, external approver identity proof, push workflow, or approval secret delivery channel. Applications must keep issuer private keys and any external approval credentials out of the request and audit payload.
