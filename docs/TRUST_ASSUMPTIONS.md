# ContextGuard Trust Assumptions & Security Boundary (v0.2.4)

## 1. Process and Memory Isolation Disclaimer

**A local Python object is NOT a security isolation boundary against arbitrary code running in the same process.**

In a single-process Python application, any code (including an AI agent framework or plugin running within the process) has full access to process memory, module state, and private attributes. Consequently:
- An agent capable of executing arbitrary Python code can import `contextguard`, inspect internal token store keys, or call internal functions directly.
- The interface separation between `HumanAuthenticator`, `ApprovalInterface`, and `ApprovalService` is a **correctness, architectural, and audit boundary**, not an access-control wall against in-process memory manipulation.

For true security isolation in production, tools and agent planning loops MUST run in separate, isolated processes, containers, or environments with out-of-process token signing and RPC enforcement.

v0.2.4's recipient/path canonicalization and operation-aware adapters strengthen correctness at the authorization-to-execution boundary. They do not turn the local Python process into a security boundary. Production requires out-of-process human authentication, signing, approval presentation, and tool execution, with signing keys unavailable to agent and tool-worker processes.

---

## 2. Trust Anchors and Local Prototype Adapters

### `LocalHumanAuthenticator`
- **Trust Assumption:** `LocalHumanAuthenticator` relies on the local operating system's interactive user session (e.g. `USERDOMAIN\USERNAME` on Windows or `pwd.getpwuid()` on POSIX).
- **Scope:** Intended strictly for single-operator local development, testing, and research prototypes.
- **Limitations:** Does not enforce Multi-Factor Authentication (MFA), enterprise single sign-on (SSO), cryptographic session verification, or out-of-band human presence verification.

### `LocalApprovalInterface`
- **Trust Assumption:** Assumes the local interactive terminal (`stdin`/`stdout`) is directly controlled by the human user.
- **Scope:** Provides an interactive console prompt showing full action details and task context.
- **Limitations:** Standard terminal streams can be spoofed or intercepted if the agent process shares standard input/output without TTY isolation.

---

## 3. Trusted Approval Architecture (Role Separation)

ContextGuard v0.2.3 separates human authorization into four distinct roles to prevent identity spoofing and unauthorized token issuance:

1. **`HumanAuthenticator` (Protocol)**
   - **Role:** Produces `AuthenticatedHuman` identity credentials.
   - **Constraint:** Must remain strictly out of reach of agent-controlled code. Agents have no interface to instantiate authenticated human credentials.

2. **`ApprovalInterface` (Protocol)**
   - **Role:** Presents the exact proposed `ActionRequest` and `TaskContext` to the human operator and returns an `ApprovalRecord` only for an explicit approval.
   - **Constraint:** The record includes canonical action and context fingerprints. Generic boolean consent without a presented-action record is rejected.

3. **`ApprovalService`**
   - **Role:** Mints single-use cryptographic `ApprovalToken`s.
   - **Constraint:** Refuses to issue tokens unless presented with an `AuthenticatedHuman` credential (never a raw string) and an explicit `ApprovalRecord` bound to the exact action and context fingerprints.

4. **`ApprovalAuthority`**
   - **Role:** High-level facade combining authenticator, interface, and service for developer convenience while enforcing type safety and string-identity rejection.

---

## 4. Production Requirements & Future Upgrades

To transition ContextGuard from a research prototype to a hardened production system:
1. **Out-of-Process Execution:** Run agent planners, tool executors, and policy decision points in isolated microservices or sandboxes.
2. **Cryptographic Identity Integration:** Replace `LocalHumanAuthenticator` with OIDC / SAML / WebAuthn assertions or hardware-backed human authentication tokens.
3. **Out-of-Band Approvals:** Deliver approval requests to human operators via out-of-band user interfaces (e.g. mobile push notifications, signed web console prompts) rather than shared TTY streams.
4. **Key Management:** Store token signing keys in Hardware Security Modules (HSM) or secure key vaults inaccessible to tool workers.

## 5. Audit-log limitation

`JsonlAuditLogger` appends JSONL records. It does not use a signature, hash chain, WORM storage, or remote witness, so it is not tamper-evident. Cryptographic audit integrity is neither implemented nor claimed.
# v0.3.1 declassification and process-boundary limitation

The local trusted operator and declassification authority are research-prototype roles. Their Python objects are not protected from arbitrary code executing in the same process. The authority records declassification events and preserves the original provenance link, but it is not production authentication, signing, or isolation. Production systems must place human authentication, authorization, signing keys, and provenance creation in independently protected processes or services.

