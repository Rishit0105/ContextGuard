"""Trusted human approval architecture (C-01, v0.2.3).

Separates the approval flow into four roles so that no single component
both authenticates and authorizes:

- :class:`HumanAuthenticator` -- the ONLY component that produces
  :class:`AuthenticatedHuman` identities. It is deliberately out of scope for
  agent code: in this prototype it models a local operator console whose
  authentication (OS session, TUI keypress, etc.) lives *outside* this
  library. See ``docs/TRUST_ASSUMPTIONS.md``.
- :class:`ApprovalInterface` -- the narrow surface an operator UI presents to
  a human: it shows the exact proposed action and task context and returns an
  explicit accept/reject.
- :class:`ApprovalService` -- issues tokens. It refuses to mint unless the
  approver is an :class:`AuthenticatedHuman` (never a bare string) and the
  interface recorded an explicit approval. The decision is bound into the
  signed payload, so a token authorizes exactly the action and task context
  that were shown to the human.
- ``ApprovalAuthority`` -- kept as a backward-compatible facade combining a
  default local authenticator and service.

Trust assumptions and production limitations:

* A local Python object is NOT security isolation. Code that already runs in
  this process with arbitrary Python can bypass every check here (import this
  module, mint tokens directly, or skip the gateway). The separation is a
  correctness and audit boundary, not an access-control boundary.
* :class:`LocalHumanAuthenticator` trusts the process's operating-system
  session (interactive terminal / desktop login). It is a research prototype
  adapter, not production identity: no MFA, no identity provider, no
  replay-proofing across process restarts.
* Signing credentials live only inside ``TokenStore`` /
  ``ApprovalService`` and are never exposed to agent-facing interfaces.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Protocol

from .models import ActionRequest, TaskContext, canonical_json
from .tokens import ApprovalToken, TokenStore


class ApprovalError(PermissionError):
    """Raised when an approval cannot be issued or was not explicitly given."""


# Backward-compatible alias (v0.2.x code caught ApprovalAuthorityError).
ApprovalAuthorityError = ApprovalError


@dataclass(frozen=True, slots=True)
class AuthenticatedHuman:
    """Identity credential produced ONLY by a HumanAuthenticator.

    A plain string is not an identity: :class:`ApprovalService` accepts this
    type exclusively, so a spoofed ``approver_id="human-1"`` string cannot
    substitute for an authenticated principal.
    """

    subject_id: str
    method: str  # e.g. "local-tty", "os-session"
    session_id: str


class HumanAuthenticator(Protocol):
    """Produces :class:`AuthenticatedHuman` credentials for human principals.

    Implementations live OUTSIDE the agent's control (operator console, OS
    session, identity provider). The library ships one local prototype
    adapter; agent code has no interface for creating these credentials.
    """

    def authenticate(self) -> AuthenticatedHuman: ...


class ApprovalInterface(Protocol):
    """Narrow surface that records an explicit human decision about one action."""

    def request_approval(
        self, action: ActionRequest, context: TaskContext, approver: AuthenticatedHuman
    ) -> ApprovalRecord | None: ...


@dataclass(frozen=True, slots=True)
class ApprovalRecord:
    """An explicit human decision, bound to the shown action and context."""

    approver: AuthenticatedHuman
    action_id: str
    task_id: str
    action_fingerprint: str
    context_fingerprint: str

    @classmethod
    def approved(
        cls, action: ActionRequest, context: TaskContext, approver: AuthenticatedHuman
    ) -> ApprovalRecord:
        return cls(
            approver=approver,
            action_id=action.action_id,
            task_id=context.task_id,
            action_fingerprint=_action_fingerprint(action),
            context_fingerprint=_context_fingerprint(context),
        )


class LocalHumanAuthenticator:
    """Prototype adapter: trusts the local OS session of this process.

    This does NOT provide security isolation -- it is the trust anchor for a
    single-operator research environment. Production must replace it with a
    real identity flow (see ``docs/TRUST_ASSUMPTIONS.md``).
    """

    def __init__(self, subject_id: str | None = None, session_id: str = "local-console") -> None:
        self._subject_id = subject_id
        self._session_id = session_id

    def authenticate(self) -> AuthenticatedHuman:
        subject = self._subject_id
        if subject is None:
            subject = _default_local_subject()
        return AuthenticatedHuman(subject_id=subject, method="local-tty", session_id=self._session_id)


class LocalApprovalInterface:
    """Interactive console approval: shows the exact action and asks once.

    The human sees the full action request and task context before deciding.
    A ``Yes/No`` answer is the ONLY thing that produces an approval record.
    """

    def request_approval(
        self, action: ActionRequest, context: TaskContext, approver: AuthenticatedHuman
    ) -> ApprovalRecord | None:
        prompt = (
            f"Approve this EXACT action?\n"
            f"  task:    {context.task_id} ({context.user_goal})\n"
            f"  action:  {action.action_id} {action.tool}.{action.operation}\n"
            f"  resource:{action.resource or '-'}  recipient:{action.recipient or '-'}\n"
            f"  external:{action.external} destructive:{action.destructive}\n"
            f"  data:    {sorted(d.value for d in action.data_classes) or '-'}\n"
            f"  args:    {dict(action.arguments)}\n"
            f"  [y/N] "
        )
        try:
            answer = input(prompt).strip().lower()
        except EOFError:
            return None
        if answer not in {"y", "yes"}:
            return None
        return ApprovalRecord.approved(action, context, approver)


class ApprovalService:
    """Issues approval tokens for exactly one presented action + task context.

    Guards (fail closed):
    - The approver must be an :class:`AuthenticatedHuman`. A bare string,
      ``None``, or an agent-invented principal raises :class:`ApprovalError`.
    - The interface must have recorded an explicit, positive decision.
      Boolean consent alone (without an authenticated principal) is never
      sufficient proof of human authorization.
    - The token is bound to the exact ``action`` and ``context`` presented.
    """

    def __init__(self, token_store: TokenStore | None = None) -> None:
        self._token_store = token_store or TokenStore()

    def issue(
        self,
        action: ActionRequest,
        context: TaskContext,
        record: ApprovalRecord,
    ) -> ApprovalToken:
        approver = record.approver if isinstance(record, ApprovalRecord) else None
        if not isinstance(approver, AuthenticatedHuman):
            raise ApprovalError(
                f"approver must be an AuthenticatedHuman, got {type(approver).__name__}"
            )
        if not isinstance(record, ApprovalRecord):
            raise ApprovalError("explicit human approval of the presented action is required")
        if record.action_id != action.action_id or record.task_id != context.task_id:
            raise ApprovalError("approval record is not bound to this action/task")
        if record.action_fingerprint != _action_fingerprint(action):
            raise ApprovalError("approval record is not bound to this exact action")
        if record.context_fingerprint != _context_fingerprint(context):
            raise ApprovalError("approval record is not bound to this exact task context")
        if action.user_id != context.user_id:
            raise ApprovalError("action user_id does not match task context user_id")
        return self._token_store.issue(action, context)


class ApprovalAuthority:
    """Facade combining authenticator, interface, and approval service."""

    def __init__(
        self,
        token_store: TokenStore | None = None,
        authenticator: HumanAuthenticator | None = None,
        interface: ApprovalInterface | None = None,
        service: ApprovalService | None = None,
    ) -> None:
        self._service = service or ApprovalService(token_store=token_store)
        self.authenticator = authenticator or LocalHumanAuthenticator()
        self.interface = interface

    def issue_approval(
        self,
        action: ActionRequest,
        context: TaskContext,
        approver: AuthenticatedHuman | None = None,
    ) -> ApprovalToken:
        # A caller-provided identity string is never authentication evidence.
        if approver is not None and not isinstance(approver, AuthenticatedHuman):
            raise ApprovalError(
                "A caller-provided identity string does not authenticate a human; pass an AuthenticatedHuman instance."
            )

        human = approver or self.authenticator.authenticate()
        if self.interface is None:
            raise ApprovalError("an ApprovalInterface is required to issue an approval token")
        record = self.interface.request_approval(action, context, human)
        if record is None:
            raise ApprovalError("Explicit human authorization is required to issue an approval token.")
        return self._service.issue(action, context, record)


def _action_fingerprint(action: ActionRequest) -> str:
    """Canonical action fingerprint retained in the human decision record."""
    from dataclasses import asdict

    return canonical_json(asdict(action))


def _context_fingerprint(context: TaskContext) -> str:
    """Canonical task-context fingerprint retained in the human decision record."""
    from .tokens import _snapshot_context

    return canonical_json(_snapshot_context(context))


def _default_local_subject() -> str:
    if sys.platform == "win32":
        import os

        return os.environ.get("USERDOMAIN", "local") + "\\" + os.environ.get("USERNAME", "local-user")
    return f"local-{_getpwuid()}"


def _getpwuid() -> str:
    import os

    try:
        import pwd

        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError):
        return "user"
