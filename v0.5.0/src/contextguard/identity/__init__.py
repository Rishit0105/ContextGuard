"""Identity claims and authenticated principals."""

from .crypto import AgentCredential, IssuerRecord, issue_credential, new_signing_key
from .delegation import Delegation
from .models import AgentIdentity, Principal, PrincipalType

__all__ = [
    "AgentCredential",
    "AgentIdentity",
    "Delegation",
    "IssuerRecord",
    "Principal",
    "PrincipalType",
    "issue_credential",
    "new_signing_key",
]
