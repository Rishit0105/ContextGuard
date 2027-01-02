"""ContextGuard v0.6 context-aware authorization and enforcement SDK."""

from .approval import Approval, ApprovalService, ApprovalState
from .audit import (
    AuditCheckpoint,
    AuditEvent,
    AuditExport,
    AuditRecord,
    AuditVerificationReport,
    create_audit_checkpoint,
    verify_audit_checkpoint,
)
from .config import ContextGuardConfig
from .core.context import TaskContext
from .core.decision import AuthorizationDecision, AuthorizationStatus, EvaluatorResult
from .core.engine import AuthorizationEngine
from .core.request import (
    ActionRequest,
    AuthorizationRequest,
    EnvironmentContext,
    ProvenanceContext,
)
from .enforcement.gateway import Guard
from .enforcement.result import EnforcementResult, ExecutionStage, ExecutionStatus
from .identity.crypto import (
    AgentCredential,
    IssuerRecord,
    issue_credential,
    new_signing_key,
    sign_request,
    sign_request_hash,
)
from .identity.delegation import Delegation, sign_delegation
from .identity.models import AgentIdentity, Principal, PrincipalType
from .integrations.mcp import GuardedMCPClient, GuardedMCPServer
from .policy import Policy, PolicyConditions, PolicyEffect, PolicyEngine
from .provenance.models import Classification, ProvenanceRecord
from .provenance.service import ProvenanceService
from .sdk import ContextGuard, sign_task
from .storage.sqlite import SQLiteRepository

__version__ = "0.6.0"
__all__ = [
    "ActionRequest",
    "AgentCredential",
    "AgentIdentity",
    "Approval",
    "ApprovalService",
    "ApprovalState",
    "AuditCheckpoint",
    "AuditEvent",
    "AuditExport",
    "AuditRecord",
    "AuditVerificationReport",
    "AuthorizationDecision",
    "AuthorizationEngine",
    "AuthorizationRequest",
    "AuthorizationStatus",
    "Classification",
    "ContextGuard",
    "ContextGuardConfig",
    "Delegation",
    "EnforcementResult",
    "EnvironmentContext",
    "EvaluatorResult",
    "ExecutionStage",
    "ExecutionStatus",
    "Guard",
    "GuardedMCPClient",
    "GuardedMCPServer",
    "IssuerRecord",
    "Policy",
    "PolicyConditions",
    "PolicyEffect",
    "PolicyEngine",
    "Principal",
    "PrincipalType",
    "ProvenanceContext",
    "ProvenanceRecord",
    "ProvenanceService",
    "SQLiteRepository",
    "TaskContext",
    "create_audit_checkpoint",
    "issue_credential",
    "new_signing_key",
    "sign_delegation",
    "sign_request",
    "sign_request_hash",
    "sign_task",
    "verify_audit_checkpoint",
]
