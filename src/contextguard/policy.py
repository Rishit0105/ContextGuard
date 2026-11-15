"""Deterministic, fail-closed contextual policy evaluator."""
from __future__ import annotations

from dataclasses import replace

from .models import ActionRequest, DataClass, Decision, PolicyDecision, TaskContext, freeze
from .recipients import RecipientValidationError, validated_recipients
from .resources import ResourceValidationError, validated_resource
from .schemas import SchemaRegistry, SchemaValidationError, UnknownToolSchema
from .tokens import TokenStore
from .provenance.models import ProvenanceClassification, aggregate_classification
from .provenance.store import ProvenanceIntegrityError, ProvenanceStore


class PolicyEngine:
    """Evaluate an action against a user-approved task context.

    v0.2.3 schema integrity and recipient fail-closed rules:
    - The operation's schema is authoritative for destructive/external
      classification, argument names, and version.
    - An action declaring a schema version that does not match the registered
      operation is denied (``schema_version_mismatch``).
    - Required arguments must be present; unexpected arguments are rejected
      where the schema declares an explicit allowlist.
    - A recipient-addressed external operation (schema ``requires_recipient``)
      must name a recipient that is explicitly present in the approved
      recipient allowlist. An empty allowlist authorizes nothing (no implicit
      unrestricted external access).
    - Unregistered tools and operations fail closed (``unclassifiable_action``).

    The engine may hold a :class:`TokenStore` shared with the approval
    authority and gateway; when unset it lazily creates a standalone one.
    """

    VERSION = "0.2.4"

    def __init__(
        self,
        schemas: SchemaRegistry | None = None,
        token_store: TokenStore | None = None,
        provenance_store: ProvenanceStore | None = None,
    ) -> None:
        self.schemas = schemas or SchemaRegistry()
        self._token_store = token_store
        self.provenance_store = provenance_store

    @property
    def token_store(self) -> TokenStore:
        if self._token_store is None:
            self._token_store = TokenStore()
        return self._token_store

    def evaluate(self, action: ActionRequest, context: TaskContext) -> PolicyDecision:
        if action.user_id != context.user_id:
            return self._deny(["user_id_mismatch"], 100)
        if action.task_id != context.task_id:
            return self._deny(["task_context_mismatch"], 100)
        if action.tool not in context.allowed_tools:
            return self._deny(["tool_not_in_task_allowlist"], 100)
        # H-01: schema-derived risk, fail closed if unclassifiable.
        try:
            op = self.schemas.classify(action.tool, action.operation)
        except UnknownToolSchema as exc:
            return self._deny([f"unclassifiable_action:{exc}"], 100)

        trusted_classification: ProvenanceClassification | None = None
        if action.provenance_ids:
            if self.provenance_store is None:
                return self._deny(["provenance_store_unavailable"], 100)
            try:
                trusted_classification = aggregate_classification(
                    self.provenance_store.resolve(action.provenance_ids)
                )
            except ProvenanceIntegrityError as exc:
                return self._deny([str(exc)], 100)

        # Schema version integrity: an explicit version claim must match.
        if action.schema_version is not None and action.schema_version != op.version:
            return self._deny(
                [f"schema_version_mismatch:declared_{action.schema_version}_registered_{op.version}"],
                100,
            )

        # Argument integrity against the schema (required + unexpected).
        try:
            op.validate_arguments(action.arguments)
        except SchemaValidationError as exc:
            return self._deny([str(exc)], 100)

        # The schema, not caller-provided flags, defines side-effect risk.
        # Keep the original request for token binding, but return a canonical
        # action so execution/audit reflects the registered operation facts.
        classified_action = replace(
            action, external=op.is_external, destructive=op.is_destructive
        )

        # Authorize the resource the executor will actually receive, never a
        # parallel caller-supplied label. Canonicalization resolves symlinks.
        if op.resource_argument is not None:
            try:
                path = validated_resource(
                    action.resource, action.arguments.get(op.resource_argument), context
                )
            except ResourceValidationError as exc:
                return self._deny([str(exc)], 100)
            arguments = dict(classified_action.arguments)
            arguments[op.resource_argument] = path
            classified_action = replace(classified_action, resource=path, arguments=freeze(arguments))

        # Data classes authorized by the task and by the tool schema.
        disallowed_by_task = action.data_classes - context.allowed_data_classes
        if disallowed_by_task:
            return self._deny(
                ["data_class_not_authorized:" + ",".join(sorted(x.value for x in disallowed_by_task))],
                100,
            )
        disallowed_by_schema = action.data_classes - op.allowed_data_classes
        if disallowed_by_schema:
            return self._deny(["schema_data_class_not_allowed"], 100)

        risk = 0
        reasons: list[str] = []
        if op.is_external:
            risk += 35
            if context.require_review_for_external:
                reasons.append("external_side_effect_requires_review")
            # Recipient fail-closed (P1): a recipient-addressed external op
            # needs explicit recipient authorization. Empty allowlist = none.
            if op.requires_recipient:
                try:
                    recipients, arguments = validated_recipients(
                        classified_action.arguments, action.recipient, context.approved_recipients
                    )
                except RecipientValidationError as exc:
                    return self._deny([str(exc)], 100)
                classified_action = replace(
                    classified_action,
                    recipient=action.recipient.strip().casefold(),
                    recipients=recipients,
                    arguments=freeze(arguments),
                )
            if self.provenance_store is not None and not action.provenance_ids:
                return self._deny(["missing_provenance_external_transfer"], 100)
            if trusted_classification in {ProvenanceClassification.UNKNOWN, ProvenanceClassification.RESTRICTED}:
                return self._deny(["untrusted_or_restricted_provenance_external_transfer"], 100)
            if trusted_classification == ProvenanceClassification.CONFIDENTIAL:
                return self._deny(["confidential_provenance_external_transfer"], 100)
            if action.data_classes & {DataClass.CONFIDENTIAL, DataClass.SENSITIVE}:
                return self._deny(["restricted_data_cannot_leave_context"], 100)
        if op.is_destructive:
            risk += 45
            reasons.append("destructive_action_requires_review")
        if action.data_classes & {DataClass.CONFIDENTIAL, DataClass.SENSITIVE}:
            risk += 30

        if reasons:
            return PolicyDecision(
                Decision.REVIEW, tuple(reasons), self.VERSION, min(risk, 100), action=classified_action
            )
        return PolicyDecision(
            Decision.ALLOW, ("within_approved_task_scope",), self.VERSION, min(risk, 100), action=classified_action
        )

    def _deny(self, reasons: list[str], risk: int) -> PolicyDecision:
        return PolicyDecision(Decision.DENY, tuple(reasons), self.VERSION, risk)
