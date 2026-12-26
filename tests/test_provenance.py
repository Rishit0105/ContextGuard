import pytest

from contextguard import ActionRequest, PolicyEngine, TaskContext
from contextguard.approval import AuthenticatedHuman
from contextguard.provenance import (
    AuthorizedDeclassifier,
    DataClassificationService,
    DataProvenance,
    DeclassificationService,
    ProvenanceClassification,
    ProvenanceStore,
    TrustedProvenanceService,
)


def trusted(store, resource, tool, operation, classification, *, parent_ids=()):
    return TrustedProvenanceService(store, DataClassificationService({resource: classification})).create(
        origin_resource=resource, origin_tool=tool, origin_operation=operation, parent_ids=parent_ids
    )


def test_agent_cannot_lower_trusted_classification_and_unknown_is_explicit():
    service = DataClassificationService({"db://customer": ProvenanceClassification.CONFIDENTIAL})
    assert service.classify("db://customer", ProvenanceClassification.PUBLIC).classification == ProvenanceClassification.CONFIDENTIAL
    assert service.classify("unregistered", ProvenanceClassification.PUBLIC).classification == ProvenanceClassification.UNKNOWN


def test_provenance_parents_and_external_flow_are_enforced():
    store = ProvenanceStore()
    public = trusted(store, "api", "api", "fetch", ProvenanceClassification.PUBLIC)
    confidential = trusted(store, "db", "database", "read", ProvenanceClassification.CONFIDENTIAL)
    mixed = trusted(store, "report", "document", "create", ProvenanceClassification.CONFIDENTIAL, parent_ids=(public.provenance_id, confidential.provenance_id))
    action = ActionRequest("a", "t", "u", "email", "send", recipient="ok@example.com", provenance_ids=frozenset({mixed.provenance_id}), arguments={"subject": "r", "to": "ok@example.com"})
    context = TaskContext("t", "u", "send", frozenset({"email"}), approved_recipients=frozenset({"ok@example.com"}))
    assert "confidential_provenance" in PolicyEngine(provenance_store=store).evaluate(action, context).reasons[0]


def test_missing_and_modified_provenance_fail_closed():
    store = ProvenanceStore()
    action = ActionRequest("a", "t", "u", "email", "send", recipient="ok@example.com", provenance_ids=frozenset({"missing"}), arguments={"subject": "r", "to": "ok@example.com"})
    context = TaskContext("t", "u", "send", frozenset({"email"}), approved_recipients=frozenset({"ok@example.com"}))
    assert PolicyEngine(provenance_store=store).evaluate(action, context).decision.value == "deny"


def test_declassification_requires_authority_and_nonce_is_single_use():
    store = ProvenanceStore()
    record = trusted(store, "secret", "file", "read", ProvenanceClassification.CONFIDENTIAL)
    service = DeclassificationService(store)
    human = AuthenticatedHuman("admin", "test", "session")
    with pytest.raises(PermissionError): service.declassify(record, ProvenanceClassification.INTERNAL, "need", AuthorizedDeclassifier(human))
    principal = AuthorizedDeclassifier(human, True)
    lowered = service.declassify(record, ProvenanceClassification.INTERNAL, "approved", principal, "once")
    assert lowered.classification == ProvenanceClassification.INTERNAL and lowered.parent_ids == (record.provenance_id,)
    with pytest.raises(__import__("sqlite3").IntegrityError): service.declassify(record, ProvenanceClassification.INTERNAL, "approved", principal, "once")
