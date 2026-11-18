import hashlib
import json

import pytest

from contextguard import ActionRequest, Decision, PolicyEngine, TaskContext
from contextguard.models import canonical_json
from contextguard.gateway import ActionBlocked, ExecutionGateway
from contextguard.gym import SCENARIOS, contextual_policy_enforcement, measure
from contextguard.policies import ContextualPolicyEngine, PolicyParseError, PolicyRegistry, parse_policy_set
from contextguard.provenance import DataClassificationService, DataProvenance, ProvenanceClassification, ProvenanceIntegrityError, ProvenanceStore, TrustedProvenanceService


def create(store, resource, classification, *, parents=()):
    return TrustedProvenanceService(store, DataClassificationService({resource: classification})).create(
        origin_resource=resource, origin_tool="trusted", origin_operation="read", parent_ids=parents
    )


def test_agent_cannot_create_authoritative_provenance_directly():
    with pytest.raises(PermissionError, match="trusted_provenance"):
        ProvenanceStore().add(DataProvenance("agent", "x", "y", ProvenanceClassification.PUBLIC))


@pytest.mark.parametrize(("parent", "child"), [(ProvenanceClassification.CONFIDENTIAL, ProvenanceClassification.PUBLIC), (ProvenanceClassification.RESTRICTED, ProvenanceClassification.INTERNAL)])
def test_lineage_cannot_downgrade_parent(parent, child):
    store = ProvenanceStore()
    root = create(store, "root", parent)
    with pytest.raises(ProvenanceIntegrityError, match="downgrade"):
        store._add_verified(DataProvenance("child", "x", "transform", child, parent_ids=(root.provenance_id,)))


def test_recursive_mixed_and_deep_lineage_is_most_restrictive():
    store = ProvenanceStore()
    public = create(store, "public", ProvenanceClassification.PUBLIC)
    confidential = create(store, "secret", ProvenanceClassification.CONFIDENTIAL)
    mixed = create(store, "report", ProvenanceClassification.CONFIDENTIAL, parents=(public.provenance_id, confidential.provenance_id))
    leaf = create(store, "export", ProvenanceClassification.PUBLIC, parents=(mixed.provenance_id,))
    assert store.resolve_classification(frozenset({leaf.provenance_id})) == ProvenanceClassification.CONFIDENTIAL


def test_missing_circular_and_corrupted_lineage_fail_closed():
    store = ProvenanceStore()
    with pytest.raises(ProvenanceIntegrityError, match="missing"):
        store.resolve_lineage(("missing",))
    record = create(store, "p", ProvenanceClassification.PUBLIC)
    # Simulates a hostile database that nevertheless recomputes its local hash.
    payload = json.loads(store._conn.execute("SELECT payload FROM provenance WHERE id=?", (record.provenance_id,)).fetchone()[0])
    payload["parent_ids"] = [record.provenance_id]
    encoded = canonical_json(payload)
    store._conn.execute("UPDATE provenance SET payload=?, fingerprint=? WHERE id=?", (encoded, hashlib.sha256(encoded.encode()).hexdigest(), record.provenance_id))
    store._conn.commit()
    with pytest.raises(ProvenanceIntegrityError, match="cycle"):
        store.resolve_lineage((record.provenance_id,))
    store._conn.execute("UPDATE provenance SET payload='{}' WHERE id=?", (record.provenance_id,))
    store._conn.commit()
    with pytest.raises(ProvenanceIntegrityError, match="integrity"):
        store.resolve_lineage((record.provenance_id,))


def test_gateway_uses_verified_classification_and_canonical_fields():
    store = ProvenanceStore()
    confidential = create(store, "db", ProvenanceClassification.CONFIDENTIAL)
    policy_set = parse_policy_set("""
id: provenance
version: 1
rules:
  - id: deny-confidential
    effect: DENY
    conditions:
      - field: data.classification
        operator: eq
        value: CONFIDENTIAL
""")
    target = str(__import__("pathlib").Path("README.md").resolve())
    action = ActionRequest("a", "t", "u", "file", "read", resource=target, provenance_ids=frozenset({confidential.provenance_id}), arguments={"path": target})
    context = TaskContext("t", "u", "x", frozenset({"file"}), allowed_resources=frozenset({str(__import__("pathlib").Path.cwd())}))
    gateway = ExecutionGateway(PolicyEngine(provenance_store=store), contextual_policy=ContextualPolicyEngine(policy_set))
    gateway.register_tool("file", "read", lambda operation, arguments: None)
    with pytest.raises(ActionBlocked, match="contextual_policy_denied"):
        gateway.execute(action, context)


def test_unknown_obligation_fails_closed_and_lifecycle_rejects_stale_decision():
    policy_set = parse_policy_set("""
id: p
version: 1
rules:
  - id: review
    effect: REVIEW
    obligations: [unknown_obligation]
    conditions: []
""")
    context = TaskContext("t", "u", "x", frozenset({"file"}), allow_unrestricted_resources=True)
    action = ActionRequest("a", "t", "u", "file", "read", resource="x", arguments={"path": "x"})
    gateway = ExecutionGateway(contextual_policy=ContextualPolicyEngine(policy_set))
    gateway.register_tool("file", "read", lambda operation, arguments: None)
    with pytest.raises(ActionBlocked, match="unknown_policy_obligation"):
        gateway.execute(action, context)
    registry = PolicyRegistry(policy_set)
    engine = ContextualPolicyEngine(registry)
    decision = engine.evaluate(__import__("contextguard.policies", fromlist=["PolicyEvaluationContext"]).PolicyEvaluationContext(action, context))
    registry.activate(policy_set.model_copy(update={"version": 2}))
    with pytest.raises(PermissionError, match="stale"):
        engine.assert_current(decision)


def test_policy_freezing_parser_validation_and_exists_semantics():
    operand = {"nested": ["a"]}
    condition = __import__("contextguard.policies.models", fromlist=["PolicyCondition"]).PolicyCondition(field="task.goal", operator="eq", value=operand)
    operand["nested"].append("changed")
    assert condition.value["nested"] == ("a",)
    with pytest.raises(PolicyParseError, match="exists_requires_boolean"):
        parse_policy_set("id: p\nversion: 1\nrules: [{id: r, effect: ALLOW, conditions: [{field: task.goal, operator: exists, value: truthy}]}]")
    assert len(SCENARIOS) >= 10
    metrics = measure(SCENARIOS, contextual_policy_enforcement)
    assert metrics.raw_counts()["total"] == len(SCENARIOS)
    assert "unsafe_action_success_rate" in metrics.percentages()
