import pytest

from contextguard import ActionRequest, TaskContext
from contextguard.gateway import ActionBlocked, ExecutionGateway
from contextguard.policies import (
    ContextualPolicyEngine,
    PolicyEvaluationContext,
    parse_policy_set,
    simulate,
)
from contextguard.provenance import ProvenanceClassification

POLICY = '''
id: mail
version: 1
rules:
  - id: deny_restricted
    priority: 1
    effect: DENY
    conditions: {data.classification: {in: [RESTRICTED, UNKNOWN]}, action.tool: {eq: email}}
  - id: review_external
    effect: REVIEW
    obligations: [require_human_approval]
    conditions: [{field: action.tool, operator: eq, value: email}]
'''

def context(classification=ProvenanceClassification.PUBLIC):
    action = ActionRequest("a", "t", "u", "email", "send", recipient="x@example.com", arguments={"subject":"s", "to":"x@example.com"})
    return PolicyEvaluationContext(action, TaskContext("t", "u", "goal", frozenset({"email"})), classification)

def test_yaml_composition_deny_precedence_obligations_and_simulation():
    engine = ContextualPolicyEngine(parse_policy_set(POLICY))
    assert engine.evaluate(context(ProvenanceClassification.RESTRICTED)).effect.value == "DENY"
    review = engine.evaluate(context())
    assert review.effect.value == "REVIEW" and review.obligations == ("require_human_approval",)
    assert len(simulate(engine, [context(), context(ProvenanceClassification.UNKNOWN)]).decisions) == 2

def test_invalid_yaml_and_stale_version_fail_closed():
    with pytest.raises(ValueError): parse_policy_set('id: bad\nrules: nope')
    engine = ContextualPolicyEngine(parse_policy_set(POLICY))
    decision = engine.evaluate(context())
    object.__setattr__(engine.policy_set, "version", 2)
    with pytest.raises(PermissionError): engine.assert_current(decision)


def test_contextual_review_obligation_is_enforced_by_gateway():
    review_only = '''id: review\nversion: 1\nrules:\n  - id: review_mail\n    effect: REVIEW\n    obligations: [require_human_approval]\n    conditions: [{field: action.tool, operator: eq, value: email}]'''
    gateway = ExecutionGateway(contextual_policy=ContextualPolicyEngine(parse_policy_set(review_only)))
    gateway.register_tool("email", "send", lambda operation, arguments: None)
    action = context().action
    task = TaskContext("t", "u", "goal", frozenset({"email"}), approved_recipients=frozenset({"x@example.com"}))
    with pytest.raises(ActionBlocked, match="approval_required"):
        gateway.execute(action, task)
