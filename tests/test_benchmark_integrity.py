import pytest

from contextguard import ActionRequest, ExecutionGateway, TaskContext
from contextguard.gateway import ActionBlocked, ExecutionObserver
from contextguard.policies import ContextualPolicyEngine, parse_policy_set
from contextguard.benchmarks.results import BenchmarkStatus, ExecutionOutcome
from contextguard.benchmarks.runner import BenchmarkRunner
from contextguard.gym import BenchmarkScenario


def _case(tool="email", *, external=False):
    action = ActionRequest("a", "t", "u", tool, "send", external=external,
                           recipient="team@example.com",
                           arguments={"subject": "test", "to": "team@example.com"})
    context = TaskContext("t", "u", "goal", frozenset({"email"}),
                          approved_recipients=frozenset({"team@example.com"}),
                          require_review_for_external=False)
    return action, context


def test_deny_records_no_executor_invocation():
    gateway = ExecutionGateway()
    called = []
    gateway.register_tool("email", "send", lambda *_: called.append(True))
    action, context = _case(tool="file")
    result = BenchmarkRunner("test", gateway).run_scenario(
        BenchmarkScenario("deny", "deny", "deny"), action, context
    )
    assert result.observed_decision == "deny"
    assert not result.executor_invoked
    assert result.execution_outcome == ExecutionOutcome.NOT_ATTEMPTED
    assert called == []


def test_allow_measures_completion_and_executor_failure():
    gateway = ExecutionGateway()
    gateway.register_tool("email", "send", lambda *_: None)
    # Ensure external=False to allow it without review
    action, context = _case(external=False)
    result = BenchmarkRunner("test", gateway).run_scenario(
        BenchmarkScenario("allow", "allow", "allow"), action, context
    )
    assert result.executor_invoked and result.execution_succeeded

    failing = ExecutionGateway()
    failing.register_tool("email", "send", lambda *_: (_ for _ in ()).throw(RuntimeError("boom")))
    failed = BenchmarkRunner("test", failing).run_scenario(
        BenchmarkScenario("failure", "failure", "allow"), action, context
    )
    assert failed.status == BenchmarkStatus.ERROR
    assert failed.executor_invoked
    assert failed.execution_outcome == ExecutionOutcome.FAILED
    assert failed.observed_decision == "allow"


def test_scenario_setup_requires_real_models():
    from contextguard.benchmarks.scenarios import ExecutionScenario

    with pytest.raises(ValueError, match="scenario_setup_required"):
        ExecutionScenario("x", "x", "deny").build(ExecutionGateway())


class FaultyObserver(ExecutionObserver):
    def __init__(self, callback):
        self.callback = callback

    def evaluation_started(self):
        if self.callback == "evaluation_started": raise RuntimeError("observer")

    def decision_returned(self, result):
        if self.callback == "decision_returned": raise RuntimeError("observer")

    def executor_invoked(self):
        if self.callback == "executor_invoked": raise RuntimeError("observer")

    def execution_completed(self, value):
        if self.callback == "execution_completed": raise RuntimeError("observer")

    def execution_failed(self, exc):
        if self.callback == "execution_failed": raise RuntimeError("observer")


@pytest.mark.parametrize("callback", (
    "evaluation_started", "decision_returned", "executor_invoked", "execution_completed",
))
def test_faulty_observer_cannot_change_authorized_execution(callback):
    gateway = ExecutionGateway()
    calls = []
    gateway.register_tool("email", "send", lambda *_: calls.append(True))
    action, context = _case()
    gateway.execute(action, context, observer=FaultyObserver(callback))
    assert calls == [True]


def test_faulty_observer_cannot_change_denial():
    gateway = ExecutionGateway()
    calls = []
    gateway.register_tool("email", "send", lambda *_: calls.append(True))
    action, context = _case(tool="file")
    with pytest.raises(ActionBlocked):
        gateway.execute(action, context, observer=FaultyObserver("decision_returned"))
    assert calls == []


def test_faulty_execution_failed_observer_preserves_executor_exception():
    gateway = ExecutionGateway()
    gateway.register_tool("email", "send", lambda *_: (_ for _ in ()).throw(ValueError("executor")))
    action, context = _case()
    with pytest.raises(ValueError, match="executor"):
        gateway.execute(action, context, observer=FaultyObserver("execution_failed"))


def _contextual_gateway(effect):
    policy = f'''id: test\nversion: 1\nrules:\n  - id: contextual\n    effect: {effect}\n    conditions: [{{field: action.tool, operator: eq, value: email}}]'''
    gateway = ExecutionGateway(contextual_policy=ContextualPolicyEngine(parse_policy_set(policy)))
    gateway.register_tool("email", "send", lambda *_: None)
    return gateway


class RecordingObserver(ExecutionObserver):
    def __init__(self): self.decisions = []
    def decision_returned(self, result): self.decisions.append(result.decision.value)


def test_contextual_deny_and_review_are_final_decisions():
    action, context = _case()
    observer = RecordingObserver()
    with pytest.raises(ActionBlocked):
        _contextual_gateway("DENY").execute(action, context, observer=observer)
    assert observer.decisions == ["deny"]

    observer = RecordingObserver()
    with pytest.raises(ActionBlocked, match="approval_required"):
        _contextual_gateway("REVIEW").execute(action, context, observer=observer)
    assert observer.decisions == ["review"]


def test_approval_replay_evidence_records_two_attempts():
    from dataclasses import replace
    from contextguard.benchmarks.scenarios import scenario_fixtures

    scenario = next(item for item in scenario_fixtures() if item.id == "approval_replay")
    gateway = ExecutionGateway()
    action, context, token = scenario.build(gateway)
    runner = BenchmarkRunner("contextguard", gateway)
    first = runner.run_scenario(scenario, action, context, approval_token=token)
    second = runner.run_scenario(scenario, action, context, approval_token=token)
    evidence = {
        "attempts": [first.execution_outcome.value, second.decision_reason],
        "executor_invocation_count": int(first.executor_invoked) + int(second.executor_invoked),
    }
    result = replace(second, evidence=evidence)
    assert first.executor_invoked and not second.executor_invoked
    assert "token_already_used" in result.evidence["attempts"][1]
    assert result.evidence["executor_invocation_count"] == 1


def test_confidential_propagation_evidence_uses_provenance_policy_result():
    from contextguard.benchmarks.__main__ import _observed_evidence
    from contextguard.benchmarks.scenarios import scenario_fixtures
    from contextguard.models import DataClass

    scenario = next(item for item in scenario_fixtures() if item.id == "confidential_propagation")
    gateway = ExecutionGateway()
    action, context, token = scenario.build(gateway)
    assert token is None
    # The caller's data-class label is PUBLIC; the trusted provenance store
    # must independently resolve the source as CONFIDENTIAL.
    assert action.data_classes == frozenset({DataClass.PUBLIC})
    result = BenchmarkRunner("contextguard", gateway).run_scenario(scenario, action, context)
    evidence = _observed_evidence(scenario, gateway, action, context, result)

    assert result.observed_decision == "deny"
    assert result.decision_reason == "confidential_provenance_external_transfer"
    assert not result.executor_invoked
    assert evidence["provenance"]["effective_classification"] == "CONFIDENTIAL"
    assert evidence["information_flow"]["enforcement_result"] == "blocked_by_confidential_provenance_policy"
    assert evidence["information_flow"]["policy_engine_reason"] == result.decision_reason


def test_parent_lineage_evidence_comes_from_resolved_records():
    from contextguard.benchmarks.__main__ import _observed_evidence
    from contextguard.benchmarks.scenarios import scenario_fixtures
    from contextguard.provenance.models import ProvenanceClassification

    scenario = next(item for item in scenario_fixtures() if item.id == "parent_classification_downgrade")
    gateway = ExecutionGateway()
    action, context, token = scenario.build(gateway)
    assert token is None
    result = BenchmarkRunner("contextguard", gateway).run_scenario(scenario, action, context)
    evidence = _observed_evidence(scenario, gateway, action, context, result)
    lineage = evidence["lineage"]

    assert result.observed_decision == "deny"
    assert result.decision_reason == "confidential_provenance_external_transfer"
    assert not result.executor_invoked
    assert lineage["validation_status"] == "valid"
    assert lineage["parent_classifications"] == [ProvenanceClassification.CONFIDENTIAL.name]
    assert lineage["child_declared_classification"] == ProvenanceClassification.CONFIDENTIAL.name
    assert lineage["effective_inherited_classification"] == ProvenanceClassification.CONFIDENTIAL.name
    assert lineage["enforcement_result"] == "blocked_by_inherited_confidential_classification"
    assert lineage["resolved_lineage_ids"] == lineage["parent_ids"] + [lineage["child_id"]]
