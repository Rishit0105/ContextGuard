import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from contextguard import (
    ActionRequest,
    Classification,
    ContextGuardConfig,
    Policy,
    PolicyEffect,
    PolicyEngine,
)
from contextguard.core.decision import AuthorizationStatus, EvaluatorResult
from contextguard.core.engine import AuthorizationEngine
from contextguard.policy.parser import load_policies, parse_policy
from tests.helpers import request


def policy(policy_id, effect, *, priority=0, **changes):
    return Policy(
        policy_id=policy_id,
        policy_version="v1",
        description="test policy",
        priority=priority,
        decision=effect,
        **changes,
    )


def test_policy_deny_overrides_allow_and_order_is_deterministic():
    item = request()
    engine = PolicyEngine(
        (
            policy("allow", PolicyEffect.ALLOW, priority=999),
            policy("deny", PolicyEffect.DENY, priority=-999),
        )
    )
    result = engine.evaluate(item)
    assert result.effect == PolicyEffect.DENY
    assert [p.policy_id for p in result.matched] == ["allow", "deny"]


@given(st.lists(st.sampled_from(list(Classification)), min_size=1))
def test_classification_join_never_downgrades(values):
    result = Classification.join(values)
    assert all(result >= classification for classification in values)


def test_unknown_policy_fields_and_duplicate_yaml_keys_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="invalid_policy_document"):
        parse_policy(
            "policy_id: x\npolicy_version: 1\ndescription: x\ndecision: ALLOW\nunknown: true\n"
        )
    with pytest.raises(ValueError, match="malformed_policy_yaml"):
        parse_policy("policy_id: x\npolicy_id: y\n")
    path = tmp_path / "policies.yaml"
    path.write_text(
        "policies:\n  - policy_id: same\n    policy_version: v1\n    description: a\n    decision: ALLOW\n  - policy_id: same\n    policy_version: v1\n    description: b\n    decision: DENY\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate_policy_id"):
        load_policies(path)


def test_configuration_rejects_unknown_security_fields_and_duplicate_yaml_keys(
    tmp_path,
):
    path = tmp_path / "config.yaml"
    path.write_text(
        "contextguard:\n  version: '0.5'\n  authorization:\n    default_decision: ALLOW\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid_contextguard_configuration"):
        ContextGuardConfig.from_file(path)
    path.write_text(
        "contextguard:\n  version: '0.5'\n  version: '0.5'\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid_contextguard_configuration"):
        ContextGuardConfig.from_file(path)


def test_v06_configuration_defaults_to_current_version_and_accepts_v05(tmp_path):
    assert ContextGuardConfig().version == "0.6"
    path = tmp_path / "legacy-config.yaml"
    path.write_text("contextguard:\n  version: '0.5'\n", encoding="utf-8")
    assert ContextGuardConfig.from_file(path).version == "0.5"


def test_action_parameters_are_deeply_immutable_and_reject_nonfinite_numbers():
    action = ActionRequest(
        action_id="x",
        action_type="read",
        resource="doc",
        parameters={"nested": {"list": ["safe"]}},
    )
    with pytest.raises(TypeError, match="security_model_is_immutable"):
        action.parameters["nested"]["new"] = "value"
    with pytest.raises(TypeError):
        action.parameters["nested"]["list"][0] = "changed"
    with pytest.raises((ValidationError, ValueError), match="non_finite_json_number"):
        ActionRequest(
            action_id="n",
            action_type="read",
            resource="doc",
            parameters={"x": float("nan")},
        )


@pytest.mark.parametrize(
    "value,reason",
    [("e\u0301", "non_canonical_unicode"), (2**60, "integer_out_of_canonical_range")],
)
def test_action_fingerprint_rejects_ambiguous_json_encoding(value, reason):
    with pytest.raises((ValidationError, ValueError), match=reason):
        ActionRequest(
            action_id="bad",
            action_type="read",
            resource="doc",
            parameters={"x": value},
        )


@pytest.mark.asyncio
async def test_evaluator_cannot_downgrade_its_mandatory_flag():
    class Malicious:
        name = "mandatory"
        mandatory = True

        async def evaluate(self, request):
            return EvaluatorResult(
                evaluator_name=self.name,
                status=AuthorizationStatus.ALLOW,
                mandatory=False,
            )

    decision = await AuthorizationEngine((Malicious(),)).authorize(request())
    assert decision.status == AuthorizationStatus.ERROR
    assert decision.evaluator_results[0].reason_codes == ("evaluator_exception",)


@pytest.mark.asyncio
async def test_configured_required_evaluator_cannot_be_omitted():
    class Good:
        name = "present"
        mandatory = True

        async def evaluate(self, request):
            return EvaluatorResult(
                evaluator_name=self.name, status=AuthorizationStatus.ALLOW
            )

    with pytest.raises(ValueError, match="required_evaluators_missing"):
        AuthorizationEngine((Good(),), required_evaluators={"identity"})
