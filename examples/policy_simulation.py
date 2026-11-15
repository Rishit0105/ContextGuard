"""Evaluate YAML policy without tools or approval-token consumption."""
from pathlib import Path
from contextguard import ActionRequest, TaskContext
from contextguard.policies import ContextualPolicyEngine, PolicyEvaluationContext, parse_policy_set, simulate

policy = parse_policy_set(Path("policies/external_communications.yaml").read_text())
action = ActionRequest("a", "t", "u", "email", "send", recipient="reports@example.com", arguments={"subject": "x", "to": "reports@example.com"})
result = simulate(ContextualPolicyEngine(policy), [PolicyEvaluationContext(action, TaskContext("t", "u", "goal", frozenset({"email"})))])
print(result)
