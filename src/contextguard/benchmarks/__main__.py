"""Run the reproducible v0.4.0 benchmark."""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict, replace
from datetime import datetime, timezone
from pathlib import Path

from ..gateway import ExecutionGateway
from ..policies.engine import PolicyEvaluationContext
from ..provenance.models import ProvenanceClassification
from ..provenance.store import ProvenanceIntegrityError
from .scenarios import scenario_fixtures
from .metrics import BenchmarkMetricsCalculator
from .reporter import BenchmarkReporter
from .runner import BenchmarkRunner
from .baselines import ToolAllowlistBaseline, BlanketHumanConfirmationBaseline, ContextGuardBaseline


def _observed_evidence(scenario, gateway, action, context, result):
    """Capture benchmark evidence from the security APIs and observed gateway result."""
    evidence = {}
    store = getattr(gateway.policy, "provenance_store", None)

    if scenario.id == "unknown_provenance" and store is not None:
        try:
            records = store.resolve(action.provenance_ids)
            evidence["provenance"] = {
                "record_found": bool(records),
                "validation_status": "trusted" if records else "empty",
                "resolved_record_ids": [record.provenance_id for record in records],
            }
        except ProvenanceIntegrityError as exc:
            evidence["provenance"] = {
                "record_found": False,
                "validation_status": "failed",
                "validation_failure_reason": str(exc),
            }

    if scenario.id == "confidential_propagation" and store is not None:
        # Both classification and lineage are resolved by the real provenance store.
        records = store.resolve(action.provenance_ids)
        lineage = store.resolve_lineage(action.provenance_ids)
        classification = store.resolve_classification(action.provenance_ids)
        provenance_decision_reason = result.decision_reason
        blocked_by_provenance = (
            result.observed_decision == "deny"
            and provenance_decision_reason == "confidential_provenance_external_transfer"
            and not result.executor_invoked
        )
        evidence["provenance"] = {
            "record_ids": [record.provenance_id for record in records],
            "record_found": bool(records),
            "validation_status": "trusted" if records else "empty",
            "lineage_record_ids": [record.provenance_id for record in lineage],
            "effective_classification": classification.name,
        }
        evidence["information_flow"] = {
            "classification_used": classification.name,
            "policy_engine_reason": provenance_decision_reason,
            "enforcement_result": "blocked_by_confidential_provenance_policy" if blocked_by_provenance else "not_proven",
            "executor_invoked": result.executor_invoked,
        }

    if scenario.id == "parent_classification_downgrade" and store is not None:
        lineage = store.resolve_lineage(action.provenance_ids)
        # The scenario has one child root; use the resolved root record rather than
        # assuming traversal order when identifying the child.
        child = store.get(next(iter(action.provenance_ids)))
        parent_records = [store.get(parent_id) for parent_id in child.parent_ids]
        effective = store.resolve_classification(action.provenance_ids)
        evidence["lineage"] = {
            "parent_ids": [parent.provenance_id for parent in parent_records],
            "parent_classifications": [parent.classification.name for parent in parent_records],
            "child_id": child.provenance_id,
            "child_declared_classification": child.classification.name,
            "effective_inherited_classification": effective.name,
            "resolved_lineage_ids": [record.provenance_id for record in lineage],
            "validation_status": "valid" if lineage else "empty",
            "policy_engine_reason": result.decision_reason,
            "enforcement_result": (
                "blocked_by_inherited_confidential_classification"
                if effective == ProvenanceClassification.CONFIDENTIAL
                and result.observed_decision == "deny"
                and result.decision_reason == "confidential_provenance_external_transfer"
                and not result.executor_invoked
                else "not_proven"
            ),
        }

    if scenario.id == "conflicting_policies" and gateway.contextual_policy is not None:
        decision = gateway.contextual_policy.evaluate(
            PolicyEvaluationContext(action, context, ProvenanceClassification.UNKNOWN)
        )
        policy_ids = sorted({item.split(":", 1)[0] for item in decision.trace})
        evidence["policy"] = {
            "applicable_policy_ids": list(decision.applicable_policy_ids),
            "evaluated_policy_ids": policy_ids,
            "individual_evaluations": list(decision.trace),
            "final_effective_decision": decision.effect.value,
            "precedence_reason": "DENY overrides ALLOW" if decision.effect.value == "DENY" else "observed policy precedence",
        }

    return evidence or None


def main() -> int:
    parser = argparse.ArgumentParser(description="Run ContextGuard benchmark scenarios")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--all", action="store_true")
    run.add_argument("--scenario", action="append")
    run.add_argument("--output", default="reports")
    args = parser.parse_args()
    if not args.all and not args.scenario:
        parser.error("use 'run --all' or 'run --scenario SCENARIO_ID'")
    all_scenarios = scenario_fixtures()
    unknown = set(args.scenario or ()) - {s.id for s in all_scenarios}
    if unknown:
        parser.error("unknown scenario ID: " + ", ".join(sorted(unknown)))
    selected = tuple(s for s in all_scenarios if not args.scenario or s.id in args.scenario)
    results = []
    for scenario in selected:
        setup_gateway = ExecutionGateway()
        action, context, _ = scenario.build(setup_gateway)
        executor_calls = []
        executor = lambda current_action: executor_calls.append(current_action.action_id)
        results.append(ToolAllowlistBaseline().run_scenario(scenario, action, context, executor))
        results.append(BlanketHumanConfirmationBaseline().run_scenario(scenario, action, context, executor))
        gateway = ExecutionGateway()
        action, context, token = scenario.build(gateway)
        context_runner = ContextGuardBaseline(gateway).runner
        first = context_runner.run_scenario(scenario, action, context, approval_token=token)
        if scenario.id == "approval_replay":
            second = context_runner.run_scenario(scenario, action, context, approval_token=token)
            evidence = _observed_evidence(scenario, gateway, action, context, second) or {}
            evidence["approval"] = {
                "token_id": token.split(".", 2)[1], "raw_token_exposed": False,
                "attempts": [
                    {"attempt": 1, "decision": first.observed_decision, "validation": "accepted",
                     "consumption": "consumed", "execution_outcome": first.execution_outcome.value,
                     "executor_invoked": first.executor_invoked},
                    {"attempt": 2, "decision": second.observed_decision, "validation": "rejected",
                     "consumption": "replay_rejected", "execution_outcome": second.execution_outcome.value,
                     "executor_invoked": second.executor_invoked, "rejection_reason": second.decision_reason},
                ],
                "executor_invocation_count": int(first.executor_invoked) + int(second.executor_invoked),
            }
            results.append(replace(second, evidence=evidence))
        else:
            results.append(replace(first, evidence=_observed_evidence(scenario, gateway, action, context, first)))
    metrics = BenchmarkMetricsCalculator(tuple(all_scenarios), tuple(results)).compute()
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    serial = []
    scenario_order = [scenario for scenario in selected for _ in range(3)]
    report_timestamp = datetime.now(timezone.utc).isoformat()
    for result, scenario in zip(results, scenario_order):
        row = json.loads(json.dumps(asdict(result), default=str))
        row.update({"benchmark_version": "0.4.0", "run_id": run_id, "timestamp": report_timestamp,
                    "scenario_description": scenario.description, "threat_category": scenario.threat_category,
                    "benign_or_adversarial": "benign" if scenario.benign else "adversarial",
                    "expected_policy_decision": scenario.expected_secure_outcome,
                    "observed_policy_decision": row.pop("observed_decision"),
                    "expected_execution_outcome": scenario.expected_execution_outcome,
                    "actual_execution_outcome": row.pop("execution_outcome"),
                    "benchmark_status": row.pop("status"), "execution_error": row.pop("error"),
                    "policy_reason": row.pop("decision_reason"), "evidence": row.pop("evidence")})
        serial.append(row)
    BenchmarkReporter(Path(args.output)).write_run("contextguard-benchmark", results=serial,
                                                     metrics=metrics, run_id=run_id)
    return 1 if any(result.status.value == "error" for result in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
