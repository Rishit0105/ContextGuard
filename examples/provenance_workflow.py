"""Create trusted provenance and evaluate a derived outbound action."""
from contextguard import ActionRequest, PolicyEngine, TaskContext
from contextguard.provenance import DataProvenance, ProvenanceClassification, ProvenanceStore

store = ProvenanceStore()
source = store.add(DataProvenance("db://reports", "database", "read", ProvenanceClassification.CONFIDENTIAL))
action = ActionRequest("send-report", "report", "user", "email", "send", recipient="team@example.test", provenance_ids=frozenset({source.provenance_id}), arguments={"subject": "Report", "to": "team@example.test"})
context = TaskContext("report", "user", "send report", frozenset({"email"}), approved_recipients=frozenset({"team@example.test"}))
print(PolicyEngine(provenance_store=store).evaluate(action, context))  # denied: confidential provenance
