"""Append-only JSON Lines audit log."""
from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import ActionRequest, PolicyDecision


class JsonlAuditLogger:
    def __init__(self, path: str | Path = "contextguard-audit.jsonl") -> None:
        self.path = Path(path)

    def record(self, action: ActionRequest, decision: PolicyDecision, outcome: str = "evaluated") -> None:
        event: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": asdict(action),
            "decision": decision.decision.value,
            "reasons": list(decision.reasons),
            "risk_score": decision.risk_score,
            "policy_version": decision.policy_version,
            "outcome": outcome,
        }
        event["action"]["data_classes"] = sorted(x.value for x in action.data_classes)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True, default=str) + "\n")

    def record_declassification(self, provenance_id: str, original: str, resulting: str, reason: str, principal: str) -> None:
        """Append a declassification event; the JSONL file remains non-tamper-evident."""
        event = {"timestamp": datetime.now(timezone.utc).isoformat(), "event": "declassification", "provenance_id": provenance_id, "original": original, "resulting": resulting, "reason": reason, "principal": principal}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
