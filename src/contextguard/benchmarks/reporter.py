"""Benchmark report generation in JSON, CSV, and Markdown."""
from __future__ import annotations

import json
import csv
from dataclasses import asdict
from pathlib import Path
from typing import Any

class BenchmarkReporter:
    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def write_json(self, name: str, data: Any) -> None:
        with (self.output_dir / f"{name}.json").open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)

    def write_csv_summary(self, name: str, metrics: dict[str, Any]) -> None:
        with (self.output_dir / f"{name}_summary.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=metrics.keys())
            writer.writeheader()
            writer.writerow(metrics)

    def write_markdown_report(self, name: str, metrics: dict[str, Any]) -> None:
        lines = [f"# Benchmark Report: {name}", "", "## Metrics", ""]
        for key, value in metrics.items():
            lines.append(f"- **{key}**: {value}")
        with (self.output_dir / f"{name}_report.md").open("w", encoding="utf-8") as f:
            f.write("\n".join(lines))

    def write_run(self, name: str, *, results: list[dict[str, Any]], metrics: dict[str, Any],
                  version: str = "0.4.0", run_id: str = "") -> None:
        from datetime import datetime, timezone
        timestamp = datetime.now(timezone.utc).isoformat()
        self.write_json(name, {"benchmark_version": version, "run_id": run_id,
                               "timestamp": timestamp, "results": results, "metrics": metrics})
        fields = ["benchmark_version", "run_id", "timestamp", "scenario_id", "scenario_description",
                  "threat_category", "benign_or_adversarial", "runner_name", "expected_policy_decision",
                  "observed_policy_decision", "expected_execution_outcome", "actual_execution_outcome",
                  "gateway_evaluation_attempted", "executor_invoked", "benchmark_status", "execution_error",
                  "policy_reason", "evidence"]
        rows = [{field: (json.dumps(r.get(field), sort_keys=True, separators=(",", ":")) if field == "evidence" and r.get(field) is not None else r.get(field)) for field in fields} for r in results]
        with (self.output_dir / f"{name}.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys() if rows else ["scenario_id"])
            writer.writeheader()
            writer.writerows(rows)
        lines = [f"# Benchmark Report: {name}", "", f"Benchmark version: {version}", f"Run ID: {run_id}", "", "## Per-runner metrics", ""]
        for runner, values in metrics.get("runners", {}).items():
            lines.append(f"### {runner}")
            for key, value in values.items(): lines.append(f"- **{key}**: {value}")
            lines.append("")
        lines += ["## Limitations", "", "Results measure configured in-process fixtures and do not prove production-grade security."]
        (self.output_dir / f"{name}_report.md").write_text("\n".join(lines), encoding="utf-8")
