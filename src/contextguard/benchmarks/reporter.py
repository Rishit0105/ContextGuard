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
