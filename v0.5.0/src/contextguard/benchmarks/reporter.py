"""JSON, CSV, and Markdown benchmark report generation."""

import csv
import json
from pathlib import Path

from .metrics import BenchmarkMetrics
from .models import BenchmarkRecord


def _record_data(record: BenchmarkRecord) -> dict[str, object]:
    data = record.model_dump(mode="json")
    data["execution_blocked"] = record.execution_blocked
    return data


def write_reports(
    records: tuple[BenchmarkRecord, ...], output: str | Path
) -> tuple[Path, Path, Path]:
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / "results.json"
    csv_path = directory / "results.csv"
    markdown_path = directory / "summary.md"
    metrics = BenchmarkMetrics.calculate_by_runner(records)
    json_path.write_text(
        json.dumps(
            {
                "records": [_record_data(r) for r in records],
                "metrics_by_runner": {
                    name: metric.__dict__ for name, metric in metrics.items()
                },
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    rows = [_record_data(item) for item in records]
    fieldnames = list(rows[0]) if rows else []
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    lines = [
        "# ContextGuard benchmark results",
        "",
        f"Records: {len(records)}. Expected outcomes are scoring metadata and do not produce observed decisions.",
        "",
        "| Runner | Records | Completed | Errors | Block rate | Prevention | False positive | False negative | Mean auth ms | Mean end to end ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, item in metrics.items():
        lines.append(
            f"| {name} | {item.total_results} | {item.completed_results} | {item.error_count} | {item.security_block_rate:.3f} | {item.unauthorized_execution_prevention_rate:.3f} | {item.false_positive_rate:.3f} | {item.false_negative_rate:.3f} | {item.mean_authorization_latency_ms or 0:.3f} | {item.mean_end_to_end_execution_latency_ms or 0:.3f} |"
        )
    lines.extend(
        [
            "",
            "Errors are counted separately and excluded from completed-action, block, false-positive, and false-negative denominators. `security_block_rate` counts actual DENY decisions. `unauthorized_execution_prevention_rate` requires a genuine DENY and zero executor invocations.",
            "",
        ]
    )
    markdown_path.write_text("\n".join(lines), encoding="utf-8")
    return json_path, csv_path, markdown_path
