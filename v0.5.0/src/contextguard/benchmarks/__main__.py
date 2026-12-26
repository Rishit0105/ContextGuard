"""Run reproducible ContextGuard benchmark scenarios."""

import argparse
from pathlib import Path

from .reporter import write_reports
from .runner import run_benchmarks
from .scenarios import SCENARIOS


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m contextguard.benchmarks")
    subcommands = parser.add_subparsers(dest="command", required=True)
    run = subcommands.add_parser("run", help="run all configured scenarios")
    run.add_argument(
        "--all", action="store_true", help="run the complete reproducible scenario set"
    )
    run.add_argument("--output", type=Path, default=Path("benchmark_reports"))
    args = parser.parse_args(argv)
    if args.command == "run":
        records = run_benchmarks_sync()
        paths = write_reports(records, args.output)
        print(f"records={len(records)} scenarios={len(SCENARIOS)} runners=3")
        for path in paths:
            print(path.resolve())
        return 0
    return 2


def run_benchmarks_sync():
    import asyncio

    return asyncio.run(run_benchmarks())


if __name__ == "__main__":
    raise SystemExit(main())
