"""Installed command-line entry point."""

import argparse

from . import __version__


def main() -> int:
    parser = argparse.ArgumentParser(prog="contextguard")
    parser.add_argument(
        "--version", action="version", version=f"contextguard {__version__}"
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("benchmark", help="run benchmark scenarios")
    validate = subcommands.add_parser(
        "validate-config", help="validate a YAML configuration"
    )
    validate.add_argument("path")
    args, remainder = parser.parse_known_args()
    if args.command == "benchmark":
        from .benchmarks.__main__ import main as benchmark_main

        return benchmark_main(remainder)
    if args.command == "validate-config":
        from .config import ContextGuardConfig

        ContextGuardConfig.from_file(args.path)
        print("configuration valid")
        return 0
    return 2
