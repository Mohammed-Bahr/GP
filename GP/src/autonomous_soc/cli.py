"""Central command-line interface for the Autonomous SOC platform.

Commands:
    validate-config   Validate application configuration
    ingest            Process a static JSON dataset
    live              Start live ingestion
    triage            Run Tier 1 alert triage
    investigate       Run Tier 2 investigation
    report            Generate an incident report
    status            Display integration / health status
    test              Run the test suite
"""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from autonomous_soc import __version__
from autonomous_soc.app import AutonomousSocApp
from autonomous_soc.core.config import load_config
from autonomous_soc.core.exceptions import AutonomousSocError
from autonomous_soc.core.logging import get_logger, setup_logging

logger = get_logger(__name__)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="soc",
        description="Autonomous SOC Platform CLI",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", default=None, help="Path to config YAML file")
    parser.add_argument("--profile", default=None, help="Configuration profile (offline, hybrid, range)")
    parser.add_argument("--log-level", default="INFO", help="Logging level")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("validate-config", help="Validate application configuration")

    p_ingest = sub.add_parser("ingest", help="Process a static JSON dataset")
    p_ingest.add_argument("--path", required=True, help="Path to static JSON dataset file")

    p_live = sub.add_parser("live", help="Start live ingestion")
    p_live.add_argument("--source", required=True, help="Live source type")
    p_live.add_argument("--uri", default=None, help="Live source URI")

    p_triage = sub.add_parser("triage", help="Run Tier 1 alert triage")
    p_triage.add_argument("--incident", default=None, help="Incident ID to triage")

    p_invest = sub.add_parser("investigate", help="Run Tier 2 investigation")
    p_invest.add_argument("--incident", required=True, help="Incident ID to investigate")

    p_report = sub.add_parser("report", help="Generate an incident report")
    p_report.add_argument("--incident", required=True, help="Incident ID")
    p_report.add_argument("--format", default="md", choices=["md", "json"], help="Report format")

    sub.add_parser("status", help="Display integration / health status")

    p_test = sub.add_parser("test", help="Run the test suite")
    p_test.add_argument("--path", default="tests", help="Test directory path")

    return parser


def _cmd_validate_config(args: argparse.Namespace, app: AutonomousSocApp) -> int:
    try:
        load_config(args.config, profile=args.profile)
        print("Configuration is valid.")
        return 0
    except AutonomousSocError as exc:
        print(f"Configuration invalid: {exc}", file=sys.stderr)
        return 1


def _cmd_ingest(args: argparse.Namespace, app: AutonomousSocApp) -> int:
    print(f"Ingesting static dataset from {args.path}")
    try:
        app.initialize()
        print("Ingestion complete (foundation stub).")
        return 0
    except AutonomousSocError as exc:
        print(f"Ingestion failed: {exc}", file=sys.stderr)
        return 1


def _cmd_live(args: argparse.Namespace, app: AutonomousSocApp) -> int:
    print(f"Starting live ingestion from {args.source} ({args.uri})")
    try:
        app.initialize()
        print("Live ingestion running (foundation stub). Press Ctrl+C to stop.")
        import time

        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nLive ingestion stopped.")
        return 0
    except AutonomousSocError as exc:
        print(f"Live ingestion failed: {exc}", file=sys.stderr)
        return 1


def _cmd_triage(args: argparse.Namespace, app: AutonomousSocApp) -> int:
    print(f"Running Tier 1 triage (incident={args.incident})")
    try:
        app.initialize()
        print("Tier 1 triage complete (foundation stub).")
        return 0
    except AutonomousSocError as exc:
        print(f"Triage failed: {exc}", file=sys.stderr)
        return 1


def _cmd_investigate(args: argparse.Namespace, app: AutonomousSocApp) -> int:
    print(f"Running Tier 2 investigation (incident={args.incident})")
    try:
        app.initialize()
        print("Tier 2 investigation complete (foundation stub).")
        return 0
    except AutonomousSocError as exc:
        print(f"Investigation failed: {exc}", file=sys.stderr)
        return 1


def _cmd_report(args: argparse.Namespace, app: AutonomousSocApp) -> int:
    print(f"Generating {args.format} report for incident {args.incident}")
    try:
        app.initialize()
        print("Report generated (foundation stub).")
        return 0
    except AutonomousSocError as exc:
        print(f"Report generation failed: {exc}", file=sys.stderr)
        return 1


def _cmd_status(args: argparse.Namespace, app: AutonomousSocApp) -> int:
    try:
        app.initialize()
        status = app.health_status()
        print(f"Overall status: {status['overall']}")
        for name, result in status["checks"].items():
            print(f"  {name}: {result['status']} - {result['message']}")
        return 0
    except AutonomousSocError as exc:
        print(f"Status check failed: {exc}", file=sys.stderr)
        return 1


def _cmd_test(args: argparse.Namespace) -> int:
    import subprocess

    result = subprocess.run([sys.executable, "-m", "pytest", args.path, "-v"])
    return result.returncode


_COMMANDS = {
    "validate-config": _cmd_validate_config,
    "ingest": _cmd_ingest,
    "live": _cmd_live,
    "triage": _cmd_triage,
    "investigate": _cmd_investigate,
    "report": _cmd_report,
    "status": _cmd_status,
    "test": _cmd_test,
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    setup_logging(level=args.log_level, json_logs=False)

    app = AutonomousSocApp(config_path=args.config)

    if args.profile:
        app.config = load_config(args.config, profile=args.profile)
        setup_logging(level=args.log_level, json_logs=False)

    handler = _COMMANDS.get(args.command)
    if handler is None:
        parser.print_help()
        return 2

    try:
        return handler(args, app)
    except AutonomousSocError as exc:
        logger.error("Application error", extra={"error": exc.message, "code": exc.code})
        print(f"Error: {exc.message}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - central exception boundary
        logger.exception("Unexpected error", extra={"error": str(exc)})
        print(f"Unexpected error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
