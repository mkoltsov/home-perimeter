"""Command-line entry points for manual host analysis and restricted pod health."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sqlite3
import sys
import time
from contextlib import contextmanager
from pathlib import Path

from .engine import analyze, publish_private_outputs
from .model import InvalidInput, read_policy
from .replay import run_replay
from .storage import WriterBusy, host_database, read_file


class RunDeadline(TimeoutError):
    """The bounded manual host analysis missed its deadline."""


def _timeout(_signal, _frame) -> None:
    raise RunDeadline


@contextmanager
def _deadline(seconds: float):
    previous = signal.signal(signal.SIGALRM, _timeout)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def run_host(state_dir: Path, input_path: Path, policy_path: Path) -> int:
    old_umask = os.umask(0o077)
    try:
        with _deadline(45), host_database(state_dir) as connection:
            policy = read_policy(read_file(policy_path))
            error = None
            try:
                raw = read_file(input_path)
            except FileNotFoundError:
                raw = None
            except InvalidInput as exc:
                raw = None
                error = str(exc)
            except OSError:
                raw = None
                error = "input_unavailable"
            report = analyze(connection, policy, raw, int(time.time()), input_error=error)
            publish_private_outputs(state_dir, report)
    finally:
        os.umask(old_umask)
    sources = report["sources"]
    coverage_issues = sum(item["status"] not in ("complete", "disabled") for item in sources.values())
    print(json.dumps({"mode": "manual", "sources_with_coverage_issues": coverage_issues,
                      "active_findings": len(report["findings"])}))
    return 3 if coverage_issues else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze supervised home perimeter observations.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("replay", help="replay built-in synthetic fixtures")
    host = commands.add_parser("analyze", help="run a manual host import")
    host.add_argument("--state-dir", required=True, type=Path)
    host.add_argument("--input", required=True, type=Path)
    host.add_argument("--policy", required=True, type=Path)
    health = commands.add_parser("serve", help="serve pod health endpoints")
    health.add_argument("--bind", default="127.0.0.1")
    health.add_argument("--port", default=8080, type=int, choices=range(1, 65536), metavar="PORT")
    args = parser.parse_args(argv)
    try:
        if args.command == "replay":
            print(json.dumps(run_replay(), sort_keys=True))
        elif args.command == "analyze":
            return run_host(args.state_dir, args.input, args.policy)
        else:
            from .health import serve

            run_replay()
            serve(args.bind, args.port)
    except WriterBusy:
        print("home_perimeter: writer_busy", file=sys.stderr)
        return 75
    except RunDeadline:
        print("home_perimeter: deadline_exceeded", file=sys.stderr)
        return 2
    except InvalidInput as exc:
        print(f"home_perimeter: {exc}", file=sys.stderr)
        return 2
    except (OSError, sqlite3.Error, RuntimeError):
        print("home_perimeter: operation_failed", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
