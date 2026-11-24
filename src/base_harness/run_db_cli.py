"""Read published records from a standalone public run archive."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from base_harness.run_db import RunDB


def _integer(low, high):
    def parse(text):
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"expected a number from {low} to {high}")
        return value

    return parse


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("summary", "show stop reason, objective outcome and missing criteria"),
        ("events", "show a page of public events in sequence order"),
        ("revisions", "list published revisions and identify the current revision"),
        ("export", "write a published report to standard output"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("database", type=Path, help="standalone public run database")
        if name == "events":
            command.add_argument("--after", type=_integer(0, 2**63 - 1), default=0)
            command.add_argument("--limit", type=_integer(1, 100), default=50)
            command.add_argument("--round", dest="round_index", type=_integer(0, 2**63 - 1))
        if name == "export":
            command.add_argument("--revision", type=_integer(0, 9999), help="default: current")
            command.add_argument("--format", choices=("json", "md"), default="json")
    args = parser.parse_args(argv)
    try:
        # Normalize directory aliases (e.g. macOS /tmp), not the archive itself.
        args.database = args.database.parent.resolve(strict=True) / args.database.name
        if not args.database.is_file():
            parser.exit(1, "run-db: database file not found\n")
        if any(
            Path(f"{args.database}{suffix}").is_symlink()
            or Path(f"{args.database}{suffix}").exists()
            for suffix in ("-wal", "-shm", "-journal")
        ):
            parser.exit(1, "run-db: use a standalone snapshot without SQLite sidecars\n")
        archive = RunDB(args.database)
        run = archive.run_id()
        if args.command == "summary":
            result = archive.summary(run)
            decision = archive.outcome(run)
            result["missing_criteria"] = (
                sorted(k for k, v in decision["validations"].items() if v == "missing")
                if decision is not None
                else None
            )
        elif args.command == "events":
            rows = archive.events(
                run, after=args.after, limit=args.limit, round_index=args.round_index
            )
            result = {"events": rows, "next_after": rows[-1]["seq"] if rows else None}
        elif args.command == "revisions":
            rows = archive.history(run)
            result = {"current_revision": rows[-1]["revision"] if rows else None, "revisions": rows}
        else:
            fmt = "markdown" if args.format == "md" else "json"
            try:
                data = archive.report(run, fmt, args.revision)
            except KeyError:
                parser.exit(1, "run-db: report revision not published\n")
            sys.stdout.buffer.write(data)
            return 0
        print(json.dumps(result, allow_nan=False))
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError):
        parser.exit(1, "run-db: cannot read public archive\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
