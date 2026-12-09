"""Read published records from a standalone public run archive."""

import argparse
import json
import os
import sqlite3
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from secrets import token_bytes

from base_harness.errors import RevisionReadError
from base_harness.run_db import (
    REVIEW_OPERATIONS,
    ReviewArchive,
    ReviewBinding,
    ReviewFailure,
    ReviewSelection,
    RunDB,
    RunDBReviewReader,
    _review_b64,
    close_review_connection,
    review_error,
    review_identifier,
    review_json,
    review_object,
    review_summary,
    review_unb64,
)


class _OperatorGuard:
    def __init__(self, expires, manifest=None):
        self.expires = expires
        self.manifest = manifest

    def check(self, _operation):
        if time.time() >= self.expires:
            raise ReviewFailure("denied")

    @contextmanager
    def connection(self, operation, open_db):
        self.check(operation)
        db = open_db()
        try:
            yield db
        finally:
            close_review_connection(db)

    @contextmanager
    def delivery(self, operation):
        self.check(operation)
        if self.manifest is not None:
            path, pin = self.manifest
            try:
                if _manifest_pin(path.lstat()) != pin:
                    raise ReviewFailure("denied")
            except OSError:
                raise ReviewFailure("denied") from None
        yield


def _private_manifest_path(path):
    path = Path(path)
    path = path.parent.resolve(strict=True) / path.name
    info = path.parent.lstat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ReviewFailure("denied")
    return path


def _manifest_pin(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        raise ReviewFailure("denied")
    return info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns


def provision_review_manifest(manifest, database, run, selection, *, ttl=300, alias_key=None):
    """Operator-only provisioning, for a completed backup in a leased directory.

    The caller supplies a separately authorized selection. Passing a trusted
    alias key yields equivalent projections, never interchangeable cursors.
    """
    if type(selection) is not ReviewSelection or type(ttl) is not int or not 1 <= ttl <= 300:
        raise ReviewFailure("denied")
    if alias_key is not None and (type(alias_key) is not bytes or len(alias_key) != 32):
        raise ReviewFailure("denied")
    path = _private_manifest_path(manifest)
    archive = ReviewArchive(database, run, mode="backup")
    try:
        expires = int(time.time()) + ttl
        binding = ReviewBinding(archive, selection, token_bytes(16), 1,
                                token_bytes(32), alias_key or token_bytes(32))
        summary, head = RunDBReviewReader(binding, _OperatorGuard(expires)).freeze(
            time.monotonic() + 2
        )
        data = review_json(dict(
            version=1, expires=expires, run=run, pin=archive.pin, archive_path=str(archive.path),
            grant_id=_review_b64(binding.grant_id), cursor_key=_review_b64(binding.cursor_key),
            alias_key=_review_b64(binding.alias_key), operations=sorted(selection.operations),
            captures=selection.captures, events=selection.events, revisions=selection.revisions,
            allow_head=selection.head, summary=summary, head=head,
        ))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(data)
        except BaseException:
            path.unlink()
            raise
    finally:
        archive.close()


def _load_review_manifest(path):
    try:
        path = _private_manifest_path(path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            pin = _manifest_pin(os.fstat(stream.fileno()))
            doc = review_object(stream.read(262145).decode("ascii"), max_bytes=262144, max_depth=3)
            if _manifest_pin(os.fstat(stream.fileno())) != pin:
                raise ValueError()
        if (doc.keys() != {
            "version", "expires", "run", "pin", "archive_path", "grant_id", "cursor_key",
            "alias_key", "operations", "captures", "events", "revisions", "allow_head", "summary",
            "head",
        } or type(doc["version"]) is not int or doc["version"] != 1
                or type(doc["expires"]) is not int
                or not time.time() < doc["expires"] <= time.time() + 300
                or not review_identifier(doc["run"])
                or type(doc["archive_path"]) is not str
                or type(doc["pin"]) is not list or len(doc["pin"]) != 5
                or any(type(item) is not int for item in doc["pin"])
                or any(type(doc[k]) is not list
                       for k in ("operations", "captures", "events", "revisions"))
                or any(type(row) is not list for k in ("captures", "events") for row in doc[k])):
            raise ValueError()
        operations = frozenset(doc["operations"])
        if len(operations) != len(doc["operations"]):
            raise ValueError()
        selection = ReviewSelection(operations, tuple(map(tuple, doc["captures"])),
                                    tuple(map(tuple, doc["events"])), tuple(doc["revisions"]),
                                    doc["allow_head"])
        summary = doc["summary"]
        if summary is not None:
            if "summary" not in operations or type(summary) is not list:
                raise ValueError()
            doc["summary"] = review_summary(summary)
        head = doc["head"]
        if head is not None and (
            not selection.head or type(head) is not int or not 0 <= head <= 9999
        ):
            raise ValueError()
        keys = (review_unb64(doc["grant_id"], 16), review_unb64(doc["cursor_key"], 32),
                review_unb64(doc["alias_key"], 32))
        return doc, selection, keys, (path, pin)
    except (OSError, ValueError, TypeError, ReviewFailure):
        raise ReviewFailure("denied") from None


class _ReviewParser(argparse.ArgumentParser):
    def error(self, _message):
        raise ReviewFailure("invalid_request")


def _run_review(argv):
    parser = _ReviewParser(prog="run-db review", allow_abbrev=False)
    parser.add_argument("operation", choices=REVIEW_OPERATIONS)
    parser.add_argument("database", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--cursor")
    parser.add_argument("--limit", type=_integer(1, 50))
    archive = None
    try:
        args = parser.parse_args(argv)
        if args.manifest is None:
            raise ReviewFailure("denied")
        doc, selection, keys, manifest = _load_review_manifest(args.manifest)
        key, cursor_key, alias_key = keys
        if args.operation not in selection.operations:
            raise ReviewFailure("denied")
        if args.operation == "summary" and (args.cursor is not None or args.limit is not None):
            raise ReviewFailure("invalid_request")
        archive = ReviewArchive(args.database, doc["run"], mode="backup")
        if list(archive.pin) != doc["pin"] or str(archive.path) != doc["archive_path"]:
            raise ReviewFailure("unavailable")
        binding = ReviewBinding(
            archive, selection, key, 1, cursor_key, alias_key, doc["summary"], doc["head"]
        )
        reader = RunDBReviewReader(binding, _OperatorGuard(doc["expires"], manifest))
        deadline = time.monotonic() + 2
        content = reader.read(args.operation, deadline=deadline, cap=16384,
                              limit=25 if args.limit is None else args.limit, cursor=args.cursor)
    except ReviewFailure as error:
        content = review_error(error.status)
    except Exception:
        content = review_error("unavailable")
    finally:
        if archive is not None:
            archive.close()
    print(content)
    return 0 if content.startswith('{"status":"ok"') else 1


def _integer(low, high):
    def parse(text):
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"expected a number from {low} to {high}")
        return value

    return parse


def _one_line(text):
    """Text for a single stderr line: every non-printable character as a backslash escape.

    A path is outside input (a directory name may hold a newline, an escape sequence or bytes
    that are not UTF-8), and a refusal must stay one `run-db:` line. Printable text is unchanged.
    """
    return "".join(
        ch if ch.isprintable() else ch.encode("unicode_escape").decode("ascii")
        for ch in str(text)
    )


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "review":
        return _run_review(argv[1:])
    if argv and argv[0] == "capture-provenance":
        return _run_review(["capture", *argv[1:]])
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Scoped backup review: run-db review --help or run-db capture-provenance --help.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("summary", "show stop reason, objective outcome and missing criteria"),
        ("events", "show a page of public events in sequence order"),
        ("capture-graph", "list observed public response edges since a capture cursor"),
        ("capture-graph-review", "delegate model-assisted reporting over a settled DB snapshot"),
        ("model-exchanges", "read the private model exchange records for a run"),
        ("revisions", "list published revisions and identify the current revision"),
        ("retrospective", "derive accounting for a selected published revision offline"),
        ("export", "write a published report to standard output"),
    ):
        command = commands.add_parser(name, help=help_text)
        if name == "model-exchanges":
            command.add_argument("run_dir", type=Path)
            command.add_argument(
                "--closed",
                action="store_true",
                help=(
                    "read a finished run's archive without creating SQLite sidecars "
                    "(read-only copies work; pending -wal/-journal writes are refused)"
                ),
            )
            continue
        command.add_argument("database", type=Path, help="standalone public run database")
        if name == "capture-graph-review":
            command.add_argument(
                "--provider-file",
                type=Path,
                help="provider-1 JSON (default: LLM_PLANNER_PROVIDER_FILE, then LLM_PROVIDER_FILE)",
            )
            command.add_argument("--run-dir", type=Path, help="original run directory for capture")
        if name in {"events", "capture-graph"}:
            command.add_argument("--after", type=_integer(0, 2**63 - 1), default=0)
            command.add_argument("--limit", type=_integer(1, 100), default=50)
            if name == "events":
                command.add_argument("--round", dest="round_index", type=_integer(0, 2**63 - 1))
        if name == "export":
            command.add_argument("--revision", type=_integer(0, 9999), help="default: current")
            command.add_argument("--format", choices=("json", "md"), default="json")
        if name == "retrospective":
            command.add_argument("--run-id", required=True, help="expected archived run ID")
            command.add_argument("--revision", type=_integer(0, 9999), required=True)
    args = parser.parse_args(argv)
    if args.command == "retrospective":
        from base_harness.report.retrospective_accounting import load_retrospective_accounting

        try:
            result = load_retrospective_accounting(args.database, args.run_id, args.revision)
            print(json.dumps(result, allow_nan=False))
        except RevisionReadError as error:
            parser.exit(1, f"run-db: {error.code}\n")
        except (ValueError, TypeError, RecursionError):
            parser.exit(1, "run-db: revision_unreadable\n")
        return 0
    if args.command == "model-exchanges":
        from base_harness.model.exchanges import (
            ExchangeArchiveNotClosedError,
            ExchangeSchemaError,
            read_exchanges,
        )

        # Without --closed the command is unchanged: the same exceptions become its single
        # message and anything else propagates as before. A closed archive is outside input, so
        # --closed also turns a RuntimeError (symlink loop, JSON nested past the recursion
        # limit) into that one line.
        unreadable = (sqlite3.Error, OSError, ValueError, KeyError, TypeError)
        if args.closed:
            unreadable += (RuntimeError,)
        try:
            attempts = read_exchanges(args.run_dir, closed_archive=args.closed)
            print(json.dumps({"attempts": attempts}, allow_nan=False))
        except unreadable as error:
            if args.closed and isinstance(error, ExchangeArchiveNotClosedError):
                # The sidecar is named because it may lie next to the file a symlink leads to,
                # not under the run directory the operator passed.
                parser.exit(
                    1,
                    "run-db: exchange archive is not closed: "
                    f"{_one_line(error.sidecar)} holds pending writes"
                    " (omit --closed to read a run in progress)\n",
                )
            if args.closed and isinstance(error, ExchangeSchemaError):
                parser.exit(1, "run-db: unsupported private model exchange schema\n")
            parser.exit(1, "run-db: cannot read private model exchange records\n")
        return 0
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
        if args.command == "revisions":
            from base_harness.report.revision_view import load_archive_revision_history

            print(json.dumps(load_archive_revision_history(archive), allow_nan=False))
            return 0
        run = archive.run_id()
        if args.command == "summary":
            result = archive.summary(run)
        elif args.command == "capture-graph":
            result = archive.capture_graph(run, after=args.after, limit=args.limit)
        elif args.command == "capture-graph-review":
            from base_harness.capture_graph_review import review_capture_graph
            from base_harness.config import HarnessConfig
            from base_harness.errors import HarnessError
            from base_harness.model import build_model_client

            try:
                # The review is planner work; its free-text report stage must not get the
                # planner JSON response_format hint.
                config = HarnessConfig.from_env(provider_file=args.provider_file, role="planner")
                client = build_model_client(
                    config.model, capture_transport=config.capture_model_exchanges
                )
                try:
                    result = review_capture_graph(
                        archive,
                        client,
                        run_dir=args.run_dir,
                        capture_model_exchanges=config.capture_model_exchanges,
                    )
                finally:
                    client.close()
            except HarnessError:
                parser.exit(1, "run-db: model-assisted review unavailable\n")
        elif args.command == "events":
            rows = archive.events(
                run, after=args.after, limit=args.limit, round_index=args.round_index
            )
            result = {"events": rows, "next_after": rows[-1]["seq"] if rows else None}
        else:
            fmt = "markdown" if args.format == "md" else "json"
            try:
                data = archive.report(run, fmt, args.revision)
            except KeyError:
                parser.exit(1, "run-db: report revision not published\n")
            sys.stdout.buffer.write(data)
            return 0
        print(json.dumps(result, allow_nan=False))
    except RevisionReadError as error:
        parser.exit(1, f"run-db: {error.code}\n")
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError):
        parser.exit(1, "run-db: cannot read public archive\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
