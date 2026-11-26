"""Start the standalone, loopback-only public run reader."""

import argparse
import re
import signal
import sqlite3
import sys
from functools import partial
from pathlib import Path
from threading import Event

from base_harness.engine import RunManager
from base_harness.errors import HarnessError, TrafficStoreUnreadable
from base_harness.report.reporter import load_report_history
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import RunDB
from base_harness.server import ServerConfig
from base_harness.server.readonly import LocalReadOnlyRunServer, is_readable_run_id
from base_harness.traffic.page_snapshot import TrafficPageSnapshots
from base_harness.traffic.search import search_traffic_page


def _no_engine(_spec, _directory):
    raise RuntimeError("archive readers cannot build an engine")


def _read_history(run_id, path):
    return load_report_history(path, expected_run_id=run_id, standalone=True)


def _read_traffic(snapshots, run_id, path, **filters):
    try:
        with RunDB(path, standalone=True).connect() as archive:
            RunDB.identity(archive, run_id)
            return search_traffic_page(snapshots, run_id, path, **filters)
    except (sqlite3.Error, ValueError, OSError) as exc:
        raise TrafficStoreUnreadable("traffic store is unreadable") from exc


def _mount(manager, root, path):
    if not path.is_file():
        raise ValueError("mount must be an existing SQLite file")
    run_id = manager.mount_archive(path)
    if not is_readable_run_id(run_id):
        raise ValueError("mounted ID is outside the HTTP identifier range")
    known = root / run_id
    if known.exists() or known.is_symlink():
        raise ValueError("mounted ID conflicts with an archive under the output root")
    manager.get_snapshot(run_id)


def _public_key(value):
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("use a 64-character hexadecimal Ed25519 public key")
    return bytes.fromhex(value)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir", type=Path, required=True, help="existing experiment output root"
    )
    parser.add_argument("--mount", type=Path, action="append", default=[], help="SQLite backup")
    parser.add_argument("--receipt-public-key", type=_public_key, help="hexadecimal trusted key")
    parser.add_argument(
        "--port", type=int, default=8765, help="loopback port (0 selects a free port)"
    )
    args = parser.parse_args(argv)
    if not args.out_dir.is_dir():
        parser.error("--out-dir must be an existing directory")
    if not 0 <= args.port <= 65535:
        parser.error("--port must be between 0 and 65535")
    root = args.out_dir.resolve()
    manager = RunManager(
        _no_engine,
        out_dir=root,
        read_only=True,
        search_traffic_page=partial(_read_traffic, TrafficPageSnapshots()),
        report_history=_read_history,
        revision_view=partial(
            load_revision_view,
            receipt_public_key=args.receipt_public_key,
            input_limit=ServerConfig().max_export_bytes,
            standalone=True,
        ),
    )
    stopped = Event()

    def stop(_signal, _frame):
        stopped.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, stop)
    try:
        for path in args.mount:
            _mount(manager, root, path)
        with LocalReadOnlyRunServer(manager, port=args.port) as server:
            print(server.url, flush=True)
            stopped.wait()
    except (HarnessError, OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        print(f"run-read-server: {exc}", file=sys.stderr)
        return 1
    finally:
        manager.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
