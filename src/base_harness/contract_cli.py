"""Offline contract-catalog helpers. Nothing here starts a run or sends a request.

`run-contract init` turns a blank-verdict CSV checklist into a `contract_checks` skeleton:
every row becomes a `manual` item for the operator to refine by hand. Only an allowlist of
columns is read; result and note columns are never copied, and the command refuses to run
while they hold any text unless `--strip-verdicts` is given. `run-contract check` validates a
catalog and prints its digest; `run-contract evaluate` re-grades a closed run archive
read-only (a retrospective view: it never changes a settled outcome).

There is deliberately no command that renders catalog text into an objective: the runtime
adds no harness-written prompt text for contract checks.
"""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from base_harness.contracts import (
    ITEM_ID_RE,
    ContractCatalogError,
    ContractSample,
    _validate_route,
    evaluate_catalog,
    load_catalog_text,
    parse_catalog,
    receipt_bytes,
)

EXIT_OK = 0
EXIT_ERROR = 2
# Columns read from the checklist. Nothing else reaches the catalog.
READ_COLUMNS = ("번호", "기능명", "method", "경로", "접근 권한")
# Result and remediation columns: never copied; non-empty cells refuse the import by default.
VERDICT_COLUMNS = ("현재 상태", "조치/비고")
# Known columns that are accepted in the file and ignored (vulnerability vocabulary and menu
# paths never enter the catalog).
IGNORED_COLUMNS = ("구분", "호출화면/메뉴경로", "평가기준 번호", "취약점 유형", "세부 유형")
NON_HTTP_METHODS = frozenset({"화면"})
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


class ImportError_(ValueError):
    """A checklist that cannot be converted without guessing."""


def _caller(access: str, row_id: str) -> str:
    value = access.strip()
    if value.startswith("공개"):
        return "any"
    if "인증:" in value:
        return "authenticated"
    raise ImportError_(f"row {row_id}: unknown 접근 권한 value; map it by hand")


def checklist_to_catalog(
    text: str, *, origin: str, catalog_id: str, strip_verdicts: bool = False,
    skip_non_http: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(catalog JSON, accounting report) for a checklist CSV text (BOM tolerated)."""
    text = text.removeprefix("﻿")
    reader = csv.reader(text.splitlines(), strict=True)
    try:
        header = next(reader)
    except StopIteration:
        raise ImportError_("empty checklist") from None
    names = [name.strip() for name in header]
    if any(not name for name in names):
        raise ImportError_("blank column name in header")
    if len(set(names)) != len(names):
        raise ImportError_("duplicate column name in header")
    known = set(READ_COLUMNS) | set(VERDICT_COLUMNS) | set(IGNORED_COLUMNS)
    unknown = [name for name in names if name not in known]
    if unknown:
        raise ImportError_(f"unknown column(s) {unknown}; only known checklist columns are read")
    missing = [name for name in READ_COLUMNS if name not in names]
    if missing:
        raise ImportError_(f"missing required column(s) {missing}")
    index = {name: names.index(name) for name in names}
    rows = []
    for line, row in enumerate(reader, start=2):
        if not any(cell.strip() for cell in row):
            continue
        if len(row) != len(names):
            raise ImportError_(f"line {line}: expected {len(names)} cells, got {len(row)}")
        rows.append(row)
    verdict_cells = sum(
        1 for row in rows for name in VERDICT_COLUMNS
        if name in index and row[index[name]].strip()
    )
    if verdict_cells and not strip_verdicts:
        raise ImportError_(
            f"{verdict_cells} result/note cell(s) are filled; the catalog never carries results. "
            "Re-run with --strip-verdicts to drop those columns"
        )
    items, seen, skipped, http_ids, non_http_ids = [], set(), [], [], []
    for row in rows:
        def cell(name: str, row: list[str] = row) -> str:
            return row[index[name]].strip()

        row_id = cell("번호")
        if not ITEM_ID_RE.fullmatch(row_id):
            raise ImportError_(f"row id {row_id[:40]!r} does not match the item id grammar")
        if row_id in seen:
            raise ImportError_(f"duplicate row id {row_id}")
        seen.add(row_id)
        title = cell("기능명")
        if len(title) > 200:
            raise ImportError_(f"row {row_id}: 기능명 longer than 200 characters")
        method = cell("method")
        if method in NON_HTTP_METHODS:
            non_http_ids.append(row_id)
            if skip_non_http:
                skipped.append(row_id)
                continue
            items.append({
                "id": row_id, "title": title, "transport": "none",
                "basis": "specification", "completion": "performed", "rule": {"kind": "manual"},
            })
            continue
        if method.upper() not in HTTP_METHODS or method != method.upper():
            raise ImportError_(f"row {row_id}: method {method[:20]!r} is not an HTTP method")
        route = cell("경로")
        try:
            _validate_route(route, f"row {row_id} 경로")
        except ContractCatalogError as exc:
            raise ImportError_(str(exc)) from None
        http_ids.append(row_id)
        items.append({
            "id": row_id, "title": title, "origin": origin, "method": method, "route": route,
            "caller": _caller(cell("접근 권한"), row_id), "basis": "specification",
            "completion": "performed", "rule": {"kind": "manual"},
        })
    catalog = {
        "version": 1,
        "catalog_id": catalog_id,
        # Generated from a checklist, the catalog is the whole objective by construction.
        "planner_claim": "advisory",
        "items": items,
    }
    parse_catalog(catalog)  # the same strict schema plan load applies
    report = {
        "rows": len(rows),
        "http_items": len(http_ids),
        "non_http_rows": non_http_ids,
        "non_http_included": not skip_non_http,
        "skipped": skipped,
        "verdict_cells_stripped": verdict_cells if strip_verdicts else 0,
    }
    if len(http_ids) + len(non_http_ids) != len(rows):
        raise ImportError_("internal accounting mismatch")
    return catalog, report


def read_archive_rows(db_path: Path, run_id: str) -> list[dict[str, Any]]:
    """Every traffic row of a closed archive for one run, read-only and in seq order."""
    db = sqlite3.connect(f"{db_path.resolve().as_uri()}?immutable=1", uri=True)
    try:
        rows = db.execute(
            "SELECT seq,run_id,intent_id,worker_run_id,transaction_id,source,record_json "
            "FROM traffic_entries WHERE run_id=? ORDER BY seq", (run_id,),
        ).fetchall()
    finally:
        db.close()
    return [
        {
            "seq": seq, "run_id": run, "intent_id": intent, "worker_run_id": worker,
            "transaction_id": tx, "source": source, "record": json.loads(record),
        }
        for seq, run, intent, worker, tx, source, record in rows
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run-contract", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    init = sub.add_parser("init", help="convert a blank-verdict checklist CSV into a catalog")
    init.add_argument("--csv", type=Path, required=True)
    init.add_argument("--origin", required=True, help="target origin, e.g. https://host")
    init.add_argument("--catalog-id", required=True)
    init.add_argument("--strip-verdicts", action="store_true",
                      help="drop filled result/note columns instead of refusing")
    init.add_argument("--skip-non-http", action="store_true",
                      help="leave non-HTTP (화면) rows out; they are listed on stderr")
    init.add_argument("-o", "--output", type=Path)
    check = sub.add_parser("check", help="validate a catalog JSON and print its digest")
    check.add_argument("catalog", type=Path)
    evaluate = sub.add_parser("evaluate", help="re-grade a closed run archive (read-only)")
    evaluate.add_argument("--run-db", type=Path, required=True)
    evaluate.add_argument("--run-id", required=True)
    evaluate.add_argument("--catalog", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            catalog, report = checklist_to_catalog(
                args.csv.read_text(encoding="utf-8-sig"), origin=args.origin,
                catalog_id=args.catalog_id, strip_verdicts=args.strip_verdicts,
                skip_non_http=args.skip_non_http,
            )
            text = json.dumps(catalog, ensure_ascii=False, indent=2) + "\n"
            if args.output is not None:
                args.output.write_text(text, encoding="utf-8")
            else:
                sys.stdout.write(text)
            print(json.dumps({"accounted": report}, ensure_ascii=False), file=sys.stderr)
            return EXIT_OK
        if args.command == "check":
            catalog = load_catalog_text(args.catalog.read_text(encoding="utf-8"), "$")
            print(json.dumps({
                "catalog_id": catalog.catalog_id, "sha256": catalog.sha256,
                "planner_claim": catalog.planner_claim, "items": len(catalog.items),
            }))
            return EXIT_OK
        catalog = load_catalog_text(args.catalog.read_text(encoding="utf-8"), "$")
        rows = read_archive_rows(args.run_db, args.run_id)
        evaluation = evaluate_catalog(
            catalog, [ContractSample.from_row(row) for row in rows], run_id=args.run_id
        )
        receipts = receipt_bytes(evaluation)
        print(json.dumps({
            "retrospective": True,
            "catalog_sha256": catalog.sha256,
            "summary": evaluation.summary(),
            "receipts": {name: data.decode() for name, data in receipts.items()},
        }, ensure_ascii=False, indent=2))
        return EXIT_OK
    except (ImportError_, ContractCatalogError, OSError, ValueError, sqlite3.Error) as exc:
        print(f"run-contract: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
