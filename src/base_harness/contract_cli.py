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
import hashlib
import io
import json
import sqlite3
import sys
import unicodedata
from pathlib import Path
from typing import Any

from base_harness.contracts import (
    ITEM_ID_RE,
    ContractCatalogError,
    _validate_route,
    load_catalog_text,
    parse_catalog,
    replay_receipts,
)
from base_harness.settlement import (
    CONTRACT_ARTIFACTS,
    CONTRACT_LEDGER_ARTIFACT,
    CONTRACT_LEDGER_COLUMNS,
    Criteria,
    contract_facts,
    contract_traffic_high_water,
    contract_traffic_rows,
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


# Exact 접근 권한 labels of the checklist and the caller they declare. Any other label is not
# guessed (no substring matching): the row becomes a manual item for any caller and is listed in
# the import report for the operator to map by hand.
# Cells that become catalog identities or scope: never trimmed of control characters.
IDENTITY_COLUMNS = ("번호", "method", "경로", "접근 권한")
CALLER_LABELS = {
    "공개": "any",
    "공개 · 인증 불필요": "any",
    "고객 · 인증: bearerAuth": "authenticated",
}


def checklist_to_catalog(
    text: str, *, origin: str, catalog_id: str, strip_verdicts: bool = False,
    skip_non_http: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(catalog JSON, accounting report) for a checklist CSV text (BOM tolerated)."""
    text = text.removeprefix("\ufeff")
    # A stream, not physical lines: a quoted field keeps its embedded newline, so the ID and
    # route validators see (and refuse) exactly what the file holds.
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        header = next(reader)
    except StopIteration:
        raise ImportError_("empty checklist") from None
    except csv.Error as exc:
        raise ImportError_(f"line {reader.line_num}: {exc}") from None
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
    try:
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            if len(row) != len(names):
                raise ImportError_(
                    f"line {reader.line_num}: expected {len(names)} cells, got {len(row)}"
                )
            rows.append(row)
    except csv.Error as exc:
        raise ImportError_(f"line {reader.line_num}: {exc}") from None
    verdict_cells = sum(
        1 for row in rows for name in VERDICT_COLUMNS
        if name in index and row[index[name]].strip()
    )
    if verdict_cells and not strip_verdicts:
        raise ImportError_(
            f"{verdict_cells} result/note cell(s) are filled; the catalog never carries results. "
            "Re-run with --strip-verdicts to drop those columns"
        )
    items, seen, skipped, http_ids, non_http_ids, unknown_labels = [], set(), [], [], [], []
    for row in rows:
        def cell(name: str, row: list[str] = row) -> str:
            return row[index[name]].strip()

        for name in IDENTITY_COLUMNS:
            # Checked on the raw cell, before trimming: a quoted trailing LF/CRLF (or any other
            # control character) must not silently become a different ID, method or route.
            raw = row[index[name]]
            if any(unicodedata.category(ch) == "Cc" for ch in raw):
                raise ImportError_(
                    f"line for row {raw.strip()[:40]!r}: {name} contains a control character"
                )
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
        label = cell("접근 권한")
        caller = CALLER_LABELS.get(label)
        if caller is None:
            unknown_labels.append({"id": row_id, "label": label[:80]})
            caller = "any"  # manual review only: an unknown label never narrows the caller
        items.append({
            "id": row_id, "title": title, "origin": origin, "method": method, "route": route,
            "caller": caller, "basis": "specification",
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
        "unknown_access_labels": unknown_labels,
    }
    if len(http_ids) + len(non_http_ids) != len(rows):
        raise ImportError_("internal accounting mismatch")
    return catalog, report


def _immutable(db_path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{db_path.resolve().as_uri()}?immutable=1", uri=True)


def archived_contract(db_path: Path, run_id: str) -> dict[str, Any]:
    """The pinned catalog text, archived receipts and traffic high-water mark of a closed run.

    Read-only. Missing parts are `None`; the ledger's `traffic_hwm` is the snapshot to replay."""
    db = _immutable(db_path)
    try:
        catalog = None
        if db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='contract_catalogs'"
        ).fetchone():
            row = db.execute(
                "SELECT catalog FROM contract_catalogs WHERE run=?", (run_id,)
            ).fetchone()
            catalog = row[0] if row else None
        receipts: dict[str, bytes] = {}
        if db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='receipts'"
        ).fetchone():
            for artifact in CONTRACT_ARTIFACTS:
                row = db.execute(
                    "SELECT data FROM receipts WHERE run=? AND artifact=? AND length(data)>0 "
                    "ORDER BY seq DESC LIMIT 1", (run_id, artifact),
                ).fetchone()
                if row is not None:
                    receipts[artifact] = bytes(row[0])
        mark = None
        if CONTRACT_LEDGER_ARTIFACT in receipts:
            ledger = list(csv.reader(io.StringIO(
                receipts[CONTRACT_LEDGER_ARTIFACT].decode(), newline=""), strict=True))
            index = CONTRACT_LEDGER_COLUMNS.index("traffic_hwm")
            marks = {row[index] for row in ledger[1:] if len(row) == len(CONTRACT_LEDGER_COLUMNS)}
            if len(marks) == 1:
                mark = int(marks.pop())
        settled = None
        row = db.execute(
            "SELECT cutoff,criteria FROM runs WHERE run=?", (run_id,)
        ).fetchone() if db.execute(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='runs'"
        ).fetchone() else None
        if row is not None and row[0] is not None:
            facts = contract_facts(db, run_id, row[0], Criteria.parse(json.loads(row[1])))
            if facts is not None:
                settled = {
                    "ok": facts["ok"], "problem": facts["problem"], "cutoff": row[0],
                    "receipts": {
                        a: sha for a, (sha, _) in facts.get("receipts", {}).items()
                    },
                }
        return {
            "catalog": catalog, "receipts": receipts, "traffic_hwm": mark,
            "catalog_sha256": (
                None if catalog is None else hashlib.sha256(catalog.encode()).hexdigest()
            ),
            "current_hwm": contract_traffic_high_water(db, run_id),
            "settled": settled,
        }
    finally:
        db.close()


def read_archive_rows(db_path: Path, run_id: str, high_water: int) -> list[dict[str, Any]]:
    """The run's traffic rows up to a pinned high-water mark, read-only, in seq order."""
    db = _immutable(db_path)
    try:
        return contract_traffic_rows(db, run_id, high_water)
    finally:
        db.close()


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
    evaluate.add_argument(
        "--catalog", type=Path,
        help="catalog JSON (default: the catalog pinned in the archive at run start)",
    )
    evaluate.add_argument(
        "--traffic-hwm", type=int,
        help="traffic high-water mark to replay (default: the archived ledger's traffic_hwm, "
             "else every row currently in the archive)",
    )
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
        archived = archived_contract(args.run_db, args.run_id)
        if args.catalog is not None:
            catalog = load_catalog_text(args.catalog.read_text(encoding="utf-8"), "$")
        elif archived["catalog"] is not None:
            catalog = load_catalog_text(archived["catalog"], "$")
        else:
            raise ValueError("the archive pins no contract catalog; pass --catalog")
        mark = args.traffic_hwm
        if mark is None:
            mark = archived["traffic_hwm"]
        if mark is None:
            mark = archived["current_hwm"]
        if mark < 0 or mark > archived["current_hwm"]:
            raise ValueError("traffic high-water mark is outside the archived traffic")
        evaluation, receipts = replay_receipts(
            catalog, read_archive_rows(args.run_db, args.run_id, mark), run_id=args.run_id,
            high_water=mark,
        )
        pinned = archived["catalog_sha256"]
        catalog_matches = None if pinned is None else catalog.sha256 == pinned
        settled = archived["settled"]
        print(json.dumps({
            "retrospective": True,
            "catalog_sha256": catalog.sha256,
            "archived_catalog_sha256": pinned,
            "catalog_matches_archive": catalog_matches,
            "traffic_hwm": mark,
            "summary": evaluation.summary(),
            # Byte parity with the latest archived receipts AND the same pinned catalog digest:
            # equal CSVs from a different catalog are not a reproduction.
            "matches_archived_receipts": (
                receipts == archived["receipts"] and catalog_matches is True
                if archived["receipts"] else None
            ),
            # Settlement's own reconstruction at the stored cutoff (catalog, receipt selection,
            # pinned traffic snapshot), and whether this replay equals the receipts it selected.
            "settlement_replay": settled,
            "matches_settled_receipts": (
                None if not settled or not settled["ok"] else catalog_matches is True and all(
                    hashlib.sha256(receipts[a]).hexdigest() == settled["receipts"][a]
                    for a in CONTRACT_ARTIFACTS
                )
            ),
            "receipts": {name: data.decode() for name, data in receipts.items()},
        }, ensure_ascii=False, indent=2))
        return EXIT_OK
    except (
        ImportError_, ContractCatalogError, OSError, ValueError, sqlite3.Error, csv.Error,
    ) as exc:
        print(f"run-contract: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
