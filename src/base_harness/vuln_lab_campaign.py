"""Index closed benchmark archives and merge evaluated evidence without contacting a target."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import tempfile
from collections import Counter
from contextlib import closing, contextmanager
from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from .checklist_pdf import (
    ChecklistCatalog,
    ChecklistEvidenceInput,
    ChecklistItem,
    evaluate_checklist_matrix,
    parse_checklist_pdf,
)
from .contract_cli import checklist_to_catalog
from .eval_vuln_lab import (
    EDITION,
    canonical,
    digest,
    load_archive,
    outside,
    publish,
    read_truth,
    score_files,
)
from .settlement import contract_traffic_high_water, contract_traffic_rows
from .vuln_lab_score import MODES, Decision, Row, match, score


def init(db, truth, pdf, origin, build, mode):
    rows = read_truth(truth)
    imported, _ = checklist_to_catalog(
        truth.read_text(encoding="utf-8-sig"),
        origin=origin,
        catalog_id="vuln-lab",
        strip_verdicts=True,
    )
    ids = {r.key: r.opaque_id for r in rows}
    inventory = []
    for item in imported["items"]:
        route = item.get("route", "/info")
        inventory.append(
            dict(
                id=ids[item["id"]],
                method=item.get("method", "화면"),
                path=route,
                family="/".join(route.split("/")[:3]),
            )
        )
    inventory.sort(key=lambda r: r["id"])
    catalog = parse_checklist_pdf(pdf.name, pdf.parent)
    if len(catalog.items) != 80:
        raise ValueError("expected the 80-item checklist")
    metadata = dict(
        edition=EDITION,
        inventory=inventory,
        inventory_digest=digest(canonical(inventory)),
        catalog=catalog.to_dict(),
        catalog_digest=catalog.catalog_digest,
        origin=origin,
        target_build=build,
        producer_mode=mode,
    )
    db.execute("CREATE TABLE config (document BLOB NOT NULL)")
    db.execute("INSERT INTO config VALUES (?)", (canonical(metadata),))
    db.execute("""CREATE TABLE imports (run TEXT, generation INTEGER, sha TEXT, pin BLOB,
        result BLOB, root TEXT, PRIMARY KEY(run,generation))""")
    db.execute("""CREATE TABLE observations (run TEXT, generation INTEGER, ref TEXT,
        family TEXT, obligation TEXT, disposition TEXT, PRIMARY KEY(run,generation,ref))""")


def _inventory(doc, source, db, head):
    if source.revision == head and source.version == "csv-summary-v2":
        mark = contract_traffic_high_water(db, source.run_id)
        for r in contract_traffic_rows(db, source.run_id, mark):
            yield (
                ("traffic", r["worker_run_id"], r["transaction_id"]),
                r["record"].get("request", {}),
            )
    else:
        # Approval publications and historical revisions expose only their selected public copy.
        for r in source.evidence:
            if r.kind == "traffic":
                yield ("traffic", r.worker_run_id, r.id), json.loads(r.data).get("request", {})
    state = doc.get("state", {})
    for field in ("input_candidates", "bola_candidates", "discoveries"):
        for row in state.get(field, []):
            yield (
                (
                    field,
                    row.get("source_worker_run_id"),
                    row.get("candidate_id", row.get("discovery_id")),
                ),
                dict(
                    method=row.get("method"),
                    url=row.get("url", row.get("value") if row.get("kind") == "url" else ""),
                ),
            )


def index_observations(inventory, observations, origin):
    rows = [Row(i["id"], i["method"], i["path"], "", False) for i in inventory]
    families = {i["id"]: i["family"] for i in inventory}
    for ref, request in observations:
        url = urlsplit(request.get("url") or "")
        method = request.get("method")
        row = None
        status = "unattributed"
        if origin == f"{url.scheme}://{url.netloc}" and method:
            try:
                row = match(rows, method, url.path)
            except ValueError:
                status = "ambiguous"
        yield (
            digest(canonical(ref)),
            families.get(row.key, "") if row else "",
            row.key if row else "",
            "attributed" if row else status,
        )


def import_archive(db, config, root, pin, page_size):
    if page_size < 1:
        raise ValueError("page size must be positive")
    for key in (
        "target_build",
        "catalog_digest",
        "edition",
        "origin",
        "producer_mode",
        "inventory_digest",
    ):
        if pin[key] != config[key]:
            raise ValueError(f"mixed {key}")
    generation = pin.get("generation", 1)
    if type(generation) is not int or generation < 1:
        raise ValueError("invalid generation")
    run = pin["run_id"]
    # Serialize generation selection, the inventory cursor and published result in one transaction.
    db.execute("BEGIN IMMEDIATE")
    prior = db.execute(
        "SELECT pin FROM imports WHERE run=? AND generation=?", (run, generation)
    ).fetchone()
    if prior and prior[0] != canonical(pin):
        raise ValueError("conflicting generation")

    def project(archive, doc, source, head, metadata, decisions):
        matrix = doc.get("checklist_matrix")
        if matrix and matrix["catalog_digest"] != config["catalog_digest"]:
            raise ValueError("mixed archived checklist")
        for key in ("target_build", "inventory_digest", "edition"):
            if key in doc and doc[key] != config[key]:
                raise ValueError(f"mixed archived {key}")
        if prior:
            return
        pending = []
        for row in index_observations(
            config["inventory"], _inventory(doc, source, archive, head), config["origin"]
        ):
            pending.append((run, generation, *row))
            if len(pending) == page_size:
                db.executemany("INSERT INTO observations VALUES(?,?,?,?,?,?)", pending)
                pending.clear()
        db.executemany("INSERT INTO observations VALUES(?,?,?,?,?,?)", pending)
        attributed = []
        if matrix:
            from .report.checklist_matrix import (
                _FAIL_ATTRIBUTION,
                CHECKLIST_BINDING_VERSION,
                _family_items,
            )
            from .worker_profiles import HOST_VERIFIER_TOOLS

            catalog = _catalog(config)
            if (
                matrix["binding_version"] != CHECKLIST_BINDING_VERSION
                or matrix["pdf_sha256"] != catalog.pdf_sha256
            ):
                raise ValueError("archived checklist version or PDF digest mismatch")
            owners = _family_items(catalog)
            failed = {r["item_id"] for r in matrix["rows"] if r["verdict"] == "FAIL"}
            # Reapply the host's frozen attribution table to all published rows. The rendered
            # matrix truncates supporting_evidence and cannot supply the complete set of IDs.
            for v in doc.get("vulnerabilities", []):
                a = v.get("assessment") or {}
                tool = HOST_VERIFIER_TOOLS.get(a.get("producer_tool"))
                check = v["finding"]["check"]
                item = owners.get(_FAIL_ATTRIBUTION.get(check))
                if tool and check in tool.checks and item in failed:
                    attributed.append((item, v["vulnerability_id"]))
        metadata["attributed"] = sorted(attributed)
        # Curator-approved contract-to-checklist bindings are pinned independently of CSV truth.
        known = {i["item_id"] for i in config["catalog"]["items"]}
        bindings = pin.get("contract_checklist_items", {})
        contract_items = {}
        for d in decisions:
            if d.provenance == "harness_contract" and d.verdict == "FAIL":
                catalog_sha = d.source.rsplit("/", 2)[-2]
                item_id = bindings.get(catalog_sha, {}).get(d.record_id)
                if item_id is not None:
                    if item_id not in known:
                        raise ValueError("unknown checklist item")
                    contract_items[d.source] = item_id
        metadata["contract_items"] = contract_items

    decisions, metadata = load_archive(root, pin, config["origin"], project)
    if not prior:
        result = dict(metadata=metadata, decisions=[asdict(d) for d in decisions])
        db.execute(
            "INSERT INTO imports VALUES (?,?,?,?,?,?)",
            (
                run,
                generation,
                pin["sha256"],
                canonical(pin),
                canonical(result),
                str(root.resolve()),
            ),
        )
    return "duplicate" if prior else "imported"


LATEST = "(SELECT run, MAX(generation) AS generation FROM imports GROUP BY run)"


def status(db, config):
    expected = Counter(r["family"] for r in config["inventory"])
    counts = {
        k: dict(
            expected=v,
            discovered=0,
            attributable=0,
            duplicate=0,
            ambiguous=0,
            processed=0,
            missing=v,
        )
        for k, v in sorted(expected.items())
    }
    for family, count, unique, ambiguous in db.execute(
        f"""SELECT family,count(*),count(DISTINCT nullif(obligation,'')),
        sum(disposition='ambiguous') FROM observations JOIN {LATEST} USING(run,generation)
        GROUP BY family"""
    ):
        c = counts.setdefault(family or "unassigned", {"expected": 0})
        c.update(
            discovered=count,
            attributable=unique,
            ambiguous=ambiguous,
            duplicate=count - unique if family else 0,
            processed=count,
            missing=c["expected"] - unique,
        )
    return counts


def _catalog(config):
    saved = config["catalog"]
    items = tuple(ChecklistItem(**{**i, "pages": tuple(i["pages"])}) for i in saved["items"])
    catalog = ChecklistCatalog(
        saved["source_name"], saved["pdf_sha256"], saved["page_count"], saved["target_kind"], items
    )
    if catalog.catalog_digest != config["catalog_digest"]:
        raise ValueError("campaign catalog binding mismatch")
    return catalog


def merge(db, config, truth, output):
    roots = [Path(r) for (r,) in db.execute("SELECT DISTINCT root FROM imports")]
    outside(output, roots)
    rows = read_truth(truth)
    catalog = _catalog(config)
    decisions, evidence, sources = [], [], []
    for (raw,) in db.execute(
        f"SELECT result FROM imports JOIN {LATEST} USING(run,generation) ORDER BY run"
    ):
        result = json.loads(raw)
        meta = result["metadata"]
        sources.append(meta)
        for data in result["decisions"]:
            d = Decision(**data)
            decisions.append(d)
            if d.provenance == "harness_verifier" and d.verdict == "FAIL":
                item_ids = tuple(i for i, f in meta["attributed"] if f == d.record_id)
                if item_ids:
                    evidence.append(
                        ChecklistEvidenceInput(
                            d.source,
                            item_ids,
                            d.category,
                            "FAIL",
                            "specialist_verifier",
                            d.path,
                            (d.source,),
                        )
                    )
            if d.provenance == "harness_contract" and d.source in meta.get("contract_items", {}):
                evidence.append(
                    ChecklistEvidenceInput(
                        d.source,
                        (meta["contract_items"][d.source],),
                        d.category,
                        "FAIL",
                        "host_contract",
                        d.path,
                        (d.source,),
                    )
                )
    results, summary = score(rows, decisions, config["producer_mode"])
    seen = {
        oid
        for (oid,) in db.execute(f"""SELECT DISTINCT obligation FROM observations
                JOIN {LATEST} USING(run,generation) WHERE obligation != ''""")
    }
    for row in results:
        row["observed"] = row["id"] in seen
    summary.update(
        edition=EDITION,
        target_build=config["target_build"],
        sources=sources,
        shards=status(db, config),
    )
    matrix = evaluate_checklist_matrix(catalog, evidence)
    publish(
        output,
        {**score_files(results, summary), "checklist.json": canonical(asdict(matrix)) + b"\n"},
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("init", "import", "status", "merge"):
        sub = commands.add_parser(name)
        sub.add_argument("--db", required=True, type=Path)
        if name in ("init", "merge"):
            sub.add_argument("--truth", required=True, type=Path)
        if name == "init":
            sub.add_argument("--checklist-pdf", required=True, type=Path)
            sub.add_argument("--origin", required=True)
            sub.add_argument("--target-build", required=True)
            sub.add_argument("--producer-mode", choices=MODES, required=True)
        if name == "import":
            sub.add_argument("--run-dir", required=True, type=Path)
            sub.add_argument("--pin", required=True, type=Path)
            sub.add_argument("--page-size", default=32, type=int)
        if name == "merge":
            sub.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            with tempfile_campaign(args.db) as db:
                init(
                    db,
                    args.truth,
                    args.checklist_pdf,
                    args.origin,
                    args.target_build,
                    args.producer_mode,
                )
                (info,) = db.execute("SELECT document FROM config").fetchone()
                print(
                    canonical(
                        {
                            k: v
                            for k, v in json.loads(info).items()
                            if k not in ("catalog", "inventory")
                        }
                    ).decode()
                )
            return 0
        if args.command == "import":
            outside(args.db, [args.run_dir])
        mode = "rw" if args.command == "import" else "ro"
        with (
            closing(sqlite3.connect(f"{args.db.resolve().as_uri()}?mode={mode}", uri=True)) as db,
            db,
        ):
            config = json.loads(db.execute("SELECT document FROM config").fetchone()[0])
            if args.command == "import":
                print(
                    import_archive(
                        db, config, args.run_dir, json.loads(args.pin.read_bytes()), args.page_size
                    )
                )
            elif args.command == "status":
                print(canonical(status(db, config)).decode())
            else:
                merge(db, config, args.truth, args.output_dir)
        return 0
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        print(f"campaign: {exc}", file=sys.stderr)
        return 2


@contextmanager
def tempfile_campaign(path):
    with tempfile.TemporaryDirectory(dir=path.parent) as staging:
        private = Path(staging) / "campaign.sqlite3"
        with closing(sqlite3.connect(private)) as db, db:
            yield db
        os.link(private, path)


if __name__ == "__main__":
    sys.exit(main())
