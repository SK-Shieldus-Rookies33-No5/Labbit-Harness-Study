"""Offline scoring of published run revisions against the vulnerable-lab reference edition."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from .vuln_lab_score import MODES, RULE_CLASSES, VERIFIER_CLASSES, Decision, Row, score

TRUTH_SHA256 = "f8bf3b03675b3ee568a941cd18f017fbb0051b228c2a786da680cd70391c1242"
# Hash of every column of every row, with object keys and raw row IDs in canonical order.
EDITION = "90d735efeb694149ad2f17246e036e69b0ab0218b520138d544fc6c934bbd03e"


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read_truth(path):
    raw = path.read_bytes()
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("invalid truth header")
    data = sorted(reader, key=lambda r: r["번호"])
    if digest(canonical(data)) != EDITION:
        raise ValueError("unknown truth edition")
    return [
        Row(
            r["번호"],
            r["method"],
            "/info" if r["method"] == "화면" else r["경로"],
            r["취약점 유형"],
            r["현재 상태"] == "취약",
            "authenticated" if r["접근 권한"] == "고객 · 인증: bearerAuth" else "any",
        )
        for r in data
    ]


def _directory_state(root):
    path = root / "run.sqlite3"
    # An immutable open silently ignores both an uncheckpointed WAL and a hot rollback journal.
    sidecars = (root / f"run.sqlite3-{suffix}" for suffix in ("wal", "journal"))
    if (
        path.is_symlink()
        or not path.is_file()
        or any(side.exists() and side.stat().st_size for side in sidecars)
    ):
        raise ValueError("a closed regular run.sqlite3 is required")
    return file_hash(path), tuple(sorted(p.name for p in root.iterdir()))


def outside(path, roots):
    if any(
        path.resolve().is_relative_to(root.resolve())
        or (
            path.exists()
            and (root / "run.sqlite3").exists()
            and path.samefile(root / "run.sqlite3")
        )
        for root in roots
    ):
        raise ValueError("output inside an input archive")


def _verifier_decisions(doc, source, origin):
    from .contracts import ContractSample, caller_class
    from .types import EvidenceRef, Finding, Verdict
    from .verdict_tiers import claim_digest, validate_public_assurance

    validate_public_assurance(doc, revision=source.revision)
    traffic = {(r.worker_run_id, r.id): r for r in source.evidence if r.kind == "traffic"}
    snapshots = {(r.worker_run_id, r.id): r for r in source.evidence if r.kind == "snapshot"}
    for v in doc.get("vulnerabilities", []):
        a = v.get("assessment") or {}
        f = v["finding"]
        owner = v["worker_run_id"]
        category = VERIFIER_CLASSES.get((a.get("producer_tool"), f["check"]))
        if (
            not category
            or a.get("assurance_tier") != "specialist_verifier"
            or a.get("producer_kind") != "verifier"
            or a.get("worker_run_id") != owner
            or v["run_id"] != source.run_id
            or f["verdict"] not in ("FAIL", "PASS")
            or v.get("revalidation_status") not in ("not_run", "confirmed")
        ):
            continue
        references = {r["call_id"] for r in a.get("decisive_evidence_refs", ())}
        claim = Finding(
            f["check"],
            Verdict(f["verdict"]),
            f.get("title", ""),
            f["target"],
            f.get("rationale", ""),
            tuple(EvidenceRef(**e) for e in f.get("evidence", ())),
            reason_code=f.get("reason_code", ""),
            confirmed_impact=f.get("confirmed_impact", ""),
        )
        if claim_digest(claim) != a.get("claim_digest") or references != {
            e.call_id for e in claim.evidence
        }:
            continue
        anchored = set()
        scopes = set()
        callers = set()
        hashes = []
        for sid in v.get("snapshot_ids", ()):
            snap = snapshots.get((owner, sid))
            if snap is None:
                continue
            s = json.loads(snap.data)
            tx = traffic.get((owner, s["transaction_id"]))
            if (
                tx is None
                or s.get("call_id") not in references
                or s.get("finding_check") != f["check"]
                or s.get("finding_target") != f["target"]
                or s.get("intent_id") != v["intent_id"]
                or s.get("run_id") != source.run_id
                or s.get("worker_run_id") != owner
            ):
                continue
            record = json.loads(tx.data)
            if (
                not record.get("response")
                or not isinstance(record.get("request"), dict)
                or any(
                    s.get("masked_transaction", {}).get(k) != record.get(k)
                    for k in ("request", "response", "execution")
                )
            ):
                continue
            request = record["request"]
            url = urlsplit(request["url"])
            anchored.add(s["call_id"])
            scopes.add((request["method"], f"{url.scheme}://{url.netloc}", url.path))
            callers.add(caller_class(ContractSample.from_row({"record": record})))
            hashes.extend((f"{tx.id}@{tx.sha256}", f"{snap.id}@{snap.sha256}"))
        if not references or anchored != references or len(scopes) != 1:
            continue
        method, observed_origin, path = scopes.pop()
        if observed_origin == origin:
            ref = "/".join(
                [
                    source.run_id,
                    str(source.revision),
                    source.snapshot_sha256,
                    owner,
                    v["vulnerability_id"],
                    *sorted(set(hashes)),
                ]
            )
            yield Decision(
                method,
                path,
                category,
                f["verdict"],
                "harness_verifier",
                ref,
                caller=callers.pop() if len(callers) == 1 else "unclassified",
                record_id=v["vulnerability_id"],
            )


def _judge_decisions(sidecar, source, origin, classes):
    from .contracts import ContractSample, caller_class
    from .judge import canonical as judge_canonical

    if (sidecar["run_id"], sidecar["source_revision"], sidecar["snapshot_sha256"]) != (
        source.run_id,
        source.revision,
        source.snapshot_sha256,
    ):
        raise ValueError("judge source mismatch")
    packets = {p["packet_id"]: p for p in sidecar["packet_manifests"]}
    if len(packets) != len(sidecar["packet_manifests"]):
        raise ValueError("duplicate judge packet")
    traffic = {(r.worker_run_id, r.id): r for r in source.evidence if r.kind == "traffic"}
    for a in sidecar["assessments"]:
        p = packets[a["packet_id"]]
        payload = dict(p, packet_id="", packet_digest="")
        packet_hash = digest(
            judge_canonical({"schema": "judge-packet-2", "manifest": payload}).encode()
        )
        if (p["run_id"], p["source_revision"], p["packet_id"], p["packet_digest"]) != (
            source.run_id,
            source.revision,
            "packet-" + packet_hash,
            packet_hash,
        ):
            raise ValueError("invalid judge packet binding")
        if a["verdict"] in ("PASS", "FAIL") and (
            not a["cited_handles"]
            or not set(a["cited_handles"]) <= {e["handle"] for e in p["entries"]}
        ):
            raise ValueError("judge decision has no bound citations")
        if (a["packet_digest"], a["item_id"], a["check"]) != (
            p["packet_digest"],
            p["item_id"],
            p["check"],
        ):
            raise ValueError("judge packet mismatch")
        scopes = set()
        callers = set()
        for e in p["entries"]:
            tx = traffic.get((e["worker_run_id"], e["transaction_id"]))
            if (
                not tx
                or tx.sha256 != e["source_digest"]
                or tx.worker_run_id != p["owner_worker_run_id"]
            ):
                raise ValueError("judge evidence mismatch")
            record = json.loads(tx.data)
            req = record["request"]
            callers.add(caller_class(ContractSample.from_row({"record": record})))
            u = urlsplit(req["url"])
            scopes.add((req["method"], f"{u.scheme}://{u.netloc}", u.path))
        if len(scopes) == 1 and a["check"] in classes:
            method, host, path = scopes.pop()
            if host == origin:
                yield Decision(
                    method,
                    path,
                    classes[a["check"]],
                    a["verdict"],
                    "judge",
                    f"{source.snapshot_sha256}/{p['packet_digest']}/{a['item_id']}",
                    caller=callers.pop() if len(callers) == 1 else "unclassified",
                )


def _contract_decisions(db, doc, source, head, pin, origin):
    from .contracts import caller_class, load_catalog_text, replay_receipts
    from .settlement import (
        CONTRACT_LEDGER_ARTIFACT,
        contract_traffic_high_water,
        contract_traffic_rows,
    )

    policies = []
    if source.contract_run and doc["settlement"].get("contract"):
        # read_assessment_source has already verified the selected settlement against both
        # receipts, their pinned high-water marks and the reproducible evaluation.
        rows = db.execute("SELECT catalog FROM contract_catalogs WHERE run=?", (source.run_id,))
        catalog = load_catalog_text(rows.fetchone()[0])
        cutoff = doc["settlement"]["cutoff"]
        selected = db.execute(
            "SELECT DISTINCT s.traffic_hwm FROM receipts r JOIN contract_snapshots s "
            "ON r.run=s.run AND r.seq=s.seq WHERE r.run=? AND r.origin=r.run AND r.seq<=? "
            "AND r.artifact=? AND r.attempt=? AND r.completed=1",
            (source.run_id, cutoff, CONTRACT_LEDGER_ARTIFACT, catalog.attempt),
        ).fetchall()
        if len(selected) == 1:
            policies.append((catalog, selected[0][0], "harness_contract"))
    if pin and "replay" in pin:
        if source.revision != head or source.version != "csv-summary-v2":
            raise ValueError("retrospective replay requires a closed standard head revision")
        spec = pin["replay"]
        data = Path(spec["path"]).read_bytes()
        if digest(data) != spec["sha256"]:
            raise ValueError("replay policy digest mismatch")
        mark = contract_traffic_high_water(db, source.run_id)
        if type(spec["traffic_hwm"]) is not int or mark != spec["traffic_hwm"]:
            raise ValueError("replay high-water mismatch")
        policies.append((load_catalog_text(data.decode()), mark, "retrospective_replay"))
    for catalog, mark, provenance in policies:
        evaluation, receipts = replay_receipts(
            catalog,
            contract_traffic_rows(db, source.run_id, mark),
            run_id=source.run_id,
            high_water=mark,
        )
        ledger = digest(receipts[CONTRACT_LEDGER_ARTIFACT])
        for r in evaluation.items:
            category = RULE_CLASSES.get(r.item.rule.kind)
            if r.item.origin != origin or not category or r.verdict not in ("PASS", "FAIL"):
                continue
            for sample_row in r.samples:
                if sample_row.outcome != r.verdict.lower():
                    continue
                sample = sample_row.sample
                path = urlsplit(sample.request["url"]).path
                ref = "/".join(
                    (
                        source.run_id,
                        str(source.revision),
                        source.snapshot_sha256,
                        sample.worker_run_id,
                        r.item.id,
                        sample.transaction_id,
                        sample.record_sha256,
                        catalog.sha256,
                        ledger,
                    )
                )
                # A signed-off control binding belongs to one concrete obligation and policy.
                full = (pin or {}).get("complete_items", {}).get(catalog.sha256, ())
                yield Decision(
                    r.item.method,
                    path,
                    category,
                    r.verdict,
                    provenance,
                    ref,
                    r.item.id in full and r.item.route == path,
                    caller=caller_class(sample),
                    record_id=r.item.id,
                )


@contextmanager
def _closed_copy(path, expected):
    # Every reader (including the optional projection) sees the very same verified bytes.
    with tempfile.TemporaryDirectory() as staging:
        private = Path(staging) / "run.sqlite3"
        shutil.copyfile(path, private, follow_symlinks=False)
        if private.is_symlink() or file_hash(private) != expected:
            raise ValueError("archive changed during snapshot")
        yield private


def load_archive(root, pin, origin, extra=None):
    """Run the caller's offline projection while the archive identity is checked at both ends."""
    from .contract_cli import _immutable
    from .report.assessment_source import read_assessment_source

    path = root / "run.sqlite3"
    before = _directory_state(root)
    try:
        if pin and pin["sha256"] != before[0]:
            raise ValueError("archive digest mismatch")
        with _closed_copy(path, before[0]) as private, closing(_immutable(private)) as db:
            run, head = db.execute("SELECT run,head FROM archive WHERE singleton=1").fetchone()
            revision = pin["revision"] if pin else head
            if pin and pin["run_id"] != run:
                raise ValueError("archive run mismatch")
            source = read_assessment_source(
                private,
                run_id=run,
                revision=revision,
                expected_sha256=before[0],
                with_provenance=True,
            )
            (raw,) = db.execute(
                "SELECT json FROM public_reports WHERE revision=?", (revision,)
            ).fetchone()
            doc = json.loads(raw)
            decisions = list(_verifier_decisions(doc, source, origin))
            decisions.extend(_contract_decisions(db, doc, source, head, pin, origin))
            if pin and "judge" in pin:
                spec = pin["judge"]
                data = Path(spec["path"]).read_bytes()
                if digest(data) != spec["sha256"]:
                    raise ValueError("judge digest mismatch")
                decisions.extend(
                    _judge_decisions(json.loads(data), source, origin, spec["classes"])
                )
            metadata = dict(
                run_id=run,
                revision=revision,
                sha256=before[0],
                report_sha256=digest(raw),
                omitted_kinds=source.omitted_kinds,
            )
            if extra:
                extra(db, doc, source, head, metadata, decisions)
            return decisions, metadata
    finally:
        if before != _directory_state(root):
            raise ValueError("archive changed during evaluation")


def publish(directory, files):
    if directory.exists():
        raise ValueError("output directory already exists")
    directory.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory.parent) as staging:
        dest = Path(staging) / "result"
        dest.mkdir()
        for name, data in files.items():
            (dest / name).write_bytes(data)
        os.rename(dest, directory)


def score_files(results, summary):
    return {
        "rows.jsonl": b"".join(canonical(r) + b"\n" for r in results),
        "summary.json": canonical(summary) + b"\n",
    }


def _pending_adjudications(campaign, results, mode):
    pending = {
        (r["id"], d["source"])
        for r in results
        if not r["vulnerable"]
        for d in r["unlabeled_positive"]
    }
    if "adjudications" in campaign:
        spec = campaign["adjudications"]
        data = Path(spec["path"]).read_bytes()
        if digest(data) != spec["sha256"]:
            raise ValueError("adjudication digest mismatch")
        ledger = json.loads(data)
        if ledger["edition"] != EDITION or ledger["producer_mode"] != mode:
            raise ValueError("adjudication edition or mode mismatch")
        for entry in ledger["reviewed"]:
            if not entry["reviewer"] or not entry["disposition"]:
                raise ValueError("adjudication needs a reviewer and disposition")
            pending.discard((entry["id"], entry["source"]))
    return [{"id": key, "source": ref} for key, ref in sorted(pending)]


def run(args):
    truth = read_truth(args.truth)
    campaign = json.loads(args.campaign.read_bytes()) if args.campaign else {}
    mode = campaign.get("producer_mode", args.producer_mode)
    if campaign.get("edition", EDITION) != EDITION:
        raise ValueError("campaign edition mismatch")
    origin = campaign.get("origin", args.origin)
    pins = {p["run_id"]: p for p in campaign.get("runs", [])}
    if len(pins) != len(campaign.get("runs", [])):
        raise ValueError("duplicate selected run")
    outside(args.output_dir, args.run_dir)
    decisions, sources = [], {}
    if args.run_dir and not origin:
        raise ValueError("an explicit target origin is required to attribute HTTP observations")
    for root in args.run_dir:
        pin = None
        if args.campaign:
            checksum = _directory_state(root)[0]
            matches = [p for p in pins.values() if p["sha256"] == checksum]
            if len(matches) != 1:
                raise ValueError("archive does not match one selected pin")
            pin = matches[0]
        if pin and any(
            key in pin and pin[key] != campaign.get(key)
            for key in (
                "producer_mode",
                "edition",
                "origin",
                "target_build",
                "inventory_digest",
                "catalog_digest",
            )
        ):
            raise ValueError("mixed source configuration")
        batch, metadata = load_archive(root, pin, origin)
        run_id = metadata["run_id"]
        if run_id in sources and metadata != sources[run_id]:
            raise ValueError("conflicting selected archive")
        sources[run_id] = metadata
        decisions.extend(batch)
    for spec in campaign.get("owner_supplied", []):
        raw = Path(spec["path"]).read_bytes()
        if digest(raw) != spec["sha256"]:
            raise ValueError("owner evidence digest mismatch")
        for i, row in enumerate(json.loads(raw)):
            if row["origin"] == origin:
                decisions.append(
                    Decision(
                        row["method"],
                        row["path"],
                        row["category"],
                        row["verdict"],
                        "owner_supplied",
                        f"{spec['sha256']}/{i}",
                        caller=row.get("caller", "unclassified"),
                        screen_id=row.get("screen_id", ""),
                    )
                )
    results, summary = score(truth, decisions, mode)
    pending = _pending_adjudications(campaign, results, mode)
    summary.update(
        edition=EDITION,
        reference_csv_sha256=TRUTH_SHA256,
        sources=[sources[k] for k in sorted(sources)],
        missing_sources=sorted(pins.keys() - sources.keys()),
        pending_adjudications=pending,
    )
    publish(args.output_dir, score_files(results, summary))
    return (
        3
        if args.release_gate
        and (
            summary["fp"]
            or pending
            or summary["missing_sources"]
            or summary["decisive_controls"] != summary["controls"]
        )
        else 0
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--truth", type=Path, required=True)
    parser.add_argument("--campaign", type=Path)
    parser.add_argument("--run-dir", type=Path, action="append", default=[])
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--origin")
    parser.add_argument("--producer-mode", choices=MODES, default="class_blind")
    parser.add_argument("--release-gate", action="store_true")
    try:
        return run(parser.parse_args(argv))
    except (ValueError, OSError, sqlite3.Error, csv.Error, KeyError, TypeError) as exc:
        print(f"eval_vuln_lab: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
