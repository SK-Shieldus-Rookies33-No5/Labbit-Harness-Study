"""Generate a detached, human-facing archive review from an experiment and closed database."""

import argparse
import csv
import hashlib
import io
import json
import os
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from base_harness.contracts import ContractSample, caller_class, wire_exact
from base_harness.redaction import MASK, public_record_digest
from base_harness.report.approval_revision_read import read_verified_approval_revision
from base_harness.report.archive_coverage import (
    METHODS,
    VARIABLE,
    Node,
    Observation,
    Projection,
    path_template,
)
from base_harness.revision_json import _decode_json
from base_harness.run_db import MAX_REPORT, RunDB, verified_revision_decision
from base_harness.run_plan import load_experiment
from base_harness.settlement import CONTRACT_SAMPLES_ARTIFACT, Criteria, contract_facts
from base_harness.tools.builtin.common.archive_sources import (
    archived_body,
    archived_html,
    archived_js,
    parameter_names,
    recorded_http,
    safe_reference,
)
from base_harness.tools.urls import resolve_http_url
from base_harness.traffic_schema import (
    APPROVAL_WORKFLOW_VERSION,
    _verify_traffic_schema,
    validate_approval_traffic_schema,
)
from base_harness.types import EngineStopReason, RunLifecycleStatus
from base_harness.verdict_tiers import validate_public_assurance

_JS = {
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/ecmascript",
    "application/ecmascript",
}


def _publication(db, run, revision, ruleset):
    if revision is None:
        raise ValueError("archive requires a terminal publication")
    if ruleset == APPROVAL_WORKFLOW_VERSION:
        _, document, _ = read_verified_approval_revision(db, run, revision)
        decision = document["settlement"]
    else:
        raw, meta = db.execute(
            "SELECT json,meta FROM public_reports WHERE revision=? AND length(json)<=?",
            (revision, MAX_REPORT),
        ).fetchone()
        document, metadata = _decode_json(raw), _decode_json(meta.encode())
        validate_public_assurance(document, revision=revision)
        if (
            document.get("run_id") != run
            or metadata.get("run_id") != run
            or metadata.get("revision") != revision
            or document.get("revision", revision) != revision
        ):
            raise ValueError("publication identity mismatch")
        decision = verified_revision_decision(db, run, revision, revision, ruleset, document)
    terminal = document if decision is None else decision
    if not RunLifecycleStatus(terminal.get("status")).is_terminal:
        raise ValueError("archive requires a terminal publication")
    reason = terminal.get("stop_reason")
    return EngineStopReason(reason).value if reason is not None else "unknown"


def _checks(db, run):
    """Use only independently reproducible, host-pinned contract sample receipts."""
    items = defaultdict(list)
    if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='contract_catalogs'").fetchone():
        return items
    criteria, cutoff = db.execute("SELECT criteria,cutoff FROM runs WHERE run=?", (run,)).fetchone()
    facts = contract_facts(db, run, cutoff, Criteria.parse(json.loads(criteria)))
    if not facts or not facts["ok"]:
        raise ValueError("contract sample receipts failed verification")
    _, seqs = facts["receipts"][CONTRACT_SAMPLES_ARTIFACT]
    (data,) = db.execute(
        "SELECT data FROM receipts WHERE run=? AND seq=?", (run, seqs[0])
    ).fetchone()
    for row in csv.DictReader(io.StringIO(data.decode())):
        if row["outcome"] in {"pass", "fail"} and not row["exclusion"]:
            key = row["worker_run_id"], row["transaction_id"], row["record_sha256"]
            items[key].append("contract:" + hashlib.sha256(row["item_id"].encode()).hexdigest())
    return items


def _context(request, sample):
    ref = request.get("context_ref")
    if (
        request.get("auth_context_id") == MASK
        and isinstance(ref, str)
        and re.fullmatch(r"cr1-[0-9a-f]{32}", ref)
    ):
        return ref
    if sample.source == "tool" and wire_exact(sample) and caller_class(sample) == "anonymous":
        return "anonymous"
    return "unknown"


def _parse_response(response, sample, skipped):
    status = response["status"]
    mimes = [
        h["value"].partition(";")[0].strip().lower()
        for h in response.get("headers", ())
        if h["name"].lower() == "content-type"
    ]
    mime = mimes[0] if len(mimes) == 1 else ""
    success = 200 <= status < 300 and not any(
        sample.execution.get(k) for k in ("error", "timeout", "redirects")
    )
    text, problem = archived_body(response)
    if problem:
        skipped[problem] += 1
    shell = False
    refs = []
    try:
        refs = recorded_http(response, mime, text if success else None)
        if success and text is not None:
            if mime == "text/html":
                html, shell = archived_html(text)
                refs.extend(html)
            elif mime in _JS:
                js, count = archived_js(text)
                refs.extend(js)
                if count:
                    skipped["unsupported_dynamic"] += count
    except (ValueError, RecursionError, AssertionError):
        skipped["unsupported_document"] += 1
        shell = True
    return mime, success, shell, text is not None, refs


def _evidence(db, run, revision, base, skipped):
    checks = _checks(db, run)
    if not db.execute("SELECT 1 FROM sqlite_schema WHERE name='traffic_entries'").fetchone():
        return []
    _verify_traffic_schema(db, db.execute("PRAGMA user_version").fetchone()[0])
    rows = db.execute(
        "SELECT seq,worker_run_id,transaction_id,source,url,method,status_code,"
        "record_json FROM traffic_entries WHERE run_id=? ORDER BY seq",
        (run,),
    )
    observations = []
    cited, captured = defaultdict(set), set()
    hash_routes = []
    declarations = defaultdict(set)
    forms = set()
    origin = "://".join(urlsplit(base)[:2])
    for seq, worker, tx, source, stored_url, method, status, raw in rows:
        if source not in {"proxy", "tool"}:
            skipped["non_original_record"] += 1
            continue
        record = json.loads(raw)
        request = record.get("request") or {}
        response = record.get("response") or {}
        if (
            record.get("transaction_id") != tx
            or stored_url != request.get("url", "")
            or method != request.get("method", "").upper()
            or status != response.get("status")
        ):
            raise ValueError("public traffic identity mismatch")
        url = safe_reference(stored_url, base) if resolve_http_url(stored_url) else None
        if (
            url is None
            or method not in METHODS
            or type(status) is not int
            or not 100 <= status <= 599
        ):
            skipped["unusable_record"] += 1
            continue
        sample = ContractSample(seq, run, "", worker, tx, source, record)
        context = _context(request, sample)
        digest = public_record_digest(record)
        mime, success, shell, text_available, refs = _parse_response(response, sample, skipped)
        if mime in _JS and success and text_available:
            captured.add((context, url))
        node = Node(run, revision, context, origin, "page_route", method, path_template(url))
        if mime not in _JS and (
            mime == "text/html"
            or mime == "application/json"
            or mime.endswith("+json")
            or 300 <= status <= 599
        ):
            if mime == "application/json" or mime.endswith("+json"):
                node = replace(node, kind="api_endpoint")
            event = "discovered"
            if status >= 400:
                event = "blocked"
            elif (
                success
                and not shell
                and "#" not in node.path_template
                and (mime == "text/html" and text_available or node.kind == "api_endpoint")
            ):
                event = "visited"
            observations.append(
                Observation(
                    node, seq, event, "http", status, digest, query_names=parameter_names(url)
                )
            )
            for check in checks.get((worker, tx, digest), ()):
                observations.append(Observation(node, seq, "checked", check, status, digest))
        elif mime not in _JS:
            skipped["unsupported_media"] += 1
        for index, ref in enumerate(refs):
            if ref.rule == "hash_route":
                hash_routes.append((node, seq, digest, index, url, ref))
                continue
            resolved = safe_reference(ref.target, url)
            if resolved is None:
                skipped["rejected_reference"] += 1
                continue
            if ref.kind == "script":
                cited[(context, resolved)].add(url.partition("#")[0])
                continue
            name = path_template(resolved)
            child = replace(node, method=ref.method, kind=ref.kind, path_template=name)
            if ref.rule == "openapi" and "{" in name:
                declarations[(context, ref.method)].add(name)
            if ref.kind == "form_action":
                forms.add((context, ref.method, name))
            observations.append(
                Observation(
                    child,
                    seq,
                    "discovered",
                    f"{ref.rule}:{index}",
                    digest=digest,
                    parameters=ref.parameters,
                    query_names=parameter_names(resolved),
                )
            )
    for parent, seq, digest, index, script_url, ref in hash_routes:
        documents = cited.get((parent.auth_context_partition, script_url), ())
        if not documents:
            skipped["unknown_script_document"] += 1
        for document in documents:
            resolved = safe_reference(ref.target, document)
            if resolved:
                route = replace(
                    parent, method="GET", kind="page_route", path_template=path_template(resolved)
                )
                observations.append(
                    Observation(route, seq, "discovered", f"hash_route:{index}", digest=digest)
                )
            else:
                skipped["rejected_reference"] += 1
    if missing := len(cited.keys() - captured):
        skipped["unavailable_script"] += missing
    return _normalized_observations(observations, forms, declarations, skipped)


def _normalized_observations(observations, forms, declarations, skipped):
    result = []
    for obs in observations:
        node = obs.node
        if (
            obs.location == "http"
            and (node.auth_context_partition, node.method, node.path_template) in forms
        ):
            result.append(replace(obs, node=replace(node, kind="form_action")))
        matches = set()
        # UUID and 32/40/64-digit hexadecimal segments are object identifiers at any position;
        # bare numbers stay literal except after a known collection name below.
        opaque = [
            i
            for i, segment in enumerate(node.path_template.split("/"))
            if segment and not segment.isdigit() and VARIABLE.fullmatch(segment)
        ]
        if node.kind == "api_endpoint":
            for declared in declarations.get((node.auth_context_partition, node.method), ()):
                try:
                    matches.add(path_template(node.path_template, declared=declared))
                except ValueError:
                    continue
        if not matches and node.kind == "api_endpoint":
            segments = node.path_template.split("/")
            positions = [
                i + 1
                for i, segment in enumerate(segments)
                if segment in {"items", "records", "objects", "orders", "users"}
            ]
            matches.add(
                path_template(node.path_template, variable_positions=sorted({*positions, *opaque}))
            )
        if not matches and opaque:
            matches.add(path_template(node.path_template, variable_positions=opaque))
        if len(matches) == 1:
            obs = replace(obs, node=replace(node, path_template=matches.pop()))
        elif matches:
            skipped["ambiguous_template"] += 1
        result.append(obs)
    return result


def review_archive_coverage(source, destination, experiment):
    """Return aggregate JSON bytes and publish a new private SQLite projection, if enabled."""
    if not experiment.archive_coverage_report:
        return None
    source, destination = Path(source), Path(destination)
    if destination.resolve() in {
        Path(str(source.resolve()) + suffix) for suffix in ("", "-wal", "-shm", "-journal")
    }:
        raise ValueError("destination overlaps source archive")
    if os.path.lexists(destination):
        raise FileExistsError(destination)
    archive = RunDB(source, standalone=True)
    base = resolve_http_url(experiment.target.base_url)
    if base is None:
        raise ValueError("invalid review origin")
    skipped = Counter()
    with TemporaryDirectory(dir=destination.parent) as directory:
        temp = Path(directory) / "coverage.sqlite3"
        temp.touch(mode=0o600)
        with closing(sqlite3.connect(temp)) as derived:
            projection = Projection(derived)
            with archive.revision_snapshot(None) as (db, ruleset, revision):
                run = archive.identity(db)
                if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("archive integrity check failed")
                validate_approval_traffic_schema(db)
                reason = _publication(db, run, revision, ruleset)
                projection.record(_evidence(db, run, revision, base, skipped))
            report = projection.render(reason, skipped)
            with derived:
                derived.execute("CREATE TABLE report(body BLOB NOT NULL)")
                derived.execute("INSERT INTO report VALUES(?)", (report,))
        os.link(temp, destination)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("experiment", "source", "destination"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    report = review_archive_coverage(
        args.source, args.destination, load_experiment(args.experiment)
    )
    if report:
        print(report.decode(), end="")


if __name__ == "__main__":
    main()
