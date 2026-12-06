import hashlib
import json
import shutil
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import replace

import pytest

from base_harness.errors import RevisionReadError
from base_harness.report.archive_coverage import Node, Observation, Projection, path_template
from base_harness.run_plan import ExperimentError, load_experiment


@pytest.mark.parametrize("isolation", [None, "DEFERRED"])
def test_replay_and_disjoint_contextual_states(isolation):
    a = Node(
        "run",
        1,
        "anonymous",
        "https://example.test",
        "api_endpoint",
        "GET",
        path_template("/items/42?page=secret", variable_positions=(2,)),
    )
    assert a.path_template == path_template("/items/98?cursor=other", variable_positions=(2,))
    b = replace(a, auth_context_partition="cr1-" + "f" * 32)
    c = replace(a, method="POST")
    d = replace(a, auth_context_partition="unknown")
    events = [
        Observation(a, 1, "blocked", "http", status=403),
        Observation(b, 2, "checked", "verified-check"),
        Observation(
            c, 3, "out_of_scope", "signed-disposition", authority="operator", reason="scope-rule-1"
        ),
        Observation(d, 4, "discovered", "html"),
        Observation(a, 5, "visited", "http", status=200),
    ]
    with closing(sqlite3.connect(":memory:", isolation_level=isolation)) as db:
        projection = Projection(db)
        for batch in (reversed(events), events):
            projection.record(batch)
            report = projection.summary()
            assert report["states"] == dict(discovered=1, visited=1, assessed=2, blocked=0)
            assert report["counts"] == dict(
                checked=1, out_of_scope=1, non_applicable=0, blocked=1, unknown_context=1
            )
            assert report["observations"] == 5
        with pytest.raises(ValueError):
            projection.record([replace(events[0], seq=7), replace(events[0], event="bad")])
        assert projection.summary() == report


def config(tmp_path, **fields):
    data = {
        "schema_version": "experiment-1",
        "name": "coverage",
        "objective": "Review archive",
        "target": {"base_url": "https://example.test/", "allowed_hosts": ["example.test"]},
        **fields,
    }
    path = tmp_path / "experiment.json"
    path.write_text(json.dumps(data))
    return load_experiment(path)


@pytest.mark.parametrize(
    "fields, expected",
    [
        ({}, False),
        ({"archive_coverage_report": {"enabled": False}}, False),
        ({"archive_coverage_report": {"enabled": True}}, True),
    ],
)
def test_config_switch(tmp_path, monkeypatch, fields, expected):
    monkeypatch.setenv("ARCHIVE_COVERAGE_REPORT", "true")
    assert config(tmp_path, **fields).archive_coverage_report is expected


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        {},
        [],
        {"enabled": 1},
        {"enabled": "true"},
        {"enabled": None},
        {"enabled": True, "extra": 1},
    ],
)
def test_bad_config(tmp_path, value):
    with pytest.raises(ExperimentError, match="archive_coverage_report"):
        config(tmp_path, archive_coverage_report=value)


def test_normalization_and_form_ownership():
    from base_harness.tools.builtin.common.archive_sources import archived_html, safe_reference

    refs, shell = archived_html("""
    <input form="a" name="first" value="sample">
    <form id="b" action="/b" method="post"><input name="second">
      <input name="third" form="a"><input name="token"></form>
    <form id="a" action="/a"></form>""")
    assert not shell
    assert [(r.target, r.method, r.parameters) for r in refs] == [
        ("/b", "POST", ("second",)),
        ("/a", "GET", ("first", "third")),
    ]
    base = "https://example.test/"
    assert (
        path_template(safe_reference("HTTPS://EXAMPLE.TEST:443/X%2fY/#/S?page=8", base))
        == "/X%2fY/#/S"
    )
    assert safe_reference("https://user:secret@example.test/", base) is None
    assert safe_reference("//other.test/a", base) is None
    assert path_template("/v2/2000/7#ordinary") == "/v2/2000/7"
    for segment in ("42", "e664180b-bf44-4d2d-a10d-ba91826f94a1", "0" * 64):
        assert path_template("/v2/" + segment, variable_positions=(2,)) == "/v2/{id}"
    assert path_template("/Items/literal", declared="/Items/{item}") == "/Items/{id}"


def test_detached_archive_evidence(tmp_path):
    from base_harness.archive_coverage_review import review_archive_coverage
    from base_harness.run_db import RunDB
    from base_harness.traffic.store import TrafficStore

    directory = tmp_path / "original"
    directory.mkdir()
    archive = RunDB(directory / "run.sqlite3")
    archive.initialize("run")
    home = (
        '<div id="root"></div><a href="#/screen?cursor=SECRET">screen</a>'
        '<script src="/app.js"></script><script src="/absent.js"></script>'
        '<a href="https://elsewhere.test/private">external</a>'
        '<form action="/send" method="post"><input name="note" value="SAMPLE">'
        '<input name="password"></form>'
    )
    rows = [
        ("/", "text/html", home, {}),
        ("/app.js", "text/javascript", 'fetch("/api/items"); fetch("/api/" + name);', {}),
        ("/api/items?page=1", "application/json", '{"href":"/api/next?token=SECRET"}', {}),
        ("/api/items?page=2", "application/json", "{}", {}),
        ("/partial", "text/html", '<a href="/truncated">x</a>', {"truncated": True}),
        ("/masked", "text/html", '<a href="/redact">x</a>', {"redacted": True}),
        (
            "/partly",
            "text/html",
            '<a href="/kept">[masked]</a><a href="/x/[masked]">y</a>'
            '<a href="/v/eyJhbGciOi.e30.s">j</a>',
            {},
        ),
        ("/nobody", "text/html", "", {"state": "missing"}),
    ]
    with TrafficStore(archive.path) as traffic:
        for i, (path, mime, body, overrides) in enumerate(rows, 1):
            traffic.append(
                run_id="run",
                worker_run_id="worker",
                source="proxy",
                record={
                    "transaction_id": f"t{i}",
                    "request": {
                        "method": "GET",
                        "url": "https://example.test" + path,
                        "headers": [{"name": "Cookie", "value": "secret=HIDDEN"}],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": mime}],
                        "body": {
                            "state": "captured",
                            "truncated": False,
                            "text": body,
                            **overrides,
                        },
                    },
                },
            )
    publication = b'{"run_id":"run","status":"completed","stop_reason":"max_rounds"}'
    markdown = b"# Closed fixture\n"
    archive.publish(
        "run", 0, {"run_id": "run", "revision": 0}, publication, markdown, previous=None
    )
    copied = tmp_path / "detached.sqlite3"
    shutil.copy2(archive.path, copied)
    shutil.rmtree(directory)
    before = hashlib.sha256(copied.read_bytes()).digest()
    dest = tmp_path / "coverage.sqlite3"
    assert review_archive_coverage(copied, dest, config(tmp_path)) is None
    assert not dest.exists()
    cfg = config(tmp_path, archive_coverage_report={"enabled": True})
    report = review_archive_coverage(copied, dest, cfg)
    with closing(sqlite3.connect(dest)) as db:
        assert db.execute("SELECT body FROM report").fetchone() == (report,)
        assert db.execute(
            "SELECT path_template,seq FROM observation JOIN node ON node.id=node "
            "WHERE kind='api_endpoint' ORDER BY seq,location"
        ).fetchall() == [("/api/items", 2), ("/api/items", 3), ("/api/next", 3), ("/api/items", 4)]
    expected = {
        "scope": "observed archive inventory",
        "stop_reason": "max_rounds",
        "evidence": "available",
        "observations": 12,
        "states": {"discovered": 8, "visited": 2, "assessed": 0, "blocked": 0},
        "counts": {
            "unknown_context": 10,
            "blocked": 0,
            "checked": 0,
            "out_of_scope": 0,
            "non_applicable": 0,
        },
        "skipped": {
            "unsupported_dynamic": 1,
            "unavailable_script": 1,
            "unavailable_body": 1,
            "redacted_body": 1,
            "masked_value_body": 1,
            "truncated_body": 1,
            "rejected_reference": 3,
        },
    }
    assert report == (json.dumps(expected, indent=2, sort_keys=True) + "\n").encode()
    for secret in (b"SECRET", b"SAMPLE", b"HIDDEN", b"password", b"elsewhere.test", b"eyJ"):
        assert secret not in report and secret not in dest.read_bytes()
    with closing(sqlite3.connect(dest)) as db:
        # One masked field value leaves the rest of the document usable.
        assert db.execute("SELECT state FROM coverage WHERE path_template='/kept'").fetchall() == [
            ("discovered",)
        ]
        masked = "SELECT 1 FROM node WHERE instr(path_template, '[masked]')"
        assert not db.execute(masked).fetchall()
    assert review_archive_coverage(copied, tmp_path / "again", cfg) == report
    with pytest.raises(FileExistsError):
        review_archive_coverage(copied, dest, cfg)
    for target in (copied, str(copied) + "-wal"):
        with pytest.raises(ValueError, match="overlaps"):
            review_archive_coverage(copied, target, cfg)
    assert hashlib.sha256(copied.read_bytes()).digest() == before
    fixed = RunDB(copied, standalone=True)
    assert fixed.report("run", "json", 0) == publication
    assert fixed.report("run", "markdown", 0) == markdown


def test_integrity_failure_publishes_nothing(tmp_path):
    from base_harness.archive_coverage_review import review_archive_coverage
    from base_harness.run_db import RunDB

    source, destination = tmp_path / "archive", tmp_path / "result"
    archive = RunDB(source)
    archive.initialize("r")
    archive.publish(
        "r", 0, {"run_id": "r", "revision": 0}, b'{"run_id":"other"}', b"", previous=None
    )
    before = source.read_bytes()
    with pytest.raises(RevisionReadError):
        review_archive_coverage(
            source, destination, config(tmp_path, archive_coverage_report={"enabled": True})
        )
    assert source.read_bytes() == before and not destination.exists()


def test_contract_receipt_replay_marks_only_the_cited_checks(tmp_path):
    from test_contracts import DC01, ORIGIN, _source_case

    from base_harness.archive_coverage_review import review_archive_coverage

    _, built, _ = _source_case(tmp_path, [DC01], "advisory", "achieved")
    source = built.copy(tmp_path)
    # The contract fixture normally omits the optional search indexes supplied by TrafficStore.
    with closing(sqlite3.connect(source)) as db, db:
        db.execute(
            "UPDATE traffic_entries SET url=json_extract(record_json,'$.request.url'),"
            "method=json_extract(record_json,'$.request.method'),"
            "status_code=json_extract(record_json,'$.response.status')"
        )
    cfg = config(
        tmp_path,
        archive_coverage_report={"enabled": True},
        target={"base_url": ORIGIN, "allowed_hosts": ["bank.ctype.cloud"]},
    )
    dest = tmp_path / "coverage"
    report = json.loads(review_archive_coverage(source, dest, cfg))
    assert report["counts"]["checked"] == 1
    with closing(sqlite3.connect(dest)) as db:
        assert db.execute("SELECT DISTINCT method,auth_context_partition FROM node").fetchall() == [
            ("POST", "anonymous")
        ]
        assert db.execute(
            "SELECT DISTINCT seq FROM observation WHERE event='checked'"
        ).fetchall() == [(4,)]
    with closing(sqlite3.connect(source)) as db, db:
        db.execute("UPDATE receipts SET claimed='wrong' WHERE artifact='contract_samples'")
    with pytest.raises(RevisionReadError):
        review_archive_coverage(source, tmp_path / "broken", cfg)
    assert not (tmp_path / "broken").exists()


def test_static_hash_route_and_dynamic_expression():
    from base_harness.tools.builtin.common.archive_sources import archived_js

    refs, unknown = archived_js("""
        const current = location.hash;
        const menu = [{path:"/good"}, {path:"/partial" + id}];
        // fetch("/comment")
        const sample = "fetch('/string')";
        fetch("/api/echo?x=sample");
    """)
    assert {(r.rule, r.target) for r in refs} == {
        ("fetch", "/api/echo?x=sample"),
        ("hash_route", "#/good"),
    }
    assert unknown == 1


def test_recorded_context_and_reference_boundaries():
    from base_harness.archive_coverage_review import _context
    from base_harness.contracts import ContractSample
    from base_harness.redaction import public_transaction
    from base_harness.tools.builtin.common.archive_sources import parameter_names, recorded_http

    raw = {"request": {"auth_context_id": "private-context"}}
    issued = public_transaction(raw, "run")["request"]
    sample = ContractSample(1, "run", "", "worker", "tx", "proxy", {"request": issued})
    assert _context(issued, sample) == issued["context_ref"]
    assert _context(raw["request"], sample) == "unknown"
    assert _context({"headers": [{"name": "Cookie", "value": "opaque"}]}, sample) == "unknown"
    assert parameter_names("/p?x=value&api_key=credential&x=other") == ("x",)
    assert (
        recorded_http(
            {"status": 302, "headers": [{"name": "Location", "value": "/next"}]}, "", None
        )[0].rule
        == "redirect"
    )


def test_dispositions_and_conflicting_replay():
    node = Node("r", 0, "unknown", "https://example.test", "form_action", "POST", "/send")
    event = Observation(node, 1, "non_applicable", "decision", authority="operator", reason="rule")
    with closing(sqlite3.connect(":memory:")) as db:
        projection = Projection(db)
        projection.record([event])
        with pytest.raises(ValueError, match="conflicting evidence"):
            projection.record([replace(event, reason="other")])
        with pytest.raises(ValueError, match="requires a reason and authority"):
            projection.record([replace(event, seq=2, authority="")])
        assert projection.summary()["counts"]["non_applicable"] == 1
        assert db.execute("SELECT state,observations FROM coverage").fetchall() == [("assessed", 1)]


def test_empty_archive_and_unpublished_source(tmp_path):
    from base_harness.archive_coverage_review import review_archive_coverage
    from base_harness.run_db import RunDB

    archive = RunDB(tmp_path / "run.sqlite3")
    archive.initialize("run")
    cfg = config(tmp_path, archive_coverage_report={"enabled": True})
    dest = tmp_path / "derived"
    with pytest.raises(RevisionReadError):
        review_archive_coverage(archive.path, dest, cfg)
    assert not dest.exists()
    archive.publish(
        "run",
        0,
        {"run_id": "run", "revision": 0},
        b'{"run_id":"run","status":"completed"}',
        b"",
        previous=None,
    )
    report = json.loads(review_archive_coverage(archive.path, dest, cfg))
    assert (report["evidence"], report["observations"], report["stop_reason"]) == (
        "no usable evidence",
        0,
        "unknown",
    )


def test_closed_archive_partitions_templates_and_later_response(tmp_path):
    from base_harness.archive_coverage_review import review_archive_coverage
    from base_harness.run_db import RunDB
    from base_harness.traffic.store import TrafficStore

    source = RunDB(tmp_path / "run.sqlite3")
    source.initialize("run")
    schema = json.dumps({"openapi": "3.0.0", "paths": {"/people/{name}": {"get": {}}}})
    rows = [
        ("a", "GET", "/schema", 200, schema),
        ("a", "GET", "/people/alice", 403, "{}"),
        ("a", "GET", "/people/bob", 200, "{}"),
        ("b", "GET", "/items/42?page=1", 200, "{}"),
        ("b", "GET", "/items/43?page=2", 200, "{}"),
        ("a", "GET", "/items/42", 403, "{}"),
        ("a", "POST", "/items/42", 200, "{}"),
    ]
    with TrafficStore(source.path) as traffic:
        for i, (context, method, path, status, body) in enumerate(rows):
            traffic.append(
                run_id="run",
                worker_run_id="w",
                source="tool",
                record={
                    "transaction_id": str(i),
                    "request": {
                        "method": method,
                        "auth_context_id": context,
                        "url": "https://EXAMPLE.test:443" + path,
                    },
                    "response": {
                        "status": status,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "body": {"text": body, "truncated": False, "state": "captured"},
                    },
                },
            )
    source.publish(
        "run",
        0,
        {"run_id": "run", "revision": 0},
        b'{"run_id":"run","status":"completed"}',
        b"",
        previous=None,
    )
    dest = tmp_path / "coverage"
    report = json.loads(
        review_archive_coverage(
            source.path, dest, config(tmp_path, archive_coverage_report={"enabled": True})
        )
    )
    assert report["states"] == {"visited": 4, "blocked": 1, "assessed": 0, "discovered": 0}
    assert report["counts"]["blocked"] == 2 and report["counts"]["unknown_context"] == 0
    with closing(sqlite3.connect(dest)) as db:
        assert db.execute(
            "SELECT path_template,method,state,observations FROM coverage ORDER BY "
            "path_template,method,state"
        ).fetchall() == [
            ("/items/{id}", "GET", "blocked", 1),
            ("/items/{id}", "GET", "visited", 2),
            ("/items/{id}", "POST", "visited", 1),
            ("/people/{id}", "GET", "visited", 3),
            ("/schema", "GET", "visited", 1),
        ]
    assert b"alice" not in dest.read_bytes()


def test_route_names_stay_and_credential_shaped_segments_are_refused():
    """Regression: '/api/auth/*' vanished as an unusable record; a JWT path segment was kept."""
    from base_harness.tools.builtin.common.archive_sources import safe_reference

    base = "https://example.test/"
    for kept in (
        "/api/auth/login",
        "/api/auth/challenge",
        "/api/users/password",
        "/api/token/refresh",
        "/api/session/e664180b-bf44-4d2d-a10d-ba91826f94a1",
        "/#/auth/login",
    ):
        assert safe_reference(kept, base) == "https://example.test" + kept
    for refused in (
        "/verify/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
        "/reset/AbCdEf0123456789XyZ",
        "/api/session/AbCdEf01",
        "/#/token/Zx81kQ",
        "/files/[masked]/x",
    ):
        assert safe_reference(refused, base) is None, refused


def test_opaque_identifiers_group_at_any_position():
    from base_harness.archive_coverage_review import _normalized_observations

    uuid = "e664180b-bf44-4d2d-a10d-ba91826f94a1"
    cases = [
        ("api_endpoint", f"/api/accounts/{uuid}", "/api/accounts/{id}"),
        ("page_route", f"/accounts/{uuid}/edit", "/accounts/{id}/edit"),
        ("page_route", f"/files/{'a' * 40}", "/files/{id}"),
        ("api_endpoint", "/api/accounts/42", "/api/accounts/42"),
        ("api_endpoint", "/api/users/42/orders/7", "/api/users/{id}/orders/{id}"),
        ("page_route", "/users/42", "/users/42"),
        ("page_route", "/v2/2000/7", "/v2/2000/7"),
    ]
    skipped = Counter()
    observations = [
        Observation(
            Node("run", 0, "anonymous", "https://example.test", kind, "GET", path),
            1,
            "discovered",
            "http",
        )
        for kind, path, _ in cases
    ]
    result = _normalized_observations(observations, set(), {}, skipped)
    assert [obs.node.path_template for obs in result] == [expected for *_, expected in cases]
    assert not skipped
