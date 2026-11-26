"""Offline acceptance of the reporter workflow through Harness.create_manager and HTTP.

No network: traffic is written straight into each run's durable TrafficStore by a scripted
engine, and the HTTP API is exercised over the loopback `LocalRunServer`.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import zipfile
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from threading import Barrier, Event, Lock, Thread
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.engine import RunManager
from base_harness.errors import EngineError, TrafficStoreBusy
from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter
from base_harness.run_db import NAME, RunDB
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineEvent,
    EngineRunResult,
    EngineStopReason,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RunLifecycleStatus,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
)

BEARER = "secret-token-XYZ"
COOKIE = "sessval-COOKIE-123"
HOST = "http://127.0.0.1:18080"


def _tx(tx_id: str, path: str, text: str) -> dict[str, Any]:
    return {
        "transaction_id": tx_id,
        "request": {
            "method": "GET",
            "url": f"{HOST}{path}",
            "headers": [
                {"name": "Authorization", "value": f"Bearer {BEARER}"},
                {"name": "Cookie", "value": f"session={COOKIE}"},
            ],
        },
        "response": {
            "status": 200,
            "reason": "OK",
            "headers": [{"name": "Set-Cookie", "value": f"session={COOKIE}; HttpOnly"}],
            "body": {"state": "captured", "text": text, "bytes": len(text), "truncated": False},
        },
    }


def _vuln(vid: str, worker: str, path: str, snapshot_ids: tuple[str, ...] = ()) -> Any:
    finding = Finding(
        check="security-headers",
        verdict=Verdict.FAIL,
        title=f"Finding {vid}",
        target=f"{HOST}{path}",
        rationale="missing headers",
    )
    return VulnerabilityRecord(
        vulnerability_id=vid,
        run_id="",
        intent_id="intent-x",
        worker_run_id=worker,
        finding=finding,
        status=VulnerabilityStatus.OPEN,
        snapshot_ids=snapshot_ids,
    )


class ScriptedEngine:
    """Deterministic engine: persists fixture traffic, returns fixed vulnerabilities."""

    def __init__(self, run_dir: Path) -> None:
        self._run_dir = run_dir

    def run(self, spec: ObjectiveSpec, *, run_id: str, **_kwargs: Any) -> EngineRunResult:
        with TrafficStore(self._run_dir / "run.sqlite3") as store:
            for tx_id, worker, path, text in (
                ("tx-a", "worker-a", "/a", "hello-a"),
                ("tx-b", "worker-b", "/b", "hello-b"),
                ("tx-o", "worker-o", "/o", "hello-o"),
            ):
                store.append(
                    run_id=run_id, intent_id="intent-x", worker_run_id=worker,
                    record=_tx(tx_id, path, text),
                )
            # foreign-run row stored in this DB must never be bindable
            from base_harness.traffic.store import TrafficSchemaError
            with pytest.raises(TrafficSchemaError):
                store.append(
                    run_id="other-run", intent_id="intent-x", worker_run_id="worker-a",
                    record=_tx("tx-foreign", "/a", "hello-foreign"),
                )
        original = EvidenceSnapshot(
            snapshot_id="snap-original-1", run_id=run_id, intent_id="intent-x",
            worker_run_id="worker-o", call_id="tx-o", transaction_id="tx-o",
            finding_check="security-headers", finding_target=f"{HOST}/o",
            masked_transaction={
                "transaction_id": "tx-o",
                "request": {"method": "GET", "url": f"{HOST}/o", "headers": []},
            },
        )
        vulns = tuple(
            _with_run(v, run_id)
            for v in (
                _vuln("v-a", "worker-a", "/a"),
                _vuln("v-b", "worker-b", "/b"),
                _vuln("v-none", "worker-none", "/none"),
                _vuln("v-o", "worker-o", "/o", snapshot_ids=("snap-original-1",)),
            )
        )
        return EngineRunResult(
            run_id=run_id,
            objective=spec,
            status=RunLifecycleStatus.COMPLETED,
            stop_reason=EngineStopReason.PLANNER_COMPLETED,
            state=ExplorationState(run_id=run_id),
            vulnerabilities=vulns,
            evidence_snapshots=(original,),
        )


def _with_run(v: Any, run_id: str) -> Any:
    return replace(v, run_id=run_id)


@pytest.fixture
def stack(tmp_path: Path):
    from base_harness.config import PolicyConfig

    harness = Harness(
        HarnessConfig(log_dir=tmp_path, policy=PolicyConfig(allowed_hosts=("127.0.0.1:18080",)))
    )
    manager = harness.create_manager(out_dir=tmp_path, max_concurrent_runs=2)
    manager._factory = lambda _spec, run_dir: ScriptedEngine(run_dir)  # type: ignore[assignment]
    manager.run(ObjectiveSpec("one"), run_id="run_one")
    manager.run(ObjectiveSpec("two"), run_id="run_two")
    with (
        LocalRunServer(manager, ServerConfig(host="127.0.0.1", port=0)) as server,
        httpx.Client(base_url=server.url, trust_env=False, timeout=15.0) as client,
    ):
        yield manager, client, tmp_path / "run_one"
    manager.shutdown()


def _outcomes(body: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {o["vulnerability_id"]: o for o in body["report_revision"]["vulnerability_outcomes"]}


def test_first_report_after_restoring_backup_binds_stored_evidence(stack, tmp_path):
    _, client, root = stack
    db = root / NAME
    original_report = RunDB(db).report("run_one", "json", 0)
    backup = tmp_path / "restored.sqlite3"
    RunDB(db).backup(backup)
    with closing(sqlite3.connect(backup)) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    backup.replace(db)

    response = client.post(
        "/runs/run_one/report",
        json={
            "auto_discover": False,
            "vulnerability_ids": ["v-a"],
            "bindings": {
                "v-a": [{"transaction_id": "tx-a", "field": "/response/status", "quote": "200"}]
            },
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert _outcomes(body)["v-a"]["search"]["storage"] == "available"
    (binding,) = body["report_revision"]["binding_outcomes"]
    assert binding["accepted"] and binding["transaction_id"] == "tx-a"
    archive = RunDB(db)
    assert archive.report("run_one", "json", 0) == original_report
    published = json.loads(archive.report("run_one", "json", 1))
    item = next(v for v in published["vulnerabilities"] if v["vulnerability_id"] == "v-a")
    (snapshot,) = [
        s for s in published["evidence_snapshots"] if s["snapshot_id"] in item["snapshot_ids"]
    ]
    assert (snapshot["transaction_id"], snapshot["field"], snapshot["quote"]) == (
        "tx-a",
        "/response/status",
        "200",
    )


def test_pinned_reader_rejects_intervening_committed_write(stack):
    manager, _, root = stack
    db = root / NAME
    archive = RunDB(db)
    prior = archive.report("run_one", "json", 0)
    with TrafficStore(db, read_only=True) as reader:
        with TrafficStore(db) as writer:
            writer.append(
                run_id="run_one",
                intent_id="intent-x",
                worker_run_id="worker-a",
                record=_tx("committed-later", "/a", "new row"),
            )
        with pytest.raises(TrafficStoreBusy) as caught:
            TrafficReporter(reader).verify_and_bind(
                manager.get_result("run_one"),
                out_dir=root,
                bindings_by_vulnerability={"v-a": [EvidenceBindingSpec("tx-a")]},
                auto_discover=False,
            )
        assert caught.value.reason.value == "snapshot_unavailable"
    assert [revision["revision"] for revision in archive.history("run_one")] == [0]
    assert archive.report("run_one", "json", 0) == prior
    with TrafficStore(db, read_only=True) as reader:
        assert reader.get(run_id="run_one", transaction_id="committed-later") is not None


def _all_run_text(run_dir: Path) -> str:
    parts = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_file():
            parts.append(path.read_bytes().decode("utf-8", errors="replace"))
    return "\n".join(parts)


def test_per_vulnerability_search_via_manager_and_http(stack) -> None:
    manager, client, _ = stack
    entries = manager.search_traffic("run_one", vulnerability_id="v-a")
    assert [e.transaction_id for e in entries] == ["tx-a"]
    entries_b = manager.search_traffic("run_one", vulnerability_id="v-b")
    assert [e.transaction_id for e in entries_b] == ["tx-b"]
    assert list(manager.search_traffic("run_one", vulnerability_id="v-none")) == []
    with pytest.raises(EngineError, match="unknown vulnerability_id"):
        manager.search_traffic("run_one", vulnerability_id="nope")
    with pytest.raises(ValueError):
        manager.search_traffic("run_one", vulnerability_id="v-a", worker_run_id="worker-b")

    resp = client.get("/runs/run_one/traffic", params={"vulnerability_id": "v-b"})
    assert resp.status_code == 200
    assert [e["transaction_id"] for e in resp.json()["entries"]] == ["tx-b"]
    assert client.get(
        "/runs/run_one/traffic", params={"vulnerability_id": "nope"}
    ).json()["error"]["code"] == "vulnerability_not_found"
    mixed = client.get(
        "/runs/run_one/traffic", params={"vulnerability_id": "v-a", "target": "/a"}
    )
    assert mixed.status_code == 400
    assert mixed.json()["error"]["code"] == "invalid_query_param"
    assert BEARER not in resp.text and COOKIE not in resp.text


def test_report_workflow_end_to_end_over_http(stack) -> None:
    manager, client, run_dir = stack
    original_before = manager.get_result("run_one").evidence_snapshots[0]
    resp = client.post(
        "/runs/run_one/report",
        json={
            "note": "wf",
            "bindings": {
                "v-a": [
                    {"transaction_id": "tx-a", "field": "/response/body/text",
                     "quote": "hello-a"},
                    {"transaction_id": "tx-a", "field": "/response/body/text",
                     "quote": "BAD-QUOTE"},
                    {"transaction_id": "tx-foreign"},
                ]
            },
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    out = _outcomes(body)
    assert out["v-a"]["status"] == "bound"
    assert out["v-b"]["status"] == "bound"
    assert out["v-none"]["status"] == "no_evidence"
    assert out["v-o"]["status"] == "already_bound"
    assert out["v-none"]["searched"] is True
    revision = body["report_revision"]
    assert revision["revision"] == 1
    rejected = [b for b in revision["binding_outcomes"] if not b["accepted"]]
    assert {(b["transaction_id"], b["reason_code"]) for b in rejected} == {
        ("tx-a", "QUOTE_MISMATCH"),
        ("tx-foreign", "CROSS_RUN_OR_MISSING_TRAFFIC"),
    }
    # no snapshot was added for the rejected bindings
    added_tx = {
        s.transaction_id
        for s in manager.get_result("run_one").evidence_snapshots
        if s.snapshot_id not in {original_before.snapshot_id}
    }
    assert "tx-foreign" not in added_tx

    # originals byte-equal & preserved
    result = manager.get_result("run_one")
    assert result.evidence_snapshots[0] == original_before
    assert "tx-foreign" not in {s.transaction_id for s in result.evidence_snapshots}

    # revisions via manager and HTTP
    history = manager.get_report_history("run_one")
    # revision 0 is the baseline the reporter persists before the first revision
    assert [r.revision for r in history.revisions] == [0, 1]
    assert {o.vulnerability_id for o in history.revisions[-1].vulnerability_outcomes} == {
        "v-a", "v-b", "v-none", "v-o",
    }
    http_rev = client.get("/runs/run_one/report/revisions")
    assert http_rev.status_code == 200
    revs = http_rev.json()["revisions"]
    assert [r["revision"] for r in revs] == [0, 1]
    assert not any("json_path" in r or "markdown_path" in r for r in revs)
    assert str(run_dir) not in http_rev.text and str(run_dir) not in resp.text

    # report markdown has per-vulnerability workflow details
    md = manager.read_public_report("run_one","markdown").decode()
    assert "증거 처리" in md
    assert "검증된 증거 없음" in md

    # event summary
    events = [e for e in manager.get_events("run_one").events if e.event == "report_updated"]
    assert len(events) == 1
    data = events[0].data
    assert data["revision"] == 1
    assert {o["vulnerability_id"] for o in data["vulnerability_outcomes"]} >= {"v-a", "v-none"}

    # repeated POST: already_bound, revision increments, no duplicate snapshots
    count_before = len(manager.get_result("run_one").evidence_snapshots)
    again = client.post("/runs/run_one/report", json={}).json()
    out2 = _outcomes(again)
    assert again["report_revision"]["revision"] == 2
    assert out2["v-a"]["status"] == "already_bound"
    assert out2["v-b"]["status"] == "already_bound"
    assert out2["v-none"]["status"] == "no_evidence"
    assert len(manager.get_result("run_one").evidence_snapshots) == count_before
    listed = client.get("/runs/run_one/report/revisions").json()["revisions"]
    assert [r["revision"] for r in listed] == [0, 1, 2]

    # secrets never leak anywhere
    blob = (
        resp.text + again.__repr__() + http_rev.text + _all_run_text(run_dir)
        + json.dumps([e.data for e in manager.get_events("run_one").events], default=str)
    )
    assert BEARER not in blob and COOKIE not in blob


def test_cross_run_transaction_from_second_run_rejected(stack) -> None:
    manager, client, _ = stack
    # run_two exists in the same manager with identical transaction ids in its own store;
    # run_one's reporter only sees run_one rows, so foreign-run / foreign-worker ids are rejected
    resp = client.post(
        "/runs/run_one/report",
        json={
            "vulnerability_ids": ["v-a"],
            "auto_discover": False,
            "bindings": {"v-a": [{"transaction_id": "tx-a", "note": "x"}]},
        },
    )
    assert resp.status_code == 200
    assert _outcomes(resp.json())["v-a"]["status"] == "bound"
    resp2 = client.post(
        "/runs/run_one/report",
        json={
            "vulnerability_ids": ["v-b"],
            "auto_discover": False,
            "bindings": {"v-b": [{"transaction_id": "tx-a"}, {"transaction_id": "tx-foreign"}]},
        },
    )
    body = resp2.json()
    out = _outcomes(body)
    assert out["v-b"]["status"] == "rejected"
    assert out["v-b"]["accepted_count"] == 0
    assert out["v-a"]["status"] == "skipped"
    assert out["v-b"]["added_snapshot_ids"] == []
    assert set(out["v-b"]["reason_codes"]) >= {"CROSS_RUN_OR_MISSING_TRAFFIC"}
    assert "tx-foreign" not in {
        s.transaction_id for s in manager.get_result("run_one").evidence_snapshots
    }
    assert [s.snapshot_id for s in manager.get_result("run_two").evidence_snapshots] == [
        "snap-original-1"
    ]


@pytest.mark.parametrize(
    "payload",
    [
        {"vulnerability_ids": []},
        {"vulnerability_ids": ["a", "a"]},
        {"vulnerability_ids": ["  "]},
        {"max_auto_candidates": 0},
        {"max_auto_candidates": 51},
        {"max_auto_candidates": True},
        {"bindings": {"v-a": [{"transaction_id": ""}]}},
        {"bindings": {"v-a": [{"transaction_id": "t", "bogus": 1}]}},
        {"bindings": {"v-a": [{"transaction_id": "t", "field": "no-slash"}]}},
        {"bindings": {"v-a": [{"transaction_id": "t", "quote": "x" * 2001}]}},
        {"bindings": {"v-a": [{"transaction_id": "t"}] * 21}},
        {"bindings_by_vulnerability": {}},
    ],
)
def test_report_payload_validation(stack, payload) -> None:
    _, client, _ = stack
    resp = client.post("/runs/run_one/report", json=payload)
    assert resp.status_code == 400, resp.text


def test_report_unknown_vulnerability_id_is_bad_request(stack) -> None:
    _, client, _ = stack
    initial = client.get("/runs/run_one/report/revisions").json()["revisions"]
    assert [r["revision"] for r in initial] == [0]
    resp = client.post("/runs/run_one/report", json={"vulnerability_ids": ["missing"]})
    assert resp.status_code == 400
    assert client.get("/runs/run_one/report/revisions").json()["revisions"] == initial


def test_max_auto_candidates_and_empty_history(stack) -> None:
    manager, client, _ = stack
    assert [m.revision for m in manager.get_report_history("run_one").revisions] == [0]
    assert manager.get_report_revision("run_one") is None
    body = client.post("/runs/run_one/report", json={"max_auto_candidates": 1}).json()
    assert body["report_revision"]["revision"] == 1


def test_concurrent_update_report_revisions_strictly_increase(stack) -> None:
    manager, _, run_dir = stack
    barrier = Barrier(2)
    errors: list[BaseException] = []

    def work() -> None:
        try:
            barrier.wait(5)
            manager.update_report("run_one")
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [Thread(target=work) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors
    history = manager.get_report_history("run_one")
    assert [r.revision for r in history.revisions] == [0, 1, 2]
    snapshots = manager.get_result("run_one").evidence_snapshots
    assert len({s.snapshot_id for s in snapshots}) == len(snapshots)
    assert len({(s.worker_run_id, s.transaction_id) for s in snapshots}) == len(snapshots)
    from base_harness.run_db import RunDB
    archive = RunDB(run_dir / "run.sqlite3")
    for revision in (1, 2):
        assert json.loads(archive.report("run_one", "json", revision))["revision"] == revision
        assert archive.report("run_one", "markdown", revision)


def _hold_until_both_complete(manager: Any, names: tuple[str, ...]) -> None:
    """Force the old race window: no operation returns until both have completed.

    The hook wraps the public manager methods from the outside (never inside the operation)
    and makes get_report_revision wait too, so a design that reads shared latest state after
    the operation returns would see the LATER call's revision in both responses.
    """
    done = Event()
    lock = Lock()
    count = [0]

    def wrap(original: Any) -> Any:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            out = original(*args, **kwargs)
            with lock:
                count[0] += 1
                if count[0] >= 2:
                    done.set()
            done.wait(5)
            return out

        return wrapper

    for name in names:
        if hasattr(manager, name):
            setattr(manager, name, wrap(getattr(manager, name)))
    latest = manager.get_report_revision

    def waiting_latest(run_id: str) -> Any:
        done.wait(5)
        return latest(run_id)

    manager.get_report_revision = waiting_latest


def _post_concurrently(client: Any, path: str, notes: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    barrier = Barrier(len(notes))
    bodies: dict[str, dict[str, Any]] = {}
    errors: list[BaseException] = []

    def work(note: str) -> None:
        try:
            barrier.wait(5)
            resp = client.post(path, json={"note": note})
            assert resp.status_code == 200, resp.text
            bodies[note] = resp.json()
        except BaseException as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [Thread(target=work, args=(n,)) for n in notes]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors, errors
    assert set(bodies) == set(notes)
    return bodies


def test_concurrent_report_posts_each_carry_their_own_revision(stack) -> None:
    manager, client, _ = stack
    _hold_until_both_complete(manager, ("update_report", "update_report_operation"))
    bodies = _post_concurrently(client, "/runs/run_one/report", ("note-A", "note-B"))

    history = client.get("/runs/run_one/report/revisions").json()["revisions"]
    by_note = {r["note"]: r["revision"] for r in history if r["note"].startswith("note-")}
    assert set(by_note) == {"note-A", "note-B"}
    revisions = []
    for note, body in bodies.items():
        assert body["report_revision_available"] is True
        assert body["report_revision"]["note"] == note
        assert body["report_revision"]["revision"] == by_note[note]
        revisions.append(body["report_revision"]["revision"])
    assert len(set(revisions)) == 2
    assert sorted(revisions) == list(range(min(revisions), min(revisions) + 2))
    assert min(revisions) >= 1

    events = client.get("/runs/run_one/events").json()["events"]
    event_revisions = [
        e["data"]["revision"] for e in events if e["event"] == "report_updated"
    ]
    assert event_revisions == sorted(revisions)


def test_concurrent_revalidate_posts_each_carry_their_own_revision(tmp_path: Path) -> None:
    def revalidate(result: EngineRunResult, run_dir: Path, **options: Any) -> Any:
        number = revalidate.count = getattr(revalidate, "count", 0) + 1  # type: ignore[attr-defined]
        revision = SimpleNamespace(
            result=result, revision=number, added_snapshots=(), issues=(),
            vulnerability_outcomes=(), binding_outcomes=(),
            history=SimpleNamespace(
                revisions=(SimpleNamespace(
                    revision=number, created_at="t", note=options.get("note", "")),)
            ),
        )
        return revision

    manager = RunManager(
        lambda *_: ScriptedEngine(tmp_path / "run_one"), out_dir=tmp_path,
        revalidate=revalidate,
    )
    manager.run(ObjectiveSpec("one"), run_id="run_one")
    _hold_until_both_complete(manager, ("revalidate_run", "revalidate_run_operation"))
    try:
        with (
            LocalRunServer(manager, ServerConfig(host="127.0.0.1", port=0)) as server,
            httpx.Client(base_url=server.url, trust_env=False, timeout=15.0) as client,
        ):
            bodies = _post_concurrently(client, "/runs/run_one/revalidate", ("r-A", "r-B"))
            numbers = {n: b["report_revision"]["revision"] for n, b in bodies.items()}
            assert sorted(numbers.values()) == [1, 2]
            for note, body in bodies.items():
                assert body["report_revision"]["note"] == note
            events = client.get("/runs/run_one/events").json()["events"]
            done = [e["data"]["revision"] for e in events if e["event"] == "revalidation_completed"]
            assert done == [1, 2]
    finally:
        manager.shutdown()


def test_manager_without_operation_methods_reports_revision_unavailable(stack) -> None:
    manager, client, _ = stack
    client.post("/runs/run_one/report", json={})  # leaves a latest revision behind
    with (
        LocalRunServer(_LegacyManager(manager), ServerConfig(host="127.0.0.1", port=0)) as srv,
        httpx.Client(base_url=srv.url, trust_env=False, timeout=15.0) as legacy,
    ):
        body = legacy.post("/runs/run_one/report", json={}).json()
    assert body["report_revision_available"] is False
    assert "report_revision" not in body


class _LegacyManager:
    """Exposes only the pre-operation API and a latest-revision getter that must stay unused."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def get_report_revision(self, run_id: str) -> Any:
        raise AssertionError("shared latest state must not be read")


def _delegate(name: str) -> Any:
    def method(self: _LegacyManager, *args: Any, **kwargs: Any) -> Any:
        return getattr(self._inner, name)(*args, **kwargs)

    return method


for _name in (
    "start_run", "list_runs", "get_snapshot", "cancel_run", "get_events", "get_state",
    "get_result", "get_artifacts", "search_traffic", "update_report", "revalidate_run",
    "export_run", "shutdown", "get_report_history",
):
    setattr(_LegacyManager, _name, _delegate(_name))


def test_public_outputs_preserve_evidence_and_omit_rejected_quotes(stack, monkeypatch):
    manager, client, first = stack
    secret = "test-credential-47"
    path = "/home/fixture/audit-note"
    note = f"Review complete token={secret} at {path}"
    omitted = "unique rejected candidate"
    evidence = "/etc/passwd"
    markers = {
        "objective": "objective-canary",
        "synthesis": "synthesis-canary",
        "event": "event-canary",
        "rationale": "rationale-canary",
    }
    original_run = ScriptedEngine.run

    def fixture_run(engine, spec, *, run_id, on_event, **kwargs):
        base = original_run(engine, spec, run_id=run_id, **kwargs)
        with TrafficStore(engine._run_dir / "run.sqlite3") as store:
            store.append(
                run_id=run_id,
                intent_id="intent-x",
                worker_run_id="worker-a",
                record=_tx("tx-path", evidence, evidence),
            )
        on_event(
            EngineEvent(
                seq=1,
                ts="fixture",
                run_id=run_id,
                event="fixture",
                data={"detail": "Bearer event-canary"},
            )
        )
        first_vuln = base.vulnerabilities[0]
        finding = replace(
            first_vuln.finding,
            rationale='Review complete {"password":"rationale-canary"}',
            target=HOST + evidence,
        )
        return replace(
            base,
            state=replace(base.state, final_synthesis=note + r" C:\Users\fixture\synthesis-canary"),
            vulnerabilities=(replace(first_vuln, finding=finding),),
        )

    monkeypatch.setattr(ScriptedEngine, "run", fixture_run)
    manager.run(
        ObjectiveSpec("Review https://site.test/?token=objective-canary"), run_id="audit_fixture"
    )
    run_dir = first.parent / "audit_fixture"
    url = "/runs/audit_fixture"

    def public(response):
        assert response.status_code == 200, response.text
        return response

    def assert_clean(data):
        for field, token in {
            **markers,
            "note": secret,
            "local path": path,
            "quote": omitted,
        }.items():
            assert token not in data, field

    result = public(client.get(url + "/result")).json()
    assert "Review complete" in result["final_synthesis"]
    assert_clean(json.dumps(result))
    bindings = [
        {"transaction_id": "tx-path", "field": "/response/body/text", "quote": quote}
        for quote in (evidence, omitted)
    ]
    report = public(
        client.post(url + "/report", json={"note": note, "bindings": {"v-a": bindings}})
    )
    assert_clean(report.text)
    accepted, rejected = report.json()["report_revision"]["binding_outcomes"]
    assert accepted["accepted"] and accepted["quote"] == evidence
    assert not rejected["accepted"] and rejected["quote"] == "" and rejected["quote_omitted"]
    for suffix in (
        "/events",
        "/report/revisions",
        "/exports/json",
        "/exports/markdown",
        "/exports/csv",
    ):
        response = public(client.get(url + suffix))
        assert_clean(response.text)
        if suffix.startswith("/exports"):
            assert evidence in response.text
        if suffix == "/exports/csv":
            (row,) = csv.DictReader(io.StringIO(response.text))
            assert row["target"] == HOST + evidence
            assert row["evidence_quotes"] == "/response/body/text: " + evidence
            assert "Review complete" in row["rationale"]
        if suffix == "/exports/markdown":
            lines = response.text.splitlines()
            assert f"- **대상:** `{HOST}{evidence}`" in lines
            assert any(
                "근거 필드 /response/body/text" in line and line.endswith(evidence)
                for line in lines
            )
            assert any("판단 근거" in line and "Review complete" in line for line in lines)
    zip_bytes = public(client.get(url + "/exports/evidence_zip")).content
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        for member in archive.namelist():
            assert_clean(archive.read(member).decode())
        snapshot = json.loads(
            archive.read(
                next(n for n in archive.namelist() if n.startswith("evidence/") and "0002_" in n)
            )
        )
        assert (
            snapshot["quote"]
            == evidence
            == snapshot["masked_transaction"]["response"]["body"]["text"]
        )
    for file in run_dir.rglob("*"):
        if file.suffix in {".json", ".md", ".jsonl", ".csv"}:
            assert_clean(file.read_text())
    # Simulate an existing report written by an older release. Downloads must read
    # that file (including its revision-only fields) without modifying its bytes.
    saved = run_dir / "run-report.json"
    from base_harness.run_db import NAME, RunDB
    archive = RunDB(run_dir / NAME)
    canonical = archive.report("audit_fixture","json")
    doc = json.loads(canonical)
    doc["legacy_marker"] = "old file"
    doc["issues"] = [note]
    doc["binding_outcomes"][1]["quote"] = omitted
    saved.write_text(json.dumps(doc))
    before = hashlib.sha256(saved.read_bytes()).digest()
    downloaded = public(client.get(url + "/exports/json"))
    assert downloaded.content == canonical
    assert_clean(downloaded.text)
    assert hashlib.sha256(saved.read_bytes()).digest() == before

    history = run_dir / "revisions/report.history.json"
    history.parent.mkdir(exist_ok=True)
    old_history = {"revisions":archive.history("audit_fixture")}
    old_history["revisions"][-1]["note"] = note
    old_history["revisions"][-1]["binding_outcomes"][1]["quote"] = omitted
    history.write_text(json.dumps(old_history))
    before = history.read_bytes()
    assert_clean(public(client.get(url + "/report/revisions")).text)
    assert history.read_bytes() == before
    public(client.post(url + "/report", json={"note": "next revision"}))
    assert_clean(json.dumps(archive.history("audit_fixture")))



def test_legacy_zip_download_checks_disk_members_and_preserves_source(stack, monkeypatch):
    manager, client, run_dir = stack
    url = "/runs/run_one"
    secret = "test-legacy-token"
    path = "/home/fixture/archived"
    note = f"token={secret} at {path}"
    current = client.get(url + "/exports/evidence_zip")
    assert current.status_code == 200
    zip_bytes = current.content
    # A custom exporter can return an existing archive. Recheck its actual
    # contents, including its comment and member metadata, at download time.
    from base_harness.types import ExportArtifact, ExportFormat

    legacy_zip = run_dir / "legacy.zip"
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as source, zipfile.ZipFile(legacy_zip, "w") as old:
        manifest = json.loads(source.read("manifest.json"))
        old.comment = note.encode()
        for member in manifest["members"]:
            name = member["arcname"]
            data = source.read(name)
            if name == "vulnerabilities.csv":
                data = data.replace(b"missing headers", note.encode())
            elif name.endswith(".json") and name.startswith("evidence/"):
                item = json.loads(data)
                item["note"] = note
                data = json.dumps(item).encode()
            member.update(size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            old.writestr(name, data)
        old.writestr("manifest.json", json.dumps(manifest))
    artifact = ExportArtifact(format=ExportFormat.EVIDENCE_ZIP, path=str(legacy_zip))
    monkeypatch.setattr(manager, "export_run", lambda run_id, fmt: artifact)
    before = legacy_zip.read_bytes()
    download = client.get(url + "/exports/evidence_zip")
    assert download.status_code == 200
    public_zip = download.content
    with zipfile.ZipFile(io.BytesIO(public_zip)) as z:
        assert z.comment == b""
        for m in json.loads(z.read("manifest.json"))["members"]:
            member_bytes = z.read(m["arcname"])
            assert secret not in member_bytes.decode() and path not in member_bytes.decode()
            assert m["sha256"] == hashlib.sha256(member_bytes).hexdigest()
    assert legacy_zip.read_bytes() == before


def _audit_rows(db, run_id, count, *, start=0, last_text="", target="/elsewhere", response=True):
    """Write bounded-search fixtures directly to the existing v1 schema."""
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(db)) as conn, conn:
        for i in range(start, start + count):
            tx = _tx(f"audit-{i}", target, last_text if i == start + count - 1 else "ordinary")
            # This fixture represents already stored traffic and contains no credentials.
            tx["request"]["headers"] = []
            if response:
                tx["response"]["headers"] = []
            else:
                tx.pop("response")
            conn.execute(
                "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
                "source,created_at,method,url,status_code,record_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    "intent-x",
                    "worker-none",
                    tx["transaction_id"],
                    "tool",
                    "fixture",
                    "GET",
                    HOST + target,
                    200 if response else None,
                    json.dumps(tx),
                ),
            )


def test_audit_search_boundaries_and_readonly_snapshot(stack):
    _, client, root = stack
    url = "/runs/run_one"
    db = root / "run.sqlite3"
    params = {"worker_run_id": "worker-none", "text_query": "last-match"}
    _audit_rows(db, "run_one", 2000)

    def report():
        r = client.post(url + "/report", json={"vulnerability_ids": ["v-none"]})
        assert r.status_code == 200, r.text
        outcome = _outcomes(r.json())["v-none"]
        from base_harness.run_db import RunDB
        persisted = json.loads(RunDB(db).report("run_one","json"))["vulnerability_outcomes"]
        assert (
            next(v["search"] for v in persisted if v["vulnerability_id"] == "v-none")
            == outcome["search"]
        )
        return outcome

    first = report()
    assert first["status"] == "no_evidence"
    assert first["search"]["scanned"] == 2000
    assert first["search"]["coverage"] == "complete" and not first["search_truncated"]
    _audit_rows(db, "run_one", 1, start=2000, target="/none")
    limited = report()
    assert limited["status"] == "no_evidence" and limited["search_truncated"]
    assert limited["search"]["coverage"] == "scan_limited"
    assert not limited["search"]["candidate_limited"]
    _audit_rows(db, "run_one", 2999, start=2001, last_text="last-match")
    page = client.get(url + "/traffic", params=params).json()
    assert page["matched_total"] == page["total"] == 1
    assert page["entries"][0]["transaction_id"] == "audit-4999"
    assert page["has_more"] is False and page["search"]["coverage"] == "complete"

    _audit_rows(db, "run_one", 1, start=5000, last_text="later-only")
    files_before = {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
    later = client.get(url + "/traffic", params={**params, "text_query": "later-only"}).json()
    assert later["matched_total"] is None and later["has_more"] is None and later["total"] == 0
    assert later["search"]["scanned"] == later["search"]["scan_limit"] == 5000
    assert later["search"]["coverage"] == "scan_limited"
    resumed = client.get(
        url + "/traffic", params={**params, "as_of_seq": page["search"]["as_of_seq"]}
    )
    assert resumed.json() == page
    assert files_before == {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}


def test_audit_sql_pages_and_report_candidate_metadata(stack):
    _, client, root = stack
    db = root / "run.sqlite3"
    url = "/runs/run_one"
    _audit_rows(db, "run_one", 35, target="/none")
    params = {"vulnerability_id": "v-none", "limit": 10, "status_code": 200}
    first = client.get(url + "/traffic", params=params).json()
    seq = first["search"]["as_of_seq"]
    assert first["search"]["scanned"] == 10
    assert first["matched_total"] == 35 and first["has_more"] and first["total"] == 10
    _audit_rows(db, "run_one", 5, start=35, target="/none")
    for offset, count, more in [(10, 10, True), (30, 5, False)]:
        page = client.get(
            url + "/traffic", params={**params, "offset": offset, "as_of_seq": seq}
        ).json()
        assert page["matched_total"] == 35 and page["total"] == page["returned_count"] == count
        assert (
            page["has_more"] is more and page["entries"][0]["transaction_id"] == f"audit-{offset}"
        )
    outcome = _outcomes(
        client.post(url + "/report", json={"vulnerability_ids": ["v-none"]}).json()
    )["v-none"]
    assert outcome["search_truncated"] and outcome["search"]["candidate_limited"]
    assert outcome["accepted_count"] == 5
    assert client.get(url + "/traffic", params={"as_of_seq": "-1"}).status_code == 400


def test_missing_empty_corrupt_and_response_only_audit_states(stack):
    manager, client, root = stack

    class OfflineEngine:
        def run(self, spec, *, run_id, **kwargs):
            v = _with_run(_vuln("item", "worker-none", "/none"), run_id)
            v = replace(v, finding=replace(v.finding, check="fixture-unsupported"))
            return EngineRunResult(
                run_id=run_id,
                objective=spec,
                status=RunLifecycleStatus.COMPLETED,
                stop_reason=EngineStopReason.PLANNER_COMPLETED,
                state=ExplorationState(run_id=run_id),
                vulnerabilities=(v,),
            )

    manager._factory = lambda *_: OfflineEngine()
    manager.run(ObjectiveSpec("offline audit"), run_id="audit_empty")
    url = "/runs/audit_empty"
    db = root.parent / "audit_empty" / "run.sqlite3"
    page = client.get(url + "/traffic").json()
    assert page["matched_total"] is None and page["has_more"] is False
    assert page["search"]["storage"] == "not_configured" and page["search"]["as_of_seq"] is None
    rejected = client.post(
        url + "/report", json={"bindings": {"item": [{"transaction_id": "absent"}]}}
    ).json()
    assert (
        rejected["report_revision"]["binding_outcomes"][0]["reason_code"] == "TRAFFIC_STORE_MISSING"
    )
    assert _outcomes(rejected)["item"]["search"]["storage"] == "not_configured"
    assert _outcomes(rejected)["item"]["search"]["coverage"] == "not_searched"
    assert client.post(url + "/revalidate").status_code == 200
    assert db.is_file()
    with TrafficStore(db):
        pass
    page = client.get(url + "/traffic").json()
    assert page["matched_total"] == 0 and page["search"]["storage"] == "available"
    assert page["search"]["as_of_seq"] == 0
    _audit_rows(db, "audit_empty", 3, response=False, target="/none")
    observed = _outcomes(client.post(url + "/report").json())["item"]
    assert observed["status"] == "no_evidence" and observed["search"]["no_response_count"] == 3
    assert observed["search"]["coverage"] == "complete"
    db.write_bytes(b"synthetic-corrupt-db")
    # SQLite's ordinary mode=ro can create a -shm on the source even on failure.
    db.with_name(db.name + "-wal").write_bytes(b"synthetic orphaned WAL")
    error = client.get(url + "/traffic")
    assert error.status_code == 500 and error.json()["error"]["code"] == "traffic_store_unreadable"
    before = {p.name: p.read_bytes() for p in db.parent.glob("run.sqlite3*")}
    latest = manager.get_report_revision("audit_empty")
    assert client.post(url + "/report", json={"strict": "bad"}).status_code == 400
    _assert_publication_store_unreadable(client.post(url + "/report"))
    assert manager.get_report_revision("audit_empty") == latest
    assert {p.name: p.read_bytes() for p in db.parent.glob("run.sqlite3*")} == before
    assert db.read_bytes() == b"synthetic-corrupt-db"


def test_audit_active_wal_reads_committed_rows_without_mutating_sources(stack):
    _, client, root = stack
    db = root / "run.sqlite3"
    with TrafficStore(db) as writer:
        writer.append(
            run_id="run_one",
            worker_run_id="worker-none",
            intent_id="intent-x",
            record=_tx("wal-committed", "/none", "visible before checkpoint"),
        )
        before = {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
        assert "run.sqlite3-wal" in before
        page = client.get("/runs/run_one/traffic", params={"transaction_id": "wal-committed"})
        assert page.status_code == 200
        assert page.json()["matched_total"] == 1
        assert "visible before checkpoint" in page.text and BEARER not in page.text
        assert before == {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}


def test_report_last_allowed_row_is_inspected(stack):
    _, client, root = stack
    db = root / "run.sqlite3"
    _audit_rows(db, "run_one", 1999)
    _audit_rows(db, "run_one", 1, start=1999, target="/none")
    response = client.post("/runs/run_one/report", json={"vulnerability_ids": ["v-none"]})
    outcome = _outcomes(response.json())["v-none"]
    assert outcome["status"] == "bound" and not outcome["search_truncated"]
    assert outcome["search"]["coverage"] == "complete" and outcome["search"]["scanned"] == 2000


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("csv", b"private_column\ncanary-custom-csv\n"),
        ("json", b'{"run_id":"run_one","schema_version":"custom","private":"canary-custom-json"}'),
        ("markdown", b"# private format\ncanary-custom-markdown"),
        ("evidence_zip", b"not a zip: canary-custom-archive"),
    ],
)
def test_custom_export_fails_closed(stack, monkeypatch, name, body):
    from base_harness.types import ExportArtifact, ExportFormat

    manager, client, root = stack
    target = root / "custom-export"
    target.write_bytes(body)
    artifact = ExportArtifact(format=ExportFormat(name), path=str(target))
    monkeypatch.setattr(manager, "export_run", lambda *_: artifact)
    response = client.get("/runs/run_one/exports/" + name)
    assert response.status_code == 500
    assert response.json() == {"error": {"code": "invalid_export", "message": "unreadable export"}}
    assert target.read_bytes() == body


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_custom_report_requires_exact_published_public_content(stack,monkeypatch,fmt):
    """A valid run ID and header alone do not confer publication authority."""
    from base_harness.types import ExportArtifact, ExportFormat
    manager, client, root = stack
    data = manager.read_public_report("run_one",fmt)
    target = root / "custom-report"
    target.write_bytes(data)
    artifact = ExportArtifact(format=ExportFormat(fmt),path=str(target))
    monkeypatch.setattr(manager,"export_run",lambda *_:artifact)
    url = "/runs/run_one/exports/" + fmt
    response = client.get(url)
    assert response.status_code == 200 and response.content == data
    foreign = (json.dumps({**json.loads(data),"note":"private-only"}).encode()
               if fmt == "json" else data+b"\nprivate-only")
    target.write_bytes(foreign)
    response = client.get(url)
    assert response.status_code == 500 and response.json()["error"]["code"] == "invalid_export"
    assert b"private-only" not in response.content


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_served_publication_rechecks_redaction(stack, fmt):
    manager, client, _ = stack
    archive = manager.archive("run_one")
    original = archive.report("run_one",fmt,0)
    url = "/runs/run_one/report/revisions/0/published/" + fmt
    assert client.get(url).content == original
    poisoned = (json.dumps({**json.loads(original),"api_key":"sensitive-marker"}).encode()
                if fmt == "json" else original + b"\nAuthorization: Bearer sensitive-marker\n")
    with sqlite3.connect(archive.path) as writer:
        writer.execute(f"UPDATE public_reports SET {fmt}=? WHERE revision=0",(poisoned,))
    response = client.get(url)
    assert response.status_code == 500 and response.json()["error"]["code"] == "invalid_export"
    assert b"sensitive-marker" not in response.content


def test_public_archive_member_bytes_match_clean_source(stack):
    manager, client, _ = stack
    from base_harness.types import ExportFormat

    source = manager.export_run("run_one", ExportFormat.EVIDENCE_ZIP)
    download = client.get("/runs/run_one/exports/evidence_zip")
    assert download.status_code == 200
    with (
        zipfile.ZipFile(source.path) as stored,
        zipfile.ZipFile(io.BytesIO(download.content)) as served,
    ):
        assert served.namelist() == stored.namelist()
        for name in stored.namelist():
            assert served.read(name) == stored.read(name), name


def test_export_rejects_symlinked_parent_inside_run(stack, monkeypatch):
    from base_harness.types import ExportArtifact, ExportFormat

    manager, client, root = stack
    actual = root / "actual"
    actual.mkdir()
    original = actual / "data.csv"
    original.write_text("private field")
    alias = root / "alias"
    alias.symlink_to(actual, target_is_directory=True)
    art = ExportArtifact(format=ExportFormat.CSV, path=str(alias / original.name))
    monkeypatch.setattr(manager, "export_run", lambda *_: art)
    response = client.get("/runs/run_one/exports/csv")
    assert response.status_code == 403 and response.json()["error"]["code"] == "unsafe_export_path"
    assert original.read_text() == "private field"


def test_audit_two_run_shared_database_scope(stack, monkeypatch):
    import sqlite3
    from contextlib import closing

    manager, client, root = stack
    db = root / "run.sqlite3"
    _audit_rows(db, "run_one", 5000, last_text="selected")
    _audit_rows(db, "run_two", 1, last_text="foreign-only")
    # A later same-run row in another worker places the foreign row inside the pin.
    with TrafficStore(db) as store:
        pin = store.append(
            run_id="run_one",
            worker_run_id="other",
            intent_id="i",
            record=_tx("pin", "/other", "ordinary"),
        ).seq
    _audit_rows(db, "run_two", 1, start=1, last_text="foreign-only")
    url = "/runs/run_one/traffic"
    params = {"worker_run_id": "worker-none"}
    page = client.get(url, params={**params, "limit": 1}).json()
    assert page["matched_total"] == 5000 and page["search"]["as_of_seq"] == pin
    text = client.get(url, params={**params, "text_query": "selected"}).json()
    assert text["matched_total"] == 1 and text["search"]["coverage"] == "complete"
    assert text["entries"][0]["transaction_id"] == "audit-4999"
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM traffic_entries WHERE run_id='run_two'"
        ).fetchone() == (2,)
    monkeypatch.setattr(manager, "search_traffic_page", None)
    unsupported = client.get(url, params={"as_of_seq": pin})
    assert (
        unsupported.status_code == 501 and unsupported.json()["error"]["code"] == "not_implemented"
    )


@pytest.mark.parametrize("sample", ["clean_persist", "unknown_contents"])
def test_audit_journal_presence_requests_owner_review(stack, sample):
    import sqlite3
    from contextlib import closing

    _, client, root = stack
    db = root / "run.sqlite3"
    journal = root / "run.sqlite3-journal"
    query = "/runs/run_one/traffic"
    normal = client.get(query).json()
    if sample == "clean_persist":
        with closing(sqlite3.connect(db)) as owner, owner:
            assert owner.execute("PRAGMA journal_mode=PERSIST").fetchone() == ("persist",)
            owner.execute("CREATE TABLE fixture (n INTEGER)")
            owner.execute("INSERT INTO fixture VALUES (1)")
        assert journal.stat().st_size > 0
    else:
        journal.write_bytes(b"incomplete synthetic journal")
    before = {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
    response = client.get(query)
    assert response.status_code == 503
    error = response.json()["error"]
    assert error["code"] == "traffic_store_busy"
    assert error["reason"] == "rollback_journal_present"
    assert error["next_action"] == "consult_store_owner"
    assert before == {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
    assert normal["matched_total"] > 0


def _assert_publication_store_unreadable(response):
    assert response.status_code == 500
    assert response.json() == {
        "error": {"code": "run_store_unreadable", "message": "run store is unreadable"}
    }


def test_report_store_code_is_limited_to_archive_reads(stack, monkeypatch):
    manager, client, root = stack
    report = "/runs/run_one/report"

    def unrelated_failure(*args, **kwargs):
        raise sqlite3.OperationalError(f"private SQL detail {root}")

    monkeypatch.setattr(manager, "_update_report", unrelated_failure)
    failed = client.post(report)
    assert failed.status_code == 500
    assert failed.json() == {
        "error": {"code": "internal_error", "message": "internal server error"}
    }

    monkeypatch.setattr(manager, "_update_report", None)
    (root / "run.sqlite3").write_bytes(b"")
    unavailable = client.post(report)
    assert unavailable.status_code == 501
    assert unavailable.json()["error"]["code"] == "not_implemented"


def test_report_store_permission_denied(stack):
    manager, client, root = stack
    db = root / "run.sqlite3"
    before = {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
    latest = manager.get_report_revision("run_one")
    mode = db.stat().st_mode
    try:
        db.chmod(0)
        try:
            db.read_bytes()
        except PermissionError:
            _assert_publication_store_unreadable(client.post("/runs/run_one/report"))
        else:
            pytest.skip("filesystem allows the test user to bypass mode 000")
    finally:
        db.chmod(mode)
    assert manager.get_report_revision("run_one") == latest
    assert {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")} == before


def test_audit_zero_bytes_and_rollback_journal(stack):
    manager, client, root = stack
    db = root / "run.sqlite3"
    journal = root / "run.sqlite3-journal"
    # Abruptly exit with dirty pages spilled in DELETE-journal mode.
    import subprocess
    import sys

    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import os, sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
assert conn.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
conn.execute("PRAGMA cache_size=2")
conn.execute("CREATE TABLE fixture(payload BLOB)")
conn.executemany("INSERT INTO fixture VALUES (zeroblob(4096))", [()] * 100)
conn.commit()
conn.execute("UPDATE fixture SET payload=randomblob(4096)")
os._exit(0)
""",
            str(db),
        ],
        check=True,
        timeout=5,
    )
    assert journal.read_bytes()[:8] == bytes.fromhex("d9d505f920a163d7")
    before = {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
    query = "/runs/run_one/traffic"
    report = "/runs/run_one/report"
    options = {
        "bindings": {"v-none": [{"transaction_id": "absent"}]},
        "vulnerability_ids": ["v-none"],
    }
    response = client.get(query)
    assert response.status_code == 503 and response.json()["error"]["code"] == "traffic_store_busy"
    assert response.json()["error"]["reason"] == "rollback_journal_present"
    assert response.json()["error"]["next_action"] == "consult_store_owner"
    # The report and traffic now share this hot journal. Publication must not recover it.
    latest = manager.get_report_revision("run_one")
    denied = client.post(report, json=options)
    assert denied.status_code == 503 and denied.json()["error"] == response.json()["error"]
    assert manager.get_report_revision("run_one") == latest
    assert before == {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
    # A separate SQLite client performs its normal rollback recovery.
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(db)) as recovery:
        assert recovery.execute("SELECT payload FROM fixture LIMIT 1").fetchone() == (bytes(4096),)
    assert not journal.exists()
    assert client.get(query).status_code == 200
    db.write_bytes(b"")
    response = client.get(query)
    assert (
        response.status_code == 500
        and response.json()["error"]["code"] == "traffic_store_unreadable"
    )
    _assert_publication_store_unreadable(client.post(report, json=options))
    assert manager.get_report_revision("run_one") == latest
    assert {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")} == {db.name: b""}


@pytest.mark.parametrize("journal_appears", [False, True])
def test_audit_checkpoint_during_immutable_read(stack, monkeypatch, journal_appears):
    _, client, root = stack
    original = TrafficStore.count

    def checkpoint(store, **scope):
        counted = original(store, **scope)
        _audit_rows(root / "run.sqlite3", "run_one", 1)
        if journal_appears:
            (root / "run.sqlite3-journal").write_bytes(b"synthetic unresolved journal")
        return counted

    monkeypatch.setattr(TrafficStore, "count", checkpoint)
    response = client.get("/runs/run_one/traffic")
    assert response.status_code == 503 and response.json()["error"]["code"] == "traffic_store_busy"
    observed = "rollback_journal_present" if journal_appears else "snapshot_unavailable"
    assert response.json()["error"]["reason"] == observed


def _audit_saturated_writer(db, ready, stop, progress):
    import sqlite3
    from contextlib import closing

    with closing(sqlite3.connect(db, isolation_level=None)) as conn:
        conn.execute("PRAGMA wal_autocheckpoint=0")
        while not stop.is_set():
            seq = progress.value + 1
            conn.execute(
                "INSERT INTO traffic_entries (run_id,intent_id,worker_run_id,transaction_id,"
                "source,created_at,method,url,status_code,record_json) "
                "VALUES ('run_one','fixture','writer',?,'fixture','now','GET','/fixture',200,'{}')",
                (f"writer-{seq}",),
            )
            progress.value = seq
            ready.set()


def test_audit_saturated_writer_and_private_copy_cleanup(stack, monkeypatch, tmp_path):
    import multiprocessing
    import tempfile
    import time

    _, client, root = stack
    private = tmp_path / "private"
    private.mkdir()
    context = multiprocessing.get_context("spawn")
    ready, stop = context.Event(), context.Event()
    progress = context.Value("i", 0)
    writer = context.Process(
        target=_audit_saturated_writer, args=(root / "run.sqlite3", ready, stop, progress)
    )
    query = "/runs/run_one/traffic"
    filters = {"worker_run_id": "writer", "limit": 1}
    copied_wal_bytes = []
    writer.start()
    try:
        assert ready.wait(5)
        # Keep multiprocessing's own temporary directories outside the audit-copy area.
        monkeypatch.setattr(tempfile, "tempdir", str(private))
        # The WAL has changed by the end of each main DB copy.
        copy = TrafficStore._copy_snapshot_file

        def overlapping_copy(source, target, size, deadline):
            copy(source, target, size, deadline)
            if source.name.endswith("-wal"):
                copied_wal_bytes.append(target.stat().st_size)
            elif not stop.is_set():
                start = progress.value
                while progress.value == start and time.monotonic() < deadline:
                    time.sleep(0.001)
                assert progress.value > start

        monkeypatch.setattr(TrafficStore, "_copy_snapshot_file", staticmethod(overlapping_copy))
        start = time.monotonic()
        response = client.get(query, params=filters)
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "traffic_store_busy"
        assert response.json()["error"]["reason"] == "snapshot_unavailable"
        assert response.json()["error"]["next_action"] == "retry_after_writes_settle"
        assert sum(copied_wal_bytes) == 0
        assert time.monotonic() - start < 2
        assert list(private.iterdir()) == []
    finally:
        stop.set()
        writer.join(5)
        if writer.is_alive():
            writer.terminate()
            writer.join(5)
    assert writer.exitcode == 0
    page = client.get(query, params=filters).json()
    assert page["matched_total"] == progress.value > 0
    assert page["entries"][0]["transaction_id"] == "writer-1"
    assert list(private.iterdir()) == []
    monkeypatch.setattr(TrafficStore, "_copy_snapshot_file", staticmethod(copy))
    with TrafficStore(root / "run.sqlite3") as idle_writer:
        idle_writer.append(
            run_id="run_one",
            worker_run_id="idle",
            intent_id="i",
            record=_tx("stable-wal", "/none", "fixture"),
        )
        assert (
            client.get("/runs/run_one/traffic", params={"transaction_id": "stable-wal"}).json()[
                "matched_total"
            ]
            == 1
        )
        assert list(private.iterdir()) == []


def test_audit_rechecks_source_after_private_wal_copy(stack, monkeypatch):
    _, client, root = stack
    db = root / "run.sqlite3"
    copy = TrafficStore._copy_snapshot_file
    with TrafficStore(db) as writer:
        committed = []

        def commit():
            tx = f"late-wal-{len(committed)}"
            writer.append(
                run_id="run_one",
                worker_run_id="late-writer",
                intent_id="i",
                record=_tx(tx, "/none", "audit fixture"),
            )
            committed.append(tx)

        commit()

        def change_after_copy(source, target, size, deadline):
            copy(source, target, size, deadline)
            if source.name.endswith("-wal"):
                commit()

        with monkeypatch.context() as patch:
            patch.setattr(TrafficStore, "_copy_snapshot_file", staticmethod(change_after_copy))
            body = client.post(
                "/runs/run_one/report", json={"vulnerability_ids": ["v-none"]}
            ).json()
        search = _outcomes(body)["v-none"]["search"]
        assert search["storage"] == "busy" and search["coverage"] == "not_searched"
        assert search["reason"] == "snapshot_unavailable"
        assert search["next_action"] == "retry_after_writes_settle"
        assert len(committed) > 1
        before = {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
        page = client.get("/runs/run_one/traffic", params={"worker_run_id": "late-writer"}).json()
        assert page["matched_total"] == len(committed)
        assert [row["transaction_id"] for row in page["entries"]] == committed
        assert before == {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}


def test_audit_explicit_binding_shares_automatic_snapshot(stack, monkeypatch):
    _, client, root = stack
    db = root / "run.sqlite3"
    original = TrafficStore.last_seq
    with TrafficStore(db) as writer:

        def append(tx_id):
            return writer.append(
                run_id="run_one",
                intent_id="intent-x",
                worker_run_id="worker-none",
                record=_tx(tx_id, "/none", "fixture"),
            ).seq

        before = append("pre-snapshot")

        def commit_after_pin(store, run_id):
            pin = original(store, run_id)
            assert append("after-pin") > pin
            return pin

        monkeypatch.setattr(TrafficStore, "last_seq", commit_after_pin)
        body = client.post(
            "/runs/run_one/report",
            json={
                "vulnerability_ids": ["v-none"],
                "bindings": {
                    "v-none": [{"transaction_id": "after-pin"}, {"transaction_id": "pre-snapshot"}]
                },
            },
        ).json()
        assert _outcomes(body)["v-none"]["search"]["as_of_seq"] == before
        decisions = {b["transaction_id"]: b for b in body["report_revision"]["binding_outcomes"]}
        assert decisions["after-pin"]["reason_code"] == "CROSS_RUN_OR_MISSING_TRAFFIC"
        assert not decisions["after-pin"]["accepted"]
        assert decisions["pre-snapshot"]["accepted"]


def test_audit_expired_private_copy_budget(stack, monkeypatch, tmp_path):
    import tempfile

    from base_harness import sqlite_snapshot

    _, client, root = stack
    with TrafficStore(root / "run.sqlite3") as writer:
        writer.append(
            run_id="run_one",
            worker_run_id="idle",
            intent_id="i",
            record=_tx("deadline-row", "/none", "stored"),
        )
        source = {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")}
        private = tmp_path / "budget"
        private.mkdir()
        monkeypatch.setattr(tempfile, "tempdir", str(private))
        # First read sets the deadline; the next chunk begins after it expired.
        ticks = iter([0.0, 2.0])

        def no_backoff(_):
            pytest.fail("slept beyond the copy deadline")

        clock = SimpleNamespace(monotonic=lambda: next(ticks, 2.0), sleep=no_backoff)
        monkeypatch.setattr(sqlite_snapshot, "time", clock)
        response = client.get("/runs/run_one/traffic")
        assert (
            response.status_code == 503 and response.json()["error"]["code"] == "traffic_store_busy"
        )
        assert {p.name: p.read_bytes() for p in root.glob("run.sqlite3*")} == source
        assert list(private.iterdir()) == []
