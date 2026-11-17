"""Offline acceptance of the reporter workflow through Harness.create_manager and HTTP.

No network: traffic is written straight into each run's durable TrafficStore by a scripted
engine, and the HTTP API is exercised over the loopback `LocalRunServer`.
"""

from __future__ import annotations

import json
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
from base_harness.errors import EngineError
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.traffic import TrafficStore
from base_harness.types import (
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
        with TrafficStore(self._run_dir / "traffic.sqlite3") as store:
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
    md = (run_dir / "run.report.md").read_text()
    assert "Evidence Workflow" in md
    assert "No verified evidence found" in md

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
    resp = client.post("/runs/run_one/report", json={"vulnerability_ids": ["missing"]})
    assert resp.status_code == 400
    assert client.get("/runs/run_one/report/revisions").json()["revisions"] == []


def test_max_auto_candidates_and_empty_history(stack) -> None:
    manager, client, _ = stack
    assert manager.get_report_history("run_one").revisions == ()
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
    assert (run_dir / "revisions").is_dir()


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
