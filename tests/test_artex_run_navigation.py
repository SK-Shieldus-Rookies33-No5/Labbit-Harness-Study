"""Public SQLite and loopback HTTP fixtures for Artex run navigation."""

import json
from hashlib import sha256

import httpx
import pytest
from test_read_runs import (
    GATEWAY_READY,
    UI_BUILT,
    artex_service,
    read_service,
    request,
    snapshot,
    synthetic_upstream,
    web_service,
)

from base_harness.run_db import NAME, RunDB
from base_harness.server.api import _serialize_snapshot
from base_harness.settlement import Criteria, Rule, SettlementStore
from base_harness.types import ObjectiveSpec, RunLifecycleStatus, RunSnapshot

PUBLISHED = {
    "007": ("마운트된 확인 작업", "completed", "planner_completed", "incomplete"),
    "1e3": ("직접 여는 확인 작업", "completed", "verified_goal_achieved", "achieved"),
    "failed-2": ("실패한 실행 표본", "failed", "worker_failed", "failed"),
    "cancelled-2": ("취소한 실행 표본", "cancelled", "cancelled", "cancelled"),
}


def publish_archives(directory):
    root = directory / "read"
    root.mkdir()
    mount = directory / "mounted.db"
    original = directory / "author"
    for run_id, (target, status, reason, outcome) in PUBLISHED.items():
        author = original / run_id
        author.mkdir(parents=True)
        writer = RunDB(author / NAME)
        writer.initialize(run_id)
        ledger = SettlementStore(writer.path)
        ledger.start(run_id, Criteria((Rule("checks", "csv", columns=("value",)),)))
        if outcome == "achieved":
            verified = b"value\nconfirmed\n"
            ledger.receive(
                run_id,
                "checks",
                origin=run_id,
                attempt="check",
                sha256=sha256(verified).hexdigest(),
                completed=True,
                data=verified,
            )
        decision = ledger.settle(run_id, status, reason)
        assert decision["objective_outcome"] == outcome
        # The expected UI values come from this publication input.
        report = {
            "schema_version": "base-harness-export-1",
            "run_id": run_id,
            "objective": {"objective": target},
            "status": status,
            "stop_reason": reason,
            "objective_outcome": outcome,
            "state": {"run_id": run_id},
            "settlement": decision,
            "vulnerabilities": [],
            "evidence_snapshots": [],
        }
        writer.publish(
            run_id,
            0,
            {"run_id": run_id, "revision": 0},
            json.dumps(report, ensure_ascii=False).encode(),
            f"# 반복 탐색 보고서\n\n- **실행 ID:** `{run_id}`\n".encode(),
            previous=None,
        )
        dest = mount if run_id == "007" else root / run_id / NAME
        dest.parent.mkdir(exist_ok=True)
        writer.backup(dest)
    original.rename(directory / "closed-publisher")
    return root, mount


def fixed_snapshots():
    def serialized(run_id, status=RunLifecycleStatus.RUNNING, **overrides):
        return {
            **_serialize_snapshot(
                RunSnapshot(
                    run_id=run_id,
                    objective=ObjectiveSpec(f"{run_id} 조회 표본"),
                    status=status,
                )
            ),
            **overrides,
        }

    completed = RunLifecycleStatus.COMPLETED
    return {
        "queued-case": serialized("queued-case", RunLifecycleStatus.QUEUED),
        "running-case": serialized("running-case", objective_outcome="achieved"),
        "cancelling-case": serialized("cancelling-case", RunLifecycleStatus.CANCEL_REQUESTED),
        "future-case": serialized("future-case")
        | {
            "status": "future_state",
            "is_terminal": True,
            "objective_outcome": "achieved",
        },
        "conflicting-case": serialized(
            "conflicting-case",
            completed,
            is_terminal=False,
            objective_outcome="achieved",
        ),
        "missing-outcome": serialized("missing-outcome", completed),
        "future-outcome": serialized("future-outcome", completed, objective_outcome="future_value"),
        "conflicting-outcome": serialized(
            "conflicting-outcome", RunLifecycleStatus.FAILED, objective_outcome="achieved"
        ),
        "bad-json": b"{",
        "numeric-id": serialized("numeric-id") | {"run_id": 7},
        "wrong-id": serialized("another-run", completed, objective_outcome="achieved"),
    }


INVALID_DETAIL_QUERIES = (
    "",
    "?",
    "?id=",
    "?id=007&id=1e3",
    "?id=%30%30%37",
    "?id=0+7",
    "?id=x..y",
    "?id=007&_rsc=1",
    "?other=007",
    "?id=" + "a" * 65,
)


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_read_gateway_serves_no_pages():
    # The detail page is artex-web's /function/archive/detail/; the gateway is API only.
    with synthetic_upstream() as (upstream, calls), web_service(upstream) as (web, _):
        for url in ("/runs/detail?id=007", "/runs/detail", "/", "/index.html"):
            assert request(web, "GET", url)[0] == 404
        assert request(web, "POST", "/runs/detail?id=007")[0] == 405
        assert request(web, "GET", "/runs/detail?id=007", hosts=["invalid.example"])[0] == 403
        assert calls == []


@pytest.mark.skipif(not UI_BUILT, reason="build artex-web first")
def test_artex_archive_pages_and_legacy_viewer_redirects():
    with (
        synthetic_upstream() as (upstream, calls),
        artex_service(upstream) as web,
        httpx.Client(base_url=web, trust_env=False) as client,
    ):
        page = client.get("/function/archive/detail/?id=007")
        assert page.status_code == 200 and "실행 상세" in page.text
        assert "하네스 실행 조회" in client.get("/function/archive/").text
        for legacy, location in (
            ("/harness-viewer", "/function/archive/"),
            ("/harness-viewer/", "/function/archive/"),
            ("/harness-viewer/runs/detail?id=007", "/function/archive/detail/?id=007"),
        ):
            response = client.get(legacy)
            assert (response.status_code, response.headers["location"]) == (308, location)
        for query in INVALID_DETAIL_QUERIES:
            assert request(web, "GET", "/harness-viewer/runs/detail" + query)[0] == 404
        assert request(web, "GET", "/harness-viewer/index.html")[0] == 404
        assert request(web, "POST", "/harness-viewer/")[0] == 405
        assert calls == []


@pytest.mark.skipif(not GATEWAY_READY, reason="node is required for the read gateway")
def test_snapshot_contract_through_next_with_published_archives(tmp_path):
    root, mount = publish_archives(tmp_path)
    original = snapshot(tmp_path)
    with (
        read_service(root, "--mount", str(mount)) as (api, _),
        web_service(api) as (web, _),
        httpx.Client(base_url=web, trust_env=False) as client,
    ):
        assert request(api, "GET", "/runs/detail?id=007")[0] == 400
        assert [run["run_id"] for run in client.get("/api/runs").json()["runs"]] == ["007"]
        for run_id, expected in PUBLISHED.items():
            doc = client.get(f"/api/runs/{run_id}").json()
            assert doc["run_id"] == run_id
            assert (
                doc["objective"]["objective"],
                doc["status"],
                doc["stop_reason"],
                doc["objective_outcome"],
            ) == expected
        assert client.get("/api/runs/missing-case").status_code == 404
    assert snapshot(tmp_path) == original
