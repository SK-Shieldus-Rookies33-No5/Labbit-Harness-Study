"""Standalone Artex snapshots from detached public approval archives."""

import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace

import httpx
import pytest
from test_approval_candidate import _fixture, _raw, _rewrite, _sha
from test_approval_publication_roundtrip import _build_public_copies
from test_read_runs import read_service, snapshot

from base_harness.run_db import NAME, RunDB


@pytest.mark.parametrize("mounted", [True, False], ids=["mount", "lookup"])
def test_snapshot_uses_current_publication_without_legacy_state(tmp_path, mounted):
    copies, initial, correction, _ = _build_public_copies(tmp_path)
    root = tmp_path / "read"
    root.mkdir()
    run_id = initial.run
    if mounted:
        path = copies[1]
        args = ("--mount", str(path))
    else:
        run_dir = root / run_id
        run_dir.mkdir()
        path = run_dir / NAME
        shutil.copyfile(copies[0], path)
        args = ()

    before = snapshot(tmp_path)
    with (
        read_service(root, *args) as (url, _),
        httpx.Client(base_url=url, trust_env=False) as client,
    ):
        detail = f"/runs/{run_id}"
        response = client.get(detail)
        assert response.status_code == 200, response.text
        current = response.json()
        assert current["run_id"] == run_id
        assert current["is_terminal"] is True
        assert current["objective"]["objective"] == "local fixture"
        assert current["status"] == "completed"
        assert current["stop_reason"] == "planner_completed"
        assert current["objective_outcome"] == "incomplete"
        assert current["settlement"]["id"] == correction.decision_id

        listed = [current] if mounted else []
        for listing in ("/runs", "/runs?status=completed"):
            response = client.get(listing)
            assert response.status_code == 200, response.text
            assert response.json() == {"runs": listed, "total": len(listed)}
        assert client.get("/runs?status=failed").json() == {"runs": [], "total": 0}

        response = client.get(detail + "/state")
        assert response.status_code == 200, response.text
        assert response.json() == {"run_id": run_id, "nodes": [], "edges": [], "summaries": []}
    archive = RunDB(path, standalone=True)
    for candidate in (initial, correction):
        assert archive.report(run_id, "json", candidate.revision) == candidate.json_blob
        assert archive.report(run_id, "markdown", candidate.revision) == candidate.markdown_blob
    assert snapshot(tmp_path) == before


def test_snapshot_accepts_registered_objective_without_display_text(tmp_path):
    initial = _fixture()
    document = json.loads(initial.json_blob)
    del document["objective"]["goal"]
    criteria = _raw(document["objective"])
    criteria_hash = _sha(criteria)
    prior = json.loads(initial.decision_body)
    decision_id = _sha(
        _raw(
            [
                prior["version"],
                "initial",
                initial.run,
                criteria_hash,
                initial.cutoff,
                prior["status"],
                prior["stop_reason"],
                prior["deadline_phase"],
            ]
        )
    )
    decision = document["settlement"]
    decision.update(id=decision_id, criteria_hash=criteria_hash)
    candidate = _rewrite(
        initial,
        document=document,
        decision_id=decision_id,
        decision_body=_raw(decision),
        criteria=criteria,
        criteria_hash=criteria_hash,
        markdown=initial.markdown_blob.replace(initial.decision_id.encode(), decision_id.encode()),
    )
    metadata = json.loads(candidate.metadata)
    metadata["decision_id"] = decision_id
    copies, _, _, _ = _build_public_copies(tmp_path, replace(candidate, metadata=_raw(metadata)))
    root = tmp_path / "read"
    root.mkdir()
    before = snapshot(tmp_path)
    with (
        read_service(root, "--mount", str(copies[0])) as (url, _),
        httpx.Client(base_url=url, trust_env=False) as client,
    ):
        response = client.get(f"/runs/{initial.run}")
        assert response.status_code == 200, response.text
        assert response.json()["objective"]["objective"] == "공개 목표 없음"
        assert response.json()["objective_outcome"] == "incomplete"
    assert snapshot(tmp_path) == before


def test_snapshot_rejects_inconsistent_approval_head(tmp_path):
    copies, initial, _, _ = _build_public_copies(tmp_path)
    run_id = initial.run
    root = tmp_path / "read"
    run_dir = root / run_id
    run_dir.mkdir(parents=True)
    path = run_dir / NAME
    shutil.copyfile(copies[1], path)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE runs SET current=? WHERE run=?", (initial.decision_id, run_id))

    before = snapshot(tmp_path)
    with (
        read_service(root) as (url, _),
        httpx.Client(base_url=url, trust_env=False) as client,
    ):
        response = client.get(f"/runs/{run_id}")
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "revision_unreadable"
    assert snapshot(tmp_path) == before
