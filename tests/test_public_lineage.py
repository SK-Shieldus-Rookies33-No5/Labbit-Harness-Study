"""Public intent lineage: derived followed_by edges and intent_scheduled prior_intent_refs.

Contract owner: `base_harness.public_lineage`, used by `ui_jobs._project_public_state` /
`UiJobService.get_events` (jobs UI) and `server/readonly.py` `_handle_get_state` /
`_event_payload` (archive viewer). What a user would observe if it broke:

* the intent graph shows no lineage between a parent intent and the follow-up it caused;
* a discovery node, its ID or any private field (labels, commands) appears in a public read;
* a self-loop or an edge to an unknown/invalid intent appears in the graph;
* an `intent_scheduled` event loses its validated prior refs, or carries raw/invalid ones.

Expected values come from the engine's own edge shapes (`engine/run_state.py`: `recorded` and
`followed_by`) written into a real archive with `RunDB` and read back over HTTP.
"""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from test_artex_activity import publish_activity
from test_read_runs import read_service, request

from base_harness.public_lineage import (
    MAX_PRIOR_INTENT_REFS,
    project_public_edges,
    project_state_rows,
    public_event_data,
)
from base_harness.run_db import NAME, RunDB
from base_harness.server.api import _HttpApiError
from base_harness.server.readonly import _ReadOnlyRunHandler
from base_harness.types import (
    EngineEvent,
    ExplorationEdge,
    ExplorationNode,
    ExplorationState,
)
from base_harness.ui_jobs import UiJobApiError, _project_public_state
from tests.test_ui_cli_runs import _service

RUN = "lineage-run"
PRIVATE = "PRIVATE-lineage-marker"
OBJ = f"objective:{RUN}"


def _nodes() -> list[dict[str, str]]:
    return [
        {"node_id": OBJ, "kind": "objective", "label": PRIVATE},
        {"node_id": "intent:parent", "kind": "intent", "label": PRIVATE},
        {"node_id": "intent:child", "kind": "intent", "label": PRIVATE},
        {"node_id": "intent:grandchild", "kind": "intent", "label": PRIVATE},
        {"node_id": "intent:direct", "kind": "intent", "label": PRIVATE},
        {"node_id": "intent:bad id!", "kind": "intent", "label": PRIVATE},
        {"node_id": "discovery:disc-secret-1", "kind": "discovery", "label": PRIVATE},
        {"node_id": "discovery:disc-secret-2", "kind": "discovery", "label": PRIVATE},
        {"node_id": "asset:url:x", "kind": "asset", "label": PRIVATE},
    ]


def _edges() -> list[dict[str, str]]:
    raw = [
        (OBJ, "intent:parent", "scheduled"),
        (OBJ, "intent:child", "scheduled"),
        (OBJ, "intent:grandchild", "scheduled"),
        (OBJ, "intent:direct", "scheduled"),
        # (b) two hops: parent recorded disc-1, child was scheduled from it
        ("intent:parent", "discovery:disc-secret-1", "recorded"),
        ("discovery:disc-secret-1", "intent:child", "followed_by"),
        # a chain: child recorded disc-2, which led to grandchild AND (self) child again
        ("intent:child", "discovery:disc-secret-2", "recorded"),
        ("discovery:disc-secret-2", "intent:grandchild", "followed_by"),
        ("discovery:disc-secret-2", "intent:child", "followed_by"),  # self-loop via 2 hops
        # (a) direct link, duplicated and with a self-loop
        ("intent:parent", "intent:direct", "followed_by"),
        ("intent:parent", "intent:direct", "followed_by"),
        ("intent:direct", "intent:direct", "followed_by"),
        # invalid / unknown endpoints are dropped
        ("intent:parent", "intent:bad id!", "followed_by"),
        ("intent:parent", "intent:unknown", "followed_by"),
        ("discovery:never-recorded", "intent:grandchild", "followed_by"),
        ("asset:url:x", "intent:child", "followed_by"),
        ("intent:parent", "asset:url:x", "targeted"),
    ]
    return [{"source_id": s, "target_id": t, "relation": r} for s, t, r in raw]


EXPECTED_EDGES = [
    {"source_id": OBJ, "target_id": "intent:parent", "relation": "scheduled"},
    {"source_id": OBJ, "target_id": "intent:child", "relation": "scheduled"},
    {"source_id": OBJ, "target_id": "intent:grandchild", "relation": "scheduled"},
    {"source_id": OBJ, "target_id": "intent:direct", "relation": "scheduled"},
    {"source_id": "intent:parent", "target_id": "intent:child", "relation": "followed_by"},
    {"source_id": "intent:child", "target_id": "intent:grandchild", "relation": "followed_by"},
    {"source_id": "intent:parent", "target_id": "intent:direct", "relation": "followed_by"},
]
EXPECTED_NODES = [
    {"node_id": OBJ, "kind": "objective"},
    {"node_id": "intent:parent", "kind": "intent"},
    {"node_id": "intent:child", "kind": "intent"},
    {"node_id": "intent:grandchild", "kind": "intent"},
    {"node_id": "intent:direct", "kind": "intent"},
]


def _state() -> ExplorationState:
    return ExplorationState(
        run_id=RUN,
        nodes=tuple(
            ExplorationNode(n["node_id"], n["kind"], n["label"]) for n in _nodes()
        ),
        edges=tuple(
            ExplorationEdge(e["source_id"], e["target_id"], e["relation"]) for e in _edges()
        ),
    )


def _assert_public_graph(graph: dict) -> None:
    text = json.dumps(graph)
    assert PRIVATE not in text and "discovery" not in text and "asset" not in text
    assert graph["nodes"] == EXPECTED_NODES
    assert graph["edges"] == EXPECTED_EDGES


def test_ui_state_projection_derives_intent_lineage() -> None:
    graph = _project_public_state(_state(), RUN)
    _assert_public_graph(graph)


def test_state_rows_keep_node_order_and_bound_rounds() -> None:
    state = _state()
    cap = 9_007_199_254_740_991
    summaries = tuple(
        SimpleNamespace(intent_id="parent", worker_run_id="!", round_index=index, stop_reason="ok")
        for index in (True, -1, cap, cap + 1)
    )
    state = replace(state, nodes=(*state.nodes, state.nodes[1]), summaries=summaries)
    nodes, edges, rows = project_state_rows(
        state, public_id=lambda s: s if s.isalpha() else "", stop_reason=str.upper
    )
    assert nodes == EXPECTED_NODES
    assert edges == EXPECTED_EDGES
    assert rows == [
        {"intent_id": "parent", "worker_run_id": "", "round_index": index, "stop_reason": "OK"}
        for index in (0, 0, cap, 0)
    ]
    assert all(type(row["round_index"]) is int for row in rows)


def test_state_callers_keep_stop_reason_and_identity_policies() -> None:
    summary = SimpleNamespace(
        intent_id="parent", worker_run_id="w", round_index=1,
        stop_reason=SimpleNamespace(value="unknown"),
    )
    state = replace(_state(), summaries=(summary,))
    handler = Mock()
    handler.server.manager.get_state.return_value = state
    _ReadOnlyRunHandler._handle_get_state(handler, RUN, {})
    ui = _project_public_state(state, RUN)
    assert ui["summaries"][0]["stop_reason"] == ""
    ui["summaries"][0]["stop_reason"] = "unknown"
    handler._send_json.assert_called_once_with(200, ui)

    with pytest.raises(UiJobApiError, match="^run state identity mismatch$") as error:
        _project_public_state(state, "other")
    assert (error.value.status, error.value.code) == (422, "state_identity_mismatch")
    with pytest.raises(_HttpApiError, match="^archive state identity mismatch$") as archive:
        _ReadOnlyRunHandler._handle_get_state(handler, "other", {})
    assert (archive.value.status, archive.value.code) == (500, "internal_error")
    handler._send_json.assert_called_once()


def test_scheduled_only_state_is_unchanged() -> None:
    # Paired case: without lineage edges the projection is exactly the scheduled edges.
    edges = [ExplorationEdge(OBJ, "intent:parent", "scheduled")]
    nodes = {OBJ: {"node_id": OBJ, "kind": "objective"},
             "intent:parent": {"node_id": "intent:parent", "kind": "intent"}}
    assert project_public_edges(edges, nodes, OBJ) == [
        {"source_id": OBJ, "target_id": "intent:parent", "relation": "scheduled"}
    ]
    # A lineage edge whose endpoints are not public nodes yields nothing.
    assert project_public_edges(
        [ExplorationEdge("intent:parent", "intent:child", "followed_by")], nodes, OBJ
    ) == []


def _scheduled_event(seq: int, intent: str, data: dict) -> dict:
    return {
        "seq": seq,
        "ts": f"2026-12-09T00:00:{seq:02}Z",
        "run_id": RUN,
        "event": "intent_scheduled",
        "round_index": 2,
        "intent_id": intent,
        "worker_run_id": "",
        "data": data,
    }


_REFS_IN = ["parent", "parent", "bad id!", "", 7, None, {"x": 1}, "child", f"{'a' * 65}"]
_REFS_OUT = ["parent", "child"]


def _events() -> list[dict]:
    return [
        _scheduled_event(1, "parent", {"intent": PRIVATE, "tools": [PRIVATE]}),
        _scheduled_event(2, "child", {"prior_intent_refs": _REFS_IN, "intent": PRIVATE}),
        _scheduled_event(3, "grandchild", {"prior_intent_refs": "parent"}),  # not a list
        _scheduled_event(4, "direct", {"prior_intent_refs": ["bad id!", ""]}),  # nothing valid
        {**_scheduled_event(5, "direct", {"prior_intent_refs": ["parent"]}),
         "event": "worker_event"},  # refs only travel on intent_scheduled
    ]


def _assert_public_events(events: list[dict]) -> None:
    text = json.dumps(events)
    assert PRIVATE not in text and "bad id!" not in text
    assert [e["seq"] for e in events] == [1, 2, 3, 4, 5]
    assert [e.get("data") for e in events] == [
        None, {"prior_intent_refs": _REFS_OUT}, None, None, None,
    ]
    assert all(set(e["data"]) == {"prior_intent_refs"} for e in events if "data" in e)


def _archive(tmp_path):
    root, source = tmp_path / "reader", tmp_path / "writer"
    root.mkdir()
    source.mkdir()
    archive = RunDB(source / "lineage.db")
    archive.initialize(RUN)
    archive.append_events(_events())
    state = {"run_id": RUN, "nodes": _nodes(), "edges": _edges(), "summaries": []}
    publish_activity(archive, RUN, state)
    (root / RUN).mkdir()
    archive.backup(root / RUN / NAME)
    return root


def test_readonly_server_serves_lineage_edges_and_prior_refs(tmp_path) -> None:
    root = _archive(tmp_path)
    with read_service(root) as (api, _backend):
        status, body = request(api, "GET", f"/runs/{RUN}/state")
        assert status == 200, body
        _assert_public_graph(json.loads(body))
        status, body = request(api, "GET", f"/runs/{RUN}/events?limit=10&after_seq=0")
        assert status == 200, body
        _assert_public_events(json.loads(body)["events"])


def test_ui_jobs_events_forward_only_validated_prior_refs(tmp_path) -> None:
    root = tmp_path / "runs"
    (root / RUN).mkdir(parents=True)
    archive = RunDB(root / RUN / NAME)
    archive.initialize(RUN)
    archive.append_events(_events())
    service = _service(tmp_path, cli_runs_dir=root)
    try:
        page = service.get_events("local", RUN, after_seq=0, limit=10)
        _assert_public_events(page["events"])
    finally:
        service.close()


def test_frozen_engine_event_data_and_cap() -> None:
    from base_harness.ui_jobs import _public_id

    many = [f"ref-{i}" for i in range(MAX_PRIOR_INTENT_REFS + 10)]
    event = EngineEvent(
        seq=1, ts="", run_id=RUN, event="intent_scheduled",
        data={"prior_intent_refs": many, "intent": PRIVATE},
    )
    # EngineEvent freezes its data (mapping view, tuples), exactly what the live manager hands out.
    out = public_event_data(event.event, event.data, _public_id)
    assert out == {"data": {"prior_intent_refs": many[:MAX_PRIOR_INTENT_REFS]}}
    assert public_event_data("intent_started", event.data, _public_id) == {}
    assert public_event_data("intent_scheduled", None, _public_id) == {}


@pytest.mark.parametrize("relation", ["recorded", "scheduled", "targeted"])
def test_only_followed_by_links_intents(relation) -> None:
    nodes = {k: {"node_id": k, "kind": "intent"} for k in ("intent:a", "intent:b")}
    edges = [ExplorationEdge("intent:a", "intent:b", relation)]
    assert project_public_edges(edges, nodes, OBJ) == []
