"""Iter43 slice C: one admission and one release rule for worker discoveries.

Contract owner: `base_harness.discovery_release` (RFC revision 6, `docs/engineering/
iter43-rfc.md` sections 3.3, 4.1 and 6.2), called from the `record_discovery` handler, the
worker summary (`app._summarize_worker`), the accumulator (`engine/run_state.py`), the engine
(`engine/runtime.py`) and the planner (`planner/iterative.py`, `round_session.py`).

What a user would observe if it broke:

* a worker is told `discovery recorded: <id>` and the run keeps another ID, another value, or
  nothing at all (D-1a, D-1c, D-1d);
* a value that contains a credential of the run, a context handle or a value a public
  sanitizer would rewrite reaches the planner, a routed worker, the live status or the report;
* an engine built without a release policy releases every discovery (revision 2's default);
* the planner is sent a withdrawn value again through a continued conversation or through an
  earlier decision summary that quoted it.

Every denial has an allowed twin, so an implementation that refuses everything fails too.
Test numbers are those of section 9 of the RFC (C-1 ... C-17).
"""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest
from discovery_release_support import (
    RUN,
    ScriptPlanner,
    ScriptWorker,
    complete,
    continue_,
    intent,
    policy,
    record,
    run,
)
from test_planner_conditional_guidance import NEUTRAL, _payload, _state, _summary

from base_harness.app import _ForwardingEventSink, _summarize_worker, _worker_discoveries
from base_harness.discovery_release import (
    INVALID_KIND,
    REFUSAL_BY_REASON,
    REFUSAL_CHANGED,
    REFUSAL_LIMIT,
    WITHHELD_TEXT,
    DiscoveryReleasePolicy,
    Outcome,
    ReleaseController,
    display_discovery_arguments,
    routed_item_text,
    withhold_matching,
)
from base_harness.engine.runtime import _bound_prerequisite_text
from base_harness.planner.frontier import build_frontier
from base_harness.tools.builtin import record_discovery_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    DiscoveryReleaseState,
    EngineEventType,
    EventType,
    IntentTask,
    ObjectiveSpec,
    RunResult,
    ScopeSpec,
    StopReason,
    ToolContext,
    ToolStatus,
    discovery_id,
)

MARKER = "MRK7Q2ZX"
URL = "https://t.test/admin"


def _bound(store: TransactionStore, worker: str = "w1", intent_id: str = "i1") -> None:
    store.bind_worker(worker, RUN, intent_id)


def _admit(ledger, arguments, *, worker: str = "w1", evidence=("c1",)):
    return record_discovery_tool(ledger).handler(
        arguments, ToolContext(worker, "call", evidence_ids=frozenset(evidence))
    )


def _args(value: str = URL, *, note: str = "", call: str = "c1", kind: str = "url"):
    arguments = {"kind": kind, "value": value, "source_call_id": call}
    if note:
        arguments["note"] = note
    return arguments


def _summarize(intent_id: str, worker: str, admitted, records=()):
    result = RunResult(worker, "task", StopReason.COMPLETED, "done", (), 1, 1, "", "")
    return _summarize_worker(
        intent=IntentTask(intent_id, "work", "task", "do", (), 3, 2),
        worker_run_id=worker, round_index=1, result=result, records=list(records),
        masked_transactions={}, admitted_discoveries=admitted,
    )


# ------------------------------------------------------------------ C-1: D-1a, one canonical ID


def test_c1_a_long_value_is_stored_whole_under_the_replied_id():
    release, store = policy()
    _bound(store)
    value = "https://t.test/" + "a" * 585  # 600 chars
    reply = _admit(release.ledger, _args(value))
    assert not reply.is_error
    assert reply.content == f"discovery recorded: {discovery_id('url', value)}"
    summary = _summarize("i1", "w1", release.ledger.take("w1"))
    (stored,) = summary.discoveries
    # Base rebuilt the record from the 240-char display preview: another value, another ID.
    assert stored.value == value and not stored.value.endswith("chars]")
    assert reply.content.endswith(stored.discovery_id)
    # The planner is shown 300 chars and told how long the value is.
    controller_state = DiscoveryReleaseState()
    payload = _payload(
        ObjectiveSpec(NEUTRAL),
        _state(summaries=(replace(_summary("http_request"), discoveries=(stored,)),),
               discovery_release=controller_state),
    )
    (item,) = payload["discoveries"]
    assert item["value"] == value[:300] and item["value_chars"] == 600
    # A routed worker receives the whole value.
    text = routed_item_text(stored, _bound_prerequisite_text)
    assert json.loads(text)["value"] == value


# ------------------------------------------------------------------ C-2: D-1b and sanitizers


@pytest.mark.parametrize(
    ("refused", "twin"),
    [
        ("Authorization: Bearer abcdefghijklmnop0123", "Authorization header seen"),
        ("/etc/passwd", "https://bank.example/etc/passwd"),
    ],
)
def test_c2_a_value_a_public_sanitizer_would_rewrite_is_refused(refused, twin):
    release, store = policy()
    _bound(store)
    out = _admit(release.ledger, _args(refused, kind="other"))
    assert out.is_error and out.content == REFUSAL_BY_REASON["sanitizer_alters"]
    assert refused not in out.content
    allowed = _admit(release.ledger, _args(twin, kind="other"))
    assert allowed.content == f"discovery recorded: {discovery_id('other', twin)}"
    assert [r.value for r in release.ledger.take("w1")] == [twin]


# ------------------------------------------------------------------ C-3: one admission


def test_c3_replies_and_the_summary_agree_and_a_record_cannot_be_changed():
    release, store = policy()
    _bound(store)
    ledger = release.ledger
    replies = []
    replies.append(_admit(ledger, _args(URL, note="first")))  # valid
    replies.append(_admit(ledger, _args(URL, note="first")))  # exact repeat: first reply
    changed_note = _admit(ledger, _args(URL, note="second"))
    changed_source = _admit(ledger, _args(URL, note="first", call="c2"), evidence=("c1", "c2"))
    invalid = _admit(ledger, {"kind": "secret", "value": "x", "source_call_id": "c1"})
    anchored = _admit(ledger, _args("https://t.test/x", call="d1"), evidence=("c1",))
    assert replies[0].content == replies[1].content
    assert changed_note.content == changed_source.content == REFUSAL_CHANGED
    assert invalid.is_error and anchored.is_error  # a record call is not evidence
    for index in range(49):
        out = _admit(ledger, _args(f"https://t.test/p{index}"))
        assert not out.is_error
    fifty_first = _admit(ledger, _args("https://t.test/one-too-many"))
    assert fifty_first.is_error and fifty_first.content == REFUSAL_LIMIT
    summary = _summarize("i1", "w1", ledger.take("w1"))
    answered = [URL, *(f"https://t.test/p{i}" for i in range(49))]
    assert [d.value for d in summary.discoveries] == answered
    assert summary.discoveries[0].note == "first"
    assert summary.discoveries[0].source_call_id == "c1"


def test_c3_a_worker_without_a_host_binding_records_nothing():
    release, _store = policy()
    out = _admit(release.ledger, _args(URL), worker="unbound")
    assert out.is_error and release.ledger.take("unbound") == ()


# ------------------------------------------------------------------ C-4: policy, deny and allow


@pytest.mark.parametrize(
    ("secret", "arguments"),
    [
        (MARKER, _args(f"https://t.test/{MARKER}")),
        (MARKER, _args("https://t.test/MRK7%512ZX")),  # %51 is Q
        ("MRK7 Q2ZX", _args("https://t.test/?q=MRK7+Q2ZX")),
        (MARKER, _args(URL, note=f"seen {MARKER}")),
    ],
    ids=["raw", "percent", "plus", "note"],
)
def test_c4_a_run_secret_in_any_form_is_refused(secret, arguments):
    release, store = policy()
    _bound(store)
    # The index lives under the planner run ID only; the worker reaches it through the
    # host binding (never treated as a run ID itself).
    store.register_run_secrets(RUN, secret)
    out = _admit(release.ledger, arguments)
    assert out.is_error and out.content == REFUSAL_BY_REASON["secret_match"]
    assert "MRK7" not in out.content and release.ledger.take("w1") == ()
    # Twin: the same call before the secret is known is recorded.
    release, store = policy()
    _bound(store)
    assert not _admit(release.ledger, arguments).is_error


def test_c4_a_clean_record_reaches_every_reader_and_a_raising_policy_releases_nothing():
    clean = record(URL, note="footer")
    release, store = policy()
    planner = ScriptPlanner([
        continue_(1, "look", intent("i1")),
        continue_(2, "follow", intent("i2", discovery_ids=(clean.discovery_id,))),
        complete(3),
    ])
    worker = ScriptWorker(records={"i1": (clean,)})
    seen = run(planner, worker, release)
    assert _released_everywhere(seen, planner, worker, clean)

    class Raising(DiscoveryReleasePolicy):
        def decide_record(self, record):
            raise RuntimeError("probe failed")

    store = TransactionStore()
    planner = ScriptPlanner([
        continue_(1, "look", intent("i1")),
        continue_(2, "follow", intent("i2", discovery_ids=(clean.discovery_id,))),
        complete(3),
    ])
    worker = ScriptWorker(records={"i1": (clean,)})
    seen = run(planner, worker, Raising(store, RUN))
    assert _absent_everywhere(seen, planner, worker, clean)


def _planner_values(planner: ScriptPlanner) -> list[str]:
    return [
        item["value"]
        for state in planner.states
        for item in _payload(ObjectiveSpec(NEUTRAL), state).get("discoveries", [])
    ]


def _released_everywhere(seen, planner, worker, item) -> bool:
    return (
        item.value in _planner_values(planner)
        and any(item.value in text for _, text in worker.received.get("i2", ()))
        and any(d == item for s in seen.result.state.summaries for d in s.discoveries)
        and any(
            d == item for a in seen.result.worker_artifacts.values()
            if a.summary is not None for d in a.summary.discoveries
        )
    )


def _absent_everywhere(seen, planner, worker, item) -> bool:
    blob = json.dumps(
        [json.loads(json.dumps(_payload(ObjectiveSpec(NEUTRAL), s))) for s in planner.states]
    )
    return (
        item.value not in blob
        and not any(item.value in text for _, text in worker.received.get("i2", ()))
        and not any(s.discoveries for s in seen.result.state.summaries)
        and not any(
            a.summary.discoveries for a in seen.result.worker_artifacts.values()
            if a.summary is not None
        )
        and seen.result.state.discovery_withheld_count == 1
    )


# ------------------------------------------------------------------ C-5: coverage


class _Sink:
    """A durable sink whose capture count the test sets (`run_api_inventory` fixture shape)."""

    def __init__(self) -> None:
        self.captures = 0

    def count(self, *, run_id: str, source: str | None = None) -> int:
        return 0 if source is not None else self.captures


def _coverage_run(release, store, sink, *, index_after_round: int | None):
    item = record(URL)

    def index() -> None:
        # The durable capture is now indexed: the index's capture count matches the sink.
        with store._lock:
            store._run_secret_indices[RUN].capture_count = sink.captures

    def round_two(state):
        if index_after_round == 1:
            index()
        return continue_(2, "follow", intent("i2", discovery_ids=(item.discovery_id,)))

    planner = ScriptPlanner([continue_(1, "look", intent("i1")), round_two, complete(3)])
    worker = ScriptWorker(records={"i1": (item,)})
    return run(planner, worker, release), planner, worker, item


def test_c5_a_durable_capture_missing_from_the_index_suspends_every_release():
    release, store = policy()
    sink = _Sink()
    store.set_durable_sink(sink)
    sink.captures = 1  # one durable capture the index has not counted
    seen, planner, worker, item = _coverage_run(release, store, sink, index_after_round=None)
    assert _absent_everywhere(seen, planner, worker, item)
    assert seen.result.state.discovery_withheld_count == 1
    # Indexed before round 2: the record reaches every reader.
    release, store = policy()
    store.set_durable_sink(sink)
    seen, planner, worker, item = _coverage_run(release, store, sink, index_after_round=1)
    assert _released_everywhere(seen, planner, worker, item)


def test_c5_an_engine_without_a_policy_releases_nothing():
    item = record(URL)
    planner = ScriptPlanner([
        continue_(1, "look", intent("i1")),
        continue_(2, "follow", intent("i2", discovery_ids=(item.discovery_id,))),
        complete(3),
    ])
    worker = ScriptWorker(records={"i1": (item,)})
    seen = run(planner, worker, None)
    assert _absent_everywhere(seen, planner, worker, item)
    # Every state the planner was given carries a closed (non-None) release state: the
    # permissive `released_discoveries(None)` default is never reached from the engine.
    assert all(state.discovery_release is not None for state in planner.states)


def test_c5_a_cleared_index_is_not_verified_coverage():
    """Review note 2 of slice 0: `verified=True, index_present=False` must not release."""
    release, store = policy()
    store.clear_run_secret_index(RUN)
    assert store.run_secret_coverage(RUN).verified is True
    assert release.coverage_verified() is False
    controller = ReleaseController(release)
    state = controller.refresh((record(URL),))
    assert state.suspended is True


# ------------------------------------------------------------------ C-7: display records


def test_c7_public_worker_events_carry_no_value_note_or_id():
    published: list[dict] = []
    log = SimpleNamespace(emit=lambda *_a, **_k: None)
    sink = _ForwardingEventSink(log, "w1", published.append)
    value_id = discovery_id("url", f"https://t.test/{MARKER}")
    sink.emit(EventType.TOOL_CALL, step=1, call_id="d1", name="record_discovery",
              arguments={"kind": "url", "value": f"https://t.test/{MARKER}",
                         "note": f"note {MARKER}", "source_call_id": "c1"})
    sink.emit(EventType.TOOL_RESULT, step=1, call_id="d1", name="record_discovery",
              status=ToolStatus.OK.value, content=f"discovery recorded: {value_id}",
              synthetic=True)
    for bad in ("K" * 500 + MARKER, 7, None):
        sink.emit(EventType.TOOL_CALL, step=2, call_id="d2", name="record_discovery",
                  arguments={"kind": bad, "value": MARKER})
    sink.emit(EventType.TOOL_CALL, step=3, call_id="d3", name="record_discovery",
              arguments="{not json " + MARKER)
    blob = json.dumps(published)
    assert MARKER not in blob and "disc_" not in blob
    calls = [p["data"]["arguments"] for p in published if p["event"] == "tool_call"]
    assert calls == [{"kind": "url"}] + [{"kind": INVALID_KIND}] * 4
    (result,) = [p for p in published if p["event"] == "tool_result"]
    assert result["data"]["preview"] == "discovery recorded"
    summary = _summarize("i1", "w1", (), records=sink.records)
    assert [a.preview for a in summary.tool_activities] == ["discovery recorded"]
    assert summary.evidence_ids == ()  # a record call is not evidence (4.4)
    # Twin: another tool's arguments are displayed as before.
    sink.emit(EventType.TOOL_CALL, step=4, call_id="c9", name="read", arguments={"t": "x"})
    assert published[-1]["data"]["arguments"] == {"t": "x"}


def test_c7_display_kind_is_a_closed_set():
    assert display_discovery_arguments({"kind": "path", "value": MARKER}) == {"kind": "path"}
    assert display_discovery_arguments([]) == {"kind": INVALID_KIND}


# ------------------------------------------------------------------ C-9: late secret


def test_c9_a_secret_registered_after_release_withdraws_the_record_prospectively():
    item = record(f"https://t.test/{MARKER}")
    release, store = policy()

    def round_two(state):
        return continue_(2, "follow", intent("i2", discovery_ids=(item.discovery_id,)))

    worker = ScriptWorker(records={"i1": (item,)})
    planner = ScriptPlanner([
        continue_(1, "look", intent("i1")),
        lambda state: (store.register_run_secrets(RUN, MARKER), round_two(state))[1],
        complete(3),
    ])
    seen = run(planner, worker, release)
    # Round 1 showed it; round 2 was decided before the secret, so H4 of round 3 is the first
    # handoff after it: the planner's third state and the routed worker do not carry it.
    assert item.value in json.dumps(_payload(ObjectiveSpec(NEUTRAL), planner.states[1]))
    third = planner.states[2]
    assert item.value not in json.dumps(_payload(ObjectiveSpec(NEUTRAL), third))
    assert _payload(ObjectiveSpec(NEUTRAL), third)["discovery_withheld_count"] == 1
    frontier = build_frontier(third, ScopeSpec(target_urls=("https://t.test/",)))
    assert item.value not in json.dumps(frontier, default=str)
    assert worker.received.get("i2", ()) == ()
    changed = [e for e in seen.events if e.event == EngineEventType.DISCOVERY_RELEASE_CHANGED]
    assert [e.data for e in changed] == [{"counts": {"secret_match": 1}}]
    assert MARKER not in json.dumps([e.data for e in seen.events])
    assert "disc_" not in json.dumps([e.data for e in changed])


# ------------------------------------------------------------------ C-11: state bytes


def test_c11_items_within_the_old_limits_keep_their_bytes():
    item = record(URL, in_scope=True)
    state = _state(summaries=(replace(_summary("http_request"), discoveries=(item,)),))
    payload = _payload(ObjectiveSpec(NEUTRAL), state)
    # The item of base 73027f7, written out literally.
    assert payload["discoveries"] == [{
        "discovery_id": item.discovery_id, "kind": "url", "value": URL, "in_scope": True,
        "source_intent_id": "i1", "source_call_id": "c1", "followed_by_intent_ids": [],
    }]
    assert "discovery_withheld_count" not in payload
    assert "discoveries" not in _payload(ObjectiveSpec(NEUTRAL), _state())


def test_c11_state_delta_rebuilds_each_change_exactly():
    from base_harness.planner.round_delta import apply_state_delta, state_delta

    spec = ObjectiveSpec(NEUTRAL)
    first = record(URL)
    base = _summary("http_request")
    states = [
        _state(),
        _state(summaries=(replace(base, discoveries=(first,)),)),
        _state(summaries=(replace(base, discoveries=tuple(
            record(f"https://t.test/{i}") for i in range(101)
        )),)),
        _state(
            summaries=(replace(base, discoveries=(first,)),),
            discovery_release=DiscoveryReleaseState(frozenset({first.discovery_id}), False, 1),
        ),
    ]
    payloads = [_payload(spec, s) for s in states]
    for old, new in zip(payloads, payloads[1:], strict=False):
        assert apply_state_delta(old, state_delta(old, new)) == new


# ------------------------------------------------------------------ C-12: items and delivery


def test_c12_the_routed_item_is_bounded_valid_json():
    long = record('"' * 2000, kind="other", note="\\" * 300, call="c" * 128)
    text = routed_item_text(long, _bound_prerequisite_text)
    assert text is not None and len(text) <= 4096
    item = json.loads(text)
    assert item["note_omitted"] is True and item["value_chars"] == 2000
    assert "note" not in item and '"' * len(item["value"]) == item["value"]
    fenced = record('x <<< y >>> "q" \\ z', kind="other")
    assert json.loads(routed_item_text(fenced, _bound_prerequisite_text))["value"] == (
        fenced.value
    )
    # A known secret the masking would change: no item.
    assert routed_item_text(
        record(f"https://t.test/{MARKER}"),
        lambda raw: _bound_prerequisite_text(raw, known_secrets=(MARKER,)),
    ) is None


def test_c12_items_are_built_at_delivery_from_that_moment_s_release_state():
    item = record(f"https://t.test/{MARKER}")
    other = record("https://t.test/other")
    release, store = policy()
    planner = ScriptPlanner([
        continue_(1, "look", intent("i1")),
        # Two workers in one wave with concurrency 1: the second waits in the pool while
        # the first registers the secret. The second was routed to the record.
        continue_(
            2, "follow",
            intent("i2", discovery_ids=(other.discovery_id,)),
            intent("i3", discovery_ids=(item.discovery_id, other.discovery_id)),
        ),
        complete(3),
    ])
    worker = ScriptWorker(records={"i1": (item, other)})
    worker.before_return["i2"] = lambda: store.register_run_secrets(RUN, MARKER)
    from base_harness.engine import ExplorationEngine
    from base_harness.types import RunConstraints

    engine = ExplorationEngine(planner, worker, discovery_release=release)
    engine.run(ObjectiveSpec("x", constraints=RunConstraints(max_rounds=4, max_concurrency=1)),
               run_id=RUN)
    labels = [label for label, _ in worker.received["i3"]]
    assert labels == [f"discovery:{other.discovery_id}"]
    assert MARKER not in json.dumps(worker.received["i3"])
    # Twin: without the withdrawal both items are delivered.
    release, store = policy()
    planner = ScriptPlanner(planner._decisions)
    worker = ScriptWorker(records={"i1": (item, other)})
    ExplorationEngine(planner, worker, discovery_release=release).run(
        ObjectiveSpec("x", constraints=RunConstraints(max_rounds=4, max_concurrency=1)),
        run_id=RUN,
    )
    assert [label for label, _ in worker.received["i3"]] == [
        f"discovery:{item.discovery_id}", f"discovery:{other.discovery_id}",
    ]


def test_c12_planner_list_bounds():
    base = _summary("http_request")
    followed = record(URL)
    from base_harness.types import PlannerAction, PlannerDecision

    decisions = tuple(
        PlannerDecision(n, PlannerAction.CONTINUE, "s", (IntentTask(
            f"f{n}", "w", "t", "i", (), 1, 1, discovery_ids=(followed.discovery_id,),
        ),))
        for n in range(1, 41)
    )
    payload = _payload(ObjectiveSpec(NEUTRAL), _state(
        summaries=(replace(base, discoveries=(followed,)),), decisions=decisions,
    ))
    (row,) = payload["discoveries"]
    assert row["followed_by_intent_ids"] == [f"f{n}" for n in range(33, 41)]
    assert row["followed_by_count"] == 40
    many = tuple(record(f"https://t.test/{i:03d}" + '"' * 290) for i in range(100))
    payload = _payload(ObjectiveSpec(NEUTRAL), _state(
        summaries=(replace(base, discoveries=many),),
    ))
    shown = payload["discoveries"]
    assert len(json.dumps(shown, ensure_ascii=False)) <= 64_000
    assert payload["discovery_omitted_count"] == 100 - len(shown) > 0
    assert [r["value"] for r in shown] == [d.value[:300] for d in many[-len(shown):]]


# ------------------------------------------------------------------ C-17: record-level decisions


def test_c17_a_second_record_of_the_same_id_is_decided_on_its_own_key():
    first = record(URL, note="clean note", worker="w1", intent="i1")
    second = record(URL, note=f"note {MARKER}", worker="w2", intent="i2")
    assert first.discovery_id == second.discovery_id
    release, store = policy()
    controller = ReleaseController(release)
    probed = []
    controller.probe_spy = probed.append
    controller.refresh((first, second))
    assert controller.state.withheld_ids == frozenset()
    store.register_run_secrets(RUN, MARKER)
    controller.refresh((first, second))
    assert controller.state.withheld_ids == {first.discovery_id}
    assert (second.kind, second.value, second.note, "i2", "w2", "c1") in probed
    # Twin: without the secret the ID stays released.
    release, _ = policy()
    twin = ReleaseController(release)
    twin.refresh((first, second))
    twin.refresh((first, second))
    assert twin.state.withheld_ids == frozenset() and not twin.state.suspended


# ------------------------------------------------------------------ rule D


def test_rule_d_replaces_the_whole_text_in_three_forms():
    item = record(f"https://t.test/{MARKER}", note="hidden note")
    assert withhold_matching(f"followed https://t.test/{MARKER} next", (item,)) == WITHHELD_TEXT
    assert withhold_matching("followed https%3A%2F%2Ft.test%2FMRK7Q2ZX", (item,)) == (
        WITHHELD_TEXT
    )
    assert withhold_matching("saw hidden+note", (item,)) == WITHHELD_TEXT
    assert withhold_matching("nothing quoted", (item,)) == "nothing quoted"


def test_worker_discoveries_compute_scope_only():
    from base_harness.config import PolicyConfig
    from base_harness.discovery_release import LedgerRecord

    admitted = (
        LedgerRecord(discovery_id("url", URL), "url", URL, "n", "c1", "i1", "r"),
        LedgerRecord(discovery_id("host", "other.test"), "host", "other.test", "", "c1", "i1",
                     "r"),
    )
    found = _worker_discoveries(
        intent_id="i1", worker_run_id="w1", admitted=admitted,
        policy=PolicyConfig(allowed_hosts=("t.test",)),
    )
    assert [(d.value, d.in_scope, d.note) for d in found] == [
        (URL, True, "n"), ("other.test", False, ""),
    ]


def test_decision_outcomes_are_the_documented_strings():
    assert [o.value for o in Outcome] == ["released", "suspended", "withheld"]


# ------------------------------------------------------------------ C-15: readers


def test_c15_every_reader_of_discovery_records_is_a_listed_consumer():
    """A module that reads `.discoveries` of a summary or calls `discovery_records` must be a
    consumer of the table in RFC 4.1. A new reader fails here until it is listed (and gated)."""
    import re
    from pathlib import Path

    import base_harness

    root = Path(base_harness.__file__).parent
    pattern = re.compile(
        r"\.discoveries\b(?!\s+import)|\bdiscovery_records\(|\breleased_discoveries\("
    )
    readers = sorted(
        str(path.relative_to(root)) for path in root.rglob("*.py")
        if pattern.search(path.read_text(encoding="utf-8"))
    )
    assert readers == [
        "discovery_release.py",  # the policy, the projections and the item builder
        "engine/run_state.py",  # H1 to H3, the seal
        "engine/runtime.py",  # H5, items built at delivery
        "intent_context.py",  # lineage cards: IDs only, its own identifier rule
        "planner/frontier.py",  # through `released_discoveries`
        "planner/input_queue.py",  # through `released_discoveries`
        "planner/iterative.py",  # through `discovery_records`
        "types.py",  # the accessors
    ]


# ------------------------------------------------------------------ J-6: the interface to ENH-06


def test_j6_checkpoint_export_holds_no_id_and_restore_withholds_every_restored_record():
    from base_harness.discovery_release import (
        export_release_checkpoint,
        restore_release_checkpoint,
    )
    from base_harness.engine.run_state import _RunAccumulator

    item = record(f"https://t.test/{MARKER}")
    release, store = policy()
    acc = _RunAccumulator(RUN, ObjectiveSpec("x"), discovery_release=release)
    acc.record_summary(intent("i1"), replace(_summary("http_request"), discoveries=(item,)))
    exported = export_release_checkpoint(acc)
    assert (exported.withdrawals, exported.quiescent, exported.reason) == (0, True, "")
    store.register_run_secrets(RUN, MARKER)
    acc.refresh_release()
    exported = export_release_checkpoint(acc)
    assert (exported.withdrawals, exported.quiescent, exported.reason) == (
        1, False, "withheld_state",
    )
    assert item.discovery_id not in repr(exported)
    # A recovered accumulator: the restored records are withheld before the first snapshot.
    recovered = _RunAccumulator(RUN, ObjectiveSpec("x"), discovery_release=policy()[0])
    recovered.summaries.append(replace(_summary("http_request"), discoveries=(item,)))
    restore_release_checkpoint(recovered, 3)
    state = recovered.release.state
    assert state.withheld_ids == {item.discovery_id} and state.withdrawals == 4
    public = recovered.build_public_state()
    assert public.discovery_withheld_count == 1 and not public.summaries[0].discoveries
    with pytest.raises(RuntimeError):
        restore_release_checkpoint(recovered, 3)
