"""Planner summary projection: what one worker summary contributes to prior_summaries."""

from __future__ import annotations

import copy
import dataclasses
import json
import re
from typing import Any

import pytest
from test_planner_conditional_guidance import _decision, _registry

from base_harness.config import LoopLimits
from base_harness.context_compaction import (
    compact_planner_payload,
    estimate_client_input_tokens,
    estimate_tokens,
    input_token_budget,
)
from base_harness.errors import PlannerError
from base_harness.planner import iterative
from base_harness.planner.iterative import (
    _LEDGER_SUMMARY_FIELDS,
    _LEDGER_VERIFICATION_FIELDS,
    _PLANNER_ACTIVITY_NOTE_CHARS,
    _PLANNER_ACTIVITY_TARGET_CHARS,
    _PLANNER_ERROR_CHARS,
    _PLANNER_FINAL_TEXT_CHARS,
    _PLANNER_SUMMARY_FIELDS,
    _PLANNER_SUMMARY_WITHHELD,
    _bounded_text,
    _planner_findings,
    _planner_summary,
    _project_summary,
    _summary_clean,
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
)
from base_harness.prompts import load_prompt
from base_harness.settlement import blocking_tool_activities
from base_harness.types import (
    BolaApiCandidate,
    BolaJsCapture,
    BolaPostVerification,
    BolaReadVerification,
    E2EFieldVerdict,
    E2EObservation,
    ExplorationState,
    Finding,
    IntentExecutionSummary,
    ObjectiveSpec,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    XssInputCandidate,
    to_jsonable,
)

GUIDANCE_KEY = "prior_summaries_guidance"
SPEC = ObjectiveSpec("Inventory of a bakery catalog")
CAPS = {
    "final_text": _PLANNER_FINAL_TEXT_CHARS,
    "error": _PLANNER_ERROR_CHARS,
    "target": _PLANNER_ACTIVITY_TARGET_CHARS,
    "preview": _PLANNER_ACTIVITY_NOTE_CHARS,
}
NON_OK = [s for s in ToolStatus if s is not ToolStatus.OK]
IMITATION = "[harness: final_text truncated; 5 of 10 chars omitted]"


def _marker_re(label: str) -> re.Pattern[str]:
    return re.compile(
        rf"\n\[harness: {label} truncated; (\d+) of (\d+) chars omitted\]\Z"
    )


def _act(
    call_id: str = "c1",
    tool: str = "read_page",
    status: ToolStatus = ToolStatus.OK,
    target: str = "https://shop.example.test/menu",
    preview: str = "",
) -> ToolActivitySummary:
    return ToolActivitySummary(call_id, tool, status, target, preview)


def _summary(**fields: Any) -> IntentExecutionSummary:
    base: dict[str, Any] = {
        "intent_id": "i1", "worker_run_id": "w1", "round_index": 1, "intent": "list items",
        "target": "https://shop.example.test/", "stop_reason": StopReason.COMPLETED,
        "final_text": "Found 3 breads.", "steps": 2, "tool_calls": 1,
    }
    base.update(fields)
    return IntentExecutionSummary(**base)


def _state(*summaries: IntentExecutionSummary) -> ExplorationState:
    return ExplorationState(run_id="r1", decisions=(_decision(),), summaries=summaries)


def _decision_payload(
    state: ExplorationState, spec: ObjectiveSpec = SPEC, **kwargs: Any
) -> dict[str, Any]:
    messages = build_decision_messages(
        spec, state, _registry(), LoopLimits(), 2,
        compute_budgets(spec, state, None, None, None), **kwargs,
    )
    return json.loads(messages[1].content)


def _finalize_payload(state: ExplorationState, spec: ObjectiveSpec = SPEC) -> dict[str, Any]:
    messages = build_finalize_messages(spec, state, remaining_steps=3)
    return json.loads(messages[1].content)


def _full_summary(**fields: Any) -> IntentExecutionSummary:
    """Every whitelisted field populated with short text."""
    values: dict[str, Any] = {
        "tool_activities": (
            _act("c1", status=ToolStatus.OK, preview="ok output"),
            _act("c2", "fetch_page", ToolStatus.BLOCKED, preview="blocked by rule"),
            _act("c3", "fetch_page", ToolStatus.ERROR, preview=""),
            _act("c4", "text_search", ToolStatus.OK, preview="hidden"),
            _act("c5", "read_page", ToolStatus.OK),
        ),
        "findings": (Finding("catalog", Verdict.REVIEW, "Menu", "https://shop.example.test/",
                             "three breads listed", remediation="none"),),
        "evidence_ids": ("e1", "e2"),
        "transaction_ids": ("t1", "t2", "t3"),
        "discovered_assets": ("https://shop.example.test/menu",),
        "error": "one fetch failed",
        "progressed": True,
        "tool_error_count": 1,
        "discovered_input_candidates": (XssInputCandidate(
            "x1", "GET", "https://shop.example.test/search?q=a", "query", "q", False),),
        "discovered_bola_candidates": (BolaApiCandidate(
            "b1", "GET", "https://shop.example.test/api/items/{object}", "javascript",
            "i0", "w0", "c0", "t0"),),
        "observed_js_captures": (BolaJsCapture("t9", "https://shop.example.test/app.js"),),
        "completed_js_inventories": ("https://shop.example.test/app.js",),
        "bola_read_verifications": (BolaReadVerification(
            "c7", ("t1", "t2"), ("https://shop.example.test/api/items/1",), "case-1",
            verdict="review", reason_code="R", chain_evaluation="full",
            evidence_call_ids=("c7",), response_statuses=(200, 200), context_refs=("a", "b")),),
        "bola_post_verifications": (BolaPostVerification(
            "c8", "case-1", "t1", "t2", ("t1", "t2")),),
        "bola_candidate_omitted_count": 2,
        "bola_inventory_secret_blocked": True,
        "bola_inventory_partial_count": 1,
        "bola_inventory_pending_fetches": (("https://shop.example.test/a.js",),),
        "bola_completed_script_urls": ("https://shop.example.test/b.js",),
        "e2e_observations": (E2EObservation(
            "https://shop.example.test/form", (E2EFieldVerdict("#name", "plain"),)),),
    }
    values.update(fields)
    return _summary(**values)


# --------------------------------------------------------------------------- T1


def test_ok_activity_carries_exactly_call_metadata():
    data, omitted = iterative._planner_activity(_act(status=ToolStatus.OK))
    assert list(data) == ["call_id", "tool_name", "status", "target"]
    assert data["status"] == "ok"
    assert omitted is False


@pytest.mark.parametrize("status", NON_OK, ids=lambda s: s.value)
def test_non_ok_activity_keeps_preview_when_present(status):
    data, omitted = iterative._planner_activity(_act(status=status, preview="reason text"))
    assert list(data) == ["call_id", "tool_name", "status", "target", "preview"]
    assert data["preview"] == "reason text"
    assert omitted is False


@pytest.mark.parametrize("status", NON_OK, ids=lambda s: s.value)
def test_non_ok_activity_with_empty_preview_has_no_preview_key(status):
    data, omitted = iterative._planner_activity(_act(status=status, preview=""))
    assert "preview" not in data
    assert omitted is False


def test_ok_activity_with_preview_drops_it_and_flags_omission():
    data, omitted = iterative._planner_activity(_act(preview="some output"))
    assert "preview" not in data
    assert omitted is True


# --------------------------------------------------------------------------- T2


def _legacy_planner_summary(summary, incomplete_ids=frozenset()):
    """Copy of _planner_summary at main@19fa431."""
    data = to_jsonable(summary)
    data.pop("discoveries", None)
    data.pop("sqli_chain_records", None)
    data.pop("sqli_review_records", None)
    for key in _LEDGER_SUMMARY_FIELDS:
        data.pop(key, None)
    for record in data.get("bola_read_verifications") or ():
        for key in _LEDGER_VERIFICATION_FIELDS:
            record.pop(key, None)
    # BolaJsCapture.body_sha256 postdates this copy; the planner wire still omits it.
    for record in data.get("observed_js_captures") or ():
        record.pop("body_sha256", None)
    if "findings" in data:
        data["findings"] = _planner_findings(summary.findings)
    data["tool_activities"] = [
        a for a in data["tool_activities"] if not a["tool_name"].startswith("text_")
    ]
    data["required_work_clean"] = _summary_clean(summary, incomplete_ids)
    data["non_ok_call_ids"] = [
        a.call_id for a in blocking_tool_activities(summary.tool_activities)
    ][:10]
    return data


def test_projection_matches_legacy_summary_apart_from_dropped_previews():
    summary = _full_summary()
    incomplete = frozenset({"other"})
    expected = _legacy_planner_summary(summary, incomplete)
    for activity in expected["tool_activities"]:
        if activity["status"] == "ok" or not activity["preview"]:
            del activity["preview"]
    new = _planner_summary(summary, incomplete)
    assert new == expected
    assert list(new) == list(expected)
    # The fixture exercises every shape of activity and a populated record for each field.
    assert [a["call_id"] for a in new["tool_activities"]] == ["c1", "c2", "c3", "c5"]
    assert all(new[name] not in ("", 0, None, [], {}) for name in _PLANNER_SUMMARY_FIELDS)


# --------------------------------------------------------------------------- T3


def test_every_summary_field_is_projected_or_withheld_exactly_once():
    names = [f.name for f in dataclasses.fields(IntentExecutionSummary)]
    fields = set(_PLANNER_SUMMARY_FIELDS)
    assert len(_PLANNER_SUMMARY_FIELDS) == len(fields) == 29
    assert len(_PLANNER_SUMMARY_WITHHELD) == 11  # Iter51: proposals; Iter64b: inventory routes
    assert not fields & _PLANNER_SUMMARY_WITHHELD
    assert fields | _PLANNER_SUMMARY_WITHHELD == set(names)
    assert list(_PLANNER_SUMMARY_FIELDS) == [n for n in names if n in fields]


# --------------------------------------------------------------------------- T4

_TEXTS = {
    "ascii": "a",
    "korean": "빵집 목록 ",
    "combining_emoji": "é\U0001F35E‍",
}


def _text_of(kind: str, length: int) -> str:
    unit = _TEXTS[kind]
    return (unit * (length // len(unit) + 1))[:length]


@pytest.mark.parametrize("kind", list(_TEXTS))
@pytest.mark.parametrize("label", list(CAPS))
@pytest.mark.parametrize("offset", ["zero", "below", "equal", "above", "tenfold"])
def test_bounded_text_contract(label, offset, kind):
    cap = CAPS[label]
    length = {"zero": 0, "below": cap - 1, "equal": cap, "above": cap + 1,
              "tenfold": 10 * cap}[offset]
    text = _text_of(kind, length)
    result, truncated = _bounded_text(text, cap, label)
    if len(text) <= cap:
        assert result == text
        assert truncated is False
        return
    assert truncated is True
    assert len(result) <= cap
    match = _marker_re(label).search(result)
    assert match is not None
    kept = result[: match.start()]
    assert text.startswith(kept)  # code-point head slice, never a re-encoding
    assert len(kept) + int(match[1]) == len(text)
    assert int(match[2]) == len(text)


@pytest.mark.parametrize("field", ["final_text", "error", "target", "preview"])
def test_imitated_marker_in_worker_text_is_not_a_truncation(field):
    activity = {
        "target": _act(target=IMITATION),
        "preview": _act(status=ToolStatus.ERROR, preview=IMITATION),
    }
    summary = _summary(
        final_text=IMITATION if field == "final_text" else "ok",
        error=IMITATION if field == "error" else "",
        tool_activities=(activity[field],) if field in activity else (),
    )
    data, omitted = _project_summary(summary)
    assert omitted is False
    assert IMITATION in json.dumps(data)
    if field == "final_text":
        assert data["final_text"] == IMITATION
    if field == "error":
        assert data["error"] == IMITATION
    state = _state(summary)
    assert GUIDANCE_KEY not in _decision_payload(state)
    assert GUIDANCE_KEY not in _finalize_payload(state)


# --------------------------------------------------------------------------- T5


def test_final_text_and_error_are_bounded_independently():
    summary = _summary(final_text="f" * 5000, error="e" * 5000)
    data, omitted = _project_summary(summary)
    assert omitted is True
    assert len(data["final_text"]) <= _PLANNER_FINAL_TEXT_CHARS
    assert len(data["error"]) <= _PLANNER_ERROR_CHARS
    assert _marker_re("final_text").search(data["final_text"])
    assert _marker_re("error").search(data["error"])
    # Source object is untouched.
    assert len(summary.final_text) == len(summary.error) == 5000


def test_decision_keeps_worker_budget_stops_unchanged_for_max_steps_summary():
    summary = _summary(stop_reason=StopReason.MAX_STEPS, final_text="x" * 5000, steps=4,
                       tool_calls=3)
    payload = _decision_payload(_state(summary))
    assert payload["worker_budget_stops"] == [{
        "intent_id": "i1", "intent": "list items",
        "target": "https://shop.example.test/", "candidate_id": "",
        "stop_reason": "max_steps", "assigned_max_steps": 4, "assigned_max_tool_calls": 4,
        "used_steps": 4, "used_tool_calls": 3,
    }]
    assert len(payload["prior_summaries"][0]["final_text"]) <= _PLANNER_FINAL_TEXT_CHARS


# --------------------------------------------------------------------------- T6


def test_text_tools_are_filtered_but_cleanliness_uses_the_full_activity_list():
    long_target = "https://shop.example.test/" + "p" * 600
    summary = _summary(tool_activities=(
        _act("c1", "read_page", ToolStatus.OK),
        _act("c2", "text_search", ToolStatus.BLOCKED, preview="rule"),
        _act("c3", "fetch_page", ToolStatus.ERROR, target=long_target, preview="boom"),
        _act("c4", "text_find", ToolStatus.OK, preview="hidden"),
    ))
    data, _ = _project_summary(summary)
    assert [a["call_id"] for a in data["tool_activities"]] == ["c1", "c3"]
    assert len(data["tool_activities"][1]["target"]) <= _PLANNER_ACTIVITY_TARGET_CHARS
    assert data["required_work_clean"] is False
    assert data["non_ok_call_ids"] == ["c2", "c3"]


def test_filtered_text_tool_failure_alone_still_blocks_cleanliness():
    summary = _summary(tool_activities=(
        _act("c1", "read_page", ToolStatus.OK),
        _act("c2", "text_search", ToolStatus.TIMEOUT),
    ))
    data, omitted = _project_summary(summary)
    assert [a["call_id"] for a in data["tool_activities"]] == ["c1"]
    assert data["required_work_clean"] is False
    assert data["non_ok_call_ids"] == ["c2"]
    assert omitted is False


def test_clean_summary_projects_as_clean():
    data, _ = _project_summary(_summary(tool_activities=(_act("c1"),)))
    assert data["required_work_clean"] is True
    assert data["non_ok_call_ids"] == []


# --------------------------------------------------------------------------- T7

_LONG_TARGET = "https://shop.example.test/" + "q" * 400

OMITTING = {
    "long_final_text": _summary(final_text="f" * 5000),
    "long_error": _summary(error="e" * 5000),
    "long_target": _summary(tool_activities=(_act(target=_LONG_TARGET),)),
    "long_non_ok_preview": _summary(tool_activities=(
        _act(status=ToolStatus.ERROR, preview="p" * 500),)),
    "ok_activity_with_preview": _summary(tool_activities=(_act(preview="some output"),)),
}
QUIET = {
    "all_short_empty_ok_previews": _summary(tool_activities=(
        _act("c1"), _act("c2", status=ToolStatus.BLOCKED, preview="rule"))),
    "text_tool_preview_filtered": _summary(tool_activities=(
        _act("c1", "text_search", preview="hidden"),)),
    "no_activities": _summary(),
}


@pytest.mark.parametrize("name", list(OMITTING))
def test_guidance_present_in_both_payloads_when_projection_omitted(name):
    state = _state(OMITTING[name])
    guidance = load_prompt("planner/prior_summaries_guidance.md")
    assert _decision_payload(state)[GUIDANCE_KEY] == guidance
    assert _finalize_payload(state)[GUIDANCE_KEY] == guidance


@pytest.mark.parametrize("name", list(QUIET))
def test_guidance_absent_from_both_payloads_when_nothing_omitted(name):
    state = _state(QUIET[name])
    assert GUIDANCE_KEY not in _decision_payload(state)
    assert GUIDANCE_KEY not in _finalize_payload(state)


def test_guidance_appears_when_only_one_of_several_summaries_omitted():
    state = _state(QUIET["no_activities"], OMITTING["long_final_text"])
    assert GUIDANCE_KEY in _decision_payload(state)
    assert GUIDANCE_KEY in _finalize_payload(state)


def test_guidance_text_is_neutral_about_completion_and_repetition():
    text = load_prompt("planner/prior_summaries_guidance.md")
    assert "An omission does not establish whether the work succeeded" in text
    assert 'ends with "[harness:' not in text
    lowered = text.lower()
    for word in ("complete", "are complete", "repeat", "re-run", "rerun", "reassign"):
        assert word not in lowered, word


def test_guidance_stays_accurate_when_historical_compaction_replaces_harness_marker():
    from base_harness.context_compaction import compact_planner_payload

    state = _state(*(
        _summary(
            intent_id=f"i{n}",
            worker_run_id=f"w{n}",
            round_index=n + 1,
            final_text=_QUOTE_HEAVY * 200,
            error=_QUOTE_HEAVY * 50,
            tool_activities=(_act(f"c{n}", status=ToolStatus.ERROR, preview=_QUOTE_HEAVY * 20),),
        )
        for n in range(8)
    ))
    payload = _decision_payload(state)
    assert GUIDANCE_KEY in payload
    # Sized on the wire form (quote-heavy text escapes), where the prose trim alone fits.
    compacted = compact_planner_payload(
        payload, target_tokens=11000, system_tokens=200, tool_tokens=100,
    ).payload
    assert GUIDANCE_KEY in compacted
    i0_text = compacted["prior_summaries"][0]["final_text"]
    assert "[compacted: omitted " in i0_text
    assert "[harness:" not in i0_text
    assert 'ends with "[harness:' not in compacted[GUIDANCE_KEY]


def test_decision_and_finalize_share_the_projection():
    state = _state(_full_summary(final_text="f" * 5000))
    decision = _decision_payload(state)["prior_summaries"][0]
    final = _finalize_payload(state)["prior_summaries"][0]
    for data in (decision, final):
        assert all("preview" not in a or a["status"] != "ok" for a in data["tool_activities"])
        assert len(data["final_text"]) <= _PLANNER_FINAL_TEXT_CHARS
        assert data["tool_activities"][0] == {
            "call_id": "c1", "tool_name": "read_page", "status": "ok",
            "target": "https://shop.example.test/menu",
        }
    assert "discovered_input_candidates" not in decision
    assert final["discovered_input_candidates"]
    decision["discovered_input_candidates"] = final["discovered_input_candidates"]
    assert decision == final


# --------------------------------------------------------------------------- D-4

_QUOTE_HEAVY = '{"sku": "A\\\\1", "name": "rye \\"loaf\\"", "tags": ["\\"x\\"", "\\\\y"]}\n'
_FINALIZE_BUDGET = 9000


def _quote_state() -> ExplorationState:
    return _state(*(
        _summary(intent_id=f"i{n}", worker_run_id=f"w{n}",
                 final_text=_QUOTE_HEAVY * 200,
                 error=_QUOTE_HEAVY * 50,
                 tool_activities=(_act(f"c{n}", status=ToolStatus.ERROR,
                                       preview=_QUOTE_HEAVY * 20),))
        for n in range(4)
    ))


def test_finalize_with_quote_heavy_text_fits_a_fixed_budget():
    messages = build_finalize_messages(
        SPEC, _quote_state(), remaining_steps=2, input_budget=_FINALIZE_BUDGET
    )
    assert [m.role for m in messages] == ["system", "user"]
    payload = json.loads(messages[1].content)
    assert len(payload["prior_summaries"]) == 4
    for data in payload["prior_summaries"]:
        assert len(data["final_text"]) <= _PLANNER_FINAL_TEXT_CHARS
        assert len(data["error"]) <= _PLANNER_ERROR_CHARS
    assert GUIDANCE_KEY in payload
    total = estimate_tokens(messages[0].content) + estimate_tokens(messages[1].content)
    assert total <= _FINALIZE_BUDGET


# A fixed adapter budget: an 8,000-token window with a 1,000-token output reserve.
_ADAPTER_CONFIG = dataclasses.make_dataclass(
    "_AdapterConfig",
    [("context_window_tokens", int), ("context_output_reserve_tokens", Any),
     ("max_output_tokens", int)],
)(8000, None, 1000)


def test_finalize_wire_estimate_fits_a_fixed_adapter_budget_with_headroom():
    # Review D-4: finalize is checked on its own, on the estimated wire form of the request
    # it would send (tool-free), not on the raw sum the builder budgets with.
    budget = input_token_budget(_ADAPTER_CONFIG) + 2000
    messages = build_finalize_messages(
        SPEC, _quote_state(), remaining_steps=2, input_budget=budget
    )
    assert estimate_client_input_tokens(None, messages, []) <= budget


def test_finalize_sizes_quote_heavy_input_on_the_wire_form():
    # Review D-4 / design R5, closed by C4: finalize compaction is sized on the wire form.
    # Quote-heavy text inflates the JSON-in-JSON wire form; the same input that used to fit
    # only the raw estimate (and then exceed the adapter budget) is now compacted until the
    # wire estimate fits.
    budget = input_token_budget(_ADAPTER_CONFIG)
    assert budget == 7000
    uncompacted = build_finalize_messages(SPEC, _quote_state(), remaining_steps=2)
    raw = estimate_tokens(uncompacted[0].content) + estimate_tokens(uncompacted[1].content)
    assert raw <= budget < estimate_client_input_tokens(None, uncompacted, [])
    messages = build_finalize_messages(
        SPEC, _quote_state(), remaining_steps=2, input_budget=budget
    )
    assert estimate_client_input_tokens(None, messages, []) <= budget
    summaries = json.loads(messages[1].content)["prior_summaries"]
    assert [data["intent_id"] for data in summaries] == ["i0", "i1", "i2", "i3"]
    for data in summaries:
        assert len(data["final_text"]) <= _PLANNER_FINAL_TEXT_CHARS


def test_finalize_with_too_small_budget_raises_planner_error():
    with pytest.raises(PlannerError):
        build_finalize_messages(SPEC, _quote_state(), remaining_steps=2, input_budget=50)


# --------------------------------------------------------------------------- T10


def _compaction_state() -> ExplorationState:
    return _state(*(
        _summary(
            intent_id=f"i{n}", worker_run_id=f"w{n}", round_index=n,
            final_text="g" * 5000, error="e" * 400,
            tool_activities=(
                _act(f"ok{n}", preview="out" * 50),
                _act(f"d{n}", "fetch_page", ToolStatus.BLOCKED,
                     preview=f"DENIED-NOTE-{n}"),
            ),
        )
        for n in range(8)
    ))


def test_compaction_accepts_projected_history_and_never_grows_it():
    raw: dict[str, Any] = {}
    _decision_payload(_compaction_state(), payload_out=raw)
    assert GUIDANCE_KEY in raw
    before = len(json.dumps(raw, ensure_ascii=False))
    for aggressive, mode, target in (
        (False, "proactive", 100_000), (False, "proactive", 2_500),
        (True, "reactive", 2_500), (True, "reactive", 1_200),
    ):
        result = compact_planner_payload(
            raw, target_tokens=target, system_tokens=200, tool_tokens=100,
            aggressive=aggressive, mode=mode,
        )
        assert result.after_chars <= before
        assert result.after_chars <= result.before_chars
        json.loads(result.serialized)


def test_denial_preview_survives_folding_of_projected_history():
    raw: dict[str, Any] = {}
    _decision_payload(_compaction_state(), payload_out=raw)
    result = compact_planner_payload(
        raw, target_tokens=2_500, system_tokens=200, tool_tokens=100,
        aggressive=True, mode="reactive",
    )
    assert result.compacted
    assert result.after_chars < result.before_chars
    assert "DENIED-NOTE-" in result.serialized


# --------------------------------------------------------------------------- source


def test_builders_do_not_modify_their_inputs():
    summary = _full_summary(final_text="f" * 5000, error="e" * 5000)
    state = _state(summary)
    spec = ObjectiveSpec("Inventory of a bakery catalog", metadata={"owner": "shop"})
    snapshot = (copy.deepcopy(summary), copy.deepcopy(state), copy.deepcopy(spec))
    _decision_payload(state, spec)
    _finalize_payload(state, spec)
    assert (summary, state, spec) == snapshot


def test_projection_bounds_probe_assets_ids_and_activities():
    probe_urls = tuple(
        f"https://bank.example/api/notices/search?keyword=p{i}" for i in range(150)
    ) + tuple(f"https://bank.example/api/r{i}" for i in range(30))
    tx_ids = tuple(f"call_{i:03d}" for i in range(120))
    ev_ids = tuple(f"ev_{i:03d}" for i in range(80))
    acts = tuple(_act(f"ok_{i}", ToolStatus.OK) for i in range(25)) + (
        _act("err_1", ToolStatus.ERROR, "failed"),
        _act("err_2", ToolStatus.TIMEOUT, "timed out"),
    )
    summary = _summary(
        discovered_assets=probe_urls,
        transaction_ids=tx_ids,
        evidence_ids=ev_ids,
        tool_activities=acts,
    )
    data, omitted = _project_summary(summary)
    assert omitted is True
    assert len(data["discovered_assets"]) == 20
    assert data["discovered_assets"][0] == "https://bank.example/api/notices/search"
    assert len(data["transaction_ids"]) == 20
    assert data["transaction_ids"][0] == "call_000"
    assert len(data["evidence_ids"]) == 20
    assert data["evidence_ids"][0] == "ev_000"
    assert len(data["tool_activities"]) == 20
    act_ids = {a["call_id"] for a in data["tool_activities"]}
    assert {"err_1", "err_2"} <= act_ids


def test_projection_skips_malformed_discovered_asset_url():
    summary = _summary(discovered_assets=("https://[", "https://bank.example/api/a"))
    data, omitted = _project_summary(summary)
    assert data["discovered_assets"] == ["https://bank.example/api/a"]
    assert omitted is True


@pytest.mark.parametrize(
    "bad", ["http://example.com:99999/a", "http://example.com:abc/a", "https://[::1/a"],
)
def test_projection_skips_discovered_asset_with_invalid_port(bad):
    summary = _summary(discovered_assets=(bad, "https://bank.example/api/a"))
    data, omitted = _project_summary(summary)
    assert data["discovered_assets"] == ["https://bank.example/api/a"]
    assert omitted is True



def test_planner_projection_withholds_the_javascript_body_digest():
    summary = _full_summary(observed_js_captures=(
        BolaJsCapture("t9", "https://shop.example.test/app.js", "b" * 64),
    ))
    assert _planner_summary(summary)["observed_js_captures"] == [
        {"transaction_id": "t9", "url": "https://shop.example.test/app.js"},
    ]
