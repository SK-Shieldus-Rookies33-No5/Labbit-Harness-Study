"""Iteration 16 slice P1: the lineage-only advisory SQLi input queue and its guidance.

Contract owner: `planner/input_queue.py` (`build_sqli_input_queue`, `classify_value`,
`restrict_intent_ids`) and its wiring in `planner/iterative.build_decision_messages` /
`planner/lineage_payload.py`. If this breaks, the planner of a lineage SQLi round either loses its
host-ranked input queue (and goes back to choosing inputs by prose salience), or receives a value,
a redacted parameter, a token-shaped path or name, or a test attribution the host cannot back.

Expected values come from the fixed input states written here and from the design text
(iteration16-p1-revised.md sections 1-4 and the four Astra 6.2 fixes), never from the builder's
own output. Scripted fixtures only: nothing here shows how a real provider model reacts to the
queue.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import replace
from pathlib import Path

import lineage_fakes as fx
import pytest
from test_intent_lineage_w2a import LINEAGE_PROMPTS, LSPEC, ORACLE_OVERRIDE, _pair
from test_sqli_coverage_archives import _spec as _sqli_coverage_spec

from base_harness.config import LoopLimits
from base_harness.context_compaction import compact_planner_payload
from base_harness.planner import frontier, input_queue
from base_harness.planner.input_queue import (
    CONTEXTS,
    LOCATIONS,
    MAX_SERIALIZED_BYTES,
    METHODS,
    SCOPE_SENTENCE,
    SOURCES,
    TESTED,
    VALUE_KINDS,
    VERDICTS,
    build_sqli_input_queue,
    classify_value,
    restrict_intent_ids,
)
from base_harness.planner.iterative import build_decision_messages, compute_budgets
from base_harness.planner.lineage_payload import LineagePayloadBuilder
from base_harness.prompts import load_prompt
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    EvidenceRef,
    ExplorationState,
    Finding,
    IntentExecutionSummary,
    ScopeSpec,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
    XssInputCandidate,
)
from base_harness.worker_profiles import load_snapshot, restrict_snapshot

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://app.example.test"
SCOPE = ScopeSpec(allowed_hosts=("app.example.test",), target_urls=(ORIGIN + "/",))
OK = ToolStatus.OK


def _act(call_id, tool, target="", status=OK):
    return ToolActivitySummary(call_id, tool, status, target)


def _summary(intent_id, *activities, findings=(), round_index=1, **fields):
    return IntentExecutionSummary(
        intent_id=intent_id, worker_run_id=f"w-{intent_id}", round_index=round_index,
        intent="work", target="", stop_reason=StopReason.COMPLETED, final_text="done",
        steps=1, tool_calls=len(activities), tool_activities=activities, findings=findings,
        **fields,
    )


def _state(*summaries, **fields):
    return ExplorationState(run_id="run-p1", summaries=summaries, **fields)


def _finding(target, verdict=Verdict.REVIEW, evidence=()):
    return Finding(
        check="sqli", verdict=verdict, title="t", target=target, rationale="r",
        evidence=tuple(EvidenceRef(call_id=c) for c in evidence),
    )


def _queue(state, **kw):
    return build_sqli_input_queue(state, SCOPE, **kw)


def _rows(queue):
    return [(u["template"], u["parameter"], u["tested"]) for u in queue["units"]]


# --------------------------------------------------------------------------- (a) ranking


def test_a_untested_text_input_ranks_before_a_tested_template():
    state = _state(
        _summary("i_items", _act("c1", "http_request", ORIGIN + "/items?page=2"),
                 _act("c2", "sqlmap_sqli_scan", ORIGIN + "/items")),
        _summary("i_search", _act("c3", "http_request", ORIGIN + "/search?term=red%20shoes")),
    )
    queue = _queue(state)
    assert _rows(queue) == [("/search", "term", "none"), ("/items", "page", "template")]
    assert queue["units"][0]["value_kind"] == "text"
    assert queue["units"][1]["value_kind"] == "number"
    assert queue["units"][1]["template_tests"] == 1
    assert queue["units"][1]["tested_intent_ids"] == ["i_items"]
    assert (queue["unit_count"], queue["untested_count"], queue["omitted_count"]) == (2, 1, 0)
    # Pair: once both templates are tested nothing is untested (an always-"none" builder fails).
    both = _state(*state.summaries, _summary(
        "i_scan", _act("c4", "sqlmap_sqli_scan", ORIGIN + "/search?term=x")))
    assert _queue(both)["untested_count"] == 0
    assert {u["tested"] for u in _queue(both)["units"]} == {"template"}


def test_a_failed_or_untargeted_test_call_does_not_mark_the_template():
    state = _state(_summary(
        "i1", _act("c1", "http_request", ORIGIN + "/items?page=2"),
        _act("c2", "sqlmap_sqli_scan", ORIGIN + "/items", ToolStatus.ERROR),
        _act("c3", "sqli_verify", ""),
    ))
    assert _rows(_queue(state)) == [("/items", "page", "none")]


# --------------------------------------------------------------------------- (b) breadth


def test_b_each_template_contributes_one_unit_before_any_contributes_a_second():
    state = _state(_summary(
        "i1",
        _act("c1", "http_request", ORIGIN + "/a?z=5&y=plain&x=hello%20there"),
        _act("c2", "http_request", ORIGIN + "/b?w=plain"),
    ))
    assert [(t, p) for t, p, _ in _rows(_queue(state))] == [
        ("/a", "x"), ("/b", "w"), ("/a", "y"), ("/a", "z"),
    ]


# --------------------------------------------------------------------------- (c) T1/T2 guard


def _t2_state(*activities, evidence=()):
    return _state(
        _summary("i_req", _act("c0", "http_request", ORIGIN + "/c?k=v")),
        _summary("i_t2", *activities, findings=(_finding(ORIGIN + "/c", evidence=evidence),)),
    )


def test_c_review_finding_without_a_sqli_tool_leaves_the_template_untested():
    unit = _queue(_t2_state(_act("r1", "report_finding")))["units"][0]
    assert unit["tested"] == "none" and unit["template_tests"] == 0
    assert "tested_intent_ids" not in unit and "last_verdict" not in unit


def test_c_unlinked_finding_beside_a_baseline_form_scan_leaves_the_template_untested():
    # Astra R2 fix 4: co-occurrence with a SQLi tool activity is not a link.
    unit = _queue(_t2_state(_act("s1", "sqlmap_sqli_scan", "")))["units"][0]
    assert unit["tested"] == "none" and unit["template_tests"] == 0
    assert "tested_intent_ids" not in unit and "last_verdict" not in unit
    # Pair: the same finding citing that call is linked and marks the template.
    linked = _queue(_t2_state(_act("s1", "sqlmap_sqli_scan", ""), evidence=("s1",)))
    assert linked["units"][0]["tested"] == "template"


def test_c_linked_finding_carries_its_verdict():
    unit = _queue(_t2_state(_act("s1", "sqlmap_sqli_scan", ""), evidence=("s1",)))["units"][0]
    assert unit["tested"] == "template" and unit["last_verdict"] == "REVIEW"
    oracle = _queue(_t2_state(_act("o1", "pentest_oracle", ""), evidence=("o1",)))["units"][0]
    assert oracle["last_verdict"] == "REVIEW"


def test_c_unlinked_finding_stays_untested_whatever_else_the_summary_ran():
    for others in (
        (_act("x", "report_finding"),), (_act("x", "sqli_review_captures"),),
        (_act("p", "sqli_plan"),), (),
    ):
        state = _t2_state(_act("s1", "sqli_verify", ""), *others)
        assert _queue(state)["units"][0]["tested"] == "none", others
    # A citation of a call that is not a SQLi test or oracle activity is not a link either.
    cited = _queue(_t2_state(_act("s1", "sqli_verify", ""), _act("h1", "http_request"),
                             evidence=("h1",)))
    assert cited["units"][0]["tested"] == "none"


def test_r2_unlinked_finding_does_not_mark_a_different_template_by_co_occurrence():
    state = _state(
        _summary("i_req", _act("c0", "http_request", ORIGIN + "/c?k=v"),
                 _act("c1", "http_request", ORIGIN + "/a?n=1")),
        _summary("i_t2", _act("s1", "sqlmap_sqli_scan", ORIGIN + "/a"),
                 findings=(_finding(ORIGIN + "/c", verdict=Verdict.FAIL),)),
    )
    queue = _queue(state)
    assert _rows(queue) == [("/c", "k", "none"), ("/a", "n", "template")]
    assert "last_verdict" not in queue["units"][1]
    # Pair: the finding that cites the scan's call ID marks /c and carries its verdict.
    linked = _state(state.summaries[0], replace(state.summaries[1], findings=(
        _finding(ORIGIN + "/c", verdict=Verdict.FAIL, evidence=("s1",)),)))
    rows = {u["template"]: u for u in _queue(linked)["units"]}
    assert rows["/c"]["tested"] == "template" and rows["/c"]["last_verdict"] == "FAIL"


def test_c_non_sqli_finding_never_marks_a_template():
    state = _state(
        _summary("i_req", _act("c0", "http_request", ORIGIN + "/c?k=v")),
        _summary("i_x", _act("s1", "sqlmap_sqli_scan", ""), findings=(replace(
            _finding(ORIGIN + "/c", evidence=("s1",)), check="xss"),)),
    )
    assert _rows(_queue(state)) == [("/c", "k", "none")]


# --------------------------------------------------------------------------- (d) privacy


CANARIES = ("CANARYQ1", "CANARYQ2", "CANARYQ3", "CANARYQ4", "CANARYQ5")


def test_d_no_value_and_no_unsafe_parameter_reaches_the_queue():
    url = (
        ORIGIN + f"/d?title={CANARIES[0]}&password={CANARIES[1]}"
        f"&q={CANARIES[2]}%5Bmasked%5D&a1b2c3d4e5f6g7h8={CANARIES[3]}&page={CANARIES[4]}"
    )
    queue = _queue(_state(_summary("i1", _act("c1", "http_request", url))))
    text = json.dumps(queue, ensure_ascii=False)
    for canary in CANARIES:
        assert canary not in text and canary.lower() not in text
    assert {u["parameter"] for u in queue["units"]} == {"title", "page"}
    assert queue["withheld_count"] == 3   # sensitive name, masked value, token-like name


def test_d_a_parameter_with_any_masked_observation_is_withheld():
    state = _state(_summary(
        "i1", _act("c1", "http_request", ORIGIN + "/d?q=plain&n=1"),
        _act("c2", "http_request", ORIGIN + "/d?q=[masked]&n=2"),
    ))
    queue = _queue(state)
    assert [u["parameter"] for u in queue["units"]] == ["n"]
    assert queue["withheld_count"] == 1


@pytest.mark.parametrize("marker", [
    "[masked]", "%5Bmasked%5D", "%255Bmasked%255D", "[REDACTED]", "***", "%3Credacted%3E",
])
def test_astra1_marker_after_character_256_is_still_withheld(marker):
    long_value = "a" * 300 + marker
    assert classify_value(long_value) == "masked"
    state = _state(_summary("i1", _act(
        "c1", "http_request", ORIGIN + f"/d?long={long_value}&keep=x")))
    queue = _queue(state)
    assert [u["parameter"] for u in queue["units"]] == ["keep"]
    assert queue["withheld_count"] == 1
    # Pair: the same length without the marker is classified and shown.
    clean = _queue(_state(_summary("i1", _act(
        "c1", "http_request", ORIGIN + "/d?long=" + "a" * 308 + "&keep=x"))))
    assert {u["parameter"] for u in clean["units"]} == {"long", "keep"}
    assert clean["withheld_count"] == 0


def test_astra1_markers_include_the_frontier_markers():
    assert set(frontier._MARKERS) <= set(input_queue.REDACTION_MARKERS)


@pytest.mark.parametrize("path", [
    "/files/AbCdEfGh12345678IjKl/view",       # rejected by frontier.normalize itself
    "/files/x7Kp_2mQ-9vRz_Lw3T-nB8y/view",    # separators hide the run from the frontier
    "/files/deadbeefcafebabe12/view",         # 16+ hexadecimal run
    "/share/eyJhbGciOiJIUzI1NiJ9/view",       # JWT prefix
    "/files/[masked]/view",                   # redaction marker in the raw path
    "/files/%5Bredacted%5D/view",             # percent-encoded marker
    "/" + "/".join(["catalogue"] * 17),       # template longer than 160 characters
])
def test_astra2_redacted_or_token_like_paths_are_withheld(path):
    state = _state(_summary("i1", _act("c1", "http_request", ORIGIN + path + "?q=x")))
    queue = _queue(state)
    assert queue["units"] == [] and queue["withheld_count"] == 1, path


@pytest.mark.parametrize("path", [
    "/files/%255Bmasked%255D/view",           # doubly encoded marker
    "/files/%25255Bredacted%25255D/view",     # triply encoded marker
    "/files/%2525252525252541/view",          # deeper than the decoding bound: fail closed
])
def test_r2_multiply_encoded_path_markers_are_withheld(path):
    for url in (ORIGIN + path + "?q=x", ORIGIN + "/app#" + path):
        queue = _queue(_state(_summary("i1", _act("c1", "http_request", url))))
        assert queue["units"] == [] and queue["withheld_count"] == 1, url
        assert "masked" not in json.dumps(queue) and "%25" not in json.dumps(queue), url
    # Pair: a singly encoded ordinary segment is still a template.
    clean = _queue(_state(_summary("i1", _act("c1", "http_request", ORIGIN + "/a%2Db?q=x"))))
    assert [u["parameter"] for u in clean["units"]] == ["q"] and clean["withheld_count"] == 0


@pytest.mark.parametrize("marker", ["[masked]", "%5Bmasked%5D", "%255Bredacted%255D", "***"])
def test_r2_candidate_url_with_a_marker_after_300_characters_is_withheld(marker):
    def queue_for(url):
        return _queue(_state(
            _summary("i_b", _act("c1", "http_request", ORIGIN + "/other?z=1")),
            input_candidates=(XssInputCandidate(
                "cand-1", "post", url, "form_body", "comment", True, source_intent_id="i_b"),),
        ))
    masked = queue_for(ORIGIN + "/form?ref=" + "a" * 320 + marker)
    assert [u["parameter"] for u in masked["units"]] == ["z"]
    assert masked["withheld_count"] == 1
    clean = queue_for(ORIGIN + "/form?ref=" + "a" * 330)
    assert {u["parameter"] for u in clean["units"]} == {"z", "comment"}
    assert clean["withheld_count"] == 0


def test_r2_masked_url_over_2048_characters_suppresses_an_earlier_clean_observation():
    masked_url = ORIGIN + "/d?q=" + "a" * 2100 + "[masked]&n=2"
    assert len(masked_url) > input_queue.MAX_URL_CHARS
    state = _state(
        _summary("i1", _act("c1", "http_request", ORIGIN + "/d?q=plain&n=1")),
        _summary("i2", _act("c2", "http_request", masked_url)),
    )
    queue = _queue(state)
    assert [u["parameter"] for u in queue["units"]] == ["n"]
    assert queue["withheld_count"] == 1
    # Pair: an oversize clean URL neither withholds nor adds an observation.
    clean = _queue(_state(state.summaries[0], _summary("i2", _act(
        "c2", "http_request", ORIGIN + "/d?q=" + "a" * 2100 + "&extra=1"))))
    assert {u["parameter"] for u in clean["units"]} == {"q", "n"}
    assert clean["withheld_count"] == 0


@pytest.mark.parametrize(("clean_url", "masked_url", "template"), [
    # A non-route fragment is ignored by the template, however long.
    ("/d?q=plain&n=1", "/d?q=[masked]&n=2#" + "z" * 2100, "/d"),
    # A hash route's own query is ignored by the template, however long.
    ("/?q=plain&n=1#/route", "/?q=[masked]&n=2#/route?pad=" + "z" * 2100, "/#/route"),
    ("/?q=plain&n=1#!/route", "/?q=[masked]&n=2#!/route?pad=" + "z" * 2100, "/#/route"),
])
def test_r3_masked_url_with_a_long_fragment_suppresses_an_earlier_clean_observation(
    clean_url, masked_url, template,
):
    masked_url = ORIGIN + masked_url
    assert len(masked_url) > input_queue.MAX_URL_CHARS
    first = _summary("i1", _act("c1", "http_request", ORIGIN + clean_url))
    queue = _queue(_state(first, _summary("i2", _act("c2", "http_request", masked_url))))
    assert [(u["template"], u["parameter"]) for u in queue["units"]] == [(template, "n")]
    assert queue["withheld_count"] == 1
    # Pair: the same long fragment with a clean value neither withholds nor adds an observation.
    clean = _queue(_state(first, _summary("i2", _act(
        "c2", "http_request", masked_url.replace("[masked]", "other")))))
    assert {(u["template"], u["parameter"]) for u in clean["units"]} == {
        (template, "q"), (template, "n")}
    assert clean["withheld_count"] == 0


def test_r3_marker_in_a_long_hash_route_query_is_withheld():
    queue = _queue(_state(
        _summary("i1", _act("c1", "http_request", ORIGIN + "/?n=1#/route?q=plain")),
        _summary("i2", _act("c2", "http_request", ORIGIN + "/?n=2#/route?q=[masked]&pad="
                                                   + "z" * 2100)),
    ))
    assert [(u["template"], u["parameter"]) for u in queue["units"]] == [("/#/route", "n")]
    assert queue["withheld_count"] == 1
    assert "plain" not in json.dumps(queue) and "masked" not in json.dumps(queue)


TOKEN = "tok1234abcd5678ef"   # 17-character run mixing letters and digits


@pytest.mark.parametrize(("token_url", "clean_url", "template"), [
    # Anchor (a non-route fragment): the frontier accepts the URL and ignores the anchor.
    ("/d?q=x#" + TOKEN, "/d?q=x#reviews", "/d"),
    ("/d?q=x#section-" + TOKEN, "/d?q=x#section-reviews", "/d"),
    # Hash-route query: the frontier keeps the route path and drops the route's own query.
    ("/?q=x#/route?t=" + TOKEN, "/?q=x#/route?tab=reviews", "/#/route"),
    ("/?q=x#!/route?t=" + TOKEN, "/?q=x#!/route?tab=reviews", "/#/route"),
    # Percent-encoded token in the fragment.
    ("/d?q=x#%74ok1234abcd5678ef", "/d?q=x#%72eviews", "/d"),
])
def test_r4_token_like_fragment_is_withheld_when_the_frontier_accepts_the_url(
    token_url, clean_url, template,
):
    queue = _queue(_state(_summary("i1", _act("c1", "http_request", ORIGIN + token_url))))
    assert queue["units"] == [] and queue["withheld_count"] == 1, token_url
    assert TOKEN not in json.dumps(queue)
    # Pair: an ordinary anchor or hash-route query keeps q and withholds nothing.
    clean = _queue(_state(_summary("i1", _act("c1", "http_request", ORIGIN + clean_url))))
    assert [(u["template"], u["parameter"]) for u in clean["units"]] == [(template, "q")]
    assert clean["withheld_count"] == 0


@pytest.mark.parametrize("fragment", [
    "z" * 2100 + TOKEN,
    TOKEN + "z" * 2100,
    "/route?pad=" + "z" * 2100 + "&t=" + TOKEN,
])
def test_r4_token_like_run_in_an_anchor_over_2048_characters_is_withheld(fragment):
    url = ORIGIN + "/d?q=x#" + fragment
    assert len(url) > input_queue.MAX_URL_CHARS
    first = _summary("i1", _act("c1", "http_request", ORIGIN + "/d?n=1"))
    queue = _queue(_state(first, _summary("i2", _act("c2", "http_request", url))))
    assert [u["parameter"] for u in queue["units"]] == ["n"]
    assert queue["withheld_count"] >= 1 and TOKEN not in json.dumps(queue)
    # Pair: the same long anchor without the token withholds nothing.
    clean = _queue(_state(first, _summary("i2", _act(
        "c2", "http_request", url.replace(TOKEN, "")))))
    assert clean["withheld_count"] == 0


def test_astra2_identifier_segments_and_out_of_scope_urls():
    state = _state(_summary(
        "i1",
        _act("c1", "http_request", ORIGIN + "/orders/123e4567-e89b-12d3-a456-426614174000?v=1"),
        _act("c2", "http_request", ORIGIN + "/blob/" + "ab" * 16 + "?v=1"),
        _act("c3", "http_request", "https://other.example.test/x/AbCdEfGh12345678IjKl?v=1"),
        _act("c4", "http_request", ORIGIN + "/static/app.js?v=1"),
    ))
    queue = _queue(state)
    assert sorted(u["template"] for u in queue["units"]) == ["/blob/{id}", "/orders/{id}"]
    assert queue["withheld_count"] == 0


# --------------------------------------------------------------------------- (e) vocabulary


def test_e_classify_value_table():
    table = {
        "": "empty", "42": "number", "-3.5": "number", "TRUE": "boolean", "false": "boolean",
        "2026-12-09": "date", "2026-12-09T10:00:00Z": "date",
        "123e4567-e89b-12d3-a456-426614174000": "opaque", "deadbeefdeadbeef": "opaque",
        "eyJhbGciOiJIUzI1NiJ9": "opaque", "abc123def456ghi789": "opaque",
        "red shoes": "text", "red+shoes": "text", "caf%C3%A9": "text", "검색": "text",
        "name": "word", "price_asc": "word", "[masked]": "masked", "x***y": "masked",
    }
    assert {value: classify_value(value) for value in table} == table
    assert set(table.values()) <= set(VALUE_KINDS)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def test_e_every_string_is_closed_or_of_a_checked_shape():
    state = _state(
        _summary("i_a", _act("c1", "http_request", ORIGIN + "/a/7?x=hi%20there&y=2"),
                 _act("c2", "sqli_verify", ORIGIN + "/a/9"),
                 findings=(_finding(ORIGIN + "/a/9", Verdict.PASS, ("c2",)),)),
        _summary("i_b", _act("c3", "browser_login"), discoveries=()),
        input_candidates=(XssInputCandidate(
            "cand-1", "post", ORIGIN + "/form", "form_body", "comment", True,
            source_intent_id="i_b"),),
    )
    queue = _queue(state)
    keys = {"scope", "units", "unit_count", "untested_count", "omitted_count", "withheld_count",
            "template", "context", "location", "parameter", "value_kind", "source", "tested",
            "template_tests", "method", "last_verdict", "tested_intent_ids"}
    closed = {*TESTED, *VALUE_KINDS, *SOURCES, *LOCATIONS, *CONTEXTS, *METHODS, *VERDICTS,
              SCOPE_SENTENCE, *keys}
    shaped = re.compile(r"(/[^\s?=&]*)|[A-Za-z_][A-Za-z0-9_-]{0,63}")
    for text in _strings(queue):
        assert text in closed or shaped.fullmatch(text), text
    form = next(u for u in queue["units"] if u["parameter"] == "comment")
    assert (form["location"], form["method"], form["source"], form["value_kind"],
            form["context"]) == ("form", "POST", "candidate", "unknown", "authenticated")
    tested = next(u for u in queue["units"] if u["template"] == "/a/{id}")
    assert tested["last_verdict"] == "PASS"


# --------------------------------------------------------------------------- (f) determinism


def test_f_same_state_gives_equal_bytes():
    state = _state(_summary("i1", _act("c1", "http_request", ORIGIN + "/a?x=1&y=two")))
    first = json.dumps(_queue(state), ensure_ascii=False)
    assert first == json.dumps(_queue(state), ensure_ascii=False)
    # No stored-state decoder exists for ExplorationState (engine/run_state rebuilds it from
    # the run database), so the to_jsonable round trip of design 7(f) is not exercised here.


# --------------------------------------------------------------------------- (i) size, Astra 4


def _wide_state(count, segment="catalogue"):
    words = ("alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel")
    activities = []
    for index in range(count):
        tag = f"{words[index % 8]}{words[index // 8]}"
        name = (f"f{tag}_" + "_".join(words[(index + k) % 8] for k in range(9)))[:64]
        template = "/" + "/".join([segment] * 14) + f"/{tag}"
        assert len(name) == 64 and len(template) <= 160
        activities.append(_act(f"c{index}", "http_request", f"{ORIGIN}{template}?{name}=v"))
    return _state(_summary("i_wide", *activities))


def test_astra4_queue_is_bounded_to_20_units_and_4096_utf8_bytes():
    queue = _queue(_wide_state(60))
    size = len(json.dumps(queue, ensure_ascii=False).encode("utf-8"))
    assert MAX_SERIALIZED_BYTES == 4096
    assert size <= 4096
    assert queue["unit_count"] == 60
    assert len(queue["units"]) + queue["omitted_count"] == 60
    assert 0 < len(queue["units"]) < 20   # the byte cap, not only the count cap, applied
    # Tight: the units are near-equal in size, so one more tail unit would not have fit.
    unit = len(json.dumps(queue["units"][-1], ensure_ascii=False).encode("utf-8"))
    assert size + unit + 2 > 4096


def test_astra4_byte_cap_counts_utf8_bytes_not_characters():
    korean = _queue(_wide_state(30, segment="검색검색검색"))
    text = json.dumps(korean, ensure_ascii=False)
    assert "검색" in text
    assert len(text) <= 4096 < len(text.encode("utf-8")) + len(
        json.dumps(korean["units"][-1], ensure_ascii=False).encode("utf-8")) + 2
    assert len(text.encode("utf-8")) <= 4096


def test_astra4_small_units_are_capped_by_count():
    state = _state(_summary("i1", *(
        _act(f"c{n}", "http_request", f"{ORIGIN}/p{chr(97 + n % 26)}{chr(97 + n // 26)}?q=v")
        for n in range(60)
    )))
    queue = _queue(state)
    assert (len(queue["units"]), queue["omitted_count"], queue["unit_count"]) == (20, 40, 60)
    with pytest.raises(ValueError):
        _queue(state, limit=21)


# --------------------------------------------------------------------------- (g) gating


GENERAL_ONLY = restrict_snapshot(load_snapshot(), ("general",))


def _build(spec, state=None, *, snapshot=None, builder=None):
    state = state or fx.state_round6()
    x, h = _pair()
    lineage = spec.constraints.context_mode == CONTEXT_MODE_INTENT_LINEAGE
    messages = build_decision_messages(
        spec, state, fx.fixture_registry(), LoopLimits(), 6,
        compute_budgets(spec, state, None, None, None), snapshot=snapshot,
        intent_context=x if lineage else None, lineage_handoff=h if lineage else None,
        payload_builder=builder or fx.FakePayloadBuilder(),
        prompt_names=LINEAGE_PROMPTS if lineage else None,
        card_overrides=ORACLE_OVERRIDE if lineage else None,
    )
    return json.loads(messages[1].content)


def test_g_legacy_sqli_round_has_no_queue_and_the_legacy_guidance():
    payload = _build(fx.SPEC)
    assert payload["sqli_guidance"] == load_prompt("planner/sqli_guidance.md")
    assert "sqli_input_queue" not in payload


def test_g_lineage_sqli_round_has_the_queue_and_the_variant_guidance():
    payload = _build(LSPEC)
    assert payload["sqli_guidance"] == load_prompt("planner/sqli_guidance_lineage.md")
    queue = payload["sqli_input_queue"]
    assert queue["scope"] == SCOPE_SENTENCE and queue["units"] == []   # round 6 has no query
    keys = list(payload)
    assert keys.index("sqli_guidance") < keys.index("intent_ledger") < keys.index(
        "sqli_input_queue")


def test_g_lineage_without_sqli_dispatchable_has_neither():
    payload = _build(LSPEC, snapshot=GENERAL_ONLY)
    assert "sqli_guidance" not in payload and "sqli_input_queue" not in payload


def test_g_lineage_with_declared_coverage_has_the_variant_and_no_queue():
    cov = _sqli_coverage_spec(fx.ORIGIN, "/api/notices/search", "bank.example")
    spec = replace(LSPEC, criteria=cov.criteria, metadata={
        **cov.metadata, "planner_guidance": "sqli"})
    payload = _build(spec)
    assert "sqli_coverage_status" in payload
    assert payload["sqli_guidance"] == load_prompt("planner/sqli_guidance_lineage.md")
    assert "sqli_input_queue" not in payload


def test_g_production_builder_keeps_only_intent_ids_the_payload_shows():
    state = replace(fx.state_round6(), summaries=(
        *fx.state_round6().summaries[:1],
        replace(fx.state_round6().summaries[1], tool_activities=(
            *fx.state_round6().summaries[1].tool_activities,
            _act("call_30", "http_request", fx.SEARCH + "?q=books"),
        )),
    ))
    payload = _build(LSPEC, state, builder=LineagePayloadBuilder())
    unit = payload["sqli_input_queue"]["units"][0]
    assert (unit["template"], unit["parameter"], unit["tested"]) == (
        "/api/notices/search", "q", "template")
    assert unit["tested_intent_ids"] == ["r5_params_notices"]
    assert unit["template_tests"] == 1


def test_g_restrict_intent_ids_drops_ids_the_payload_does_not_show():
    queue = {"units": [{"tested_intent_ids": ["a", "b"]}, {"tested_intent_ids": ["c"]},
                       {"tested": "none"}], "unit_count": 3}
    assert restrict_intent_ids(queue, {"b"}) == {
        "units": [{"tested_intent_ids": ["b"]}, {}, {"tested": "none"}], "unit_count": 3}
    assert queue["units"][0]["tested_intent_ids"] == ["a", "b"]   # not mutated


# --------------------------------------------------------------------------- (h) compaction


@pytest.mark.parametrize("mode", ["proactive", "reactive"])
@pytest.mark.parametrize("aggressive", [False, True])
def test_h_compaction_keeps_the_queue_byte_equal(mode, aggressive):
    payload = _build(LSPEC)
    payload["sqli_input_queue"] = _queue(_wide_state(60))
    before = json.dumps(payload["sqli_input_queue"], ensure_ascii=False)
    assert len(before.encode("utf-8")) <= MAX_SERIALIZED_BYTES
    result = compact_planner_payload(payload, target_tokens=1_500, aggressive=aggressive,
                                     mode=mode)
    after = json.loads(result.serialized)
    assert json.dumps(after["sqli_input_queue"], ensure_ascii=False) == before


# --------------------------------------------------------------------------- (j) prompt


def test_j_variant_prompt_content_and_bounds():
    path = ROOT / "prompts" / "planner" / "sqli_guidance_lineage.md"
    raw = path.read_bytes()
    text = load_prompt("planner/sqli_guidance_lineage.md")
    assert len(raw) <= 4096
    for term in ("sqlmap_sqli_scan", "sqli_input_queue", "tested_intent_ids", "intent_ledger",
                 "sqli_coverage_status", "prior_intent_refs"):
        assert term in text, term
    for removed in ("prior_summaries", "executed_intent_ids"):
        assert removed not in text
    assert "://" not in text and "bank.example" not in text
    # The legacy file is the I1 baseline and stays as it was.
    legacy = load_prompt("planner/sqli_guidance.md")
    assert "sqli_input_queue" not in legacy and "from prior_summaries" in legacy


def test_j_changelog_and_readme_name_the_variant():
    changelog = (ROOT / "prompts" / "CHANGELOG.md").read_text("utf-8")
    entry = changelog[changelog.index("## 2026-12-09 (Iter16 P1)"):]
    entry = entry[: entry.index("\n## ", 1)]
    assert "prompts/planner/sqli_guidance_lineage.md" in entry
    assert "sqli_input_queue" in entry
    assert "planner/sqli_guidance_lineage.md" in (ROOT / "prompts" / "README.md").read_text(
        "utf-8")


def test_input_queue_imports_only_frontier_types_and_stdlib():
    tree = ast.parse((ROOT / "src/base_harness/planner/input_queue.py").read_text("utf-8"))
    internal = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("base_harness"):
            internal.add(node.module)
        elif isinstance(node, ast.ImportFrom) and node.level:
            internal.add("." + (node.module or ""))
        elif isinstance(node, ast.Import):
            internal.update(a.name for a in node.names if a.name.startswith("base_harness"))
    assert internal == {"base_harness.planner.frontier", "base_harness.types"}
