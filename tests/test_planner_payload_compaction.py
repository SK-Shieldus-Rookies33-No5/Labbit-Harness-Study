"""Long-run planner state compaction: the C1-C6 ladder of the payload-bounding review.

Contract (review of HEAD 7d91229, planner-payload-bounding-review.md):
- a payload that fits is returned byte-for-byte (small runs keep their messages);
- sizing is on the wire form of the user message, the form the send gate measures (C4);
- embedded summary findings are deduplicated with owner IDs stamped on the top-level copy, and a
  top-level finding without an owning summary is never dropped (C1, H1, H8);
- findings and older summaries are compacted while the documented lookups stay (C2, C3, H2,
  H3, H6): intent_id, worker_run_id, round_index, the transaction_ids head, evidence call_ids,
  required_work_clean and non_ok_call_ids;
- the window shrinks step by step, then a terminal step bounds the payload at any run length,
  and an input that still does not fit fails closed (C5, C6).
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from test_planner_conditional_guidance import _registry

from base_harness.config import LoopLimits
from base_harness.context_compaction import (
    _compact_finding,
    _digest_summary,
    _history_metadata,
    _project_history,
    compact_finalize_payload,
    compact_planner_payload,
    estimate_client_input_tokens,
    estimate_message_content_tokens,
    estimate_tokens,
)
from base_harness.errors import PlannerError
from base_harness.planner import iterative
from base_harness.planner.iterative import (
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
)
from base_harness.types import (
    DiscoveredAsset,
    EvidenceRef,
    ExplorationState,
    Finding,
    IntentExecutionSummary,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    StopReason,
    ToolActivitySummary,
    ToolStatus,
    Verdict,
)

SPEC = ObjectiveSpec("쇼핑몰 웹 애플리케이션의 접근 통제와 입력 검증 점검")
ROUND47_BUDGET = 491_512
KOREAN = "관리자 페이지 접근 통제를 확인했고 응답 본문에 다른 사용자의 주문 정보가 포함되었다. "
QUOTED = '{"order_id": "A\\1", "name": "\"홍길동\"", "items": ["\"빵\"", "\\우유"]}\n'


def _evidence(r: int, k: int, n: int) -> EvidenceRef:
    return EvidenceRef(
        call_id=f"tx-{r}-{k}-{n}",
        note=KOREAN[:40],
        field="/response/body/text",
        quote=QUOTED[:60],
    )


def _finding(r: int, k: int, n: int, verdict: Verdict) -> Finding:
    return Finding(
        check=f"bola_order_read_r{r}_{k}_{n}: 주문 상세 조회",
        verdict=verdict,
        title=("주문 상세 API의 객체 수준 인가 누락 가능성 " * 2)[:60],
        target=f"https://shop.example.test/api/orders/{r}{k}{n}?view=detail",
        rationale=(KOREAN * 2)[:150],
        evidence=tuple(_evidence(r, k, m) for m in range(3)),
        remediation=KOREAN[:40],
        reason_code="BOLA_READ_REVIEW" if verdict is Verdict.REVIEW else f"CODE_{verdict}",
        missing_evidence=tuple(KOREAN[:50] for _ in range(2)),
        limitations=(KOREAN[:50],),
        next_checks=tuple(KOREAN[:50] for _ in range(2)),
        confirmed_impact=KOREAN[:20],
        potential_impact=KOREAN[:20],
    )


def _activities(r: int, k: int) -> tuple[ToolActivitySummary, ...]:
    rows = []
    for n in range(8):
        status = ToolStatus.BLOCKED if n == 7 else ToolStatus.ERROR if n == 6 else ToolStatus.OK
        rows.append(ToolActivitySummary(
            f"tx-{r}-{k}-{n}", "http_request", status,
            f"https://shop.example.test/api/orders/{r}{k}{n}",
            "" if status is ToolStatus.OK else "blocked by policy [scope_denied]",
        ))
    return tuple(rows)


def _summary(r: int, k: int, findings: tuple[Finding, ...]) -> IntentExecutionSummary:
    return IntentExecutionSummary(
        intent_id=f"r{r}-i{k}",
        worker_run_id=f"w{r}-{k}",
        round_index=r,
        intent=(f"{r}라운드 {k}번 작업: " + KOREAN)[:60],
        target=f"https://shop.example.test/api/orders?page={r}",
        stop_reason=StopReason.MAX_STEPS if k == 2 else StopReason.COMPLETED,
        final_text=(KOREAN + QUOTED) * 2,
        steps=12,
        tool_calls=8,
        tool_activities=_activities(r, k),
        findings=findings,
        evidence_ids=tuple(f"tx-{r}-{k}-{n}" for n in range(5)),
        transaction_ids=tuple(f"tx-{r}-{k}-{n}" for n in range(8)),
        discovered_assets=tuple(
            f"https://shop.example.test/api/r{r}/k{k}/asset{n}" for n in range(2)
        ),
        error=(f"워커 오류 {r}: " + QUOTED * 8) if r % 10 == 0 and k == 0 else "",
        progressed=True,
        tool_error_count=1,
    )


def _long_run_state(
    rounds: int, summaries: int, findings: int, *, orphans: tuple[Finding, ...] = ()
) -> ExplorationState:
    """`summaries` worker summaries over `rounds` rounds carrying `findings` findings.

    Every summary finding is also a top-level finding (the a78e13ee shape); `orphans`
    are top-level findings no summary owns.
    """
    per_round = [summaries // rounds + (1 if r < summaries % rounds else 0) for r in range(rounds)]
    extra = findings - summaries
    built: list[IntentExecutionSummary] = []
    decisions = []
    for r, count in enumerate(per_round, start=1):
        intents = []
        for k in range(count):
            n_findings = 1 + (1 if extra > 0 else 0)
            extra -= n_findings - 1
            verdict_of = (Verdict.FAIL, Verdict.REVIEW, Verdict.PASS)
            owned = tuple(
                _finding(r, k, n, verdict_of[(len(built) + n) % 3]) for n in range(n_findings)
            )
            built.append(_summary(r, k, owned))
            intents.append(IntentTask(
                id=f"r{r}-i{k}", intent="work", task="work", instructions="do",
                max_steps=12, max_tool_calls=25, tools=(),
            ))
        decisions.append(PlannerDecision(
            round_index=r, action=PlannerAction.CONTINUE,
            summary=(KOREAN * 4)[:300], intents=tuple(intents),
        ))
    top = tuple(f for s in built for f in s.findings) + orphans
    return ExplorationState(
        run_id="long-run", round_index=rounds, decisions=tuple(decisions),
        summaries=tuple(built), findings=top,
    )


def _payload(state: ExplorationState) -> dict[str, Any]:
    raw: dict[str, Any] = {}
    build_decision_messages(
        SPEC, state, _registry(), LoopLimits(), state.round_index + 1,
        compute_budgets(SPEC, state, None, None, None), payload_out=raw,
    )
    return raw


def _wire(result) -> int:
    return estimate_message_content_tokens("user", result.serialized)


def _check_lookups(original: dict[str, Any], compacted: dict[str, Any]) -> None:
    """Every documented lookup survives compaction (H1-H3, H6)."""
    findings = compacted["findings"]
    summaries = compacted["prior_summaries"]
    by_intent = {s["intent_id"]: s for s in summaries}
    for summary in summaries:
        source = next(
            s for s in original["prior_summaries"] if s["intent_id"] == summary["intent_id"]
        )
        assert summary["worker_run_id"] == source["worker_run_id"]
        assert summary["round_index"] == source["round_index"]
        assert summary["required_work_clean"] == source["required_work_clean"]
        assert summary["non_ok_call_ids"] == source["non_ok_call_ids"]
        assert summary["transaction_ids"] == source["transaction_ids"][: len(
            summary["transaction_ids"]
        )]
        assert len(summary["transaction_ids"]) >= 6
    call_ids = {
        ref["call_id"] for f in original["findings"] for ref in f.get("evidence") or ()
    }
    for finding in findings:
        assert finding["check"] and finding["verdict"]
        for ref in finding["evidence"]:
            assert ref["call_id"] in call_ids
            assert "quote" not in ref and "note" not in ref
        owner = by_intent.get(finding.get("intent_id"))
        if owner is not None:
            assert finding["worker_run_id"] == owner["worker_run_id"]
            assert finding["round_index"] == owner["round_index"]


def test_round47_state_compacts_far_below_budget_with_every_lookup():
    state = _long_run_state(47, 163, 183)
    payload = _payload(state)
    raw_bytes = len(json.dumps(payload, ensure_ascii=False).encode())
    assert len(payload["prior_summaries"]) == 163 and len(payload["findings"]) == 183
    # Every finding is sent twice before compaction: embedded and top level.
    assert sum(len(s["findings"]) for s in payload["prior_summaries"]) == 183
    assert raw_bytes > 1_300_000
    assert estimate_message_content_tokens("user", json.dumps(payload, ensure_ascii=False)) > (
        ROUND47_BUDGET
    )

    result = compact_planner_payload(
        payload, target_tokens=ROUND47_BUDGET, system_tokens=7_600, tool_tokens=900,
    )

    assert result.compacted and result.fits_budget
    assert result.strategy.startswith("history_digest")
    assert result.after_tokens_est == _wire(result) < 0.4 * ROUND47_BUDGET
    compacted = result.payload
    assert json.loads(result.serialized) == compacted
    # Nothing is dropped outright: every summary and finding is still listed.
    assert [s["intent_id"] for s in compacted["prior_summaries"]] == [
        s["intent_id"] for s in payload["prior_summaries"]
    ]
    assert len(compacted["findings"]) == 183
    assert all("findings" not in s for s in compacted["prior_summaries"])
    assert sum(s["finding_count"] for s in compacted["prior_summaries"]) == 183
    _check_lookups(payload, compacted)
    # Owner provenance is stamped on every finding (H1).
    for finding in compacted["findings"]:
        assert finding["intent_id"].startswith(f"r{finding['round_index']}-")
    # The planner is told what was compacted (H7).
    assert compacted["findings_compacted"] is True
    assert compacted["prior_summaries_guidance"]
    assert "Omitted is not the same as not performed" in compacted["state_compaction_guidance"]
    # Recent rounds keep follow-up detail; old rounds do not (H5).
    latest = [f for f in compacted["findings"] if f["round_index"] == 47]
    oldest = [f for f in compacted["findings"] if f["round_index"] == 1]
    assert latest and all(len(f["next_checks"]) <= 3 for f in latest)
    assert oldest and all("next_checks" not in f for f in oldest)
    # Latest-round summaries are kept as projected; older ones are digested.
    for summary in compacted["prior_summaries"]:
        if summary["round_index"] == 47:
            assert "final_text" in summary
        elif summary["round_index"] <= 23:
            assert "final_text" not in summary and "ok_tool_activity_count" in summary


def test_wire_sizing_compacts_a_payload_whose_raw_size_fits():
    # Quote- and newline-heavy Korean text: the raw JSON fits, its wire (JSON-in-JSON)
    # form does not. Compaction must continue until the wire estimate fits (C4).
    payload = {
        "objective": "점검",
        "prior_summaries": [
            {"intent_id": f"i{n}", "worker_run_id": f"w{n}", "round_index": n,
             "final_text": QUOTED * 40}
            for n in range(1, 9)
        ],
    }
    text = json.dumps(payload, ensure_ascii=False)
    raw = estimate_tokens(text)
    wire = estimate_message_content_tokens("user", text)
    target = (raw + wire) // 2
    assert raw <= target < wire

    result = compact_planner_payload(payload, target_tokens=target)

    assert result.compacted and result.fits_budget
    assert result.after_tokens_est == _wire(result) <= target
    # The same message the send gate would measure fits as well.
    from base_harness.types import Message

    assert estimate_client_input_tokens(None, [Message("user", result.serialized)], []) <= target


def test_hard_bound_keeps_a_120_round_state_within_a_fixed_ceiling():
    state = _long_run_state(120, 400, 400)
    payload = _payload(state)

    result = compact_planner_payload(payload, target_tokens=40_000, system_tokens=2_000)

    assert result.fits_budget and result.strategy == "hard_bound"
    assert result.after_tokens_est + 2_000 <= 40_000
    compacted = result.payload
    assert len(compacted["findings"]) <= 40
    assert sum(1 for f in compacted["findings"] if f["verdict"] == "FAIL") <= 20
    omitted = compacted["findings_omitted_count"]
    assert omitted == 400 - len(compacted["findings"])
    assert sum(g["count"] for g in compacted["findings_omitted_summary"]) == omitted
    # Newest findings are the ones kept.
    assert compacted["findings"][-1]["intent_id"] == payload["prior_summaries"][-1]["intent_id"]
    assert len(compacted["prior_summaries"]) <= 6
    rollup = compacted["prior_summaries_rollup"]
    assert rollup["omitted_count"] == 400 - len(compacted["prior_summaries"])
    assert rollup["rounds_covered"][0] == 1
    assert sum(rollup["stop_reason_counts"].values()) == rollup["omitted_count"]
    assert len(compacted["prior_decisions"]) <= 6
    # The count also includes decisions the turn rollup folded in place.
    assert compacted["prior_decisions_omitted_count"] >= 120 - len(compacted["prior_decisions"])
    assert len(compacted["executed_intent_ids"]) <= 100
    _check_lookups(payload, compacted)

    # The ceiling does not grow with the run: twice the history, about the same size.
    doubled = compact_planner_payload(
        _payload(_long_run_state(240, 800, 800)), target_tokens=40_000, system_tokens=2_000
    )
    assert doubled.fits_budget and doubled.strategy == "hard_bound"
    assert abs(doubled.after_tokens_est - result.after_tokens_est) < 1_000


def test_hard_bound_fails_closed_when_even_the_ceiling_does_not_fit():
    payload = _payload(_long_run_state(120, 400, 400))
    for compact in (compact_planner_payload, compact_finalize_payload):
        result = compact(payload, target_tokens=50, aggressive=True)
        assert not result.fits_budget
        assert result.after_tokens_est > 50


def test_top_level_finding_without_an_owning_summary_is_kept():
    orphan = Finding(
        check="security-headers", verdict=Verdict.FAIL, title="응답 헤더 누락",
        target="https://shop.example.test/", rationale="no owner " * 50,
        evidence=(EvidenceRef("orphan-call", note="n", quote="q"),),
    )
    state = _long_run_state(47, 163, 183, orphans=(orphan,))
    payload = _payload(state)
    assert len(payload["findings"]) == 184

    result = compact_planner_payload(payload, target_tokens=ROUND47_BUDGET, system_tokens=8_500)

    assert result.fits_budget
    kept = [f for f in result.payload["findings"] if f["check"] == "security-headers"]
    assert kept == [{
        "check": "security-headers", "verdict": "FAIL", "reason_code": "",
        "title": "응답 헤더 누락", "target": "https://shop.example.test/", "collection": None,
        "evidence": [{"call_id": "orphan-call"}],
    }]
    assert len(result.payload["findings"]) == 184


def test_embedded_finding_without_a_top_level_copy_stays_in_its_summary():
    embedded = {"check": "x", "verdict": "REVIEW", "evidence": [{"call_id": "c"}]}
    payload = {
        "findings": [],
        "prior_summaries": [
            {"intent_id": "old", "worker_run_id": "w0", "round_index": 1,
             "final_text": "가" * 3000, "findings": [embedded]},
            {"intent_id": "new", "worker_run_id": "w1", "round_index": 2,
             "final_text": "latest"},
        ],
    }
    result = compact_planner_payload(payload, target_tokens=300)
    assert result.compacted
    old = result.payload["prior_summaries"][0]
    assert old["finding_count"] == 1
    assert old["findings"] == [embedded]


def test_finalize_on_a_50_round_state_fits_instead_of_raising():
    state = _long_run_state(50, 170, 190)
    budget = 200_000
    messages = build_finalize_messages(SPEC, state, remaining_steps=1, input_budget=budget)

    assert estimate_client_input_tokens(None, messages, []) <= budget
    payload = json.loads(messages[1].content)
    assert payload["mode"] == "finalize"
    assert payload["findings_compacted"] is True
    assert all("findings" not in s for s in payload["prior_summaries"])
    assert all("intent_id" in f for f in payload["findings"])


def test_planner_preflight_falls_back_to_aggressive_and_fits(monkeypatch):
    # Large discovered assets: the aggressive pass keeps 6 of them, the default pass 12, so a
    # budget between the two floors fits only through the aggressive=True retry.
    state = _long_run_state(50, 170, 190)
    assets = tuple(
        DiscoveredAsset("url", f"https://shop.example.test/a{n}?" + "q" * 3000, "none")
        for n in range(40)
    )
    state = ExplorationState(**{
        **{f: getattr(state, f) for f in state.__dataclass_fields__}, "assets": assets,
    })
    calls: list[tuple[bool, int, bool]] = []
    real = iterative.compact_planner_payload

    def spy(payload, **kwargs):
        result = real(payload, **kwargs)
        fixed = kwargs["system_tokens"] + kwargs["tool_tokens"]
        calls.append((kwargs["aggressive"], fixed + result.after_tokens_est, result.fits_budget))
        return result

    monkeypatch.setattr(iterative, "compact_planner_payload", spy)

    def build(budget):
        return build_decision_messages(
            SPEC, state, _registry(), LoopLimits(), 51,
            compute_budgets(SPEC, state, None, None, None), input_budget=budget,
        )

    with pytest.raises(PlannerError):
        build(1)
    (default, default_floor, _), (aggressive, aggressive_floor, _) = calls
    assert (default, aggressive) == (False, True)
    assert aggressive_floor < default_floor
    budget = (aggressive_floor + default_floor) // 2
    calls.clear()

    messages = build(budget)

    assert [(flag, fits) for flag, _, fits in calls] == [(False, False), (True, True)]
    assert estimate_client_input_tokens(None, messages, []) <= budget


def test_finalize_sizing_counts_the_empty_tool_list():
    # The send gate counts "[]" for a finalize request; the preflight must too, so no budget
    # accepts a request the gate then finds one token over.
    for n in range(1, 9):
        state = _long_run_state(n, n, n)
        full = build_finalize_messages(SPEC, state, remaining_steps=1)
        exact = estimate_client_input_tokens(None, full, [])
        for budget in range(exact - 3, exact + 1):
            try:
                messages = build_finalize_messages(
                    SPEC, state, remaining_steps=1, input_budget=budget
                )
            except PlannerError:
                continue
            assert estimate_client_input_tokens(None, messages, []) <= budget


# --- Review fixes (Neon REQUEST_CHANGES) ----------------------------------------------


def test_fold_after_digest_keeps_counts_and_hard_bound_counts_each_record_once():
    payload = _payload(_long_run_state(120, 400, 400))
    result = compact_planner_payload(payload, target_tokens=40_000, system_tokens=2_000)
    assert result.strategy == "hard_bound"
    compacted = result.payload
    latest = max(s["round_index"] for s in payload["prior_summaries"])
    digested = [s for s in compacted["prior_summaries"] if s["round_index"] != latest]
    assert digested
    for summary in digested:
        source = next(
            s for s in payload["prior_summaries"] if s["intent_id"] == summary["intent_id"]
        )
        ok = sum(1 for a in source["tool_activities"] if a["status"] == "ok")
        assert summary["ok_tool_activity_count"] == ok
        assert summary["transaction_ids_omitted_count"] == len(source["transaction_ids"]) - 6
        assert summary["evidence_count"] == len(source["evidence_ids"])
        assert summary["finding_count"] == len(source["findings"])
    # The rollup counts the findings of every summary it replaced.
    kept_ids = {s["intent_id"] for s in compacted["prior_summaries"]}
    dropped = [s for s in payload["prior_summaries"] if s["intent_id"] not in kept_ids]
    rollup = compacted["prior_summaries_rollup"]
    assert rollup["omitted_count"] == len(dropped)
    assert rollup["finding_count"] == sum(len(s["findings"]) for s in dropped) > 0
    # *_omitted_count counts each reduced (folded or digested) or removed record exactly
    # once; a kept record that still has its prose is not counted.
    for key, prose in (("prior_summaries", "final_text"), ("prior_decisions", "summary")):
        full = sum(1 for entry in compacted[key] if prose in entry)
        assert full >= 1
        assert compacted[f"{key}_omitted_count"] == len(payload[key]) - full, key


def test_fold_leaves_a_digested_summary_and_its_counts_alone():
    source = _payload(_long_run_state(2, 2, 2))["prior_summaries"][0]
    source["evidence_ids"] = [f"e{n}" for n in range(20)]
    digest = _digest_summary(source)
    assert digest["evidence_count"] == 20 and digest["transaction_ids_omitted_count"] == 2
    assert _digest_summary(digest) == digest
    folded = _history_metadata(digest)
    for key in ("evidence_count", "finding_count", "transaction_ids_omitted_count",
                "evidence_ids_omitted_count", "ok_tool_activity_count"):
        assert folded[key] == digest[key], key
    payload = {"prior_summaries": [digest, {"intent_id": "new", "round_index": 9}]}
    assert _project_history(payload, 12) == 0
    assert payload["prior_summaries"][0] == digest
    assert "prior_summaries_omitted_count" not in payload


def test_unmatched_embedded_finding_survives_its_summary_digest():
    payload = _payload(_long_run_state(47, 163, 183))
    old = payload["prior_summaries"][0]
    unmatched = old["findings"][0]
    # Its top-level copy is gone, so only the summary carries it.
    payload["findings"].remove(unmatched)

    result = compact_planner_payload(
        payload, target_tokens=ROUND47_BUDGET, system_tokens=7_600, tool_tokens=900,
    )

    assert result.fits_budget and result.strategy.startswith("history_digest")
    digest = result.payload["prior_summaries"][0]
    assert "final_text" not in digest  # older than the window, so digested
    assert digest["finding_count"] == len(old["findings"])
    assert digest["findings"] == [_compact_finding(unmatched, recent=False)]
    assert digest["findings"][0]["evidence"][0]["call_id"] == unmatched["evidence"][0]["call_id"]


def test_compact_finding_is_idempotent_for_a_large_collection():
    finding = {
        "check": "c", "verdict": "REVIEW",
        "collection": {"stages": [{"note": 'quote " and \\ backslash ' * 10}] * 20},
    }
    once = _compact_finding(finding, recent=False)
    assert isinstance(once["collection"], str) and len(once["collection"]) <= 600
    assert _compact_finding(once, recent=False) == once
    assert _compact_finding(_compact_finding(once, recent=True), recent=False) == once


def test_digested_summary_keeps_a_truncated_error():
    payload = _payload(_long_run_state(47, 163, 183))
    source = next(s for s in payload["prior_summaries"] if s["error"])
    assert source["round_index"] < 23 and len(source["error"]) > 200

    result = compact_planner_payload(
        payload, target_tokens=ROUND47_BUDGET, system_tokens=7_600, tool_tokens=900,
    )

    digest = next(
        s for s in result.payload["prior_summaries"] if s["intent_id"] == source["intent_id"]
    )
    assert "final_text" not in digest
    assert len(digest["error"]) <= 200
    assert digest["error"].startswith(source["error"][:100])
    assert "[compacted: omitted " in digest["error"]


def test_small_payload_under_budget_is_returned_unchanged():
    state = _long_run_state(2, 3, 3)
    payload = _payload(state)
    text = json.dumps(payload, ensure_ascii=False)

    result = compact_planner_payload(payload, target_tokens=ROUND47_BUDGET, system_tokens=8_000)

    assert not result.compacted and result.fits_budget
    assert result.strategy == "none" and result.serialized == text
    assert result.payload == payload
    assert "findings_compacted" not in result.payload
    assert "state_compaction_guidance" not in result.payload
    # And the planner message is the same text with or without a budget.
    unbudgeted = build_decision_messages(
        SPEC, state, _registry(), LoopLimits(), 3, compute_budgets(SPEC, state, None, None, None)
    )
    budgeted = build_decision_messages(
        SPEC, state, _registry(), LoopLimits(), 3,
        compute_budgets(SPEC, state, None, None, None), input_budget=ROUND47_BUDGET,
    )
    assert budgeted[1].content == unbudgeted[1].content == text


def test_planner_payload_prefix_cache_ordering_across_rounds():
    from dataclasses import replace

    state_r2 = _long_run_state(2, 4, 2)
    state_r3 = _long_run_state(3, 6, 3)
    # Keep earlier summaries/decisions/findings identical across rounds (append-only growth).
    state_r3 = replace(
        state_r3,
        decisions=state_r2.decisions + state_r3.decisions[len(state_r2.decisions):],
        summaries=state_r2.summaries + state_r3.summaries[len(state_r2.summaries):],
        findings=state_r2.findings + state_r3.findings[len(state_r2.findings):],
    )

    msg_r2 = build_decision_messages(
        SPEC, state_r2, _registry(), LoopLimits(), 3, compute_budgets(SPEC, state_r2, None, None, None)
    )[1].content
    msg_r3 = build_decision_messages(
        SPEC, state_r3, _registry(), LoopLimits(), 4, compute_budgets(SPEC, state_r3, None, None, None)
    )[1].content

    keys = list(json.loads(msg_r2).keys())
    assert keys.index("objective") < keys.index("prior_summaries")
    assert keys.index("prior_summaries") < keys.index("prior_decisions")
    assert keys.index("prior_decisions") < keys.index("round_index")
    assert keys.index("findings") < keys.index("round_index")
    assert keys.index("round_index") < keys.index("remaining_budgets")

    # Byte-identical prefix between consecutive rounds must span all of Round 2's prior_summaries.
    last_r2_intent = state_r2.summaries[-1].intent_id
    marker_idx = msg_r2.index(last_r2_intent)
    assert msg_r3[: marker_idx + len(last_r2_intent)] == msg_r2[: marker_idx + len(last_r2_intent)]
