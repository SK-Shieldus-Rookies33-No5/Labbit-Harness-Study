"""Wave 2 slice A of the intent-lineage RFC v6: planner decision contract and wiring.

Rows A-1 to A-8 of section 10 and the `Planner.decide` / `Planner.validate_decision` parts of
T1-7. Contract owner: `planner/iterative.py` (`decision_schema`, `validate_decision_payload`,
`salvage_continue_intents`, `decision_to_json`, the `payload_builder` seam of
`build_decision_messages` / `build_finalize_messages`) and `planner/planning.py` (`Planner`).

Expected values come from the RFC text (sections 5.1-5.4 and 6.6), from the W1 fixture inputs
of `tests/lineage_fakes.py` and from the legacy bytes recorded on a clean `298520b` tree
(`tests/fixtures/intent_lineage/wire/legacy_*.json`). Slice B is not imported: lineage-mode
cases use `FakePayloadBuilder` and explicit prompt-name / card-override seams, or a fake slice-B
module behind the lazy hook. Scripted models only: nothing here is provider verification.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import replace
from types import SimpleNamespace

import lineage_fakes as fx
import pytest
from test_planner import text, unrestricted_general_snapshot

from base_harness.audit import MemoryEventLog
from base_harness.config import LoopLimits
from base_harness.errors import ModelContextLimitError, ModelError
from base_harness.intent_context import (
    POLICY_1,
    POLICY_1_ID,
    AccountStateRow,
    AccountStates,
    ExclusionEpoch,
    ExclusionState,
    IntentContextStore,
    LineageFault,
    LineageRoundInput,
    SkipKind,
    SnapshotFault,
    freeze_handoff,
    verify_round_input,
)
from base_harness.model import ScriptedClient
from base_harness.planner import Planner, PlannerError, iterative, planning
from base_harness.planner.iterative import (
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
    decision_schema,
    decision_to_json,
    salvage_continue_intents,
    validate_decision_payload,
)
from base_harness.tools import ToolRegistry
from base_harness.types import (
    CONTEXT_MODE_INTENT_LINEAGE,
    ORACLE_KINDS_METADATA_KEY,
    EventType,
    FinishReason,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    PlannerAction,
    PlannerDecision,
    StopReason,
    ToolSpec,
)
from base_harness.worker_profiles import load_snapshot

RUN = fx.RUN_ID
LINEAGE = CONTEXT_MODE_INTENT_LINEAGE
LEGACY_SPEC = fx.SPEC
LSPEC = replace(fx.SPEC, constraints=replace(fx.SPEC.constraints, context_mode=LINEAGE))
BAD_GATEWAY = ModelError("HTTP 502 Bad Gateway", retryable=True)
GRANT = {"tool": "http_request", "method": "GET", "url": "https://bank.example/api/me",
         "max_calls": 1}
GRANT2 = {"tool": "http_request", "method": "GET", "url": "https://bank.example/api/notices",
          "max_calls": 1}
# The pentest_oracle override text of RFC v6 section 6.6 (slice B owns the production copy).
ORACLE_OVERRIDE = {"pentest_oracle": {"prerequisites": (
    "A recorded normal HTTP call containing the parameter (baseline_call_id), the parameter "
    "name and location, an oracle kind enabled for this run, and, when the call needed a "
    "session, the account alias listed in pinned_facts.accounts. The worker obtains the session "
    "with auth_context_handoff; do not write an auth context ID."
)}}
LINEAGE_PROMPTS = {
    "planner/iterative_system.md": "planner/iterative_system_lineage.md",
    "planner/required_work_terminal.md": "planner/required_work_terminal_lineage.md",
    "planner/oracle_guidance.md": "planner/oracle_guidance_lineage.md",
    "planner/sqli_guidance.md": "planner/sqli_guidance_lineage.md",
}
# Baseline (298520b) retry text of planning.py, after "rejected: {exc}".
LEGACY_RETRY_TAIL = (
    ". Return a corrected JSON decision for this same round. Return exactly one complete JSON "
    "object with no markdown, second value, or trailing characters after its closing brace. "
    "Fix every listed error; keep valid fields unchanged. Use new intent IDs that do not appear "
    "in prior_decisions or executed_intent_ids."
)
LINEAGE_RETRY_ENDING = "Use new intent IDs that do not appear in prior_decisions or intent_ledger."


# --------------------------------------------------------------------------- helpers


def _registry():
    registry = ToolRegistry()
    registry.register_all([
        ToolSpec(name, name, {"type": "object"}, lambda args, ctx: "ok")
        for name in ("read", "http_request")
    ])
    return registry


def _planner(responses=(), *, builder=None, seams=True, registry=None, snapshot=None, **kw):
    model = ScriptedClient(list(responses))
    if seams:
        kw.setdefault(
            "payload_builder", builder if builder is not None else fx.FakePayloadBuilder())
        kw.setdefault("lineage_prompt_names", {})
        kw.setdefault("lineage_card_overrides", {})
    planner = Planner(
        model, registry if registry is not None else _registry(),
        snapshot=snapshot if snapshot is not None else unrestricted_general_snapshot(), **kw,
    )
    return planner, model


def _intent(identifier, **changes):
    # Fixed texts: a sentinel placed in the ID never reaches the intent text.
    item = {
        "id": identifier, "profile_id": "general", "intent": "Inspect the item",
        "task": "Do the item", "instructions": "Specialist steps", "max_steps": 3,
        "max_tool_calls": 2,
    }
    item.update(changes)
    return {key: value for key, value in item.items() if value is not None}


def _decision(intents, *, requests=(), mapping=None, **extra):
    return {
        "action": "continue", "summary": "next round", "intents": list(intents),
        "permission_requests": list(requests), "permission_intents": mapping or {}, **extra,
    }


def _response(payload):
    return text(payload if isinstance(payload, str) else json.dumps(payload))


def _pair(**kw):
    x, h, *_ = fx.issue(fx.round6_records(), for_round=6, **kw)
    return x, h


def _guards(log, kind):
    return [e["data"] for e in log.of_type(EventType.GUARD) if e["data"].get("kind") == kind]


def _errors(log):
    return [e["data"] for e in log.of_type(EventType.MODEL_ERROR)]


def _variant_records(kind):
    """Internally valid round-6 inputs that differ from the admitted one in membership only
    (the T1-7 variants of tests/test_intent_lineage_w1.py)."""
    r3, r5, r5x = fx.round6_records()
    if kind == "worker":
        r5 = replace(r5, worker_run_id="w-other", card=replace(r5.card, worker_run_id="w-other"),
                     pointers=tuple(replace(p, owner_worker_run_id="w-other")
                                    for p in r5.pointers))
        return (r3, r5, r5x)
    if kind == "attempt":
        early = replace(r5x, entry_seq=0, round_index=4, intent_id="r5_params_notices",
                        card=replace(r5x.card, round_index=4, intent_id="r5_params_notices"))
        r5 = replace(r5, attempt=2, card=replace(r5.card, attempt=2))
        return (r3, early, r5, r5x)
    if kind == "extra_skip":
        extra = replace(r5x, entry_seq=2, intent_id="r5_extra", card=replace(
            r5x.card, intent_id="r5_extra"))
        return (r3, r5, r5x, extra)
    if kind == "skip_kind":
        return (r3, r5, replace(r5x, card=replace(r5x.card, skip_kind=SkipKind.UNSTARTED)))
    raise AssertionError(kind)


def _valid_round6(identifier="n_new", **changes):
    return _response(_decision([_intent(identifier, **changes)]))


# =========================================================================== A-1 (I1)


def test_a1_legacy_system_prompt_schema_cards_and_user_bytes_equal_the_298520b_recording():
    """build_decision_messages / build_finalize_messages in legacy mode, with a lineage pair
    and seams supplied anyway, give the bytes recorded on 298520b (schema and every profile
    card are inside the system prompt)."""
    x, h = _pair()
    for name in fx.LEGACY_CASES:
        kind, spec, factory, round_index = fx.LEGACY_CASES[name]
        state = factory()
        recorded = fx.load_legacy(name)
        if kind == "decide":
            messages = build_decision_messages(
                spec, state, fx.fixture_registry(), LoopLimits(), round_index,
                compute_budgets(spec, state, None, None, None),
                intent_context=x, lineage_handoff=None, payload_builder=fx.FakePayloadBuilder(),
                prompt_names=LINEAGE_PROMPTS, card_overrides=ORACLE_OVERRIDE,
            )
        else:
            messages = build_finalize_messages(
                spec, state, remaining_steps=1, intent_context=x, lineage_handoff=h,
                payload_builder=fx.FakePayloadBuilder(),
            )
        assert messages[0].content == recorded["system"], name
        assert messages[1].content == recorded["user"], name


def test_a1_legacy_schema_ignores_card_overrides_and_has_no_prior_intent_refs():
    snapshot = load_snapshot()
    registry = fx.fixture_registry()
    plain = decision_schema(registry, LoopLimits(), None, snapshot)
    with_seam = decision_schema(
        registry, LoopLimits(), None, snapshot, card_overrides=ORACLE_OVERRIDE)
    assert json.dumps(plain) == json.dumps(with_seam)
    assert "prior_intent_refs" not in json.dumps(plain)


def test_a1_legacy_decision_carrying_refs_is_rejected_by_the_baseline_schema():
    planner, _ = _planner()
    payload = _decision([_intent("n_new", prior_intent_refs=["r3_recon_notices"])])
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LEGACY_SPEC, json.dumps(payload), fx.state_round6())
    assert str(caught.value) == (
        "invalid decision at intents.0: Additional properties are not allowed "
        "('prior_intent_refs' was unexpected)"
    )
    # Allow control: the same intent without refs validates in legacy mode.
    ok = planner.parse_decision(
        LEGACY_SPEC, json.dumps(_decision([_intent("n_new")])), fx.state_round6())
    assert [item.id for item in ok.intents] == ["n_new"]


def test_a1_legacy_retry_message_is_the_baseline_text():
    bad = _decision([_intent("r3_recon_notices")])
    planner, model = _planner([_response(bad), _valid_round6()])
    planner.decide(LEGACY_SPEC, fx.state_round6())
    retry = model.calls[1][0][-1]
    assert retry.role == "user"
    assert retry.content == (
        "The previous planner decision was rejected: intent IDs already used in prior rounds: "
        "r3_recon_notices" + LEGACY_RETRY_TAIL
    )


# =========================================================================== section 5.1


def test_lineage_schema_adds_bounded_prior_intent_refs_and_overrides_only_the_oracle_card():
    snapshot = load_snapshot()
    registry = fx.fixture_registry()
    legacy = decision_schema(registry, LoopLimits(), None, snapshot)
    lineage = decision_schema(
        registry, LoopLimits(), None, snapshot, context_mode=LINEAGE,
        card_overrides=ORACLE_OVERRIDE,
    )
    item = lineage["properties"]["intents"]["items"]["properties"]
    assert item["prior_intent_refs"] == {
        "type": "array", "maxItems": 5, "uniqueItems": True,
        "items": {"type": "string", "pattern": iterative._ID_PATTERN},
    }
    legacy_field = legacy["properties"]["intents"]["items"]["properties"]["profile_id"]
    field = item["profile_id"]
    assert field["x-capability-digest"] == legacy_field["x-capability-digest"]
    legacy_cards = {card["id"]: card for card in legacy_field["x-available_profiles"]}
    cards = {card["id"]: card for card in field["x-available_profiles"]}
    assert "pentest_oracle" in cards
    assert cards["pentest_oracle"]["prerequisites"] == ORACLE_OVERRIDE["pentest_oracle"][
        "prerequisites"]
    assert cards["pentest_oracle"]["prerequisites"] != legacy_cards["pentest_oracle"][
        "prerequisites"]
    for card_id, card in cards.items():
        if card_id != "pentest_oracle":
            assert card == legacy_cards[card_id], card_id
    assert {k: v for k, v in cards["pentest_oracle"].items() if k != "prerequisites"} == {
        k: v for k, v in legacy_cards["pentest_oracle"].items() if k != "prerequisites"}
    with pytest.raises(PlannerError):
        decision_schema(registry, LoopLimits(), None, snapshot, context_mode=LINEAGE,
                        card_overrides={"pentest_oracle": {"tools": ["x"]}})


def test_decision_to_json_omits_empty_refs_and_round_trips_in_both_modes():
    x, h = _pair()
    planner, _ = _planner()
    state = fx.state_round6()
    legacy = planner.parse_decision(
        LEGACY_SPEC, json.dumps(_decision([_intent("n_new")])), state)
    assert "prior_intent_refs" not in json.loads(decision_to_json(legacy))["intents"][0]
    assert planner.validate_decision(LEGACY_SPEC, legacy, state) == legacy
    lineage = planner.parse_decision(LSPEC, json.dumps(_decision([
        _intent("n_ref", prior_intent_refs=["r3_recon_notices"]), _intent("n_plain"),
    ])), state, intent_context=x, lineage_handoff=h)
    wire = json.loads(decision_to_json(lineage))["intents"]
    assert wire[0]["prior_intent_refs"] == ["r3_recon_notices"]
    assert "prior_intent_refs" not in wire[1]
    again = planner.validate_decision(LSPEC, lineage, state, intent_context=x, lineage_handoff=h)
    assert again == lineage
    assert again.intents[0].prior_intent_refs == ("r3_recon_notices",)


# =========================================================================== A-2 (I8)


def test_a2_unknown_ref_is_reported_by_position_and_code_and_a_valid_ref_is_carried():
    x, h = _pair()
    planner, _ = _planner()
    state = fx.state_round6()
    bad = _decision([
        _intent("sentA2_consumer", prior_intent_refs=["sentA2_missing"]), _intent("y_plain"),
    ])
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, json.dumps(bad), state, intent_context=x,
                               lineage_handoff=h)
    assert str(caught.value) == "prior_intent_refs rejected for intents[0]: ref[0]:unknown"
    assert "sentA2" not in str(caught.value)
    ok = planner.parse_decision(LSPEC, json.dumps(_decision([
        _intent("c_new", prior_intent_refs=["r3_recon_notices", "r5_params_notices"]),
        _intent("y_plain"),
    ])), state, intent_context=x, lineage_handoff=h)
    assert ok.intents[0].prior_intent_refs == ("r3_recon_notices", "r5_params_notices")
    assert ok.intents[1].prior_intent_refs == ()


def test_a2_each_ref_code_in_ref_order_and_the_own_id_checks():
    x, h = _pair()
    planner, _ = _planner()
    state = fx.state_round6()
    bad = _decision([
        _intent("c_new", prior_intent_refs=[
            "c_new", "y_plain", "r5_export", "r3_recon_notices", "zz_unknown"]),
        _intent("y_plain"),
    ])
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, json.dumps(bad), state, intent_context=x,
                               lineage_handoff=h)
    assert str(caught.value) == (
        "prior_intent_refs rejected for intents[0]: ref[0]:self, ref[1]:same_round, "
        "ref[2]:not_executed, ref[4]:unknown"
    )
    # A private consumer (pinned inputs) never consumes a view.
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, json.dumps(_decision([_intent(
            "d_new", profile_id="document_summary", max_tool_calls=0,
            inputs=["doc_a"], prior_intent_refs=["r3_recon_notices"],
        )])), state, intent_context=x, lineage_handoff=h)
    assert "prior_intent_refs rejected for intents[0]: ref[0]:consumer_private" in str(
        caught.value)


# =========================================================================== A-3 (salvage)


def _salvage_case():
    return _decision(
        [
            _intent("x_cons", prior_intent_refs=["zz_unknown"]),
            _intent("y_plain"),
            _intent("z_dep", depends_on=["x_cons"]),
            _intent("w_share"),
        ],
        requests=[GRANT, GRANT2],
        mapping={"0": ["x_cons", "w_share"], "1": ["y_plain"]},
    )


def test_a3_salvage_keeps_the_independent_intent_and_drops_followers_with_coded_reasons():
    x, h = _pair()
    log = MemoryEventLog()
    planner, _ = _planner([_response(_salvage_case()), BAD_GATEWAY])
    decision = planner.decide(LSPEC, fx.state_round6(), event_sink=log, intent_context=x,
                              lineage_handoff=h)
    assert [item.id for item in decision.intents] == ["y_plain"]
    assert decision.permission_requests == (GRANT2,)
    assert decision.permission_intents == {0: ("y_plain",)}
    (event,) = _guards(log, "planner_intents_salvaged")
    assert event["kept"] == ["y_plain"]
    assert event["dropped"] == [
        {"intent": "intents[0]", "reason": "prior_intent_refs rejected for intents[0]: "
                                           "ref[0]:unknown"},
        {"intent": "intents[2]", "reason": "depends_on[0]:dependency_rejected"},
        {"intent": "intents[3]",
         "reason": "shares permission request 0 with a dropped or unknown intent"},
    ]
    for word in ("x_cons", "z_dep", "w_share", "zz_unknown"):
        assert word not in json.dumps(event)


def test_a3_same_round_ref_inside_a_singleton_is_same_round_not_unknown():
    x, h = _pair()
    planner, _ = _planner()
    state = fx.state_round6()
    data = _decision([
        _intent("a_ref", prior_intent_refs=["b_bad"]),
        _intent("b_bad", profile_id="no_such_profile"),
        _intent("c_ok"),
    ])
    salvage = planner._salvage_intents(LSPEC, state, data, round_index=6, intent_context=x,
                                       lineage_handoff=h)
    assert salvage is not None
    assert salvage.kept == ("c_ok",)
    assert salvage.round_intent_ids == frozenset({"a_ref", "b_bad", "c_ok"})
    reasons = dict(salvage.dropped)
    assert reasons["intents[0]"] == "prior_intent_refs rejected for intents[0]: ref[0]:same_round"
    # Negative control: without the batch IDs the singleton would report unknown.
    alone = json.dumps(_decision([_intent("a_ref", prior_intent_refs=["b_bad"])]))
    with pytest.raises(PlannerError) as caught:
        validate_decision_payload(
            LSPEC, alone, state, planner.catalog, LoopLimits(), remaining_intents=None,
            remaining_steps=None, remaining_tool_calls=None, round_index=6, planner_steps=0,
            planner_tool_calls=0, error_cls=PlannerError, snapshot=planner.snapshot,
            intent_context=x, lineage_handoff=h,
        )
    assert str(caught.value) == "prior_intent_refs rejected for intents[0]: ref[0]:unknown"


def test_a3_lineage_fault_inside_a_singleton_propagates_and_is_never_a_drop_reason():
    def validate(content):
        raise LineageFault(SnapshotFault.MEMBERSHIP)

    with pytest.raises(LineageFault):
        salvage_continue_intents(
            _decision([_intent("a1"), _intent("b1")]), validate, context_mode=LINEAGE)


# =========================================================================== A-4 (one input)


def _spy(monkeypatch):
    real = planning.validate_decision_payload
    seen = []

    def spy(*args, **kw):
        seen.append(SimpleNamespace(
            context=kw.get("intent_context"), handoff=kw.get("lineage_handoff"),
            batch=kw.get("round_intent_ids"), intents=len(json.loads(args[1])["intents"]),
        ))
        return real(*args, **kw)

    monkeypatch.setattr(planning, "validate_decision_payload", spy)
    return seen


@pytest.mark.parametrize("script", ["raised_retry", "exhausted_retries"])
def test_a4_every_validating_call_receives_the_same_pair_and_the_original_batch(
    monkeypatch, script,
):
    x, h = _pair()
    seen = _spy(monkeypatch)
    bad = _response(_salvage_case())
    responses = [bad, BAD_GATEWAY] if script == "raised_retry" else [bad, bad, bad]
    planner, _ = _planner(responses)
    state = fx.state_round6()
    decision = planner.decide(LSPEC, state, intent_context=x, lineage_handoff=h)
    batch = frozenset({"x_cons", "y_plain", "z_dep", "w_share"})
    primaries = 1 if script == "raised_retry" else 3
    assert all(call.context is x and call.handoff is h for call in seen)
    assert [call.batch for call in seen[:primaries]] == [None] * primaries
    singletons = seen[primaries:primaries + 4]
    assert [call.intents for call in singletons] == [1, 1, 1, 1]
    assert all(call.batch == batch for call in singletons)
    salvaged_parse = seen[primaries + 4]
    assert salvaged_parse.batch == batch and salvaged_parse.intents == 1
    assert len(seen) == primaries + 5
    planner.validate_decision(LSPEC, decision, state, intent_context=x, lineage_handoff=h)
    assert seen[-1].context is x and seen[-1].handoff is h and seen[-1].batch is None


# =========================================================================== A-5 (diagnostics)


def _reused_state():
    state = fx.state_round6()
    prior = PlannerDecision(
        round_index=5, action=PlannerAction.CONTINUE, summary="earlier",
        intents=(IntentTask(id="SENTf_reused", intent="i", task="t", instructions="s",
                            tools=(), max_steps=2, max_tool_calls=1),),
    )
    return replace(state, decisions=(*state.decisions, prior))


# case -> (sentinel, intents, requests, mapping, expected error fragment, host registrations)
A5_CASES = {
    "bad_id_pattern": ("SENTa", [_intent("SENTa bad!", task=None)], (), None,
                       "invalid decision at intents.0.id: pattern"),
    "id_trailing_newline": ("SENTb", [_intent("SENTb\n", task=None)], (), None,
                            "intents[0]: id_malformed"),
    "non_string_id": ("SENTc", [_intent({"v": "SENTc"}, task=None)], (), None,
                      "invalid decision at intents.0.id: type"),
    "bad_depends_item": ("SENTd", [_intent("d_cons", task=None, depends_on=["SENTd bad"])], (),
                         None, "invalid decision at intents.0.depends_on.0: pattern"),
    "depends_on_dropped": ("SENTe", [
        _intent("SENTe_dep", task=None, prior_intent_refs=["zz_unknown"]),
        _intent("e_follow", depends_on=["SENTe_dep"]),
    ], (), None, "prior_intent_refs rejected for intents[0]: ref[0]:unknown"),
    "reused_id": ("SENTf", [_intent("SENTf_reused", task=None)], (), None,
                  "intents[0]: id_final"),
    "excluded_id": ("SENTg", [_intent("a_SENTgctx_b", task=None)], (), None,
                    "intents[0]: id_excluded"),
    "owner_pattern": ("SENTh", [_intent("h_owner", task=None)], [GRANT],
                      {"0": ["SENTh bad"]}, "invalid decision at permission_intents.0.0: pattern"),
    "owner_trailing_newline": ("SENTi", [_intent("i_owner", task=None)], [GRANT],
                               {"0": ["SENTi\n"]}, "permission_intents.0[0]: id_malformed"),
    "refs_wrong_type": ("SENTj", [_intent("j_cons", task=None, prior_intent_refs="SENTj")], (),
                        None, "invalid decision at intents.0.prior_intent_refs: type"),
    "refs_1000_items": ("SENTk", [_intent("k_cons", task=None, prior_intent_refs=[
        f"SENTk{n}" for n in range(1000)])], (), None,
        "invalid decision at intents.0.prior_intent_refs: max_items"),
    "refs_duplicates": ("SENTl", [_intent("l_cons", task=None,
                                          prior_intent_refs=["SENTl", "SENTl"])], (), None,
                        "invalid decision at intents.0.prior_intent_refs: unique_items"),
    "refs_bad_pattern": ("SENTm", [_intent("m_cons", task=None, prior_intent_refs=["SENTm!"])],
                         (), None, "invalid decision at intents.0.prior_intent_refs.0: pattern"),
    "ref_trailing_newline": ("SENTn", [_intent("n_cons", task=None,
                                               prior_intent_refs=["SENTn\n"])], (), None,
                             "prior_intent_refs rejected for intents[0]: ref[0]:malformed"),
}


OWNER_CASES = frozenset({"owner_pattern", "owner_trailing_newline"})


@pytest.mark.parametrize("case", sorted(A5_CASES))
def test_a5_host_authored_texts_never_echo_a_rejected_value(case):
    sentinel, intents, requests, mapping, fragment = A5_CASES[case]
    host = fx.FakeLineageHost(context_ids={"SENTgctx"} if case == "excluded_id" else ())
    x, h = _pair(host=host)
    state = _reused_state() if case == "reused_id" else fx.state_round6()
    bad = _response(_decision([*intents, _intent("ok_companion")], requests=requests,
                              mapping=mapping))
    log = MemoryEventLog()
    planner, model = _planner([bad, bad, bad, bad])
    host_texts = []
    if case in OWNER_CASES:
        # No intent is dropped (the mapping itself is wrong), so Stage 2 fails closed.
        with pytest.raises(PlannerError) as caught:
            planner.decide(LSPEC, state, event_sink=log, intent_context=x, lineage_handoff=h)
        host_texts.append(str(caught.value))
    else:
        decision = planner.decide(
            LSPEC, state, event_sink=log, intent_context=x, lineage_handoff=h)
        # The independent companion survives through Stage 2 salvage.
        assert [item.id for item in decision.intents] == ["ok_companion"]
    validation_errors = [e["error"] for e in _errors(log)]
    assert len(validation_errors) == 4
    assert all(fragment in error for error in validation_errors), validation_errors
    host_texts += validation_errors
    replays = []
    for messages, _ in model.calls[1:]:
        for message in messages[2:]:
            (replays if message.role == "assistant" else host_texts).append(message.content)
    repairs = _guards(log, "planner_decision_repaired")
    assert repairs and all("intents[0].task<-intent" in event["repairs"] for event in repairs)
    salvaged = _guards(log, "planner_intents_salvaged")
    assert len(salvaged) == (0 if case in OWNER_CASES else 1)
    host_texts += [json.dumps(event) for event in repairs + salvaged]
    for host_text in host_texts:
        assert sentinel not in host_text, (case, host_text)
    # Stated non-assertion: the replayed assistant message is the model's own response.
    assert replays and all(sentinel in replay for replay in replays)
    # Entry counts are bounded (the 1,000-item list is one schema line).
    assert all(error.count("prior_intent_refs") <= 1 for error in validation_errors)
    if case == "depends_on_dropped":
        assert {"intent": "intents[1]", "reason": "depends_on[0]:dependency_rejected"} in (
            salvaged[0]["dropped"])


def test_a5_oversized_null_refs_coalesce_to_one_max_items_line():
    # Astra W2 #8: 1,000 nulls once fanned out to "1002 decision errors" (one type error per
    # entry plus unique_items); the oversized array is reported by its single max-items line.
    x, h = _pair()
    bad = _response(_decision([
        _intent("k_cons", task=None, prior_intent_refs=[None] * 1000),
        _intent("ok_companion"),
    ]))
    log = MemoryEventLog()
    planner, _ = _planner([bad, bad, bad, bad])
    decision = planner.decide(
        LSPEC, fx.state_round6(), event_sink=log, intent_context=x, lineage_handoff=h)
    assert [item.id for item in decision.intents] == ["ok_companion"]
    validation_errors = [e["error"] for e in _errors(log)]
    assert validation_errors == [
        "invalid decision at intents.0.prior_intent_refs: max_items"] * 4
    for error in validation_errors:
        assert "decision errors" not in error and "more not shown" not in error
        assert "None" not in error and "null" not in error


def test_a5_in_limit_refs_keep_position_only_item_diagnostics():
    # Paired allow-side control: within the limit each bad entry is still named by position.
    x, h = _pair()
    payload = json.dumps(_decision([
        _intent("k_cons", task=None, prior_intent_refs=[None, "SENTp!"]),
    ]))
    planner, _ = _planner()
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, payload, fx.state_round6(), intent_context=x,
                               lineage_handoff=h)
    message = str(caught.value)
    assert "invalid decision at intents.0.prior_intent_refs.0: type" in message
    assert "invalid decision at intents.0.prior_intent_refs.1: pattern" in message
    assert "max_items" not in message and "SENTp" not in message


def test_a5_semantic_texts_name_the_intent_by_position_in_lineage_mode():
    x, h = _pair()
    planner, _ = _planner()
    payload = json.dumps(_decision([_intent("SENTo_cand", candidate_id="cand1")]))
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, payload, fx.state_round6(), intent_context=x,
                               lineage_handoff=h)
    assert str(caught.value) == "unknown input candidate in intent #0: cand1"
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LEGACY_SPEC, payload, fx.state_round6())
    assert str(caught.value) == "unknown input candidate in intent SENTo_cand: cand1"


def test_a5_legacy_mode_keeps_the_baseline_texts_byte_for_byte():
    log = MemoryEventLog()
    bad = _response(_decision([
        _intent("p_dep", task=None, candidate_id="cand1"),
        _intent("q_follow", depends_on=["p_dep"]),
        _intent("ok_companion"),
    ]))
    planner, model = _planner([bad, bad, bad, bad])
    decision = planner.decide(LEGACY_SPEC, fx.state_round6(), event_sink=log)
    assert [item.id for item in decision.intents] == ["ok_companion"]
    assert [e["error"] for e in _errors(log)] == [
        "unknown input candidate in intent p_dep: cand1"] * 4
    assert _guards(log, "planner_decision_repaired")[0]["repairs"] == [
        "intents[0](p_dep).task<-intent"]
    assert _guards(log, "planner_intents_salvaged")[0]["dropped"] == [
        {"intent": "p_dep", "reason": "unknown input candidate in intent p_dep: cand1"},
        {"intent": "q_follow", "reason": "depends on dropped or unknown intent: p_dep"},
    ]
    assert model.calls[1][0][-1].content == (
        "The previous planner decision was rejected: unknown input candidate in intent p_dep: "
        "cand1" + LEGACY_RETRY_TAIL
    )
    reused = _response(_decision([_intent("r3_recon_notices")]))
    planner, _ = _planner([reused])
    with pytest.raises(PlannerError):
        planner.decide(LEGACY_SPEC, fx.state_round6())
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LEGACY_SPEC, json.dumps(_decision([_intent("r3_recon_notices")])),
                               fx.state_round6())
    assert str(caught.value) == "intent IDs already used in prior rounds: r3_recon_notices"


def test_a5_lineage_retry_text_names_the_ledger():
    x, h = _pair()
    planner, model = _planner([_response(_decision([_intent("r3_recon_notices")])),
                               _valid_round6()])
    planner.decide(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    retry = model.calls[1][0][-1].content
    assert retry.startswith("The previous planner decision was rejected: intents[0]: id_final. ")
    assert retry.endswith(LINEAGE_RETRY_ENDING)
    assert "r3_recon_notices" not in retry


# =========================================================================== A-6 (fail closed)


def _summaries_with_worker(worker):
    state = fx.state_round6()
    r3 = replace(state.summaries[0], worker_run_id=worker)
    return replace(state, summaries=(r3, state.summaries[1]))


def _a6_cases():
    x, h = _pair()
    y, yh = fx.issue(fx.round6_records(), for_round=7)[:2]
    z, zh = _pair(policy=fx.identity_only_policy())
    flipped = fx.issue(fx.round6_records(assurance=False), for_round=6, assurance=False)[0]
    worker = fx.issue(_variant_records("worker"), for_round=6)[0]
    extra = fx.issue(_variant_records("extra_skip"), for_round=6)[0]
    store = fx.issue(fx.round6_records(), for_round=6)[2]
    accounts = store.issue_round_input(
        for_round=6, exclusion=h.exclusion, accounts=AccountStates(
            RUN, 6, (AccountStateRow(fx.ORIGIN, "mallory", "lease_fresh"),), 1, 0))
    state = fx.state_round6
    return {
        "no_input": (None, None, state(), "missing"),
        "input_without_handoff": (x, None, state(), "missing"),
        "foreign_run": (x, h, replace(state(), run_id="run-other"), "foreign_run"),
        "wrong_round": (y, yh, state(), "wrong_round"),
        "policy": (z, zh, state(), "policy"),
        "assurance_bit": (flipped, h, state(), "assurance"),
        "executed_worker_substituted": (worker, h, state(), "membership"),
        "extra_skipped_attempt": (extra, h, state(), "membership"),
        "state_summaries_disagree": (x, h, _summaries_with_worker("w-forged"), "membership"),
        "other_account_rows": (accounts, h, state(), "binding"),
    }


@pytest.mark.parametrize("case", sorted(_a6_cases()))
def test_a6_every_entry_fails_closed_before_any_payload_is_built(case):
    ctx, handoff, state, fault = _a6_cases()[case]
    expected = f"intent lineage context unavailable: {fault}"
    builder = fx.FakePayloadBuilder()
    planner, model = _planner([_valid_round6()], builder=builder)
    with pytest.raises(PlannerError) as caught:
        planner.decide(LSPEC, state, intent_context=ctx, lineage_handoff=handoff)
    assert str(caught.value) == expected
    assert builder.calls == [] and model.calls == []
    with pytest.raises(PlannerError) as caught:
        planner.parse_decision(LSPEC, json.dumps(_decision([_intent("n_new")])), state,
                               intent_context=ctx, lineage_handoff=handoff)
    assert str(caught.value) == expected
    decision = PlannerDecision(round_index=6, action=PlannerAction.CONTINUE, summary="s",
                               intents=(IntentTask(id="n_new", intent="i", task="t",
                                                   instructions="s", tools=(), max_steps=2,
                                                   max_tool_calls=1),))
    with pytest.raises(PlannerError) as caught:
        planner.validate_decision(LSPEC, decision, state, intent_context=ctx,
                                  lineage_handoff=handoff)
    assert str(caught.value) == expected
    # Finalize plans round state.round_index + 1, as decide does.
    with pytest.raises(PlannerError) as caught:
        planner.finalize(LSPEC, state, intent_context=ctx, lineage_handoff=handoff)
    assert str(caught.value) == expected
    assert builder.calls == [] and model.calls == []


def test_a6_allow_control_the_admitted_pair_reaches_the_builder_and_the_model():
    x, h = _pair()
    builder = fx.FakePayloadBuilder()
    planner, model = _planner([_valid_round6()], builder=builder)
    decision = planner.decide(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert [item.id for item in decision.intents] == ["n_new"]
    assert builder.calls == [("decide", 6)] and len(model.calls) == 1
    planner, model = _planner(
        [text(json.dumps({"summary": "done", "objective_outcome": "incomplete"}))],
        builder=builder,
    )
    planner.finalize(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert builder.calls[-1] == ("finalize", 6)
    user = json.loads(model.calls[0][0][1].content)
    assert "intent_ledger" in user and "prior_summaries" not in user


def test_a6_legacy_mode_ignores_a_supplied_input_and_sends_the_legacy_bytes():
    recorded = fx.load_legacy("legacy_decide_round6")
    x, h = _pair()
    worker = fx.issue(_variant_records("worker"), for_round=6)[0]
    for ctx, handoff in ((x, h), (worker, h), (x, None), (None, h)):
        builder = fx.FakePayloadBuilder()
        model = ScriptedClient([_valid_round6()])
        planner = Planner(model, fx.fixture_registry(), payload_builder=builder)
        planner.decide(LEGACY_SPEC, fx.state_round6(), intent_context=ctx,
                       lineage_handoff=handoff)
        sent = model.calls[0][0]
        assert sent[0].content == recorded["system"]
        assert sent[1].content == recorded["user"]
        assert builder.calls == []


# =========================================================================== A-7 (reprojection)


class _ContextLimitedModel:
    """Rejects the first request for its context size; records every request."""

    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []
        self.model_config = SimpleNamespace(
            context_window_tokens=400_000, context_output_reserve_tokens=1024)

    def complete(self, messages, tools):
        self.requests.append(list(messages))
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


class _RecordingBuilder(fx.FakePayloadBuilder):
    def __init__(self):
        super().__init__()
        self.outputs = []

    def decide_payload(self, *args, **kwargs):
        out = super().decide_payload(*args, **kwargs)
        self.outputs.append(out)
        return out


def test_a7_payload_out_holds_the_uncompacted_lineage_payload():
    x, h = _pair()
    out = {}
    builder = _RecordingBuilder()
    state = fx.state_round6()
    messages = build_decision_messages(
        LSPEC, state, fx.fixture_registry(), LoopLimits(), 6,
        compute_budgets(LSPEC, state, None, None, None), payload_out=out,
        intent_context=x, lineage_handoff=h, payload_builder=builder, prompt_names={},
        card_overrides={},
    )
    (built,) = builder.outputs
    assert out == built
    assert list(out) == list(built)
    assert messages[1].content == json.dumps(built, ensure_ascii=False)
    assert "intent_ledger" in out and "prior_summaries" not in out
    assert "executed_intent_ids" not in out


def test_a7_reactive_retry_sends_a_shorter_projection_of_the_lineage_payload():
    x, h = _pair()
    builder = _RecordingBuilder()
    model = _ContextLimitedModel([
        ModelContextLimitError("context length exceeded"),
        ModelResponse(Message("assistant", json.dumps(_decision([_intent("n_new")]))),
                      FinishReason.STOP),
    ])
    planner = Planner(model, _registry(), snapshot=unrestricted_general_snapshot(),
                      payload_builder=builder, lineage_prompt_names={},
                      lineage_card_overrides={})
    decision = planner.decide(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert [item.id for item in decision.intents] == ["n_new"]
    (built,) = builder.outputs
    first, second = (request[1].content for request in model.requests)
    assert first == json.dumps(built, ensure_ascii=False)
    assert len(second) < len(first)
    projected = json.loads(second)
    assert list(projected) == list(built)
    assert "intent_ledger" in projected and "prior_summaries" not in projected


# =========================================================================== A-8 (prompts, card)


def _fake_slice_b(calls):
    """Stands in for `planner/lineage_payload.py` behind the lazy hook (same public names)."""

    def names(mode):
        calls.append(("names", mode))
        return dict(LINEAGE_PROMPTS)

    def overrides():
        calls.append(("overrides",))
        return ORACLE_OVERRIDE

    class LineagePayloadBuilder(fx.FakePayloadBuilder):
        def decide_payload(self, legacy, round_input, handoff, **kw):
            calls.append(("decide_payload", kw["round_index"]))
            return super().decide_payload(legacy, round_input, handoff, **kw)

        def finalize_payload(self, legacy, round_input, handoff, **kw):
            calls.append(("finalize_payload", kw["round_index"]))
            return super().finalize_payload(legacy, round_input, handoff, **kw)

    return SimpleNamespace(
        lineage_prompt_names=names, lineage_profile_card_overrides=overrides,
        LineagePayloadBuilder=LineagePayloadBuilder,
    )


def _recording_prompts(monkeypatch):
    real = iterative.load_prompt
    loaded = []

    def fake(name, /, **values):
        loaded.append(name)
        if name.endswith("_lineage.md"):
            # Slice B's files do not exist in slice A; stand in with a marked legacy copy.
            return "LINEAGE[" + real(name.replace("_lineage.md", ".md"), **values) + "]"
        return real(name, **values)

    monkeypatch.setattr(iterative, "load_prompt", fake)
    return loaded


def _oracle_spec(spec):
    return replace(spec, metadata={ORACLE_KINDS_METADATA_KEY: "reflection"})


def test_a8_lineage_mode_uses_slice_b_names_card_and_payload_at_every_site(monkeypatch):
    x, h = _pair()
    calls = []
    monkeypatch.setattr(iterative, "_lineage_payload_module", lambda: _fake_slice_b(calls))
    loaded = _recording_prompts(monkeypatch)
    model = ScriptedClient([_valid_round6()])
    planner = Planner(model, fx.fixture_registry())
    planner.decide(_oracle_spec(LSPEC), fx.state_round6(), intent_context=x, lineage_handoff=h)
    system, user = (message.content for message in model.calls[0][0][:2])
    for legacy_name, lineage_name in LINEAGE_PROMPTS.items():
        assert lineage_name in loaded and legacy_name not in loaded
    assert system.startswith("LINEAGE[")
    assert "LINEAGE[" in system[len("LINEAGE["):]   # required_work_terminal, inside the system
    payload = json.loads(user)
    assert payload["oracle_guidance"].startswith("LINEAGE[")
    assert "intent_ledger" in payload
    assert ORACLE_OVERRIDE["pentest_oracle"]["prerequisites"] in system
    legacy_card = load_snapshot().profiles["pentest_oracle"].selection.prerequisites
    assert legacy_card not in system
    assert ("names", LINEAGE) in calls and ("overrides",) in calls
    assert ("decide_payload", 6) in calls
    planner = Planner(ScriptedClient(
        [text(json.dumps({"summary": "done", "objective_outcome": "incomplete"}))]),
        fx.fixture_registry())
    planner.finalize(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert ("finalize_payload", 6) in calls


def test_a8_legacy_mode_uses_the_legacy_names_and_card_and_never_loads_slice_b(monkeypatch):
    def forbidden():
        raise AssertionError("slice B touched in legacy mode")

    monkeypatch.setattr(iterative, "_lineage_payload_module", forbidden)
    loaded = _recording_prompts(monkeypatch)
    model = ScriptedClient([_valid_round6()])
    planner = Planner(model, fx.fixture_registry())
    planner.decide(_oracle_spec(LEGACY_SPEC), fx.state_round6())
    system = model.calls[0][0][0].content
    for legacy_name, lineage_name in LINEAGE_PROMPTS.items():
        assert legacy_name in loaded and lineage_name not in loaded
    assert load_snapshot().profiles["pentest_oracle"].selection.prerequisites in system
    assert ORACLE_OVERRIDE["pentest_oracle"]["prerequisites"] not in system


def test_a8_lineage_mode_without_slice_b_fails_closed_before_the_model(monkeypatch):
    real = iterative.importlib.import_module

    def missing(name, *args):
        if name == iterative._LINEAGE_PAYLOAD_MODULE:
            raise ModuleNotFoundError(name, name=name)
        return real(name, *args)

    monkeypatch.setattr(iterative.importlib, "import_module", missing)
    x, h = _pair()
    model = ScriptedClient([_valid_round6()])
    with pytest.raises(PlannerError) as caught:
        Planner(model, fx.fixture_registry()).decide(
            LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert str(caught.value) == "intent lineage payload builder unavailable"
    assert model.calls == []


def test_open_required_work_passed_to_the_builder_is_the_unconfirmed_spec_entries():
    x, h = _pair()
    seen = []

    class Builder(fx.FakePayloadBuilder):
        def decide_payload(self, *args, **kw):
            seen.append(dict(kw["open_required_work"]))
            return super().decide_payload(*args, **kw)

    planner, _ = _planner([_valid_round6()], builder=Builder())
    planner.decide(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert seen == [{"login_and_list": ("r6_login", "r6_list")}]
    # A clean completion of a listed intent confirms the entry: nothing is open.
    done = IntentExecutionSummary(
        intent_id="r6_login", worker_run_id="w-login", round_index=5, intent="login",
        target=fx.ORIGIN, stop_reason=StopReason.COMPLETED, final_text="ok", steps=1,
        tool_calls=0,
    )
    state = replace(fx.state_round6(), summaries=(*fx.state_round6().summaries, done))
    assert iterative.open_required_work(LSPEC, state) == {}
    assert iterative.open_required_work(LSPEC, fx.state_round6()) == {
        "login_and_list": ("r6_login", "r6_list")}


# =========================================================================== T1-7 (planner)


@pytest.mark.parametrize("kind", ["worker", "attempt", "extra_skip", "skip_kind"])
def test_t1_7_direct_call_membership_substitution_fails_in_decide_and_validate(kind):
    x, h = _pair()
    variant = fx.issue(_variant_records(kind), for_round=6)[0]
    kw = {"expected_run_id": RUN, "round_index": 6, "expected_policy_id": POLICY_1_ID}
    assert verify_round_input(variant, h, **kw) is SnapshotFault.MEMBERSHIP
    decision = PlannerDecision(round_index=6, action=PlannerAction.CONTINUE, summary="s",
                               intents=(IntentTask(id="n_new", intent="i", task="t",
                                                   instructions="s", tools=(), max_steps=2,
                                                   max_tool_calls=1),))
    builder = fx.FakePayloadBuilder()
    planner, model = _planner([_valid_round6()], builder=builder)
    for call in (
        lambda ctx: planner.decide(LSPEC, fx.state_round6(), intent_context=ctx,
                                   lineage_handoff=h),
        lambda ctx: planner.validate_decision(LSPEC, decision, fx.state_round6(),
                                              intent_context=ctx, lineage_handoff=h),
    ):
        with pytest.raises(PlannerError) as caught:
            call(variant)
        assert str(caught.value) == "intent lineage context unavailable: membership"
    assert builder.calls == [] and model.calls == []
    # Control: the admitted pair succeeds at both entries.
    assert planner.validate_decision(LSPEC, decision, fx.state_round6(), intent_context=x,
                                     lineage_handoff=h).intents[0].id == "n_new"
    assert planner.decide(LSPEC, fx.state_round6(), intent_context=x,
                          lineage_handoff=h).intents[0].id == "n_new"


def test_t1_7_equal_epoch_state_substitution_fails_in_decide_and_validate():
    store = IntentContextStore(RUN, POLICY_1, True)
    store.append_sealed(fx.round6_records(), ExclusionEpoch(0, 0, True))
    s = ExclusionState(RUN, ExclusionEpoch(1, 0, True), frozenset({"zz-unrelated"}),
                       lambda text: False)
    s_prime = ExclusionState(RUN, ExclusionEpoch(1, 0, True), frozenset({"r5_params"}),
                             lambda text: False)
    x = store.issue_round_input(for_round=6, exclusion=s, accounts=None)
    h = freeze_handoff(x, run_id=RUN, round_index=6, policy_id=POLICY_1_ID,
                       assurance_policy_present=True, journal_membership=x.membership,
                       exclusion=s)
    fields = {f.name: getattr(x, f.name) for f in dataclasses.fields(x)}
    x2 = LineageRoundInput(**{**fields, "exclusion": s_prime})
    # Preconditions: X'' is internally valid, has the admitted binding, and only comparison 8
    # tells it apart.
    assert x2.binding == h.input_binding
    kw = {"expected_run_id": RUN, "round_index": 6, "expected_policy_id": POLICY_1_ID}
    assert verify_round_input(x2, h, **kw) is SnapshotFault.EXCLUSION
    payload = json.dumps(_decision([_intent("n_new", prior_intent_refs=["r5_params_notices"])]))
    builder = fx.FakePayloadBuilder()
    planner, model = _planner([_response(payload)], builder=builder)
    decision = planner.parse_decision(LSPEC, payload, fx.state_round6(), intent_context=x,
                                      lineage_handoff=h)
    for call in (
        lambda ctx: planner.decide(LSPEC, fx.state_round6(), intent_context=ctx,
                                   lineage_handoff=h),
        lambda ctx: planner.validate_decision(LSPEC, decision, fx.state_round6(),
                                              intent_context=ctx, lineage_handoff=h),
    ):
        with pytest.raises(PlannerError) as caught:
            call(x2)
        assert str(caught.value) == "intent lineage context unavailable: exclusion"
    assert builder.calls == [] and model.calls == []
    # Control: (X, H) decides with the ref to the producer and the payload is built.
    decided = planner.decide(LSPEC, fx.state_round6(), intent_context=x, lineage_handoff=h)
    assert decided.intents[0].prior_intent_refs == ("r5_params_notices",)
    assert builder.calls == [("decide", 6)]
