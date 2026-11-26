"""XSS proof rules never promote incomplete or contradictory browser facts."""

from __future__ import annotations

import pytest

from base_harness.tools.builtin.xss.evidence_criteria import (
    classify_browser_proof,
    is_verified_script_numeric_probe,
    is_verified_script_string_probe,
)
from base_harness.types import Verdict


def _observation(*, executed: bool) -> dict:
    return {
        "source_kind": "browser_runtime",
        "observation_complete": True,
        "observation_window_ms": 1500,
        "blocked_requests": 0,
        "response_modified": False,
        "devtools_injected": False,
        "render_mode": "html" if executed else "text",
        "literal_value_visible": not executed,
        "dom_element_created": executed,
        "probe_executed": executed,
        "reproduced_after_reload": True,
        "probe_before_render": None,
        "probe_after_render": 1 if executed else None,
        "probe_after_reload": 1 if executed else None,
        "baseline_probe_executed": False,
        "baseline_dom_element_created": False,
        "baseline_literal_value_visible": False,
        "baseline_reproduced_after_reload": True,
        "baseline_observation_complete": True,
        "baseline_observation_window_ms": 1500,
    }


@pytest.mark.parametrize(
    ("executed", "verdict", "reason"),
    [
        (True, Verdict.FAIL, "XSS_BROWSER_EXECUTION"),
        (False, Verdict.PASS, "XSS_BROWSER_SAFE_RENDER"),
    ],
)
def test_complete_browser_chain(executed, verdict, reason) -> None:
    decision = classify_browser_proof(_observation(executed=executed), baseline_required=True)
    assert decision.verdict is verdict
    assert decision.reason_code == reason


def test_matched_passive_font_blocks_allow_only_confirmed_execution() -> None:
    observation = _observation(executed=True)
    observation.update(
        observation_kind="reflected", blocked_requests=2, matched_passive_font_blocks=2
    )
    proof = classify_browser_proof(observation, baseline_required=True)
    assert (proof.verdict, proof.reason_code) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")
    assert classify_browser_proof(observation).verdict is Verdict.REVIEW

    observation = _observation(executed=False)
    observation.update(
        observation_kind="reflected", blocked_requests=2, matched_passive_font_blocks=2
    )
    assert classify_browser_proof(observation, baseline_required=True).verdict is Verdict.REVIEW


@pytest.mark.parametrize(
    "changes",
    [
        {"matched_passive_font_blocks": 1},
        {"matched_passive_font_blocks": True},
        {"observation_kind": "stored_generic"},
        {"observation_kind": "reflected", "probe_executed": False},
        {"observation_kind": "reflected", "reproduced_after_reload": False},
        {"matched_passive_font_blocks": 0},
    ],
)
def test_unmatched_or_untrusted_blocks_remain_review(changes: dict) -> None:
    observation = _observation(executed=True)
    observation.update(
        observation_kind="dom", blocked_requests=2, matched_passive_font_blocks=2
    )
    observation.update(changes)
    assert classify_browser_proof(observation, baseline_required=True).verdict is Verdict.REVIEW


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("observation_complete", False),
        ("observation_window_ms", 999),
        ("blocked_requests", 1),
        ("response_modified", True),
        ("devtools_injected", True),
        ("baseline_probe_executed", True),
        ("baseline_observation_window_ms", 999),
        ("literal_value_visible", None),
    ],
)
def test_incomplete_or_untrusted_observation_is_review(field, value) -> None:
    observation = _observation(executed=True)
    observation[field] = value
    decision = classify_browser_proof(observation, baseline_required=True)
    assert decision.verdict is Verdict.REVIEW
    assert decision.reason_code == "XSS_BROWSER_INCOMPLETE"


@pytest.mark.parametrize(
    "missing", ["probe_before_render", "probe_after_render", "probe_after_reload"]
)
def test_missing_probe_timing_field_is_review(missing: str) -> None:
    observation = _observation(executed=False)
    del observation[missing]
    decision = classify_browser_proof(observation)
    assert decision.verdict is Verdict.REVIEW
    assert decision.reason_code == "XSS_BROWSER_INCOMPLETE"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("render_mode", "text"),
        ("dom_element_created", False),
        ("probe_after_reload", None),
        ("probe_before_render", 1),
        ("reproduced_after_reload", False),
    ],
)
def test_execution_claim_with_conflicting_signals_is_review(field, value) -> None:
    observation = _observation(executed=True)
    observation[field] = value
    decision = classify_browser_proof(observation)
    assert decision.verdict is Verdict.REVIEW
    assert decision.reason_code == "XSS_BROWSER_CONFLICT"


def test_synthetic_browser_fact_is_not_proof() -> None:
    observation = _observation(executed=True)
    observation["source_kind"] = "synthetic_browser_fixture"
    decision = classify_browser_proof(observation)
    assert decision.verdict is Verdict.REVIEW
    assert decision.reason_code == "XSS_BROWSER_INCOMPLETE"


def _script_observation() -> dict:
    observation = _observation(executed=True)
    observation.update(render_mode="undetermined", dom_element_created=False)
    return observation


def test_domless_script_execution_requires_verified_source_and_baseline() -> None:
    observation = _script_observation()
    assert classify_browser_proof(observation, baseline_required=True).verdict is Verdict.REVIEW
    assert (
        classify_browser_proof(observation, verified_script_string_probe=True).verdict
        is Verdict.REVIEW
    )
    decision = classify_browser_proof(
        observation, baseline_required=True, verified_script_string_probe=True
    )
    assert (decision.verdict, decision.reason_code) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")


def test_domless_numeric_script_execution_requires_verified_source_and_baseline() -> None:
    observation = _script_observation()
    assert classify_browser_proof(observation, baseline_required=True).verdict is Verdict.REVIEW
    assert (
        classify_browser_proof(observation, verified_script_numeric_probe=True).verdict
        is Verdict.REVIEW
    )
    decision = classify_browser_proof(
        observation, baseline_required=True, verified_script_numeric_probe=True
    )
    assert (decision.verdict, decision.reason_code) == (Verdict.FAIL, "XSS_BROWSER_EXECUTION")


@pytest.mark.parametrize(
    ("template_id", "expression"),
    [
        ("script_numeric_function_breakout_variable_v1", "window.{id}=1"),
        ("script_numeric_function_breakout_bracket_v1", "window['{id}']=1"),
        ("script_numeric_function_breakout_global_v1", "globalThis['{id}']=1"),
        ("script_numeric_function_breakout_self_v1", "self['{id}']=1"),
        ("script_numeric_function_breakout_this_v1", 'this["{id}"]=1'),
    ],
)
def test_numeric_script_source_gate_accepts_only_exact_function_breakout(
    template_id: str, expression: str
) -> None:
    probe_id = "__xss_probe_abcdef012345"
    value = "21;}" + expression.format(id=probe_id) + ";{"
    baseline = (
        "<script>function fnEdit(_board_id){"
        "document.location.href='noticeedit.php?board_id='+21;}"
        "function fnDelete(){if (true) {return 1;}}</script>"
    )
    probe = baseline.replace("+21;}", "+" + value + ";}")
    args = dict(
        original_value="21",
        probe_value=value,
        probe_id=probe_id,
        baseline_html=baseline,
        probe_html=probe,
        template_id=template_id,
    )
    assert is_verified_script_numeric_probe(**args)
    assert not is_verified_script_numeric_probe(
        **{**args, "template_id": "script_numeric_function_breakout_unknown_v1"}
    )
    assert not is_verified_script_numeric_probe(**{**args, "probe_html": probe + probe})
    assert not is_verified_script_numeric_probe(
        **{**args, "probe_html": probe.replace(value, value.replace("=1", "=2"))}
    )
    assert not is_verified_script_numeric_probe(
        **{**args, "baseline_html": baseline.replace("+21;", "+'21';")}
    )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("render_mode", "text"),
        ("literal_value_visible", True),
        ("dom_element_created", True),
        ("probe_executed", False),
        ("reproduced_after_reload", False),
        ("probe_before_render", 1),
        ("probe_after_render", True),
        ("probe_after_reload", 2),
    ],
)
def test_domless_script_conflicting_signals_stay_review(field: str, value: object) -> None:
    observation = _script_observation()
    observation[field] = value
    assert (
        classify_browser_proof(
            observation, baseline_required=True, verified_script_string_probe=True
        ).verdict
        is Verdict.REVIEW
    )


def test_script_probe_requires_exact_payload_and_inline_script_context() -> None:
    marker = "__xss_probe_abcdef012345"
    value = f"17';}}window.{marker}=1;function __harness_resume_{marker}(){{var _='"
    baseline = "<script>function f(){x='17';}</script>"
    probe = f"<script>function f(){{x='{value}';}}</script>"
    args = dict(
        original_value="17",
        probe_value=value,
        probe_id=marker,
        baseline_html=baseline,
        probe_html=probe,
    )
    assert is_verified_script_string_probe(**args)
    assert not is_verified_script_string_probe(**{**args, "probe_value": value + "alert(1)"})
    assert not is_verified_script_string_probe(**{**args, "probe_html": f"<div>{value}</div>"})
    assert not is_verified_script_string_probe(**{**args, "probe_html": probe + probe})
    encoded = probe.replace("'", "&#39;")
    assert not is_verified_script_string_probe(**{**args, "probe_html": encoded})
    nested = "<script>function f(){if (true) {x='17';}}</script>"
    assert not is_verified_script_string_probe(**{**args, "baseline_html": nested})


@pytest.mark.parametrize(
    ("template_id", "expression"),
    [
        ("script_single_quote_function_breakout_variable_v1", "window.{id}=1"),
        ("script_single_quote_function_breakout_bracket_v1", "window['{id}']=1"),
        ("script_single_quote_function_breakout_global_v1", "globalThis['{id}']=1"),
        ("script_single_quote_function_breakout_self_v1", "self['{id}']=1"),
        ("script_single_quote_function_breakout_this_v1", 'this["{id}"]=1'),
    ],
)
def test_script_probe_accepts_only_the_selected_vetted_variant(
    template_id: str, expression: str
) -> None:
    marker = "__xss_probe_abcdef012345"
    value = (
        "17';}" + expression.format(id=marker)
        + f";function __harness_resume_{marker}(){{var _='"
    )
    args = dict(
        original_value="17",
        probe_value=value,
        probe_id=marker,
        baseline_html="<script>function f(){x='17';}</script>",
        probe_html=f"<script>function f(){{x='{value}';}}</script>",
        template_id=template_id,
    )
    assert is_verified_script_string_probe(**args)
    assert not is_verified_script_string_probe(
        **{**args, "template_id": "script_single_quote_function_breakout_unknown_v1"}
    )
    wrong = "script_single_quote_function_breakout_variable_v1"
    if template_id != wrong:
        assert not is_verified_script_string_probe(**{**args, "template_id": wrong})
