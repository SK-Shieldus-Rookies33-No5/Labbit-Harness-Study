"""Bounded XSS capability probes use same-run evidence and never expose secrets."""

import json
from urllib.parse import parse_qs, quote, urlsplit

import pytest

from base_harness.tools.builtin.xss.capability import xss_capability_tools
from base_harness.tools.builtin.xss.payload_portfolio import candidate_templates
from base_harness.tools.builtin.xss.reflected_dom import (
    xss_verify_dom_tool,
    xss_verify_reflected_tool,
)
from base_harness.tools.builtin.xss.verdict import XssObservationStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict

TARGET = "https://example.invalid/search"
BASELINE_URL = TARGET + "?q=baseline"
ORIGINAL_ID = "__xss_probe_abcdef012345"
ORIGINAL_PAYLOAD = f"<script>window.{ORIGINAL_ID}=1</script>"
PROBE_URL = TARGET + "?q=" + quote(ORIGINAL_PAYLOAD, safe="")


def _record(call_id: str, url: str, html: str, second: int) -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": "GET",
            "url": url,
            "auth_context_id": "",
            "body": {"state": "not_applicable", "text": "", "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
            "body": {"state": "captured", "text": html, "truncated": False},
        },
        "execution": {
            "error": None,
            "timeout": False,
            "redirects": [],
            "sent_at": f"2020-01-01T00:00:{second:02d}+00:00",
        },
    }


def _observation(
    *,
    baseline_id: str,
    probe_call_id: str,
    probe_id: str,
    probe_url: str,
    value: str,
    after: bool | int | None,
    executed: bool = True,
    created: bool = True,
) -> dict:
    return {
        "observation_kind": "reflected",
        "input_location": "query",
        "source_transaction_id": probe_call_id,
        "baseline_transaction_id": baseline_id,
        "baseline_url": BASELINE_URL,
        "display_url": probe_url,
        "observed_value": value,
        "probe_id": probe_id,
        "observed_at": "2020-01-01T00:00:30+00:00",
        "baseline_probe_executed": False,
        "baseline_dom_element_created": False,
        "baseline_literal_value_visible": False,
        "baseline_reproduced_after_reload": True,
        "baseline_observation_complete": True,
        "baseline_observation_window_ms": 1000,
        "render_mode": "html" if created else "text",
        "literal_value_visible": False,
        "dom_element_created": created,
        "probe_executed": executed,
        "reproduced_after_reload": True,
        "probe_before_render": None,
        "probe_after_render": after,
        "probe_after_reload": after,
        "observation_complete": True,
        "observation_window_ms": 1000,
        "blocked_requests": 0,
        "response_modified": False,
        "devtools_injected": False,
    }


def _setup(*, original_after: int | None = 1, safe_targets=(TARGET,)):
    store = TransactionStore()
    observations = XssObservationStore()
    store.add("run", _record("baseline", BASELINE_URL, "<html>baseline</html>", 0))
    store.add("run", _record("probe", PROBE_URL, f"<html>{ORIGINAL_PAYLOAD}</html>", 1))
    observations._record_runtime(
        "run",
        "browser",
        _observation(
            baseline_id="baseline",
            probe_call_id="probe",
            probe_id=ORIGINAL_ID,
            probe_url=PROBE_URL,
            value=ORIGINAL_PAYLOAD,
            after=original_after,
        ),
    )
    ids = frozenset({"baseline", "probe", "browser"})
    args = {
        "baseline_call_id": "baseline",
        "probe_call_id": "probe",
        "observation_call_id": "browser",
        "mode": "reflected",
        "input_location": "query",
        "parameter": "q",
        "template_id": "html_text_script_variable_v1",
        "probe_id": ORIGINAL_ID,
    }
    tokens = iter(f"{n:012x}" for n in range(1, 8))
    tools = xss_capability_tools(
        store,
        observations,
        repeat_safe_targets=safe_targets,
        id_factory=lambda: next(tokens),
    )
    plan_tool, summary_tool = tools
    return store, observations, plan_tool, summary_tool, ids, args


def _setup_script_text(
    prefix: str = "17",
    template_id: str = "script_single_quote_function_breakout_variable_v1",
):
    target = "https://example.invalid/noticeview.php"
    baseline_url = target + "?board_id=" + quote(prefix, safe="")
    probe_id = "__xss_probe_abcdef012345"
    expression = {
        "script_single_quote_function_breakout_variable_v1": f"window.{probe_id}=1",
        "script_single_quote_function_breakout_bracket_v1": f"window['{probe_id}']=1",
        "script_single_quote_function_breakout_global_v1": f"globalThis['{probe_id}']=1",
    }[template_id]
    payload = prefix + "';}" + expression + ";function __harness_resume_" + probe_id + "(){var _='"
    probe_url = target + "?board_id=" + quote(payload, safe="")
    store, observations = TransactionStore(), XssObservationStore()
    script_prefix = (
        "<html><script>function fnEdit(id){"
        "document.location.href='noticeedit.php?board_id='+'"
    )
    script_suffix = "';}</script></html>"
    store.add(
        "run",
        _record("baseline", baseline_url, script_prefix + prefix + script_suffix, 0),
    )
    store.add(
        "run",
        _record("probe", probe_url, script_prefix + payload + script_suffix, 1),
    )
    observed = _observation(
        baseline_id="baseline",
        probe_call_id="probe",
        probe_id=probe_id,
        probe_url=probe_url,
        value=payload,
        after=1,
        created=False,
    )
    observed.update(baseline_url=baseline_url, render_mode="undetermined")
    observations._record_runtime("run", "browser", observed)
    ids = frozenset({"baseline", "probe", "browser"})
    args = {
        "baseline_call_id": "baseline",
        "probe_call_id": "probe",
        "observation_call_id": "browser",
        "mode": "reflected",
        "input_location": "query",
        "parameter": "board_id",
        "template_id": template_id,
        "probe_id": probe_id,
    }
    tokens = iter(f"{n:012x}" for n in range(1, 8))
    plan_tool, summary_tool = xss_capability_tools(
        store,
        observations,
        repeat_safe_targets=(target,),
        id_factory=lambda: next(tokens),
    )
    return store, observations, plan_tool, summary_tool, ids, args, target, baseline_url


def test_plan_uses_only_verified_fail_and_three_curated_cases() -> None:
    store, observations, plan_tool, _, ids, args = _setup()
    verified = xss_verify_reflected_tool(store, observations).handler(
        {
            "baseline_call_id": "baseline",
            "probe_call_id": "probe",
            "observation_call_id": "browser",
            "probe_id": ORIGINAL_ID,
            "parameter": "q",
        },
        ToolContext("run", "verify", ids),
    )
    assert verified.findings[0].verdict is Verdict.FAIL
    output = plan_tool.handler(args, ToolContext("run", "cap_plan", ids, scan_target=TARGET))
    plan = json.loads(output.content)
    assert plan["plan_status"] == "ready"
    assert plan["max_cases"] == 3
    assert [case["case_id"] for case in plan["cases"]] == [
        "syntax_img_onerror",
        "dom_read",
        "script_visible_cookie_present",
    ]
    for case in plan["cases"]:
        assert parse_qs(urlsplit(case["http_request"]["url"]).query).keys() == {"q"}
        assert case["probe_id"] in case["http_request"]["url"]
        assert case["browser_call_id"].startswith("cap_browser_")
        assert case["xss_browser_probe"]["baseline_call_id"] == "baseline"
        assert case["xss_browser_probe"]["probe_call_id"] == case["http_call_id"]
        assert "example.invalid" in case["http_request"]["url"]
    assert store.get("run", "cap_plan") is None


def test_five_case_portfolio_is_bounded_and_does_not_exfiltrate() -> None:
    _, _, plan_tool, _, ids, args = _setup()
    output = plan_tool.handler({**args, "max_cases": 5}, ToolContext("run", "cap_plan", ids))
    plan = json.loads(output.content)
    assert [case["case_id"] for case in plan["cases"]] == [
        "syntax_img_onerror",
        "dom_read",
        "script_visible_cookie_present",
        "syntax_svg_onload",
        "same_origin_response_read",
    ]
    fetch = plan["cases"][-1]["http_request"]["url"]
    assert "fetch%28location.href" in fetch
    assert "redirect%3A%27error%27" in fetch
    assert "https%3A%2F%2F" not in fetch
    assert "document.cookie" in plan["cases"][2]["http_request"]["url"]
    assert "document.cookie=" not in plan["cases"][2]["http_request"]["url"]


def test_plan_rejects_unproven_execution_or_unapproved_target() -> None:
    _, _, plan_tool, _, ids, args = _setup(original_after=None)
    output = json.loads(plan_tool.handler(args, ToolContext("run", "cap_plan", ids)).content)
    assert output["plan_status"] == "REVIEW" and output["cases"] == []
    _, _, plan_tool, _, ids, args = _setup(safe_targets=())
    output = json.loads(plan_tool.handler(args, ToolContext("run", "cap_plan", ids)).content)
    assert output["plan_status"] == "REVIEW" and output["cases"] == []


def test_summary_uses_only_linked_runtime_evidence_and_masks_cookie_values() -> None:
    store, observations, plan_tool, summary_tool, ids, args = _setup()
    plan = json.loads(plan_tool.handler(args, ToolContext("run", "cap_plan", ids)).content)
    ids = set(ids) | {"cap_plan"}
    for index, case in enumerate(plan["cases"], 3):
        http_id, browser_id = case["http_call_id"], case["browser_call_id"]
        url = case["http_request"]["url"]
        payload = parse_qs(urlsplit(url).query)["q"][0]
        store.add("run", _record(http_id, url, f"<html>{payload}</html>", index))
        after = 1 if case["category"] == "syntax" else case["case_id"] == "dom_read"
        observations._record_runtime(
            "run",
            browser_id,
            _observation(
                baseline_id="baseline",
                probe_call_id=http_id,
                probe_id=case["probe_id"],
                probe_url=url,
                value=payload,
                after=after,
            ),
        )
        ids.update({http_id, browser_id})
    # This value exists only in a captured header and must never reach the summary.
    store.get("run", "probe")["request"]["headers"] = [
        {"name": "Cookie", "value": "PHPSESSID=private_session_value"}
    ]
    output = summary_tool.handler(
        {"plan_call_id": "cap_plan"}, ToolContext("run", "cap_summary", frozenset(ids))
    )
    result = json.loads(output.content)
    assert [case["status"] for case in result["cases"]] == [
        "OBSERVED",
        "OBSERVED",
        "NOT_OBSERVED",
    ]
    assert "private_session_value" not in output.content
    assert result["xss_verdict"] == "FAIL"


def test_complete_but_nonexecuting_syntax_is_not_observed() -> None:
    store, observations, plan_tool, summary_tool, ids, args = _setup()
    plan = json.loads(
        plan_tool.handler({**args, "max_cases": 1}, ToolContext("run", "cap_plan", ids)).content
    )
    case = plan["cases"][0]
    url = case["http_request"]["url"]
    payload = parse_qs(urlsplit(url).query)["q"][0]
    store.add("run", _record(case["http_call_id"], url, f"<html>{payload}</html>", 3))
    observations._record_runtime(
        "run",
        case["browser_call_id"],
        _observation(
            baseline_id="baseline",
            probe_call_id=case["http_call_id"],
            probe_id=case["probe_id"],
            probe_url=url,
            value=payload,
            after=None,
            executed=False,
            created=True,
        ),
    )
    all_ids = frozenset(set(ids) | {"cap_plan", case["http_call_id"], case["browser_call_id"]})
    output = summary_tool.handler(
        {"plan_call_id": "cap_plan"}, ToolContext("run", "summary", all_ids)
    )
    assert json.loads(output.content)["cases"][0]["status"] == "NOT_OBSERVED"


def test_missing_browser_observation_is_inconclusive() -> None:
    store, _, plan_tool, summary_tool, ids, args = _setup()
    plan = json.loads(plan_tool.handler(args, ToolContext("run", "cap_plan", ids)).content)
    case = plan["cases"][0]
    url = case["http_request"]["url"]
    payload = parse_qs(urlsplit(url).query)["q"][0]
    store.add("run", _record(case["http_call_id"], url, f"<html>{payload}</html>", 3))
    result = json.loads(
        summary_tool.handler(
            {"plan_call_id": "cap_plan"},
            ToolContext("run", "summary", frozenset(set(ids) | {"cap_plan", case["http_call_id"]})),
        ).content
    )
    assert all(case["status"] == "INCONCLUSIVE" for case in result["cases"])


def test_verified_script_string_runs_bounded_capability_cases_without_cookie_values() -> None:
    store, observations, plan_tool, summary_tool, ids, args, target, baseline_url = (
        _setup_script_text()
    )
    finding = xss_verify_reflected_tool(store, observations).handler(
        {
            "baseline_call_id": "baseline",
            "probe_call_id": "probe",
            "observation_call_id": "browser",
            "probe_id": args["probe_id"],
            "parameter": "board_id",
        },
        ToolContext("run", "verify", ids),
    )
    assert finding.findings[0].verdict is Verdict.FAIL
    plan = json.loads(
        plan_tool.handler(args, ToolContext("run", "cap_plan", ids, scan_target=target)).content
    )
    assert plan["plan_status"] == "ready"
    assert [case["case_id"] for case in plan["cases"]] == [
        "syntax_script_string",
        "dom_read",
        "script_visible_cookie_present",
    ]
    store.get("run", "probe")["request"]["headers"] = [
        {"name": "Cookie", "value": "PHPSESSID=private_session_value"}
    ]
    all_ids = set(ids) | {"cap_plan"}
    for index, case in enumerate(plan["cases"], 3):
        url = case["http_request"]["url"]
        payload = parse_qs(urlsplit(url).query)["board_id"][0]
        assert payload.startswith("17';}window.")
        assert payload.endswith("(){var _='")
        assert "<script>" not in payload
        assert "https://" not in payload
        assert case["probe_id"] in payload
        assert case["template_id"] == "capability_script_text_script_string_v1"
        if case["case_id"] == "script_visible_cookie_present":
            assert "document.cookie.length>0" in payload
            assert "document.cookie=" not in payload
        http_id, browser_id = case["http_call_id"], case["browser_call_id"]
        store.add("run", _record(http_id, url, "<script>" + payload + "</script>", index))
        after = 1 if case["category"] == "syntax" else case["case_id"] == "dom_read"
        observed = _observation(
            baseline_id="baseline",
            probe_call_id=http_id,
            probe_id=case["probe_id"],
            probe_url=url,
            value=payload,
            after=after,
            created=False,
        )
        observed.update(baseline_url=baseline_url, render_mode="undetermined")
        observations._record_runtime("run", browser_id, observed)
        all_ids.update({http_id, browser_id})
    output = summary_tool.handler(
        {"plan_call_id": "cap_plan"}, ToolContext("run", "cap_summary", frozenset(all_ids))
    )
    result = json.loads(output.content)
    assert [case["status"] for case in result["cases"]] == [
        "OBSERVED", "OBSERVED", "NOT_OBSERVED"
    ]
    assert "17';}" not in output.content
    assert "document.cookie.length" not in output.content
    assert "private_session_value" not in output.content


def test_script_string_capability_rejects_unvetted_record_prefix() -> None:
    _, _, plan_tool, _, ids, args, target, _ = _setup_script_text("17!")
    output = json.loads(
        plan_tool.handler(args, ToolContext("run", "cap_plan", ids, scan_target=target)).content
    )
    assert output["plan_status"] == "REVIEW"
    assert output["cases"] == []


@pytest.mark.parametrize(
    ("template_id", "property_template"),
    [
        ("script_single_quote_function_breakout_bracket_v1", "window['{id}']"),
        ("script_single_quote_function_breakout_global_v1", "globalThis['{id}']"),
    ],
)
def test_alternate_script_string_variant_keeps_confirmed_delivery(
    template_id: str, property_template: str
) -> None:
    _, _, plan_tool, _, ids, args, target, _ = _setup_script_text(template_id=template_id)
    output = json.loads(
        plan_tool.handler(
            {**args, "max_cases": 4}, ToolContext("run", "cap_plan", ids, scan_target=target)
        ).content
    )
    assert output["plan_status"] == "ready"
    assert [case["case_id"] for case in output["cases"]] == [
        "syntax_script_string",
        "dom_read",
        "script_visible_cookie_present",
        "same_origin_response_read",
    ]
    for case in output["cases"]:
        payload = parse_qs(urlsplit(case["http_request"]["url"]).query)["board_id"][0]
        assert property_template.format(id=case["probe_id"]) in payload
        assert f"window.{case['probe_id']}" not in payload
        assert "https://" not in payload


def test_script_string_capability_rejects_unverified_source_context() -> None:
    store, _, plan_tool, _, ids, args, target, _ = _setup_script_text()
    store.get("run", "baseline")["response"]["body"]["text"] = "<html>baseline</html>"
    output = json.loads(
        plan_tool.handler(args, ToolContext("run", "cap_plan", ids, scan_target=target)).content
    )
    assert output["plan_status"] == "REVIEW"
    assert output["cases"] == []


def _portfolio_case(
    template_id: str,
    payload: str,
    *,
    mode: str = "reflected",
    input_location: str = "query",
    attempt: int = 2,
) -> tuple[dict, dict]:
    """Supply one complete second-attempt HTTP/browser proof to both tools."""
    target = "https://example.invalid/portfolio"
    probe_call_id, browser_call_id = f"probe_{attempt}", f"browser_{attempt}"
    if input_location == "fragment_query":
        baseline_url = target + "#/view?q=baseline"
        probe_url = target + "#/view?q=" + quote(payload, safe="")
    else:
        baseline_url = target + "?q=baseline"
        probe_url = target + "?q=" + quote(payload, safe="")
    if mode == "dom":
        baseline_html = probe_html = "<html><main id='result'></main></html>"
    elif template_id.startswith("html_text_input_value_"):
        quote_char = "'" if "_single_" in template_id else '"'
        baseline_html = (
            f"<html><p>baseline</p><input value={quote_char}baseline{quote_char}></html>"
        )
        probe_html = f"<html><p>{payload}</p><input value={quote_char}{payload}{quote_char}></html>"
    elif payload.startswith(("'>", '\">')):
        quote_char = payload[0]
        baseline_html = f"<html><input value={quote_char}baseline{quote_char}></html>"
        probe_html = f"<html><input value={quote_char}{payload}{quote_char}></html>"
    elif template_id.startswith("input_value_") or template_id.startswith("data_attr_"):
        quote_char = "'" if "_single_" in template_id else '"'
        tag = "input value" if template_id.startswith("input_value_") else "div data-q"
        baseline_html = f"<html><{tag}={quote_char}baseline{quote_char}></html>"
        probe_html = f"<html><{tag}={quote_char}{payload}{quote_char}></html>"
    else:
        baseline_html = "<html><p>baseline</p></html>"
        probe_html = f"<html><p>{payload}</p></html>"

    store, observations = TransactionStore(), XssObservationStore()
    store.add("run", _record("baseline", baseline_url, baseline_html, 0))
    store.add("run", _record(probe_call_id, probe_url, probe_html, 1))
    observed = _observation(
        baseline_id="baseline",
        probe_call_id=probe_call_id,
        probe_id=ORIGINAL_ID,
        probe_url=probe_url,
        value=payload,
        after=1,
    )
    observed.update(
        observation_kind=mode,
        input_location=input_location,
        baseline_url=baseline_url,
    )
    observations._record_runtime("run", browser_call_id, observed)
    ids = frozenset({"baseline", probe_call_id, browser_call_id})
    args = {
        "baseline_call_id": "baseline",
        "probe_call_id": probe_call_id,
        "observation_call_id": browser_call_id,
        "mode": mode,
        "input_location": input_location,
        "parameter": "q",
        "template_id": template_id,
        "probe_id": ORIGINAL_ID,
        "max_cases": 3,
    }
    verifier = (
        xss_verify_reflected_tool(store, observations)
        if mode == "reflected"
        else xss_verify_dom_tool(store, observations)
    )
    result = verifier.handler(
        {
            key: args[key]
            for key in (
                "baseline_call_id",
                "probe_call_id",
                "observation_call_id",
                "input_location",
                "parameter",
                "probe_id",
            )
        },
        ToolContext("run", "verify", ids),
    )
    assert result.findings[0].verdict is Verdict.FAIL
    tokens = iter(f"{n:012x}" for n in range(1, 8))
    plan_tool, _ = xss_capability_tools(
        store,
        observations,
        repeat_safe_targets=(target,),
        id_factory=lambda: next(tokens),
    )
    plan = json.loads(
        plan_tool.handler(args, ToolContext("run", "cap_plan", ids, scan_target=target)).content
    )
    return plan, args


@pytest.mark.parametrize(
    ("template_id", "payload", "mode", "location", "attempt"),
    [
        (
            "html_text_img_onerror_variable_v1",
            f'<img src="data:image/png;base64,AA" onerror="window.{ORIGINAL_ID}=1">',
            "reflected",
            "query",
            2,
        ),
        (
            "html_text_svg_onload_variable_v1",
            f"<svg onload=window.{ORIGINAL_ID}=1>",
            "reflected",
            "query",
            3,
        ),
        (
            "query_svg_onload_variable_v1",
            f"<svg onload=window.{ORIGINAL_ID}=1>",
            "dom",
            "query",
            2,
        ),
        (
            "fragment_img_onerror_variable_v1",
            f'<img src="data:image/png;base64,AA" onerror="window.{ORIGINAL_ID}=1">',
            "dom",
            "fragment_query",
            3,
        ),
    ],
)
def test_second_portfolio_probe_can_start_impact_check(
    template_id: str, payload: str, mode: str, location: str, attempt: int
) -> None:
    plan, _ = _portfolio_case(
        template_id, payload, mode=mode, input_location=location, attempt=attempt
    )
    assert plan["plan_status"] == "ready"
    assert plan["max_cases"] == 3
    assert len(plan["cases"]) == 3
    assert all(case["browser_call_id"].startswith("cap_browser_") for case in plan["cases"])


@pytest.mark.parametrize("family", ["input_value", "data_attr", "html_text_input_value"])
@pytest.mark.parametrize("quote_kind,quote_char", [("single", "'"), ("double", '"')])
@pytest.mark.parametrize("delivery", ["svg_onload", "script"])
def test_quoted_attribute_portfolio_variant_starts_impact_check(
    family: str, quote_kind: str, quote_char: str, delivery: str
) -> None:
    template_id = f"{family}_{quote_kind}_{delivery}_variable_v1"
    expression = f"window.{ORIGINAL_ID}=1"
    element = (
        f'<svg onload="{expression}">'
        if delivery == "svg_onload"
        else f"<script>{expression}</script>"
    )
    plan, _ = _portfolio_case(template_id, quote_char + ">" + element)
    assert plan["plan_status"] == "ready"
    assert len(plan["cases"]) == 3


def test_portfolio_capability_rejects_template_mismatch() -> None:
    payload = f"<svg onload=window.{ORIGINAL_ID}=1>"
    plan, _ = _portfolio_case("html_text_img_onerror_variable_v1", payload)
    assert plan["plan_status"] == "REVIEW"
    assert plan["cases"] == []


def test_portfolio_capability_rejects_wrong_mode() -> None:
    payload = f"<svg onload=window.{ORIGINAL_ID}=1>"
    plan, _ = _portfolio_case("query_svg_onload_variable_v1", payload, mode="reflected")
    assert plan["plan_status"] == "REVIEW"
    assert plan["cases"] == []


@pytest.mark.parametrize(
    ("template_id", "context_kind", "mode", "location", "quote_char"),
    [
        ("script_type_v1", "html_text", "reflected", "query", ""),
        ("audio_data_onerror_v1", "quoted_attr", "reflected", "query", '"'),
        ("img_single_quote_v1", "dom_fragment", "dom", "fragment_query", ""),
    ],
)
def test_expanded_probe_starts_impact_check_with_exact_confirmed_spelling(
    template_id: str, context_kind: str, mode: str, location: str, quote_char: str
) -> None:
    template = next(
        item for item in candidate_templates(context_kind) if item.template_id == template_id
    )
    payload = template.render(ORIGINAL_ID, quote=quote_char)
    plan, _ = _portfolio_case(
        template_id, payload, mode=mode, input_location=location
    )
    assert plan["plan_status"] == "ready"
    assert len(plan["cases"]) == 3
    same_family = next(case for case in plan["cases"] if case["case_id"] == "dom_read")
    url_parts = urlsplit(same_family["http_request"]["url"])
    query = url_parts.query if location == "query" else url_parts.fragment.partition("?")[2]
    value = parse_qs(query)["q"][0]
    expected_prefix = (quote_char + ">" if quote_char else "") + template.markup.split(
        "__HARNESS_SIGNAL__"
    )[0]
    assert value.startswith(expected_prefix)


def test_expanded_probe_rejects_mismatched_original_markup() -> None:
    payload = f"<script>window.{ORIGINAL_ID}=1</script>"
    plan, _ = _portfolio_case("script_type_v1", payload)
    assert plan["plan_status"] == "REVIEW"
    assert plan["cases"] == []
