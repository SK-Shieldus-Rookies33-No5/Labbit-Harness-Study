"""A generic planner selects only evidence-linked, repeat-safe XSS probes."""

import json
import re
import shutil
import subprocess
from html import escape
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from jsonschema import Draft202012Validator

from base_harness.tools.builtin.xss.filter_profile import make_calibration
from base_harness.tools.builtin.xss.payload_portfolio import MAX_EXPANDED_PROBES
from base_harness.tools.builtin.xss.probe_plan import (
    _replace_body_value,
    _replace_marker,
    _target,
    xss_probe_plan_tool,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

MARKER = "MARKER_XSS_2468"
TARGET = "https://example.invalid:8443/arbitrary/search"
URL = TARGET + "?view=list&q=" + MARKER + "&lang=ko"


def test_probe_plan_schema_exposes_portfolio_limits_and_same_worker_requirement() -> None:
    tool = xss_probe_plan_tool(TransactionStore())
    validator = Draft202012Validator(tool.parameters)
    base = {
        "mode": "reflected", "marker_call_id": "marker_http",
        "marker": MARKER, "parameter": "q",
    }
    assert validator.is_valid({**base, "max_probes": 3})
    assert not validator.is_valid({**base, "max_probes": 4})
    assert validator.is_valid({**base, "payload_portfolio": "expanded", "max_probes": 4})
    assert not validator.is_valid({
        **base, "payload_portfolio": "expanded", "max_probes": MAX_EXPANDED_PROBES + 1,
    })
    assert validator.is_valid({**base, "mode": "stored", "max_probes": 1})
    assert not validator.is_valid({**base, "mode": "stored", "max_probes": 2})
    assert not validator.is_valid({
        **base, "mode": "stored", "payload_portfolio": "expanded", "max_probes": 1,
    })
    assert "same worker run" in tool.description


def test_target_normalizes_default_port_and_ipv6() -> None:
    assert _target("https://example.invalid/search?q=x") == "https://example.invalid:443/search"
    assert _target("http://[::1]:8080/search?q=x") == "http://[::1]:8080/search"


@pytest.mark.parametrize("location,media", [
    ("form_body", "application/x-www-form-urlencoded"),
    ("json_body", "application/json"),
])
def test_post_probe_plan_preserves_other_fields_and_requires_approval(
    location: str, media: str,
) -> None:
    record = _record(url=TARGET + "?view=list")
    record["request"].update({
        "method": "POST",
        "headers": [{"name": "Content-Type", "value": media}],
        "body": {
            "state": "captured",
            "text": (
                "q=" + MARKER + "&lang=ko" if location == "form_body"
                else '{"q":"' + MARKER + '","lang":"ko"}'
            ),
            "truncated": False,
        },
    })
    store = TransactionStore()
    store.add("run", record)
    tool = xss_probe_plan_tool(store, id_factory=lambda: "abcdef0123456789")
    output = tool.handler(
        {"mode": "reflected", "input_location": location,
         "marker_call_id": "marker_http", "marker": MARKER, "parameter": "q"},
        ToolContext("run", "plan", frozenset({"marker_http"})),
    )
    assert not output.is_error
    plan = json.loads(output.content)
    assert plan["plan_status"] == "approval_required"
    assert plan["reason_code"] == "XSS_POST_EXACT_WRITE_APPROVAL_REQUIRED"
    assert plan["probes"][0]["request_tool"] == "xss_send_planned_post"
    assert "request_arguments" not in plan["probes"][0]
    changed = _replace_body_value(
        record["request"]["body"]["text"], location, "q", MARKER,
        plan["probes"][0]["value"],
    )
    assert changed is not None
    assert "lang" in changed


def _record(
    *,
    url: str = URL,
    body: str = "<p>" + MARKER + "</p>",
    truncated: bool = False,
    status: int = 200,
    auth_context_id: str = "",
) -> dict:
    return {
        "run_id": "run",
        "transaction_id": "marker_http",
        "request": {"method": "GET", "url": url, "auth_context_id": auth_context_id},
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": "text/html; charset=utf-8"}],
            "body": {"state": "captured", "text": body, "truncated": truncated},
        },
        "execution": {"error": None, "timeout": False},
    }


def _plan(
    record: dict,
    *,
    mode: str = "reflected",
    marker_prefix: str = "",
    input_location: str | None = None,
    safe_targets: tuple[str, ...] = (TARGET,),
    run_id: str = "run",
    evidence_ids: frozenset[str] = frozenset({"marker_http"}),
) -> tuple[dict, TransactionStore]:
    store = TransactionStore()
    store.add("run", record)
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=safe_targets, id_factory=lambda: "abcdef0123456789"
    )
    arguments = {
        "mode": mode,
        "marker_call_id": "marker_http",
        "marker": MARKER,
        "parameter": "q",
    }
    if input_location is not None:
        arguments["input_location"] = input_location
    if marker_prefix:
        arguments["marker_prefix"] = marker_prefix
    result = tool.handler(arguments, ToolContext(run_id, "plan", evidence_ids))
    assert not result.is_error
    assert result.findings == ()
    return json.loads(result.content), store


def test_arbitrary_get_path_generates_one_benign_probe_without_sending() -> None:
    result, store = _plan(_record())
    assert result["plan_status"] == "ready"
    assert result["original_context"]["context"] == "html_text"
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["probe_id"] == "__xss_probe_abcdef012345"
    assert probe["value"] == "<script>window.__xss_probe_abcdef012345=1</script>"
    assert probe["request_tool"] == "http_request"
    query = parse_qs(urlsplit(probe["request_arguments"]["url"]).query)
    assert query == {"view": ["list"], "q": [probe["value"]], "lang": ["ko"]}
    assert result["xss_verdict"] == "REVIEW"
    assert store.get("run", "marker_http")["request"]["url"] == URL
    assert store.get("run", "plan") is None


def test_expanded_plan_uses_same_run_calibration_without_claiming_safety() -> None:
    store = TransactionStore()
    store.add("run", _record())
    calibration = make_calibration(MARKER)
    calibration_record = _record(
        url=URL.replace(MARKER, quote(calibration, safe="")),
        body="<p>" + escape(calibration) + "</p>",
    )
    calibration_record["transaction_id"] = "calibration_http"
    store.add("run", calibration_record)
    ids = iter(f"{number:012x}" for number in range(1, 40))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    output = tool.handler(
        {
            "mode": "reflected", "marker_call_id": "marker_http",
            "calibration_call_id": "calibration_http", "marker": MARKER,
            "parameter": "q", "max_probes": 8, "payload_portfolio": "expanded",
        },
        ToolContext("run", "plan", frozenset({"marker_http", "calibration_http"})),
    )
    plan = json.loads(output.content)
    assert plan["plan_status"] == "ready"
    assert plan["filter_profile"]["status"] == "OBSERVED"
    assert plan["filter_profile"]["transformations"]["lt"] == "html_entity"
    assert plan["selection_strategy"] == "context_filter_feedback_v1"
    assert plan["available_template_count"] > plan["max_probe_requests"] == 8
    assert all("family" in probe and "variant_kind" in probe for probe in plan["probes"])


def test_simple_single_quoted_function_string_generates_one_bounded_probe() -> None:
    url = TARGET + "?view=list&q=17" + MARKER + "&lang=ko"
    body = (
        "<script>function fnEdit(_board_id){ "
        "document.location.href = 'noticeedit.php?board_id=' + '17"
        + MARKER
        + "'; }</script>"
    )
    result, store = _plan(_record(url=url, body=body), marker_prefix="17")
    assert result["plan_status"] == "ready"
    assert result["original_context"]["context"] == "script_text"
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["template_id"] == "script_single_quote_function_breakout_variable_v1"
    assert probe["value"] == (
        "17';}window.__xss_probe_abcdef012345=1;"
        "function __harness_resume___xss_probe_abcdef012345(){var _='"
    )
    assert probe["expected_browser_signal"] == {
        "dom_tag": "",
        "window_property": "__xss_probe_abcdef012345",
        "value": 1,
    }
    query = parse_qs(urlsplit(probe["request_arguments"]["url"]).query)
    assert query == {"view": ["list"], "q": [probe["value"]], "lang": ["ko"]}
    assert body.replace("17" + MARKER, probe["value"]) == (
        "<script>function fnEdit(_board_id){ document.location.href = "
        "'noticeedit.php?board_id=' + '17';}"
        "window.__xss_probe_abcdef012345=1;"
        "function __harness_resume___xss_probe_abcdef012345(){var _=''; }</script>"
    )
    assert store.ids("run") == ["marker_http"]


@pytest.mark.parametrize("declaration", ["const", "let", "var"])
@pytest.mark.parametrize("portfolio", ["core", "expanded"])
def test_first_top_level_js_declaration_plans_one_parity_probe(
    declaration: str, portfolio: str,
) -> None:
    body = (
        "<html><script>\n  " + declaration + " caption = '" + MARKER + "';\n"
        "  document.getElementById('print-caption').textContent = caption;\n"
        "  document.getElementById('print-button').addEventListener('click', "
        "() => window.print());\n</script></html>"
    )
    result = _portfolio(
        _record(body=body), budget=8 if portfolio == "expanded" else 3,
        payload_portfolio=portfolio,
    )
    assert result["plan_status"] == "ready"
    assert result["original_context"]["context"] == "script_text"
    assert result["max_probe_requests"] == result["available_template_count"] == 1
    probe = result["probes"][0]
    assert probe["template_id"] == "script_single_quote_declaration_parity_variable_v1"
    assert probe["family"] == "inline_script"
    assert probe["variant_kind"] == "string_breakout"
    assert probe["value"] == (
        "';window.__xss_probe_abcdef012345=1;//"
        "\\';window.__xss_probe_abcdef012345=1;//"
    )
    assert probe["expected_browser_signal"] == {
        "dom_tag": "", "window_property": "__xss_probe_abcdef012345", "value": 1,
    }
    if portfolio == "core":
        assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query)["q"] == [
            probe["value"]
        ]
    else:
        assert "request_arguments" not in probe
    assert result["xss_verdict"] == "REVIEW"
    if (node := shutil.which("node")) is not None:
        for injected in (probe["value"], probe["value"].replace("'", "\\'")):
            script = re.search(
                r"<script>(.*?)</script>", body.replace(MARKER, injected), re.DOTALL
            )
            assert script is not None
            syntax = subprocess.run(
                [node, "--check"], input=script.group(1), text=True,
                capture_output=True, check=False, timeout=5,
            )
            assert syntax.returncode == 0, syntax.stderr


@pytest.mark.parametrize("code", [
    "const caption = 'prefix" + MARKER + "';",
    "// preceding comment\nconst caption = '" + MARKER + "';",
    "if (flag) {const caption = '" + MARKER + "';}",
    "const caption = '\\" + MARKER + "';",
    'const caption = "' + MARKER + '";',
    "const caption = '" + MARKER + "'; const other = '" + MARKER + "';",
])
def test_top_level_js_declaration_ambiguous_context_stays_review(code: str) -> None:
    result, _ = _plan(_record(body="<script>" + code + "</script>"))
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] in {
        "XSS_CONTEXT_TEMPLATE_UNAVAILABLE", "XSS_MARKER_CONTEXT_MISSING",
    }


@pytest.mark.parametrize("enclosing_tag", ["textarea", "title"])
def test_raw_text_context_plans_only_matching_close_tag(enclosing_tag: str) -> None:
    body = f"<{enclosing_tag}>{MARKER}</{enclosing_tag}>"
    result = _portfolio(_record(body=body))
    assert result["plan_status"] == "ready"
    assert result["original_context"]["tag"] == enclosing_tag
    assert result["available_template_count"] == 3
    assert result["max_probe_requests"] == 3
    assert [probe["expected_browser_signal"]["dom_tag"] for probe in result["probes"]] == [
        "script", "img", "svg"
    ]
    assert all(
        probe["value"].startswith(f"</{enclosing_tag}>")
        and probe["variant_kind"] == "raw_text_close"
        and f"window.{probe['probe_id']}=1" in probe["value"]
        for probe in result["probes"]
    )
    expanded = _portfolio(
        _record(body=body), budget=4, payload_portfolio="expanded"
    )
    assert expanded["plan_status"] == "ready"
    assert expanded["available_template_count"] == len(expanded["probes"]) == 4
    assert expanded["probes"][3]["template_id"] == (
        f"raw_text_{enclosing_tag}_img_mixed_close_variable_v1"
    )
    assert expanded["probes"][3]["value"].startswith(
        "</TeXtArEa>" if enclosing_tag == "textarea" else "</TiTlE>"
    )


def test_raw_text_marker_prefix_is_not_guessed_as_a_close_tag() -> None:
    result, _ = _plan(
        _record(url=TARGET + "?q=17" + MARKER, body=f"<textarea>17{MARKER}</textarea>"),
        marker_prefix="17",
    )
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"


@pytest.mark.parametrize("portfolio,budget", [("core", 3), ("expanded", 8)])
def test_style_text_context_plans_one_fixed_local_effect_probe(
    portfolio: str, budget: int,
) -> None:
    body = f"<html><head><style>:root{{--accent: {MARKER};}}</style></head></html>"
    result = _portfolio(
        _record(body=body), budget=budget, payload_portfolio=portfolio,
    )
    assert result["plan_status"] == "ready"
    assert result["original_context"]["context"] == "style_text"
    assert result["available_template_count"] == 1
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["template_id"] == "style_text_img_close_variable_v1"
    assert probe["family"] == "style_text"
    assert probe["variant_kind"] == "style_close"
    assert probe["value"] == (
        '</style><img src="data:image/png;base64,AA" '
        'onerror="window.__xss_probe_abcdef012345=1"><style>'
    )
    assert probe["expected_browser_signal"] == {
        "dom_tag": "img", "window_property": "__xss_probe_abcdef012345", "value": 1,
    }
    if portfolio == "core":
        assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query)["q"] == [
            probe["value"]
        ]
    else:
        assert "request_arguments" not in probe
        assert result["request_encoding"] == "source_call_marker_replacement_v1"
    assert result["xss_verdict"] == "REVIEW"


def test_style_text_prefix_and_ambiguous_reflection_remain_review() -> None:
    body = f"<style>:root{{--accent:{MARKER};}}</style>"
    prefixed, _ = _plan(
        _record(url=TARGET + "?q=17" + MARKER, body=body.replace(MARKER, "17" + MARKER)),
        marker_prefix="17",
    )
    assert prefixed["plan_status"] == "REVIEW"
    assert prefixed["reason_code"] == "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"
    ambiguous, _ = _plan(_record(body=body + body))
    assert ambiguous["plan_status"] == "REVIEW"
    assert ambiguous["reason_code"] == "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"


def test_flat_numeric_function_tail_generates_balanced_top_level_probe() -> None:
    url = TARGET + "?view=list&q=21" + MARKER + "&lang=ko"
    body = (
        "<script>function fnEdit(_board_id){ "
        "document.location.href = 'noticeedit.php?board_id=' + 21"
        + MARKER
        + "; } function fnDelete(id){ if(id){ return 1; } }</script>"
    )
    result, store = _plan(_record(url=url, body=body), marker_prefix="21")
    assert result["plan_status"] == "ready"
    assert result["original_context"]["context"] == "script_text"
    probe = result["probes"][0]
    assert probe["template_id"] == "script_numeric_function_breakout_variable_v1"
    assert probe["value"] == "21;}window.__xss_probe_abcdef012345=1;{"
    assert probe["expected_browser_signal"] == {
        "dom_tag": "", "window_property": "__xss_probe_abcdef012345", "value": 1,
    }
    assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query)["q"] == [
        probe["value"]
    ]
    after = body.replace("21" + MARKER, probe["value"])
    assert after.count(probe["value"]) == 1
    assert "window.__xss_probe_abcdef012345=1;{; }" in after
    if (node := shutil.which("node")) is not None:
        script = re.search(r"<script>(.*?)</script>", after, re.DOTALL)
        assert script is not None
        syntax = subprocess.run(
            [node, "--check"], input=script.group(1), text=True,
            capture_output=True, check=False, timeout=5,
        )
        assert syntax.returncode == 0, syntax.stderr
    assert store.ids("run") == ["marker_http"]


def test_numeric_function_probe_variants_preserve_original_record_key() -> None:
    url = TARGET + "?q=21" + MARKER
    body = (
        "<script>function fnEdit(x){ "
        "document.location.href = 'noticeedit.php?board_id=' + 21"
        + MARKER + "; }</script>"
    )
    result = _portfolio(_record(url=url, body=body), prefix="21")
    assert result["plan_status"] == "ready"
    assert [probe["template_id"] for probe in result["probes"]] == [
        "script_numeric_function_breakout_variable_v1",
        "script_numeric_function_breakout_bracket_v1",
        "script_numeric_function_breakout_global_v1",
    ]
    assert all(
        probe["value"].startswith("21;}") and probe["value"].endswith(";{")
        for probe in result["probes"]
    )


def test_expanded_portfolio_still_plans_numeric_function_probes() -> None:
    url = TARGET + "?q=21" + MARKER
    body = (
        "<script>function fnEdit(x){ "
        "document.location.href = 'noticeedit.php?board_id=' + 21"
        + MARKER + "; }</script>"
    )
    store = TransactionStore()
    store.add("run", _record(url=url, body=body))
    ids = iter(f"{number:012x}" for number in range(1, 6))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    output = tool.handler(
        {
            "mode": "reflected", "marker_call_id": "marker_http", "marker": MARKER,
            "parameter": "q", "marker_prefix": "21", "max_probes": 16,
            "payload_portfolio": "expanded",
        },
        ToolContext("run", "plan", frozenset({"marker_http"})),
    )
    assert not output.is_error
    plan = json.loads(output.content)
    assert plan["plan_status"] == "ready"
    assert [probe["template_id"] for probe in plan["probes"]] == [
        "script_numeric_function_breakout_variable_v1",
        "script_numeric_function_breakout_bracket_v1",
        "script_numeric_function_breakout_global_v1",
        "script_numeric_function_breakout_self_v1",
        "script_numeric_function_breakout_this_v1",
    ]
    assert plan["max_probe_requests"] == plan["available_template_count"] == 5
    assert [probe["variant_kind"] for probe in plan["probes"]] == [
        "core", "core", "core", "js_receiver", "js_receiver",
    ]
    assert all(probe["family"] == "inline_script" for probe in plan["probes"])
    assert plan["probes"][3]["value"].startswith("21;}self['")
    assert plan["probes"][4]["value"].startswith('21;}this["')


def test_expanded_string_script_variants_preserve_record_key() -> None:
    url = TARGET + "?q=17" + MARKER
    body = (
        "<script>function fnEdit(x){ "
        "document.location.href = 'noticeedit.php?board_id=' + '17"
        + MARKER + "'; }</script>"
    )
    store = TransactionStore()
    store.add("run", _record(url=url, body=body))
    ids = iter(f"{number:012x}" for number in range(1, 6))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    output = tool.handler(
        {
            "mode": "reflected", "marker_call_id": "marker_http", "marker": MARKER,
            "parameter": "q", "marker_prefix": "17", "max_probes": 5,
            "payload_portfolio": "expanded",
        },
        ToolContext("run", "plan", frozenset({"marker_http"})),
    )
    plan = json.loads(output.content)
    assert plan["plan_status"] == "ready"
    assert [probe["template_id"] for probe in plan["probes"]] == [
        "script_single_quote_function_breakout_variable_v1",
        "script_single_quote_function_breakout_bracket_v1",
        "script_single_quote_function_breakout_global_v1",
        "script_single_quote_function_breakout_self_v1",
        "script_single_quote_function_breakout_this_v1",
    ]
    assert plan["available_template_count"] == len(plan["probes"]) == 5
    assert all(probe["value"].startswith("17';}") for probe in plan["probes"])
    assert plan["probes"][3]["value"].find("self['") > 0
    assert plan["probes"][4]["value"].find('this["') > 0


def test_expanded_numeric_script_orders_extra_quotes_from_calibration() -> None:
    url = TARGET + "?q=21" + MARKER
    body = "<script>function f(x){value=21" + MARKER + ";}</script>"
    store = TransactionStore()
    store.add("run", _record(url=url, body=body))
    calibration = make_calibration(MARKER)
    transformed = calibration.replace(f"{MARKER}Q03Q'", f"{MARKER}Q03Q&#39;")
    calibration_record = _record(
        url=url.replace(MARKER, quote(calibration, safe="")),
        body="<p>" + transformed + "</p>",
    )
    calibration_record["transaction_id"] = "calibration_http"
    store.add("run", calibration_record)
    ids = iter(f"{number:012x}" for number in range(1, 6))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    output = tool.handler(
        {
            "mode": "reflected", "marker_call_id": "marker_http",
            "calibration_call_id": "calibration_http", "marker": MARKER,
            "parameter": "q", "marker_prefix": "21", "max_probes": 5,
            "payload_portfolio": "expanded",
        },
        ToolContext("run", "plan", frozenset({"marker_http", "calibration_http"})),
    )
    plan = json.loads(output.content)
    assert plan["plan_status"] == "ready"
    assert plan["filter_profile"]["transformations"]["single_quote"] == "html_entity"
    assert [probe["template_id"] for probe in plan["probes"][3:]] == [
        "script_numeric_function_breakout_this_v1",
        "script_numeric_function_breakout_self_v1",
    ]


@pytest.mark.parametrize(
    "body",
    [
        "<script>function f(x){ if(x){ value = 21" + MARKER + "; } }</script>",
        "<script>function f(x){ value = 21" + MARKER + "; other(); }</script>",
        '<script>function f(x){ value = "21' + MARKER + '"; }</script>',
        "<script>function f(x){ // comment\nvalue = 21" + MARKER + "; }</script>",
        "<script src='/app.js'>function f(x){ value = 21" + MARKER + "; }</script>",
        "<script>function f(x){ value = 21" + MARKER + "; }</script><p>" + MARKER + "</p>",
    ],
)
def test_numeric_function_ambiguous_context_stays_review(body: str) -> None:
    result, _ = _plan(
        _record(url=TARGET + "?q=21" + MARKER, body=body), marker_prefix="21"
    )
    assert result["plan_status"] == "REVIEW"
    assert result["probes"] == []


def _portfolio(
    record: dict, *, mode: str = "reflected", location: str | None = None,
    prefix: str = "", budget: int = 3, payload_portfolio: str = "core",
) -> dict:
    store = TransactionStore()
    store.add("run", record)
    ids = iter((
        "abcdef0123456789", "bcdef0123456789a", "cdef0123456789ab",
        "def0123456789abc",
    ))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    args = {
        "mode": mode, "marker_call_id": "marker_http", "marker": MARKER,
        "parameter": "q", "max_probes": budget,
        "payload_portfolio": payload_portfolio,
    }
    if location is not None:
        args["input_location"] = location
    if prefix:
        args["marker_prefix"] = prefix
    output = tool.handler(args, ToolContext("run", "plan", frozenset({"marker_http"})))
    assert not output.is_error
    return json.loads(output.content)


def test_opt_in_html_text_portfolio_is_distinct_and_bounded() -> None:
    result = _portfolio(_record())
    assert result["plan_status"] == "ready"
    assert result["max_probe_requests"] == len(result["probes"]) == 3
    assert [probe["expected_browser_signal"]["dom_tag"] for probe in result["probes"]] == [
        "script", "img", "svg"
    ]
    assert len({probe["probe_id"] for probe in result["probes"]}) == 3
    assert len({probe["template_id"] for probe in result["probes"]}) == 3
    for probe in result["probes"]:
        assert f"window.{probe['probe_id']}=1" in probe["value"]
        assert "alert(" not in probe["value"]
        assert "document.cookie" not in probe["value"]
        assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query) == {
            "view": ["list"], "q": [probe["value"]], "lang": ["ko"]
        }


def test_expanded_portfolio_plans_distinct_evidence_linked_probes() -> None:
    store = TransactionStore()
    store.add("run", _record())
    ids = iter(f"{number:012x}" for number in range(1, 17))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    result = tool.handler(
        {
            "mode": "reflected",
            "marker_call_id": "marker_http",
            "marker": MARKER,
            "parameter": "q",
            "max_probes": 16,
            "payload_portfolio": "expanded",
        },
        ToolContext("run", "plan", frozenset({"marker_http"})),
    )
    assert not result.is_error
    plan = json.loads(result.content)
    assert plan["plan_status"] == "ready"
    assert plan["request_encoding"] == "source_call_marker_replacement_v1"
    assert "request_url_template" not in plan
    assert plan["replacement_marker"] == MARKER
    assert all("request_arguments" not in probe for probe in plan["probes"])
    assert len(plan["probes"]) == plan["max_probe_requests"] == 16
    assert len({probe["template_id"] for probe in plan["probes"]}) == 16
    assert len({probe["probe_id"] for probe in plan["probes"]}) == 16
    assert {"audio", "video", "iframe"} <= {
        probe["expected_browser_signal"]["dom_tag"] for probe in plan["probes"]
    }
    for probe in plan["probes"]:
        assert f"window.{probe['probe_id']}=1" in probe["value"]
        assert "alert(" not in probe["value"]
        assert "document.cookie" not in probe["value"]
        materialized = _replace_marker(
            URL, "q", plan["replacement_marker"],
            probe["value"], marker_prefix=plan["marker_prefix"],
        )
        assert materialized is not None
        assert parse_qs(urlsplit(materialized).query)["q"] == [
            probe["value"]
        ]


def test_expanded_plan_does_not_repeat_a_long_normal_query() -> None:
    ordinary_value = "k" * 3000
    long_url = TARGET + "?q=" + MARKER + "&ordinary=" + ordinary_value
    store = TransactionStore()
    store.add("run", _record(url=long_url))
    ids = iter(f"{number:012x}" for number in range(1, MAX_EXPANDED_PROBES + 1))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    output = tool.handler(
        {
            "mode": "reflected", "marker_call_id": "marker_http", "marker": MARKER,
            "parameter": "q", "max_probes": MAX_EXPANDED_PROBES,
            "payload_portfolio": "expanded",
        },
        ToolContext("run", "plan", frozenset({"marker_http"})),
    )
    plan = json.loads(output.content)
    assert plan["plan_status"] == "ready"
    assert len(plan["probes"]) == MAX_EXPANDED_PROBES
    assert ordinary_value not in output.content
    assert len(output.content) < 20_000


def test_opt_in_script_string_portfolio_preserves_record_prefix() -> None:
    url = TARGET + "?q=17" + MARKER
    body = (
        "<script>function fnEdit(x){ "
        "document.location.href = 'noticeedit.php?board_id=' + '17"
        + MARKER + "'; }</script>"
    )
    result = _portfolio(_record(url=url, body=body), prefix="17")
    assert result["plan_status"] == "ready"
    assert result["max_probe_requests"] == len(result["probes"]) == 3
    assert [probe["template_id"] for probe in result["probes"]] == [
        "script_single_quote_function_breakout_variable_v1",
        "script_single_quote_function_breakout_bracket_v1",
        "script_single_quote_function_breakout_global_v1",
    ]
    for probe in result["probes"]:
        assert probe["value"].startswith("17';}")
        assert probe["value"].endswith("(){var _='")
        assert "alert(" not in probe["value"]
        assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query)["q"] == [
            probe["value"]
        ]


def test_opt_in_dom_portfolio_does_not_repeat_a_template() -> None:
    url = TARGET + "?q=" + MARKER
    result = _portfolio(_record(url=url, body="<main>ok</main>"), mode="dom", location="query")
    assert result["plan_status"] == "ready"
    assert result["max_probe_requests"] == len(result["probes"]) == 2
    assert [probe["expected_browser_signal"]["dom_tag"] for probe in result["probes"]] == [
        "img", "svg"
    ]


def test_opt_in_quoted_attribute_portfolio_uses_three_deliveries() -> None:
    result = _portfolio(_record(body=f'<input name="q" value="{MARKER}">'))
    assert result["plan_status"] == "ready"
    assert result["max_probe_requests"] == len(result["probes"]) == 3
    assert [probe["expected_browser_signal"]["dom_tag"] for probe in result["probes"]] == [
        "img", "svg", "script"
    ]
    assert all(probe["value"].startswith('">') for probe in result["probes"])


def test_stored_portfolio_needs_separate_write_approvals() -> None:
    result = _portfolio(_record(), mode="stored", budget=2)
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_STORED_MULTI_WRITE_UNSUPPORTED"
    assert result["probes"] == []


@pytest.mark.parametrize("budget", [0, 4, True, "3"])
def test_invalid_probe_budget_remains_review(budget: object) -> None:
    result = _portfolio(_record(), budget=budget)
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_PROBE_BUDGET_INVALID"
    assert result["probes"] == []


@pytest.mark.parametrize(
    "body",
    [
        '<script>function f(x){ const value = "17' + MARKER + '"; }</script>',
        "<script>const value = '17" + MARKER + "';</script>",
        "<script>function f(x){ if(x){const value = '17" + MARKER + "';} }</script>",
        "<script>function f(x){ // comment\nconst value = '17" + MARKER + "'; }</script>",
        "<script>function f(x){ const value = '17\\" + MARKER + "'; }</script>",
        "<script>function f(x){ const value = '17" + MARKER + "'; x++; }</script>",
        '<script>const fake = "function f(x){ const value = \'17'
        + MARKER
        + '\'; }";</script>',
        "<script>function f(x){ doSomething(); const value = '17"
        + MARKER
        + "'; }</script>",
        "<script src='/app.js'>function f(x){ const value = '17" + MARKER + "'; }</script>",
        "<script>function f(x){ const value = '17" + MARKER + "'; }</script>"
        + "<p>" + MARKER + "</p>",
    ],
)
def test_ambiguous_script_context_remains_review(body: str) -> None:
    url = TARGET + "?q=17" + MARKER
    result, _ = _plan(_record(url=url, body=body), marker_prefix="17")
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"
    assert result["probes"] == []


def test_script_prefix_must_match_the_whole_selected_query_value() -> None:
    body = "<script>function f(x){ const value = '17" + MARKER + "'; }</script>"
    no_prefix, _ = _plan(_record(url=TARGET + "?q=17" + MARKER, body=body))
    assert no_prefix["reason_code"] == "XSS_MARKER_INPUT_MISMATCH"
    wrong_prefix, _ = _plan(
        _record(url=TARGET + "?q=18" + MARKER, body=body), marker_prefix="17"
    )
    assert wrong_prefix["reason_code"] == "XSS_MARKER_INPUT_MISMATCH"
    unsafe_prefix, _ = _plan(
        _record(url=TARGET + "?q=17" + MARKER, body=body), marker_prefix="17'"
    )
    assert unsafe_prefix["reason_code"] == "XSS_INVALID_INPUT"
    non_script, _ = _plan(
        _record(url=TARGET + "?q=17" + MARKER, body="<p>17" + MARKER + "</p>"),
        marker_prefix="17",
    )
    assert non_script["reason_code"] == "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"


@pytest.mark.parametrize(
    ("quote_kind", "template_id"),
    [
        ('"', "html_text_input_value_double_img_onerror_variable_v1"),
        ("'", "html_text_input_value_single_img_onerror_variable_v1"),
    ],
)
def test_one_html_text_and_one_whole_input_value_use_one_bounded_probe(
    quote_kind: str, template_id: str
) -> None:
    body = (
        f"<main><strong>{MARKER}</strong></main>"
        f"<form><input value={quote_kind}{MARKER}{quote_kind}></form>"
    )
    result, store = _plan(_record(body=body))
    assert result["plan_status"] == "ready"
    assert result["original_context"]["context"] == "html_text_and_input_value"
    assert result["original_context"]["count"] == 2
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["template_id"] == template_id
    assert probe["value"] == (
        quote_kind
        + '><img src="data:image/png;base64,AA" '
        + 'onerror="window.__xss_probe_abcdef012345=1">'
    )
    assert probe["expected_browser_signal"]["dom_tag"] == "img"
    assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query)["q"] == [
        probe["value"]
    ]
    assert store.get("run", "plan") is None


@pytest.mark.parametrize(
    "body",
    [
        f"<p>{MARKER}</p><span>{MARKER}</span>",
        f"<p>{MARKER}</p><input value=prefix{MARKER}>",
        f"<p>{MARKER}</p><input value='prefix{MARKER}'>",
        f"<p>{MARKER}</p><a href='{MARKER}'>link</a>",
        f"<script>{MARKER}</script><input value='{MARKER}'>",
        f"<p>{MARKER}</p><input value='{MARKER}' value='other'>",
        f"<p>{MARKER}</p><input value='{MARKER}'><span>{MARKER}</span>",
    ],
)
def test_other_multiple_reflections_remain_review(body: str) -> None:
    result, _ = _plan(_record(body=body))
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"
    assert result["probes"] == []


def test_plan_preserves_registered_auth_context_reference() -> None:
    result, _ = _plan(_record(auth_context_id="viewer"))
    assert result["probes"][0]["request_arguments"]["auth_context_id"] == "viewer"


def test_side_effect_safety_is_operator_configured_not_model_claimed() -> None:
    result, _ = _plan(_record(), safe_targets=())
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_GET_SIDE_EFFECT_UNKNOWN"
    assert result["probes"] == []


def test_linked_get_safety_check_receives_full_marker_and_probe_urls() -> None:
    seen: list[str] = []

    def exact_query_names(url: str) -> bool:
        seen.append(url)
        parts = urlsplit(url)
        return parts.path == "/arbitrary/search" and all(
            item.partition("=")[0] in {"view", "q", "lang"}
            for item in parts.query.split("&")
        )

    store = TransactionStore()
    store.add("run", _record())
    tool = xss_probe_plan_tool(
        store, linked_repeat_safe_target_check=exact_query_names,
        id_factory=lambda: "abcdef0123456789",
    )
    arguments = {
        "mode": "reflected", "marker_call_id": "marker_http",
        "marker": MARKER, "parameter": "q",
    }
    context = ToolContext("run", "plan", frozenset({"marker_http"}))
    result = json.loads(tool.handler(arguments, context).content)
    assert result["plan_status"] == "ready"
    assert seen[0] == URL
    assert result["probes"][0]["request_arguments"]["url"] in seen

    seen.clear()
    store = TransactionStore()
    store.add("run", _record(url=URL + "&action=delete"))
    tool = xss_probe_plan_tool(
        store, linked_repeat_safe_target_check=exact_query_names,
    )
    result = json.loads(tool.handler(arguments, context).content)
    assert result["reason_code"] == "XSS_GET_SIDE_EFFECT_UNKNOWN"
    assert seen == [URL + "&action=delete"]


def test_stored_mode_explicitly_needs_its_evidence_contract() -> None:
    result, _ = _plan(_record(), mode="stored")
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_MODE_PLAN_NOT_IMPLEMENTED"
    assert result["missing_evidence"]
    assert result["probes"] == []


def test_arbitrary_fragment_query_dom_plan_keeps_network_url_unchanged() -> None:
    url = TARGET + "?view=list#/preview?panel=all&q=" + MARKER + "&lang=ko"
    result, store = _plan(_record(url=url, body="<main>Preview</main>"), mode="dom")
    assert result["plan_status"] == "ready"
    assert result["mode"] == "dom"
    assert result["input"]["location"] == "fragment_query"
    assert result["original_context"] == {
        "context": "client_fragment",
        "server_html_marker_occurrences": 0,
    }
    assert result["next_tools"][-1] == "xss_verify_dom"
    probe = result["probes"][0]
    assert probe["value"] == (
        '<img src="data:image/png;base64,AA" '
        'onerror="window.__xss_probe_abcdef012345=1">'
    )
    assert probe["expected_browser_signal"]["dom_tag"] == "img"
    planned = probe["request_arguments"]["url"]
    assert planned.split("#", 1)[0] == url.split("#", 1)[0]
    fragment_query = urlsplit(planned).fragment.split("?", 1)[1]
    assert parse_qs(fragment_query) == {
        "panel": ["all"],
        "q": [probe["value"]],
        "lang": ["ko"],
    }
    assert store.get("run", "plan") is None


def test_dom_query_plan_uses_one_network_free_image_probe() -> None:
    body = (
        "<div id='result'></div><script>"
        "const x = new URLSearchParams(location.search);"
        "document.getElementById('result').innerHTML = x.get('q');"
        "</script>"
    )
    result, store = _plan(
        _record(body=body), mode="dom", input_location="query"
    )
    assert result["plan_status"] == "ready"
    assert result["mode"] == "dom"
    assert result["input"]["location"] == "query"
    assert result["original_context"] == {
        "context": "client_query",
        "server_html_marker_occurrences": 0,
    }
    assert result["max_probe_requests"] == len(result["probes"]) == 1
    probe = result["probes"][0]
    assert probe["template_id"] == "query_img_onerror_variable_v1"
    assert probe["value"] == (
        '<img src="data:image/png;base64,AA" '
        'onerror="window.__xss_probe_abcdef012345=1">'
    )
    assert probe["expected_browser_signal"]["dom_tag"] == "img"
    planned = probe["request_arguments"]["url"]
    assert parse_qs(urlsplit(planned).query) == {
        "view": ["list"], "q": [probe["value"]], "lang": ["ko"]
    }
    assert result["next_tools"][-1] == "xss_verify_dom"
    assert store.get("run", "plan") is None


def test_dom_query_plan_requires_nonreflected_complete_html_and_one_input() -> None:
    reflected, _ = _plan(
        _record(body="<p>" + MARKER + "</p>"),
        mode="dom",
        input_location="query",
    )
    assert reflected["reason_code"] == "XSS_DOM_MARKER_REFLECTED"
    assert reflected["probes"] == []

    incomplete, _ = _plan(
        _record(body="<p>plain</p>", truncated=True),
        mode="dom",
        input_location="query",
    )
    assert incomplete["reason_code"] == "XSS_MARKER_CONTEXT_MISSING"

    duplicate, _ = _plan(
        _record(url=URL + "&q=" + MARKER, body="<p>plain</p>"),
        mode="dom",
        input_location="query",
    )
    assert duplicate["reason_code"] == "XSS_MARKER_INPUT_MISMATCH"

    ambiguous, _ = _plan(
        _record(url=URL + "#/view", body="<p>plain</p>"),
        mode="dom",
        input_location="query",
    )
    assert ambiguous["reason_code"] == "XSS_INPUT_LOCATION_AMBIGUOUS"


def test_reflected_mode_rejects_fragment_input_location() -> None:
    result, _ = _plan(_record(), input_location="fragment_query")
    assert result["reason_code"] == "XSS_INVALID_INPUT_LOCATION"


def test_dom_plan_requires_marker_absent_from_complete_html() -> None:
    url = TARGET + "#/preview?q=" + MARKER
    result, _ = _plan(_record(url=url, body="<main>" + MARKER + "</main>"), mode="dom")
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == "XSS_DOM_MARKER_REFLECTED"
    assert result["probes"] == []
    incomplete, _ = _plan(_record(url=url, body="<p>plain</p>", truncated=True), mode="dom")
    assert incomplete["reason_code"] == "XSS_MARKER_CONTEXT_MISSING"
    assert incomplete["probes"] == []


def test_dom_plan_requires_one_fragment_query_marker() -> None:
    result, _ = _plan(_record(url=TARGET + "?q=" + MARKER, body="<p>plain</p>"), mode="dom")
    assert result["reason_code"] == "XSS_MARKER_INPUT_MISMATCH"


def test_foreign_evidence_or_duplicate_query_marker_cannot_plan() -> None:
    foreign, _ = _plan(_record(), run_id="other")
    assert foreign["reason_code"] == "XSS_MARKER_RECORD_MISSING"
    previous_worker, _ = _plan(_record(), evidence_ids=frozenset())
    assert previous_worker["reason_code"] == "XSS_MARKER_RECORD_MISSING"
    duplicate, _ = _plan(_record(url=URL + "&q=" + MARKER))
    assert duplicate["reason_code"] == "XSS_MARKER_INPUT_MISMATCH"


@pytest.mark.parametrize(
    ("record", "reason"),
    [
        (_record(body="<p>nothing here</p>"), "XSS_MARKER_CONTEXT_MISSING"),
        (_record(truncated=True), "XSS_MARKER_CONTEXT_MISSING"),
        (_record(status=500), "XSS_MARKER_CONTEXT_MISSING"),
        (_record(body="<input value=" + MARKER + ">"), "XSS_CONTEXT_TEMPLATE_UNAVAILABLE"),
    ],
)
def test_incomplete_or_unhandled_contexts_do_not_generate_probes(
    record: dict, reason: str
) -> None:
    result, _ = _plan(record)
    assert result["plan_status"] == "REVIEW"
    assert result["reason_code"] == reason
    assert result["probes"] == []
