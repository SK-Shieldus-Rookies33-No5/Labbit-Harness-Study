"""A generic planner selects only evidence-linked, repeat-safe XSS probes."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from base_harness.tools.builtin.xss.probe_plan import _target, xss_probe_plan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

MARKER = "MARKER_XSS_2468"
TARGET = "https://example.invalid:8443/arbitrary/search"
URL = TARGET + "?view=list&q=" + MARKER + "&lang=ko"


def test_target_normalizes_default_port_and_ipv6() -> None:
    assert _target("https://example.invalid/search?q=x") == "https://example.invalid:443/search"
    assert _target("http://[::1]:8080/search?q=x") == "http://[::1]:8080/search"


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


def _portfolio(
    record: dict, *, mode: str = "reflected", location: str | None = None,
    prefix: str = "", budget: int = 3,
) -> dict:
    store = TransactionStore()
    store.add("run", record)
    ids = iter(("abcdef0123456789", "bcdef0123456789a", "cdef0123456789ab"))
    tool = xss_probe_plan_tool(
        store, repeat_safe_targets=(TARGET,), id_factory=lambda: next(ids)
    )
    args = {
        "mode": mode, "marker_call_id": "marker_http", "marker": MARKER,
        "parameter": "q", "max_probes": budget,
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
        assert parse_qs(urlsplit(probe["request_arguments"]["url"]).query)["q"] == [
            probe["value"]
        ]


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
