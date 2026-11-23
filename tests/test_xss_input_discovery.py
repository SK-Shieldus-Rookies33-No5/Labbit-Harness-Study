"""저장된 HTTP의 입력 후보 탐색은 값·외부 출처·민감 필드를 출력하지 않는다."""

import json

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools, xss_discover_inputs_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolStatus

BASE = "http://localhost:8080/lab/page"


def _record(
    call_id: str,
    *,
    url: str = BASE,
    method: str = "GET",
    request_body: str = "",
    request_media: str = "",
    response_body: str = "<p>ok</p>",
    response_media: str = "text/html",
    truncated: bool = False,
) -> dict:
    return {
        "run_id": "run",
        "transaction_id": call_id,
        "request": {
            "method": method,
            "url": url,
            "headers": [{"name": "Content-Type", "value": request_media}] if request_media else [],
            "body": {"state": "captured", "text": request_body, "truncated": False},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": response_media}],
            "body": {"state": "captured", "text": response_body, "truncated": truncated},
        },
        "execution": {"error": None, "timeout": False},
    }


def _discover(*records: dict, evidence_ids: frozenset[str] | None = None, run_id="run"):
    store = TransactionStore()
    for record in records:
        store.add("run", record)
    ids = [record["transaction_id"] for record in records]
    result = xss_discover_inputs_tool(store).handler(
        {"response_call_ids": ids},
        ToolContext(
            run_id, "discover", evidence_ids if evidence_ids is not None else frozenset(ids)
        ),
    )
    return result, json.loads(result.content) if not result.is_error else {}


def test_forms_and_links_add_candidates_without_leaking_values() -> None:
    html = (
        '<form method="GET" action="/search?mode=fast">'
        '<input name="q"/><textarea name="note"></textarea>'
        '<input type="hidden" name="csrf_token" value="SECRET">'
        "</form>"
        '<form method="POST" action="/comment">'
        '<input name="message"><input type="password" name="password">'
        "</form>"
        '<a href="/items?item=1">item</a>'
        '<form action="https://outside.invalid/send"><input name="external"></form>'
    )
    result, analysis = _discover(
        _record("page", url=BASE + "?view=list&token=SECRET", response_body=html)
    )
    assert not result.is_error
    assert result.findings == ()
    assert analysis["candidate_count"] == 6
    assert analysis["observed_request_candidates"] == 1
    assert analysis["additional_html_candidates"] == 5
    assert analysis["skipped_sensitive_inputs"] == 1
    assert analysis["xss_verdict"] == "REVIEW"
    assert {(item["location"], item["parameter"]) for item in analysis["candidates"]} == {
        ("query", "view"),
        ("query", "mode"),
        ("query", "q"),
        ("query", "note"),
        ("form_body", "message"),
        ("query", "item"),
    }
    message = next(item for item in analysis["candidates"] if item["parameter"] == "message")
    assert message["requires_approval"] is True
    assert "outside.invalid" not in result.content
    assert "SECRET" not in result.content
    assert "csrf_token" not in result.content


def test_observed_json_body_candidate_needs_approval() -> None:
    record = _record(
        "write",
        method="POST",
        request_body='{"nickname":"probe","csrfToken":"secret"}',
        request_media="application/json",
        response_media="application/json",
        response_body='{"ok":true}',
    )
    result, analysis = _discover(record)
    assert not result.is_error
    assert analysis["candidate_count"] == 1
    assert analysis["observed_request_candidates"] == 1
    assert analysis["candidates"][0]["parameter"] == "nickname"
    assert analysis["candidates"][0]["location"] == "json_body"
    assert analysis["candidates"][0]["requires_approval"] is True


def test_truncated_html_keeps_observed_query_but_marks_partial() -> None:
    record = _record(
        "page",
        url=BASE + "?view=list",
        response_body='<form><input name="q"></form>',
        truncated=True,
    )
    result, analysis = _discover(record)
    assert not result.is_error
    assert analysis["analysis_status"] == "partial"
    assert analysis["candidate_count"] == 1
    assert analysis["candidates"][0]["parameter"] == "view"
    assert analysis["issues"] == ["page: HTML body incomplete"]


@pytest.mark.parametrize(
    ("run_id", "evidence_ids"),
    [("other-run", frozenset({"page"})), ("run", frozenset())],
)
def test_cross_run_or_unsuccessful_source_is_rejected(run_id: str, evidence_ids) -> None:
    result, _ = _discover(_record("page"), run_id=run_id, evidence_ids=evidence_ids)
    assert result.is_error


@pytest.mark.parametrize("ids", [[], ["page", "page"], list(map(str, range(11))), [""], "page"])
def test_schema_bounds_number_of_sources(ids) -> None:
    registry = ToolRegistry()
    registry.register(xss_discover_inputs_tool(TransactionStore()))
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    result = executor.execute(
        ToolCall(
            "discover",
            "xss_discover_inputs",
            {"response_call_ids": ids},
        ),
        ToolContext("run", "discover", frozenset({"page"})),
    )
    assert result.status is ToolStatus.INVALID_ARGS


def test_discovery_uses_stored_http_only():
    requests = []

    def page(request):
        requests.append(request.url)
        return httpx.Response(
            200, text='<a href="?view=preview">preview</a>', headers={"Content-Type": "text/html"}
        )

    registry = ToolRegistry()
    registry.register_all(
        default_tools(TransactionStore(), ToolLimits(), transport=httpx.MockTransport(page))
    )
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("localhost:8080",))), ToolLimits()
    )
    capture = executor.execute(
        ToolCall("capture", "http_request", {"url": BASE + "?view=list"}),
        ToolContext("run", "capture"),
    )
    assert capture.ok
    lookup = executor.execute(
        ToolCall("lookup", "xss_discover_inputs", {"response_call_ids": ["capture"]}),
        ToolContext("run", "lookup", frozenset({"capture"})),
    )
    assert lookup.ok and lookup.findings == () and len(requests) == 1
    data = json.loads(lookup.content)
    assert data["xss_verdict"] == "REVIEW"
    assert data["candidates"][0]["observed_in"] == ["request", "html_link"]
    assert data["candidates"][0]["evidence_call_ids"] == ["capture"]


def test_unsuccessful_http_record_does_not_invalidate_other_sources():
    failed = _record("failed", url=BASE + "?ignore=1")
    failed["response"]["status"] = 503
    _, data = _discover(failed, _record("ok", url=BASE + "?view=list"))
    assert data["analysis_status"] == "partial" and data["input_call_ids"] == ["failed", "ok"]
    assert [c["parameter"] for c in data["candidates"]] == ["view"]
    assert data["candidates"][0]["evidence_call_ids"] == ["ok"]


def test_capped_html_cannot_assume_the_base_in_the_unread_suffix():
    _, data = _discover(
        _record(
            "page",
            url=BASE + "?view=list",
            response_body=(
                '<a href="entry?ref=1">link</a>'
                + " " * 128_000
                + '<base href="https://outside.invalid/">'
            ),
        )
    )
    assert data["issues"] == ["page: HTML analysis capped"]
    assert [c["parameter"] for c in data["candidates"]] == ["view"]


def test_normalizes_method_and_origin_without_changing_parameter_names():
    result, data = _discover(
        _record("one", url="http://EXAMPLE.test:80/path?q=first&q=second", method=" get "),
        _record(
            "two",
            url="http://example.test/path?%71=different&Q=case&%20q=space#fragment",
            response_body='<a href="/path?q=link">link</a>',
        ),
    )
    assert not result.is_error
    assert data["candidate_count"] == data["observed_request_candidates"] == 2
    assert data["additional_html_candidates"] == 0
    q, upper_q = data["candidates"]
    assert q == {
        "method": "GET",
        "url": "http://example.test/path",
        "location": "query",
        "parameter": "q",
        "requires_approval": False,
        "observed_in": ["request", "html_link"],
        "evidence_call_ids": ["one", "two"],
    }
    assert upper_q["parameter"] == "Q"


@pytest.mark.parametrize("media", ["application/json", "application/x-www-form-urlencoded"])
def test_masks_sensitive_names_in_request_and_html(media):
    fields = {"sid": "alpha", "privateKey": "bravo", "jwt": "charlie", "cookie": "delta"}
    body = (
        json.dumps(fields)
        if media == "application/json"
        else "&".join(f"{name}={value}" for name, value in fields.items())
    )
    record = _record(
        "sample",
        url=BASE + "?%78srf=echoedKey",
        method=" post ",
        request_media=media,
        request_body=body,
        response_body=(
            '<form><input type=" PASSWORD " type="text" name="firstControl">'
            '<input autocomplete="section-a one-time-code" name="secondControl">'
            '<input name="credentials"><input name="q"></form>'
            '<a href="/echo/%65choedKey?ref=1">link</a>'
        ),
    )
    result, data = _discover(record)
    assert [c["parameter"] for c in data["candidates"]] == ["q"]
    for text in (
        *fields,
        *fields.values(),
        "firstControl",
        "secondControl",
        "credentials",
        "echoedKey",
        "%65choedKey",
        "xsrf",
    ):
        assert text not in result.content


@pytest.mark.parametrize("form_first", [True, False])
def test_request_does_not_reintroduce_private_control_name(form_first):
    form = _record(
        "form",
        response_body=(
            '<form action="/submit" method="post"><input name="identity" type="password">'
            '<input name="title"></form>'
        ),
    )
    submit = _record(
        "submit",
        url="http://localhost:8080/submit",
        method="POST",
        request_media="application/x-www-form-urlencoded",
        request_body="identity=example-value&title=hello",
    )
    result, data = _discover(*((form, submit) if form_first else (submit, form)))
    assert "identity" not in result.content and "example-value" not in result.content
    assert [c["parameter"] for c in data["candidates"]] == ["title"]
    assert data["candidates"][0]["requires_approval"] is True


def test_observed_get_query_survives_matching_hidden_controls() -> None:
    record = _record(
        "page",
        url=BASE + "?pageIndex=1&sorting=BOARD_ID&sortingAd=DESC&keyword=test&csrfToken=secret",
        response_body=(
            '<form method="GET">'
            '<input type="hidden" name="pageIndex">'
            '<input type="hidden" name="sorting">'
            '<input type="hidden" name="sortingAd">'
            '<input type="hidden" name="privateOnly">'
            '<input type="hidden" name="csrfToken">'
            '</form>'
        ),
    )
    result, data = _discover(record)
    assert not result.is_error
    candidates = data["candidates"]
    assert {item["parameter"] for item in candidates} == {
        "pageIndex", "sorting", "sortingAd", "keyword"
    }
    assert all("request" in item["observed_in"] for item in candidates)
    assert "privateOnly" not in result.content
    assert "csrfToken" not in result.content
    assert "secret" not in result.content


@pytest.mark.parametrize(
    "ref",
    [
        "//outside.invalid/",
        "https://sample.test/",
        "http://sample.test:0/",
        "http://:private@sample.test/",
        "http://@sample.test/",
        "http://sample.test:99999/",
        "///outside.invalid/",
        r"/\outside.invalid/",
        "http:relative",
        "/x;sid=private",
        "/x%3Bsession=private",
        "//sample.test\t.outside.invalid/",
    ],
)
def test_ambiguous_private_or_foreign_targets_are_omitted(ref):
    result, data = _discover(
        _record(
            "page",
            url="http://sample.test/path?keep=1",
            response_body=f'<a href="{ref}?field=value">link</a>',
        )
    )
    assert not result.is_error
    assert [c["parameter"] for c in data["candidates"]] == ["keep"]
    assert "private" not in result.content and "outside.invalid" not in result.content


@pytest.mark.parametrize(
    "base, expected",
    [
        ("https://outside.invalid/dir/", []),
        ("http://:private@[::1]/dir/", []),
        ("http://[::1]:80/dir/", ["http://[::1]/dir/resource"]),
    ],
)
def test_document_origin_remains_the_boundary_with_html_base(base, expected):
    _, data = _discover(
        _record(
            "page",
            url="http://[::1]/page",
            response_body=(f'<a href="resource?q=value">link</a><base href="{base}">'),
        )
    )
    assert [c["url"] for c in data["candidates"]] == expected


def test_untrusted_method_and_invalid_document_url_are_not_returned():
    result, data = _discover(
        _record("badMethod", method="private method", url=BASE + "?q=1"),
        _record(
            "badUrl",
            url="http://:private@localhost:8080/path?q=1",
            response_body=f'<a href="{BASE}?link=value">link</a>',
        ),
    )
    assert data["analysis_status"] == "partial" and data["candidates"] == []
    assert "private" not in result.content and len(data["issues"]) == 2


def test_partial_request_body_keeps_only_observed_query_names():
    record = _record(
        "partial",
        url=BASE + "?page=1",
        method="POST",
        request_media="application/x-www-form-urlencoded",
        request_body="unfinished=part",
        response_media="text/plain",
    )
    record["request"]["body"]["truncated"] = True
    _, data = _discover(record)
    assert data["issues"] == ["partial: request body incomplete"]
    assert data["analysis_status"] == "partial"
    assert [c["parameter"] for c in data["candidates"]] == ["page"]


def test_cap_counts_unique_candidates_before_slicing():
    _, data = _discover(_record("page", url=BASE + "?" + "&".join(f"x{i}=v" for i in range(51))))
    assert data["candidate_list_capped"] is True
    assert data["candidate_count"] == data["observed_request_candidates"] == 51
    assert len(data["candidates"]) == 50
    assert data["xss_verdict"] == "REVIEW"
