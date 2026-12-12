"""HTTP 수집·추출·비교 도구와 트랜잭션 저장소를 네트워크 없이 검증한다."""

import json
import ssl
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.redaction import harvest_record_secrets, mask_known_secrets
from base_harness.tools.builtin import http_tools
from base_harness.tools.builtin.common import http as http_common
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import (
    MASK,
    REFERENCE_KEY,
    PointerError,
    TransactionStore,
    mask_record,
    resolve_pointer,
)
from base_harness.types import ToolCall, ToolContext, ToolOutput, ToolResult, ToolSpec, ToolStatus

Respond = Callable[[httpx.Request], httpx.Response]


class Kit:
    """같은 저장소를 쓰는 도구 묶음과 호출 도우미."""

    def __init__(self, respond: Respond, limits: ToolLimits | None = None) -> None:
        self.store = TransactionStore()
        specs = http_tools(
            self.store, limits or ToolLimits(), transport=httpx.MockTransport(respond)
        )
        self.tools: dict[str, ToolSpec] = {spec.name: spec for spec in specs}

    def call(self, tool: str, call_id: str = "c1", **arguments: Any) -> ToolOutput:
        return self.tools[tool].handler(arguments, ToolContext("run", call_id, timeout_s=1.5))


def json_response(payload: Any, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(status, json=payload, headers=headers)


def test_request_stores_transaction_and_returns_summary() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        assert request.extensions["timeout"]["read"] == 1.5
        return httpx.Response(200, text="hello", headers={"x-result": "ok"})

    kit = Kit(respond)
    output = kit.call(
        "http_request", url="http://localhost/p?tag=a&tag=b", headers={"x-test": "yes"}
    )
    assert not output.is_error
    assert output.content.startswith(
        "transaction_id: c1\nGET http://localhost/p?tag=a&tag=b\nHTTP/1.1 200 OK"
    )
    assert "x-result: ok" in output.content and "[body: 5 bytes]" in output.content
    record = kit.store.get("run", "c1")
    assert record["request"]["query"] == [
        {"name": "tag", "value": "a", "occurrence": 0},
        {"name": "tag", "value": "b", "occurrence": 1},
    ]
    assert record["response"]["body"] == {
        "state": "captured",
        "text": "hello",
        "bytes": 5,
        "truncated": False,
    }
    assert record["execution"]["error"] is None


def test_redirect_is_not_followed() -> None:
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(302, headers={"Location": "http://evil.test/"})

    output = Kit(respond).call("http_request", url="http://localhost")
    assert "302" in output.content and "location: http://evil.test/" in output.content
    assert len(requests) == 1


def test_cookie_sessions_are_explicit_and_keep_multiple_cookies() -> None:
    seen: list[tuple[str, str | None]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, request.headers.get("cookie")))
        if request.url.path == "/login":
            return httpx.Response(
                200,
                headers=[
                    ("Set-Cookie", "session=abc123; Path=/; HttpOnly"),
                    ("Set-Cookie", "csrf=token456; Path=/form"),
                ],
            )
        return httpx.Response(200)

    kit = Kit(respond)
    login = kit.call("http_request", "login", url="https://site.test/login", session_id="a")
    assert not login.is_error
    kit.call("http_request", "form", url="https://site.test/form", session_id="a")
    kit.call("http_request", "other", url="https://site.test/other", session_id="a")
    kit.call("http_request", "anonymous", url="https://site.test/form")
    kit.call("http_request", "account_b", url="https://site.test/form", session_id="b")
    kit.call("http_request", "other_host", url="https://else.test/form", session_id="a")

    assert seen[0] == ("/login", None)
    assert set((seen[1][1] or "").split("; ")) == {"session=abc123", "csrf=token456"}
    assert seen[2:] == [
        ("/other", "session=abc123"),
        ("/form", None),
        ("/form", None),
        ("/form", None),
    ]
    assert "abc123" not in kit.store.records("run")["login"]["response"]["headers"][0]["value"]
    assert "abc123" not in kit.store.records("run")["form"]["request"]["headers"][-1]["value"]


def test_planner_run_cookie_session_survives_worker_and_expires_with_run() -> None:
    seen: list[str | None] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("cookie"))
        if request.url.path == "/login":
            return httpx.Response(200, headers={"Set-Cookie": "sid=one; Path=/"})
        return httpx.Response(200)

    kit = Kit(respond)
    kit.store.bind_worker("worker_a", "planner_run")
    kit.tools["http_request"].handler(
        {"url": "https://site.test/login", "session_id": "account"}, ToolContext("worker_a", "a")
    )
    kit.store.discard("worker_a")
    kit.store.bind_worker("worker_b", "planner_run")
    kit.tools["http_request"].handler(
        {"url": "https://site.test/next", "session_id": "account"}, ToolContext("worker_b", "b")
    )
    kit.store.discard("worker_b")
    kit.store.discard("planner_run")
    kit.store.bind_worker("worker_c", "planner_run")
    kit.tools["http_request"].handler(
        {"url": "https://site.test/next", "session_id": "account"}, ToolContext("worker_c", "c")
    )
    assert seen == [None, "sid=one", None]


def test_session_rejects_explicit_cookie_header() -> None:
    kit = Kit(lambda request: pytest.fail("request must not be sent"))
    output = kit.call(
        "http_request",
        url="https://site.test/",
        session_id="account",
        headers={"Cookie": "sid=manual"},
    )
    assert output.is_error
    assert kit.store.ids("run") == []


def test_response_capture_is_capped() -> None:
    kit = Kit(lambda r: httpx.Response(200, text="a" * 500), ToolLimits(max_response_bytes=100))
    output = kit.call("http_request", url="http://localhost")
    body = kit.store.get("run", "c1")["response"]["body"]
    assert (body["bytes"], body["truncated"]) == (100, True)
    assert "capture truncated" in output.content


def test_long_body_is_previewed_and_readable_by_extract() -> None:
    kit = Kit(lambda r: httpx.Response(200, text="a" * 4000 + "TAIL"))
    summary = kit.call("http_request", url="http://localhost")
    assert "TAIL" not in summary.content and "http_extract" in summary.content
    chunk = kit.call("http_extract", "c2", transaction_id="c1", part="body", offset=3990)
    assert chunk.content == "[chars 3990-4004 of 4004]\n" + "a" * 10 + "TAIL"


def test_connection_error_is_recorded() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    kit = Kit(respond)
    output = kit.call("http_request", url="http://localhost")
    assert output.is_error and "ConnectError" in output.content
    record = kit.store.get("run", "c1")
    assert record["response"] is None and record["execution"]["timeout"] is False


def test_transport_diagnostics_omit_credentials_outside_the_request() -> None:
    # A proxy or transport can report credentials absent from the request's secret index.
    canaries = ("fixture-bearer-value", "fixture-cookie-value", "fixture-password-value")

    def respond(request: httpx.Request) -> httpx.Response:
        token, cookie, password = canaries
        raise httpx.LocalProtocolError(
            f"Authorization: Bearer {token}, Cookie: sid={cookie}, password={password}",
            request=request,
        )

    kit = Kit(respond)
    output = kit.call("http_request", url="http://localhost")
    assert output.is_error and "LocalProtocolError" in output.content
    error = kit.store.get("run", "c1")["execution"]["error"]
    assert "LocalProtocolError" in error
    for secret in canaries:
        assert secret not in output.content
        assert secret not in error


def test_unconfigured_auth_reports_configuration_error_without_dispatch() -> None:
    kit = Kit(lambda _: pytest.fail("request reached transport without an auth store"))
    output = kit.call("http_request", url="http://localhost", auth_context_id="sample")
    assert output.is_error
    assert "Authentication contexts are not configured" in output.content
    assert kit.store.get("run", "c1")["execution"]["error"] == (
        "Authentication contexts are not configured"
    )


def test_duplicate_transaction_id_is_rejected_before_second_request() -> None:
    requests: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, text=str(request.url))

    kit = Kit(respond)
    first = kit.call("http_request", "same", url="http://localhost/first")
    duplicate = kit.call("http_request", "same", url="http://localhost/second")

    assert not first.is_error
    assert duplicate.is_error and "duplicate transaction_id" in duplicate.content
    assert len(requests) == 1
    assert kit.store.get("run", "same")["request"]["url"] == "http://localhost/first"
    with pytest.raises(ValueError, match="duplicate transaction_id"):
        kit.store.add("run", {"transaction_id": "same"})
    kit.store.add("other-run", {"transaction_id": "same"})
    assert kit.store.get("other-run", "same") == {"transaction_id": "same"}


def test_send_records_body_and_marks_timeout_indeterminate() -> None:
    def ok(request: httpx.Request) -> httpx.Response:
        assert (request.method, request.content) == ("POST", b"a=1")
        return httpx.Response(201)

    kit = Kit(ok)
    assert not kit.call("http_send", url="http://localhost/x", method="POST", body="a=1").is_error
    assert kit.store.get("run", "c1")["request"]["body"]["text"] == "a=1"
    assert kit.tools["http_send"].mutating and not kit.tools["http_request"].mutating

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    kit = Kit(slow)
    output = kit.call("http_send", url="http://localhost/x", method="DELETE")
    assert output.is_error and "outcome indeterminate" in output.content
    assert kit.store.get("run", "c1")["execution"]["timeout"] is True


@pytest.mark.parametrize(
    "arguments, expected",
    [
        ({"part": "status"}, "200 OK"),
        ({"part": "header", "name": "X-Frame-Options"}, "DENY"),
        ({"part": "header", "name": "content-security-policy"}, "is absent"),
        ({"part": "json", "pointer": "/rows/1/name"}, '"bravo"'),
        ({"part": "regex", "pattern": "br[a-z]+"}, "1 match(es)"),
        ({"part": "regex", "pattern": "zzz"}, "no match"),
    ],
)
def test_extract_parts(arguments: dict[str, Any], expected: str) -> None:
    payload = {"rows": [{"id": 1, "name": "alpha"}, {"id": 2, "name": "bravo"}]}
    kit = Kit(lambda r: json_response(payload, **{"X-Frame-Options": "DENY"}))
    kit.call("http_request", url="http://localhost")
    output = kit.call("http_extract", "c2", transaction_id="c1", **arguments)
    assert not output.is_error and expected in output.content


@pytest.mark.parametrize(
    "arguments, message",
    [
        ({"transaction_id": "nope", "part": "status"}, "unknown transaction_id"),
        ({"transaction_id": "c1", "part": "header"}, "requires 'name'"),
        ({"transaction_id": "c1", "part": "json", "pointer": "/missing"}, "no value at"),
        ({"transaction_id": "c1", "part": "regex", "pattern": "("}, "extract failed"),
    ],
)
def test_extract_errors(arguments: dict[str, Any], message: str) -> None:
    kit = Kit(lambda r: json_response({"a": 1}))
    kit.call("http_request", url="http://localhost")
    output = kit.call("http_extract", "c2", **arguments)
    assert output.is_error and message in output.content


def test_extract_from_non_json_body_fails_clearly() -> None:
    kit = Kit(lambda r: httpx.Response(200, text="<html>"))
    kit.call("http_request", url="http://localhost")
    output = kit.call("http_extract", "c2", transaction_id="c1", part="json", pointer="/a")
    assert output.is_error and "not JSON" in output.content


def test_compare_reports_status_header_and_json_differences() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if "bad" in str(request.url):
            return json_response({"rows": [], "error": "syntax"}, 500, **{"x-layer": "db"})
        return json_response({"rows": [[1, "alpha"]]})

    kit = Kit(respond)
    kit.call("http_request", "base", url="http://localhost/?id=1")
    kit.call("http_request", "test", url="http://localhost/?id=bad")
    text = kit.call("http_compare", "c3", baseline_id="base", test_id="test").content
    assert "status: baseline=200 test=500 (DIFFERENT)" in text
    assert "header x-layer: baseline=None test=['db']" in text
    assert "/error: only in test" in text and "/rows: baseline=[[1," in text


def test_compare_identical_and_unknown() -> None:
    kit = Kit(lambda r: httpx.Response(200, text="same"))
    kit.call("http_request", "a", url="http://localhost")
    kit.call("http_request", "b", url="http://localhost")
    assert "body: identical" in kit.call("http_compare", baseline_id="a", test_id="b").content
    assert kit.call("http_compare", baseline_id="a", test_id="zzz").is_error


def test_model_facing_header_output_masks_credentials_but_store_keeps_raw() -> None:
    """Regression: a live worker copied a raw Set-Cookie value out of tool output into a finding."""
    cookies = {"a": "session-secret-aaaa", "b": "session-secret-bbbb"}

    def respond(request: httpx.Request) -> httpx.Response:
        key = "b" if "second" in str(request.url) else "a"
        return json_response(
            {"items": [{"id": 1, "name": "alpha"}]},
            **{
                "Set-Cookie": f"sid={cookies[key]}; HttpOnly; Path=/",
                "X-Auth-Token": "header-token-zzzz",
                "X-Layer": "app",
            },
        )

    kit = Kit(respond)
    summary = kit.call("http_request", "c1", url="http://localhost/first").content
    kit.call("http_request", "c2", url="http://localhost/second")
    headers = kit.call("http_extract", "c3", transaction_id="c1", part="headers").content
    cookie = kit.call(
        "http_extract", "c4", transaction_id="c1", part="header", name="Set-Cookie"
    ).content
    compared = kit.call("http_compare", "c5", baseline_id="c1", test_id="c2").content

    for shown in (summary, headers, cookie, compared):
        assert "session-secret" not in shown and "header-token-zzzz" not in shown
    # Cookie name and attributes stay inspectable; non-credential headers are untouched.
    assert f"set-cookie: sid={MASK}; HttpOnly; Path=/" in summary
    assert cookie == f"sid={MASK}; HttpOnly; Path=/"
    assert "x-layer: app" in headers.lower() and '"alpha"' in summary
    assert "header set-cookie:" in compared and "(masked values differ)" in compared

    # The internal store still holds the original exchange for trusted evidence verification.
    raw = kit.store.get("run", "c1")
    raw_headers = {h["name"].lower(): h["value"] for h in raw["response"]["headers"]}
    assert raw_headers["set-cookie"] == "sid=session-secret-aaaa; HttpOnly; Path=/"
    assert raw_headers["x-auth-token"] == "header-token-zzzz"


def test_known_secret_masking_uses_only_observed_structured_values() -> None:
    record = {
        "transaction_id": "t1",
        "request": {
            "url": "http://localhost/api?token=query-token-1234&page=2",
            "headers": [{"name": "Authorization", "value": "Bearer bearer-token-5678"}],
        },
        "response": {
            "headers": [
                {"name": "Set-Cookie", "value": "sid=fixture-session-secret; HttpOnly"},
                {"name": "Set-Cookie", "value": "theme=dark; Path=/"},
                {"name": "Server", "value": "BaseHTTP/0.6"},
            ],
            "body": {"text": json.dumps({"password": "body-password-9", "name": "alpha"})},
        },
    }
    secrets = harvest_record_secrets([record])
    assert set(secrets) >= {
        "fixture-session-secret",
        "bearer-token-5678",
        "query-token-1234",
        "body-password-9",
    }
    # Short cookie values and non-credential content are not treated as secrets.
    assert not {"dark", "alpha", "BaseHTTP/0.6", "2"} & set(secrets)

    prose = {
        "rationale": "A session cookie sid=fixture-session-secret is set with HttpOnly.",
        "limitations": [
            "Session cookie value 'fixture-session-secret' is exposed in the Set-Cookie header."
        ],
        "note": "theme is dark; server is BaseHTTP/0.6; name alpha",
    }
    masked = mask_known_secrets(prose, secrets)
    assert masked["rationale"] == f"A session cookie sid={MASK} is set with HttpOnly."
    assert masked["limitations"] == [
        f"Session cookie value '{MASK}' is exposed in the Set-Cookie header."
    ]
    assert masked["note"] == prose["note"]
    # A value never observed in a transaction cannot be inferred from prose: stated boundary.
    assert mask_known_secrets("unseen-plain-secret-0000", secrets) == "unseen-plain-secret-0000"
    assert mask_known_secrets(prose, ()) is prose


def test_store_is_scoped_by_run_and_exports_masked_jsonl(tmp_path) -> None:
    store = TransactionStore()
    record = {
        "transaction_id": "t1",
        "request": {
            "headers": [
                {"name": "Authorization", "value": "Bearer secret"},
                {"name": "Accept", "value": "*/*"},
            ]
        },
        "response": {"headers": [{"name": "Set-Cookie", "value": "sid=abc123; HttpOnly; Path=/"}]},
    }
    store.add("run-a", record)
    assert store.get("run-b", "t1") is None and store.ids("run-a") == ["t1"]

    path = tmp_path / "out" / "tx.jsonl"
    assert store.export("run-a", path) == 1
    exported = json.loads(path.read_text(encoding="utf-8"))
    assert exported["request"]["headers"][0]["value"] == MASK
    assert exported["request"]["headers"][1]["value"] == "*/*"
    assert exported["response"]["headers"][0]["value"] == f"sid={MASK}; HttpOnly; Path=/"
    assert "secret" not in path.read_text(encoding="utf-8")
    assert record["request"]["headers"][0]["value"] == "Bearer secret"  # 원본은 그대로

    store.discard("run-a")
    assert store.ids("run-a") == []
    assert mask_record({"transaction_id": "x", "response": None}) == {
        "transaction_id": "x",
        "response": None,
    }


def test_resolve_pointer() -> None:
    document = {"a/b": {"~": [10, {"k": None}]}}
    assert resolve_pointer(document, "") is document
    assert resolve_pointer(document, "/a~1b/~0/0") == 10
    assert resolve_pointer(document, "/a~1b/~0/1/k") is None
    for bad in ("a", "/x", "/a~1b/~0/5", "/a~1b/~0/-1"):
        with pytest.raises(PointerError):
            resolve_pointer(document, bad)


# --------------------------------------------------------------------------- part=search
# Contract: a large stored body is searchable without paging; output and match counts are
# bounded; invalid or super-linear patterns fail as tool errors without hanging the worker.

BUNDLE = (
    "x" * 30_000
    + 'path:"/board/list",component:BoardList'
    + "y" * 20_000
    + 'PATH:"/board/view/:id"'
    + "z" * 9_000
)


def _bundle_kit() -> Kit:
    kit = Kit(lambda r: httpx.Response(200, text=BUNDLE))
    kit.call("http_request", url="http://localhost/main.js")
    return kit


def test_search_returns_offsets_and_context_beyond_the_read_window() -> None:
    kit = _bundle_kit()
    out = kit.call(
        "http_extract", "c2", transaction_id="c1", part="search", pattern="/board/",
        context=12,
    )
    assert not out.is_error
    first = BUNDLE.index("/board/list")
    second = BUNDLE.index("/board/view")
    assert first > 8000  # unreachable with one part=body read at offset 0
    assert out.content.splitlines()[0].startswith("[search chars 0-")
    assert "2 match(es), showing 2" in out.content
    assert f"@{first}-{first + 7}: …{BUNDLE[first - 12:first]}[[/board/]]list\",compon…" in (
        out.content
    )
    assert f"@{second}-{second + 7}:" in out.content


def test_search_regex_ignore_case_offset_and_match_limit() -> None:
    kit = _bundle_kit()
    out = kit.call(
        "http_extract", "c2", transaction_id="c1", part="search",
        pattern=r'path:"(/[a-z/:]+)"', regex=True, ignore_case=True, max_matches=1, context=0,
    )
    first = BUNDLE.index('path:"')
    end = first + len('path:"/board/list"')
    assert "2 match(es), showing 1" in out.content
    assert f"@{first}-{end}: …[[path:\"/board/list\"]]…" in out.content
    assert f"repeat with offset={end}" in out.content
    rest = kit.call(
        "http_extract", "c3", transaction_id="c1", part="search",
        pattern=r'path:"(/[a-z/:]+)"', regex=True, ignore_case=True, offset=end, context=0,
    )
    assert "1 match(es), showing 1" in rest.content and "/board/view/:id" in rest.content
    exact = kit.call(
        "http_extract", "c4", transaction_id="c1", part="search", pattern="PATH:", context=0
    )
    assert "1 match(es)" in exact.content  # substring search is case-sensitive by default


def test_search_output_is_bounded_and_no_match_is_reported() -> None:
    kit = Kit(lambda r: httpx.Response(200, text=("route " + "q" * 900) * 40))
    kit.call("http_request", url="http://localhost/big")
    out = kit.call(
        "http_extract", "c2", transaction_id="c1", part="search", pattern="route",
        context=400, max_matches=20,
    )
    assert not out.is_error
    assert len(out.content) <= http_common.MAX_SLICE_CHARS
    shown = out.content.count("[[route]]")
    assert 0 < shown < 20
    assert f"40 match(es), showing {shown};" in out.content
    assert f"[output limit 8000 chars reached after {shown} match(es)]" in out.content
    none = kit.call("http_extract", "c3", transaction_id="c1", part="search", pattern="zzz")
    assert "no match" in none.content


@pytest.mark.parametrize(
    "pattern, message",
    [
        ("(", "invalid regular expression"),
        ("(a+)+$", "nested unbounded repetition"),
        (r"(\w+)\s\1", "backreferences are not allowed"),
    ],
)
def test_search_rejects_invalid_or_dangerous_regex(pattern: str, message: str) -> None:
    kit = _bundle_kit()
    out = kit.call(
        "http_extract", "c2", transaction_id="c1", part="search", pattern=pattern, regex=True
    )
    assert out.is_error and "extract failed" in out.content and message in out.content
    # The same pattern is harmless as a literal substring search.
    literal = kit.call("http_extract", "c3", transaction_id="c1", part="search", pattern=pattern)
    assert not literal.is_error


def test_search_regex_backtracking_is_stopped_by_time_limit(monkeypatch) -> None:
    monkeypatch.setattr(http_common, "REGEX_TIMEOUT_S", 0.5)
    kit = Kit(lambda r: httpx.Response(200, text="a" * 64))
    kit.call("http_request", url="http://localhost/slow")
    started = time.monotonic()
    out = kit.call(  # alternation under a star: exponential backtracking, no nested quantifier
        "http_extract", "c2", transaction_id="c1", part="search", pattern="(a|aa)*c",
        regex=True,
    )
    assert out.is_error and "exceeded 0.5s" in out.content
    assert time.monotonic() - started < 5
    legacy = kit.call(
        "http_extract", "c3", transaction_id="c1", part="regex", pattern="(a|aa)*c"
    )
    assert legacy.is_error and "exceeded 0.5s" in legacy.content


def test_search_guidance_is_in_tool_description_and_truncated_summary() -> None:
    kit = Kit(lambda r: httpx.Response(200, text="b" * (http_common.PREVIEW_CHARS + 10)))
    summary = kit.call("http_request", url="http://localhost/long")
    assert "part=search" in summary.content
    spec = kit.tools["http_extract"]
    assert "search" in spec.parameters["properties"]["part"]["enum"]
    assert "do not read it sequentially" in spec.description
    assert spec.parameters["properties"]["max_matches"]["maximum"] == http_common.MAX_MATCHES


def test_send_recorded_is_the_tool_send_path_and_names_its_producer() -> None:
    """The gateway of a host verifier and http_request leave the same stored record."""
    seen: list[httpx.Request] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="hello", headers={"x-result": "ok"})

    kit = Kit(respond)
    assert not kit.call("http_request", call_id="tool", url="http://localhost/p?q=1").is_error

    def send(call_id: str, **extra: Any) -> dict[str, Any]:
        return http_common.send_recorded(
            {"method": "GET", "url": "http://localhost/p?q=1"}, None,
            ToolContext("run", call_id, timeout_s=1.5),
            store=kit.store, limits=ToolLimits(), transport=httpx.MockTransport(respond),
            proxy=None, auth_store=None, **extra,
        )

    record = send("oracle.http.0001", producer_call_id="oracle")
    assert record is kit.store.get("run", "oracle.http.0001")
    assert (record["transaction_id"], record["run_id"], record["producer_call_id"]) == (
        "oracle.http.0001", "run", "oracle")
    # Apart from the IDs, the producer and the clock, it is the record http_request stored.
    volatile = ("transaction_id", "producer_call_id", "timing")
    by_tool = kit.store.get("run", "tool")
    assert "producer_call_id" not in by_tool
    assert {k: v for k, v in record.items() if k not in volatile} | {
        "execution": {**record["execution"], "sent_at": ""}
    } == {k: v for k, v in by_tool.items() if k not in volatile} | {
        "execution": {**by_tool["execution"], "sent_at": ""}
    }
    assert kit.store.run_secret_index_state("run") == (True, 2)
    assert "producer_call_id" not in send("plain")

    # A used transaction ID is refused before anything is sent; the tool reports the same text.
    sent = len(seen)
    with pytest.raises(http_common.RecordedSendRefused, match="duplicate transaction_id"):
        send("oracle.http.0001")
    assert len(seen) == sent
    again = kit.call("http_request", call_id="tool", url="http://localhost/p?q=1")
    assert again.is_error and again.content.startswith("duplicate transaction_id in this run")
    assert len(seen) == sent


# --------------------------------------------------------------------------- bounded decoding


def _gzip_response(body: bytes, encoding: str = "gzip") -> httpx.Response:
    import gzip as _gzip
    import zlib as _zlib

    encoded = {
        "gzip": lambda data: _gzip.compress(data),
        "deflate": lambda data: _zlib.compress(data),
        "rawdeflate": lambda data: _zlib.compress(data)[2:-4],
    }[encoding](body)
    header = "deflate" if encoding == "rawdeflate" else encoding
    return httpx.Response(200, headers={"Content-Encoding": header},
                          stream=httpx.ByteStream(encoded),
                          request=httpx.Request("GET", "http://t.test/"))


def test_compressed_body_is_capped_before_it_is_decompressed() -> None:
    import tracemalloc

    from base_harness.tools.builtin.common.http import _read_capped

    response = _gzip_response(b"\0" * 64_000_000)  # about 62 KiB on the wire
    tracemalloc.start()
    try:
        body, truncated = _read_capped(response, 10_000)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (len(body), truncated) == (10_000, True)
    assert peak < 4_000_000, peak  # never near the 64 MB the body inflates to


@pytest.mark.parametrize("encoding", ["gzip", "deflate", "rawdeflate"])
def test_bounded_decoding_keeps_whole_bodies_intact(encoding: str) -> None:
    from base_harness.tools.builtin.common.http import _read_capped

    body = b"hello world " * 1000
    assert _read_capped(_gzip_response(body, encoding), 20_000) == (body, False)
    assert _read_capped(_gzip_response(body, encoding), 100) == (body[:100], True)


def test_bounded_decoding_rejects_corrupt_and_unsupported_encodings() -> None:
    from base_harness.tools.builtin.common.http import _read_capped

    corrupt = httpx.Response(200, headers={"Content-Encoding": "gzip"},
                             stream=httpx.ByteStream(b"not gzip at all"),
                             request=httpx.Request("GET", "http://t.test/"))
    with pytest.raises(httpx.DecodingError):
        _read_capped(corrupt, 1000)
    brotli = httpx.Response(200, headers={"Content-Encoding": "br"},
                            stream=httpx.ByteStream(b"xx"),
                            request=httpx.Request("GET", "http://t.test/"))
    with pytest.raises(httpx.DecodingError):
        _read_capped(brotli, 1000)


def test_a_gzipped_response_over_the_cap_is_recorded_truncated() -> None:
    import gzip as _gzip

    from base_harness.tools.builtin.common.http import send_recorded

    payload = _gzip.compress(b"a" * 5_000_000)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Encoding": "gzip",
                                            "Content-Type": "text/plain"}, content=payload)

    record = send_recorded(
        {"url": "http://t.test/big", "method": "GET", "headers": {}}, None,
        ToolContext("run", "gz1", timeout_s=5.0), store=TransactionStore(),
        limits=ToolLimits(max_response_bytes=1000), transport=httpx.MockTransport(handler),
        proxy=None, auth_store=None,
    )
    body = record["response"]["body"]
    assert (body["bytes"], body["truncated"], body["text"]) == (1000, True, "a" * 1000)


def _stacked(body: bytes) -> httpx.Response:
    import gzip as _gzip
    import zlib as _zlib

    # "gzip, deflate": gzip was applied first, deflate on top of it.
    encoded = _zlib.compress(_gzip.compress(body))
    return httpx.Response(200, headers={"Content-Encoding": "gzip, deflate"},
                          stream=httpx.ByteStream(encoded),
                          request=httpx.Request("GET", "http://t.test/"))


def test_stacked_gzip_deflate_is_decoded_in_reverse_order_and_bounded() -> None:
    import tracemalloc

    from base_harness.tools.builtin.common.http import _read_capped

    body = b"stacked body " * 2_000
    assert _read_capped(_stacked(body), 100_000) == (body, False)
    assert _read_capped(_stacked(body), 50) == (body[:50], True)
    response = _stacked(b"\0" * 64_000_000)
    tracemalloc.start()
    try:
        decoded, truncated = _read_capped(response, 10_000)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (len(decoded), truncated) == (10_000, True)
    assert peak < 4_000_000, peak


def test_stacked_encoding_through_send_recorded() -> None:
    import gzip as _gzip
    import zlib as _zlib

    from base_harness.tools.builtin.common.http import send_recorded

    payload = _zlib.compress(_gzip.compress(b"layered"))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Encoding": "gzip, deflate",
                                            "Content-Type": "text/plain"}, content=payload)

    record = send_recorded(
        {"url": "http://t.test/s", "method": "GET", "headers": {}}, None,
        ToolContext("run", "st1", timeout_s=5.0), store=TransactionStore(),
        limits=ToolLimits(), transport=httpx.MockTransport(handler), proxy=None,
        auth_store=None,
    )
    assert record["execution"]["error"] is None
    assert record["response"]["body"]["text"] == "layered"


def test_trailing_bytes_after_an_inner_stream_are_dropped_not_buffered() -> None:
    import gzip as _gzip
    import tracemalloc
    import zlib as _zlib

    from base_harness.tools.builtin.common.http import _read_capped

    body = b"inner body " * 100
    # "gzip, deflate": a gzip stream followed by 32 MB of trailing bytes, all deflated.
    encoded = _zlib.compress(_gzip.compress(body) + b"\0" * 32_000_000)

    def response() -> httpx.Response:
        return httpx.Response(200, headers={"Content-Encoding": "gzip, deflate"},
                              stream=httpx.ByteStream(encoded),
                              request=httpx.Request("GET", "http://t.test/"))

    tracemalloc.start()
    try:
        decoded = _read_capped(response(), 100_000)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert decoded == (body, False)
    assert peak < 4_000_000, peak  # the trailing bytes never pile up in unused_data



def test_auth_context_refusal_names_the_host_reason_without_credentials(monkeypatch) -> None:
    """BUG-15: an expired or unpublished account context, an unknown context ID and a
    header override reach the worker as the store's fixed reason, never as a credential;
    an unlisted message is reduced to the bare class name."""
    from base_harness.tools.auth import AuthContextError, AuthContextStore

    origin = "https://bank.test"
    token = "Bearer bug15-token-SECRET"
    auth, traffic = AuthContextStore(), TransactionStore()
    auth.begin_account_login("run", origin, "owner")
    auth.register("owner-ctx", origin=origin, headers={"Authorization": token})
    auth.finish_account_login("run", origin, "owner", "owner-ctx")
    auth.register("static-ctx", origin=origin, headers={"Authorization": token})
    request = http_tools(
        traffic, ToolLimits(), auth_store=auth,
        transport=httpx.MockTransport(lambda _: pytest.fail("refused request was sent")),
    )[0]

    def call(call_id: str, **args: Any) -> tuple[ToolOutput, str]:
        output = request.handler(
            {"url": origin + "/api/files/1", **args}, ToolContext("run", call_id)
        )
        return output, traffic.get("run", call_id)["execution"]["error"]

    cases = {
        "lease": ({"auth_context_id": "owner-ctx"},
                  "AuthContextError: identity GET is required before account reuse"),
        "unknown": ({"auth_context_id": token},
                    "AuthContextError: unknown auth context"),
        "override": ({"auth_context_id": "static-ctx",
                      "headers": {"authorization": "Bearer worker-supplied"}},
                     "AuthContextError: request must not override auth context headers"),
    }
    for call_id, (args, expected) in cases.items():
        output, error = call(call_id, **args)
        assert output.is_error and error == expected, call_id
        assert f"request failed: {expected}" in output.content
        assert "bug15-token-SECRET" not in output.content + error

    # A message outside the reviewed list (here one quoting the credential) stays opaque.
    def leaky_inject(*_args: Any, **_kwargs: Any) -> dict[str, str]:
        raise AuthContextError(f"rejected {token}")

    monkeypatch.setattr(auth, "inject", leaky_inject)
    output, error = call("leaky", auth_context_id="owner-ctx")
    assert output.is_error and error == "AuthContextError"
    assert "bug15-token-SECRET" not in output.content


def test_invalid_response_charset_is_captured_without_quoting_it() -> None:
    """BUG-15 review: a server-chosen charset name never reaches the worker in an exception
    text; the body is still captured (UTF-8 fallback). A valid charset still decodes."""
    marker = "x-bug15-charset-SECRET"

    def respond(request: httpx.Request) -> httpx.Response:
        charset = marker if request.url.path == "/bad" else "iso-8859-1"
        return httpx.Response(
            200, content="caf\u00e9".encode("iso-8859-1") if charset != marker else b"plain",
            headers={"content-type": f"text/plain; charset={charset}"},
        )

    kit = Kit(respond)
    bad = kit.call("http_request", "bad", url="http://localhost/bad")
    record = kit.store.get("run", "bad")
    assert not bad.is_error and record["execution"]["error"] is None
    assert record["response"]["body"]["text"] == "plain"
    assert marker not in bad.content.replace(
        f"content-type: text/plain; charset={marker}", ""
    )
    good = kit.call("http_request", "good", url="http://localhost/good")
    assert not good.is_error
    assert kit.store.get("run", "good")["response"]["body"]["text"] == "caf\u00e9"


@pytest.mark.parametrize("proxy", [
    "socks9://bug15user:bug15pass@proxy.test:1",  # httpx: Unknown scheme for proxy URL ...
    "http://bug15user:bug15pass@proxy.test:notaport",  # httpx.InvalidURL
])
def test_invalid_proxy_configuration_is_a_fixed_error(proxy: str) -> None:
    """BUG-15 review: httpx quotes the proxy URL (user name included) when it rejects it.
    The exchange is recorded with a fixed error and neither part of the URL is shown."""
    store = TransactionStore()
    request = http_tools(store, ToolLimits(), proxy=proxy)[0]
    output = request.handler({"url": "http://localhost/"}, ToolContext("run", "c1"))
    error = store.get("run", "c1")["execution"]["error"]
    assert output.is_error and error == "HTTP_CLIENT_CONFIGURATION_INVALID"
    for part in ("bug15user", "bug15pass", "proxy.test", "notaport", "socks9"):
        assert part not in output.content and part not in error


def test_unexpected_exchange_exception_records_only_its_class_name() -> None:
    """BUG-15 review: an exception outside the reviewed cases (here raised by the transport)
    is recorded as its class name; the message, which could quote a credential, is not."""

    def respond(_request: httpx.Request) -> httpx.Response:
        raise RuntimeError("Authorization: Bearer bug15-unexpected-SECRET")

    kit = Kit(respond)
    output = kit.call("http_request", url="http://localhost")
    error = kit.store.get("run", "c1")["execution"]["error"]
    assert output.is_error and error == "RuntimeError"
    assert "bug15-unexpected-SECRET" not in output.content


def test_executor_shows_only_reviewed_text_for_auth_and_http_exceptions() -> None:
    """BUG-15 review: a handler exception reaches the worker through the executor. An
    AuthContextError shows its public reason or nothing, an httpx exception its class name;
    any other exception keeps `Type: message` (paired allow case)."""
    from base_harness.config import PolicyConfig
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import ToolRegistry
    from base_harness.tools.auth import AuthContextError
    from base_harness.tools.executor import DefaultToolExecutor
    from base_harness.types import ToolCall

    raised = {
        "public_auth": AuthContextError("identity check retry limit reached"),
        "computed_auth": AuthContextError("unknown auth context: bug15-ctx-SECRET"),
        "leaky_auth": AuthContextError("rejected Bearer bug15-auth-SECRET"),
        "proxy": httpx.ProxyError("http://bug15user:bug15-proxy-SECRET@proxy.test refused"),
        "invalid_url": httpx.InvalidURL("bad URL http://bug15user:bug15-url-SECRET@h"),
        "plain": ValueError("plain message"),
    }
    registry = ToolRegistry()
    for name, exc in raised.items():
        def handler(_args: dict[str, Any], _context: ToolContext, exc: Exception = exc) -> str:
            raise exc
        registry.register(ToolSpec(name, name, {"type": "object"}, handler))
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("localhost",))), ToolLimits()
    )
    contents = {
        name: executor.execute(ToolCall(name, name, {}), ToolContext("run", name)).content
        for name in raised
    }
    assert contents == {
        "public_auth": "AuthContextError: identity check retry limit reached",
        "computed_auth": "AuthContextError: unknown auth context",
        "leaky_auth": "AuthContextError",
        "proxy": "ProxyError",
        "invalid_url": "InvalidURL",
        "plain": "ValueError: plain message",
    }


class _BrokenTlsProxy:
    """An HttpProxy whose inspection CA cannot be loaded: the error quotes its path."""

    proxy_url = "http://bug15user:bug15-tls-SECRET@proxy.test:8080"

    def client_ssl_context(self) -> ssl.SSLContext:
        raise FileNotFoundError(2, "No such file", "/srv/bug15-ca-SECRET.pem")


class _BrokenUrlProxy:
    """An HttpProxy whose URL property itself fails with the URL in its message."""

    @property
    def proxy_url(self) -> str:
        raise ValueError("bad proxy http://bug15user:bug15-url-SECRET@proxy.test")

    def client_ssl_context(self) -> ssl.SSLContext:
        return ssl.create_default_context()


def _raising_proxy_source() -> str:
    raise RuntimeError("proxy lookup failed for http://bug15user:bug15-source-SECRET@proxy.test")


@pytest.mark.parametrize("proxy", [
    _raising_proxy_source,
    lambda: _BrokenTlsProxy(),
    lambda: _BrokenUrlProxy(),
    _BrokenTlsProxy(),
], ids=["source_raises", "tls_context_raises", "proxy_url_raises", "instance_tls_raises"])
def test_proxy_resolution_and_tls_setup_failures_are_the_fixed_error(proxy: Any) -> None:
    """BUG-15 Astra 6.2 re-review: proxy resolution and the inspection TLS context ran before
    the fixed error handler, so their exceptions escaped with raw text (a proxy credential or
    CA path). Both now end as HTTP_CLIENT_CONFIGURATION_INVALID, before the network request
    budget is reserved."""
    store, budget = TransactionStore(), NetworkRequestBudget(1)
    request = http_tools(store, ToolLimits(), proxy=proxy, network_budget=budget)[0]
    output = request.handler({"url": "http://localhost/"}, ToolContext("run", "c1"))
    record = store.get("run", "c1")
    assert output.is_error
    assert record["execution"]["error"] == "HTTP_CLIENT_CONFIGURATION_INVALID"
    assert record["response"] is None
    text = json.dumps(record) + output.content
    for part in ("bug15user", "SECRET", "proxy.test", "/srv/"):
        assert part not in text
    # Nothing was spent: the one http_tool request is still available.
    assert budget.reserve("http_tool")


def test_working_proxy_configuration_is_not_reported_as_invalid() -> None:
    """Paired allow case: a proxy that resolves and builds its TLS context reaches the
    transport, so a refused connection is a transport error, not the configuration error."""

    class _Proxy:
        proxy_url = "http://127.0.0.1:1"

        def client_ssl_context(self) -> ssl.SSLContext:
            return ssl.create_default_context()

    store = TransactionStore()
    request = http_tools(store, ToolLimits(), proxy=lambda: _Proxy())[0]
    output = request.handler({"url": "http://localhost/"}, ToolContext("run", "c1"))
    error = store.get("run", "c1")["execution"]["error"]
    assert output.is_error and error in {"ConnectError", "ProxyError", "ConnectTimeout"}


def test_executor_shows_only_the_class_name_of_httpx_stream_errors() -> None:
    """BUG-15 Astra 6.2 re-review: httpx.StreamError derives from RuntimeError, not
    httpx.HTTPError, so its message reached the worker. Every stream error now shows only its
    class name; an unrelated RuntimeError keeps `Type: message` (paired allow case)."""
    from base_harness.config import PolicyConfig
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import ToolRegistry
    from base_harness.tools.executor import DefaultToolExecutor
    from base_harness.types import ToolCall

    raised = {
        "stream": httpx.StreamError("Authorization: Bearer bug15-stream-SECRET"),
        "consumed": httpx.StreamConsumed(),
        "closed": httpx.StreamClosed(),
        "response_not_read": httpx.ResponseNotRead(),
        "request_not_read": httpx.RequestNotRead(),
        "runtime": RuntimeError("plain runtime message"),
    }
    registry = ToolRegistry()
    for name, exc in raised.items():
        def handler(_args: dict[str, Any], _context: ToolContext, exc: Exception = exc) -> str:
            raise exc
        registry.register(ToolSpec(name, name, {"type": "object"}, handler))
    executor = DefaultToolExecutor(
        registry, DefaultPolicyGuard(PolicyConfig(allowed_hosts=("localhost",))), ToolLimits()
    )
    contents = {
        name: executor.execute(ToolCall(name, name, {}), ToolContext("run", name)).content
        for name in raised
    }
    assert contents == {
        "stream": "StreamError",
        "consumed": "StreamConsumed",
        "closed": "StreamClosed",
        "response_not_read": "ResponseNotRead",
        "request_not_read": "RequestNotRead",
        "runtime": "RuntimeError: plain runtime message",
    }


# --------------------------------------------------------------------------- Iter43 B-fix
# RFC revision 6, sections 5 and 9 (B-1 to B-5). Every bound is asserted on the result of
# `DefaultToolExecutor.execute`, which masks with its own secret list before rule 2.1 cuts.


def _bfix_executor(kit: Kit, secrets: tuple[str, ...] = ()) -> Any:
    from base_harness.config import PolicyConfig
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor, ToolRegistry

    registry = ToolRegistry()
    for spec in kit.tools.values():
        registry.register(spec)
    return DefaultToolExecutor(
        registry,
        DefaultPolicyGuard(PolicyConfig(allowed_hosts=("localhost",))),
        ToolLimits(),
        extra_secrets=lambda: secrets,
    )


def _emit(executor: Any, call_id: str, tool: str = "http_extract", **arguments: Any) -> ToolResult:
    return executor.execute(ToolCall(call_id, tool, arguments), ToolContext("run", call_id))


def _as_reference(kit: Kit, transaction_id: str = "c1", source: str = "w-src") -> str:
    """Turn a stored capture into a labelled read-only reference and return its label."""
    kit.store.get("run", transaction_id)[REFERENCE_KEY] = {
        "kind": "read_only_reference",
        "source_worker_run_id": source,
        "source_intent_id": "i-src",
        "source_transaction_id": transaction_id,
    }
    return http_common._reference_label(kit.store.get("run", transaction_id))


def _captured(payload: Any, authorization: str | None = None) -> Kit:
    kit = Kit(lambda r: json_response(payload))
    headers = {"Authorization": authorization} if authorization else {}
    assert not kit.call("http_request", url="http://localhost/data", headers=headers).is_error
    return kit


_MARKER_RE = (
    r"\n\[json value cut: (\d+) of (\d+) chars shown; use a deeper pointer\]"
    r"\n(\[json shape: [^\]]+\])$"
)


def _cut(content: str) -> tuple[str, int, int, str]:
    """(shown prefix, K, N, shape line) of a cut json result; fails when there is no marker."""
    import re as regex

    match = regex.search(_MARKER_RE, content)
    assert match, content[-300:]
    return content[: match.start()], int(match[1]), int(match[2]), match[3]


def _within_bound(content: str, max_bytes: int) -> None:
    assert len(content.encode("utf-8")) <= max_bytes


def test_bfix1_oversized_json_value_is_cut_with_marker_and_shape() -> None:
    """B-1. On base the value is cut at 8,000 chars with no marker (this test fails there)."""
    payload = {"rows": [{"id": i, "name": f"row-{i:04d}"} for i in range(600)]}
    kit = _captured(payload)
    executor = _bfix_executor(kit)
    full = json.dumps(payload["rows"], ensure_ascii=False)
    assert len(full) > http_common.MAX_SLICE_CHARS

    result = _emit(executor, "c2", transaction_id="c1", part="json", pointer="/rows")
    assert result.ok and not result.truncated
    _within_bound(result.content, http_common.JSON_PART_MAX_BYTES)
    shown, k, n, shape = _cut(result.content)
    assert (k, n) == (len(shown), len(full)) and k == http_common.MAX_SLICE_CHARS
    assert shown == full[:k]
    assert shape == "[json shape: array with 600 items]"

    deeper = _emit(executor, "c3", transaction_id="c1", part="json", pointer="/rows/599")
    assert deeper.ok and json.loads(deeper.content) == {"id": 599, "name": "row-0599"}
    # A value that fits is emitted whole, without marker or shape line.
    small = _emit(executor, "c4", transaction_id="c1", part="json", pointer="/rows/0")
    assert small.content == '{"id": 0, "name": "row-0000"}'


def test_bfix1_label_over_limit_is_replaced_by_its_fixed_clause() -> None:
    """A label over 800 chars keeps only the clause without identifiers; a short one stays."""
    payload = {"v": "x" * 10}
    long_kit = _captured(payload)
    long_label = _as_reference(long_kit, source="w" * 900)
    assert len(long_label) > http_common.MAX_LABEL_CHARS
    executor = _bfix_executor(long_kit)
    ok = _emit(executor, "c2", transaction_id="c1", part="json", pointer="/v")
    assert ok.content == http_common._REFERENCE_CLAUSE + '\n"xxxxxxxxxx"'
    failed = _emit(executor, "c3", transaction_id="c1", part="json", pointer="/missing")
    assert failed.status is ToolStatus.ERROR
    assert failed.content.startswith(http_common._REFERENCE_CLAUSE + "\nextract failed: ")
    assert "w" * 20 not in failed.content

    short_kit = _captured(payload)
    label = _as_reference(short_kit)
    emitted = _emit(_bfix_executor(short_kit), "c2", transaction_id="c1", part="json", pointer="/v")
    assert emitted.content == label + '"xxxxxxxxxx"'


def _check_bounded_json(result: ToolResult, label: str, secret: str) -> tuple[str, int, int]:
    content = result.content
    assert result.ok and not result.truncated
    _within_bound(content, http_common.JSON_PART_MAX_BYTES)
    assert content.count("[read-only reference") == 1 and content.startswith(label)
    assert mask_known_secrets(content, (secret,)) == content
    shown, k, n, _shape = _cut(content)
    assert k <= http_common.MAX_SLICE_CHARS
    return shown[len(label) :], k, n


@pytest.mark.parametrize("known_to", ["display", "executor"])
def test_bfix2_one_char_secret_repeated_is_bounded_after_the_last_masking(known_to: str) -> None:
    """B-2. Masking 2,000 one-char secrets grows the value eightfold after the handler."""
    secret = "Q"
    display = known_to == "display"
    kit = _captured({"v": secret * 2000}, authorization=secret if display else None)
    label = _as_reference(kit)
    executor = _bfix_executor(kit, () if display else (secret,))
    result = _emit(executor, "c2", transaction_id="c1", part="json", pointer="/v")
    shown, k, n = _check_bounded_json(result, label, secret)
    masked_value = json.dumps(MASK * 2000)
    assert n == len(masked_value) and shown == masked_value[:k]
    assert secret not in result.content


def test_bfix2_four_byte_characters_are_cut_on_a_character_boundary() -> None:
    value = "\U0001F600" * 6000
    kit = _captured({"v": value})
    label = _as_reference(kit)
    result = _emit(_bfix_executor(kit), "c2", transaction_id="c1", part="json", pointer="/v")
    shown, k, n = _check_bounded_json(result, label, "\U0001F600\U0001F600\U0001F601")
    full = json.dumps(value, ensure_ascii=False)
    assert n == len(full) and shown == full[:k]
    # Fewer than 8,000 chars fit in the bytes; the marker says how many.
    assert k < http_common.MAX_SLICE_CHARS


def test_bfix2_executor_secret_straddling_the_cut_leaves_no_fragment() -> None:
    """On base the handler cut at char 8,000 first and kept the secret's head."""
    secret = "ZXCVBNMLKJHGFDS"
    filler = "a" * 7990  # the serialized value starts with a quote: secret at chars 7991-8005
    kit = _captured({"v": filler + secret + "b" * 3000})
    executor = _bfix_executor(kit, (secret,))
    result = _emit(executor, "c2", transaction_id="c1", part="json", pointer="/v")
    assert result.ok
    _within_bound(result.content, http_common.JSON_PART_MAX_BYTES)
    for size in range(3, len(secret) + 1):
        for start in range(len(secret) - size + 1):
            assert secret[start : start + size] not in result.content
    _cut(result.content)


@pytest.mark.parametrize("word", ["deeper", "chars", "shape"])
def test_bfix2_secret_equal_to_a_marker_word_gives_the_overflow_text(word: str) -> None:
    kit = _captured({"v": "x" * 9000})
    arguments = {"transaction_id": "c1", "part": "json", "pointer": "/v"}
    result = _emit(_bfix_executor(kit, (word,)), "c2", **arguments)
    assert result.ok and not result.truncated
    assert result.content == http_common.JSON_OVERFLOW
    # Twin: a secret that is not in the marker leaves the cut result.
    twin = _emit(_bfix_executor(kit, ("zzz",)), "c3", **arguments)
    _cut(twin.content)


def test_bfix3_overlong_pointer_error_is_bounded() -> None:
    """B-3. The echo of a 50,000-char pointer keeps 300 chars of message and drops its tail."""
    kit = _captured({"a": 1})
    label = _as_reference(kit)
    executor = _bfix_executor(kit)
    pointer = "/" + "x" * 49_990 + "TAILMARK"
    result = _emit(executor, "c2", transaction_id="c1", part="json", pointer=pointer)
    assert result.status is ToolStatus.ERROR and not result.truncated
    _within_bound(result.content, http_common.EXTRACT_ERROR_MAX_BYTES)
    prefix = label + "extract failed: "
    assert result.content.startswith(prefix) and result.content.endswith("…")
    assert len(result.content) == len(prefix) + http_common.MAX_ERROR_MESSAGE_CHARS
    assert "TAILMARK" not in result.content

    short = _emit(executor, "c3", transaction_id="c1", part="json", pointer="/missing")
    assert short.content == f"{prefix}no value at '/missing' (stopped at 'missing')"
    regex = _emit(executor, "c4", transaction_id="c1", part="regex", pattern="(")
    assert regex.status is ToolStatus.ERROR and regex.content.startswith(prefix)
    assert not regex.content.endswith("…")


def test_bfix3_error_prefix_rewritten_by_masking_gives_the_overflow_text() -> None:
    kit = _captured({"a": 1})
    result = _emit(
        _bfix_executor(kit, ("failed",)), "c2", transaction_id="c1", part="json", pointer="/b"
    )
    assert result.status is ToolStatus.ERROR
    assert result.content == http_common.EXTRACT_ERROR_OVERFLOW


def test_bfix4_reflected_credential_is_masked_and_clean_body_is_shown() -> None:
    """B-4. The handler still masks with the record's display secrets."""
    token = "tok-bfix4-SECRET-9f1c"
    reflected = _captured({"echo": {"authorization": f"Bearer {token}", "user": "alice"}},
                          authorization=f"Bearer {token}")
    result = _emit(_bfix_executor(reflected), "c2", transaction_id="c1", part="json",
                   pointer="/echo")
    assert result.ok and token not in result.content and MASK in result.content
    assert json.loads(result.content)["user"] == "alice"

    clean = _captured({"echo": {"user": "alice"}}, authorization=f"Bearer {token}")
    twin = _emit(_bfix_executor(clean), "c2", transaction_id="c1", part="json", pointer="/echo")
    assert twin.ok and json.loads(twin.content) == {"user": "alice"}


def _kit_with_transactions(count: int, prefix: str = "tx-") -> Kit:
    kit = Kit(lambda r: json_response({"ok": True}))
    for i in range(count):
        kit.call("http_request", f"{prefix}{i:04d}", url="http://localhost/")
    assert len(kit.store.ids("run")) == count
    return kit


def test_bfix5_lookup_failure_lists_the_newest_twenty_ids() -> None:
    """B-5. On base the message listed all 500 IDs (this test fails there)."""
    kit = _kit_with_transactions(500)
    result = _emit(_bfix_executor(kit), "c-x", transaction_id="nope", part="status")
    assert result.status is ToolStatus.ERROR and not result.truncated
    _within_bound(result.content, http_common.EXTRACT_ERROR_MAX_BYTES)
    listed = ", ".join(f"tx-{i:04d}" for i in range(480, 500))
    assert result.content == (
        "unknown transaction_id 'nope' (no earlier-round traffic is available to this worker); "
        f"stored: {listed}; 480 more not listed"
    )
    assert not any(f"tx-{i:04d}" in result.content for i in range(480))

    # The two other callers of _stored_record give the same bounded message.
    for arguments in ({"baseline_id": "nope", "test_id": "tx-0000"},
                      {"baseline_id": "tx-0000", "test_id": "nope"}):
        compared = kit.call("http_compare", "c-y", **arguments)
        assert compared.is_error and compared.content == result.content


def test_bfix5_lookup_failure_with_few_ids_is_unchanged() -> None:
    kit = _kit_with_transactions(3)
    result = _emit(_bfix_executor(kit), "c-x", transaction_id="nope", part="status")
    assert result.content == (
        "unknown transaction_id 'nope' (no earlier-round traffic is available to this worker); "
        "stored: tx-0000, tx-0001, tx-0002"
    )


def test_bfix5_resolver_text_is_kept_to_300_chars() -> None:
    kit = _kit_with_transactions(1)
    unknown = "n" * 1000 + "TAILMARK"
    result = _emit(_bfix_executor(kit), "c-x", transaction_id=unknown, part="status")
    reason, _, stored = result.content.partition("; stored: ")
    assert len(reason) == http_common.MAX_ERROR_MESSAGE_CHARS and reason.endswith("…")
    assert stored == "tx-0000" and "TAILMARK" not in result.content


def test_bfix_lookup_bound_overflows_when_masking_breaks_the_size() -> None:
    """The lookup message is checked after the executor's masking like the other errors."""
    kit = _kit_with_transactions(20, prefix="y" * 40)
    # Each "y" grows into an 8-char token: 20 IDs of 44 chars no longer fit 4,800 bytes once
    # the executor has masked the message.
    result = _emit(_bfix_executor(kit, ("y",)), "c-x", transaction_id="n", part="status")
    assert result.status is ToolStatus.ERROR and not result.truncated
    assert result.content == http_common.EXTRACT_ERROR_OVERFLOW
    # Twin: without the secret the same message fits and lists all 20 IDs.
    twin = _emit(_bfix_executor(kit), "c-x", transaction_id="n", part="status")
    assert twin.content.endswith("y" * 40 + "0019") and "more not listed" not in twin.content


def test_bfix_overflow_texts_are_constants_under_512_bytes() -> None:
    for text in (http_common.JSON_OVERFLOW, http_common.EXTRACT_ERROR_OVERFLOW):
        assert len(text.encode("utf-8")) < 512
    assert http_common.JSON_OVERFLOW == (
        "[json value could not be shown within the output bound; use a deeper pointer]"
    )
    assert http_common.EXTRACT_ERROR_OVERFLOW == (
        "[extract failed; the error text could not be shown within the output bound]"
    )


def test_bfix_other_parts_keep_their_results_unbounded_by_the_rule() -> None:
    """Successful results of other parts carry no bound of their own (RFC 5, item 6)."""
    kit = _captured({"a": 1})
    for arguments in ({"part": "status"}, {"part": "body"}, {"part": "headers"}):
        output = kit.call("http_extract", "c2", transaction_id="c1", **arguments)
        assert output.public_bound is None and not output.is_error
    json_output = kit.call("http_extract", "c3", transaction_id="c1", part="json", pointer="")
    assert json_output.public_bound is not None
    assert json_output.public_bound.max_bytes == http_common.JSON_PART_MAX_BYTES
