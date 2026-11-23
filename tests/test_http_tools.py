"""HTTP 수집·추출·비교 도구와 트랜잭션 저장소를 네트워크 없이 검증한다."""

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.redaction import harvest_record_secrets, mask_known_secrets
from base_harness.tools.builtin import http_tools
from base_harness.tools.transactions import (
    MASK,
    PointerError,
    TransactionStore,
    mask_record,
    resolve_pointer,
)
from base_harness.types import ToolContext, ToolOutput, ToolSpec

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
        "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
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
