"""Cookie sessions preserve host-only scope and redact reflected values."""

import httpx

from base_harness.config import ToolLimits
from base_harness.tools.builtin import http_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def test_host_only_cookie_does_not_reach_subdomain_or_leak_in_preview() -> None:
    seen: list[tuple[str, str | None]] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("cookie")))
        if request.url.path == "/login":
            return httpx.Response(
                200,
                text="login accepted",
                headers={"Set-Cookie": "sid=private-cookie; Path=/"},
            )
        return httpx.Response(200, text=f"reflected {request.headers.get('cookie', '')}")

    store = TransactionStore()
    tool = http_tools(store, ToolLimits(), transport=httpx.MockTransport(respond))[0]

    def call(call_id: str, url: str):
        return tool.handler(
            {"url": url, "session_id": "account"},
            ToolContext("run", call_id),
        )

    call("login", "https://site.test/login")
    child = call("child", "https://child.site.test/next")
    parent = call("parent", "https://site.test/next")
    assert seen == [
        ("site.test", None),
        ("child.site.test", None),
        ("site.test", "sid=private-cookie"),
    ]
    assert "private-cookie" not in child.content
    assert "private-cookie" not in parent.content


def test_domain_cookie_remains_available_to_subdomain() -> None:
    seen: list[str | None] = []

    def respond(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("cookie"))
        if request.url.path == "/login":
            return httpx.Response(
                200, headers={"Set-Cookie": "sid=shared; Domain=site.test; Path=/"}
            )
        return httpx.Response(200)

    store = TransactionStore()
    tool = http_tools(store, ToolLimits(), transport=httpx.MockTransport(respond))[0]
    for call_id, url in [
        ("login", "https://site.test/login"),
        ("child", "https://child.site.test/next"),
    ]:
        tool.handler({"url": url, "session_id": "account"}, ToolContext("run", call_id))
    assert seen == [None, "sid=shared"]


def test_reflected_cookie_is_hidden_in_extract_and_compare() -> None:
    def respond(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, headers={"Set-Cookie": "sid=private-cookie; Path=/"})
        return httpx.Response(200, json={"echo": request.headers.get("cookie", "")})

    store = TransactionStore()
    tools = {
        tool.name: tool
        for tool in http_tools(store, ToolLimits(), transport=httpx.MockTransport(respond))
    }
    request_tool = tools["http_request"]
    request_tool.handler(
        {"url": "https://site.test/login", "session_id": "account"},
        ToolContext("run", "login"),
    )
    request_tool.handler(
        {"url": "https://site.test/echo", "session_id": "account"},
        ToolContext("run", "echo"),
    )
    extracted = tools["http_extract"].handler(
        {"transaction_id": "echo", "part": "body"}, ToolContext("run", "extract")
    )
    compared = tools["http_compare"].handler(
        {"baseline_id": "login", "test_id": "echo"}, ToolContext("run", "compare")
    )
    assert "private-cookie" not in extracted.content
    assert "private-cookie" not in compared.content


def test_single_label_cookie_isolated_from_literal_local_host():
    seen = []

    def respond(request):
        seen.append(request.headers.get("cookie"))
        if request.url.path == "/login":
            return httpx.Response(200, headers={"Set-Cookie": f"sid={request.url.host}; Path=/"})
        return httpx.Response(200)

    tool = http_tools(TransactionStore(), ToolLimits(), transport=httpx.MockTransport(respond))[0]
    for i, (host, path) in enumerate(
        [
            ("service", "/login"),
            ("service.local", "/login"),
            ("service", "/"),
            ("service.local", "/"),
        ]
    ):
        output = tool.handler(
            {"url": f"https://{host}{path}", "session_id": "account"}, ToolContext("run", str(i))
        )
        assert not output.is_error
    assert seen == [None, None, "sid=service", "sid=service.local"]


def test_redacts_before_preview_slice_regex_and_diff_truncation():
    secret = "private-cookie-" * 12

    def respond(request):
        if request.url.path == "/empty":
            return httpx.Response(200, json={"echo": ""})
        if request.url.path == "/json":
            return httpx.Response(200, json={"echo": secret})
        return httpx.Response(
            200,
            text="." * 3995 + secret,
            headers={"Set-Cookie": f"sid={secret}; Path=/", "X-Echo": secret},
        )

    store = TransactionStore()
    request, _, extract, compare = http_tools(
        store, ToolLimits(), transport=httpx.MockTransport(respond)
    )
    for name in ("text", "empty", "json"):
        summary = request.handler(
            {"url": f"https://site.test/{name}", "session_id": "account"}, ToolContext("r", name)
        )
        assert "priva" not in summary.content
    for selector in (
        {"part": "body", "offset": 3995, "length": 5},
        {"part": "regex", "pattern": "priva"},
    ):
        output = extract.handler(
            {"transaction_id": "text", **selector}, ToolContext("r", "extract")
        )
        assert "priva" not in output.content
    output = compare.handler(
        {"baseline_id": "empty", "test_id": "json"}, ToolContext("r", "compare")
    )
    assert "priva" not in output.content
    assert store.get("r", "json")["response"]["body"]["text"].count(secret) == 1


def test_short_set_cookie_value_redacted_from_reflected_body_and_header():
    def respond(request):
        return httpx.Response(
            200, text="reflected <q7>", headers={"Set-Cookie": "sid=q7; Path=/", "X-Echo": "<q7>"}
        )

    request, _, extract, _ = http_tools(
        TransactionStore(), ToolLimits(), transport=httpx.MockTransport(respond)
    )
    assert "q7" not in request.handler({"url": "https://site.test/"}, ToolContext("r", "a")).content
    for part in ("body", "headers"):
        assert (
            "q7"
            not in extract.handler(
                {"transaction_id": "a", "part": part}, ToolContext("r", "b")
            ).content
        )


def test_domain_cookie_path_secure_and_deletion_survive_host_projection():
    seen = []

    def respond(request):
        seen.append(request.headers.get("cookie"))
        if request.url.path in {"/issue", "/delete"}:
            value = "sid=value" if request.url.path == "/issue" else "sid=; Max-Age=0"
            return httpx.Response(
                200, headers={"Set-Cookie": value + "; Domain=site.test; Path=/p; Secure"}
            )
        return httpx.Response(200)

    request = http_tools(TransactionStore(), ToolLimits(), transport=httpx.MockTransport(respond))[
        0
    ]
    for index, url in enumerate(
        [
            "https://site.test/issue",
            "http://child.site.test/p",
            "https://child.site.test/other",
            "https://child.site.test/p",
            "https://site.test/delete",
            "https://child.site.test/p",
        ]
    ):
        assert not request.handler(
            {"url": url, "session_id": "s"}, ToolContext("r", str(index))
        ).is_error
    assert seen == [None, None, None, "sid=value", None, None]
