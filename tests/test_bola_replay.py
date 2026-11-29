"""BOLA replay plans must preserve a captured request's public fields exactly."""

import json

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools, http_tools
from base_harness.tools.builtin.bola.replay import bola_replay_plan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def setup():
    sent = []

    def respond(request):
        sent.append(request)
        return httpx.Response(200, json={"ok": True})

    store = TransactionStore()
    auth = AuthContextStore()
    auth.register(
        "owner",
        origin="https://site.test",
        headers={"Authorization": "Bearer private-auth", "Cookie": "sid=private-cookie"},
    )
    auth.register("other", origin="https://other.test")
    tools = {
        t.name: t
        for t in http_tools(
            store, ToolLimits(), auth_store=auth, transport=httpx.MockTransport(respond)
        )
    }
    return store, auth, tools, sent


def capture(tools, args, method="http_request"):
    output = tools[method].handler(args, ToolContext("run", "base"))
    assert not output.is_error


def plan(store, auth, **overrides):
    args = {
        "base_transaction_id": "base",
        "auth_context_id": "owner",
        "location": "path",
        "path_index": 1,
        "original_value": "41",
        "replacement": "42",
    }
    args.update(overrides)
    return bola_replay_plan_tool(store, auth).handler(
        args, ToolContext("run", "plan", frozenset({"base"}))
    )


def test_path_replay_executes_through_common_http_with_new_auth_capture():
    store, auth, tools, sent = setup()
    capture(
        tools,
        {
            "url": "https://site.test/accounts/41?view=full",
            "auth_context_id": "owner",
            "headers": {"X-Trace": "public"},
        },
    )
    output = plan(store, auth)
    assert not output.is_error
    assert "private-auth" not in output.content and "private-cookie" not in output.content
    planned = json.loads(output.content)
    assert planned["tool"] == "http_request"
    assert planned["arguments"]["url"] == "https://site.test/accounts/42?view=full"
    assert planned["arguments"]["auth_context_id"] == "owner"
    assert planned["arguments"]["headers"]["x-trace"] == "public"
    assert "authorization" not in planned["arguments"]["headers"]
    assert "cookie" not in planned["arguments"]["headers"]
    follow = tools[planned["tool"]].handler(planned["arguments"], ToolContext("run", "replay"))
    assert not follow.is_error
    assert sent[-1].url.path == "/accounts/42"
    assert sent[-1].headers["authorization"] == "Bearer private-auth"
    assert "sid=private-cookie" in sent[-1].headers["cookie"]
    assert store.get("run", "replay")["request"]["auth_context_id"] == "owner"


def test_post_json_replay_changes_one_leaf_and_preserves_other_fields():
    store, auth, tools, _ = setup()
    body = json.dumps({"account_id": "41", "amount": 23, "note": "public"})
    capture(
        tools,
        {
            "url": "https://site.test/transfer",
            "method": "POST",
            "body": body,
            "headers": {"Content-Type": "application/json"},
            "auth_context_id": "owner",
        },
        "http_send",
    )
    output = plan(store, auth, location="json", pointer="/account_id")
    assert not output.is_error
    planned = json.loads(output.content)
    assert planned["tool"] == "http_send"
    assert json.loads(planned["arguments"]["body"]) == {
        "account_id": "42",
        "amount": 23,
        "note": "public",
    }
    assert planned["arguments"]["method"] == "POST"


def test_post_json_replay_preserves_original_body_bytes_outside_selected_scalar():
    store, auth, tools, _ = setup()
    body = '{  "account_id" : "41", "note" : "한글\\u0020text", "amount": 2.0 }'
    capture(
        tools,
        {
            "url": "https://site.test/transfer",
            "method": "POST",
            "body": body,
            "headers": {"Content-Type": "application/json"},
            "auth_context_id": "owner",
        },
        "http_send",
    )
    output = plan(store, auth, location="json", pointer="/account_id")
    assert not output.is_error
    assert json.loads(output.content)["arguments"]["body"] == body.replace('"41"', '"42"', 1)
    assert store.raw_request_body("run", "base") == body.encode("utf-8")
    assert "raw_request_body" not in json.dumps(store.records("run"))


def test_duplicate_query_mutates_only_selected_occurrence():
    store, auth, tools, _ = setup()
    capture(
        tools,
        {
            "url": "https://site.test/items?item_id=41&item_id=41&view=full",
            "auth_context_id": "owner",
        },
    )
    output = plan(store, auth, location="query", name="item_id", occurrence=1)
    assert not output.is_error
    assert (
        json.loads(output.content)["arguments"]["url"]
        == "https://site.test/items?item_id=41&item_id=42&view=full"
    )


def test_query_replay_preserves_unselected_encoding():
    store, auth, tools, _ = setup()
    capture(
        tools,
        {
            "url": "https://site.test/items?view=a%20b&item_id=41",
            "auth_context_id": "owner",
        },
    )
    output = plan(store, auth, location="query", name="item_id")
    assert not output.is_error
    assert json.loads(output.content)["arguments"]["url"].endswith("?view=a%20b&item_id=42")


def test_form_and_graphql_replay_each_change_one_identifier():
    store, auth, tools, _ = setup()
    capture(
        tools,
        {
            "url": "https://site.test/submit",
            "method": "POST",
            "body": "note=a%20b&account_id=41",
            "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "auth_context_id": "owner",
        },
        "http_send",
    )
    output = plan(store, auth, location="form", name="account_id")
    assert not output.is_error
    assert json.loads(output.content)["arguments"]["body"] == "note=a%20b&account_id=42"

    second_store, second_auth, second_tools, _ = setup()
    capture(
        second_tools,
        {
            "url": "https://site.test/graphql",
            "method": "POST",
            "body": json.dumps(
                {
                    "query": "query Q($account_id: ID!) { account(id:$account_id) { id } }",
                    "variables": {"account_id": "41"},
                }
            ),
            "headers": {"Content-Type": "application/json"},
            "auth_context_id": "owner",
        },
        "http_send",
    )
    output = plan(second_store, second_auth, location="graphql", pointer="/variables/account_id")
    assert not output.is_error
    assert json.loads(json.loads(output.content)["arguments"]["body"])["variables"] == {
        "account_id": "42"
    }


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
@pytest.mark.parametrize(
    "location,body,selector",
    [
        ("form", "account_id=41", {"name": "account_id"}),
        ("json", '{"account_id":"41"}', {"pointer": "/account_id"}),
        (
            "graphql",
            '{"variables":{"account_id":"41"}}',
            {"pointer": "/variables/account_id"},
        ),
    ],
)
def test_read_methods_reject_body_locations(method, location, body, selector):
    store, auth, tools, _ = setup()
    capture(
        tools,
        {"url": "https://site.test/accounts/41", "method": method, "auth_context_id": "owner"},
    )
    # Older/imported captures can contain a read-method body that http_request cannot replay.
    store.get("run", "base")["request"]["body"] = {
        "state": "captured",
        "text": body,
        "truncated": False,
    }
    output = plan(store, auth, location=location, **selector)
    assert output.is_error
    assert body not in output.content


@pytest.mark.parametrize(
    "body",
    [
        '{"account_id":"41","account_id":"99"}',
        '{"account_id":"41","metadata":{"tag":"a","tag":"b"}}',
        '{"account_id":"41","password":"hidden","password":"secret"}',
    ],
)
@pytest.mark.parametrize("location", ["json", "path"])
def test_duplicate_json_keys_are_rejected_without_echo(body, location):
    store, auth, tools, _ = setup()
    capture(
        tools,
        {
            "url": "https://site.test/accounts/41",
            "method": "POST",
            "body": body,
            "headers": {"Content-Type": "application/json"},
            "auth_context_id": "owner",
        },
        "http_send",
    )
    output = plan(store, auth, location=location, pointer="/account_id")
    assert output.is_error
    assert "hidden" not in output.content and "secret" not in output.content


@pytest.mark.parametrize(
    "body,headers",
    [
        ("Bearer raw-body-secret", {"Content-Type": "text/plain"}),
        ("opaque raw-body-secret=abc", {}),
        ("payload=Bearer%20raw-body-secret", {"Content-Type": "application/x-www-form-urlencoded"}),
    ],
)
def test_unstructured_or_credential_bearing_body_is_rejected_without_echo(body, headers):
    store, auth, tools, _ = setup()
    capture(
        tools,
        {
            "url": "https://site.test/accounts/41",
            "method": "POST",
            "body": body,
            "headers": headers,
            "auth_context_id": "owner",
        },
        "http_send",
    )
    output = plan(store, auth)
    assert output.is_error
    assert "raw-body-secret" not in output.content


def test_duplicate_non_secret_request_headers_are_rejected():
    store, auth, tools, _ = setup()
    capture(
        tools,
        {
            "url": "https://site.test/accounts/41",
            "auth_context_id": "owner",
            "headers": {"X-Trace": "first"},
        },
    )
    store.get("run", "base")["request"]["headers"].append({"name": "X-TRACE", "value": "second"})
    output = plan(store, auth)
    assert output.is_error
    assert "first" not in output.content and "second" not in output.content


@pytest.mark.parametrize(
    "args,secret",
    [
        (
            {
                "url": "https://site.test/accounts/41?access_token=secret-query",
                "auth_context_id": "owner",
            },
            "secret-query",
        ),
        (
            {
                "url": "https://site.test/accounts/41",
                "method": "POST",
                "body": '{"account_id":"41","password":"secret-body"}',
                "auth_context_id": "owner",
            },
            "secret-body",
        ),
    ],
)
def test_sensitive_query_or_body_is_rejected_without_echo(args, secret):
    store, auth, tools, _ = setup()
    capture(tools, args, "http_send" if args.get("method") == "POST" else "http_request")
    output = plan(store, auth)
    assert output.is_error
    assert secret not in output.content
    assert "private-auth" not in output.content and "private-cookie" not in output.content


@pytest.mark.parametrize(
    "change",
    [
        "missing_evidence",
        "wrong_run",
        "other_origin",
        "failure",
        "partial",
        "same_value",
        "wrong_original",
    ],
)
def test_invalid_capture_or_selector_is_rejected(change):
    store, auth, tools, _ = setup()
    capture(tools, {"url": "https://site.test/accounts/41", "auth_context_id": "owner"})
    record = store.get("run", "base")
    if change == "failure":
        record["response"]["status"] = 403
    elif change == "partial":
        record["response"]["body"]["truncated"] = True
    elif change == "other_origin":
        output = plan(store, auth, auth_context_id="other")
    elif change == "same_value":
        output = plan(store, auth, replacement="41")
    elif change == "wrong_original":
        output = plan(store, auth, original_value="99")
    elif change == "missing_evidence":
        output = bola_replay_plan_tool(store, auth).handler(
            {
                "base_transaction_id": "base",
                "auth_context_id": "owner",
                "location": "path",
                "path_index": 1,
                "original_value": "41",
                "replacement": "42",
            },
            ToolContext("run", "plan"),
        )
    elif change == "wrong_run":
        output = bola_replay_plan_tool(store, auth).handler(
            {
                "base_transaction_id": "base",
                "auth_context_id": "owner",
                "location": "path",
                "path_index": 1,
                "original_value": "41",
                "replacement": "42",
            },
            ToolContext("other_run", "plan", frozenset({"base"})),
        )
    if change in {"failure", "partial"}:
        output = plan(store, auth)
    assert output.is_error


def test_default_registration_requires_configured_auth_store():
    store, auth, _, _ = setup()
    assert "bola_replay_plan" not in [t.name for t in default_tools(store, ToolLimits())]
    assert "bola_replay_plan" in [
        t.name for t in default_tools(store, ToolLimits(), auth_store=auth)
    ]
