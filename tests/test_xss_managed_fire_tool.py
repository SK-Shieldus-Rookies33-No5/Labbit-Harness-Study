"""Managed XSS probes bind only to observed same-worker input evidence."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from urllib.parse import quote

from base_harness.tools.builtin.xss.managed_fire import _captured_input, xss_managed_fire_tools
from base_harness.tools.builtin.xss.surface_map import xss_surface_map_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext
from base_harness.xss_fire import XssFireStore


def _record(
    call_id: str, url: str, *, method: str = "GET", body: str = "", status: int = 200
) -> dict:
    has_body = method == "POST"
    return {
        "run_id": "worker",
        "transaction_id": call_id,
        "request": {
            "method": method,
            "url": url,
            "headers": (
                [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}]
                if has_body
                else []
            ),
            "body": {
                "state": "captured" if has_body else "not_applicable",
                "text": body,
                "truncated": False,
            },
        },
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": "text/html"}],
            "body": {"state": "captured", "text": "<p>ok</p>", "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def _setup(tmp_path):
    transactions = TransactionStore()
    transactions.bind_worker("worker", "scan", "xss")
    transactions.add("worker", _record("seed", "https://bank.test/search?q=original"))
    mapped = xss_surface_map_tool(transactions).handler(
        {"response_call_ids": ["seed"]},
        ToolContext("worker", "map", frozenset({"seed"})),
    )
    candidate = json.loads(mapped.content)["candidates"][0]
    db_path = tmp_path / "fire.sqlite3"
    fire_store = XssFireStore(db_path)
    issue, bind, poll = xss_managed_fire_tools(
        transactions, fire_store, public_base_url="https://fires.test"
    )
    return transactions, fire_store, db_path, candidate, issue, bind, poll


def _issue(issue, candidate_id: str) -> dict:
    result = issue.handler(
        {"candidate_id": candidate_id, "response_call_ids": ["seed"]},
        ToolContext("worker", "issue", frozenset({"seed"})),
    )
    assert not result.is_error, result.content
    return json.loads(result.content)


def test_issue_and_bind_persist_only_the_selected_redacted_request(tmp_path) -> None:
    transactions, fire_store, path, candidate, issue, bind, poll = _setup(tmp_path)
    issued = _issue(issue, candidate["candidate_id"])
    probe_id = issued["probe_id"]
    assert issued["script_url"].endswith(f"/probe/{probe_id}.js")
    assert probe_id in issued["payload"]
    assert fire_store.get_probe(probe_id)["run_id"] == "scan"
    assert datetime.fromisoformat(issued["expires_at"]) - datetime.fromisoformat(
        issued["issued_at"]
    ) == timedelta(days=30)

    payload = issued["payload"]
    request_url = f"https://bank.test/search?q={quote(payload, safe='')}&session=TOP_SECRET"
    transactions.add("worker", _record("send", request_url))
    result = bind.handler(
        {"probe_id": probe_id, "request_call_id": "send", "location": "query", "parameter": "q"},
        ToolContext("worker", "bind", frozenset({"seed", "send"})),
    )
    assert not result.is_error, result.content
    linked = XssFireStore(path).get_probe(probe_id)
    assert linked["source"]["request_call_id"] == "send"
    assert linked["source"]["parameter"] == "q"
    assert issued["payload"] in linked["source"]["request_snapshot"]["request_preview"]
    assert "TOP_SECRET" not in json.dumps(linked)
    assert "TOP_SECRET" not in path.read_bytes().decode("latin1")

    status = poll.handler({"probe_id": probe_id}, ToolContext("worker", "poll", frozenset()))
    assert not status.is_error
    assert json.loads(status.content)["fires"] == []


def test_issue_rejects_unobserved_or_other_worker_input_without_probe_row(tmp_path) -> None:
    transactions, _, path, candidate, issue, _, _ = _setup(tmp_path)
    invented = issue.handler(
        {"candidate_id": "input_0000000000000000", "response_call_ids": ["seed"]},
        ToolContext("worker", "issue", frozenset({"seed"})),
    )
    assert invented.is_error and "XSS_FIRE_CANDIDATE_UNOBSERVED" in invented.content
    other_worker = issue.handler(
        {"candidate_id": candidate["candidate_id"], "response_call_ids": ["seed"]},
        ToolContext("other", "issue", frozenset({"seed"})),
    )
    assert other_worker.is_error
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM probes").fetchone()[0] == 0
    transactions.unbind_worker("worker")


def test_bind_rejects_wrong_field_duplicate_probe_and_other_worker(tmp_path) -> None:
    transactions, fire_store, _, candidate, issue, bind, _ = _setup(tmp_path)
    issued = _issue(issue, candidate["candidate_id"])
    probe_id = issued["probe_id"]
    payload = quote(issued["payload"], safe="")
    transactions.add("worker", _record("wrong", f"https://bank.test/search?q=ok&other={payload}"))
    transactions.add(
        "worker", _record("duplicate", f"https://bank.test/search?q={payload}&other={payload}")
    )
    for call_id in ("wrong", "duplicate"):
        result = bind.handler(
            {
                "probe_id": probe_id,
                "request_call_id": call_id,
                "location": "query",
                "parameter": "q",
            },
            ToolContext("worker", "bind", frozenset({call_id})),
        )
        assert result.is_error and "XSS_FIRE_PAYLOAD_UNOBSERVED" in result.content
    other = bind.handler(
        {"probe_id": probe_id, "request_call_id": "wrong", "location": "query", "parameter": "q"},
        ToolContext("other", "bind", frozenset({"wrong"})),
    )
    assert other.is_error and "XSS_FIRE_PROBE_UNAVAILABLE" in other.content
    assert fire_store.get_probe(probe_id)["source"] is None


def test_form_post_binding_masks_other_body_values(tmp_path) -> None:
    transactions = TransactionStore()
    transactions.bind_worker("worker", "scan", "xss")
    seed = _record("seed", "https://bank.test/form")
    seed["response"]["body"]["text"] = (
        '<form method="POST" action="/submit"><input name="message"></form>'
    )
    transactions.add("worker", seed)
    mapped = xss_surface_map_tool(transactions).handler(
        {"response_call_ids": ["seed"]},
        ToolContext("worker", "map", frozenset({"seed"})),
    )
    candidate = next(
        row
        for row in json.loads(mapped.content)["candidates"]
        if row["method"] == "POST" and row["parameter"] == "message"
    )
    path = tmp_path / "post.sqlite3"
    fire_store = XssFireStore(path)
    issue, bind, _ = xss_managed_fire_tools(
        transactions, fire_store, public_base_url="https://fires.test"
    )
    issued = _issue(issue, candidate["candidate_id"])
    request_body = f"message={quote(issued['payload'], safe='')}&csrf=SECRET_CSRF_VALUE"
    transactions.add(
        "worker", _record("send", "https://bank.test/submit", method="POST", body=request_body)
    )
    result = bind.handler(
        {
            "probe_id": issued["probe_id"],
            "request_call_id": "send",
            "location": "form_body",
            "parameter": "message",
        },
        ToolContext("worker", "bind", frozenset({"seed", "send"})),
    )
    assert not result.is_error, result.content
    linked = XssFireStore(path).get_probe(issued["probe_id"])
    assert linked["source"]["location"] == "form_body"
    assert "SECRET_CSRF_VALUE" not in json.dumps(linked)
    assert "SECRET_CSRF_VALUE" not in path.read_bytes().decode("latin1")


def test_poll_returns_only_bounded_fire_metadata(tmp_path) -> None:
    _, fire_store, _, candidate, issue, _, poll = _setup(tmp_path)
    issued = _issue(issue, candidate["candidate_id"])
    fire_store.record_fire(
        issued["probe_id"],
        {
            "event_id": "event_0123456789abcdef",
            "page_uri": "https://bank.test/admin/detail?token=SECRET_QUERY",
            "origin": "https://bank.test",
            "referrer": "https://bank.test/private?token=SECRET_REFERRER",
            "user_agent": "SECRET_USER_AGENT",
            "browser_time": "2026-12-03T12:00:00Z",
            "in_iframe": True,
        },
        remote_ip="127.0.0.1",
    )
    result = poll.handler(
        {"probe_id": issued["probe_id"]}, ToolContext("worker", "poll", frozenset())
    )
    assert not result.is_error, result.content
    document = json.loads(result.content)
    assert document["fire_count"] == 1
    assert document["fires"][0]["execution_url"] == "https://bank.test/admin/detail"
    assert document["fires"][0]["origin"] == "https://bank.test"
    assert document["fires"][0]["in_iframe"] is True
    assert document["fires"][0]["artifact_status"] == {
        "dom": "missing", "cookies": "missing", "screenshot": "missing",
    }
    assert "SECRET_" not in result.content and "127.0.0.1" not in result.content


def test_attested_timeout_is_bound_as_delivery_unknown(tmp_path) -> None:
    transactions, fire_store, _, candidate, issue, bind, _ = _setup(tmp_path)
    issued = _issue(issue, candidate["candidate_id"])
    payload = quote(issued["payload"], safe="")
    record = _record("timeout", f"https://bank.test/search?q={payload}")
    record["response"] = None
    record["execution"] = {
        "error": "ReadTimeout",
        "timeout": True,
        "upstream_dispatched": True,
    }
    transactions.add("worker", record)
    result = bind.handler(
        {
            "probe_id": issued["probe_id"],
            "request_call_id": "timeout",
            "location": "query",
            "parameter": "q",
        },
        ToolContext("worker", "bind", frozenset({"seed"})),
    )
    assert not result.is_error, result.content
    assert json.loads(result.content)["delivery_state"] == "delivery_unknown"
    assert (
        fire_store.get_probe(issued["probe_id"])["source"]["delivery_state"] == "delivery_unknown"
    )


def test_unattested_timeout_and_incomplete_post_body_cannot_bind(tmp_path) -> None:
    transactions, fire_store, _, candidate, issue, bind, _ = _setup(tmp_path)
    issued = _issue(issue, candidate["candidate_id"])
    payload = quote(issued["payload"], safe="")
    record = _record("timeout", f"https://bank.test/search?q={payload}")
    record["response"] = None
    record["execution"] = {"error": "ConnectTimeout", "timeout": True}
    transactions.add("worker", record)
    result = bind.handler(
        {
            "probe_id": issued["probe_id"],
            "request_call_id": "timeout",
            "location": "query",
            "parameter": "q",
        },
        ToolContext("worker", "bind", frozenset({"seed"})),
    )
    assert result.is_error and "XSS_FIRE_REQUEST_MISMATCH" in result.content

    incomplete = _record("incomplete", f"https://bank.test/search?q={payload}", method="POST")
    incomplete["request"]["body"] = {
        "state": "captured",
        "text": "other=unknown",
        "truncated": True,
    }
    assert _captured_input(incomplete, issued["probe_id"], "query", "q", issued["payload"]) is None
    transactions.add("worker", incomplete)
    result = bind.handler(
        {
            "probe_id": issued["probe_id"],
            "request_call_id": "incomplete",
            "location": "query",
            "parameter": "q",
        },
        ToolContext("worker", "bind", frozenset({"incomplete"})),
    )
    assert result.is_error
    assert fire_store.get_probe(issued["probe_id"])["source"] is None


def test_issue_needs_configured_collector_and_never_sends_http(tmp_path) -> None:
    transactions, _, _, candidate, _, _, _ = _setup(tmp_path)
    issue, bind, poll = xss_managed_fire_tools(transactions, None)
    result = issue.handler(
        {"candidate_id": candidate["candidate_id"], "response_call_ids": ["seed"]},
        ToolContext("worker", "issue", frozenset({"seed"})),
    )
    assert result.is_error and "XSS_FIRE_NOT_CONFIGURED" in result.content
    assert bind.name == "xss_fire_bind" and poll.name == "xss_fire_poll"
    assert transactions.ids("worker") == ["seed"]
