"""Complete observed links remain candidates, not confirmed downloads."""

import json

from base_harness.tools.builtin.file_download.discovery import file_download_discover_urls_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext


def _add(store, cid, body, media="application/json", url="https://site.test/posts/1"):
    store.add("run", {
        "run_id": "run", "transaction_id": cid,
        "request": {"method": "GET", "url": url},
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    })


def test_complete_html_and_json_links_preserve_query_without_confirming():
    store = TransactionStore()
    _add(
        store, "html", '<a href="/files/get?file=report.pdf&amp;v=2" download>save</a>',
        "text/html",
    )
    _add(store, "json", json.dumps({
        "attachments": [{"fileName": "other.pdf", "downloadUrl": "/files/get?file=other.pdf"}],
    }))
    result = file_download_discover_urls_tool(store).handler(
        {"transaction_ids": ["html", "json"], "origin": "https://site.test"},
        ToolContext("run", "discover", frozenset({"html", "json"})),
    )
    data = json.loads(result.content)
    assert [item["url"] for item in data["candidates"]] == [
        "https://site.test/files/get?file=report.pdf&v=2",
        "https://site.test/files/get?file=other.pdf",
    ]
    assert data["candidates"][0]["download_attribute"] is True
    assert all(item["confirmed_download"] is False for item in data["candidates"])


def test_excludes_foreign_private_and_inferred_urls():
    store = TransactionStore()
    _add(store, "json", json.dumps({
        "attachments": [{"fileName": "report.pdf", "id": "123"}],
        "href": "https://foreign.test/files/123",
        "downloadUrl": "/files/get?token=secret-value",
        "link": "/files/get?file=report.pdf",
    }))
    tool = file_download_discover_urls_tool(store)
    args = {"transaction_ids": ["json"], "origin": "https://site.test"}
    result = tool.handler(args, ToolContext("run", "discover", frozenset({"json"})))
    assert [item["url"] for item in json.loads(result.content)["candidates"]] == [
        "https://site.test/files/get?file=report.pdf"
    ]
    assert tool.handler(args, ToolContext("other", "discover", frozenset({"json"}))).is_error
