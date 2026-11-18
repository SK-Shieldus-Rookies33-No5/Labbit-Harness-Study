"""저장된 HTML/JS만 분석하고 출력에는 후보 이름·원본 ID만 남긴다."""

import json

import pytest

from base_harness.tools.builtin.xss.js_discovery import xss_js_discover_inputs_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext

BASE = "http://localhost:8080/app/page?session=SECRET"


def _record(
    call_id: str,
    *,
    url: str = BASE,
    media: str = "text/html",
    body: str = "",
    truncated: bool = False,
    status: int = 200,
) -> dict:
    return {
        "transaction_id": call_id,
        "request": {"method": "GET", "url": url},
        "response": {
            "status": status,
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "truncated": truncated, "text": body},
        },
        "execution": {"error": None, "timeout": False},
    }


def _run(*records: dict, run_id: str = "run", evidence_ids: frozenset[str] | None = None):
    store = TransactionStore()
    for record in records:
        store.add("run", record)
    ids = [record["transaction_id"] for record in records]
    output = xss_js_discover_inputs_tool(store).handler(
        {"response_call_ids": ids},
        ToolContext(
            run_id,
            "discover",
            evidence_ids if evidence_ids is not None else frozenset(ids),
        ),
    )
    return output, json.loads(output.content) if not output.is_error else {}


def test_html_inline_sources_and_same_origin_script_refs() -> None:
    html = """
    <script src="/static/app.js?cache=VERSION"></script>
    <script src="https://outside.invalid/evil.js?secret=LEAK"></script>
    <script type="application/ld+json">{"url":"/fake?x=1"}</script>
    <script>
      const params = new URLSearchParams(window.location.search);
      const q = params.get('q');
      fetch('/api/search?term=' + q);
      // fetch('/comment?commented=1');
      fetch('https://outside.invalid/api?external=1');
    </script>
    """
    output, result = _run(_record("page", body=html))
    assert not output.is_error
    assert output.findings == ()
    assert result["analysis_status"] == "completed"
    assert result["candidate_count"] == 2
    assert {(x["url"], x["parameter"]) for x in result["candidates"]} == {
        ("http://localhost:8080/app/page", "q"),
        ("http://localhost:8080/api/search", "term"),
    }
    assert result["script_references"] == [
        {"url": "http://localhost:8080/static/app.js", "evidence_call_ids": ["page"]}
    ]
    assert result["xss_verdict"] == "REVIEW"
    assert "SECRET" not in output.content
    assert "VERSION" not in output.content
    assert "outside.invalid" not in output.content


def test_captured_js_response_extracts_query_without_claiming_method_or_page() -> None:
    script = """
    fetch('/api/items?item=42&csrfToken=SECRET');
    xhr.open('POST', '/api/update?mode=one');
    new URLSearchParams(location.search).get('sort');
    """
    output, result = _run(
        _record(
            "js",
            url="http://localhost:8080/static/app.js",
            media="application/javascript",
            body=script,
        )
    )
    assert not output.is_error
    assert result["candidate_count"] == 2
    assert {(x["method"], x["parameter"]) for x in result["candidates"]} == {
        ("UNKNOWN", "item"),
        ("POST", "mode"),
    }
    assert all(x["requires_approval"] for x in result["candidates"])
    assert result["skipped_sensitive_inputs"] == 1
    assert "SECRET" not in output.content


def test_external_script_location_source_is_bound_to_observed_page() -> None:
    page = _record(
        "page",
        url="http://localhost:8080/app/home",
        body='<script src="/static/app.js?v=1"></script>',
    )
    script = _record(
        "js",
        url="http://localhost:8080/static/app.js?v=1",
        media="text/javascript",
        body="const params = new URLSearchParams(location.search); params.get('q');",
    )
    output, result = _run(script, page)
    assert not output.is_error
    assert result["candidate_count"] == 1
    candidate = result["candidates"][0]
    assert candidate["url"] == "http://localhost:8080/app/home"
    assert candidate["parameter"] == "q"
    assert candidate["evidence_call_ids"] == ["js", "page"]


def test_relative_fetch_requires_page_context() -> None:
    script = _record(
        "js",
        url="http://localhost:8080/static/app.js",
        media="text/javascript",
        body="fetch('api?relative=1');",
    )
    _, unbound = _run(script)
    assert unbound["candidate_count"] == 0
    page = _record(
        "page",
        url="http://localhost:8080/app/home",
        body='<script src="/static/app.js"></script>',
    )
    _, bound = _run(script, page)
    assert bound["candidate_count"] == 1
    assert bound["candidates"][0]["url"] == "http://localhost:8080/app/api"


def test_incomplete_body_returns_partial_with_no_candidate() -> None:
    output, result = _run(
        _record("page", body="<script>fetch('/api?q=1')</script>", truncated=True)
    )
    assert not output.is_error
    assert result["analysis_status"] == "partial"
    assert result["candidate_count"] == 0
    assert result["issues"] == ["page: response body unavailable or incomplete"]


def test_candidate_near_end_of_large_captured_bundle_is_not_lost() -> None:
    bundle = "/* padding */\n" + (" " * 260_000) + "fetch('/api/search?late=1');"
    _, result = _run(
        _record(
            "bundle",
            url="http://localhost:8080/static/app.js",
            media="application/javascript",
            body=bundle,
        )
    )
    assert result["analysis_status"] == "completed"
    assert result["candidate_count"] == 1
    assert result["candidates"][0]["parameter"] == "late"


@pytest.mark.parametrize(
    ("run_id", "evidence_ids"),
    [("other", frozenset({"page"})), ("run", frozenset())],
)
def test_only_same_run_successful_http_evidence(run_id, evidence_ids) -> None:
    output, _ = _run(_record("page"), run_id=run_id, evidence_ids=evidence_ids)
    assert output.is_error


@pytest.mark.parametrize(("query", "method"), [("?build=two", "GET"), ("?build=one", "POST")])
def test_script_requires_exact_capture_to_claim_page(query, method):
    page = _record("p", body='<script src="/app.js?build=one"></script>')
    js = _record(
        "js",
        url="http://localhost:8080/app.js" + query,
        media="text/javascript",
        body="new URLSearchParams(location.search).get('view')",
    )
    js["request"]["method"] = method
    output, data = _run(page, js)
    assert data["candidate_count"] == 0
    assert data["script_references"][0]["evidence_call_ids"] == ["p"]
    assert "build=" not in output.content


def test_private_names_and_echoed_secrets_are_omitted_from_all_url_outputs():
    output, data = _run(
        _record(
            "page",
            body="""
        <script src="/%53ECRET/script.js"></script>
        <script>fetch('/check?jwt=1&privateKey=2&view=3'); fetch('/SECRET/list?item=1')</script>
    """,
        )
    )
    assert [item["parameter"] for item in data["candidates"]] == ["view"]
    assert data["script_references"] == []
    for text in ("jwt", "privateKey", "SECRET", "%53ECRET"):
        assert text not in output.content


def test_changed_document_base_suppresses_unverified_script_sources():
    _, data = _run(
        _record(
            "page",
            body="""
        <script src="app.js"></script><base href="https://outside.invalid/">
        <script>fetch('/check?view=1')</script>
    """,
        )
    )
    assert data["analysis_status"] == "partial"
    assert data["script_references"] == data["candidates"] == []


def test_empty_src_duplicate_attributes_and_unsafe_origins():
    _, data = _run(
        _record(
            "page",
            body="""
        <script src="">fetch('/wrong?q=1')</script>
        <script src="//outside.invalid/s.js" src="/wrong.js"></script>
        <script src="http://:private@localhost:8080/wrong.js"></script>
        <script src="http://localhost:0/wrong.js"></script>
    """,
        )
    )
    assert data["script_references"] == data["candidates"] == []


def test_reference_limit_is_reported_even_for_a_single_document():
    _, data = _run(
        _record("page", body="".join(f'<script src="/s{i}.js"></script>' for i in range(33)))
    )
    assert len(data["script_references"]) == 32 and data["script_references_capped"]
    assert data["analysis_status"] == "partial"


def test_candidate_count_is_before_slicing_and_query_values_are_private():
    query = "&".join(f"field{i}=private-value" for i in range(51))
    output, data = _run(_record("page", body=f"<script>fetch('/list?{query}')</script>"))
    assert data["candidate_count"] == 51 and data["candidate_list_capped"]
    assert len(data["candidates"]) == 50
    assert "private-value" not in output.content
    assert data["xss_verdict"] == "REVIEW" and not output.findings
