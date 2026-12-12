"""BUG-20: report_finding / report_review citation ergonomics (run 660f5810).

In the Qwen run bank-full-checklist-spark-vllm-qwen4-intent-lineage-660f5810, 46 of 163
report_finding/report_review calls were rejected. None was a schema error: every rejection
was an evidence citation the model copied from http_request's printed summary
("HTTP/1.1 403  (24 ms)", "content-length: 0", "[body: 0 bytes]"), a field alias
(/response/body), a read call the host rebound to a transaction it then refused
(`<call>.identity`), or an unusable call ID whose error gave no way forward.

The contract protected here (owner: tools/builtin/common/findings.py):
- a display-format quote is recorded only in the canonical form the stored record proves,
  and that form is admitted by verdict_tiers exactly like a hand-written canonical citation;
- any part of such a quote that the stored record does not prove still rejects the call, and
  nothing is recorded;
- each rejection names every bad evidence item and how to cite it instead.
"""

from __future__ import annotations

from typing import Any

import pytest

from base_harness.tools.builtin.common.findings import report_finding_tool, report_review_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import AssurancePolicy, EvidenceRef, Finding, ToolContext, Verdict
from base_harness.verdict_tiers import assess_finding

RUN = "run"
ORIGIN = "https://bank.example"
GENERAL = AssurancePolicy(reserved_families=())


def _record(call_id: str, *, status: int, reason: str, body: str, headers: list[dict],
            duration_ms: int, url: str) -> dict[str, Any]:
    return {
        "transaction_id": call_id,
        "run_id": RUN,
        "request": {"method": "GET", "url": url, "headers": []},
        "response": {
            "status": status,
            "reason": reason,
            "http_version": "HTTP/1.1",
            "headers": headers,
            "body": {"state": "captured", "text": body, "bytes": len(body.encode()),
                     "truncated": False},
        },
        "timing": {"duration_ms": duration_ms},
        "execution": {"error": None, "timeout": False},
    }


# Shapes of call_xMM3qvbm... (GET /api/inquiries/related: 403, empty body, no reason phrase)
# and call_z5ASJ49l... (GET /api/catalog/search?query=a: 200 JSON) of run 660f5810.
FORBIDDEN = _record(
    "http403", status=403, reason="", body="", duration_ms=24,
    url=f"{ORIGIN}/api/inquiries/related",
    headers=[
        {"name": "date", "value": "Fri, 11 Dec 2026 20:09:38 GMT"},
        {"name": "content-length", "value": "0"},
        {"name": "x-content-type-options", "value": "nosniff"},
        {"name": "x-frame-options", "value": "DENY"},
    ],
)
SEARCH = _record(
    "http200", status=200, reason="OK", duration_ms=23,
    url=f"{ORIGIN}/api/catalog/search?query=a",
    body='{"size":10,"totalElements":50,"page":0,"items":[]}',
    headers=[
        {"name": "content-type", "value": "application/json"},
        {"name": "cache-control", "value": "no-store"},
    ],
)


def _store() -> TransactionStore:
    store = TransactionStore()
    store.add(RUN, FORBIDDEN)
    store.add(RUN, SEARCH)
    return store


def _context(*extra: str) -> ToolContext:
    return ToolContext(RUN, "report", frozenset({"http403", "http200", *extra}))


def _args(*evidence: dict[str, Any], verdict: str = "FAIL") -> dict[str, Any]:
    return {
        "check": "access-control-baseline",
        "verdict": verdict,
        "title": "anonymous request is refused",
        "target": f"{ORIGIN}/api/inquiries/related",
        "rationale": "observed",
        "evidence": list(evidence),
    }


def _report(*evidence: dict[str, Any], store: TransactionStore | None = None,
            context: ToolContext | None = None, verdict: str = "FAIL"):
    tool = report_finding_tool(store if store is not None else _store())
    return tool.handler(_args(*evidence, verdict=verdict), context or _context())


def _cite(call_id: str, field: str, quote: str = "") -> dict[str, Any]:
    item = {"call_id": call_id, "field": field}
    if quote:
        item["quote"] = quote
    return item


def _admission(evidence: tuple[EvidenceRef, ...], store: TransactionStore) -> tuple[str, str]:
    finding = Finding(
        check="access-control-baseline", verdict=Verdict.FAIL, title="t",
        target=f"{ORIGIN}/api/inquiries/related", rationale="r", evidence=evidence,
        reason_code="ACCESS_DENIED",
    )
    assessment = assess_finding(
        finding, policy=GENERAL, producer_tool="report_finding", producer_call_id="report",
        worker_run_id=RUN, finding_index=0,
        successful_calls={"http403": "http_request", "http200": "http_request"},
        evidence_lookup=lambda call_id: store.get(RUN, call_id),
    )
    return assessment.assurance_tier, assessment.reason_code


# --------------------------------------------------------------------------- status line


@pytest.mark.parametrize(
    "call_id, quote, code",
    [
        ("http403", "HTTP/1.1 403", "403"),            # auth-route-batch7-r20
        ("http403", "HTTP/1.1 403  (24 ms)", "403"),   # catalog-item-strings-r24
        ("http200", "HTTP/1.1 200 OK (23 ms)", "200"),
        ("http200", "200 OK", "200"),
    ],
)
def test_printed_status_line_is_recorded_as_the_status_code(
    call_id: str, quote: str, code: str
) -> None:
    store = _store()
    output = _report(_cite(call_id, "/response/status", quote), store=store)
    assert not output.is_error, output.content
    (ref,) = output.findings[0].evidence
    assert (ref.call_id, ref.field, ref.quote) == (call_id, "/response/status", code)
    assert "canonical form" in output.content and f"quote '{code}'" in output.content
    # Admitted exactly like the citation a model could have written by hand.
    canonical = (EvidenceRef(call_id, field="/response/status", quote=code),)
    assert _admission((ref,), store) == _admission(canonical, store)


def test_a_bare_code_is_still_recorded_unchanged() -> None:
    output = _report(_cite("http403", "/response/status", "403 "))
    assert not output.is_error
    assert output.findings[0].evidence[0].quote == "403 "
    assert "canonical form" not in output.content


@pytest.mark.parametrize(
    "quote",
    [
        "HTTP/1.1 200",             # another code
        "HTTP/2 403",               # another version
        "HTTP/1.1 403 (99 ms)",     # another duration
        "HTTP/1.1 403 Forbidden",   # a reason phrase the response did not send
        "403 or 401",
    ],
)
def test_a_status_line_the_record_does_not_prove_is_rejected(quote: str) -> None:
    output = _report(_cite("http403", "/response/status", quote))
    assert output.is_error and not output.findings
    assert "quote not found in /response/status of call http403" in output.content
    assert "status code 403" in output.content and "quote exactly '403'" in output.content


def test_status_line_cited_under_headers_moves_to_status() -> None:
    # catalog-domains-r29 cited "HTTP/1.1 403" under /response/headers three times.
    output = _report(_cite("http403", "/response/headers", "HTTP/1.1 403"))
    assert not output.is_error, output.content
    ref = output.findings[0].evidence[0]
    assert (ref.field, ref.quote) == ("/response/status", "403")


def test_a_bare_number_under_headers_is_not_taken_for_a_status_line() -> None:
    output = _report(_cite("http403", "/response/headers", "403"))
    assert output.is_error and not output.findings
    assert "/response/headers/<n>/value" in output.content


# --------------------------------------------------------------------------- headers


@pytest.mark.parametrize(
    "call_id, quote, pointer, value",
    [
        ("http403", "content-length: 0", "/response/headers/1/value", "0"),
        ("http403", "X-Frame-Options: DENY", "/response/headers/3/value", "DENY"),
        ("http200", "content-type: application/json", "/response/headers/0/value",
         "application/json"),
        ("http200", "cache-control:no-store", "/response/headers/1/value", "no-store"),
    ],
)
def test_printed_header_line_is_recorded_as_that_header_value(
    call_id: str, quote: str, pointer: str, value: str
) -> None:
    store = _store()
    output = _report(_cite(call_id, "/response/headers", quote), store=store)
    assert not output.is_error, output.content
    (ref,) = output.findings[0].evidence
    assert (ref.call_id, ref.field, ref.quote) == (call_id, pointer, value)
    canonical = (EvidenceRef(call_id, field=pointer, quote=value),)
    assert _admission((ref,), store) == _admission(canonical, store)


@pytest.mark.parametrize(
    "quote",
    [
        "x-frame-options: SAMEORIGIN",           # another value
        "strict-transport-security: max-age=1",  # a header the response did not send
        "content-length 0",                      # not a header line
    ],
)
def test_a_header_line_the_record_does_not_prove_is_rejected(quote: str) -> None:
    output = _report(_cite("http403", "/response/headers", quote))
    assert output.is_error and not output.findings
    assert "quote not found in /response/headers of call http403" in output.content
    assert "/response/headers/<n>/value" in output.content


# Shape of a 200 response whose content-length is 1024: a printed "content-length: 0" must
# not be taken for it just because "0" occurs inside "1024".
SIZED = _record(
    "http1024", status=200, reason="OK", duration_ms=31,
    url=f"{ORIGIN}/api/catalog/export",
    body="x" * 1024,
    headers=[{"name": "content-length", "value": "1024"}],
)


@pytest.mark.parametrize(
    "call_id, quote",
    [
        ("http200", "cache-control: store"),    # "store" is only a substring of "no-store"
        ("http200", "cache-control: no-"),      # a prefix is not the printed value either
        ("http1024", "content-length: 0"),      # "0" is only a substring of "1024"
        ("http1024", "content-length: 102"),
    ],
)
def test_a_header_line_whose_value_is_only_part_of_the_stored_value_is_rejected(
    call_id: str, quote: str
) -> None:
    # The printed line shows the whole stored value (only credentials are masked, never
    # shortened), so a line whose value is part of it was not printed and proves nothing.
    store = _store()
    store.add(RUN, SIZED)
    output = _report(_cite(call_id, "/response/headers", quote), store=store,
                     context=_context("http1024"))
    assert output.is_error and not output.findings
    assert f"quote not found in /response/headers of call {call_id}" in output.content
    assert "/response/headers/<n>/value" in output.content


def test_the_header_list_without_a_quote_still_cites_the_whole_list() -> None:
    output = _report(_cite("http403", "/response/headers"), verdict="REVIEW")
    assert not output.is_error
    ref = output.findings[0].evidence[0]
    assert (ref.field, ref.quote) == ("/response/headers", "")


# --------------------------------------------------------------------------- body


def test_response_body_alias_is_recorded_as_body_text() -> None:
    # sqli-catalog-query-r21 quoted under /response/body twice through report_review.
    store = _store()
    output = report_review_tool(store).handler(
        {**_args(_cite("http200", "/response/body", '"totalElements":50')),
         "reason_code": "VERIFIER_NOT_RUN", "missing_evidence": ["sqli_verify"]},
        _context(),
    )
    assert not output.is_error, output.content
    ref = output.findings[0].evidence[0]
    assert (ref.field, ref.quote) == ("/response/body/text", '"totalElements":50')
    assert output.findings[0].verdict is Verdict.REVIEW


def test_response_body_alias_still_needs_a_real_quote() -> None:
    output = _report(_cite("http200", "/response/body", '"totalElements":51'))
    assert output.is_error and not output.findings
    assert "quote not found in /response/body of call http200" in output.content


def test_display_note_of_an_empty_body_is_rejected_with_the_way_to_cite_it() -> None:
    # auth-route-batch7-r20 and public-route-batch9-r28 quoted "[body: 0 bytes]".
    output = _report(_cite("http403", "/response/body/text", "[body: 0 bytes]"))
    assert output.is_error and not output.findings
    assert "display note" in output.content and "stored body is empty" in output.content
    assert "/response/status without a quote" in output.content


# --------------------------------------------------------------------------- whole call


def test_every_rejected_item_is_named_in_one_message() -> None:
    output = _report(
        _cite("http403", "/response/status", "HTTP/1.1 401"),
        _cite("http403", "/response/body/text", "[body: 0 bytes]"),
        _cite("http200", "/response/body/text", "not in the body"),
        _cite("http200", "/response/status", "HTTP/1.1 200"),  # fine once normalized
    )
    assert output.is_error and not output.findings
    assert output.content.startswith("3 evidence items were rejected")
    for marker in ("(1) quote not found in /response/status of call http403",
                   "(2) quote not found in /response/body/text of call http403",
                   "(3) quote not found in /response/body/text of call http200"):
        assert marker in output.content
    assert "(4)" not in output.content


def test_the_660f5810_auth_route_citation_is_recorded_after_one_call() -> None:
    # The exact evidence auth-route-batch7-r20 sent, minus the display-note quote it had to
    # drop anyway: status line plus header line, both proven by the stored record.
    output = _report(
        _cite("http403", "/response/status", "403 "),
        _cite("http403", "/response/headers", "content-length: 0"),
    )
    assert not output.is_error, output.content
    assert [(r.field, r.quote) for r in output.findings[0].evidence] == [
        ("/response/status", "403 "), ("/response/headers/1/value", "0"),
    ]


# --------------------------------------------------------------------------- call IDs


def test_unknown_call_names_what_is_not_evidence_and_what_is_citable() -> None:
    # bola-inquiry-final-r26 cited an http_request call blocked by PERMISSION_BUDGET_EXHAUSTED.
    output = _report({"call_id": "blocked1"}, verdict="REVIEW")
    assert output.is_error and not output.findings
    assert output.content.startswith("unknown evidence call_id: blocked1;")
    assert "missing_evidence or limitations" in output.content
    assert output.content.endswith("Citable call_ids: http200, http403")


def test_unknown_call_with_nothing_citable_says_so() -> None:
    context = ToolContext(RUN, "report", frozenset())
    output = _report({"call_id": "login1"}, context=context, verdict="REVIEW")
    assert output.is_error and "no citable call yet" in output.content


def _identity_store() -> TransactionStore:
    store = _store()
    identity = _record(
        "login1.identity", status=200, reason="OK", duration_ms=5,
        url=f"{ORIGIN}/api/users/me", body='{"id":"492028e4"}', headers=[],
    )
    store.add(RUN, identity)
    store.note_read_call(RUN, "extract1", "login1.identity")
    return store


def test_a_read_of_an_uncitable_host_capture_keeps_the_read_call() -> None:
    # login-test3-r15: browser_login (login1) stored login1.identity; the worker read it with
    # http_extract (extract1) and cited extract1. The host rebound extract1 to
    # login1.identity and then refused that ID, four calls in a row.
    store = _identity_store()
    context = _context("login1", "extract1")
    output = _report({"call_id": "extract1", "note": "identity /id"}, store=store,
                     context=context, verdict="REVIEW")
    assert not output.is_error, output.content
    (ref,) = output.findings[0].evidence
    assert (ref.call_id, ref.note) == ("extract1", "identity /id")
    assert "->" not in output.content
    # It cannot carry a quote: extract1 captured nothing and login1.identity is not citable.
    quoted = _report({"call_id": "extract1", "quote": "492028e4"}, store=store,
                     context=context, verdict="REVIEW")
    assert quoted.is_error and not quoted.findings
    assert "call extract1 has no stored HTTP transaction" in quoted.content


def test_citing_the_host_capture_directly_is_rejected_with_its_reason() -> None:
    store = _identity_store()
    output = _report({"call_id": "login1.identity"}, store=store,
                     context=_context("login1", "extract1"), verdict="REVIEW")
    assert output.is_error and not output.findings
    assert output.content.startswith("unknown evidence call_id: login1.identity;")
    assert "stored beside another call" in output.content


def test_a_read_of_an_own_capture_is_still_rebound() -> None:
    store = _store()
    store.note_read_call(RUN, "extract2", "http200")
    output = _report({"call_id": "extract2", "quote": '"totalElements":50'}, store=store,
                     context=_context("extract2"))
    assert not output.is_error, output.content
    ref = output.findings[0].evidence[0]
    assert (ref.call_id, ref.quote) == ("http200", '"totalElements":50')
    assert "extract2 -> http200" in output.content


# --------------------------------------------------------------------------- other gates


def test_confirmed_impact_on_review_says_where_the_impact_goes() -> None:
    arguments = {**_args({"call_id": "http403"}, verdict="REVIEW"), "confirmed_impact": "x"}
    output = report_finding_tool(_store()).handler(arguments, _context())
    assert output.is_error and not output.findings
    assert output.content.startswith("Confirmed impact requires a FAIL finding with evidence")
    assert "potential_impact" in output.content


def test_verifier_only_gates_are_unchanged() -> None:
    tool = report_finding_tool(_store(), require_xss_verifier=True)
    output = tool.handler({**_args({"call_id": "http200"}), "check": "xss"}, _context())
    assert output.is_error and not output.findings
    assert "deterministic XSS verifier" in output.content
