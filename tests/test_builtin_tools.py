"""기본 도구를 네트워크 없이 검증한다."""

import json
from pathlib import Path
from typing import Any

import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import ToolRegistry
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin import default_tools, read_file_tool, report_finding_tool
from base_harness.tools.builtin.file_download.case import TraversalCase
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, Verdict

CONTEXT = ToolContext("run", "call", frozenset({"http1"}), timeout_s=1.5)


def test_default_tools_register() -> None:
    registry = ToolRegistry()
    registry.register_all(default_tools(TransactionStore(), ToolLimits()))
    assert registry.names() == [
        "http_request",
        "http_send",
        "http_extract",
        "http_compare",
        "xss_send_marker_post",
        "xss_send_planned_post",
        "read_file",
        "discover_endpoints",
        "cve_applicability",
        "file_download_discover_urls",
        "file_download_find_candidates",
        "file_download_plan",
        "file_download_verify",
        "api_inventory",
        "api_verify_public_access",
        "api_verify_field_rule",
        "api_verify_rate_limit",
        "api_verify_response_fields",
        "api_verify_lifecycle",
        "bola_find_candidates",
        "bola_scan_plan",
        "xss_reflection_context",
        "xss_discover_inputs",
        "xss_js_discover_inputs",
        "xss_surface_map",
        "xss_probe_plan",
        "xss_probe_feedback",
        "xss_verify_stored",
        "xss_verify_stored_generic",
        "xss_verify_reflected",
        "xss_verify_dom",
        "record_discovery",
        "report_finding",
        "sqli_plan",
        "sqli_verify",
        "blind_sqli_plan",
        "blind_sqli_verify",
        "sqli_review_captures",
    ]


def test_registered_e2e_tool_uses_scoped_browser_policy() -> None:
    registry = ToolRegistry()
    registry.register_all(
        default_tools(
            TransactionStore(),
            ToolLimits(),
            browser_login_policy=PolicyConfig(allowed_hosts=("bank.test",)),
        )
    )
    tool = registry.get("prepare_e2e_body")
    assert tool is not None
    assert tool.url_params == ("page_url", "request_url")
    assert tool.mutating is False


def test_default_tools_with_auth_register_complete_bola_suite() -> None:
    registry = ToolRegistry()
    registry.register_all(
        default_tools(TransactionStore(), ToolLimits(), auth_store=AuthContextStore())
    )
    assert {name for name in registry.names() if name.startswith("bola_")} == {
        "bola_find_candidates",
        "bola_scan_plan",
        "bola_plan",
        "bola_replay_plan",
        "bola_register_inventory",
        "bola_verify_case",
    }


def test_default_tools_with_download_evidence_register_download_suite() -> None:
    url = "https://example.test/download?file=normal.txt"
    case = TraversalCase(
        case_id="download-1",
        baseline_url=url,
        parameter="file",
        probe_values=("outside.txt",),
        normal_marker="normal-file-marker-12345",
        outside_marker="outside-file-marker-12345",
    )
    registry = ToolRegistry()
    registry.register_all(
        default_tools(
            TransactionStore(),
            ToolLimits(),
            file_download_case=case,
        )
    )
    assert {
        "file_download_find_candidates",
        "file_download_plan",
        "file_download_verify",
    } <= set(registry.names())


def test_blind_sqli_plan_url_is_checked_by_policy_guard() -> None:
    registry = ToolRegistry()
    registry.register_all(default_tools(TransactionStore(), ToolLimits()))
    plan = registry.get("blind_sqli_plan")
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("localhost",)))

    assert plan.url_params == ("url",)
    assert guard.check(plan, {"url": "http://localhost/search"}).allowed
    denied = guard.check(plan, {"url": "https://outside.test/search"})
    assert (denied.allowed, denied.rule) == (False, "url_scope")


def test_read_file(tmp_path: Path) -> None:
    path = tmp_path / "text"
    path.write_bytes(b"hello\xff")
    read = read_file_tool().handler
    assert json.loads(read({"path": str(path)}, CONTEXT)) == {
        "text": "hello\ufffd", "truncated": False, "next_offset": None,
    }
    args = {"path": str(path), "max_bytes": 3}
    assert json.loads(read(args, CONTEXT)) == {"text": "hel", "truncated": True, "next_offset": 3}
    assert json.loads(read({**args, "offset": 3}, CONTEXT)) == {
        "text": "lo\ufffd", "truncated": False, "next_offset": None,
    }


def test_read_file_pages_fit_output_and_preserve_utf8(tmp_path: Path) -> None:
    text = '가🙂\x00"' * 5
    path = tmp_path / "unicode"
    path.write_text(text, encoding="utf-8")
    read = read_file_tool(max_output_chars=102).handler
    parts = []
    for offset in range(path.stat().st_size):
        raw = read({"path": str(path), "offset": offset}, CONTEXT)
        assert len(raw) <= 102
        page = json.loads(raw)
        parts.append(page["text"])
        more = offset + 1 < path.stat().st_size
        assert page["truncated"] is more
        assert page["next_offset"] == (offset + 1 if more else None)
    assert "".join(parts) == text


@pytest.mark.parametrize("directory", [False, True])
def test_read_file_error(tmp_path: Path, directory: bool) -> None:
    path = tmp_path if directory else tmp_path / "missing"
    output = read_file_tool().handler({"path": str(path)}, CONTEXT)
    assert isinstance(output, ToolOutput)
    assert output.is_error


def finding_args(verdict: str = "FAIL") -> dict[str, Any]:
    return {
        "check": "headers",
        "verdict": verdict,
        "title": "Missing header",
        "target": "http://localhost",
        "rationale": "not present",
    }


def test_report_finding_ok() -> None:
    arguments = finding_args()
    arguments.update(evidence=[{"call_id": "http1", "note": "response"}], remediation="add header")
    output = report_finding_tool().handler(arguments, CONTEXT)
    assert isinstance(output, ToolOutput)
    assert not output.is_error
    assert len(output.findings) == 1
    finding = output.findings[0]
    assert finding.verdict is Verdict.FAIL
    assert finding.evidence[0].call_id == "http1"
    assert finding.evidence[0].note == "response"
    assert finding.remediation == "add header"
    assert "finding recorded" in output.content


def test_report_unknown_evidence() -> None:
    arguments = finding_args()
    arguments["evidence"] = [{"call_id": "unknown"}]
    output = report_finding_tool().handler(arguments, CONTEXT)
    assert isinstance(output, ToolOutput)
    assert output.is_error
    assert "unknown" in output.content
    assert not output.findings


@pytest.mark.parametrize("verdict", ["FAIL", "PASS"])
def test_report_requires_evidence(verdict: str) -> None:
    output = report_finding_tool().handler(finding_args(verdict), CONTEXT)
    assert isinstance(output, ToolOutput)
    assert output.is_error
    assert "REVIEW" in output.content


def test_report_review_without_evidence() -> None:
    output = report_finding_tool().handler(finding_args("REVIEW"), CONTEXT)
    assert isinstance(output, ToolOutput)
    assert not output.is_error
    assert output.findings[0].evidence == ()
    assert "no HTTP evidence was cited" in output.content


def test_report_distinguishes_tool_activity_from_captured_http() -> None:
    args = {**finding_args("REVIEW"), "evidence": [{"call_id": "http1"}]}
    unbound = report_finding_tool(TransactionStore()).handler(args, CONTEXT)
    assert not unbound.is_error and unbound.findings[0].evidence[0].call_id == "http1"
    assert "No worker-owned HTTP transaction for http1" in unbound.content
    bound = report_finding_tool(stored()).handler(args, CONTEXT)
    assert not bound.is_error and bound.findings == unbound.findings
    assert "No worker-owned HTTP transaction" not in bound.content


@pytest.mark.parametrize("verdict", ["FAIL", "PASS"])
def test_default_report_finding_defers_definitive_sqli_to_program_verifiers(
    verdict: str,
) -> None:
    arguments = {
        **finding_args(verdict),
        "check": "SQL injection",
        "evidence": [{"call_id": "http1"}],
    }
    output = report_finding_tool(require_sqli_verifier=True).handler(arguments, CONTEXT)

    assert output.is_error
    assert "program-level verifier" in output.content
    assert "sqli_verify" in output.content
    assert "blind_sqli_verify" in output.content
    assert not output.findings


# --------------------------------------------------------------------------- 인용 검증


def stored(body: str = '{"error":"near \\"FROM\\": syntax error"}') -> TransactionStore:
    store = TransactionStore()
    store.add(
        "run",
        {
            "transaction_id": "http1",
            "request": {"method": "GET", "url": "http://localhost/d?id=x'"},
            "response": {"status": 500, "headers": [], "body": {"text": body}},
        },
    )
    return store


def quoted(quote: str, field: str | None = None) -> dict[str, Any]:
    item = {"call_id": "http1", "quote": quote}
    if field is not None:
        item["field"] = field
    return {**finding_args(), "evidence": [item]}


def _extract_call(store: TransactionStore, call_id: str, transaction_id: str) -> ToolOutput:
    registry = ToolRegistry()
    registry.register_all(default_tools(store, ToolLimits()))
    context = ToolContext("run", call_id, frozenset({"http1"}), timeout_s=1.5)
    output = registry.get("http_extract").handler(
        {"transaction_id": transaction_id, "part": "search", "pattern": "syntax"}, context
    )
    assert isinstance(output, ToolOutput)
    return output


def test_citation_of_an_extract_call_binds_to_the_transaction_it_read() -> None:
    # Run 7bf1258c (cookie_attributes_transferGrade): the worker cited its http_extract call,
    # the snapshot carried no transaction ID, and the Judge dropped it as missing_anchor.
    store = stored()
    assert not _extract_call(store, "extract1", "http1").is_error
    context = ToolContext("run", "call", frozenset({"http1", "extract1"}), timeout_s=1.5)
    cited = [{"call_id": "extract1", "quote": "syntax error", "note": "read via extract"}]
    output = report_finding_tool(store).handler({**finding_args(), "evidence": cited}, context)
    assert not output.is_error
    (ref,) = output.findings[0].evidence
    assert (ref.call_id, ref.quote, ref.note) == ("http1", "syntax error", "read via extract")
    assert "extract1 -> http1" in output.content
    assert "No worker-owned HTTP transaction" not in output.content
    # The quote is checked against the transaction the call read, not taken on trust.
    wrong = [{"call_id": "extract1", "quote": "not in the response"}]
    rejected = report_finding_tool(store).handler({**finding_args(), "evidence": wrong}, context)
    assert rejected.is_error and not rejected.findings and "http1" in rejected.content


def test_failed_or_unrecorded_read_calls_are_not_rebound() -> None:
    store = stored()
    # A failed extract recorded nothing, and no model text can add a pair.
    assert _extract_call(store, "extract1", "missing-tx").is_error
    assert store.read_call_transaction("run", "extract1") is None
    context = ToolContext("run", "call", frozenset({"http1", "extract1"}), timeout_s=1.5)
    args = {**finding_args("REVIEW"), "evidence": [{"call_id": "extract1"}]}
    output = report_finding_tool(store).handler(args, context)
    assert not output.is_error and output.findings[0].evidence[0].call_id == "extract1"
    assert "No worker-owned HTTP transaction for extract1" in output.content
    # Another worker's read call is not this worker's.
    assert not _extract_call(store, "extract2", "http1").is_error
    assert store.read_call_transaction("other-run", "extract2") is None
    # A captured transaction cited directly keeps its own ID.
    direct = report_finding_tool(store).handler(
        {**finding_args("REVIEW"), "evidence": [{"call_id": "http1"}]}, context
    )
    assert direct.findings[0].evidence[0].call_id == "http1" and "->" not in direct.content


def test_exact_quote_is_accepted_with_default_field() -> None:
    output = report_finding_tool(stored()).handler(quoted('near "FROM": syntax error'), CONTEXT)
    assert not output.is_error
    ref = output.findings[0].evidence[0]
    assert (ref.field, ref.quote) == ("/response/body/text", 'near "FROM": syntax error')


def test_non_string_field_is_quoted_as_json() -> None:
    output = report_finding_tool(stored()).handler(quoted("500", "/response/status"), CONTEXT)
    assert not output.is_error


def test_unquoted_http_citation_must_resolve_its_explicit_field() -> None:
    tool = report_finding_tool(stored())
    absent = tool.handler(quoted("", "/response/headers/0/value"), CONTEXT)
    assert absent.is_error and not absent.findings and "/response/headers/0/value" in absent.content
    present = tool.handler(quoted("", "/response/status"), CONTEXT)
    assert not present.is_error and present.findings[0].evidence[0].field == "/response/status"


@pytest.mark.parametrize(
    "quote, field, message",
    [
        ("syntax error near FROM", None, "quote not found"),
        ("200", "/response/status", "quote not found"),
        ("x", "/response/missing", "no value at"),
    ],
)
def test_wrong_quote_is_rejected(quote: str, field: str | None, message: str) -> None:
    output = report_finding_tool(stored()).handler(quoted(quote, field), CONTEXT)
    assert output.is_error and message in output.content
    assert not output.findings


def test_quote_without_stored_transaction_is_rejected() -> None:
    for store in (None, TransactionStore()):
        output = report_finding_tool(store).handler(quoted("anything"), CONTEXT)
        assert output.is_error and "no stored HTTP transaction" in output.content


def test_day2_output_contract_fields_are_recorded() -> None:
    arguments = {
        **finding_args("REVIEW"),
        "reason_code": "INCOMPLETE_TEST",
        "missing_evidence": ["정상 기준 응답"],
        "limitations": ["단일 파라미터"],
        "next_checks": ["기준 요청 3회"],
    }
    finding = report_finding_tool().handler(arguments, CONTEXT).findings[0]
    assert finding.reason_code == "INCOMPLETE_TEST"
    assert finding.missing_evidence == ("정상 기준 응답",)
    assert (finding.limitations, finding.next_checks) == (("단일 파라미터",), ("기준 요청 3회",))


@pytest.mark.parametrize(
    "check",
    [
        "BOLA",
        "IDOR",
        "BOLA / IDOR",
        "bola_idor",
        "IDOR-BOLA",
        "ＢＯＬＡ",
        "BOLA: read",
        "Broken Object Level Authorization",
        "Insecure Direct Object References",
    ],
)
@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
def test_default_report_limits_bola_verdict(check, verdict):
    report = next(t for t in default_tools(stored(), ToolLimits()) if t.name == "report_finding")
    args = {**quoted("500", "/response/status"), "check": check, "verdict": verdict}
    output = report.handler(args, CONTEXT)
    assert output.is_error == (verdict != "REVIEW")
    assert bool(output.findings) == (verdict == "REVIEW")


def test_bola_review_still_validates_evidence():
    args = {**finding_args("REVIEW"), "check": "IDOR", "evidence": [{"call_id": "unknown"}]}
    output = report_finding_tool(require_bola_verifier=True).handler(args, CONTEXT)
    assert output.is_error and not output.findings
    assert "unknown evidence" in output.content


@pytest.mark.parametrize("check, enforce", [("corridor", True), ("headers", True), ("IDOR", False)])
def test_bola_restriction_preserves_other_reporting_contracts(check, enforce):
    args = {**finding_args("PASS"), "check": check, "evidence": [{"call_id": "http1"}]}
    report = report_finding_tool(require_bola_verifier=enforce)
    assert ("this tool accepts REVIEW only" in report.description) == enforce
    output = report.handler(args, CONTEXT)
    assert not output.is_error and output.findings[0].check == check


@pytest.mark.parametrize(
    "check", ["xss", "stored_xss", "reflected-xss", "DOM XSS", "Cross Site Scripting", "ＸＳＳ"]
)
@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
def test_default_report_requires_xss_verifier(check, verdict):
    report = next(
        t for t in default_tools(TransactionStore(), ToolLimits()) if t.name == "report_finding"
    )
    output = report.handler(
        {**finding_args(verdict), "check": check, "evidence": [{"call_id": "http1"}]},
        CONTEXT,
    )
    assert output.is_error == (verdict != "REVIEW")


@pytest.mark.parametrize(
    "check",
    [
        "file-download-path-traversal",
        "file_download_path_traversal",
        "file download",
        "path traversal",
        "directory traversal",
        "ＦＩＬＥ－ＤＯＷＮＬＯＡＤ－ＰＡＴＨ－ＴＲＡＶＥＲＳＡＬ",
    ],
)
@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
def test_default_report_requires_file_download_verifier(check, verdict):
    report = next(
        tool
        for tool in default_tools(TransactionStore(), ToolLimits())
        if tool.name == "report_finding"
    )
    output = report.handler(
        {**finding_args(verdict), "check": check, "evidence": [{"call_id": "http1"}]},
        CONTEXT,
    )
    if verdict == "REVIEW":
        assert not output.is_error and output.findings[0].verdict == verdict
    else:
        assert output.is_error and "file_download_verify" in output.content
        assert not output.findings


@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW"])
@pytest.mark.parametrize("scan_check", ["file-download-path-traversal", "file-download-integrity"])
def test_file_download_scan_scope_with_different_finding_label(scan_check, verdict):
    report = next(
        tool
        for tool in default_tools(TransactionStore(), ToolLimits())
        if tool.name == "report_finding"
    )
    context = ToolContext("run", "finding", frozenset({"http1"}), scan_check=scan_check)
    output = report.handler(
        {
            **finding_args(verdict),
            "check": "file-download-content-type",
            "evidence": [{"call_id": "http1"}],
        },
        context,
    )
    if scan_check == "file-download-path-traversal" and verdict != "REVIEW":
        assert output.is_error and "file_download_verify" in output.content
        assert not output.findings
    else:
        assert not output.is_error and output.findings[0].verdict == verdict


def test_bola_review_rejects_quote_missing_from_stored_response() -> None:
    args = {**quoted("200", "/response/status"), "check": "IDOR", "verdict": "REVIEW"}
    report = report_finding_tool(stored(), require_bola_verifier=True)
    output = report.handler(args, CONTEXT)
    assert output.is_error and "quote not found" in output.content
    assert not output.findings


# --- report_review: the REVIEW-only recorder of verifier-only profiles (run 7bf1258c:
# sqli_faqs_category_r31/r32/r33 ended with no finding because sqli_proof had no recorder).


def _review_args(**extra):
    return {
        "check": "sql_injection", "title": "t", "target": "https://example.test/api/faqs",
        "rationale": "scan not run", "reason_code": "SCAN_NOT_RUN",
        "missing_evidence": ["a baseline with results"], **extra,
    }


def test_report_review_records_review_and_can_record_nothing_else() -> None:
    from base_harness.tools.builtin.common.findings import report_review_tool

    tool = report_review_tool(TransactionStore())
    assert "verdict" not in tool.parameters["properties"]
    assert "confirmed_impact" not in tool.parameters["properties"]
    assert {"reason_code", "missing_evidence"} <= set(tool.parameters["required"])
    for smuggled in ({}, {"verdict": "FAIL"}, {"verdict": "PASS", "confirmed_impact": "x"}):
        output = tool.handler(_review_args(**smuggled), CONTEXT)
        assert not output.is_error
        (finding,) = output.findings
        assert finding.verdict is Verdict.REVIEW
        assert finding.reason_code == "SCAN_NOT_RUN"
        assert not finding.confirmed_impact


def test_report_review_keeps_the_evidence_checks_of_report_finding() -> None:
    from base_harness.tools.builtin.common.findings import report_review_tool

    tool = report_review_tool(TransactionStore())
    output = tool.handler(
        _review_args(evidence=[{"call_id": "http1", "quote": "not stored"}]), CONTEXT
    )
    assert output.is_error and output.findings == ()


def test_sqli_proof_profile_can_record_review_but_not_a_model_verdict() -> None:
    from base_harness.contracts import worker_verdict_admitted
    from base_harness.verdict_tiers import producer_kind_for
    from base_harness.worker_profiles import load_snapshot

    allowed = load_snapshot().profiles["sqli_proof"].allowed_tools
    assert "report_review" in allowed and "report_finding" not in allowed
    assert producer_kind_for("report_review") == "model"
    assert not worker_verdict_admitted("report_review")
    registry = ToolRegistry()
    registry.register_all(default_tools(TransactionStore(), ToolLimits()))
    assert "report_review" in registry.names()
