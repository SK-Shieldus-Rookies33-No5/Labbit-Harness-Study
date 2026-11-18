"""기본 도구를 네트워크 없이 검증한다."""

import json
from pathlib import Path
from typing import Any

import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools, read_file_tool, report_finding_tool
from base_harness.tools.builtin.bola_scan_plan import bola_scan_plan_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext, ToolOutput, ToolStatus, Verdict

CONTEXT = ToolContext("run", "call", frozenset({"http1"}), timeout_s=1.5)


def test_default_tools_register() -> None:
    registry = ToolRegistry()
    registry.register_all(default_tools(TransactionStore(), ToolLimits()))
    assert registry.names() == [
        "http_request",
        "http_send",
        "http_extract",
        "http_compare",
        "read_file",
        "report_finding",
        "sqli_plan",
        "sqli_verify",
        "blind_sqli_plan",
        "blind_sqli_verify",
        "discover_endpoints",
        "bola_find_candidates",
        "bola_replay_plan",
        "bola_scan_plan",
        "bola_plan",
        "bola_verify",
        "bola_verify_case",
    ]


def test_bola_inventory_tool_requires_explicit_operator_enabled_registry() -> None:
    registry = ToolRegistry()
    registry.register_all(
        default_tools(
            TransactionStore(),
            ToolLimits(),
            allow_bola_inventory_registration=True,
        )
    )
    assert "bola_register_inventory" in registry.names()


def test_temporary_bola_scan_plan_is_immutable_and_classifies_methods() -> None:
    tool = bola_scan_plan_tool()
    arguments = {
        "origin": "https://target.example",
        "with_bystander": True,
        "cases": [
            {
                "case_id": "read-1",
                "method": "GET",
                "endpoint": "https://target.example/accounts/{object_id}",
                "location": "path",
                "owner_context_id": "OWNER",
                "requester_context_id": "REQUESTER",
                "evidence_mode": "json_object",
            },
            {
                "case_id": "write-1",
                "method": "PATCH",
                "endpoint": "https://target.example/accounts/{object_id}",
                "location": "path",
                "owner_context_id": "OWNER",
                "requester_context_id": "REQUESTER",
                "evidence_mode": "candidate_only",
            },
            {
                "case_id": "delete-1",
                "method": "DELETE",
                "endpoint": "https://target.example/accounts/{object_id}",
                "location": "path",
                "owner_context_id": "OWNER",
                "requester_context_id": "REQUESTER",
                "evidence_mode": "candidate_only",
            },
        ],
    }
    output = tool.handler(arguments, ToolContext("run", "plan"))
    assert not output.is_error
    document = json.loads(output.content)
    assert document["profile"] == "temporary-bola-replan-v2"
    assert len(document["automatic_read_cases"]) == 1
    assert len(document["approval_required_write_cases"]) == 1
    assert len(document["prohibited_delete_cases"]) == 1
    assert document["decision"] == "continue"
    assert document["next_case"]["case_id"] == "read-1"

    replanned = tool.handler(
        {
            **arguments,
            "completed_case_ids": ["read-1"],
            "last_result": {
                "case_id": "read-1",
                "verdict": "PASS",
                "reason_code": "DENIED",
            },
        },
        ToolContext("run", "replan"),
    )
    assert not replanned.is_error
    replanned_document = json.loads(replanned.content)
    assert replanned_document["decision"] == "continue"
    assert replanned_document["next_case"]["case_id"] == "write-1"

    completed = tool.handler(
        {
            **arguments,
            "completed_case_ids": ["read-1", "write-1"],
            "last_result": {
                "case_id": "write-1",
                "verdict": "PASS",
                "reason_code": "WRITE_DENIED",
            },
        },
        ToolContext("run", "complete"),
    )
    completed_document = json.loads(completed.content)
    assert completed_document["decision"] == "complete"
    assert completed_document["next_case"] is None

    changed = {**arguments, "with_bystander": False}
    rejected = tool.handler(changed, ToolContext("run", "plan-again"))
    assert rejected.is_error
    assert "immutable BOLA candidate inventory" in rejected.content


def test_bola_scan_plan_accepts_large_inventory_without_truncated_result() -> None:
    tool = bola_scan_plan_tool()
    registry = ToolRegistry()
    registry.register(tool)
    executor = DefaultToolExecutor(
        registry,
        DefaultPolicyGuard(PolicyConfig(allowed_hosts=("target.example",))),
        ToolLimits(max_output_chars=20_000),
    )
    cases = [
        {
            "case_id": f"read-{index}",
            "method": "GET",
            "endpoint": f"https://target.example/accounts/{index}",
            "location": "path",
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "evidence_mode": "json_object",
        }
        for index in range(630)
    ]

    result = executor.execute(
        ToolCall(
            "large-plan",
            "bola_scan_plan",
            {
                "origin": "https://target.example",
                "with_bystander": False,
                "cases": cases,
            },
        ),
        ToolContext("large-run", "large-plan"),
    )

    assert result.status is ToolStatus.OK
    assert not result.truncated
    document = json.loads(result.content)
    assert document["automatic_read_count"] == 630
    assert "automatic_read_cases" not in document
    assert document["next_case"]["case_id"] == "read-0"


def test_bola_replanner_prioritizes_same_surface_after_fail() -> None:
    tool = bola_scan_plan_tool()

    def case(case_id: str, endpoint: str) -> dict[str, str]:
        return {
            "case_id": case_id,
            "method": "GET",
            "endpoint": endpoint,
            "location": "path",
            "owner_context_id": "OWNER",
            "requester_context_id": "REQUESTER",
            "evidence_mode": "json_object",
        }

    arguments = {
        "origin": "https://target.example",
        "with_bystander": False,
        "cases": [
            case("account-1", "https://target.example/accounts/{object_id}"),
            case("transfer-1", "https://target.example/transfers/{object_id}"),
            case("account-2", "https://target.example/accounts/{object_id}"),
        ],
    }
    initial = json.loads(tool.handler(arguments, ToolContext("run", "plan")).content)
    assert initial["next_case"]["case_id"] == "account-1"

    replanned = tool.handler(
        {
            **arguments,
            "completed_case_ids": ["account-1"],
            "last_result": {
                "case_id": "account-1",
                "verdict": "FAIL",
                "reason_code": "BOLA_CASE_READ_CONFIRMED",
            },
        },
        ToolContext("run", "replan"),
    )
    document = json.loads(replanned.content)
    assert document["decision"] == "continue"
    assert document["next_case"]["case_id"] == "account-2"
    assert document["remaining_case_ids"] == ["account-2", "transfer-1"]
    assert "FAIL 결과를 반영" in document["last_result_interpretation"]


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
    assert read_file_tool().handler({"path": str(path)}, CONTEXT) == "hello\ufffd"
    assert read_file_tool().handler({"path": str(path), "max_bytes": 3}, CONTEXT) == "hel"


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


def test_exact_quote_is_accepted_with_default_field() -> None:
    output = report_finding_tool(stored()).handler(quoted('near "FROM": syntax error'), CONTEXT)
    assert not output.is_error
    ref = output.findings[0].evidence[0]
    assert (ref.field, ref.quote) == ("/response/body/text", 'near "FROM": syntax error')


def test_non_string_field_is_quoted_as_json() -> None:
    output = report_finding_tool(stored()).handler(quoted("500", "/response/status"), CONTEXT)
    assert not output.is_error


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
