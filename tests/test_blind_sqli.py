"""Evidence and scope controls for the Boolean-only blind SQLi built-in."""

from __future__ import annotations

import copy
import json
from urllib.parse import parse_qsl, urlsplit

import pytest

from base_harness.tools.builtin.sqli.blind_sqli import (
    PROFILE,
    blind_sqli_tools,
    evaluate,
    requests_for,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict


def case_for(
    transport: str = "get_query",
    oracle: str = "content",
    parameter_kind: str = "string",
    *,
    pointer: bool = False,
) -> dict:
    value = "alice" if parameter_kind == "string" else 7
    case = {
        "url": "https://example.test/search?tenant=blue",
        "transport": transport,
        "parameter": "account",
        "fields": {"account": value, "active": "yes"},
        "oracle": oracle,
        "parameter_kind": parameter_kind,
    }
    if pointer:
        case["content_pointer"] = "/result/count"
    return case


def _request_capture(request: dict) -> dict:
    return {
        "method": request["method"],
        "url": request["url"],
        "headers": [{"name": name, "value": value} for name, value in request["headers"].items()],
        "body": {"text": request.get("body", "")},
    }


def records_for(case: dict, verdict: Verdict = Verdict.FAIL) -> list[dict]:
    rows = []
    pointer = "content_pointer" in case
    for index, request in enumerate(requests_for(case)):
        group = index // 3
        headers = []
        status = 200
        if case["oracle"] == "content":
            if verdict == Verdict.FAIL:
                value = "baseline" if group in {0, 1, 3} else "no-match"
            else:
                value = "baseline" if group in {0, 3} else "same-treatment"
            body = json.dumps({"result": {"count": value}}) if pointer else value
        else:
            body = "body content deliberately ignored by the status oracle"
            if verdict == Verdict.FAIL and group == 2:
                status = 302
                headers.append({"name": "Location", "value": "/no-match"})
            elif verdict == Verdict.PASS and group in {1, 2}:
                status = 422
        rows.append(
            {
                "transaction_id": f"tx-{index}",
                "request": _request_capture(request),
                "response": {
                    "status": status,
                    "headers": headers,
                    "body": {"text": body, "truncated": False},
                },
                "execution": {"error": None},
                "timing": {"duration_ms": index * 1000},
            }
        )
    return rows


def _parameter_values(case: dict) -> list[object]:
    values = []
    for request in requests_for(case):
        if case["transport"] == "get_query":
            fields = dict(parse_qsl(urlsplit(request["url"]).query, keep_blank_values=True))
        elif case["transport"] == "form_urlencoded":
            fields = dict(parse_qsl(request["body"], keep_blank_values=True))
        else:
            fields = json.loads(request["body"])
        values.append(fields[case["parameter"]])
    return values


@pytest.mark.parametrize("transport", ["get_query", "form_urlencoded", "json_body"])
@pytest.mark.parametrize("oracle", ["content", "status_redirect"])
@pytest.mark.parametrize("parameter_kind", ["string", "number"])
def test_requests_cover_every_transport_oracle_and_parameter_kind(
    transport, oracle, parameter_kind
):
    case = case_for(transport, oracle, parameter_kind)
    requests = requests_for(case)
    values = _parameter_values(case)
    baseline = case["fields"]["account"]
    if transport != "json_body":
        baseline = str(baseline)

    assert len(requests) == 12
    assert values[:3] == [baseline] * 3
    assert len(set(map(str, values[3:6]))) == 1
    assert len(set(map(str, values[6:9]))) == 1
    assert values[3] != values[6]
    assert values[9:] == [baseline] * 3
    expected_method = "GET" if transport == "get_query" else "POST"
    assert all(request["method"] == expected_method for request in requests)
    if transport == "form_urlencoded":
        assert all(
            request["headers"]["Content-Type"] == "application/x-www-form-urlencoded"
            for request in requests
        )
    elif transport == "json_body":
        assert all(request["headers"]["Content-Type"] == "application/json" for request in requests)


def test_probe_templates_are_boolean_only_and_exclude_other_sqli_techniques():
    values = _parameter_values(case_for("form_urlencoded", parameter_kind="number"))[3:9]
    probes = " ".join(map(str, values)).lower()

    assert " and " in probes
    for excluded in (
        "sleep",
        "waitfor",
        "benchmark",
        "pg_sleep",
        "union",
        "select",
        "insert",
        "update",
        "delete",
        "drop",
        "load_file",
        "outfile",
        "http://",
        "https://",
        ";",
        "--",
        "/*",
    ):
        assert excluded not in probes
    assert "Boolean-only" in PROFILE


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        (case_for("get_query", "content", "string"), Verdict.FAIL),
        (case_for("json_body", "content", "number", pointer=True), Verdict.FAIL),
        (case_for("form_urlencoded", "status_redirect", "string"), Verdict.FAIL),
        (case_for("get_query", "content", "number"), Verdict.PASS),
        (case_for("json_body", "status_redirect", "number"), Verdict.PASS),
    ],
)
def test_deterministic_pass_and_fail_for_content_json_and_status_oracles(case, expected):
    finding = evaluate(case, records_for(case, expected))

    assert finding.verdict == expected
    assert "Boolean-only" in finding.title
    assert any("timing is ignored" in limitation for limitation in finding.limitations)
    assert any("UNION-based" in limitation for limitation in finding.limitations)


def test_content_oracle_passes_stable_equal_integer_validation_rejections():
    case = case_for("form_urlencoded", "content", "number")
    rows = records_for(case, Verdict.PASS)
    rejection = json.dumps({"detail": "Input should be a valid integer"})
    for index in range(3, 9):
        rows[index]["response"]["status"] = 422
        rows[index]["response"]["body"]["text"] = rejection

    finding = evaluate(case, rows)

    assert finding.verdict == Verdict.PASS
    assert finding.reason_code == "NO_BOOLEAN_BLIND_SQLI_DIFFERENTIAL_OBSERVED"


@pytest.mark.parametrize("changed_group", [1, 2])
def test_content_oracle_reviews_when_only_one_predicate_changes_status(changed_group):
    case = case_for("form_urlencoded", "content", "number")
    rows = records_for(case, Verdict.FAIL)
    for index in range(changed_group * 3, changed_group * 3 + 3):
        rows[index]["response"]["status"] = 422

    assert evaluate(case, rows).verdict == Verdict.REVIEW


@pytest.mark.parametrize("status", [401, 403, 407, 408, 429])
def test_content_oracle_auth_and_throttling_failures_remain_review(status):
    case = case_for("form_urlencoded", "content", "number")
    rows = records_for(case, Verdict.PASS)
    for index in range(3, 9):
        rows[index]["response"]["status"] = status

    assert evaluate(case, rows).verdict == Verdict.REVIEW


@pytest.mark.parametrize(
    "change",
    ["redirect", "server_error", "response_cookie", "request_context"],
)
def test_content_oracle_redirect_server_and_context_failures_remain_review(change):
    case = case_for("form_urlencoded", "content", "number")
    rows = records_for(case, Verdict.PASS)
    for index in range(3, 9):
        if change == "redirect":
            rows[index]["response"]["status"] = 302
            rows[index]["response"]["headers"].append({"name": "Location", "value": "/login"})
        elif change == "server_error":
            rows[index]["response"]["status"] = 500
        elif change == "response_cookie":
            rows[index]["response"]["headers"].append({"name": "Set-Cookie", "value": "sid=new"})
        else:
            rows[index]["request"]["headers"].append({"name": "Cookie", "value": "sid=other"})

    assert evaluate(case, rows).verdict == Verdict.REVIEW


@pytest.mark.parametrize(
    "change",
    [
        "incomplete",
        "truncated",
        "execution_error",
        "auth",
        "response_cookie",
        "request_context",
        "inconsistent_repeat",
        "missing_field",
        "restoration_conflict",
        "wrong_order",
    ],
)
def test_unsafe_incomplete_or_conflicting_evidence_is_review(change):
    case = case_for()
    rows = records_for(case)
    if change == "incomplete":
        rows.pop()
    elif change == "truncated":
        rows[4]["response"]["body"]["truncated"] = True
    elif change == "execution_error":
        rows[4]["execution"]["error"] = "connection reset"
    elif change == "auth":
        rows[4]["response"]["status"] = 401
    elif change == "response_cookie":
        rows[4]["response"]["headers"].append({"name": "Set-Cookie", "value": "sid=new"})
    elif change == "request_context":
        rows[4]["request"]["headers"].append({"name": "Cookie", "value": "sid=other"})
    elif change == "inconsistent_repeat":
        rows[7]["response"]["body"]["text"] = "different-false-repeat"
    elif change == "missing_field":
        del rows[4]["response"]["status"]
    elif change == "restoration_conflict":
        for index in (9, 10, 11):
            rows[index]["response"]["body"]["text"] = "changed-restoration"
    else:
        rows[3], rows[6] = rows[6], rows[3]

    assert evaluate(case, rows).verdict == Verdict.REVIEW


def test_missing_json_pointer_is_review():
    case = case_for("json_body", "content", "number", pointer=True)
    rows = records_for(case)
    rows[5]["response"]["body"]["text"] = '{"result": {}}'

    assert evaluate(case, rows).verdict == Verdict.REVIEW


def test_response_timing_never_affects_the_verdict_or_finding():
    case = case_for("json_body", "content", "string", pointer=True)
    rows = records_for(case)
    changed = copy.deepcopy(rows)
    for index, row in enumerate(changed):
        row["timing"] = {
            "duration_ms": 999_999 if index in {6, 7, 8} else 1,
            "definition": "untrusted and irrelevant",
        }

    assert evaluate(case, rows) == evaluate(case, changed)


def test_tool_contract_has_guarded_plan_and_id_only_verifier():
    plan, verify = blind_sqli_tools(TransactionStore())

    assert [plan.name, verify.name] == ["blind_sqli_plan", "blind_sqli_verify"]
    assert plan.url_params == ("url",)
    assert set(plan.parameters["properties"]) == {
        "url",
        "transport",
        "parameter",
        "fields",
        "oracle",
        "parameter_kind",
        "content_pointer",
    }
    assert plan.parameters["properties"]["fields"]["minProperties"] == 1
    assert set(verify.parameters["properties"]) == {"transaction_ids"}
    assert verify.parameters["additionalProperties"] is False


def test_plan_is_immutable_per_run_and_requires_parameter_in_fields():
    plan = blind_sqli_tools(TransactionStore())[0].handler
    case = case_for()
    output = plan(case, ToolContext("run", "plan"))
    assert len(json.loads(output.content)["requests"]) == 12

    case["fields"]["account"] = "changed-after-planning"
    assert plan(case, ToolContext("run", "plan-again")).is_error

    invalid = case_for()
    del invalid["fields"]["account"]
    assert plan(invalid, ToolContext("other", "invalid")).is_error


def test_verifier_rejects_cross_run_cherry_picking_reordering_and_duplicate_findings():
    case = case_for("get_query", "content", "string")
    rows = records_for(case)
    ids = [row["transaction_id"] for row in rows]
    store = TransactionStore()
    for row in rows:
        store.add("run", copy.deepcopy(row))
    plan, verify = (tool.handler for tool in blind_sqli_tools(store))
    assert not plan(case, ToolContext("run", "plan")).is_error
    assert not plan(case, ToolContext("other", "plan")).is_error
    context = ToolContext("run", "verify", frozenset(ids))

    assert verify({"transaction_ids": ids[:-1]}, context).is_error
    assert verify({"transaction_ids": ids[::-1]}, context).is_error
    assert verify({"transaction_ids": ids}, ToolContext("other", "verify", frozenset(ids))).is_error
    missing_evidence = ToolContext("run", "verify", frozenset(ids[:-1]))
    assert verify({"transaction_ids": ids}, missing_evidence).is_error
    assert verify({"transaction_ids": ids, "verdict": "PASS"}, context).is_error
    output = verify({"transaction_ids": ids}, context)
    assert output.findings[0].verdict == Verdict.FAIL
    assert verify({"transaction_ids": ids}, context).is_error


def test_verifier_requires_every_successful_same_run_http_record():
    case = case_for()
    rows = records_for(case)
    extra = copy.deepcopy(rows[0])
    extra["transaction_id"] = "unrelated-success"
    store = TransactionStore()
    for row in [*rows, extra]:
        store.add("run", row)
    plan, verify = (tool.handler for tool in blind_sqli_tools(store))
    plan(case, ToolContext("run", "plan"))
    ids = [row["transaction_id"] for row in rows]

    assert verify({"transaction_ids": ids}, ToolContext("run", "verify", frozenset(ids))).is_error


def test_failed_attempt_is_retained_and_forces_review():
    case = case_for()
    rows = records_for(case)
    rows[5]["response"] = None
    rows[5]["execution"]["error"] = "fixture transport failed"
    ids = [row["transaction_id"] for row in rows]
    store = TransactionStore()
    for row in rows:
        store.add("run", row)
    plan, verify = (tool.handler for tool in blind_sqli_tools(store))
    assert not plan(case, ToolContext("run", "plan")).is_error
    evidence = frozenset(ids) - {"tx-5"}
    assert verify(
        {"transaction_ids": ids[:5] + ids[6:]},
        ToolContext("run", "verify", evidence),
    ).is_error
    output = verify({"transaction_ids": ids}, ToolContext("run", "verify", evidence))
    assert output.findings[0].verdict == Verdict.REVIEW
    assert [ref.call_id for ref in output.findings[0].evidence] == ids


def test_program_created_finding_preserves_original_transaction_provenance():
    case = case_for("form_urlencoded", "status_redirect", "number")
    rows = records_for(case)
    ids = [row["transaction_id"] for row in rows]
    store = TransactionStore()
    for row in rows:
        store.add("run", copy.deepcopy(row))
    plan, verify = (tool.handler for tool in blind_sqli_tools(store))
    plan(case, ToolContext("run", "plan"))

    output = verify(
        {"transaction_ids": ids},
        ToolContext("run", "verify", frozenset(ids)),
    )
    finding = output.findings[0]

    assert [evidence.call_id for evidence in finding.evidence] == ids
    assert all("Boolean-only" in evidence.note for evidence in finding.evidence)
    assert json.loads(output.content)["verdict"] == "FAIL"



# --- Sample-count diagnostics. Contract owner: evaluate(); the verdict for any count other than
# 12 stays REVIEW with the same reason code. Observable failure otherwise: a worker cannot tell
# from the finding whether it sent too few or too many requests, or which group is short.


def test_wrong_sample_count_reports_received_and_required_order_and_stays_review():
    case = case_for()
    rows = records_for(case)
    for count, fragment in (
        (0, "groups short: baseline 0/3, predicate-true 0/3, predicate-false 0/3, "
            "restoration 0/3"),
        (11, "Missing 1 sample(s); groups short: restoration 2/3."),
        (7, "groups short: predicate-false 1/3, restoration 0/3."),
        (13, "1 sample(s) beyond the plan."),
    ):
        sample = rows[:count] if count <= 12 else [*rows, {**rows[0], "transaction_id": "x"}]
        finding = evaluate(case, sample)
        assert finding.verdict == Verdict.REVIEW
        assert finding.reason_code == "BOOLEAN_BLIND_SQLI_INSUFFICIENT_OR_CONFLICTING_EVIDENCE"
        assert f"received {count}." in finding.rationale
        assert "baseline x3 (samples 1-3), predicate-true x3 (4-6), predicate-false x3 (7-9), " \
            "restoration x3 (10-12)" in finding.rationale
        assert fragment in finding.rationale
    # Paired: the same rows at exactly 12 are evaluated, not rejected for their count.
    assert evaluate(case, rows).verdict == Verdict.FAIL


def test_non_list_samples_name_the_received_type():
    finding = evaluate(case_for(), {"transaction_id": "tx-0"})
    assert finding.verdict == Verdict.REVIEW
    assert "received a dict instead of an ordered list" in finding.rationale


def test_incomparable_sample_names_its_group_and_status():
    case = case_for()
    rows = records_for(case)
    rows[4]["response"]["status"] = 403
    finding = evaluate(case, rows)
    assert finding.verdict == Verdict.REVIEW
    assert finding.rationale.startswith("Sample 5 (predicate-true 2/3) is not comparable: HTTP 403")


def test_verifier_id_mismatch_reports_supplied_and_attempted_counts():
    case = case_for()
    rows = records_for(case)
    extra = copy.deepcopy(rows[0])
    extra["transaction_id"] = "normal-capture"
    store = TransactionStore()
    for row in [extra, *rows]:
        store.add("run", row)
    plan, verify = (tool.handler for tool in blind_sqli_tools(store))
    plan(case, ToolContext("run", "plan"))
    ids = [row["transaction_id"] for row in rows]
    output = verify({"transaction_ids": ids}, ToolContext("run", "verify", frozenset(ids)))
    assert output.is_error and not output.findings
    assert "Supplied 12 ID(s); this run has 13 HTTP attempt(s)" in output.content
    # Supplying all 13 is accepted as evidence and settles REVIEW with the over-count diagnostic.
    all_ids = ["normal-capture", *ids]
    output = verify(
        {"transaction_ids": all_ids}, ToolContext("run", "verify", frozenset(all_ids))
    )
    (finding,) = output.findings
    assert finding.verdict == Verdict.REVIEW
    assert "received 13." in finding.rationale
    assert "1 sample(s) beyond the plan" in finding.rationale


def test_verifier_schema_states_the_twelve_sample_order():
    verify = blind_sqli_tools(TransactionStore())[1]
    text = verify.parameters["properties"]["transaction_ids"]["description"]
    assert "exactly 12" in text and "restoration x3 (10-12)" in text
    assert "exactly 12" in verify.description
