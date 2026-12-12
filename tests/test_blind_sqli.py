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


# --- ENH-05 argument ergonomics. Contract owner: blind_sqli_tools.verify. The verifier still
# grades exactly every HTTP attempt of the run in collection order; omitting transaction_ids
# only lets the host name that set. Observable failure otherwise: a worker that cannot list
# the IDs exactly (Qwen 3/3) never reaches a verdict, or an error leaks a value it was given.


def _planned_store(rows: list[dict], case: dict | None = None):
    store = TransactionStore()
    for row in rows:
        store.add("run", copy.deepcopy(row))
    plan, verify = (tool.handler for tool in blind_sqli_tools(store))
    assert not plan(case or case_for(), ToolContext("run", "plan")).is_error
    return store, verify


def test_omitted_transaction_ids_verify_every_attempt_like_the_explicit_list():
    case = case_for()
    rows = records_for(case)
    ids = [row["transaction_id"] for row in rows]
    _store, implicit = _planned_store(rows)
    _store, explicit = _planned_store(rows)
    context = ToolContext("run", "verify", frozenset(ids))

    by_host = implicit({}, context)
    by_model = explicit({"transaction_ids": ids}, context)
    assert not by_host.is_error and by_host.content == by_model.content
    assert by_host.findings == by_model.findings
    assert by_host.findings[0].verdict == Verdict.FAIL
    assert [ref.call_id for ref in by_host.findings[0].evidence] == ids
    # Still one finding per run.
    assert implicit({}, context).is_error


def test_omitted_ids_cannot_bypass_evidence_or_attempt_count_rules():
    case = case_for()
    rows = records_for(case)
    ids = [row["transaction_id"] for row in rows]
    _store, verify = _planned_store(rows)
    output = verify({}, ToolContext("run", "verify", frozenset(ids[1:])))
    assert output.is_error and not output.findings
    document = json.loads(output.content)
    assert document["error"] == "evidence_unavailable"
    assert document["unavailable_transaction_ids"] == ["tx-0"]
    # Thirteen attempts (an extra normal capture) are graded as a whole: REVIEW, never FAIL.
    extra = copy.deepcopy(rows[0])
    extra["transaction_id"] = "normal-capture"
    _store, verify = _planned_store([extra, *rows])
    all_ids = ["normal-capture", *ids]
    (finding,) = verify({}, ToolContext("run", "verify", frozenset(all_ids))).findings
    assert finding.verdict == Verdict.REVIEW and "received 13." in finding.rationale


def test_omitted_ids_before_the_plan_is_sent_name_the_pending_samples_and_record_nothing():
    case = case_for()
    rows = records_for(case)
    store, verify = _planned_store(rows[:7])
    context = ToolContext("run", "verify", frozenset(row["transaction_id"] for row in rows))
    output = verify({}, context)
    assert output.is_error and not output.findings
    document = json.loads(output.content)
    assert document["error"] == "plan_incomplete"
    assert document["attempted_transaction_ids"] == [f"tx-{i}" for i in range(7)]
    assert document["pending_samples"][0] == "Sample 8 (predicate-false 2/3)"
    assert len(document["pending_samples"]) == 5
    assert "requests[7] onward" in document["next_action"]
    # Nothing was recorded: completing the plan then verifying succeeds.
    for row in rows[7:]:
        store.add("run", copy.deepcopy(row))
    (finding,) = verify({}, context).findings
    assert finding.verdict == Verdict.FAIL


def test_plan_incomplete_names_an_off_plan_attempt():
    case = case_for()
    rows = records_for(case)
    stray = copy.deepcopy(rows[0])
    stray["transaction_id"] = "stray"
    stray["request"]["url"] = "https://example.test/search?tenant=blue&account=other"
    _store, verify = _planned_store([rows[0], stray, rows[1]])
    document = json.loads(verify({}, ToolContext("run", "verify", frozenset())).content)
    assert document["error"] == "plan_incomplete"
    assert "Sample 2 (baseline 2/3) is not the planned request" in document["next_action"]
    assert "requests[" not in document["next_action"]


def test_mismatched_ids_list_this_runs_attempts_without_echoing_supplied_values():
    case = case_for()
    rows = records_for(case)
    ids = [row["transaction_id"] for row in rows]
    _store, verify = _planned_store(rows)
    context = ToolContext("run", "verify", frozenset(ids))

    secret = "private-session-7a91"
    output = verify({"transaction_ids": [secret, *ids[1:]]}, context)
    assert output.is_error and not output.findings
    assert secret not in output.content
    document = json.loads(output.content)
    assert document["error"] == "transaction_ids_mismatch"
    assert "Supplied 12 ID(s); this run has 12 HTTP attempt(s)" in document["message"]
    assert document["unknown_id_positions"] == [1]
    assert document["omitted_transaction_ids"] == ["tx-0"]
    assert document["attempted_transaction_ids"] == ids
    assert document["reordered"] is False

    reordered = json.loads(verify({"transaction_ids": ids[::-1]}, context).content)
    assert reordered["reordered"] is True and reordered["unknown_id_positions"] == []

    short = json.loads(verify({"transaction_ids": ids[:5]}, context).content)
    assert short["omitted_transaction_ids"] == ids[5:]
    # Paired: the suggested call is accepted.
    assert verify({"transaction_ids": document["attempted_transaction_ids"]}, context).findings


def test_undeclared_arguments_are_counted_not_echoed():
    _store, verify = _planned_store(records_for(case_for()))
    output = verify({"verdict": "PASS", "private-key": "x"}, ToolContext("run", "verify"))
    assert output.is_error and not output.findings
    assert "2 other argument(s)" in output.content
    assert "private-key" not in output.content and "verdict" not in output.content


def test_verify_before_plan_and_invalid_plan_state_the_expected_schema():
    plan, verify = (tool.handler for tool in blind_sqli_tools(TransactionStore()))
    before = verify({}, ToolContext("run", "verify"))
    assert before.is_error and "Call blind_sqli_plan" in before.content
    assert "parameter_kind (string or number)" in before.content
    invalid = case_for()
    del invalid["oracle"]
    rejected = plan(invalid, ToolContext("run", "plan"))
    assert rejected.is_error and "missing case field(s): oracle" in rejected.content
    assert "oracle (content or status_redirect)" in rejected.content


def test_a_changed_plan_names_the_changed_arguments_only():
    plan = blind_sqli_tools(TransactionStore())[0].handler
    assert not plan(case_for(), ToolContext("run", "plan")).is_error
    changed = case_for()
    changed["fields"]["account"] = "private-baseline-value"
    output = plan(changed, ToolContext("run", "plan-again"))
    assert output.is_error and "Differs in: fields." in output.content
    assert "private-baseline-value" not in output.content
    assert not plan(case_for(), ToolContext("run", "plan-same")).is_error


def test_verify_schema_makes_transaction_ids_optional_and_plan_says_so():
    plan, verify = blind_sqli_tools(TransactionStore())
    assert "required" not in verify.parameters
    assert "Optional" in verify.parameters["properties"]["transaction_ids"]["description"]
    assert "no arguments" in verify.description
    output = json.loads(plan.handler(case_for(), ToolContext("run", "plan")).content)
    assert output["required_http_attempt_count"] == 12
    assert "blind_sqli_verify with no arguments" in output["instructions"]


def test_executor_accepts_the_no_argument_verify_call():
    from base_harness.config import PolicyConfig, ToolLimits
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor, ToolRegistry
    from base_harness.types import ToolCall, ToolStatus

    case = case_for()
    rows = records_for(case)
    store = TransactionStore()
    for row in rows:
        store.add("run", copy.deepcopy(row))
    registry = ToolRegistry()
    registry.register_all(blind_sqli_tools(store))
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    assert not registry.get("blind_sqli_plan").handler(case, ToolContext("run", "plan")).is_error
    ids = frozenset(row["transaction_id"] for row in rows)
    rejected = executor.execute(
        ToolCall("v0", "blind_sqli_verify", {"transaction_ids": "tx-0,tx-1"}),
        ToolContext("run", "v0", ids),
    )
    assert rejected.status is ToolStatus.INVALID_ARGS
    result = executor.execute(
        ToolCall("v1", "blind_sqli_verify", {}), ToolContext("run", "v1", ids)
    )
    assert result.status is ToolStatus.OK and result.findings[0].verdict == Verdict.FAIL


@pytest.mark.parametrize(
    ("arguments", "diagnostic"),
    [
        ({"transaction_ids": "CANARY-ID-VALUE"}, "transaction_ids: type"),
        ({"transaction_ids": ["CANARY-ID-VALUE", "CANARY-ID-VALUE"]},
         "transaction_ids: uniqueItems"),
        ({"transaction_ids": [""]}, "transaction_ids.0: minLength"),
        ({"transaction_ids": [{"CANARY-KEY": "CANARY-VALUE"}]}, "transaction_ids.0: type"),
        ({"CANARY-KEY": "CANARY-VALUE"}, "unexpected property"),
    ],
)
def test_invalid_verify_arguments_never_echo_submitted_values_through_the_executor(
    arguments, diagnostic,
):
    """The real executor's schema errors for blind_sqli_verify name the schema rule only: no
    submitted value or undeclared key (a canary) reaches the model or the audit log."""
    from base_harness.config import PolicyConfig, ToolLimits
    from base_harness.policy import DefaultPolicyGuard
    from base_harness.tools import DefaultToolExecutor, ToolRegistry
    from base_harness.types import ToolCall, ToolStatus

    case = case_for()
    rows = records_for(case)
    store = TransactionStore()
    for row in rows:
        store.add("run", copy.deepcopy(row))
    registry = ToolRegistry()
    registry.register_all(blind_sqli_tools(store))
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(PolicyConfig()), ToolLimits())
    assert not registry.get("blind_sqli_plan").handler(case, ToolContext("run", "plan")).is_error
    ids = frozenset(row["transaction_id"] for row in rows)

    rejected = executor.execute(
        ToolCall("v0", "blind_sqli_verify", arguments), ToolContext("run", "v0", ids),
    )
    assert rejected.status is ToolStatus.INVALID_ARGS and not rejected.findings
    assert "CANARY" not in rejected.content
    assert diagnostic in rejected.content
    # Paired: the valid call through the same executor still verifies.
    accepted = executor.execute(
        ToolCall("v1", "blind_sqli_verify", {}), ToolContext("run", "v1", ids),
    )
    assert accepted.status is ToolStatus.OK and accepted.findings
