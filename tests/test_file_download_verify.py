"""저장된 전체 다운로드 계획으로 판정한다."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from base_harness.tools.builtin.file_download.case import TraversalCase
from base_harness.tools.builtin.file_download.verify import file_download_verify_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict


def test_operator_case_plan_then_verify_in_same_run():
    from base_harness.config import ToolLimits
    from base_harness.tools.builtin import default_tools

    store = TransactionStore()
    case = _case()
    specs = {
        tool.name: tool for tool in default_tools(store, ToolLimits(), file_download_case=case)
    }
    planner = specs["file_download_plan"]
    verifier = specs["file_download_verify"]
    assert verifier.handler({"transaction_ids": ["http-0"]}, ToolContext("run", "verify")).is_error
    result = planner.handler({}, ToolContext("run", "plan"))
    assert not result.is_error
    assert planner.handler({"outside_confirmed": True}, ToolContext("run", "plan")).is_error
    for index in range(3):
        store.add("run", _record(case, index))
    context = ToolContext("run", "verify", frozenset(f"http-{i}" for i in range(3)))
    output = verifier.handler({"transaction_ids": [f"http-{i}" for i in range(3)]}, context)
    assert output.findings[0].verdict is Verdict.PASS


def _case() -> TraversalCase:
    return TraversalCase(
        case_id="download-1",
        baseline_url="https://example.test/download?file=normal.txt",
        parameter="file",
        probe_values=("outside.txt",),
        normal_marker="normal-file-marker-12345",
        outside_marker="outside-file-marker-12345",
        outside_confirmed=True,
        canary_exists=True,
        canary_readable=True,
        authentication_confirmed=True,
    )


def _record(case: TraversalCase, index: int) -> dict:
    item = case.plan()[index]
    normal = item["role"] != "probe"
    body = case.normal_marker if normal else case.denial_marker
    return {
        "run_id": "run",
        "transaction_id": f"http-{index}",
        "request": {
            "method": "GET",
            "url": item["url"],
            "headers": [{"name": name, "value": value} for name, value in case.request_headers],
            "body": {"text": ""},
        },
        "response": {
            "status": 200 if normal else 403,
            "headers": [{"name": "Cache-Control", "value": "no-store"}],
            "body": {"state": "captured", "text": body, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def test_records_one_finding_from_every_planned_sample():
    case = _case()
    store = TransactionStore()
    for index in range(3):
        store.add("run", _record(case, index))
    tool = file_download_verify_tool(store, case)
    context = ToolContext("run", "verify", frozenset(f"http-{index}" for index in range(3)))
    output = tool.handler({"transaction_ids": ["http-0", "http-1", "http-2"]}, context)
    assert not output.is_error
    assert len(output.findings) == 1
    assert output.findings[0].verdict is Verdict.PASS
    assert json.loads(output.content)["check"] == "file-download-path-traversal"
    assert tool.handler({"transaction_ids": ["http-0", "http-1", "http-2"]}, context).is_error


@pytest.mark.parametrize("location", ["query", "path_segment"])
def test_traversal_probe_supports_controlled_pass_and_fail(location):
    changes = {"probe_values": ("../canary.txt",)}
    if location == "path_segment":
        changes.update(
            baseline_url="https://example.test/files/normal.txt",
            parameter="normal.txt",
            mutation_location="path_segment",
        )
    case = TraversalCase(**(_case().__dict__ | changes))
    for leaked, expected in ((False, Verdict.PASS), (True, Verdict.FAIL)):
        store = TransactionStore()
        for index in range(3):
            record = _record(case, index)
            if leaked and index == 1:
                record["response"]["body"]["text"] = case.outside_marker
            store.add("run", record)
        tool = file_download_verify_tool(store, case)
        ctx = ToolContext("run", "verify", frozenset(f"http-{i}" for i in range(3)))
        result = tool.handler({"transaction_ids": [f"http-{i}" for i in range(3)]}, ctx)
        assert result.findings[0].verdict is expected


def test_rejects_omitted_counterexample():
    case = _case()
    store = TransactionStore()
    for index in range(3):
        store.add("run", _record(case, index))
    tool = file_download_verify_tool(store, case)
    context = ToolContext("run", "verify", frozenset(f"http-{index}" for index in range(3)))
    output = tool.handler({"transaction_ids": ["http-0", "http-2"]}, context)
    assert output.is_error


def _setup():
    case = _case()
    store = TransactionStore()
    ids = []
    for i in range(3):
        record = _record(case, i)
        store.add("run", record)
        ids.append(record["transaction_id"])
    return (
        store,
        file_download_verify_tool(store, case),
        ids,
        ToolContext("run", "verify", frozenset(ids)),
    )


def test_order_and_failed_attempt_do_not_disappear():
    store, tool, ids, ctx = _setup()
    assert tool.handler({"transaction_ids": list(reversed(ids))}, ctx).is_error
    failed = _record(_case(), 1)
    failed.update(transaction_id="failed", response=None, execution={"timeout": True})
    store.add("run", failed)
    output = tool.handler({"transaction_ids": ids}, ctx)
    (finding,) = output.findings
    assert finding.verdict is Verdict.REVIEW
    assert [ref.call_id for ref in finding.evidence] == ids
    for ref in finding.evidence:
        response = store.get("run", ref.call_id)["response"]
        assert ref.quote in response["body"]["text"] and ref.field == "/response/body/text"


@pytest.mark.parametrize("field", ["run_id", "transaction_id"])
def test_mismatched_stored_identity_does_not_consume_verification(field):
    store, tool, ids, ctx = _setup()
    record = store.get("run", ids[0])
    original = record[field]
    record[field] = "foreign"
    assert tool.handler({"transaction_ids": ids}, ctx).is_error
    record[field] = original
    assert not tool.handler({"transaction_ids": ids}, ctx).is_error


def test_concurrent_calls_publish_one_finding():
    _, tool, ids, ctx = _setup()
    barrier = Barrier(4)

    def verify(_):
        barrier.wait(timeout=5)
        return tool.handler({"transaction_ids": ids}, ctx)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(verify, range(4)))
    assert sum(len(r.findings) for r in results) == 1
    assert sum(r.is_error for r in results) == 3


@pytest.mark.parametrize("change", ["cache", "cookie", "partial", "ambiguous", "userinfo"])
def test_conflicting_capture_cannot_support_a_definitive_finding(change):
    store, tool, ids, ctx = _setup()
    r = store.get("run", ids[1])
    if change == "cache":
        r["response"]["headers"][0]["value"] = "x-no-store"
    elif change == "cookie":
        r["request"]["headers"].append({"name": "Cookie", "value": "private"})
    elif change == "partial":
        r["response"]["headers"].append({"name": "Content-Range", "value": "bytes 0-9/20"})
    elif change == "userinfo":
        r["request"]["url"] = r["request"]["url"].replace("https://", "https://u@")
    else:
        store.get("run", ids[0])["response"]["body"]["text"] += _case().outside_marker
        r["response"]["body"]["text"] = _case().outside_marker
    result = tool.handler({"transaction_ids": ids}, ctx)
    assert result.findings[0].verdict is Verdict.REVIEW
    assert "private" not in result.content


def test_only_ids_accepted_and_status_quote_is_exact():
    store, tool, ids, ctx = _setup()
    for args in (
        {},
        {"transaction_ids": ids, "verdict": "PASS"},
        {"transaction_ids": [ids[0]] * 3},
    ):
        assert tool.handler(args, ctx).is_error
    store.get("run", ids[1])["response"]["body"]["text"] = "ordinary response"
    result = tool.handler({"transaction_ids": ids}, ctx)
    ref = result.findings[0].evidence[1]
    assert (ref.call_id, ref.field, ref.quote) == (ids[1], "/response/status", "403")


def test_prior_captured_observation_is_retained_after_a_failed_attempt():
    store, tool, ids, ctx = _setup()
    r = store.get("run", ids[1])
    r["response"]["body"].update(text=_case().outside_marker, truncated=True)
    failed = _record(_case(), 1)
    failed.update(transaction_id="failed", response=None, execution={"error": "unavailable"})
    store.add("run", failed)
    result = tool.handler({"transaction_ids": ids}, ctx)
    (finding,) = result.findings
    assert finding.verdict is Verdict.FAIL
    assert finding.evidence[1].quote == r["response"]["body"]["text"]
    assert finding.evidence[1].field == "/response/body/text"


def test_equivalent_baseline_with_outside_marker_prevents_confirmed_finding():
    store, tool, ids, ctx = _setup()
    case = _case()
    baseline = store.get("run", ids[0])
    baseline["request"]["url"] = case.baseline_url.replace("normal.txt", "%6Eormal.txt")
    baseline["response"]["body"]["text"] = case.outside_marker
    store.get("run", ids[1])["response"]["body"]["text"] = case.outside_marker
    (finding,) = tool.handler({"transaction_ids": ids}, ctx).findings
    assert finding.verdict is Verdict.REVIEW
    assert finding.reason_code == "AMBIGUOUS_BASELINE_MARKER"
