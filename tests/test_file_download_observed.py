"""Observed authenticated attachments flow through discovery, plan, and review."""

import json

from jsonschema import Draft202012Validator

from base_harness.config import ToolLimits
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.file_download.observed import (
    ObservedDownloadCase,
    TraversalProfile,
    evaluate_observed,
)
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, Verdict


def _record(cid: str, url: str, *, auth_id: str = "auth-1", media: str = "application/pdf"):
    return {
        "run_id": "worker-1",
        "transaction_id": cid,
        "request": {
            "method": "GET",
            "url": url,
            "headers": [],
            "body": {"state": "not_applicable", "text": "", "truncated": False},
            "auth_context_id": auth_id,
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Content-Type", "value": media}],
            "body": {"state": "captured", "text": "\ufffdPDF", "bytes": 4, "truncated": False},
        },
        "execution": {"error": None, "timeout": False},
    }


def test_observed_authenticated_download_is_planned_and_reviewed():
    store = TransactionStore()
    specs = {tool.name: tool for tool in default_tools(store, ToolLimits())}
    seed = _record("seed", "https://example.test/attachments/normal.pdf")
    store.add("worker-1", seed)
    context = ToolContext("worker-1", "find", frozenset({"seed"}))
    found = specs["file_download_find_candidates"].handler({"transaction_ids": ["seed"]}, context)
    candidate = json.loads(found.content)["candidates"][0]
    assert candidate["baseline_transaction_id"] == "seed"
    assert candidate["possible_inputs"][0]["path_segment_index"] == 2
    assert candidate["possible_inputs"][0]["parameter"] is None

    args = {
        "baseline_transaction_id": "seed",
        "mutation_location": "path_segment",
        "path_segment_index": 2,
        "probe_values": ["../normal.pdf"],
    }
    Draft202012Validator(specs["file_download_plan"].parameters).validate(args)
    assert not Draft202012Validator(specs["file_download_plan"].parameters).is_valid(
        {**args, "normal_marker": "not-applicable"}
    )
    planned = specs["file_download_plan"].handler(args, context)
    assert not planned.is_error
    requests = json.loads(planned.content)["requests"]
    assert requests[1]["url"].endswith("/attachments/..%2Fnormal.pdf")
    assert all(item["auth_context_id"] == "auth-1" for item in requests)

    http_schema = Draft202012Validator(specs["http_request"].parameters)
    for index, request in enumerate(requests, start=1):
        http_schema.validate({key: value for key, value in request.items() if key != "role"})
        store.add("worker-1", _record(f"http-{index}", request["url"]))
    ids = ["seed", "http-1", "http-2", "http-3"]
    verified = specs["file_download_verify"].handler(
        {"transaction_ids": ids}, ToolContext("worker-1", "verify", frozenset(ids))
    )
    assert not verified.is_error
    assert verified.findings[0].verdict is Verdict.REVIEW
    assert verified.findings[0].reason_code == "OBSERVED_DOWNLOAD_REQUIRES_CONTROLLED_FILE"
    assert [
        ref.call_id for ref in verified.findings[0].evidence if ref.field == "/response/status"
    ] == ids
    assert "bytes=4" in verified.findings[0].rationale
    assert "content_type=application/pdf" in verified.findings[0].rationale


def test_observed_plan_rejects_unseen_or_non_download_evidence():
    store = TransactionStore()
    specs = {tool.name: tool for tool in default_tools(store, ToolLimits())}
    args = {
        "baseline_transaction_id": "seed",
        "mutation_location": "path_segment",
        "path_segment_index": 2,
        "probe_values": ["../normal.pdf"],
    }
    store.add("worker-1", _record("seed", "https://example.test/attachments/normal.pdf"))
    assert specs["file_download_plan"].handler(args, ToolContext("worker-1", "plan")).is_error
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    assert (
        specs["file_download_plan"]
        .handler({**args, "probe_values": ["../unrelated.pdf"]}, context)
        .is_error
    )
    store.get("worker-1", "seed")["response"]["headers"][0]["value"] = "text/html"
    assert specs["file_download_plan"].handler(args, context).is_error
    found = specs["file_download_find_candidates"].handler({"transaction_ids": ["seed"]}, context)
    assert json.loads(found.content)["candidates"] == []
    store.get("worker-1", "seed")["response"]["status"] = 404
    found = specs["file_download_find_candidates"].handler({"transaction_ids": ["seed"]}, context)
    assert json.loads(found.content)["rejected"] == [
        {"transaction_id": "seed", "status": 404, "reason": "not_successful_get_download"}
    ]


def test_observed_directory_selector_accepts_only_same_path_variations():
    store = TransactionStore()
    specs = {tool.name: tool for tool in default_tools(store, ToolLimits())}
    store.add(
        "worker-1",
        _record(
            "seed", "https://example.test/api/download?file_path=/public/docs/&file_name=normal.pdf"
        ),
    )
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    args = {
        "baseline_transaction_id": "seed",
        "mutation_location": "query",
        "parameter": "file_path",
        "probe_values": ["/public/docs/./", "/public//docs/"],
    }
    assert not specs["file_download_plan"].handler(args, context).is_error
    other_run = ToolContext("worker-2", "plan", frozenset({"seed"}))
    assert specs["file_download_plan"].handler(args, other_run).is_error

    different_store = TransactionStore()
    different_store.add("worker-1", store.get("worker-1", "seed"))
    other_specs = {tool.name: tool for tool in default_tools(different_store, ToolLimits())}
    assert (
        other_specs["file_download_plan"]
        .handler({**args, "probe_values": ["/private/docs/"]}, context)
        .is_error
    )


def test_observed_verifier_reports_restoration_metadata_difference():
    seed = _record("seed", "https://example.test/attachments/normal.pdf")
    case = ObservedDownloadCase.from_record(
        seed, location="path_segment", parameter="normal.pdf", probe_values=["../normal.pdf"]
    )
    records = [
        seed,
        _record("baseline", case.baseline_url),
        _record("probe", case.probe_url("../normal.pdf")),
        _record("restoration", case.baseline_url),
    ]
    records[-1]["response"]["body"]["bytes"] = 7
    finding = evaluate_observed(case, records, 0)
    assert finding.verdict is Verdict.REVIEW
    assert any("복원 응답" in item for item in finding.missing_evidence)


def test_configured_target_generates_bounded_probes_for_observed_parameter():
    profile = TraversalProfile("/etc/passwd", max_depth=2, expected_markers=("root:", ":0:0:"))
    store = TransactionStore()
    specs = {
        tool.name: tool
        for tool in default_tools(store, ToolLimits(), file_download_profile=profile)
    }
    seed_url = "https://example.test/get?location=/public/docs/&resource=report.pdf&locale=ko"
    store.add("worker-1", _record("seed", seed_url))
    context = ToolContext("worker-1", "plan", frozenset({"seed"}))
    args = {
        "baseline_transaction_id": "seed",
        "mutation_location": "query",
        "parameter": "resource",
    }
    schema = Draft202012Validator(specs["file_download_plan"].parameters)
    schema.validate(args)
    assert not schema.is_valid({**args, "probe_values": ["/etc/passwd"]})
    planned = specs["file_download_plan"].handler(args, context)
    assert not planned.is_error
    requests = json.loads(planned.content)["requests"]
    assert [request["role"] for request in requests] == [
        "baseline",
        "probe",
        "probe",
        "probe",
        "probe",
        "restoration",
    ]
    assert requests[1]["url"].endswith(
        "location=%2Fpublic%2Fdocs%2F&resource=%2Fetc%2Fpasswd&locale=ko"
    )
    assert requests[-1]["url"] == seed_url
    for index, request in enumerate(requests, 1):
        record = _record(f"http-{index}", request["url"])
        if index == 3:
            record["response"]["body"]["text"] = "root:x:0:0:root:/root:/bin/sh"
        store.add("worker-1", record)
    ids = ["seed", *(f"http-{index}" for index in range(1, len(requests) + 1))]
    verified = specs["file_download_verify"].handler(
        {"transaction_ids": ids}, ToolContext("worker-1", "verify", frozenset(ids))
    )
    assert not verified.is_error
    finding = verified.findings[0]
    assert finding.verdict is Verdict.FAIL
    assert finding.reason_code == "TRAVERSAL_TARGET_CONTENT_OBSERVED"
    assert {ref.quote for ref in finding.evidence if ref.field == "/response/body/text"} == {
        "root:",
        ":0:0:",
    }


def test_configured_target_without_matching_content_is_review():
    profile = TraversalProfile("/etc/passwd", expected_markers=("root:", ":0:0:"))
    seed = _record("seed", "https://example.test/get?resource=report.pdf")
    case = ObservedDownloadCase.from_record(
        seed,
        location="query",
        parameter="resource",
        probe_values=list(profile.probes()),
        profile=profile,
    )
    records = [seed] + [
        _record(f"http-{index}", request["url"]) for index, request in enumerate(case.plan(), 1)
    ]
    assert evaluate_observed(case, records, 0).verdict is Verdict.REVIEW
