"""Observed authenticated attachments flow through discovery, plan, and review."""

import json

import pytest
from jsonschema import Draft202012Validator

from base_harness.config import ToolLimits
from base_harness.tools.builtin import default_tools
from base_harness.tools.builtin.file_download.observed import (
    ObservedDownloadCase,
    TraversalProfile,
    evaluate_observed,
)
from base_harness.tools.builtin.file_download.surface import file_download_find_candidates_tool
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
    plan_data = json.loads(planned.content)
    requests = plan_data["requests"]
    assert plan_data["required_http_evidence_count"] == 1 + len(requests)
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


@pytest.mark.parametrize("omitted_step", [1, 3])
def test_omitted_observed_step_is_error_without_finding_then_full_retry_can_verify(
    omitted_step,
):
    profile = TraversalProfile("/etc/passwd", max_depth=2, expected_markers=("root:", ":0:0:"))
    store = TransactionStore()
    specs = {
        tool.name: tool
        for tool in default_tools(store, ToolLimits(), file_download_profile=profile)
    }
    args = {
        "baseline_transaction_id": "seed",
        "mutation_location": "query",
        "parameter": "resource",
    }
    url = "https://example.test/download?resource=report.pdf"
    for worker, omit in (("worker-1", omitted_step), ("worker-2", None)):
        seed = _record("seed", url)
        seed["run_id"] = worker
        store.add(worker, seed)
        context = ToolContext(worker, "plan", frozenset({"seed"}))
        planned = specs["file_download_plan"].handler(args, context)
        assert not planned.is_error
        requests = json.loads(planned.content)["requests"]
        ids = ["seed"]
        for index, request in enumerate(requests, 1):
            if index == omit:
                continue
            record = _record(f"http-{index}", request["url"])
            record["run_id"] = worker
            if index == len(requests) - 1:
                record["response"]["body"]["text"] = "root:x:0:0:root:/root:/bin/sh"
            store.add(worker, record)
            ids.append(record["transaction_id"])
        result = specs["file_download_verify"].handler(
            {"transaction_ids": ids}, ToolContext(worker, "verify", frozenset(ids))
        )
        if omit is not None:
            assert result.is_error and result.findings == ()
            assert json.loads(result.content)["error"] == "incomplete_download_plan"
        else:
            assert not result.is_error
            assert result.findings[0].verdict is Verdict.FAIL


def test_conclusive_download_verification_skips_equivalent_attachment_in_same_run():
    profile = TraversalProfile("/etc/passwd", max_depth=1, expected_markers=("root:", ":0:0:"))
    store = TransactionStore()
    specs = {
        tool.name: tool
        for tool in default_tools(store, ToolLimits(), file_download_profile=profile)
    }
    first = "https://host.test/api/items/11111111-1111-4111-8111-111111111111/download?folder=/uploads/&resource=first.png"
    second = "https://host.test/api/items/22222222-2222-4222-8222-222222222222/download?folder=/uploads/&resource=second.jpg"
    store.bind_worker("worker-1", "planner-run", "first")
    store.bind_worker("worker-2", "planner-run", "second")
    seed = _record("seed", first)
    store.add("worker-1", seed)
    first_ctx = ToolContext("worker-1", "find", frozenset({"seed"}))
    assert json.loads(
        specs["file_download_find_candidates"].handler(
            {"transaction_ids": ["seed"]}, first_ctx
        ).content
    )["candidates"]
    args = {
        "baseline_transaction_id": "seed",
        "mutation_location": "query",
        "parameter": "resource",
    }
    planned = specs["file_download_plan"].handler(args, first_ctx)
    assert not planned.is_error
    requests = json.loads(planned.content)["requests"]
    ids = ["seed"]
    for index, request in enumerate(requests, 1):
        cid = f"http-{index}"
        record = _record(cid, request["url"])
        if index == 3:
            record["response"]["body"]["text"] = "root:x:0:0:root:/root:/bin/sh"
        store.add("worker-1", record)
        ids.append(cid)
    verified = specs["file_download_verify"].handler(
        {"transaction_ids": ids}, ToolContext("worker-1", "verify", frozenset(ids))
    )
    assert verified.findings[0].verdict is Verdict.FAIL

    duplicate = _record("second-seed", second)
    duplicate["run_id"] = "worker-2"
    store.add("worker-2", duplicate)
    second_ctx = ToolContext("worker-2", "find", frozenset({"second-seed"}))
    found = json.loads(
        specs["file_download_find_candidates"].handler(
            {"transaction_ids": ["second-seed"]}, second_ctx
        ).content
    )
    assert found["candidates"] == []
    assert found["rejected"] == [
        {"transaction_id": "second-seed", "reason": "equivalent_surface_already_verified"}
    ]
    assert specs["file_download_plan"].handler(
        {**args, "baseline_transaction_id": "second-seed"}, second_ctx
    ).is_error

    different_auth = _record("other-auth", second, auth_id="another-user")
    different_auth["run_id"] = "worker-2"
    store.add("worker-2", different_auth)
    auth_ctx = ToolContext("worker-2", "find", frozenset({"other-auth"}))
    assert json.loads(
        specs["file_download_find_candidates"].handler(
            {"transaction_ids": ["other-auth"]}, auth_ctx
        ).content
    )["candidates"]

    different_shape = _record("other-shape", second + "&mode=preview")
    different_shape["run_id"] = "worker-2"
    store.add("worker-2", different_shape)
    shape_ctx = ToolContext("worker-2", "find", frozenset({"other-shape"}))
    assert json.loads(
        specs["file_download_find_candidates"].handler(
            {"transaction_ids": ["other-shape"]}, shape_ctx
        ).content
    )["candidates"]


def test_review_does_not_cover_later_download_attachment():
    from base_harness.tools.builtin.file_download.coverage import (
        VerifiedDownloadSurfaces,
        surface_keys,
    )

    store = TransactionStore()
    store.bind_worker("worker-1", "planner-run", "first")
    store.bind_worker("worker-2", "planner-run", "second")
    first = _record(
        "first", "https://host.test/items/11111111-1111-4111-8111-111111111111/download?file=a.png"
    )
    second = _record(
        "second", "https://host.test/items/22222222-2222-4222-8222-222222222222/download?file=b.jpg"
    )
    second["run_id"] = "worker-2"
    store.add("worker-2", second)
    coverage = VerifiedDownloadSurfaces()
    coverage.mark(store, "worker-1", *surface_keys(first, "query", "file"), "REVIEW")
    tool = file_download_find_candidates_tool(store, coverage)
    result = tool.handler(
        {"transaction_ids": ["second"]}, ToolContext("worker-2", "find", frozenset({"second"}))
    )
    assert json.loads(result.content)["candidates"]


def test_pass_covers_only_checked_selector_and_never_another_run():
    from base_harness.tools.builtin.file_download.coverage import (
        VerifiedDownloadSurfaces,
        surface_keys,
    )

    store = TransactionStore()
    store.bind_worker("worker-1", "first-run", "first")
    store.bind_worker("worker-2", "first-run", "second")
    store.bind_worker("worker-3", "other-run", "third")
    url = "https://host.test/download?folder=/uploads/&resource=report.pdf"
    record = _record("seed", url)
    coverage = VerifiedDownloadSurfaces()
    coverage.mark(store, "worker-1", *surface_keys(record, "query", "resource"), "PASS")
    route, resource = surface_keys(record, "query", "resource")
    _, folder = surface_keys(record, "query", "folder")
    assert coverage.covered(store, "worker-2", route, resource)
    assert not coverage.covered(store, "worker-2", route, folder)
    assert not coverage.covered(store, "worker-3", route, resource)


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


def test_plan_error_echoes_only_allowlisted_static_messages():
    """B10: a urlsplit error quotes the netloc; only the known constant messages are echoed."""
    store = TransactionStore()
    specs = {tool.name: tool for tool in default_tools(store, ToolLimits())}
    plan = specs["file_download_plan"]
    store.add("worker-1", _record("leaky", "https://secret-host\u2100.internal/attachments/a.pdf"))
    store.add("worker-1", _record("seed", "https://example.test/attachments/normal.pdf"))
    context = ToolContext("worker-1", "plan", frozenset({"leaky", "seed"}))
    args = {
        "baseline_transaction_id": "leaky",
        "mutation_location": "path_segment",
        "path_segment_index": 2,
        "probe_values": ["../normal.pdf"],
    }
    leaked = plan.handler(args, context)
    assert leaked.is_error
    assert leaked.content == "Invalid observed download evidence or selector"
    assert "secret-host" not in leaked.content
    # Paired allow: the constant diagnostics still reach the model.
    index = plan.handler({**args, "baseline_transaction_id": "seed", "path_segment_index": 9},
                         context)
    assert index.content == (
        "Invalid observed download evidence or selector: Invalid path segment index. "
        'Valid selectors for this baseline: [{"mutation_location": "path_segment", '
        '"path_segment_index": 2}]'
    )
    # A selector mismatch on an uninspectable URL lists nothing and never quotes the host.
    leaky_index = plan.handler({**args, "path_segment_index": 9}, context)
    assert leaky_index.content == "Invalid observed download evidence or selector"
    probes = plan.handler(
        {**args, "baseline_transaction_id": "seed", "probe_values": ["../unrelated.pdf"]}, context
    )
    assert probes.content == (
        "Invalid observed download evidence or selector: "
        "Use 1..8 bounded variations of the observed file value"
    )


def test_selector_error_allowlist_names_only_messages_the_code_raises():
    from pathlib import Path

    from base_harness.tools.builtin.file_download import plan as plan_module

    root = Path(plan_module.__file__).parent
    sources = {name: (root / name).read_text(encoding="utf-8")
               for name in ("observed.py", "surface.py", "case.py", "plan.py")}
    for message in plan_module._PUBLIC_SELECTOR_ERRORS:
        assert any(
            f'raise ValueError("{message}")' in text or f'error = "{message}"' in text
            for text in sources.values()
        ), message
