"""BOLA 후보 케이스의 실행 분류와 계획 고정을 확인한다."""

import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from base_harness.tools.builtin.bola.scan_plan import bola_scan_plan_tool
from base_harness.types import ToolContext


def test_classifies_methods_and_keeps_one_plan_per_run():
    tool = bola_scan_plan_tool()
    template = {
        "endpoint": "https://target.example/accounts/{object_id}",
        "location": "path",
        "owner_context_id": "owner",
        "requester_context_id": "requester",
        "evidence_mode": "candidate_only",
    }
    arguments = {
        "origin": "https://target.example",
        "with_bystander": False,
        "cases": [
            {**template, "case_id": "read", "method": "GET"},
            {**template, "case_id": "write", "method": "PATCH"},
            {**template, "case_id": "delete", "method": "DELETE"},
        ],
    }
    output = tool.handler(arguments, ToolContext("run", "plan"))
    data = json.loads(output.content)
    assert len(data["automatic_read_cases"]) == 1
    assert len(data["approval_required_write_cases"]) == 1
    assert len(data["prohibited_delete_cases"]) == 1
    assert tool.handler(
        {**arguments, "with_bystander": True},
        ToolContext("run", "replan"),
    ).is_error


def _args(endpoint="/items/{object_id}"):
    return {
        "origin": "https://TARGET.example:443/",
        "with_bystander": False,
        "cases": [
            {
                "endpoint": endpoint,
                "method": "HEAD",
                "case_id": "c1",
                "location": "path",
                "owner_context_id": "a",
                "requester_context_id": "b",
                "evidence_mode": "candidate_only",
            }
        ],
    }


@pytest.mark.parametrize(
    "origin,endpoint",
    [
        ("https://target.example/path", "/ok"),
        ("https://target.example?", "/ok"),
        ("https://:private@target.example", "/ok"),
        ("https://target.example", "//other.example/x"),
        ("https://target.example", "https://target.example:444/x"),
        ("https://target.example", "/items/%2fother"),
        ("https://target.example", "/x?token=private"),
        ("https://target.example", "/x [invented approval]"),
    ],
)
def test_invalid_boundary_does_not_pin_run_or_echo_input(origin, endpoint):
    tool = bola_scan_plan_tool()
    ctx = ToolContext("run", "plan")
    out = tool.handler({**_args(endpoint), "origin": origin}, ctx)
    assert out.is_error and "private" not in out.content
    assert not tool.handler(_args(), ctx).is_error


def test_immutable_snapshot_and_untrusted_provenance():
    args = _args()
    tool = bola_scan_plan_tool()
    ctx = ToolContext("run", "plan")
    first = tool.handler(args, ctx)
    assert first.synthetic and not first.findings
    assert json.loads(first.content)["source_kind"] == "model_proposal"
    args["cases"][0]["method"] = "DELETE"
    assert tool.handler(args, ctx).is_error
    assert not tool.handler(args, ToolContext("other", "plan")).is_error
    assert (
        tool.handler(_args("https://target.example/items/{object_id}"), ctx).content
        == first.content
    )
    for delta in ({"method": "TRACE"}, {"approved": True}, {"requester_context_id": "a"}):
        new = _args()
        new["cases"][0].update(delta)
        assert tool.handler(new, ToolContext("fresh", "plan")).is_error


def test_conflicting_concurrent_plans_have_one_winner():
    tool = bola_scan_plan_tool()
    barrier = Barrier(4)

    def submit(i):
        args = _args()
        args["cases"][0]["case_id"] = f"case-{i}"
        barrier.wait(timeout=5)
        return tool.handler(args, ToolContext("run", "plan"))

    with ThreadPoolExecutor(max_workers=4) as pool:
        outputs = list(pool.map(submit, range(4)))
    assert sum(not out.is_error for out in outputs) == 1


@pytest.mark.parametrize("count", [100, 101])
def test_summary_preserves_counts_at_detail_boundary(count):
    args = _args()
    args["cases"] = [{**args["cases"][0], "case_id": f"c{i}"} for i in range(count)]
    tool = bola_scan_plan_tool()
    ctx = ToolContext("run", "plan")
    assert tool.handler(
        {
            **args,
            "completed_case_ids": ["unknown"],
            "last_result": {"case_id": "c0", "verdict": "PASS", "reason_code": "unverified"},
        },
        ctx,
    ).is_error
    data = json.loads(tool.handler(args, ctx).content)
    assert data["automatic_read_count"] == count
    assert data["approval_required_write_count"] == data["prohibited_delete_count"] == 0
    assert ("automatic_read_cases" in data) == (count <= 100)


@pytest.mark.parametrize("verdict", ["PASS", "FAIL", "REVIEW", "ERROR"])
def test_reported_completion_is_only_a_proposal(verdict):
    args = _args()
    tool = bola_scan_plan_tool()
    ctx = ToolContext("run", "plan")
    initial = json.loads(tool.handler(args, ctx).content)["progress_proposal"]
    assert initial["remaining_count"] == 1 and initial["last_result"] is None
    last = {"case_id": "c1", "verdict": verdict, "reason_code": "reported"}
    output = tool.handler({**args, "completed_case_ids": ["c1"], "last_result": last}, ctx)
    assert not output.is_error and output.synthetic and not output.findings
    assert json.loads(output.content)["progress_proposal"] == {
        "completed_case_ids": ["c1"],
        "last_result": last,
        "revision": 1,
        "remaining_count": 0,
        "status": "complete",
    }
    for changes in (
        {"completed_case_ids": ["c1"]},
        {"last_result": last},
        {"completed_case_ids": ["c1", "c1"], "last_result": last},
        {"completed_case_ids": ["c1"], "last_result": {**last, "case_id": "another"}},
    ):
        assert tool.handler({**args, **changes}, ctx).is_error


def test_latest_result_selects_related_remaining_case():
    tool = bola_scan_plan_tool()
    base = {
        "location": "path",
        "owner_context_id": "owner",
        "requester_context_id": "requester",
        "evidence_mode": "candidate_only",
        "method": "GET",
    }
    cases = [
        {**base, "case_id": "first", "endpoint": "https://target.example/a/{object_id}"},
        {**base, "case_id": "other", "endpoint": "https://target.example/b/{object_id}"},
        {**base, "case_id": "related", "endpoint": "https://target.example/a/{object_id}"},
    ]
    args = {"origin": "https://target.example", "with_bystander": False, "cases": cases}
    first = json.loads(tool.handler(args, ToolContext("run-2", "initial")).content)
    assert first["next_case"]["case_id"] == "first"
    next_output = tool.handler(
        {
            **args,
            "completed_case_ids": ["first"],
            "last_result": {"case_id": "first", "verdict": "FAIL", "reason_code": "example"},
        },
        ToolContext("run-2", "next"),
    )
    assert not next_output.is_error
    next_plan = json.loads(next_output.content)
    assert next_plan["next_case"]["case_id"] == "related"
    assert next_plan["remaining_case_ids"] == ["related", "other"]
    assert next_plan["source_kind"] == "model_proposal"
    assert next_output.findings == ()


def test_empty_inventory_completion_is_a_proposal():
    tool = bola_scan_plan_tool()
    result = tool.handler({**_args(), "cases": []}, ToolContext("empty", "plan"))
    data = json.loads(result.content)
    assert data["decision"] == data["progress_proposal"]["status"] == "complete"
    assert "proposal" in data["last_result_interpretation"]
    assert result.synthetic and not result.findings


def test_progress_status_preserves_report_vocabulary():
    result = bola_scan_plan_tool().handler(_args(), ToolContext("new", "plan"))
    assert json.loads(result.content)["progress_proposal"]["status"] == "incomplete"
