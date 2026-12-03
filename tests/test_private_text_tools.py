"""Offline acceptance contracts for declarative supplied-text capabilities."""

import json
import shutil
import tomllib
from dataclasses import replace
from pathlib import Path
from threading import Barrier

import pytest

from base_harness import worker_profiles as wp
from base_harness.app import Harness, _task_tooling
from base_harness.config import HarnessConfig, ToolLimits
from base_harness.errors import ModelError, ToolRegistrationError
from base_harness.model import ScriptedClient
from base_harness.model.responses import ResponsesAdapter
from base_harness.planner import Planner, PlannerError
from base_harness.run_db import RunDB
from base_harness.text_tools import PrivateTextCatalog, TextTool
from base_harness.tools import ToolRegistry
from base_harness.types import (
    REVIEW_TOOL_NAMES,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    StopReason,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolSpec,
    ToolStatus,
)

BASE = "text_compare_documents"
TIGHT = "text_compare_tight"
PROFILE = "tight_comparison"
ARGS = {"before": "KEEP\nold\nTAIL", "after": "KEEP\nnew\nTAIL"}


def write(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")


def update(path, /, **changes):
    write(path, json.loads(path.read_text()) | changes)


@pytest.fixture
def tree(tmp_path, monkeypatch):
    root = tmp_path / "_assets"
    for name in ("profiles", "text_tools", "skills"):
        shutil.copytree(wp.ROOT / name, root / name)
    monkeypatch.setattr(wp, "ROOT", root)
    return root


@pytest.fixture
def extension(tree):
    manifest = tree / "text_tools/unrelated-filename.json"
    profile = tree / "profiles/workers/tight.json"
    shutil.copy(tree / "text_tools/compare_documents.json", manifest)
    update(manifest, id=TIGHT, options={"context_lines": 0}, eligible_profiles=[PROFILE])
    shutil.copy(tree / "profiles/workers/document_comparison.json", profile)
    update(profile, id=PROFILE, private_tools=[TIGHT])
    return manifest, profile


def text(s):
    return ModelResponse(Message("assistant", s), FinishReason.STOP)


def call(name, args=ARGS):
    return ModelResponse(
        Message("assistant", tool_calls=(ToolCall("diff", name, args),)), FinishReason.TOOL_CALLS
    )


def task(profile, **changes):
    return (
        dict(
            id=profile,
            profile_id=profile,
            task="Compare supplied revisions",
            instructions="Report changes.",
            tools=[],
            max_steps=3,
            max_tool_calls=2,
        )
        | changes
    )


def decision(*tasks, keep_tools=False):
    return text(
        json.dumps(
            dict(
                action="continue" if tasks else "complete",
                summary="Review",
                intents=[
                    dict(
                        {k: v for k, v in t.items() if keep_tools or k != "tools"},
                        intent="compare",
                    )
                    for t in tasks
                ],
                **({} if tasks else {"proposed_outcome": "achieved"}),
            )
        )
    )


@pytest.mark.parametrize(("profile", "tool"), [(PROFILE, TIGHT), ("document_comparison", BASE)])
@pytest.mark.parametrize("iterative", [False, True])
def test_json_only_extension(extension, tmp_path, profile, tool, iterative):
    digest = wp.load_snapshot().digest
    model = ScriptedClient([call(tool), text("Changed old to new.")])
    h = Harness(HarnessConfig(log_dir=tmp_path / "runs"), model=model, tools=[])
    if iterative:
        planner = ScriptedClient([decision(task(profile)), decision()])
        result = h.run_iterative("compare", planner_model=planner)
        output = result.worker_artifacts[profile]
        assert digest in json.dumps(RunDB(Path(result.events_path)).events(result.run_id)[0])
    else:
        planner = ScriptedClient([text(json.dumps({"tasks": [task(profile)]}))])
        plan = h.plan("compare", planner_model=planner)
        output = h.run_plan(plan).outputs[profile]
    assert len(model.calls) == 2
    messages, schemas = model.calls[1]
    assert [s["function"]["name"] for s in schemas] == [tool]
    assert "-old\n+new" in messages[-1].content
    assert (" KEEP" in messages[-1].content) == (tool == BASE)
    prompts = " ".join(m.content for messages, _ in planner.calls for m in messages)
    if iterative:
        # The profile card lists the profile's own (private) tool id; the planner selects none.
        assert digest in prompts and tool in prompts
    else:
        assert digest in prompts and BASE not in prompts and TIGHT not in prompts
    assert schemas[0]["function"]["description"] not in prompts
    start = json.loads(Path(output.log_path).read_text().splitlines()[0])
    assert start["data"]["capability_digest"] == digest


@pytest.mark.parametrize(
    "changes",
    [
        {"operation": "regex_replace"},
        {"operation": []},
        {"options": {"context_lines": 11}},
        {"options": {"context_lines": -1}},
        {"options": {"context_lines": 1.0}},
        {"options": {"context_lines": True}},
        {"options": {"context_lines": "0"}},
        {"options": {"context_lines": 0, "next": BASE}},
        {"options": {}},
        {"path": "/tmp/file"},
        {"schema_version": True},
        {"input_max_chars": 8193},
        {"input_max_chars": False},
        {"description": "x" * 201},
        {"description": "one\ntwo"},
        {"description": "token=sample"},
        {"id": "http_request"},
        {"id": REVIEW_TOOL_NAMES[0]},
        {"id": "text_Upper"},
        {"id": "text_" + "a" * 41},
        {"id": BASE},
        {"eligible_profiles": ["general"]},
        {"eligible_profiles": ["reporting_audit"]},
        {"eligible_profiles": ["unknown"]},
    ],
)
def test_invalid_manifest_prevents_run(extension, tmp_path, changes):
    path, _ = extension
    update(path, **changes)
    model = ScriptedClient([])
    root = tmp_path / "runs"
    with pytest.raises(ValueError):
        Harness(HarnessConfig(log_dir=root), model=model, tools=[]).run_iterative("compare")
    assert not model.calls and not list(root.glob("*"))


@pytest.mark.parametrize(
    "payload", [b'{"id":1,"id":2}', b'{"x":NaN}', b'{"x":Infinity}', b"\xff", b" " * 16385]
)
def test_bad_bytes(extension, payload):
    path, _ = extension
    path.write_bytes(payload)
    with pytest.raises(ValueError, match=path.name):
        wp.load_snapshot()


@pytest.mark.parametrize("value", [None, "", TIGHT, {}, [TIGHT, TIGHT], ["unknown"], [BASE]])
def test_invalid_selections(extension, value):
    _, profile = extension
    update(profile, private_tools=value)
    with pytest.raises(ValueError, match=profile.name):
        wp.load_snapshot()


@pytest.mark.parametrize("archive", [True, False])
def test_reserved_prefix(archive):
    with pytest.raises(ToolRegistrationError, match="reserved"):
        ToolRegistry(allow_run_archive=archive).register(ToolSpec("text_anything", "", {}, None))


def test_two_sided_order_bounds_and_scoped_executor(tree, extension, tmp_path):
    manifest, profile = extension
    default = tree / "text_tools/compare_documents.json"
    update(default, eligible_profiles=["document_comparison", PROFILE])
    update(manifest, input_max_chars=8)
    h = Harness(HarnessConfig(log_dir=tmp_path), model=ScriptedClient([]), tools=[])

    def tooling(budget):
        snap = wp.load_snapshot()
        return _task_tooling(snap, snap.profiles[PROFILE], (), budget, h._registry, h._executor)

    assert tooling(1)[0].names() == [TIGHT]
    update(profile, private_tools=[TIGHT, BASE])
    catalog, executor = tooling(1)
    assert [s["function"]["name"] for s in catalog.schemas()] == [TIGHT, BASE]
    another, _ = tooling(1)
    assert another is not catalog and another.get(TIGHT) is not catalog.get(TIGHT)
    catalog.schemas()[0]["function"]["parameters"]["properties"]["before"]["maxLength"] = 9999
    assert executor.guard is h._executor.guard and executor.limits is h._executor.limits
    assert tooling(0)[0].names() == []
    context = ToolContext("run", "call")
    for args in ({"before": "a" * 9, "after": ""}, dict(ARGS, path="extra")):
        assert (
            executor.execute(ToolCall("a", TIGHT, args), context).status == ToolStatus.INVALID_ARGS
        )
    result = executor.execute(ToolCall("b", BASE, {"before": "a" * 8192, "after": ""}), context)
    assert result.status == ToolStatus.OK and not result.truncated
    assert "-" + "a" * 8192 in result.content
    tool = wp.load_snapshot().tools[BASE]
    broken = replace(tool, primitive=replace(tool.primitive, run=lambda *_: {}))
    bad_output = executor.with_catalog(PrivateTextCatalog((broken,))).execute(
        ToolCall("c", BASE, ARGS), context
    )
    assert bad_output.status == ToolStatus.ERROR
    update(profile, allowed_tools=None)
    raw = json.loads(profile.read_text())
    del raw["selection"]
    write(profile, raw)
    with pytest.raises(ValueError, match="eligible profile"):
        wp.load_snapshot()


@pytest.mark.parametrize("after", ["unchanged 🌳", "changed 雪"])
def test_diff_output_boundary_preserves_complete_unicode(after):
    tool = wp.load_snapshot().tools[BASE]
    args = {"before": "unchanged 🌳", "after": after}
    full = tool.primitive.run(args, tool.options)
    changed = args["before"] != after
    assert ("-unchanged 🌳\n+changed 雪" in full) == changed

    raw = ToolResult("id", BASE, ToolStatus.OK, full)

    for cap in (len(full), len(full) + 1):
        assert PrivateTextCatalog.limit_output(raw, cap) == raw
    notice = "\n[truncated: incomplete text tool output]"
    if changed:
        for cap in (len(full) - 1, len(notice)):
            result = PrivateTextCatalog.limit_output(raw, cap)
            assert result.truncated and result.content == full[: cap - len(notice)] + notice
    for cap in (0, 1, min(len(full), len(notice)) - 1):
        result = PrivateTextCatalog.limit_output(raw, cap)
        assert result.status == ToolStatus.ERROR and "limit too small" in result.content


@pytest.mark.parametrize(
    ("executor_limit", "iterative"),
    [
        (None, True),
        (None, False),
        (24_618, False),
        (24_617, False),
        (20_000, False),
        (4096, False),
        (32, False),
        (1, False),
    ],
)
def test_worker_diff_reaches_model_request(executor_limit, iterative, tmp_path):
    args = {key: "\n".join([line] * 4096) for key, line in [("before", "α"), ("after", "β")]}
    expected = (
        "--- before\n+++ after\n@@ -1,4096 +1,4096 @@\n" + "-α\n" * 4096 + "+β\n" * 4095 + "+β"
    )
    assert len(expected) == 24_618
    limits = ToolLimits() if executor_limit is None else ToolLimits(max_output_chars=executor_limit)
    config = HarnessConfig(log_dir=tmp_path, tools=limits)
    # The provider, not a guessed character budget, can reject a complete continuation.
    reject = executor_limit is None and not iterative
    reply = ModelError("context_length_exceeded") if reject else text("done")
    worker = ScriptedClient([call(BASE, args), reply])
    h = Harness(
        config,
        model=worker,
        tools=[],
    )
    work = task("document_comparison")
    if iterative:
        planner = ScriptedClient([decision(work), decision()])
        result = h.run_iterative("compare", planner_model=planner).worker_artifacts[work["id"]]
    else:
        planner = ScriptedClient([text(json.dumps({"tasks": [work]}))])
        result = h.run_plan(h.plan("compare", planner_model=planner)).outputs[work["id"]]
    messages, schemas = worker.calls[1]
    message = messages[-1]
    wire = ResponsesAdapter(config.model, None).payload(messages, schemas)["input"][-1]
    assert wire == {"type": "function_call_output", "call_id": "diff", "output": message.content}
    if reject:
        assert result.result.stop_reason == StopReason.MODEL_ERROR
        assert result.result.error == "context_length_exceeded"
    else:
        assert result.result.stop_reason == StopReason.COMPLETED
    if executor_limit is None or executor_limit >= len(expected):
        assert "\n" + expected + "\n" in message.content and "[truncated:" not in message.content
    elif executor_limit >= 41:
        marker = "\n[truncated: incomplete text tool output]"
        assert "\n" + expected[: executor_limit - len(marker)] + marker + "\n" in message.content
    else:
        assert "status=error" in message.content and "limit too small" in message.content


def test_default_public_output_limit_unchanged(tmp_path):
    worker = ScriptedClient([call("public_echo", {}), text("done")])
    spec = ToolSpec("public_echo", "Synthetic output", {"type": "object"}, lambda *_: "x" * 20001)
    h = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[spec])
    # Custom tools make the general worker unrestricted; the planner selects no tools.
    planner = ScriptedClient([decision(task("general")), decision()])
    h.run_iterative("echo", planner_model=planner)
    assert "\n" + "x" * 20000 + "\n[truncated: 1 chars dropped]\n" in worker.calls[1][0][-1].content


def test_escapes_and_packaging(tree, tmp_path):
    conf = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())
    targets = conf["tool"]["hatch"]["build"]["targets"]
    assert targets["wheel"]["force-include"]["text_tools"] == "base_harness/_assets/text_tools"
    assert "text_tools" in targets["sdist"]["include"]
    assert BASE in wp.load_snapshot().tools
    path = tree / "text_tools/compare_documents.json"
    outside = tmp_path / path.name
    path.rename(outside)
    path.symlink_to(outside)
    with pytest.raises(ValueError, match="inside capability"):
        wp.load_snapshot()
    path.unlink()
    path.parent.rmdir()
    path.parent.symlink_to(tmp_path)
    with pytest.raises(ValueError, match="fixed capability"):
        wp.load_snapshot()


def test_forged_selections_and_stale_plan(extension, tmp_path):
    manifest, _ = extension
    worker = ScriptedClient([])
    h = Harness(HarnessConfig(log_dir=tmp_path / "runs"), model=worker, tools=[])
    planner = Planner(worker, ToolRegistry())
    forged = task(PROFILE, tools=[TIGHT])
    with pytest.raises(PlannerError):
        planner.parse("compare", json.dumps({"tasks": [forged]}))
    with pytest.raises(PlannerError):
        planner.parse_decision("compare", decision(forged, keep_tools=True).message.content)
    with pytest.raises(PlannerError):
        planner.decide(ObjectiveSpec("compare", constraints=RunConstraints(planner_tools=(TIGHT,))))
    plan = planner.parse("compare", json.dumps({"tasks": [task(PROFILE)]}))
    update(manifest, options={"context_lines": 9})
    with pytest.raises(PlannerError, match="snapshot changed"):
        h.run_plan(plan)
    assert not worker.calls


@pytest.fixture
def invoked(monkeypatch):
    """Count actual handler entries, independently of model attempts and budget accounting."""
    entries = []
    original = TextTool.spec

    def counted(tool):
        spec = original(tool)

        def handler(args, ctx):
            entries.append((tool.id, ctx.run_id))
            return spec.handler(args, ctx)

        return replace(spec, handler=handler)

    monkeypatch.setattr(TextTool, "spec", counted)
    return entries


def test_zero_budget_and_subsequent_general_do_not_invoke_private(extension, tmp_path, invoked):
    for profile, budget in [(PROFILE, 0), ("general", 2)]:
        worker = ScriptedClient([call(TIGHT), text("done")])
        h = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[])
        plan = h.plan(
            "compare",
            planner_model=ScriptedClient(
                [
                    text(json.dumps({"tasks": [task(profile, max_tool_calls=budget)]})),
                ]
            ),
        )
        output = h.run_plan(plan).outputs[profile]
        assert worker.calls[0][1] == []
        assert output.result.tool_calls == (1 if budget else 0)
    assert invoked == []


def test_iterative_snapshot_and_concurrent_isolation(extension, tmp_path, invoked):
    manifest, profile = extension
    barrier = Barrier(2)

    class PlannerModel(ScriptedClient):
        def complete(self, messages, tools):
            if not self.calls:
                update(manifest, id="text_new")
                update(profile, private_tools=["text_new"])
            return super().complete(messages, tools)

    class Workers:
        def complete(self, messages, tools):
            if messages[-1].role == "user":
                barrier.wait(timeout=5)
                return call(TIGHT)
            return text("Done.")

    planner = PlannerModel([decision(task(PROFILE), task("general")), decision()])
    result = Harness(
        HarnessConfig(capture_model_exchanges=False, log_dir=tmp_path), model=Workers(), tools=[]
    ).run_iterative("compare", planner_model=planner)
    for profile_id, status in [(PROFILE, ToolStatus.OK), ("general", ToolStatus.BLOCKED)]:
        artifact = result.worker_artifacts[profile_id]
        assert artifact.summary.tool_activities[0].status == status
    assert invoked == [(TIGHT, result.worker_artifacts[PROFILE].worker_run_id)]
    assert TIGHT not in wp.load_snapshot().tools
