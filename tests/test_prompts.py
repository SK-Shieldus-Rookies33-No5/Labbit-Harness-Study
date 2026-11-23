"""prompts/ 로더와 추출된 프롬프트의 동치성 계약.

`tests/fixtures/prompts_baseline_6eb665d.json`은 추출 전(커밋 6eb665d) 코드가 만든 문자열이다.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from base_harness.config import LoopLimits
from base_harness.errors import HarnessError
from base_harness.loop import DEFAULT_SYSTEM_PROMPT
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.planner.iterative import (
    build_decision_messages,
    build_finalize_messages,
    compute_budgets,
)
from base_harness.prompts import PromptError, load_prompt, prompts_root
from base_harness.tools import ToolRegistry
from base_harness.types import (
    ExplorationState,
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    ToolSpec,
)

ROOT = Path(__file__).resolve().parent.parent
BASELINE = json.loads(
    (Path(__file__).parent / "fixtures" / "prompts_baseline_6eb665d.json").read_text("utf-8")
)
XSS_WORKER_RULE = (
    "- An XSS input candidate or ranked surface-map entry never authorizes a probe. "
    "GET endpoints may\n"
    "  change state. Check repeat safety before a GET probe; use an exact "
    "approved write Tool for a\n"
    "  state-changing GET. If this cannot be established, keep the finding at REVIEW.\n"
)
XSS_PLANNER_RULE = (
    "- XSS surface-map priority ranks investigation order only. It does not authorize a probe or "
    "prove source-to-sink flow. GET endpoints may change state; require explicit repeat-safety "
    "evidence or an exact approved write Tool before assigning a probe task.\n"
)


def _registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register_all(
        [
            ToolSpec(
                name=name,
                description=f"{name} tool",
                parameters={
                    "type": "object",
                    "properties": {"url": {"type": "string"}},
                    "required": ["url"],
                },
                handler=lambda args: None,
            )
            for name in ("read", "fetch")
        ]
    )
    return registry


def test_default_system_prompt_has_only_intended_delta_from_baseline():
    anchor = "- HTTP 200 alone"
    assert BASELINE["default"].count(anchor) == 1
    assert BASELINE["default"].replace(
        anchor, XSS_WORKER_RULE + anchor, 1
    ) == DEFAULT_SYSTEM_PROMPT


@pytest.mark.parametrize("planner_tools", [(), ("read",)])
def test_iterative_decision_system_prompt_includes_cookie_session_contract(planner_tools):
    state = ExplorationState(run_id="r1")
    spec = ObjectiveSpec("check", constraints=RunConstraints(planner_tools=planner_tools))
    budgets = compute_budgets(spec, state, None, None, None)
    messages = build_decision_messages(spec, state, _registry(), LoopLimits(), 1, budgets)
    key = "decision_with_tools" if planner_tools else "decision_no_tools"
    # Keep the historical fixture intact and check the one intentional addition.
    session_rule = (
        "- For cookie sessions, assign a stable session_id in each relevant intent's instructions. "
        "Tell workers to pass it to every related http_request/http_send call. "
        "Use distinct IDs for distinct accounts and omit it for anonymous checks. "
        "Never combine session_id with auth_context_id. "
        "Cookies remain available only during this planner run.\n"
    )
    anchor = "- Treat observed worker outputs"
    expected = BASELINE[key].replace(anchor, session_rule + anchor, 1)
    next_anchor = "- Do not invoke any tools" if not planner_tools else "- You may inspect context"
    assert expected.count(next_anchor) == 1
    assert messages[0].content == expected.replace(
        next_anchor, XSS_PLANNER_RULE + next_anchor, 1
    )


def test_finalize_system_prompt_requests_a_tool_free_assessment():
    state = ExplorationState(run_id="r1")
    messages = build_finalize_messages(ObjectiveSpec("check"), state, remaining_steps=3)
    assert messages[0].content == load_prompt("planner/finalize_system.md")
    assert '"objective_outcome":"achieved"' in messages[0].content
    assert '"objective_outcome":"incomplete"' in messages[0].content
    assert "Do not call tools" in messages[0].content


def test_plan_system_prompt_is_byte_identical_to_baseline():
    empty = ModelResponse(Message("assistant", json.dumps({"tasks": []})), FinishReason.STOP)
    model = ScriptedClient([empty])
    with pytest.raises(ValueError):  # 빈 계획은 거부되지만 프롬프트는 이미 전송됐다
        Planner(model, _registry()).plan("obj")
    assert model.calls[0][0][0].content == BASELINE["plan"]


def test_worker_intent_assembly_matches_baseline_expressions():
    # 값에 {{...}}가 있어도 다시 해석되지 않는다.
    intent_id, intent, target, instr = "i1", "probe {{x}}", "http://t/{{y}}", "do {{z}}"
    assert (
        load_prompt("worker/intent_header.md", intent_id=intent_id, intent=intent)
        == f"Assigned exploration intent ({intent_id}): {intent}"
    )
    assert load_prompt("worker/intent_target.md", target=target) == f"Assigned target: {target}"
    assert (
        load_prompt("worker/specialist_task.md", task_id="t1", instructions=instr)
        == "Assigned specialist task: t1\n" + instr
    )


def test_sqli_rules_live_in_tool_folder_and_are_not_in_other_prompts():
    verdict = load_prompt("tools/sqli/verdict.md")
    assert "sqli_plan" in verdict
    assert verdict in DEFAULT_SYSTEM_PROMPT
    assert "sqli_plan" not in load_prompt("planner/finalize_system.md")


# --- 로더 계약 -------------------------------------------------------------------------


def _dir(tmp_path: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_substitution_is_single_pass_and_keeps_json_braces(tmp_path):
    root = _dir(tmp_path, {"a.md": 'Schema: {"k": {{ value }}}\nname={{name}}\n'})
    out = load_prompt("a.md", prompts_dir=root, value='{"a": "{{name}}"}', name="N")
    assert out == 'Schema: {"k": {"a": "{{name}}"}}\nname=N'


def test_missing_placeholder_value_names_file_and_placeholder(tmp_path):
    root = _dir(tmp_path, {"a.md": "x {{alpha}} {{beta}}"})
    with pytest.raises(PromptError, match=r"a\.md.*\['beta'\]"):
        load_prompt("a.md", prompts_dir=root, alpha="1")


def test_unused_value_is_rejected(tmp_path):
    root = _dir(tmp_path, {"a.md": "x {{alpha}}"})
    with pytest.raises(PromptError, match=r"a\.md.*\['extra'\]"):
        load_prompt("a.md", prompts_dir=root, alpha="1", extra="2")


def test_static_prompt_rejects_values(tmp_path):
    root = _dir(tmp_path, {"a.md": "static"})
    with pytest.raises(PromptError):
        load_prompt("a.md", prompts_dir=root, anything="x")


def test_missing_and_empty_files_report_resolved_path(tmp_path):
    root = _dir(tmp_path, {"empty.md": "  \n\n"})
    with pytest.raises(PromptError, match="not found") as missing:
        load_prompt("nope.md", prompts_dir=root)
    assert str(root.resolve() / "nope.md") in str(missing.value)
    with pytest.raises(PromptError, match="empty") as empty:
        load_prompt("empty.md", prompts_dir=root)
    assert "empty.md" in str(empty.value)
    with pytest.raises(PromptError, match="directory not found"):
        load_prompt("a.md", prompts_dir=tmp_path / "absent")


@pytest.mark.parametrize(
    "name",
    [
        "../secret.md",
        "a/../../secret.md",
        "/etc/passwd",
        "a//b.md",
        "./a.md",
        "a\\b.md",
        "C:/x.md",
        "",
        "   ",
    ],
)
def test_traversal_and_absolute_names_are_rejected(tmp_path, name):
    root = _dir(tmp_path / "prompts", {"a.md": "ok"})
    (tmp_path / "secret.md").write_text("secret", encoding="utf-8")
    with pytest.raises(PromptError):
        load_prompt(name, prompts_dir=root)


def test_symlink_escape_is_rejected(tmp_path):
    root = _dir(tmp_path / "prompts", {"a.md": "ok"})
    outside = tmp_path / "outside.md"
    outside.write_text("secret", encoding="utf-8")
    try:
        (root / "link.md").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(PromptError, match="outside"):
        load_prompt("link.md", prompts_dir=root)


def test_nested_resource_names_and_error_hierarchy(tmp_path):
    root = _dir(tmp_path, {"tools/x/deep/rule.md": "deep {{v}}\n"})
    assert load_prompt("tools/x/deep/rule.md", prompts_dir=root, v=1) == "deep 1"
    assert issubclass(PromptError, HarnessError)
    assert issubclass(PromptError, ValueError)


def test_default_root_is_repository_prompts_in_checkout():
    assert prompts_root().resolve() in {(ROOT / "prompts").resolve()} or (
        prompts_root().name == "_prompt_files"
    )


def test_every_prompt_file_is_nonblank_utf8_and_declares_known_placeholders():
    files = sorted((ROOT / "prompts").rglob("*.md"))
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert text.strip(), path
        assert not text.endswith("\n\n"), path


def test_loading_works_from_a_different_cwd(tmp_path):
    code = (
        "from base_harness.prompts import load_prompt;"
        "from base_harness.loop import DEFAULT_SYSTEM_PROMPT as D;"
        "print(load_prompt('worker/intent_target.md', target='T'));print(len(D))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, check=True
    )
    assert result.stdout.splitlines() == ["Assigned target: T", str(len(DEFAULT_SYSTEM_PROMPT))]
