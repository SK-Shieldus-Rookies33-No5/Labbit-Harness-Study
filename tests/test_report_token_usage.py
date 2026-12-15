"""Published `token_usage`: report JSON (export and detailed revision), Markdown and the API view.

Contract owner: report/summary.py (`public_token_usage`, `token_usage_rows`), used by
report/exporter.py and report/reporter.py; shape in schemas/token-usage-v1.schema.json.
`token_usage` is optional and additive: a result that counted no token renders exactly the
bytes it rendered before the field existed, so scripted-client fixtures and archived runs are
unchanged. If this breaks, a reader sees a wrong LLM cost, or every stored report of a run
without usage stops matching its re-rendered bytes.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError
from test_report import result as worker_result

from base_harness.redaction import MASK, sanitize_output
from base_harness.report import JsonReporter
from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.report.reporter import _render_revision_json, _render_revision_markdown
from base_harness.report.summary import public_token_usage, token_usage_rows
from base_harness.run_db import NAME, RunDB
from base_harness.types import to_jsonable
from base_harness.verdict_tiers import public_result_view
from tests.support.contract_legacy_result import legacy_settlement
from tests.test_checklist_pdf_wiring import _revision_kwargs, legacy_result

SCHEMAS = Path(__file__).resolve().parents[1] / "schemas"
SCHEMA = Draft202012Validator(
    json.loads((SCHEMAS / "token-usage-v1.schema.json").read_text("utf-8"))
)
ZERO = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
USAGE = {
    "planner": {"prompt_tokens": 1234567, "completion_tokens": 2345, "total_tokens": 1236912,
                "cached_tokens": 1000},
    "workers": {"prompt_tokens": 7000, "completion_tokens": 890, "total_tokens": 7890,
                "cache_creation_tokens": 12},
}
EXPECTED = {
    **USAGE,
    "total": {"prompt_tokens": 1241567, "completion_tokens": 3235, "total_tokens": 1244802,
              "cached_tokens": 1000, "cache_creation_tokens": 12},
}
VALUE = (
    "합계 1,244,802 (입력 1,241,567 · 출력 3,235) · "
    "계획기 1,236,912 (입력 1,234,567 · 출력 2,345) · 워커 7,890 (입력 7,000 · 출력 890) · "
    "캐시 읽기 1,000 · 캐시 쓰기 12"
)
LABEL = "LLM 토큰 사용량 (계획기 + 워커)"


def with_usage(usage=USAGE):
    return replace(legacy_result(), token_usage=usage)


def test_export_and_detailed_revision_publish_the_same_schema_valid_object() -> None:
    result = with_usage()
    assert to_jsonable(result.token_usage) == public_token_usage(result) == EXPECTED
    export = json.loads(render_report_json(result))
    revision = json.loads(_render_revision_json(**_revision_kwargs(result)))
    assert export["token_usage"] == revision["token_usage"] == EXPECTED
    SCHEMA.validate(export["token_usage"])
    assert public_result_view(to_jsonable(result))["token_usage"] == EXPECTED
    # Additive only: no other key of either document moves.
    plain = legacy_result()
    for rendered, baseline in (
        (export, json.loads(render_report_json(plain))),
        (revision, json.loads(_render_revision_json(**_revision_kwargs(plain)))),
    ):
        assert {k: v for k, v in rendered.items() if k != "token_usage"} == baseline


@pytest.mark.parametrize("empty", [
    None, {}, {"planner": {}, "workers": {}}, {"planner": ZERO, "workers": ZERO, "total": ZERO},
    {"planner": {"prompt_tokens": None, "completion_tokens": "5", "total_tokens": -3}},
])
def test_a_result_without_counted_tokens_keeps_its_report_bytes(empty) -> None:
    plain, result = legacy_result(), with_usage(empty)
    assert result.token_usage is None and token_usage_rows(result) == []
    assert render_report_json(result) == render_report_json(plain)
    assert render_report_markdown(result) == render_report_markdown(plain)
    assert _render_revision_json(**_revision_kwargs(result)) == _render_revision_json(
        **_revision_kwargs(plain))
    assert _render_revision_markdown(**_revision_kwargs(result)) == _render_revision_markdown(
        **_revision_kwargs(plain))
    for text in (render_report_json(plain), _render_revision_json(**_revision_kwargs(plain)),
                 json.dumps(public_result_view(to_jsonable(plain)))):
        assert "token_usage" not in text
    assert "token_usage" not in to_jsonable(result)
    assert "토큰" not in render_report_markdown(plain)


def test_markdown_states_one_comma_formatted_row_in_the_run_information() -> None:
    result = with_usage()
    assert token_usage_rows(result) == [(LABEL, VALUE)]
    export = render_report_markdown(result)
    section = export.split("## 실행 정보\n", 1)[1].split("\n## ", 1)[0]
    assert section.count(f"- **{LABEL}:** {VALUE}") == 1 and export.count(LABEL) == 1
    # Directly below the step and tool-call totals it belongs with.
    lines = section.splitlines()
    assert lines[lines.index(f"- **{LABEL}:** {VALUE}") - 1].startswith("- **총 도구 호출 수")
    revision = _render_revision_markdown(**_revision_kwargs(result))
    assert revision.count(f"| {LABEL} | {VALUE} |") == 1 and revision.count(LABEL) == 1


def test_markdown_row_omits_cache_counts_that_are_zero() -> None:
    result = with_usage({"workers": {"prompt_tokens": 1500, "completion_tokens": 25}})
    assert token_usage_rows(result) == [(
        LABEL,
        "합계 1,525 (입력 1,500 · 출력 25) · 계획기 0 (입력 0 · 출력 0) · "
        "워커 1,525 (입력 1,500 · 출력 25)",
    )]
    published = json.loads(render_report_json(result))["token_usage"]
    assert published == {
        "planner": ZERO,
        "workers": {"prompt_tokens": 1500, "completion_tokens": 25, "total_tokens": 1525},
        "total": {"prompt_tokens": 1500, "completion_tokens": 25, "total_tokens": 1525},
    }
    SCHEMA.validate(published)


def test_abbreviated_publication_preserves_usage_in_the_detached_archive(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    decision = legacy_settlement(source)
    result = replace(legacy_result(decision), token_usage=USAGE)
    archive = RunDB(source / NAME)
    archive.publish_summary(result)
    original = {fmt: archive.report("run", fmt, 0) for fmt in ("json", "markdown")}
    detached_dir = tmp_path / "detached"
    detached_dir.mkdir()
    detached = RunDB(detached_dir / NAME)
    archive.backup(detached.path)
    for fmt, data in original.items():
        assert detached.report("run", fmt, 0) == data
    assert json.loads(original["json"])["token_usage"] == EXPECTED
    assert f"- **{LABEL}:** {VALUE}\n".encode() in original["markdown"]
    assert to_jsonable(detached.result("run", revision=0).token_usage) == EXPECTED


def test_published_counts_survive_the_public_sanitizer_and_nothing_else_does() -> None:
    """Readers accept a published document only if sanitizing it changes nothing
    (ui_jobs and read_runs compare `sanitize_output(document) == document`), and
    "token_usage" is a credential-like key name. Only the exact canonical object passes."""
    result = with_usage()
    for text in (render_report_json(result), _render_revision_json(**_revision_kwargs(result))):
        document = json.loads(text)
        assert sanitize_output(document) == document
        assert document["token_usage"] == EXPECTED
    # Idempotent, and the caller's object is not aliased into the public copy.
    source = {"token_usage": json.loads(json.dumps(EXPECTED))}
    clean = sanitize_output(source)
    assert clean == source and clean["token_usage"]["total"] is not source["token_usage"]["total"]
    for leaky in (
        "sk-live-credential",
        123456,
        ["a"],
        {},
        {"total": {"total_tokens": 5}},
        {**EXPECTED, "note": "sk-live-credential"},
        {**EXPECTED, "total": {**EXPECTED["total"], "session": "sk-live-credential"}},
        {**EXPECTED, "total": {**EXPECTED["total"], "total_tokens": "1244802"}},
        {**EXPECTED, "total": {**EXPECTED["total"], "total_tokens": 1}},
        # Equal to a canonical object under ==, but not integers: False == 0 and 0.0 == 0.
        {"planner": {**ZERO, "prompt_tokens": False}, "workers": {**ZERO, "total_tokens": 5},
         "total": {**ZERO, "total_tokens": 5}},
        {"planner": {**ZERO, "prompt_tokens": 0.0}, "workers": {**ZERO, "total_tokens": 5},
         "total": {**ZERO, "total_tokens": 5}},
    ):
        assert sanitize_output({"token_usage": leaky}) == {"token_usage": MASK}
        assert "token_usage" not in public_result_view({"token_usage": leaky})
    # A nested credential-like key elsewhere is still masked.
    assert sanitize_output({"access_token": "abc"}) == {"access_token": MASK}


@pytest.mark.parametrize("broken", [
    {"planner": ZERO, "workers": ZERO, "total": ZERO},
    {"planner": ZERO, "workers": ZERO},
    {**EXPECTED, "judge": ZERO},
    {**EXPECTED, "total": {**ZERO, "cached_tokens": 0}},
    {**EXPECTED, "total": {**ZERO, "prompt_tokens": -1}},
    {**EXPECTED, "total": {**ZERO, "reasoning_tokens": 3}},
    {**EXPECTED, "workers": {"prompt_tokens": 1, "completion_tokens": 1}},
    {**EXPECTED, "planner": {**ZERO, "total_tokens": 1.5}},
    {**EXPECTED, "total": {**ZERO, "total_tokens": 2**53}},
])
def test_schema_rejects_shapes_the_reporter_never_writes(broken) -> None:
    with pytest.raises(ValidationError):
        SCHEMA.validate(broken)


def test_worker_report_v2_usage_with_cache_counts_still_matches_its_schema() -> None:
    usage = {"prompt_tokens": 150, "completion_tokens": 15, "total_tokens": 165,
             "cached_tokens": 40, "cache_creation_tokens": 3}
    data = json.loads(JsonReporter().render(replace(worker_result(), usage=usage)))
    schema = json.loads((SCHEMAS / "report-v2.schema.json").read_text("utf-8"))
    Draft202012Validator(schema).validate(data)
    assert data["run"]["usage"] == usage
    # The single-worker report has no engine-level aggregate.
    assert "token_usage" not in data


def test_report_markdown_renders_role_and_per_round_token_tables() -> None:
    from base_harness.engine.run_state import TokenUsageLedger

    ledger = TokenUsageLedger()
    ledger.add(
        "planner",
        {"prompt_tokens": 1000, "completion_tokens": 100, "cached_tokens": 500},
        round_index=1,
    )
    ledger.add(
        "workers",
        {"prompt_tokens": 4000, "completion_tokens": 400, "cached_tokens": 3000},
        round_index=1,
    )
    ledger.add(
        "planner",
        {"prompt_tokens": 1200, "completion_tokens": 120, "cached_tokens": 900},
        round_index=2,
    )
    result = replace(
        legacy_result(),
        token_usage=ledger.report(),
        token_usage_by_round=ledger.report_by_round(),
    )
    md = render_report_markdown(result)
    payload = json.loads(render_report_json(result))
    assert "## LLM 토큰 사용 통계" in md
    assert "| 전체 | 6,200 | 4,400 (71.0%) |" in md
    assert "| 계획기 | 2,200 | 1,400 (63.6%) |" in md
    assert "| 워커 | 4,000 | 3,000 (75.0%) |" in md
    assert "### 라운드별 토큰 사용량" in md
    assert "| R1 | 1,000 (50%) | 100 | 4,000 (75%) | 400 | 5,500 |" in md
    assert "| R2 | 1,200 (75%) | 120 | 0 | 0 | 1,320 |" in md
    assert set(payload["token_usage_by_round"]) == {"1", "2"}
    assert sanitize_output(payload) == payload
    assert sanitize_output({"token_usage_by_round": {"1": "secret"}}) == {
        "token_usage_by_round": MASK
    }

