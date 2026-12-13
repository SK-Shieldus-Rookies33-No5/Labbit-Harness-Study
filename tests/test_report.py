"""보고서 스키마와 한국어 표시 및 파일 출력을 검증한다."""

import fcntl
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from base_harness.protocols import Reporter
from base_harness.report import JsonReporter, MarkdownReporter, write_reports
from base_harness.types import EvidenceRef, Finding, RunResult, StopReason, Verdict


def result() -> RunResult:
    findings = tuple(
        Finding(
            check=f"check-{index}",
            verdict=verdict,
            title=f"결과-{index}",
            target="https://example.test",
            rationale="판단 근거",
            evidence=(EvidenceRef("call-1", "응답 확인"),),
            remediation="설정 수정",
        )
        for index, verdict in enumerate((Verdict.PASS, Verdict.FAIL, Verdict.REVIEW, Verdict.FAIL))
    )
    return RunResult(
        run_id="run-1",
        task="헤더 점검",
        stop_reason=StopReason.COMPLETED,
        final_text="모델 최종 답변",
        findings=findings,
        steps=2,
        tool_calls=3,
        started_at="2026-11-13T00:00:00+00:00",
        ended_at="2026-11-13T00:01:00+00:00",
        model="test-model",
        usage={"total_tokens": 42},
        log_path="runs/run-1.jsonl",
    )


def test_json_schema_and_counts() -> None:
    reporter = JsonReporter()
    assert isinstance(reporter, Reporter)
    data = json.loads(reporter.render(result()))
    assert set(data) == {"schema_version", "run", "summary", "findings", "final_text"}
    assert data["schema_version"] == 2
    assert set(data["run"]) == {
        "run_id",
        "task",
        "model",
        "stop_reason",
        "steps",
        "tool_calls",
        "started_at",
        "ended_at",
        "usage",
        "error",
        "log_path",
    }
    assert data["summary"] == {"total": 4, "PASS": 1, "FAIL": 2, "REVIEW": 1}
    assert data["run"]["stop_reason"] == "completed"
    assert data["run"]["usage"] == {"total_tokens": 42}
    assert data["run"]["error"] == ""
    assert data["findings"][1] == {
        "check": "check-1",
        "verdict": "FAIL",
        "title": "결과-1",
        "target": "https://example.test",
        "rationale": "판단 근거",
        "evidence": [{"call_id": "call-1", "note": "응답 확인", "field": "", "quote": ""}],
        "remediation": "설정 수정",
        "reason_code": "",
        "missing_evidence": [],
        "limitations": [],
        "next_checks": [],
    }
    assert data["final_text"] == "모델 최종 답변"


def test_json_korean_and_pretty_format() -> None:
    text = JsonReporter().render(result())
    assert "헤더 점검" in text
    assert "\\u" not in text
    assert '\n  "schema_version": 2,' in text


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("runs/run-1.jsonl", "runs/run-1.jsonl"),
        ("/fixture/private/run-1.jsonl", "run-1.jsonl"),
        (r"C:\fixture\private\run-1.jsonl", "run-1.jsonl"),
        (r"\\fixture\private\run-1.jsonl", "run-1.jsonl"),
        ("../private/run-1.jsonl", "run-1.jsonl"),
        (r"..\private\run-1.jsonl", "run-1.jsonl"),
        ("", ""),
    ],
)
def test_public_log_path_matches_markdown_and_preserves_report_v2(path: str, expected: str) -> None:
    run = replace(result(), log_path=path)
    rendered = JsonReporter().render(run)
    data = json.loads(rendered)
    markdown = MarkdownReporter().render(run)
    schema_path = Path(__file__).parents[1] / "schemas" / "report-v2.schema.json"
    Draft202012Validator(json.loads(schema_path.read_text(encoding="utf-8"))).validate(data)
    assert data["run"]["log_path"] == expected
    assert data["summary"] == {"total": 4, "PASS": 1, "FAIL": 2, "REVIEW": 1}
    assert f"| 로그 경로 | {expected} |" in markdown.splitlines()
    assert "private" not in rendered and "private" not in markdown
    assert run.log_path == path


def test_markdown_order_and_content() -> None:
    reporter = MarkdownReporter()
    assert isinstance(reporter, Reporter)
    text = reporter.render(result())
    titles = [text.index(f"### 결과-{index}") for index in (1, 3, 2, 0)]
    assert titles == sorted(titles)
    for content in (
        "run-1",
        "헤더 점검",
        "test-model",
        "completed",
        "runs/run-1.jsonl",
        "양호 PASS | 1",
        "FAIL 판정 수 (Finding verdict 집계) | 2",
        "확인 필요 REVIEW | 1",
        "call-1 — 응답 확인",
        "판단 근거",
        "설정 수정",
        "## 모델 최종 응답\n\n모델 최종 답변",
    ):
        assert content in text
    assert "정상적으로 완료되지" not in text


def test_collection_counts_are_visible_in_json_and_markdown() -> None:
    # Stage totals must reconcile with "planned" (markdown_reporter._stage_summary).
    stage = {"expected": 3, "collected": 3, "missing": 0, "excess": 0}
    collection = {
        "status": "complete", "planned": "12/12", "total": 13,
        "outside_plan": 1, "unclassified": 0,
        "stages": {name: dict(stage) for name in ("baseline", "true", "false", "restoration")},
    }
    original = result()
    finding = replace(original.findings[0], collection=collection)
    report = replace(original, findings=(finding,))
    assert json.loads(JsonReporter().render(report))["findings"][0]["collection"] == collection
    markdown = MarkdownReporter().render(report)
    assert "계획 12/12" in markdown
    assert "계획 밖 1" in markdown
    assert "baseline: 3/3 (누락 0, 초과 0)" in markdown
    assert markdown.index("- 계획 수집:") < markdown.index("- 증거:")
    assert markdown.index("- 증거:") < markdown.index("  - call-1 — 응답 확인")


def test_collection_schema_rejects_missing_renderer_keys_and_invalid_counts() -> None:
    schemas = {
        name: json.loads((Path(__file__).parents[1] / "schemas" / name).read_text())
        for name in ("report-v2.schema.json", "scan-v1.schema.json")
    }
    valid = {
        "status": "complete", "planned": "12/12", "total": 13,
        "outside_plan": 1, "unclassified": 0,
        "stages": {"baseline": {
            "expected": 3, "collected": 3, "missing": 0, "excess": 0,
        }},
    }
    for schema in schemas.values():
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema["$defs"]["collection"])
        validator.validate(valid)
        assert not validator.is_valid({"status": "complete"})
        assert not validator.is_valid({**valid, "total": "13"})
        assert not validator.is_valid({**valid, "stages": {"baseline": {"expected": 3}}})
        assert not validator.is_valid({**valid, "stages": {"baseline": {
            **valid["stages"]["baseline"], "excess": -1,
        }}})
    original = result()
    report = replace(original, findings=(replace(original.findings[0], collection=valid),))
    Draft202012Validator(schemas["report-v2.schema.json"]).validate(
        json.loads(JsonReporter().render(report))
    )
    scan = schemas["scan-v1.schema.json"]
    assert scan["properties"]["findings"]["items"]["properties"]["collection"] == {
        "$ref": "#/$defs/collection"
    }
    run_report = scan["$defs"]["run_report"]
    nested_collection = run_report["properties"]["findings"]["items"]["properties"]["collection"]
    assert nested_collection == {
        "$ref": "#/$defs/collection"
    }


@pytest.mark.parametrize("reason", [reason for reason in StopReason if reason != "completed"])
def test_markdown_warning(reason: StopReason) -> None:
    text = MarkdownReporter().render(replace(result(), stop_reason=reason, error="연결 실패"))
    assert "⚠" in text
    assert "정상적으로 완료되지 않았습니다" in text
    assert reason.value in text
    assert "연결 실패" in text


@pytest.mark.parametrize(
    ("reason", "final_text", "section"),
    [
        (StopReason.OUTPUT_TRUNCATED, "응답 일부", "## 부분 응답 · 출력 한도 도달\n\n응답 일부"),
        (
            StopReason.OUTPUT_TRUNCATED,
            "",
            "## 부분 응답 · 출력 한도 도달\n\n보관된 응답 텍스트 없음",
        ),
        (StopReason.MAX_STEPS, "", "## 마지막으로 받은 응답\n\n보관된 응답 텍스트 없음"),
    ],
)
def test_markdown_labels_abnormal_response(
    reason: StopReason, final_text: str, section: str
) -> None:
    text = MarkdownReporter().render(replace(result(), stop_reason=reason, final_text=final_text))
    assert section in text
    assert "## 모델 최종 응답" not in text


def test_zero_findings() -> None:
    empty = replace(result(), findings=())
    assert json.loads(JsonReporter().render(empty))["summary"] == {
        "total": 0,
        "PASS": 0,
        "FAIL": 0,
        "REVIEW": 0,
    }
    assert "등록된 점검 결과가 없습니다." in MarkdownReporter().render(empty)


def test_table_cell_escaping() -> None:
    text = MarkdownReporter().render(
        replace(result(), task="작업 | 대상\n다음\r\n마지막\r끝", model="모델|명")
    )
    assert "| 작업 | 작업 \\| 대상<br>다음<br>마지막<br>끝 |" in text
    assert "| 모델 | 모델\\|명 |" in text


def test_empty_evidence() -> None:
    finding = replace(result().findings[0], evidence=())
    text = MarkdownReporter().render(replace(result(), findings=(finding,)))
    assert "- 증거:\n  - 없음" in text


def test_write_reports(tmp_path: Path) -> None:
    out_dir = tmp_path / "nested" / "reports"
    paths = write_reports(result(), out_dir)
    assert paths == {
        "json": out_dir / "run-1.json",
        "markdown": out_dir / "run-1.md",
    }
    assert paths["json"].read_text(encoding="utf-8") == JsonReporter().render(result())
    assert paths["markdown"].read_text(encoding="utf-8") == MarkdownReporter().render(result())


@pytest.mark.parametrize("failure", ["read", "render", "sync", "replace", "write", "dir_sync"])
def test_report_pair_failure_preserves_both_files(tmp_path, monkeypatch, failure):
    paths = write_reports(result(), tmp_path)
    before = {p.name: p.read_bytes() for p in paths.values()}

    def fail(*args, **kwargs):
        raise OSError("fixture failure")

    if failure == "render":
        monkeypatch.setattr(MarkdownReporter, "render", fail)
    elif failure in ("sync", "replace", "write", "dir_sync"):
        name = {"replace": "replace", "write": "fdopen"}.get(failure, "fsync")
        original = getattr(os, name)
        calls = 0

        def second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == (3 if failure == "dir_sync" else 2):
                return fail()
            return original(*args, **kwargs)

        monkeypatch.setattr(os, name, second)
    with pytest.raises(OSError):
        write_reports(replace(result(), task="changed"), tmp_path,
                      transactions_path=tmp_path / "missing" if failure == "read" else None)
    assert {p.name: p.read_bytes() for p in tmp_path.iterdir()} == before


def test_report_pair_reader_lock_spans_both_replacements(tmp_path, monkeypatch):
    paths = write_reports(result(), tmp_path)
    updated = replace(result(), task="next version")
    original = os.replace
    reader = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    replacements = []

    def observe(src, dst, **kwargs):
        original(src, dst, **kwargs)
        replacements.append(dst)
        with pytest.raises(BlockingIOError):
            fcntl.flock(reader, fcntl.LOCK_SH | fcntl.LOCK_NB)

    monkeypatch.setattr(os, "replace", observe)
    try:
        write_reports(updated, tmp_path)
        fcntl.flock(reader, fcntl.LOCK_SH | fcntl.LOCK_NB)
        assert replacements == ["run-1.json", "run-1.md"]
        assert paths["json"].read_text() == JsonReporter().render(updated)
        assert paths["markdown"].read_text() == MarkdownReporter().render(updated)
    finally:
        os.close(reader)


@pytest.mark.parametrize("run_id", ["../escape", "a/b", r"a\b", ".hidden", "a..b", "X:drive"])
def test_writer_rejects_unsafe_names_before_creating_output(tmp_path, run_id):
    with pytest.raises(ValueError):
        write_reports(replace(result(), run_id=run_id), tmp_path / "out")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "parent"])
def test_writer_rejects_link_targets(tmp_path, kind):
    outside = tmp_path / "outside"
    outside.write_bytes(b"original")
    out = tmp_path / "out"
    if kind == "parent":
        out.symlink_to(tmp_path, target_is_directory=True)
        out /= "nested"
    else:
        out.mkdir()
        target = out / "run-1.md"
        if kind == "symlink":
            target.symlink_to(outside)
        else:
            target.hardlink_to(outside)
    with pytest.raises((ValueError, OSError)):
        write_reports(result(), out)
    assert outside.read_bytes() == b"original"
    assert not (out / "run-1.json").exists()
    assert not (tmp_path / "nested").exists()


def test_worker_markdown_embeds_only_matching_stored_masked_http(tmp_path: Path) -> None:
    finding = replace(
        result().findings[0],
        evidence=(EvidenceRef("call-1", "stored", "/response/body/text", "<b>관측</b>"),),
    )
    run = replace(result(), findings=(finding,))
    transactions = tmp_path / "transactions.jsonl"
    foreign = {
        "run_id": "other-run",
        "transaction_id": "call-1",
        "request": {"method": "DELETE", "url": "https://foreign.test"},
    }
    stored = {
        "run_id": run.run_id,
        "transaction_id": "call-1",
        "request": {
            "method": "POST",
            "url": "https://example.test/a?api_key=secret-key&safe=1",
            "body": {"text": '{"password":"request-secret","sample":"UNRELATED-REQUEST"}'},
        },
        "response": {
            "status": 201,
            "reason": "Created",
            "body": {"text": "LEFT <b>관측</b> RIGHT", "truncated": True},
        },
    }
    transactions.write_text(
        json.dumps(foreign) + "\n" + json.dumps(stored) + "\n", encoding="utf-8"
    )
    markdown = write_reports(run, tmp_path / "out", transactions_path=transactions)[
        "markdown"
    ].read_text(encoding="utf-8")
    assert markdown.index("- 판정: PASS") < markdown.index("- 저장된 HTTP 증거:")
    assert r"POST https://example.test/a?api\_key=\[masked\]&amp;safe=1 → 201 Created" in markdown
    assert (
        "근거 필드 /response/body/text: 공개 기록에서 확인 · &lt;b&gt;관측&lt;/b&gt; (수집 중 잘림)"
        in markdown
    )
    for secret in (
        "secret-key", "request-secret", "foreign.test", "<b>", "LEFT", "RIGHT", "UNRELATED-REQUEST",
    ):
        assert secret not in markdown


def test_worker_markdown_marks_missing_stored_http() -> None:
    text = MarkdownReporter().render(result())
    assert "call-1: 저장된 HTTP 기록 없음" in text


def test_worker_markdown_treats_same_run_duplicate_transaction_as_ambiguous(tmp_path: Path) -> None:
    finding = replace(
        result().findings[0],
        evidence=(
            EvidenceRef("dup", "duplicate", "/response/body/text", "SUBMITTED-DUPLICATE"),
            EvidenceRef("unique", "single record"),
            EvidenceRef("missing", "missing", "/response/body/text", "SUBMITTED-MISSING"),
        ),
    )
    run = replace(result(), findings=(finding,))
    rows = [
        {
            "run_id": owner, "transaction_id": txid,
            "request": {"method": "GET", "url": "https://example.test/"},
            "response": {"status": 200, "body": {"text": body}},
        }
        for owner, txid, body in (
            (run.run_id, "dup", "DUP-FIRST"),
            ("foreign", "unique", "FOREIGN-ROW"),
            (run.run_id, "dup", "DUP-SECOND"),
            (run.run_id, "unique", "UNIQUE-BODY"),
            (run.run_id, "dup", "DUP-THIRD"),
        )
    ]
    transactions = tmp_path / "transactions.jsonl"
    transactions.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    markdown = write_reports(run, tmp_path / "out", transactions_path=transactions)[
        "markdown"
    ].read_text(encoding="utf-8")
    assert "dup: 저장된 HTTP 기록 없음 (거래 ID 중복)" in markdown
    assert "missing: 저장된 HTTP 기록 없음" in markdown
    assert "응답 본문: UNIQUE-BODY" in markdown
    for marker in ("DUP-FIRST", "DUP-SECOND", "DUP-THIRD", "FOREIGN-ROW",
                   "SUBMITTED-DUPLICATE", "SUBMITTED-MISSING"):
        assert marker not in markdown


def test_markdown_shows_reason_quote_and_follow_ups() -> None:
    finding = Finding(
        check="sqli",
        verdict=Verdict.REVIEW,
        title="오류 응답",
        target="http://localhost/d",
        rationale="정상 기준이 없다.",
        evidence=(EvidenceRef("c1", "변조", "/response/body/text", "syntax | error"),),
        reason_code="SUSPECTED_UNCONFIRMED",
        missing_evidence=("정상 기준 응답",),
        next_checks=("기준 요청 수집",),
    )
    text = MarkdownReporter().render(replace(result(), findings=(finding,)))
    assert "- 판정: REVIEW (SUSPECTED_UNCONFIRMED)" in text
    assert "    - 제출 인용 (저장 기록 없음) `/response/body/text`: syntax \\| error" in text
    assert "- 부족한 증거:\n  - 정상 기준 응답" in text
    assert "- 후속 확인:\n  - 기준 요청 수집" in text
    assert "- 한계:" not in text


def test_worker_markdown_qualifies_sqli_boolean_fail_and_keeps_report_v2_json() -> None:
    schema_path = Path(__file__).parents[1] / "schemas" / "report-v2.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    finding = Finding(
        check="sqli",
        verdict=Verdict.FAIL,
        title="Boolean-only blind SQL injection differential",
        target="http://localhost/items?id=1",
        rationale="Three stable true/false predicate differentials reproduced.",
        evidence=(EvidenceRef("call-1", "differential", "/response/body/text", "row-a"),),
        reason_code="BOOLEAN_BLIND_SQLI_STABLE_TRUE_FALSE_DIFFERENTIAL",
    )
    run = replace(
        result(),
        findings=(finding,),
        final_text="Source SQLi confirmed in db.py:12 with 0 other exposures.",
    )
    rendered_json = json.loads(JsonReporter().render(run))
    Draft202012Validator(schema).validate(rendered_json)
    assert rendered_json["summary"] == {"total": 1, "PASS": 0, "FAIL": 1, "REVIEW": 0}
    assert (
        rendered_json["findings"][0]["reason_code"]
        == "BOOLEAN_BLIND_SQLI_STABLE_TRUE_FALSE_DIFFERENTIAL"
    )

    markdown = MarkdownReporter().render(run)
    assert "| FAIL 판정 수 (Finding verdict 집계) | 1 |" in markdown
    assert "- 판정: FAIL (BOOLEAN_BLIND_SQLI_STABLE_TRUE_FALSE_DIFFERENTIAL)" in markdown
    assert "- 관측 근거: 증거 참조 있음 (HTTP 여부 미확인)" in markdown
    assert "- 재검증 상태: 미기록 (단일 워커 RunResult에는 재검증 필드가 없음)" in markdown
    assert (
        "- 귀속·노출 확인: FAIL 판정만으로 소스 결함 귀속이나 직접 정보 노출을 확정하지 않습니다."
    ) in markdown

    stored = {"call-1": {"request": {"method": "GET"}, "response": {"status": 200}}}
    assert "기록된 판정 사유: 불리언" in MarkdownReporter().render(run, stored)
    for transactions in ({"call-1": {}}, {"other": stored["call-1"]},
                         {"call-1": {**stored["call-1"], "run_id": "other"}}):
        text = MarkdownReporter().render(run, transactions)
        assert "HTTP 여부 미확인" in text
        assert "기록된 판정 사유: 불리언" not in text
    for check, verdict in (("xss", Verdict.FAIL), ("SQL-Injection", Verdict.FAIL),
                           ("sqli", Verdict.REVIEW), ("sqli", Verdict.PASS)):
        text = MarkdownReporter().render(
            replace(run, findings=(replace(finding, check=check, verdict=verdict),)), stored
        )
        assert "귀속·노출 확인" not in text
        assert "기록된 판정 사유: 불리언" not in text
