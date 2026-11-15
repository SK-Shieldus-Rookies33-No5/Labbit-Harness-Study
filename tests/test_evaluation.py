"""Day 4 정확도·반복·인용 무결성 집계 계약을 검증한다."""

import json
from pathlib import Path

import pytest

from base_harness.evaluation import (
    AccuracyObservation,
    EvaluationError,
    evaluate_accuracy,
    render_accuracy_markdown,
    verify_citation_integrity,
    write_accuracy_reports,
)
from base_harness.types import EvidenceRef, Finding, Verdict


def observation(
    case: str,
    repeat: int,
    expected: Verdict,
    actual: Verdict | None,
    *,
    condition: str = "normal",
    citation: bool | None = True,
    stop: str = "completed",
) -> AccuracyObservation:
    return AccuracyObservation(
        case,
        repeat,
        condition,
        expected,
        actual,
        stop,
        citation,
        reason_code="TEST_REASON",
    )


def finding(*evidence: EvidenceRef) -> Finding:
    return Finding("sqli", Verdict.FAIL, "SQLi", "http://localhost", "reason", evidence)


def write_transactions(path: Path) -> None:
    records = [
        {
            "transaction_id": "http1",
            "response": {
                "status": 500,
                "body": {"text": '{"error":"near \\"FROM\\": syntax error"}'},
            },
        },
        {
            "transaction_id": "http2",
            "response": {"status": 200, "body": {"text": "ok"}},
        },
    ]
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
        encoding="utf-8",
    )


def test_accuracy_repeat_and_citations_do_not_hide_review_or_missing() -> None:
    report = evaluate_accuracy(
        [
            observation("safe", 1, Verdict.PASS, Verdict.PASS),
            observation("safe", 2, Verdict.PASS, Verdict.FAIL, citation=False),
            observation("vuln", 1, Verdict.FAIL, Verdict.FAIL, condition="vulnerable"),
            observation("vuln", 2, Verdict.FAIL, Verdict.REVIEW, condition="vulnerable"),
            observation(
                "insufficient",
                1,
                Verdict.REVIEW,
                None,
                condition="insufficient-evidence",
                citation=None,
                stop="max_steps",
            ),
        ]
    )
    assert report["summary"] == {
        "observations": 5,
        "cases": 3,
        "completed": 4,
        "verdict_coverage": 0.8,
        "exact_matches": 2,
        "exact_accuracy": 0.4,
        "repeat_eligible_cases": 2,
        "repeat_complete_cases": 2,
        "repeat_agree_cases": 0,
        "repeat_agreement": 0.0,
    }
    assert report["predicted_counts"] == {
        "FAIL": 2,
        "MISSING": 1,
        "PASS": 1,
        "REVIEW": 1,
    }
    assert report["definite_metrics"] == {
        "TP": 1,
        "FP": 1,
        "FN": 0,
        "TN": 1,
        "precision": 0.5,
        "recall": 1.0,
        "scope": "PASS/FAIL predictions only; REVIEW and MISSING are not coerced to PASS.",
    }
    assert report["citation_integrity"] == {
        "label": "Automated citation integrity; not semantic human review.",
        "checked": 4,
        "valid": 3,
        "invalid": 1,
        "not_checked": 1,
        "valid_rate": 0.75,
    }
    assert [row["kind"] for row in report["mismatches"]] == [
        "false_positive",
        "uncertain",
        "missing",
    ]
    markdown = render_accuracy_markdown(report)
    assert "판정 일치: 2/5 (40.0%)" in markdown
    assert "자동 인용 무결성: 3/4 (75.0%)" in markdown
    assert "사람의 의미 검토가 아니다" in markdown


def test_citation_integrity_accepts_exported_ids_pointers_and_exact_quotes(
    tmp_path: Path,
) -> None:
    path = tmp_path / "transactions.jsonl"
    write_transactions(path)
    result = verify_citation_integrity(
        [
            finding(
                EvidenceRef("http1", field="/response/status", quote="500"),
                EvidenceRef(
                    "http1",
                    field="/response/body/text",
                    quote='near "FROM": syntax error',
                ),
                EvidenceRef("http2"),
            )
        ],
        path,
    )
    assert (result.references, result.verified, result.issues, result.passed) == (3, 3, (), True)
    assert verify_citation_integrity([finding()], path).passed is None


def test_citation_integrity_reports_each_syntactic_problem(tmp_path: Path) -> None:
    path = tmp_path / "transactions.jsonl"
    write_transactions(path)
    result = verify_citation_integrity(
        [
            finding(
                EvidenceRef("missing"),
                EvidenceRef("http1", quote="orphan"),
                EvidenceRef("http1", field="/response/missing"),
                EvidenceRef("http2", field="/response/body/text", quote="not there"),
            )
        ],
        path,
    )
    assert result.passed is False
    assert result.verified == 0
    assert [issue.code for issue in result.issues] == [
        "missing_transaction",
        "missing_field",
        "invalid_pointer",
        "quote_mismatch",
    ]


@pytest.mark.parametrize(
    "content, message",
    [
        ("not-json\n", "invalid transaction JSON"),
        ("[]\n", "must be an object"),
        ('{"response": {}}\n', "nonempty transaction_id"),
        ('{"transaction_id":"x"}\n{"transaction_id":"x"}\n', "duplicate"),
    ],
)
def test_malformed_transaction_exports_fail_loudly(
    tmp_path: Path, content: str, message: str
) -> None:
    path = tmp_path / "transactions.jsonl"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(EvaluationError, match=message):
        verify_citation_integrity([], path)


def test_write_accuracy_reports_creates_json_and_markdown(tmp_path: Path) -> None:
    paths = write_accuracy_reports(
        [observation("safe", 1, Verdict.PASS, Verdict.PASS)], tmp_path / "reports"
    )
    payload = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert payload["schema_version"] == "accuracy-1"
    assert payload["summary"]["exact_accuracy"] == 1.0
    assert paths["markdown"].read_text(encoding="utf-8").startswith("# AI 판정 정확도 검증\n")


@pytest.mark.parametrize(
    "rows, message",
    [
        ([], "at least one"),
        ([observation("", 1, Verdict.PASS, Verdict.PASS)], "nonempty"),
        ([observation("a", 0, Verdict.PASS, Verdict.PASS)], "repeat"),
        (
            [
                observation("a", 1, Verdict.PASS, Verdict.PASS),
                observation("a", 1, Verdict.PASS, Verdict.PASS),
            ],
            "duplicate",
        ),
        (
            [
                observation("a", 1, Verdict.PASS, Verdict.PASS),
                observation("a", 2, Verdict.FAIL, Verdict.FAIL),
            ],
            "changed",
        ),
        (
            [
                observation("a", 1, Verdict.PASS, Verdict.PASS),
                observation("a", 2, Verdict.PASS, Verdict.PASS, condition="changed"),
            ],
            "condition changed",
        ),
    ],
)
def test_invalid_evaluation_inputs_fail_loudly(
    rows: list[AccuracyObservation], message: str
) -> None:
    with pytest.raises(EvaluationError, match=message):
        evaluate_accuracy(rows)
