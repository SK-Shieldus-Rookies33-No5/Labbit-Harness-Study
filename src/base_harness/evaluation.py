"""사람 판정과 Harness 실행 결과의 정확도·반복·인용 무결성을 집계한다."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from base_harness.tools.transactions import PointerError, resolve_pointer
from base_harness.types import EvidenceRef, Finding, Verdict


@dataclass(frozen=True, slots=True)
class AccuracyObservation:
    """사례 한 건의 한 번 실행 결과.

    ``citation_integrity``는 내보낸 HTTP 트랜잭션에 call ID, JSON Pointer, 원문 인용이
    존재하는지만 자동 검사한 값이다. 증거가 판정을 의미적으로 뒷받침하는지는 뜻하지 않는다.
    인용할 증거가 없거나 검사를 수행하지 않았으면 ``None``으로 둔다.
    """

    case_id: str
    repeat: int
    condition: str
    human_verdict: Verdict
    ai_verdict: Verdict | None
    stop_reason: str
    citation_integrity: bool | None = None
    reason_code: str = ""
    note: str = ""


@dataclass(frozen=True, slots=True)
class CitationIssue:
    """내보낸 트랜잭션과 맞지 않는 증거 참조 한 건."""

    finding: int
    evidence: int
    call_id: str
    code: str
    detail: str


@dataclass(frozen=True, slots=True)
class CitationIntegrityResult:
    """HTTP 증거 참조의 자동 무결성 검사 결과.

    이 값은 인용의 존재와 원문 일치만 말한다. 증거의 의미적 충분성은 사람 검토 대상이다.
    """

    references: int
    verified: int
    issues: tuple[CitationIssue, ...] = ()

    @property
    def passed(self) -> bool | None:
        """참조가 없으면 N/A, 있으면 모두 검증됐는지를 반환한다."""
        if self.references == 0:
            return None
        return self.verified == self.references and not self.issues


class EvaluationError(ValueError):
    """평가 입력 또는 트랜잭션 산출물이 비교 가능한 형태가 아닐 때 발생한다."""


def verify_citation_integrity(
    findings: Sequence[Finding], transactions_path: Path
) -> CitationIntegrityResult:
    """Finding의 HTTP 인용을 내보낸 JSONL 트랜잭션과 대조한다.

    call ID 존재, JSON Pointer 해석, 원문 인용 일치를 검사한다. 이 검사는 인용 무결성 검사이며
    증거가 판정에 충분한지 판단하는 의미적 사람 검토가 아니다.
    """
    records = _read_transactions(transactions_path)
    issues: list[CitationIssue] = []
    references = 0
    verified = 0
    for finding_index, finding in enumerate(findings):
        for evidence_index, evidence in enumerate(finding.evidence):
            references += 1
            problem = _citation_problem(evidence, records)
            if problem is None:
                verified += 1
                continue
            code, detail = problem
            issues.append(
                CitationIssue(
                    finding=finding_index,
                    evidence=evidence_index,
                    call_id=evidence.call_id,
                    code=code,
                    detail=detail,
                )
            )
    return CitationIntegrityResult(references, verified, tuple(issues))


def evaluate_accuracy(observations: Sequence[AccuracyObservation]) -> dict[str, Any]:
    """관측값을 누락을 숨기지 않는 ``accuracy-1`` 보고서로 집계한다."""
    rows = list(observations)
    _validate(rows)
    predicted = Counter(_prediction(row) for row in rows)
    expected = Counter(row.human_verdict.value for row in rows)
    confusion: dict[str, Counter[str]] = defaultdict(Counter)
    by_case: dict[str, list[AccuracyObservation]] = defaultdict(list)
    by_condition: dict[str, list[AccuracyObservation]] = defaultdict(list)
    for row in rows:
        confusion[row.human_verdict.value][_prediction(row)] += 1
        by_case[row.case_id].append(row)
        by_condition[row.condition].append(row)

    exact = sum(row.ai_verdict is row.human_verdict for row in rows)
    complete = sum(row.stop_reason == "completed" for row in rows)
    checked = [row for row in rows if row.citation_integrity is not None]
    valid_citations = sum(row.citation_integrity is True for row in checked)
    case_rows = [_case_summary(case_id, case) for case_id, case in sorted(by_case.items())]
    repeat_eligible = [row for row in case_rows if row["repeats"] >= 2]
    repeat_complete = [row for row in repeat_eligible if row["complete_predictions"]]
    repeat_agree = sum(row["agreement"] is True for row in repeat_complete)

    tp = confusion[Verdict.FAIL.value][Verdict.FAIL.value]
    fp = confusion[Verdict.PASS.value][Verdict.FAIL.value]
    fn = confusion[Verdict.FAIL.value][Verdict.PASS.value]
    tn = confusion[Verdict.PASS.value][Verdict.PASS.value]
    mismatches = [
        {
            **asdict(row),
            "human_verdict": row.human_verdict.value,
            "ai_verdict": row.ai_verdict.value if row.ai_verdict else None,
            "kind": _mismatch_kind(row),
        }
        for row in rows
        if row.ai_verdict is not row.human_verdict
    ]

    return {
        "schema_version": "accuracy-1",
        "summary": {
            "observations": len(rows),
            "cases": len(by_case),
            "completed": complete,
            "verdict_coverage": _ratio(len(rows) - predicted["MISSING"], len(rows)),
            "exact_matches": exact,
            "exact_accuracy": _ratio(exact, len(rows)),
            "repeat_eligible_cases": len(repeat_eligible),
            "repeat_complete_cases": len(repeat_complete),
            "repeat_agree_cases": repeat_agree,
            "repeat_agreement": _ratio(repeat_agree, len(repeat_complete)),
        },
        "expected_counts": dict(sorted(expected.items())),
        "predicted_counts": dict(sorted(predicted.items())),
        "confusion": {
            verdict: dict(sorted(counts.items())) for verdict, counts in sorted(confusion.items())
        },
        "definite_metrics": {
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "TN": tn,
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn),
            "scope": "PASS/FAIL predictions only; REVIEW and MISSING are not coerced to PASS.",
        },
        "citation_integrity": {
            "label": "Automated citation integrity; not semantic human review.",
            "checked": len(checked),
            "valid": valid_citations,
            "invalid": len(checked) - valid_citations,
            "not_checked": len(rows) - len(checked),
            "valid_rate": _ratio(valid_citations, len(checked)),
        },
        "stop_reasons": dict(sorted(Counter(row.stop_reason for row in rows).items())),
        "reason_codes": dict(
            sorted(Counter(row.reason_code or "UNSPECIFIED" for row in rows).items())
        ),
        "conditions": {
            name: {
                "observations": len(condition_rows),
                "exact_matches": sum(row.ai_verdict is row.human_verdict for row in condition_rows),
                "accuracy": _ratio(
                    sum(row.ai_verdict is row.human_verdict for row in condition_rows),
                    len(condition_rows),
                ),
                "predicted": dict(
                    sorted(Counter(_prediction(row) for row in condition_rows).items())
                ),
            }
            for name, condition_rows in sorted(by_condition.items())
        },
        "runs": [
            {
                **asdict(row),
                "human_verdict": row.human_verdict.value,
                "ai_verdict": row.ai_verdict.value if row.ai_verdict else None,
            }
            for row in rows
        ],
        "cases": case_rows,
        "mismatches": mismatches,
        "limitations": [
            "Citation integrity checks call IDs, JSON Pointers, and exact quotes in exported "
            "HTTP transactions; it is not semantic human review of evidence sufficiency.",
            "REVIEW is an explicit outcome and is never counted as PASS or as a false negative.",
            "Rule-verifier verdicts measure LLM workflow completion separately from LLM judgment.",
        ],
    }


def render_accuracy_markdown(report: dict[str, Any]) -> str:
    """accuracy-1 보고서의 사람이 읽는 요약을 만든다."""
    summary = report["summary"]
    citations = report["citation_integrity"]
    lines = [
        "# AI 판정 정확도 검증",
        "",
        f"- 실행: {summary['observations']}회 / 사례: {summary['cases']}개",
        f"- 판정 일치: {summary['exact_matches']}/{summary['observations']} "
        f"({_percent(summary['exact_accuracy'])})",
        f"- 판정 기록률: {_percent(summary['verdict_coverage'])}",
        f"- 반복 일치: {summary['repeat_agree_cases']}/{summary['repeat_complete_cases']} "
        f"({_percent(summary['repeat_agreement'])})",
        f"- 자동 인용 무결성: {citations['valid']}/{citations['checked']} "
        f"({_percent(citations['valid_rate'])}); 미검사 {citations['not_checked']}건",
        "- 인용 무결성은 내보낸 HTTP 원본의 call ID·JSON Pointer·원문 일치 검사이며, "
        "증거 충분성에 대한 사람의 의미 검토가 아니다.",
        "",
        "## 조건별 결과",
        "",
        "| 조건 | 실행 | 일치 | 정확도 | AI 판정 |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for name, row in report["conditions"].items():
        counts = ", ".join(f"{key} {value}" for key, value in row["predicted"].items())
        lines.append(
            f"| {name} | {row['observations']} | {row['exact_matches']} | "
            f"{_percent(row['accuracy'])} | {counts} |"
        )
    lines.extend(["", "## 불일치", ""])
    if not report["mismatches"]:
        lines.append("없음.")
    else:
        for row in report["mismatches"]:
            lines.append(
                f"- {row['case_id']} r{row['repeat']}: 사람 {row['human_verdict']} / "
                f"AI {row['ai_verdict'] or 'MISSING'} ({row['kind']})"
            )
    lines.extend(["", "## 해석 제한", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines) + "\n"


def write_accuracy_reports(
    observations: Sequence[AccuracyObservation], out_dir: Path
) -> dict[str, Path]:
    """정확도 집계를 JSON과 Markdown으로 함께 저장한다."""
    report = evaluate_accuracy(observations)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / "accuracy.json", "markdown": out_dir / "accuracy.md"}
    paths["json"].write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    paths["markdown"].write_text(render_accuracy_markdown(report), encoding="utf-8")
    return paths


def _read_transactions(path: Path) -> dict[str, dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise EvaluationError(f"cannot read transactions {path}: {exc}") from exc
    records: dict[str, dict[str, Any]] = {}
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EvaluationError(f"invalid transaction JSON at line {line_number}: {exc}") from exc
        if not isinstance(record, dict):
            raise EvaluationError(f"transaction line {line_number} must be an object")
        transaction_id = record.get("transaction_id")
        if not isinstance(transaction_id, str) or not transaction_id:
            raise EvaluationError(f"transaction line {line_number} needs a nonempty transaction_id")
        if transaction_id in records:
            raise EvaluationError(f"duplicate transaction_id: {transaction_id}")
        records[transaction_id] = record
    return records


def _citation_problem(
    evidence: EvidenceRef, records: dict[str, dict[str, Any]]
) -> tuple[str, str] | None:
    record = records.get(evidence.call_id)
    if record is None:
        return "missing_transaction", "call_id is not present in the exported transactions"
    if evidence.quote and not evidence.field:
        return "missing_field", "a quote requires a JSON Pointer field"
    if not evidence.field:
        return None
    try:
        value = resolve_pointer(record, evidence.field)
    except PointerError as exc:
        return "invalid_pointer", str(exc)
    if not evidence.quote:
        return None
    if _quote_matches(evidence.quote, value):
        return None
    return "quote_mismatch", f"quote is not present in {evidence.field}"


def _quote_matches(quote: str, value: Any) -> bool:
    if not isinstance(value, str):
        return quote.strip() == json.dumps(value, ensure_ascii=False)
    if quote in value:
        return True
    try:
        document = json.loads(value)
    except json.JSONDecodeError:
        return False
    pending = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, str) and quote in node:
            return True
        if isinstance(node, dict):
            pending.extend(node.keys())
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return False


def _validate(observations: list[AccuracyObservation]) -> None:
    if not observations:
        raise EvaluationError("at least one observation is required")
    seen: set[tuple[str, int]] = set()
    expected: dict[str, Verdict] = {}
    conditions: dict[str, str] = {}
    for row in observations:
        if not row.case_id.strip() or not row.condition.strip():
            raise EvaluationError("case_id and condition must be nonempty")
        if row.repeat < 1:
            raise EvaluationError("repeat must be >= 1")
        key = (row.case_id, row.repeat)
        if key in seen:
            raise EvaluationError(f"duplicate observation: {row.case_id} repeat {row.repeat}")
        seen.add(key)
        previous = expected.setdefault(row.case_id, row.human_verdict)
        if previous is not row.human_verdict:
            raise EvaluationError(f"human verdict changed across repeats: {row.case_id}")
        condition = conditions.setdefault(row.case_id, row.condition)
        if condition != row.condition:
            raise EvaluationError(f"condition changed across repeats: {row.case_id}")


def _prediction(row: AccuracyObservation) -> str:
    return row.ai_verdict.value if row.ai_verdict else "MISSING"


def _case_summary(case_id: str, rows: list[AccuracyObservation]) -> dict[str, Any]:
    ordered = sorted(rows, key=lambda row: row.repeat)
    predictions = [_prediction(row) for row in ordered]
    complete = "MISSING" not in predictions
    return {
        "case_id": case_id,
        "condition": ordered[0].condition,
        "human_verdict": ordered[0].human_verdict.value,
        "repeats": len(ordered),
        "predictions": predictions,
        "complete_predictions": complete,
        "agreement": len(set(predictions)) == 1 if complete and len(ordered) >= 2 else None,
    }


def _mismatch_kind(row: AccuracyObservation) -> str:
    if row.ai_verdict is None:
        return "missing"
    if row.ai_verdict is Verdict.REVIEW:
        return "uncertain"
    if row.human_verdict is Verdict.PASS and row.ai_verdict is Verdict.FAIL:
        return "false_positive"
    if row.human_verdict is Verdict.FAIL and row.ai_verdict is Verdict.PASS:
        return "false_negative"
    return "verdict_mismatch"


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _percent(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.1%}"
