"""여러 실행을 하나의 보고서로 통합하며 증거의 실제 파일 위치를 확인한다."""

import json
from pathlib import Path
from typing import Any

from base_harness.types import RunResult, ScanRequest

from .json_reporter import JsonReporter
from .markdown_reporter import MarkdownReporter, _cell


def _records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def evidence_links(result: RunResult, transactions: Path) -> tuple[list[dict], list[str]]:
    """run_id + call_id로 이벤트와 HTTP 원본의 1-based 줄 번호를 연결한다."""
    links, issues = [], []
    try:
        events, records = _records(Path(result.log_path)), _records(transactions)
    except (OSError, ValueError) as exc:
        return [], [f"증거 파일 읽기 실패: {type(exc).__name__}"]

    def event_lines(cid: str, kind: str) -> list[int]:
        return [
            i
            for i, e in enumerate(events, 1)
            if e.get("run_id") == result.run_id
            and e.get("event") == kind
            and e["data"].get("call_id") == cid
            and (kind != "tool_result" or e["data"].get("status") == "ok")
        ]

    for finding_index, finding in enumerate(result.findings):
        for ref in finding.evidence:
            calls = event_lines(ref.call_id, "tool_call")
            outcomes = event_lines(ref.call_id, "tool_result")
            source_ids = [ref.call_id]
            if len(calls) == 1:
                call = events[calls[0] - 1]["data"]
                arguments = call.get("arguments") or {}
                if call.get("name") == "http_extract":
                    source_ids = [arguments.get("transaction_id", "")]
                elif call.get("name") == "http_compare":
                    source_ids = [arguments.get("baseline_id", ""), arguments.get("test_id", "")]
            for source_id in source_ids:
                source_calls = event_lines(source_id, "tool_call")
                source_results = event_lines(source_id, "tool_result")
                http = [
                    i
                    for i, r in enumerate(records, 1)
                    if r.get("run_id") == result.run_id
                    and r.get("transaction_id") == source_id
                    and r.get("response") is not None
                ]
                valid = (
                    len(calls)
                    == len(outcomes)
                    == len(http)
                    == len(source_calls)
                    == len(source_results)
                    == 1
                )
                if valid:
                    valid = (
                        calls[0] < outcomes[0]
                        and source_calls[0] < source_results[0]
                        and (source_id == ref.call_id or source_results[0] < calls[0])
                    )
                links.append(
                    {
                        "finding_index": finding_index,
                        "run_id": result.run_id,
                        "call_id": ref.call_id,
                        "source_call_id": source_id,
                        "source_tool_call_line": source_calls[0]
                        if len(source_calls) == 1
                        else None,
                        "source_tool_result_line": source_results[0]
                        if len(source_results) == 1
                        else None,
                        "status": "linked" if valid else "unresolved",
                        "events_path": str(Path(result.log_path).resolve()),
                        "tool_call_line": calls[0] if len(calls) == 1 else None,
                        "tool_result_line": outcomes[0] if len(outcomes) == 1 else None,
                        "transactions_path": str(transactions.resolve()),
                        "transaction_line": http[0] if len(http) == 1 else None,
                    }
                )
                if not valid:
                    issues.append(f"HTTP/성공 Tool 로그 연결 불충분: {ref.call_id} → {source_id}")
    return links, issues


def write_scan_report(
    scan_id: str,
    entries: list[tuple[ScanRequest, RunResult, Path]],
    out_dir: Path,
) -> tuple[dict[str, Path], dict[str, Any]]:
    runs, findings, coverage = [], [], []
    markdown = ["# 통합 웹·API 점검 보고서", "", f"점검 ID: {scan_id}", ""]
    for request, result, transactions in entries:
        links, issues = evidence_links(result, transactions)
        matching = [
            f for f in result.findings if f.check == request.check and f.target == request.target
        ]
        if result.stop_reason != "completed":
            issues.append(f"실행 미완료: {result.stop_reason}")
        if len(matching) != len(result.findings):
            issues.append("계획한 check/target 외 판정 포함")
        if not matching:
            issues.append("계획한 check/target과 일치하는 판정 없음")
        if any(f.verdict != "REVIEW" and not f.evidence for f in result.findings):
            issues.append("PASS/FAIL 판정의 증거 없음")
        verdicts = [f.verdict.value for f in matching]
        verdict = (
            "FAIL"
            if "FAIL" in verdicts
            else "REVIEW"
            if issues or not verdicts or "REVIEW" in verdicts
            else "PASS"
        )
        coverage.append(
            {
                "request_id": request.id,
                "check": request.check,
                "target": request.target,
                "run_id": result.run_id,
                "verdict": verdict,
                "complete": not issues,
                "issues": issues,
            }
        )
        report = json.loads(JsonReporter().render(result))
        runs.append(
            {
                "request_id": request.id,
                "report": report,
                "transactions_path": str(transactions.resolve()),
                "evidence_links": links,
            }
        )
        findings.extend(
            {"request_id": request.id, "run_id": result.run_id, **f} for f in report["findings"]
        )
    overall = (
        "FAIL"
        if any(f["verdict"] == "FAIL" for f in findings)
        else "REVIEW"
        if not coverage or any(c["verdict"] == "REVIEW" for c in coverage)
        else "PASS"
    )
    payload = {
        "schema_version": "scan-1",
        "scan_id": scan_id,
        "summary": {
            "verdict": overall,
            "requests": len(entries),
            "incomplete": sum(not c["complete"] for c in coverage),
            "total": len(findings),
            **{v: sum(f["verdict"] == v for f in findings) for v in ("PASS", "FAIL", "REVIEW")},
        },
        "coverage": coverage,
        "findings": findings,
        "runs": runs,
    }
    markdown.extend(
        [
            f"전체 판정: **{overall}**",
            "",
            "## 계획 대비 수행 결과",
            "",
            "| 요청 | 항목 | 대상 | 판정 | 완료 | 확인 사항 |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for c in coverage:
        values = [
            c["request_id"],
            c["check"],
            c["target"],
            c["verdict"],
            c["complete"],
            "; ".join(c["issues"]),
        ]
        markdown.append("| " + " | ".join(_cell(v) for v in values) + " |")
    for (request, result, _), run in zip(entries, runs, strict=True):
        markdown.extend(
            [
                "",
                f"## 요청 {_cell(request.id)}",
                "",
                "\n".join(
                    "##" + line if line.startswith("#") else line
                    for line in MarkdownReporter().render(result).splitlines()
                ),
                "### 증거 위치 (줄 번호는 1부터 시작)",
                "",
            ]
        )
        for link in run["evidence_links"]:
            markdown.append(
                f"- `{_cell(link['call_id'])}` ({link['status']}): "
                f"{_cell(link['events_path'])} "
                f"호출 L{link['tool_call_line']} / 결과 L{link['tool_result_line']}; "
                f"원본 `{_cell(link['source_call_id'])}` "
                f"호출 L{link['source_tool_call_line']} / 결과 L{link['source_tool_result_line']}; "
                f"{_cell(link['transactions_path'])} L{link['transaction_line']}"
            )
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {"json": out_dir / f"{scan_id}.scan.json", "markdown": out_dir / f"{scan_id}.scan.md"}
    paths["json"].write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    paths["markdown"].write_text("\n".join(markdown) + "\n", encoding="utf-8")
    return paths, payload
