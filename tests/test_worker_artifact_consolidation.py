"""내부 Worker 산출물이 사용자 실행 단위 네 파일로 정리되는지 검사한다."""

import json

import pytest

from base_harness.report import consolidate_worker_artifacts


def _jsonl(path, *records) -> None:
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
        encoding="utf-8",
    )


def test_consolidates_secondary_worker_evidence_and_removes_intermediate_files(tmp_path) -> None:
    events = tmp_path / "assessment.events.jsonl"
    transactions = tmp_path / "assessment.transactions.jsonl"
    secondary_events = tmp_path / "account.events.jsonl"
    secondary_transactions = tmp_path / "account.transactions.jsonl"
    secondary_report = tmp_path / "account.md"
    candidates = tmp_path / "assessment.candidates.md"
    final_report = tmp_path / "assessment.md"
    _jsonl(events, {"run_id": "main", "event": "run_start"})
    _jsonl(transactions, {"run_id": "main", "transaction_id": "read"})
    _jsonl(secondary_events, {"run_id": "account", "event": "run_start"})
    _jsonl(secondary_transactions, {"run_id": "account", "transaction_id": "write"})
    secondary_report.write_text("중간 보고서", encoding="utf-8")
    candidates.write_text("후보", encoding="utf-8")
    final_report.write_text("최종 보고서", encoding="utf-8")

    consolidate_worker_artifacts(
        primary_events=events,
        primary_transactions=transactions,
        secondary_events=secondary_events,
        secondary_transactions=secondary_transactions,
        redundant_reports=(secondary_report,),
    )

    assert {path.name for path in tmp_path.iterdir()} == {
        "assessment.md",
        "assessment.candidates.md",
        "assessment.events.jsonl",
        "assessment.transactions.jsonl",
    }
    assert [json.loads(line)["run_id"] for line in events.read_text().splitlines()] == [
        "main",
        "account",
    ]
    assert [
        json.loads(line)["transaction_id"] for line in transactions.read_text().splitlines()
    ] == ["read", "write"]


def test_does_not_delete_secondary_files_when_jsonl_is_corrupt(tmp_path) -> None:
    events = tmp_path / "main.events.jsonl"
    transactions = tmp_path / "main.transactions.jsonl"
    secondary_events = tmp_path / "worker.events.jsonl"
    secondary_transactions = tmp_path / "worker.transactions.jsonl"
    _jsonl(events, {"run_id": "main"})
    _jsonl(transactions, {"run_id": "main"})
    _jsonl(secondary_events, {"run_id": "worker"})
    secondary_transactions.write_text("not-json\n", encoding="utf-8")

    with pytest.raises(ValueError, match="손상된 JSONL"):
        consolidate_worker_artifacts(
            primary_events=events,
            primary_transactions=transactions,
            secondary_events=secondary_events,
            secondary_transactions=secondary_transactions,
        )

    assert secondary_events.exists()
    assert secondary_transactions.exists()
