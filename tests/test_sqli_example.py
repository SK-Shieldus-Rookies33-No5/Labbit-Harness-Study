"""반복 SQLi 예제가 실행 산출물과 정확도 보고서를 함께 만드는지 검증한다."""

import json
import subprocess
import sys
from pathlib import Path


def test_repeated_sqli_check_writes_machine_and_markdown_accuracy_reports(
    tmp_path: Path,
) -> None:
    root = Path(__file__).resolve().parent.parent
    out_dir = tmp_path / "sqli-accuracy"
    completed = subprocess.run(
        [
            sys.executable,
            "examples/run_sqli_check.py",
            "--repeats",
            "2",
            "--out",
            str(out_dir),
        ],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    emitted = [json.loads(line) for line in completed.stdout.splitlines()]
    assert len(emitted) == 7
    assert {(row["case_id"], row["repeat"]) for row in emitted[:-1]} == {
        (case_id, repeat) for case_id in ("a", "f", "j") for repeat in (1, 2)
    }
    assert all(row["citation_integrity"]["passed"] is True for row in emitted[:-1])
    assert all(
        row["citation_integrity"]["scope"]
        == "syntactic citation integrity, not semantic human review"
        for row in emitted[:-1]
    )

    report = json.loads((out_dir / "accuracy.json").read_text(encoding="utf-8"))
    assert report["summary"] == {
        "observations": 6,
        "cases": 3,
        "completed": 6,
        "verdict_coverage": 1.0,
        "exact_matches": 6,
        "exact_accuracy": 1.0,
        "repeat_eligible_cases": 3,
        "repeat_complete_cases": 3,
        "repeat_agree_cases": 3,
        "repeat_agreement": 1.0,
    }
    assert report["expected_counts"] == {"FAIL": 2, "PASS": 2, "REVIEW": 2}
    assert report["predicted_counts"] == report["expected_counts"]
    assert report["citation_integrity"]["valid"] == 6
    assert len(report["runs"]) == 6
    markdown = (out_dir / "accuracy.md").read_text(encoding="utf-8")
    assert "반복 일치: 3/3 (100.0%)" in markdown
    assert "사람의 의미 검토가 아니다" in markdown
