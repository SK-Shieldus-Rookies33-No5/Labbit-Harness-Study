"""`run_day2_dataset.py`가 남긴 results.jsonl을 집계해 Markdown으로 출력한다.

실행:  uv run python examples/summarize_day2_results.py <출력 디렉터리>
"""

import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

VERDICTS = ("PASS", "FAIL", "REVIEW")


def main() -> None:
    path = Path(sys.argv[1]) / "results.jsonl"
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    total = len(rows)
    verdict_ok = [r for r in rows if r["verdict"] == r["expected_verdict"]]
    both_ok = [r for r in verdict_ok if r["reason_code"] == r["expected_reason"]]
    recorded = [r for r in rows if r["findings"] == 1]
    completed = [r for r in rows if r["stop_reason"] == "completed"]

    print(f"# day2 SQLi 자료 하네스 판정 결과 ({rows[0]['model']})\n")
    print(f"- 실행: {total}회 ({len({r['case_id'] for r in rows})}개 사례)")
    print(f"- 정상 종료: {len(completed)}/{total}, 판정 1건 기록: {len(recorded)}/{total}")
    print(f"- 판정 정확도: {_pct(len(verdict_ok), total)}")
    print(f"- 판정+사유 정확도: {_pct(len(both_ok), total)}")
    seconds = [r["seconds"] for r in rows]
    print(
        f"- 실행당 시간: 중앙값 {statistics.median(seconds):.1f}초, 최대 {max(seconds):.1f}초; "
        f"모델 호출 중앙값 {statistics.median(r['steps'] for r in rows):g}회"
    )

    print("\n## 혼동행렬 (행: 정답, 열: 하네스 판정)\n")
    print("| 정답 \\ 판정 | PASS | FAIL | REVIEW | 없음 |")
    print("|---|---:|---:|---:|---:|")
    matrix = Counter((r["expected_verdict"], r["verdict"]) for r in rows)
    for expected in VERDICTS:
        cells = [matrix[(expected, got)] for got in (*VERDICTS, None)]
        print(f"| {expected} | " + " | ".join(str(c) for c in cells) + " |")

    by_case = defaultdict(list)
    for row in sorted(rows, key=lambda r: (r["case_id"], r["repeat"])):
        by_case[row["case_id"]].append(row)
    print("\n## 사례별\n")
    print("| 사례 | 정답 | 반복별 판정 | 판정 일치 | 사유 일치 | 반복 안정 |")
    print("|---|---|---|---:|---:|---|")
    for case_id, items in by_case.items():
        want = f"{items[0]['expected_verdict']} / {items[0]['expected_reason']}"
        got = "<br>".join(f"{r['verdict']} / {r['reason_code']}" for r in items)
        verdicts = sum(r["verdict"] == r["expected_verdict"] for r in items)
        reasons = sum(
            r["verdict"] == r["expected_verdict"] and r["reason_code"] == r["expected_reason"]
            for r in items
        )
        stable = "예" if len({(r["verdict"], r["reason_code"]) for r in items}) == 1 else "아니오"
        print(
            f"| {case_id} | {want} | {got} | {verdicts}/{len(items)} | "
            f"{reasons}/{len(items)} | {stable} |"
        )

    odd = [r for r in rows if r["findings"] != 1 or r["stop_reason"] != "completed"]
    if odd:
        print("\n## 비정상 실행\n")
        for r in odd:
            print(
                f"- {r['case_id']} r{r['repeat']}: stop={r['stop_reason']} "
                f"findings={r['findings']} {r['error']}"
            )


def _pct(part: int, whole: int) -> str:
    return f"{part / whole:.1%} ({part}/{whole})"


if __name__ == "__main__":
    main()
