"""명령행 진입점. 인자 해석과 출력만 한다. 동작은 `base_harness.app`에 있다."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from base_harness.app import Harness, RunOutput
from base_harness.config import HarnessConfig
from base_harness.errors import HarnessError
from base_harness.types import StopReason

EXIT_OK = 0
EXIT_INCOMPLETE = 1  # 실행은 끝났지만 정상 종료(completed)가 아님
EXIT_USAGE = 2  # 설정 또는 구성 오류


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="base-harness", description="웹·API 취약점 점검 Agent Harness"
    )
    parser.add_argument("task", help="점검 요청 (자연어)")
    parser.add_argument("--out-dir", type=Path, help="로그·보고서 디렉터리 (기본: HARNESS_LOG_DIR)")
    args = parser.parse_args(argv)
    try:
        output = Harness(HarnessConfig.from_env()).run(args.task, out_dir=args.out_dir)
    except HarnessError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    _print_summary(output)
    return EXIT_OK if output.result.stop_reason is StopReason.COMPLETED else EXIT_INCOMPLETE


def _print_summary(output: RunOutput) -> None:
    result = output.result
    counts = Counter(finding.verdict.value for finding in result.findings)
    print(f"run_id      {result.run_id}")
    print(f"stop_reason {result.stop_reason.value}")
    if result.error:
        print(f"error       {result.error}")
    print(f"steps       {result.steps}   tool_calls {result.tool_calls}")
    print(f"findings    FAIL {counts['FAIL']}  REVIEW {counts['REVIEW']}  PASS {counts['PASS']}")
    print(f"log         {output.log_path}")
    print(f"http        {output.transactions_path}")
    for kind, path in output.reports.items():
        print(f"report      {path}  ({kind})")
    if result.final_text:
        print(f"\n{result.final_text}")


if __name__ == "__main__":
    raise SystemExit(main())
