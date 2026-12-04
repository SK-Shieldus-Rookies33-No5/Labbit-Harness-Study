"""명령행 진입점. 인자 해석과 출력만 한다. 동작은 `base_harness.app`에 있다."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from base_harness.app import Harness, RunOutput
from base_harness.config import HarnessConfig, selected_role_provider_file
from base_harness.errors import HarnessError
from base_harness.types import ScanRequest, StopReason

EXIT_OK = 0
EXIT_INCOMPLETE = 1  # 실행은 끝났지만 정상 종료(completed)가 아님
EXIT_USAGE = 2  # 설정 또는 구성 오류


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run-worker", description="워커로 단일 작업 또는 점검 목록을 실행합니다."
    )
    parser.add_argument("task", nargs="?", help="점검 요청 (자연어)")
    parser.add_argument("--out-dir", type=Path, help="로그·보고서 디렉터리 (기본: HARNESS_LOG_DIR)")
    parser.add_argument("--plan", type=Path, help="JSON 점검 계획 (requests 배열)")
    parser.add_argument(
        "--provider-file",
        type=Path,
        help=(
            "provider-1 JSON 워커 모델 설정 "
            "(LLM_WORKER_PROVIDER_FILE, LLM_PROVIDER_FILE보다 우선)"
        ),
    )
    parser.add_argument(
        "--provider-preflight",
        action="store_true",
        help="provider 설정과 wire 호환성을 네트워크 없이 점검",
    )
    args = parser.parse_args(argv)
    if sum((bool(args.task), bool(args.plan), args.provider_preflight)) != 1:
        parser.error("provide exactly one of task, --plan, or --provider-preflight")
    try:
        config = HarnessConfig.from_env(provider_file=args.provider_file, role="worker")
        if args.provider_preflight:
            _, selected_by = selected_role_provider_file(
                "worker", provider_file=args.provider_file
            )
            _print_provider_preflight(config, selected_by)
            return EXIT_OK
        if args.plan:
            document = json.loads(args.plan.read_text(encoding="utf-8"))
            if isinstance(document, dict) and "contract_checks" in document:
                # Contract checks are graded by the iterative engine (run-plan); a scan plan
                # has no settlement for them, so it refuses before any work starts.
                raise ValueError(
                    "contract_checks is not supported by run-worker scans; use run-plan"
                )
            if isinstance(document, dict) and "checklist_pdf" in document:
                # A scan plan binds no checklist catalog; refuse rather than ignore it.
                raise ValueError(
                    "checklist_pdf is not supported by run-worker scans; use run-plan"
                )
            if not isinstance(document, dict) or set(document) != {"requests"}:
                raise ValueError("plan must contain only requests")
            if not isinstance(document["requests"], list):
                raise ValueError("requests must be an array")
            requests = []
            for item in document["requests"]:
                if (
                    not isinstance(item, dict)
                    or set(item) != {"id", "check", "target", "task"}
                    or not all(isinstance(v, str) and v.strip() for v in item.values())
                ):
                    raise ValueError("each request needs nonempty id/check/target/task strings")
                requests.append(ScanRequest(**item))
            with Harness(config) as harness:
                paths, report = harness.run_scan(requests, out_dir=args.out_dir)
            print(
                json.dumps(
                    {
                        "summary": report["summary"],
                        "reports": {k: str(v) for k, v in paths.items()},
                    },
                    ensure_ascii=False,
                )
            )
            return EXIT_INCOMPLETE if report["summary"]["incomplete"] else EXIT_OK
        with Harness(config) as harness:
            output = harness.run(args.task, out_dir=args.out_dir)
    except (HarnessError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    _print_summary(output)
    return EXIT_OK if output.result.stop_reason is StopReason.COMPLETED else EXIT_INCOMPLETE


def _print_provider_preflight(config: HarnessConfig, selected_by: str) -> None:
    """비밀값을 출력하거나 provider에 연결하지 않고 로컬 계약만 출력한다."""
    model = config.model
    print(
        json.dumps(
            {
                "ok": True,
                "network_contacted": False,
                "provider": {
                    "source": "provider_json",
                    "provider_file": model.provider_file,
                    "selected_by": selected_by,
                    "base_url": model.base_url,
                    "model": model.model,
                    "api_key_env": model.api_key_env,
                },
                "compatibility": {
                    "tool_calling": {
                        "request_and_response_wire_supported": True,
                        "provider_verified": False,
                    },
                    "json_output": {
                        "tool_arguments_object_supported": True,
                        "harness_reports_supported": True,
                        "native_response_format": "not_requested",
                        "provider_verified": False,
                    },
                    "reasoning": {
                        "accepted_response_fields": ["summary", "content"],
                        "normalized_as": "reasoning",
                        "request_field": "included" if model.reasoning_effort else "omitted",
                    },
                },
            },
            ensure_ascii=False,
        )
    )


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
