"""명령행 진입점. 인자 해석과 출력만 한다. 동작은 `base_harness.app`에 있다."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from collections import Counter
from collections.abc import Sequence
from getpass import getpass
from pathlib import Path
from urllib.parse import urlsplit

from base_harness.app import Harness, RunOutput
from base_harness.config import HarnessConfig
from base_harness.errors import HarnessError
from base_harness.types import (
    EngineRunResult,
    ObjectiveSpec,
    RunConstraints,
    ScanRequest,
    ScopeSpec,
)

EXIT_OK = 0
EXIT_INCOMPLETE = 1  # 실행은 끝났지만 정상 종료(completed)가 아님
EXIT_USAGE = 2  # 설정 또는 구성 오류


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="base-harness", description="웹·API 취약점 점검 Agent Harness"
    )
    parser.add_argument("task", nargs="?", help="점검 요청 (자연어)")
    parser.add_argument("--out-dir", type=Path, help="로그·보고서 디렉터리 (기본: HARNESS_LOG_DIR)")
    parser.add_argument("--plan", type=Path, help="JSON 점검 계획 (requests 배열)")
    parser.add_argument(
        "--provider-file",
        type=Path,
        help="provider-1 JSON 모델 설정 (LLM_PROVIDER_FILE보다 우선)",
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
        config = HarnessConfig.from_env(provider_file=args.provider_file)
        if args.provider_preflight:
            _print_provider_preflight(config, args.provider_file)
            return EXIT_OK
        if args.plan:
            document = json.loads(args.plan.read_text(encoding="utf-8"))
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
            paths, report = Harness(config).run_scan(requests, out_dir=args.out_dir)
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
        objective = _objective_from_task(args.task, config)
        harness = _interactive_harness(config, objective)
        try:
            result = harness.run_iterative(objective, out_dir=args.out_dir)
        finally:
            harness.clear_auth_contexts()
    except (HarnessError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if "json" in result.reports:
        source = Path(result.reports["json"])
        shutil.copyfile(source, source.with_name("run.report.json"))
    _print_iterative_summary(result)
    return EXIT_OK if result.stop_reason.value == "planner_completed" else EXIT_INCOMPLETE


def _objective_from_task(task: str, config: HarnessConfig) -> ObjectiveSpec:
    """Pass a natural-language goal and its explicitly named URLs to the iterative planner."""
    urls = tuple(dict.fromkeys(re.findall(r"https?://[^\s<>\[\]()\"']+", task)))
    hosts = tuple(dict.fromkeys(urlsplit(url).netloc for url in urls))
    return ObjectiveSpec(
        objective=task,
        scope=ScopeSpec(allowed_hosts=hosts or config.policy.allowed_hosts, target_urls=urls),
        constraints=RunConstraints(
            max_rounds=8,
            max_intents_per_round=2,
            max_total_intents=16,
            max_total_steps=96,
            max_total_tool_calls=240,
            max_concurrency=1,
        ),
        metadata={
            "auth_setup": (
                "interactive OWNER and REQUESTER provisioning on BOLA worker selection"
                if urls else "unavailable until an authorized target URL is supplied"
            ),
            "private_objects_confirmed": "requires interactive operator confirmation",
        },
    )


def _interactive_harness(config: HarnessConfig, objective: ObjectiveSpec) -> Harness:
    """Provision BOLA credentials only after the planner selects that worker."""
    prepared = False
    status = ""
    harness: Harness

    def prepare(profile: str) -> str:
        nonlocal prepared, status
        if profile != "bola_idor":
            return ""
        if prepared:
            return status
        prepared = True
        if not objective.scope.target_urls:
            status = "auth_contexts=none; no authorized target URL was supplied"
            return status
        if not sys.stdin.isatty():
            status = "auth_contexts=none; interactive credential setup was unavailable"
            return status
        origin_parts = urlsplit(objective.scope.target_urls[0])
        origin = f"{origin_parts.scheme}://{origin_parts.netloc}"
        print(f"\nBOLA 인증 준비: {origin}")
        confirmed = input("허가된 대상이며 사용자별 비공개 객체임을 확인했나요? [y/N]: ")
        if confirmed.strip().lower() not in {"y", "yes"}:
            status = "auth_contexts=none; operator did not confirm private objects"
            return status
        mode = input("인증 방식 [bearer/cookie]: ").strip().lower()
        if mode not in {"bearer", "cookie"}:
            status = "auth_contexts=none; unsupported credential mode"
            return status
        owner = getpass("OWNER 인증값: ").strip()
        requester = getpass("REQUESTER 인증값: ").strip()
        if not owner or not requester or owner == requester:
            status = "auth_contexts=none; two distinct nonempty credentials are required"
            return status
        header = "Authorization" if mode == "bearer" else "Cookie"
        prefix = "Bearer " if mode == "bearer" else ""
        harness.register_auth_context(
            "OWNER", origin=origin, headers={header: prefix + owner}, principal_id="owner"
        )
        harness.register_auth_context(
            "REQUESTER", origin=origin, headers={header: prefix + requester},
            principal_id="requester",
        )
        status = (
            f"auth_contexts=OWNER,REQUESTER registered in memory for {origin}; "
            "private_objects_confirmed=true; private inventory not yet collected"
        )
        print("OWNER와 REQUESTER 인증 참조를 메모리에 등록했습니다.")
        return status

    harness = Harness(
        config,
        profile_setup=prepare,
        allow_bola_inventory_registration=True,
    )
    return harness


def _print_iterative_summary(result: EngineRunResult) -> None:
    print(f"run_id      {result.run_id}")
    print(f"stop_reason {result.stop_reason.value}")
    if result.error:
        print(f"error       {result.error}")
    print(f"rounds      {result.state.round_index}   intents {result.state.intents_executed}")
    for decision in result.state.decisions:
        for intent in decision.intents:
            print(f"worker      {intent.id}: {intent.worker_profile}")
    for kind, path in result.reports.items():
        print(f"report      {path}  ({kind})")


def _print_provider_preflight(config: HarnessConfig, provider_file: Path | None) -> None:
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
                    "selected_by": "argument" if provider_file else "LLM_PROVIDER_FILE",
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
