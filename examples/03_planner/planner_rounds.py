"""예제 3 — 반복 플래너 실행: Planner → Worker 라운드 → 피드백, 예산, 종료 코드.

`Harness(HarnessConfig.from_env(provider_file=...))` → `harness.create_manager()` →
`start_run()` → `wait()` → `get_result()`. 실제 모델을 호출하므로 아래 준비가 필요하다.

준비
  * provider JSON(예: providers/basalt.json) 과 그 `api_key_env` 가 가리키는 환경 변수의 API 키
  * **점검 권한이 있는** 대상 URL (`--target`) 과 허용 호스트
  * provider 선택: `--provider-file` > 환경 변수 `LLM_PROVIDER_FILE` (없으면 ConfigError, 대체 없음)
    `--provider-file` 을 주면 플래너·워커가 같은 모델을 쓴다. 생략하면 역할별로
    `LLM_PLANNER_PROVIDER_FILE`/`LLM_WORKER_PROVIDER_FILE` > `LLM_PROVIDER_FILE` 순으로 고른다.
    실험 JSON 의 `planner_provider_file`/`worker_provider_file` 분리는 `run-plan` 에서 지원한다.
실행:  uv run python examples/03_planner/planner_rounds.py --target http://127.0.0.1:8000/ \
           --provider-file providers/<name>.json [--max-rounds 4] [--out-dir runs/examples/planner]
종료 코드: objective achieved 0 · failed 1 · incomplete 2 · cancelled 130
같은 일을 JSON 으로 서술해 돌리려면 `run-plan run experiments/<file>.json`.
"""

from __future__ import annotations

import argparse
import dataclasses
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.types import ObjectiveSpec, RunConstraints, ScopeSpec, objective_exit_code


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--target", required=True, help="점검 대상 URL (http/https, 권한 있는 대상)")
    p.add_argument(
        "--allowed-host", action="append", help="허용 호스트[:포트] (기본: --target 호스트)"
    )
    p.add_argument("--provider-file", help="provider-1 JSON (LLM_PROVIDER_FILE 보다 우선)")
    p.add_argument("--objective", help="목표 문장 (기본: 엔드포인트 탐색과 보안 헤더 점검)")
    p.add_argument("--max-rounds", type=int, default=4)
    p.add_argument("--max-intents-per-round", type=int, default=2)
    p.add_argument("--max-total-intents", type=int, default=8)
    p.add_argument("--max-total-steps", type=int, default=24)
    p.add_argument("--max-total-tool-calls", type=int, default=30)
    p.add_argument("--max-concurrency", type=int, default=1)
    p.add_argument("--wait-timeout", type=float, default=600.0, help="초과하면 취소(초)")
    p.add_argument("--use-proxy", action="store_true", help="워커 HTTP 를 캡처 프록시로 보낸다")
    p.add_argument("--out-dir", type=Path, default=Path("runs/examples/planner_rounds"))
    args = p.parse_args(argv)
    if urlsplit(args.target).scheme not in {"http", "https"} or not urlsplit(args.target).hostname:
        p.error("--target must be an http:// or https:// URL")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    constraints = RunConstraints(  # 값 검증은 RunConstraints 가 한다(잘못되면 ValueError)
        max_rounds=args.max_rounds,
        max_intents_per_round=args.max_intents_per_round,
        max_total_intents=args.max_total_intents,
        max_total_steps=args.max_total_steps,
        max_total_tool_calls=args.max_total_tool_calls,
        max_concurrency=args.max_concurrency,
    )
    # 모델은 provider JSON 에서만 온다. 선택이 없으면 여기서 ConfigError 로 멈춘다(네트워크 이전).
    config = HarnessConfig.from_env(provider_file=args.provider_file)
    hosts = tuple(args.allowed_host or [urlsplit(args.target).netloc])
    config = dataclasses.replace(config, policy=PolicyConfig(allowed_hosts=hosts))
    harness = Harness(config, use_http_proxy=args.use_proxy)
    scope = ScopeSpec(allowed_hosts=hosts, target_urls=(args.target,))
    objective = args.objective or (
        f"Discover endpoints on {args.target} and check the security headers of what you find; "
        "record each verdict with report_finding."
    )
    spec = ObjectiveSpec(objective=objective, scope=scope, constraints=constraints)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    manager = harness.create_manager(out_dir=args.out_dir)
    try:
        run_id = manager.start_run(spec, background=True).run_id
        try:
            snapshot = manager.wait(run_id, timeout_s=args.wait_timeout)
        except (TimeoutError, KeyboardInterrupt):
            manager.cancel_run(run_id, reason="stop requested")
            try:
                snapshot = manager.wait(run_id, timeout_s=30.0)
            except TimeoutError:
                print(f"run {run_id} is still settling after cancel; see {args.out_dir / run_id}")
                return 1
        result = manager.get_result(run_id)
        if result is None:
            print(f"run {run_id} has no result (status={snapshot.status.value})")
            return 1
        state = result.state
        for d in state.decisions:
            print(f"round {d.round_index}: {d.action.value} [{', '.join(i.id for i in d.intents)}]")
        print(
            f"findings={len(state.findings)} vulnerabilities={len(result.vulnerabilities)} "
            f"evidence_snapshots={len(result.evidence_snapshots)}"
        )
        for work in result.incomplete_work:
            print(
                f"incomplete_work: {work.intent_id} round={work.round_index} reason={work.reason}"
            )
        code = objective_exit_code(result.objective_outcome)
        print(
            f"run_id={run_id} status={snapshot.status.value} stop_reason={result.stop_reason.value}"
        )
        print(f"objective_outcome={result.objective_outcome.value} exit_code={code}")
        print(f"artifacts: {args.out_dir / run_id}")
        return code
    finally:
        manager.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
