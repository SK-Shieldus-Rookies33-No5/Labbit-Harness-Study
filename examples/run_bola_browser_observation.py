"""두 사용자가 전용 Chrome에서 수행한 정상 기능을 자동 수집해 BOLA를 점검한다."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from base_harness.policy import ApprovalRequest
from base_harness.workers import (
    BrowserObservationError,
    GenericBolaError,
    observe_browser_traffic,
    run_bola_har_worker,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--origin", required=True, help="예: https://bank.ctype.cloud")
    result.add_argument("--start-url", default="", help="생략 시 origin의 /에서 시작")
    result.add_argument("--with-bystander", action="store_true")
    result.add_argument("--allow-local-helper", action="store_true")
    result.add_argument("--out", type=Path, default=Path("runs/bola-browser"))
    result.add_argument("--authorized", action="store_true")
    result.add_argument("--confirm-private-objects", action="store_true")
    return result


def _wait(message: str) -> None:
    print("\n" + message)
    print("조회뿐 아니라 승인 가능한 가역 변경 기능도 정상적으로 한 번 수행하세요.")
    input()


def _approve_write(request: ApprovalRequest) -> bool:
    print("\n[Planner 승인 요청] 관찰한 정상 요청으로 write BOLA를 검증합니다.")
    print(f"- 요청: {request.method} {request.url}")
    print(f"- 공격자 인증 문맥: {request.auth_context_id or '미지정'}")
    if request.body_preview:
        print(f"- 요청 Body: {request.body_preview}")
    print("- 허용 범위: 시험 1회와 같은 Method+URL의 원상복구 1회")
    print("- 거부하면 실행하지 않고 REVIEW로 남긴 뒤 다음 사례를 계속합니다.")
    return input("허용할까요? [y/N]: ").strip().lower() in {"y", "yes"}


def _observe(args: argparse.Namespace, label: str, filename: str):
    print(f"\n[{label}] 전용 Chrome을 엽니다.")
    print("다른 사용자가 로그인된 기존 Chrome과 분리된 새 창입니다.")
    observation = observe_browser_traffic(
        origin=args.origin,
        start_url=args.start_url,
        output_path=args.out / filename,
        label=label,
        wait_for_user=_wait,
        allow_local_network=args.allow_local_helper,
    )
    if not observation.auth_headers:
        raise BrowserObservationError(
            f"{label} 트래픽에서 Cookie·Authorization·API Key를 확인하지 못했습니다."
        )
    print(
        f"[{label}] {observation.request_count}건 수집: "
        f"{', '.join(observation.methods) or '메서드 없음'}"
    )
    return observation


def main() -> int:
    args = parser().parse_args()
    if not args.authorized or not args.confirm_private_objects:
        raise SystemExit(
            "점검 권한과 테스트 객체의 비공개 소유권을 확인한 뒤 "
            "--authorized --confirm-private-objects를 추가하세요."
        )
    args.out.mkdir(parents=True, exist_ok=True)
    observations = []
    try:
        owner = _observe(args, "사용자 A", "owner.masked.har")
        observations.append(owner)
        requester = _observe(args, "사용자 B", "requester.masked.har")
        observations.append(requester)
        bystander = None
        if args.with_bystander:
            bystander = _observe(args, "독립된 제3 사용자", "bystander.masked.har")
            observations.append(bystander)
        output = run_bola_har_worker(
            origin=args.origin,
            owner_har=owner.har_path,
            requester_har=requester.har_path,
            bystander_har=bystander.har_path if bystander else None,
            owner_auth_headers=owner.auth_headers,
            requester_auth_headers=requester.auth_headers,
            bystander_auth_headers=bystander.auth_headers if bystander else None,
            out_dir=args.out,
            progress=print,
            approval_prompt=_approve_write,
        )
    except (BrowserObservationError, GenericBolaError, OSError, ValueError) as exc:
        print(f"점검 중단: {exc}")
        return 2
    finally:
        for observation in observations:
            observation.auth_headers.clear()

    counts = Counter(item.verdict.value for item in output.run.result.findings)
    print(f"완료: FAIL {counts['FAIL']} / REVIEW {counts['REVIEW']} / PASS {counts['PASS']}")
    print(f"후보 목록: {output.candidates_path}")
    print(f"HTTP 증거: {output.run.transactions_path}")
    print(f"Markdown 보고서: {output.run.reports['markdown']}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
