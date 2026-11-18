"""LLM 브라우저 관찰로 정상 요청을 수집하고 범용 BOLA/IDOR를 재현한다."""

from __future__ import annotations

import argparse
from collections import Counter
from getpass import getpass
from pathlib import Path

from base_harness.config import HarnessConfig
from base_harness.model import OpenAICompatClient
from base_harness.policy import ApprovalRequest
from base_harness.workers import (
    BolaPromptError,
    BrowserCredential,
    BrowserObservationError,
    GenericBolaError,
    parse_bola_prompt,
    run_bola_har_worker,
    run_llm_browser_observation,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--origin", required=True, help="허가받은 대상 Origin")
    result.add_argument("--start-url", default="", help="선택: 최초 로그인 또는 앱 URL")
    result.add_argument("--description-file", type=Path)
    result.add_argument("--goal-file", type=Path)
    result.add_argument("--with-bystander", action="store_true")
    result.add_argument(
        "--allow-local-helper",
        action="store_true",
        help="대상 Origin이 LabbitSign 같은 로컬 보조 프로그램에 접근하도록 허용",
    )
    result.add_argument(
        "--max-browser-actions",
        type=int,
        default=0,
        help="0이면 새 화면·기능이 없을 때까지 탐색(양수면 LLM 동작 상한)",
    )
    result.add_argument("--max-cases", type=int, default=0)
    result.add_argument("--out", type=Path, default=Path("runs/bola-autonomous"))
    result.add_argument("--authorized", action="store_true")
    result.add_argument("--confirm-private-objects", action="store_true")
    return result


def _block(label: str) -> str:
    print(f"{label}을 입력하세요. 마지막에 빈 줄을 한 번 입력하면 끝납니다.")
    lines: list[str] = []
    while True:
        line = input()
        if not line:
            break
        lines.append(line)
    return "\n".join(lines)


def _text(path: Path | None, label: str) -> str:
    return path.read_text(encoding="utf-8") if path else _block(label)


def _credential(label: str) -> BrowserCredential:
    return BrowserCredential(
        input(f"{label} 아이디: ").strip(),
        getpass(f"{label} 비밀번호: "),
    )


def _approve(request: ApprovalRequest) -> bool:
    print("\n[실행 권한 요청] 상태가 바뀔 수 있는 동작을 발견했습니다.")
    print(f"- 기능: {request.body_preview or '화면 동작'}")
    print(f"- 예상 요청: {request.method} {request.url}")
    if request.tool == "browser_autonomous_observe":
        print("- 현재 단계: 정상 기능 관찰(실제 요청은 HAR에 수집됨)")
        print("- 삭제·송금·결제·승인 등 고위험 기능은 승인해도 자동 실행하지 않습니다.")
    else:
        print("- 현재 단계: 다른 사용자의 객체로 교차 재현 후 원상복구")
        print("- 같은 Method+URL에 시험 1회와 복구 1회만 허용됩니다.")
    print("- 거부하면 실행하지 않고 REVIEW로 남깁니다.")
    return input("이 동작을 허용할까요? [y/N]: ").strip().lower() in {"y", "yes"}


def _observe(
    *,
    model: OpenAICompatClient,
    credential: BrowserCredential,
    args: argparse.Namespace,
    label: str,
    filename: str,
):
    print(f"\n[{label}] 별도 Chrome에서 자동 로그인·정상 기능 관찰을 시작합니다.")
    observation = run_llm_browser_observation(
        model=model,
        credential=credential,
        origin=args.origin,
        start_url=args.start_url,
        output_path=args.out / filename,
        label=label,
        max_actions=args.max_browser_actions,
        allow_local_network=args.allow_local_helper,
        approval_prompt=_approve,
    )
    if not observation.auth_headers:
        raise BrowserObservationError(
            f"{label} 세션에서 Cookie·Authorization·API Key를 확인하지 못했습니다."
        )
    print(
        f"[{label}] HTTP {observation.request_count}건 수집 "
        f"({', '.join(observation.methods) or '메서드 없음'}), "
        f"범위 밖 상태 변경 {len(observation.blocked_requests)}건 차단"
    )
    return observation


def _append_browser_reviews(path: Path, observations) -> None:
    items = [
        (observation.label, review)
        for observation in observations
        for review in observation.review_items
    ]
    if not items:
        return
    lines = [
        "",
        "## 자동 브라우저에서 실행하지 않은 항목 (REVIEW)",
        "",
        "다음 기능은 사용자 거부, 승인 수단 부재 또는 복구 불명확으로 요청을 보내지 않았습니다.",
        "",
        *[f"- **{label}**: {review}" for label, review in items],
        "",
    ]
    with path.open("a", encoding="utf-8") as stream:
        stream.write("\n".join(lines))


def main() -> int:
    args = parser().parse_args()
    if not args.authorized or not args.confirm_private_objects:
        raise SystemExit(
            "점검 권한과 테스트 객체의 비공개 소유권을 확인한 뒤 "
            "--authorized --confirm-private-objects를 추가하세요."
        )
    try:
        spec = parse_bola_prompt(
            _text(args.description_file, "설명"),
            _text(args.goal_file, "목표"),
        )
    except (OSError, BolaPromptError) as exc:
        print(f"입력 오류: {exc}")
        return 2
    if spec.origin.rstrip("/") != args.origin.rstrip("/"):
        print(
            "입력 오류: 설명의 대상 Origin과 --origin이 다릅니다. "
            f"설명={spec.origin}, 명령행={args.origin.rstrip('/')}"
        )
        return 2
    if not args.start_url:
        args.start_url = spec.seed_urls[0]
    args.out.mkdir(parents=True, exist_ok=True)
    credentials = [_credential("테스트 사용자 A"), _credential("테스트 사용자 B")]
    if args.with_bystander:
        credentials.append(_credential("독립된 제3 사용자"))
    observations = []
    try:
        model = OpenAICompatClient(HarnessConfig.from_env().model)
        owner = _observe(
            model=model,
            credential=credentials[0],
            args=args,
            label="사용자 A",
            filename="owner.masked.har",
        )
        observations.append(owner)
        requester = _observe(
            model=model,
            credential=credentials[1],
            args=args,
            label="사용자 B",
            filename="requester.masked.har",
        )
        observations.append(requester)
        bystander = None
        if args.with_bystander:
            bystander = _observe(
                model=model,
                credential=credentials[2],
                args=args,
                label="독립된 제3 사용자",
                filename="bystander.masked.har",
            )
            observations.append(bystander)
        output = run_bola_har_worker(
            origin=args.origin,
            owner_har=owner.har_path,
            requester_har=requester.har_path,
            bystander_har=bystander.har_path if bystander else None,
            owner_auth_headers=owner.auth_headers,
            requester_auth_headers=requester.auth_headers,
            bystander_auth_headers=bystander.auth_headers if bystander else None,
            allowed_url_paths=spec.allowed_url_paths,
            task=spec.task,
            out_dir=args.out,
            max_cases=args.max_cases,
            progress=print,
            approval_prompt=_approve,
        )
        _append_browser_reviews(output.run.reports["markdown"], observations)
    except (BrowserObservationError, GenericBolaError, OSError, ValueError) as exc:
        print(f"점검 중단: {exc}")
        return 2
    finally:
        for credential in credentials:
            credential.clear()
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
