"""대상·허가 범위와 두 사용자 인증정보로 범용 BOLA 점검을 실행한다."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
from getpass import getpass
from pathlib import Path

from base_harness.policy import ApprovalRequest
from base_harness.workers import (
    BolaPromptError,
    GenericBolaError,
    PasswordLoginError,
    parse_bola_prompt,
    password_login_session,
    run_bola_crawl_worker,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--description-file", type=Path)
    result.add_argument("--goal-file", type=Path)
    result.add_argument(
        "--max-pages",
        type=int,
        default=0,
        help="정상 읽기 탐색 상한(기본 0: 새 동일 출처 경로가 없을 때까지)",
    )
    result.add_argument(
        "--max-cases",
        type=int,
        default=0,
        help="BOLA 실행 사례 상한(기본 0: 발견한 실행 가능 사례 전체)",
    )
    result.add_argument("--out", type=Path, default=Path("runs/bola-assessment"))
    result.add_argument(
        "--auth-mode",
        choices=("auto", "password", "bearer", "cookie"),
        default="auto",
        help="인증 방식(기본값 auto: Basic·HTML·OpenAPI JSON·암호화 JSON 자동 판별)",
    )
    result.add_argument(
        "--with-bystander",
        action="store_true",
        help="독립된 제3 사용자로 공개·공유 자원 오탐을 추가 확인",
    )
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


def _discard_output(output) -> None:
    paths = [
        output.candidates_path,
        output.run.log_path,
        output.run.transactions_path,
        *output.run.reports.values(),
    ]
    for path in paths:
        path.unlink(missing_ok=True)


def _approve_write(request: ApprovalRequest) -> bool:
    print("\n[Planner 승인 요청] 상태 변경 BOLA 검증에 쓰기 권한이 필요합니다.")
    print(f"- 요청: {request.method} {request.url}")
    print(f"- 인증 문맥: {request.auth_context_id or '미지정'}")
    if request.body_preview:
        print(f"- 요청 Body: {request.body_preview}")
    print("- 허용 범위: 위 Method+URL의 시험 1회와 동일 경로 원상복구 1회")
    print("- 거부하면 요청을 보내지 않고 확인 필요로 기록합니다.")
    return input("이 쓰기 요청과 원상복구를 허용할까요? [y/N]: ").strip().lower() in {
        "y",
        "yes",
    }


def _credentials(
    auth_mode: str, origin: str, start_url: str, *, with_bystander: bool = False
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    """비밀값을 명령행이나 산출물에 남기지 않고 두 인증 문맥을 준비한다."""
    if auth_mode == "bearer":
        owner_token = getpass("테스트 사용자 A Bearer Token: ").strip()
        requester_token = getpass("테스트 사용자 B Bearer Token: ").strip()
        bystander_token = (
            getpass("독립된 제3 사용자 Bearer Token: ").strip() if with_bystander else ""
        )
        if not owner_token or not requester_token or owner_token == requester_token:
            raise PasswordLoginError("서로 다른 두 사용자의 Bearer Token이 필요합니다.")
        if with_bystander and (
            not bystander_token or bystander_token in {owner_token, requester_token}
        ):
            raise PasswordLoginError("제3 사용자의 Bearer Token도 서로 달라야 합니다.")
        return (
            {"Authorization": f"Bearer {owner_token}"},
            {"Authorization": f"Bearer {requester_token}"},
            {"Authorization": f"Bearer {bystander_token}"} if bystander_token else {},
        )
    if auth_mode == "cookie":
        owner_cookie = getpass("테스트 사용자 A Cookie(name=value; ...): ").strip()
        requester_cookie = getpass("테스트 사용자 B Cookie(name=value; ...): ").strip()
        bystander_cookie = (
            getpass("독립된 제3 사용자 Cookie(name=value; ...): ").strip()
            if with_bystander
            else ""
        )
        if not owner_cookie or not requester_cookie or owner_cookie == requester_cookie:
            raise PasswordLoginError("서로 다른 두 사용자의 Cookie가 필요합니다.")
        if with_bystander and (
            not bystander_cookie or bystander_cookie in {owner_cookie, requester_cookie}
        ):
            raise PasswordLoginError("제3 사용자의 Cookie도 서로 달라야 합니다.")
        return (
            {"Cookie": owner_cookie},
            {"Cookie": requester_cookie},
            {"Cookie": bystander_cookie} if bystander_cookie else {},
        )

    user1_id = input("테스트 계정 A 아이디: ").strip()
    user1_password = getpass("테스트 계정 A 비밀번호: ")
    user2_id = input("테스트 계정 B 아이디: ").strip()
    user2_password = getpass("테스트 계정 B 비밀번호: ")
    user3_id = input("독립된 제3 계정 아이디: ").strip() if with_bystander else ""
    user3_password = getpass("독립된 제3 계정 비밀번호: ") if with_bystander else ""
    try:
        print("HTML Form 또는 공개키 기반 암호화 JSON 로그인을 찾아 세션을 준비합니다.")
        owner_session = password_login_session(
            origin=origin,
            login_id=user1_id,
            password=user1_password,
            start_url=start_url,
        )
        requester_session = password_login_session(
            origin=origin,
            login_id=user2_id,
            password=user2_password,
            start_url=start_url,
        )
        bystander_session = (
            password_login_session(
                origin=origin,
                login_id=user3_id,
                password=user3_password,
                start_url=start_url,
            )
            if with_bystander
            else None
        )
        if owner_session.headers == requester_session.headers:
            raise PasswordLoginError("두 로그인 결과가 같아 서로 다른 사용자를 확인할 수 없습니다.")
        if bystander_session and bystander_session.headers in (
            owner_session.headers,
            requester_session.headers,
        ):
            raise PasswordLoginError("제3 로그인 결과도 다른 두 사용자와 달라야 합니다.")
        return (
            owner_session.headers,
            requester_session.headers,
            bystander_session.headers if bystander_session else {},
        )
    finally:
        user1_password = ""
        user2_password = ""
        user3_password = ""


def main() -> int:
    args = parser().parse_args()
    if not args.authorized or not args.confirm_private_objects:
        raise SystemExit(
            "점검 권한과 두 테스트 계정의 비공개 객체 소유권을 확인한 뒤 "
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

    owner: dict[str, str] = {}
    requester: dict[str, str] = {}
    bystander: dict[str, str] = {}
    try:
        owner, requester, bystander = _credentials(
            args.auth_mode,
            spec.origin,
            spec.seed_urls[0],
            with_bystander=args.with_bystander,
        )

        def crawl():
            return run_bola_crawl_worker(
                origin=spec.origin,
                owner_auth_headers=owner,
                requester_auth_headers=requester,
                bystander_auth_headers=bystander or None,
                seed_urls=spec.seed_urls,
                allowed_url_paths=spec.allowed_url_paths,
                task=spec.task,
                out_dir=args.out,
                max_pages=args.max_pages,
                max_cases=args.max_cases,
                progress=print,
                approval_prompt=_approve_write,
            )

        output = crawl()
        if output.run.result.tool_calls == 0 and spec.allowed_url_paths != ("/**",):
            print(
                "\n현재 허가 범위에서는 객체 후보를 찾지 못했습니다. "
                f"입력된 범위: {', '.join(spec.allowed_url_paths)}"
            )
            answer = (
                input("같은 호스트 전체 경로 /**로 범위를 확장해 다시 탐색할까요? [y/N]: ")
                .strip()
                .lower()
            )
            if answer in {"y", "yes"}:
                _discard_output(output)
                spec = replace(
                    spec,
                    allowed_url_paths=("/**",),
                    seed_urls=(spec.origin + "/",),
                )
                output = crawl()

    except (OSError, PasswordLoginError, GenericBolaError, ValueError) as exc:
        print(f"점검 중단: {exc}")
        return 2
    finally:
        owner.clear()
        requester.clear()
        bystander.clear()

    findings = list(output.run.result.findings)
    counts = Counter(item.verdict.value for item in findings)
    print(f"완료: FAIL {counts['FAIL']} / REVIEW {counts['REVIEW']} / PASS {counts['PASS']}")
    print(f"후보 목록: {output.candidates_path}")
    print(f"HTTP 증거: {output.run.transactions_path}")
    print(f"Markdown 보고서: {output.run.reports['markdown']}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
