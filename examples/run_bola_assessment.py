"""대상·허가 범위·목표와 두 계정만 입력해 BOLA 탐색부터 보고서까지 실행한다."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
from getpass import getpass
from pathlib import Path

from base_harness.report import consolidate_worker_artifacts
from base_harness.workers import (
    BolaPromptError,
    GenericBolaError,
    PasswordLoginError,
    parse_bola_prompt,
    password_login_session,
    run_bola_crawl_worker,
    run_labbit_bola_worker,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--description-file", type=Path)
    result.add_argument("--goal-file", type=Path)
    result.add_argument("--max-pages", type=int, default=100)
    result.add_argument("--max-cases", type=int, default=50)
    result.add_argument("--out", type=Path, default=Path("runs/bola-assessment"))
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


def _path_allowed(path: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        if pattern.endswith("/**"):
            prefix = pattern[:-3].rstrip("/") or "/"
            if path == prefix or path.startswith(prefix.rstrip("/") + "/"):
                return True
        elif path == pattern:
            return True
    return False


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

    user1_id = input("테스트 계정 A 아이디: ").strip()
    user1_password = getpass("테스트 계정 A 비밀번호: ")
    user2_id = input("테스트 계정 B 아이디: ").strip()
    user2_password = getpass("테스트 계정 B 비밀번호: ")
    owner: dict[str, str] = {}
    requester: dict[str, str] = {}
    labbit_output = None
    try:
        print("두 계정의 로그인을 확인하고 세션을 메모리에 준비합니다.")
        owner_session = password_login_session(
            origin=spec.origin,
            login_id=user1_id,
            password=user1_password,
            start_url=spec.seed_urls[0],
        )
        requester_session = password_login_session(
            origin=spec.origin,
            login_id=user2_id,
            password=user2_password,
            start_url=spec.seed_urls[0],
        )
        owner = owner_session.headers
        requester = requester_session.headers

        def crawl():
            return run_bola_crawl_worker(
                origin=spec.origin,
                owner_auth_headers=owner,
                requester_auth_headers=requester,
                seed_urls=spec.seed_urls,
                allowed_url_paths=spec.allowed_url_paths,
                task=spec.task,
                out_dir=args.out,
                max_pages=args.max_pages,
                max_cases=args.max_cases,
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

        is_labbit = (
            owner_session.adapter == "labbit_e2e" and requester_session.adapter == "labbit_e2e"
        )
        if is_labbit and _path_allowed("/accounts/example", spec.allowed_url_paths):
            answer = (
                input("계좌 별칭 변경 POST, 소유자 재조회와 자동 복구까지 허용할까요? [y/N]: ")
                .strip()
                .lower()
            )
            decision = "approved" if answer in {"y", "yes"} else "declined"
            labbit_output = run_labbit_bola_worker(
                origin=spec.origin,
                user1_id=user1_id,
                user1_password=user1_password,
                user2_id=user2_id,
                user2_password=user2_password,
                out_dir=args.out,
                write_decision=decision,
            )
            combined_path = output.run.reports["markdown"]
            generic_text = combined_path.read_text(encoding="utf-8")
            labbit_text = labbit_output.reports["markdown"].read_text(encoding="utf-8")
            labbit_text = labbit_text.replace(
                str(labbit_output.transactions_path), str(output.run.transactions_path)
            ).replace(str(labbit_output.log_path), str(output.run.log_path))
            combined_path.write_text(
                "# 통합 BOLA/IDOR 점검 보고서\n\n"
                "## 계좌 전용 읽기·별칭 변경 검증\n\n"
                + labbit_text.removeprefix("# BOLA/IDOR 점검 보고서\n")
                + "\n\n## 범용 경로·객체 탐색 검증\n\n"
                + generic_text.removeprefix("# 취약점 점검 보고서\n"),
                encoding="utf-8",
            )
            consolidate_worker_artifacts(
                primary_events=output.run.log_path,
                primary_transactions=output.run.transactions_path,
                secondary_events=labbit_output.log_path,
                secondary_transactions=labbit_output.transactions_path,
                redundant_reports=tuple(labbit_output.reports.values()),
            )
    except (OSError, PasswordLoginError, GenericBolaError, ValueError) as exc:
        print(f"점검 중단: {exc}")
        return 2
    finally:
        user1_password = ""
        user2_password = ""
        owner.clear()
        requester.clear()

    findings = list(output.run.result.findings)
    if labbit_output is not None:
        findings.extend(labbit_output.result.findings)
    counts = Counter(item.verdict.value for item in findings)
    print(f"완료: FAIL {counts['FAIL']} / REVIEW {counts['REVIEW']} / PASS {counts['PASS']}")
    print(f"후보 목록: {output.candidates_path}")
    print(f"HTTP 증거: {output.run.transactions_path}")
    print(f"Markdown 보고서: {output.run.reports['markdown']}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
