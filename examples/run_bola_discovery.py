"""URL과 두 사용자 인증정보를 입력해 경로 탐색부터 BOLA 읽기 점검까지 실행한다."""

from __future__ import annotations

import argparse
from collections import Counter
from getpass import getpass
from pathlib import Path

from base_harness.policy import ApprovalRequest
from base_harness.workers import GenericBolaError, run_bola_crawl_worker


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--origin", required=True, help="예: https://target.example")
    result.add_argument("--seed-url", action="append", default=[], help="추가 시작 URL")
    result.add_argument("--auth-mode", choices=("bearer", "cookie"), default="bearer")
    result.add_argument("--with-bystander", action="store_true")
    result.add_argument(
        "--max-pages", type=int, default=0, help="0이면 새 경로가 없을 때까지 탐색"
    )
    result.add_argument(
        "--max-cases", type=int, default=0, help="0이면 발견 사례 전체 실행"
    )
    result.add_argument("--out", type=Path, default=Path("runs/bola-discovery"))
    result.add_argument("--authorized", action="store_true")
    result.add_argument("--confirm-private-objects", action="store_true")
    return result


def _auth(mode: str, label: str) -> dict[str, str]:
    value = getpass(f"{label} {'Bearer Token' if mode == 'bearer' else 'Cookie'}: ").strip()
    if not value:
        raise SystemExit(f"{label} 인증정보가 비어 있습니다.")
    if mode == "bearer":
        return {"Authorization": f"Bearer {value.removeprefix('Bearer ').strip()}"}
    return {"Cookie": value}


def _approve_write(request: ApprovalRequest) -> bool:
    print(f"\n[Planner 승인 요청] {request.method} {request.url}")
    if request.body_preview:
        print(f"Body: {request.body_preview}")
    print("동일 Method+URL의 시험 1회와 원상복구 1회만 허용합니다.")
    return input("허용할까요? [y/N]: ").strip().lower() in {"y", "yes"}


def main() -> int:
    args = parser().parse_args()
    if not args.authorized or not args.confirm_private_objects:
        raise SystemExit(
            "점검 권한과 비공개 객체 소유권을 확인한 뒤 "
            "--authorized --confirm-private-objects를 추가하세요."
        )
    owner = _auth(args.auth_mode, "사용자 A")
    requester = _auth(args.auth_mode, "사용자 B")
    bystander = _auth(args.auth_mode, "독립된 제3 사용자") if args.with_bystander else {}
    try:
        output = run_bola_crawl_worker(
            origin=args.origin,
            owner_auth_headers=owner,
            requester_auth_headers=requester,
            bystander_auth_headers=bystander or None,
            seed_urls=tuple(args.seed_url),
            out_dir=args.out,
            max_pages=args.max_pages,
            max_cases=args.max_cases,
            progress=print,
            approval_prompt=_approve_write,
        )
    except (GenericBolaError, ValueError) as exc:
        print(f"점검 중단: {exc}")
        return 2
    finally:
        owner.clear()
        requester.clear()
        bystander.clear()
    counts = Counter(item.verdict.value for item in output.run.result.findings)
    print(f"완료: FAIL {counts['FAIL']} / REVIEW {counts['REVIEW']} / PASS {counts['PASS']}")
    print(f"후보 목록: {output.candidates_path}")
    print(f"HTTP 증거: {output.run.transactions_path}")
    print(f"Markdown 보고서: {output.run.reports['markdown']}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
