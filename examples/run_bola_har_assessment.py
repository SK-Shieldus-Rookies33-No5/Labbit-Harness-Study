"""두 사용자 HAR로 범용 읽기형 BOLA/IDOR와 파일 다운로드 권한을 점검한다."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

from base_harness.policy import ApprovalRequest
from base_harness.workers import GenericBolaError, run_bola_har_worker


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--origin", required=True, help="경로 없는 점검 대상 Origin")
    result.add_argument("--owner-har", type=Path, required=True, help="사용자 A HAR")
    result.add_argument("--requester-har", type=Path, required=True, help="사용자 B HAR")
    result.add_argument(
        "--bystander-har",
        type=Path,
        help="선택: 공개·공유 자원 판별용 독립된 제3 사용자 HAR",
    )
    result.add_argument("--out", type=Path, default=Path("runs/bola-har-assessment"))
    result.add_argument(
        "--max-cases", type=int, default=0, help="0이면 HAR에서 발견한 실행 가능 사례 전체"
    )
    result.add_argument(
        "--authorized",
        action="store_true",
        help="대상과 두 계정에 대한 점검 권한이 있음을 확인",
    )
    result.add_argument(
        "--confirm-private-objects",
        action="store_true",
        help="두 HAR의 대응 객체가 각 테스트 사용자 소유의 비공개 객체임을 확인",
    )
    return result


def _approve_write(request: ApprovalRequest) -> bool:
    print("\n[Planner 승인 요청] 관찰된 정상 요청으로 가역 write BOLA를 검증합니다.")
    print(f"- 요청: {request.method} {request.url}")
    print(f"- 인증 문맥: {request.auth_context_id or '미지정'}")
    if request.body_preview:
        print(f"- 요청 Body: {request.body_preview}")
    print("- 허용 범위: 시험 1회와 동일 Method+URL의 원상복구 1회")
    return input("허용할까요? [y/N]: ").strip().lower() in {"y", "yes"}


def main() -> int:
    args = parser().parse_args()
    if not args.authorized:
        raise SystemExit("점검 권한을 확인한 뒤 --authorized를 추가하세요.")
    if not args.confirm_private_objects:
        raise SystemExit(
            "공개·공유 객체 오탐을 막기 위해 소유권을 확인한 뒤 "
            "--confirm-private-objects를 추가하세요."
        )
    try:
        output = run_bola_har_worker(
            origin=args.origin,
            owner_har=args.owner_har,
            requester_har=args.requester_har,
            bystander_har=args.bystander_har,
            out_dir=args.out,
            max_cases=args.max_cases,
            progress=print,
            approval_prompt=_approve_write,
        )
    except GenericBolaError as exc:
        print(f"점검 중단: {exc}")
        return 2
    counts = Counter(item.verdict.value for item in output.run.result.findings)
    print(f"완료: FAIL {counts['FAIL']} / REVIEW {counts['REVIEW']} / PASS {counts['PASS']}")
    print(f"후보 목록: {output.candidates_path}")
    print(f"HTTP 증거: {output.run.transactions_path}")
    print(f"Markdown 보고서: {output.run.reports['markdown']}")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
