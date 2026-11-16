"""두 Labbit 계정으로 GET 점검 후 승인된 별칭 POST·자동 복구를 실행한다."""

from __future__ import annotations

import argparse
from collections import Counter
from getpass import getpass
from pathlib import Path

from base_harness.workers import (
    LabbitBolaWorkerError,
    run_labbit_bola_worker,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--origin", default="https://bank.ctype.cloud")
    result.add_argument("--out", type=Path, default=Path("runs/bola-worker"))
    result.add_argument("--object-pointer", default="/id")
    result.add_argument("--max-objects-per-user", type=int, default=5)
    write = result.add_mutually_exclusive_group()
    write.add_argument(
        "--approve-write",
        action="store_true",
        help="계좌 별칭 POST 시험·사후 조회·자동 복구를 명시적으로 승인",
    )
    write.add_argument(
        "--decline-write",
        action="store_true",
        help="POST를 실행하지 않고 사용자 거부 REVIEW를 기록",
    )
    result.add_argument(
        "--authorized",
        action="store_true",
        help="해당 대상과 두 계정에 대한 점검 권한이 있음을 확인",
    )
    return result


def main() -> int:
    args = parser().parse_args()
    if not args.authorized:
        raise SystemExit("실습 대상 점검 권한을 확인한 뒤 --authorized를 추가하세요.")
    user1_id = input("테스트 계정 1 아이디: ").strip()
    user1_password = getpass("테스트 계정 1 비밀번호: ")
    user2_id = input("테스트 계정 2 아이디: ").strip()
    user2_password = getpass("테스트 계정 2 비밀번호: ")
    try:
        decision = (
            "approved" if args.approve_write else "declined" if args.decline_write else "pending"
        )
        output = run_labbit_bola_worker(
            origin=args.origin,
            user1_id=user1_id,
            user1_password=user1_password,
            user2_id=user2_id,
            user2_password=user2_password,
            out_dir=args.out,
            object_pointer=args.object_pointer,
            max_objects_per_user=args.max_objects_per_user,
            write_decision=decision,
        )
        if decision == "pending":
            print("\n확인된 상태 변경 후보와 수동 재현 명령:")
            for finding in output.result.findings:
                for item in finding.next_checks:
                    if item.startswith("재현 명령어:"):
                        print(f"\n{item.removeprefix('재현 명령어:').strip()}")
            print(
                "\n승인하면 비소유자 POST 1회, 소유자 확인, 원래 nickname 복구와 "
                "복구 확인을 수행합니다."
            )
            answer = input("POST 별칭 변경 검증을 허용하시겠습니까? [y/N]: ").strip().lower()
            decision = "approved" if answer in {"y", "yes"} else "declined"
            output = run_labbit_bola_worker(
                origin=args.origin,
                user1_id=user1_id,
                user1_password=user1_password,
                user2_id=user2_id,
                user2_password=user2_password,
                out_dir=args.out,
                object_pointer=args.object_pointer,
                max_objects_per_user=args.max_objects_per_user,
                write_decision=decision,
            )
        counts = Counter(item.verdict.value for item in output.result.findings)
        print(f"완료: FAIL {counts['FAIL']} / REVIEW {counts['REVIEW']} / PASS {counts['PASS']}")
        overall = "FAIL" if counts["FAIL"] else "REVIEW"
        print(f"전체 BOLA 결론: {overall} (제한된 점검 범위를 보고서에 명시)")
        print(f"HTTP 증거: {output.transactions_path}")
        print(f"Markdown 보고서: {output.reports['markdown']}")
    except LabbitBolaWorkerError as exc:
        print(f"점검 중단: {exc}")
        return 2
    finally:
        user1_password = ""
        user2_password = ""
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
