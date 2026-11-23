"""터미널에서 권한 초안을 검토하고 실행 권한과 별개인 검토 결과를 출력한다."""

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import TextIO

from base_harness.config import Approval, load_approvals
from base_harness.errors import ConfigError


def review(requests: tuple[Approval, ...], terminal: TextIO, display: TextIO) -> bool:
    if not requests:
        raise ValueError("검토할 권한 요청이 없습니다.")
    for request in requests:
        # Escape control codes and bidi overrides from untrusted proposal fields.
        print(json.dumps(asdict(request), ensure_ascii=True, indent=2), file=display)
    print("위 요청 전체에 동의합니까? [y/N] ", end="", file=display, flush=True)
    return terminal.isatty() and terminal.readline().strip().lower() == "y"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("draft", type=Path, help="승인 기록 형식의 JSON 초안")
    args = parser.parse_args(argv)
    try:
        requests = load_approvals(args.draft)
    except (ConfigError, ValueError, OSError) as exc:
        print(f"입력 오류 {ascii(str(exc))}", file=sys.stderr)
        return 2
    try:
        approved = review(requests, sys.stdin, sys.stderr)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        approved = False
    print(
        json.dumps(
            {
                "decision": "approved" if approved else "denied",
                "reviewed_requests": [asdict(request) for request in requests],
            },
            ensure_ascii=True,
        )
    )
    return 0 if approved else 1


if __name__ == "__main__":
    raise SystemExit(main())
