"""macOS에서 LabbitSign 프로그램만 실행하고 로컬 서비스 준비 상태를 확인한다."""

from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import time
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

LAUNCH_URL = "labbitsign://start"
STATUS_ORIGIN = "http://127.0.0.1:18443"
WEB_ORIGIN = "https://bank.ctype.cloud"


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--timeout", type=float, default=20.0, help="준비 대기 시간(초)")
    result.add_argument(
        "--open-main",
        action="store_true",
        help="준비 확인 후 기본 브라우저에서 실습 사이트 메인 화면 열기",
    )
    result.add_argument("--main-url", default="https://bank.ctype.cloud/")
    return result


def _status_url(nonce: str) -> str:
    return f"{STATUS_ORIGIN}/status?nonce={nonce}"


def _ready(document: Any, nonce: str) -> bool:
    return bool(
        isinstance(document, dict)
        and document.get("service") == "LabbitSign"
        and document.get("protocol") == 1
        and document.get("running") is True
        and document.get("nonce") == nonce
        and isinstance(document.get("version"), str)
    )


def _probe(nonce: str) -> bool:
    request = Request(
        _status_url(nonce),
        headers={
            "Accept": "application/json",
            "Cache-Control": "no-store",
            "Origin": WEB_ORIGIN,
        },
    )
    try:
        with urlopen(request, timeout=2) as response:
            if response.status != 200:
                return False
            document = json.loads(response.read().decode("utf-8"))
    except (OSError, URLError, UnicodeError, json.JSONDecodeError):
        return False
    return _ready(document, nonce)


def start_helper(timeout_s: float) -> bool:
    if sys.platform != "darwin":
        raise RuntimeError("이 실행기는 macOS 전용입니다.")
    if timeout_s <= 0 or timeout_s > 120:
        raise ValueError("timeout은 0초 초과 120초 이하여야 합니다.")
    nonce = secrets.token_hex(16)
    if _probe(nonce):
        return True
    completed = subprocess.run(
        ["open", LAUNCH_URL],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(f"LabbitSign 실행 요청 실패: {detail or '등록된 앱 없음'}")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        nonce = secrets.token_hex(16)
        if _probe(nonce):
            return True
        time.sleep(0.5)
    return False


def main() -> int:
    args = parser().parse_args()
    try:
        ready = start_helper(args.timeout)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"인증서 프로그램 실행 실패: {exc}")
        return 2
    if not ready:
        print(
            "인증서 프로그램을 실행했지만 127.0.0.1:18443의 준비 응답을 확인하지 못했습니다."
        )
        print("프로그램 설치 여부와 macOS의 앱 실행 허용 상태를 확인하세요.")
        return 2
    print("LabbitSign 준비 완료: 인증서 로그인을 수행하지 않고 프로그램만 실행했습니다.")
    if args.open_main:
        subprocess.run(["open", args.main_url], check=False, timeout=10)
        print(f"메인 화면 열기 요청: {args.main_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
