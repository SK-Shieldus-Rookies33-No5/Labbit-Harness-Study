"""예제 1 — HTTP 도구 사용법: 요청 → 추출 → 비교, 트랜잭션 조회, 가드된 호출, 오류 처리.

`http_tools()` 가 만드는 ToolSpec 4개(http_request / http_send / http_extract / http_compare)를
`ToolRegistry` + `DefaultPolicyGuard` + `DefaultToolExecutor` 로 직접 호출한다(모델 없음).

준비: **점검 권한이 있는** HTTP(S) 대상 URL 하나. 그 호스트만 `allowed_hosts` 로 허용한다.
실행:  uv run python examples/01_http_tools/http_tools.py \
           --target http://127.0.0.1:8000/ \
           [--extract-json-pointer /items/0] [--compare-url URL] [--header "Name: value"]
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.tools.builtin import http_tools
from base_harness.tools.executor import DefaultToolExecutor
from base_harness.tools.registry import ToolRegistry
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolCall, ToolContext

RUN_ID = "example-http-tools"
OUT_OF_SCOPE_URL = (
    "http://203.0.113.9/"  # 문서용 주소(TEST-NET-3). 정책이 막으므로 전송되지 않는다.
)


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument(
        "--target", required=True, help="요청할 URL (http:// 또는 https://, 권한 있는 대상)"
    )
    p.add_argument(
        "--allowed-host", action="append", help="허용 호스트[:포트] (기본: --target 의 호스트)"
    )
    p.add_argument("--method", choices=("GET", "HEAD", "OPTIONS"), default="GET")
    p.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="'Name: value'",
        help="요청 헤더(반복 가능)",
    )
    p.add_argument(
        "--extract-json-pointer", help="JSON 본문에서 읽을 RFC 6901 포인터 (예: /items/0)"
    )
    p.add_argument("--compare-url", help="비교용 두 번째 URL (기본: 같은 URL 을 한 번 더 요청)")
    p.add_argument("--timeout", type=float, default=10.0, help="도구 타임아웃(초)")
    p.add_argument("--out-dir", type=Path, default=Path("runs/examples/http_tools"))
    args = p.parse_args(argv)
    for url in (args.target, args.compare_url):
        if url and urlsplit(url).scheme not in {"http", "https"}:
            p.error(f"URL must start with http:// or https://: {url}")
    if args.timeout <= 0:
        p.error("--timeout must be > 0")
    for header in args.header:
        if ":" not in header:
            p.error(f"--header must look like 'Name: value': {header!r}")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    host = urlsplit(args.target).netloc
    limits = ToolLimits(timeout_s=args.timeout)
    store = TransactionStore()  # 모든 도구가 공유: 요청 결과를 여기 쌓고 추출·비교가 읽는다
    registry = ToolRegistry()
    registry.register_all(http_tools(store, limits))
    policy = PolicyConfig(allowed_hosts=tuple(args.allowed_host or [host]))  # 승인 기록 없음
    executor = DefaultToolExecutor(registry, DefaultPolicyGuard(policy), limits)

    def call(call_id: str, tool: str, /, **arguments: object):
        """call_id 는 실행 안에서 유일해야 하며 그대로 transaction_id 가 된다."""
        result = executor.execute(ToolCall(call_id, tool, arguments), ToolContext(RUN_ID, call_id))
        print(f"[{call_id}] {tool}: {result.status.value}")
        return result

    headers = dict(h.split(":", 1) for h in args.header)
    headers = {k.strip(): v.strip() for k, v in headers.items()}
    first = call("req-1", "http_request", url=args.target, method=args.method, headers=headers)
    print(first.content.splitlines()[0:3])
    second = call("req-2", "http_request", url=args.compare_url or args.target, method=args.method)
    print(call("ext-status", "http_extract", transaction_id="req-1", part="status").content)
    if args.extract_json_pointer:
        print(
            call(
                "ext-json",
                "http_extract",
                transaction_id="req-1",
                part="json",
                pointer=args.extract_json_pointer,
            ).content
        )
    print(call("cmp-1", "http_compare", baseline_id="req-1", test_id="req-2").content)

    print("-- 트랜잭션 조회 (call_id == transaction_id)")
    print("stored ids:", store.ids(RUN_ID))
    path = args.out_dir / "transactions.jsonl"  # 파일에는 마스킹된 사본만 쓴다
    print(f"exported {store.export(RUN_ID, path)} masked transactions -> {path}")

    print("-- 가드된 호출: 아래 두 호출은 차단되는 것이 정상이다")
    out = call("guard-1", "http_request", url=OUT_OF_SCOPE_URL)
    print(" ", out.content)
    post = call("guard-2", "http_send", url=args.target, method="POST", body="{}")
    print(" ", post.content[:140])

    print("-- 오류 결과는 예외가 아니라 ToolResult.status 로 돌아온다")
    print(" ", call("err-1", "http_request", url=args.target, method="TRACE").content[:120])
    print(" ", call("err-2", "http_extract", transaction_id="missing", part="status").content[:120])
    (args.out_dir / "summary.json").write_text(
        json.dumps(
            {
                "first": first.status.value,
                "second": second.status.value,
                "out_of_scope": out.status.value,
                "post": post.status.value,
                "transactions": store.ids(RUN_ID),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return 0 if first.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
