"""승인된 실제 환경에 두 인증 주체를 직접 입력해 BOLA를 점검한다.

원본 인증정보는 ``getpass``로 입력받아 메모리에만 두고, 보고서와 HTTP 원본 내보내기에서는
마스킹한다. 기본 모드는 읽기 전용이다. 변경형은 ``--approve-write``와 복구 본문이 필요하다.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import replace
from getpass import getpass
from pathlib import Path
from urllib.parse import urlsplit

from base_harness.app import Harness
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall
from base_harness.workers import PasswordLoginError, password_login_session


def calls(*items: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--origin", required=True, help="예: https://bank.ctype.cloud")
    result.add_argument("--owner-url", required=True, help="사용자 A 소유 객체 상세 URL")
    result.add_argument("--requester-url", required=True, help="사용자 B 소유 객체 상세 URL")
    result.add_argument("--owner-object-id", required=True)
    result.add_argument("--requester-object-id", required=True)
    result.add_argument("--object-pointer", default="/id")
    result.add_argument("--mode", choices=("read", "write"), default="read")
    result.add_argument(
        "--auth-mode",
        choices=("auto", "password", "bearer", "cookie"),
        default="auto",
        help="기본 auto는 아이디·비밀번호로 로그인 방식을 찾아 세션을 준비",
    )
    result.add_argument("--method", choices=("POST", "PUT", "PATCH"), default="POST")
    result.add_argument("--test-body", help="변경 테스트 JSON 문자열")
    result.add_argument("--restore-body", help="원래 값 복구 JSON 문자열")
    result.add_argument("--state-pointer", help="변경 확인 JSON Pointer, 예: /nickname")
    result.add_argument(
        "--approve-write",
        action="store_true",
        help="정확한 owner URL에 시험·복구 2회 상태 변경을 승인",
    )
    result.add_argument("--out", type=Path, default=Path("runs/bola-live"))
    return result


def _validated(args: argparse.Namespace) -> tuple[str, str]:
    origin = args.origin.rstrip("/")
    parsed_origin = urlsplit(origin)
    if parsed_origin.scheme not in {"http", "https"} or not parsed_origin.hostname:
        raise SystemExit("--origin must be an absolute HTTP(S) origin")
    if parsed_origin.path not in {"", "/"} or parsed_origin.query or parsed_origin.fragment:
        raise SystemExit("--origin must not contain a path, query, or fragment")
    for label, value in (("owner", args.owner_url), ("requester", args.requester_url)):
        parsed = urlsplit(value)
        request_origin = f"{parsed.scheme}://{parsed.netloc}"
        if request_origin != origin:
            raise SystemExit(f"--{label}-url must use the exact --origin")
    if args.owner_object_id == args.requester_object_id:
        raise SystemExit("owner and requester object ids must differ")
    if args.mode == "write":
        if not args.approve_write:
            raise SystemExit("write mode requires --approve-write")
        missing = [
            name
            for name in ("test_body", "restore_body", "state_pointer")
            if not getattr(args, name)
        ]
        if missing:
            options = ", ".join(f"--{name.replace('_', '-')}" for name in missing)
            raise SystemExit("write mode requires: " + options)
        for name in ("test_body", "restore_body"):
            try:
                value = json.loads(getattr(args, name))
            except json.JSONDecodeError as exc:
                raise SystemExit(f"--{name.replace('_', '-')} must be valid JSON: {exc}") from exc
            if not isinstance(value, dict):
                raise SystemExit(f"--{name.replace('_', '-')} must be a JSON object")
    host = parsed_origin.hostname
    if parsed_origin.port is not None:
        host = f"{host}:{parsed_origin.port}"
    return origin, host


def _auth_header(mode: str, label: str, origin: str) -> dict[str, str]:
    if mode in {"auto", "password"}:
        login_id = input(f"{label} 계정 아이디: ").strip()
        password = getpass(f"{label} 계정 비밀번호: ")
        try:
            return password_login_session(
                origin=origin,
                login_id=login_id,
                password=password,
                start_url=origin + "/",
            ).headers
        finally:
            password = ""
    value = getpass(f"{label} {'Bearer Token' if mode == 'bearer' else 'Cookie'}: ").strip()
    if not value:
        raise SystemExit(f"{label} credential is empty")
    if mode == "bearer":
        value = value.removeprefix("Bearer ").strip()
        return {"Authorization": f"Bearer {value}"}
    return {"Cookie": value}


def _script(args: argparse.Namespace) -> list[ModelResponse]:
    plan = {
        "operation": args.mode,
        "owner_url": args.owner_url,
        "requester_own_url": args.requester_url,
        "owner_context_id": "OWNER",
        "requester_context_id": "REQUESTER",
    }
    responses = [calls(ToolCall("plan", "bola_plan", plan))]
    responses.extend(
        [
            calls(
                ToolCall(
                    "owner",
                    "http_request",
                    {"url": args.owner_url, "auth_context_id": "OWNER"},
                )
            ),
            calls(
                ToolCall(
                    "own",
                    "http_request",
                    {"url": args.requester_url, "auth_context_id": "REQUESTER"},
                )
            ),
        ]
    )
    if args.mode == "read":
        responses.append(
            calls(
                ToolCall(
                    "cross",
                    "http_request",
                    {"url": args.owner_url, "auth_context_id": "REQUESTER"},
                )
            )
        )
        ids = ["owner", "own", "cross"]
    else:
        responses[0] = calls(
            ToolCall(
                "plan",
                "bola_plan",
                {
                    **plan,
                    "write_method": args.method,
                    "test_body": args.test_body,
                    "restore_body": args.restore_body,
                },
            )
        )
        responses.extend(
            [
                calls(
                    ToolCall(
                        "cross",
                        "http_send",
                        {
                            "url": args.owner_url,
                            "method": args.method,
                            "auth_context_id": "REQUESTER",
                            "headers": {"Content-Type": "application/json"},
                            "body": args.test_body,
                        },
                    )
                ),
                calls(
                    ToolCall(
                        "follow",
                        "http_request",
                        {"url": args.owner_url, "auth_context_id": "OWNER"},
                    )
                ),
                calls(
                    ToolCall(
                        "restore",
                        "http_send",
                        {
                            "url": args.owner_url,
                            "method": args.method,
                            "auth_context_id": "OWNER",
                            "headers": {"Content-Type": "application/json"},
                            "body": args.restore_body,
                        },
                    )
                ),
                calls(
                    ToolCall(
                        "restored",
                        "http_request",
                        {"url": args.owner_url, "auth_context_id": "OWNER"},
                    )
                ),
            ]
        )
        ids = ["owner", "own", "cross", "follow", "restore", "restored"]
    verify = {
        "operation": args.mode,
        "transaction_ids": ids,
        "owner_context_id": "OWNER",
        "requester_context_id": "REQUESTER",
        "object_pointer": args.object_pointer,
    }
    if args.mode == "write":
        verify["state_pointer"] = args.state_pointer
    responses.extend(
        [
            calls(ToolCall("verify", "bola_verify", verify)),
            ModelResponse(Message("assistant", "BOLA check complete"), FinishReason.STOP),
        ]
    )
    return responses


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    origin, allowed_host = _validated(args)
    try:
        owner_header = _auth_header(args.auth_mode, "소유자 A", origin)
        requester_header = _auth_header(args.auth_mode, "요청자 B", origin)
    except PasswordLoginError as exc:
        raise SystemExit(f"로그인 실패: {exc}") from exc
    approvals = ()
    if args.mode == "write":
        approvals = (
            Approval(
                "BOLA-LIVE-REVERSIBLE",
                "http_send",
                args.method,
                args.owner_url,
                max_calls=2,
                note="사용자가 --approve-write로 시험 1회와 원상복구 1회를 승인함",
            ),
        )
    config = replace(
        HarnessConfig(),
        policy=PolicyConfig(allowed_hosts=(allowed_host,), approvals=approvals),
        loop=LoopLimits(max_steps=12, max_tool_calls=12, stop_after_findings=1),
    )
    harness = Harness(config, model=ScriptedClient(_script(args)))
    harness.register_auth_context(
        "OWNER",
        origin=origin,
        headers=owner_header,
        principal_id="owner-a",
        owned_object_ids=frozenset({args.owner_object_id}),
        delegated_object_ids=frozenset(),
    )
    harness.register_auth_context(
        "REQUESTER",
        origin=origin,
        headers=requester_header,
        principal_id="requester-b",
        owned_object_ids=frozenset({args.requester_object_id}),
        delegated_object_ids=frozenset(),
    )
    try:
        paths, report = harness.run_scan(
            [
                ScanRequest(
                    f"bola-{args.mode}",
                    "bola",
                    args.owner_url,
                    f"Run the approved two-principal BOLA {args.mode} plan and verifier.",
                )
            ],
            out_dir=args.out,
        )
    finally:
        harness.clear_auth_contexts()
        owner_header.clear()
        requester_header.clear()
    print(
        json.dumps(
            {
                "summary": report["summary"],
                "reports": {name: str(path) for name, path in paths.items()},
            },
            ensure_ascii=False,
        )
    )
    return 0 if not report["summary"]["incomplete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
