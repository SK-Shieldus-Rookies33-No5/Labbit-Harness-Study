"""Offline iterative demo (--live uses --provider-file or LLM_PROVIDER_FILE)."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Sequence
from dataclasses import replace
from getpass import getpass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from base_harness.app import Harness
from base_harness.config import HarnessConfig, PolicyConfig
from base_harness.policy import ApprovalRequest
from base_harness.tools import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    FinishReason,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    ScopeSpec,
    ToolCall,
    objective_exit_code,
)
from base_harness.worker_profiles import worker_prompt
from base_harness.workers import (
    BolaPromptError,
    PasswordLoginError,
    parse_bola_prompt,
    password_login_session,
)


class _DemoOfflineModel:
    """Deterministic multi-round model that inspects prior worker summaries before deciding."""

    def __init__(self) -> None:
        self._call_counter = 0

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        system = messages[0].content
        if "iterative exploration planner" in system:
            return self._planner_turn(messages)
        return self._worker_turn(messages)

    def _planner_turn(self, messages: Sequence[Message]) -> ModelResponse:
        state = json.loads(messages[-1].content)
        round_index = state["round_index"]
        summaries = state["prior_summaries"]
        findings = state["findings"]

        if round_index == 1:
            decision = {
                "action": "continue",
                "summary": "Round 1: discover API endpoints from index.",
                "intents": [
                    {
                        "id": "discover_endpoints",
                        "intent": "Discover API endpoints",
                        "target": "http://127.0.0.1:18080/",
                        "task": "Fetch http://127.0.0.1:18080/ and list discovered endpoints.",
                        "instructions": "Use http_request on the root URL and report endpoints.",
                        "tools": ["http_request"],
                        "max_steps": 3,
                        "max_tool_calls": 2,
                    }
                ],
            }
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

        if round_index == 2 and not findings:
            prev = summaries[0]
            preview = " ".join(act["preview"] for act in prev["tool_activities"])
            match = re.search(r"/api/[A-Za-z0-9_?=&/-]+", prev["final_text"] + " " + preview)
            discovered_path = match.group(0) if match else "/api/items?id=1"
            target_url = f"http://127.0.0.1:18080{discovered_path}"
            decision = {
                "action": "continue",
                "summary": f"Round 2: inspect discovered endpoint {discovered_path}.",
                "intents": [
                    {
                        "id": "inspect_api_headers",
                        "intent": "Inspect discovered API endpoint headers",
                        "target": target_url,
                        "task": (
                            f"Fetch {target_url} and record a finding for security-headers "
                            "if X-Content-Type-Options is missing."
                        ),
                        "instructions": (
                            "Call http_request on the assigned target, then report_finding."
                        ),
                        "tools": ["http_request", "report_finding"],
                        "max_steps": 4,
                        "max_tool_calls": 3,
                    }
                ],
            }
            return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

        decision = {
            "action": "complete",
            "summary": f"Exploration complete with {len(findings)} finding(s).",
            "intents": [],
        }
        return ModelResponse(Message("assistant", json.dumps(decision)), FinishReason.STOP)

    def _worker_turn(self, messages: Sequence[Message]) -> ModelResponse:
        last = messages[-1]
        if last.role == "user":
            if "http://127.0.0.1:18080/api/" in last.content:
                self._call_counter += 1
                url = "http://127.0.0.1:18080/api/items?id=1"
                return ModelResponse(
                    Message(
                        "assistant",
                        tool_calls=(
                            ToolCall(
                                f"call_api_{self._call_counter}",
                                "http_request",
                                {"url": url, "method": "GET"},
                            ),
                        ),
                    ),
                    FinishReason.TOOL_CALLS,
                )
            self._call_counter += 1
            return ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            f"call_root_{self._call_counter}",
                            "http_request",
                            {"url": "http://127.0.0.1:18080/", "method": "GET"},
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            )

        if last.role == "tool" and "call_root_" in (last.tool_call_id or ""):
            return ModelResponse(
                Message("assistant", "Observed API endpoint /api/items?id=1 in root response."),
                FinishReason.STOP,
            )

        if last.role == "tool" and "call_api_" in (last.tool_call_id or ""):
            self._call_counter += 1
            return ModelResponse(
                Message(
                    "assistant",
                    tool_calls=(
                        ToolCall(
                            f"call_find_{self._call_counter}",
                            "report_finding",
                            {
                                "check": "security-headers",
                                "verdict": "FAIL",
                                "reason_code": "MISSING_X_CONTENT_TYPE_OPTIONS",
                                "title": "Missing X-Content-Type-Options on /api/items",
                                "target": "http://127.0.0.1:18080/api/items?id=1",
                                "rationale": "API response lacks X-Content-Type-Options: nosniff.",
                                "evidence": [
                                    {
                                        "call_id": last.tool_call_id,
                                        "note": "HTTP response inspected; header absent",
                                        "field": "/response/body/text",
                                        "quote": "items",
                                    }
                                ],
                                "remediation": "Set X-Content-Type-Options: nosniff.",
                            },
                        ),
                    ),
                ),
                FinishReason.TOOL_CALLS,
            )

        return ModelResponse(
            Message("assistant", "Recorded security-headers finding for /api/items?id=1."),
            FinishReason.STOP,
        )


def _mock_transport(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/":
        return httpx.Response(
            200,
            json={"service": "demo-api", "endpoints": ["/api/items?id=1"]},
        )
    if request.url.path == "/api/items":
        return httpx.Response(
            200,
            json={"items": [{"id": 1, "name": "sample"}]},
        )
    return httpx.Response(404, json={"error": "not found"})


def _block(label: str) -> str:
    print(f"{label}을 입력하세요. 마지막에 빈 줄을 한 번 입력하면 끝납니다.")
    lines: list[str] = []
    while True:
        line = input()
        if not line:
            return "\n".join(lines)
        lines.append(line)


def _text(path: Path | None, label: str) -> str:
    return path.read_text(encoding="utf-8") if path else _block(label)


def _approve_write(request: ApprovalRequest) -> bool:
    print("\n[상위 Planner 승인 요청] 상태 변경 BOLA 검증이 필요합니다.")
    print(f"- 요청: {request.method} {request.url}")
    print(f"- 인증 문맥: {request.auth_context_id or '미지정'}")
    if request.body_preview:
        print(f"- 요청 Body: {request.body_preview}")
    print("- 허용 범위: 표시된 요청 1회이며, 복구 요청은 별도로 다시 확인합니다.")
    print("- 거부하면 전송하지 않고 확인 필요로 남깁니다.")
    return input("이 요청을 허용할까요? [y/N]: ").strip().lower() in {"y", "yes"}


def _credentials(
    auth_mode: str, origin: str, start_url: str, *, with_bystander: bool
) -> tuple[dict[str, str], dict[str, str], dict[str, str]]:
    if auth_mode == "bearer":
        values = [
            getpass("테스트 사용자 A Bearer Token: ").strip(),
            getpass("테스트 사용자 B Bearer Token: ").strip(),
        ]
        if with_bystander:
            values.append(getpass("독립된 제3 사용자 Bearer Token: ").strip())
        if any(not value for value in values) or len(values) != len(set(values)):
            raise PasswordLoginError("모든 테스트 사용자의 서로 다른 Bearer Token이 필요합니다.")
        return (
            {"Authorization": f"Bearer {values[0]}"},
            {"Authorization": f"Bearer {values[1]}"},
            {"Authorization": f"Bearer {values[2]}"} if with_bystander else {},
        )
    if auth_mode == "cookie":
        values = [
            getpass("테스트 사용자 A Cookie(name=value; ...): ").strip(),
            getpass("테스트 사용자 B Cookie(name=value; ...): ").strip(),
        ]
        if with_bystander:
            values.append(getpass("독립된 제3 사용자 Cookie(name=value; ...): ").strip())
        if any(not value for value in values) or len(values) != len(set(values)):
            raise PasswordLoginError("모든 테스트 사용자의 서로 다른 Cookie가 필요합니다.")
        return (
            {"Cookie": values[0]},
            {"Cookie": values[1]},
            {"Cookie": values[2]} if with_bystander else {},
        )

    user_ids = [
        input("테스트 계정 A 아이디: ").strip(),
        input("테스트 계정 B 아이디: ").strip(),
    ]
    passwords = [getpass("테스트 계정 A 비밀번호: "), getpass("테스트 계정 B 비밀번호: ")]
    if with_bystander:
        user_ids.append(input("독립된 제3 계정 아이디: ").strip())
        passwords.append(getpass("독립된 제3 계정 비밀번호: "))
    try:
        print("HTTP 로그인 요청을 찾아 각 사용자 세션을 메모리에 준비합니다.")
        sessions = [
            password_login_session(
                origin=origin,
                login_id=user_id,
                password=password,
                start_url=start_url,
            )
            for user_id, password in zip(user_ids, passwords, strict=True)
        ]
        headers = [session.headers for session in sessions]
        if len({json.dumps(item, sort_keys=True) for item in headers}) != len(headers):
            raise PasswordLoginError(
                "각 로그인 결과가 서로 다른 사용자 세션인지 확인할 수 없습니다."
            )
        return headers[0], headers[1], headers[2] if with_bystander else {}
    finally:
        for index in range(len(passwords)):
            passwords[index] = ""


def _bola_planner(args: argparse.Namespace) -> tuple[Harness, ObjectiveSpec]:
    if not args.authorized or not args.confirm_private_objects:
        raise BolaPromptError(
            "BOLA 실행에는 --authorized --confirm-private-objects가 필요합니다."
        )
    parsed = parse_bola_prompt(
        _text(args.description_file, "설명"),
        _text(args.goal_file, "목표"),
    )
    owner, requester, bystander = _credentials(
        args.auth_mode,
        parsed.origin,
        parsed.seed_urls[0],
        with_bystander=args.with_bystander,
    )
    allowed_host = urlsplit(parsed.origin).netloc
    base = HarnessConfig.from_env(provider_file=args.provider_file)
    config = replace(
        base,
        policy=PolicyConfig(
            allowed_hosts=(allowed_host,),
            allowed_url_paths=parsed.allowed_url_paths,
            allowed_paths=base.policy.allowed_paths,
            approvals=base.policy.approvals,
        ),
        loop=replace(
            base.loop,
            max_steps=max(base.loop.max_steps, 24),
            max_tool_calls=max(base.loop.max_tool_calls, 80),
            repeat_call_limit=max(base.loop.repeat_call_limit, 12),
        ),
        log_dir=args.out_dir,
    )
    auth_store = AuthContextStore()
    harness = Harness(
        config,
        auth_store=auth_store,
        system_prompt=worker_prompt("bola_idor"),
        approval_prompt=_approve_write,
        allow_bola_inventory_registration=True,
    )
    harness.register_auth_context(
        "OWNER", origin=parsed.origin, headers=owner, principal_id="test-user-a"
    )
    harness.register_auth_context(
        "REQUESTER", origin=parsed.origin, headers=requester, principal_id="test-user-b"
    )
    contexts = ["OWNER", "REQUESTER"]
    if bystander:
        harness.register_auth_context(
            "BYSTANDER", origin=parsed.origin, headers=bystander, principal_id="test-user-c"
        )
        contexts.append("BYSTANDER")
    owner.clear()
    requester.clear()
    bystander.clear()

    objective = ObjectiveSpec(
        objective=(
            parsed.task
            + "\n\nCreate small evidence-driven BOLA Intents and replan after every Worker. "
            "First inventory each principal's confirmed private objects. Then verify observed "
            "Path, Query, Header, Form, JSON Body and GraphQL object identifiers bidirectionally. "
            "Include observed POST/PUT/PATCH endpoints, but request approval only after collecting "
            "their exact normal body, original state, readback and safe restore request. Never "
            "guess a request or execute irreversible DELETE. Complete only when every observed "
            "candidate is verified or explicitly recorded as REVIEW with its missing evidence."
        ),
        scope=ScopeSpec(
            allowed_hosts=(allowed_host,),
            target_urls=tuple(parsed.seed_urls),
            notes=(
                "Authorized URL paths: "
                + ", ".join(parsed.allowed_url_paths)
                + ". In-memory auth contexts: "
                + ", ".join(contexts)
            ),
        ),
        constraints=RunConstraints(
            max_rounds=args.max_rounds,
            max_intents_per_round=2,
            max_total_intents=max(8, args.max_rounds * 2),
            max_total_steps=max(96, args.max_rounds * 24),
            max_total_tool_calls=max(320, args.max_rounds * 80),
            max_concurrency=1,
            max_no_progress_rounds=2,
        ),
        metadata={
            "worker_profile": "bola_idor",
            "auth_contexts": ",".join(contexts),
            "private_objects_confirmed": "true",
            "evidence_isolation": "per_intent_worker",
        },
    )
    return harness, objective


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--provider-file", help="provider-1 JSON for --live")
    parser.add_argument(
        "--profile",
        choices=("generic", "bola"),
        default="generic",
        help="상위 Planner가 생성할 전문 Worker 프로필",
    )
    parser.add_argument(
        "--objective",
        default="Discover endpoints on http://127.0.0.1:18080/ and check security headers",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("runs/iterative-example"))
    parser.add_argument("--description-file", type=Path)
    parser.add_argument("--goal-file", type=Path)
    parser.add_argument(
        "--auth-mode",
        choices=("auto", "password", "bearer", "cookie"),
        default="auto",
    )
    parser.add_argument("--with-bystander", action="store_true")
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--confirm-private-objects", action="store_true")
    parser.add_argument("--max-rounds", type=int, default=8)
    args = parser.parse_args(argv)

    try:
        if args.profile == "bola":
            if not args.live:
                parser.error("--profile bola는 실제 모델을 사용하는 --live와 함께 실행하세요.")
            harness, spec = _bola_planner(args)
        elif args.live:
            harness = Harness(HarnessConfig.from_env(provider_file=args.provider_file))
            spec = ObjectiveSpec(
                objective=args.objective,
                constraints=RunConstraints(max_rounds=4, max_concurrency=2),
            )
        else:
            config = HarnessConfig(
                log_dir=args.out_dir,
                policy=PolicyConfig(allowed_hosts=("127.0.0.1:18080",)),
            )
            store = TransactionStore()
            tools = default_tools(
                store, config.tools, transport=httpx.MockTransport(_mock_transport)
            )
            harness = Harness(config, model=_DemoOfflineModel(), tools=tools, store=store)
            spec = ObjectiveSpec(
                objective=args.objective,
                scope=ScopeSpec(
                    allowed_hosts=("127.0.0.1:18080",),
                    target_urls=("http://127.0.0.1:18080/",),
                ),
                constraints=RunConstraints(
                    max_rounds=4,
                    max_intents_per_round=2,
                    max_total_intents=6,
                    max_total_steps=16,
                    max_total_tool_calls=12,
                    max_concurrency=2,
                ),
            )
    except (OSError, BolaPromptError, PasswordLoginError, ValueError) as exc:
        print(f"Planner 준비 실패: {exc}")
        return 2

    manager = harness.create_manager(out_dir=args.out_dir)
    try:
        snapshot = manager.start_run(spec, background=True)
        final_snapshot = manager.wait(snapshot.run_id, timeout_s=30.0)
        result = manager.get_result(snapshot.run_id)
        assert result is not None

        # Cursor-based ordered event pagination as a UI would consume:
        cursor = 0
        total_events = 0
        while True:
            page = manager.get_events(snapshot.run_id, after_seq=cursor, limit=5)
            total_events += len(page.events)
            if not page.has_more:
                break
            cursor = page.next_cursor

        artifacts = manager.get_artifacts(snapshot.run_id)
        print(
            f"run={final_snapshot.run_id} status={final_snapshot.status.value} "
            f"stop_reason={final_snapshot.stop_reason} "
            f"objective_outcome={result.objective_outcome.value}"
        )
        print(
            f"rounds={result.state.round_index} intents={result.state.intents_executed} "
            f"vulns={len(result.vulnerabilities)} snapshots={len(result.evidence_snapshots)} "
            f"events={total_events}"
        )
        print(
            f"runs_listed={len(manager.list_runs())} "
            f"report_json={artifacts['reports'].get('json')}"
        )
        return objective_exit_code(result.objective_outcome)
    finally:
        manager.shutdown()
        harness.clear_auth_contexts()


if __name__ == "__main__":
    raise SystemExit(main())
