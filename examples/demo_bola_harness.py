"""BOLA 읽기 점검의 전체 Harness·증거·통합 보고서 흐름을 오프라인 재현한다."""

import json
from dataclasses import replace
from pathlib import Path

import httpx

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.tools import AuthContextStore
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall

ORIGIN = "https://bank.example"
OWNER_URL = f"{ORIGIN}/accounts/account-a"
REQUESTER_URL = f"{ORIGIN}/accounts/account-b"


def calls(*items: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)


def respond(request: httpx.Request) -> httpx.Response:
    token = request.headers["Authorization"]
    if request.url.path == "/accounts/account-a" and token == "Bearer owner-fixture":
        document = {"id": "account-a", "nickname": "owner"}
    elif request.url.path == "/accounts/account-b" and token == "Bearer requester-fixture":
        document = {"id": "account-b", "nickname": "requester"}
    else:
        # 취약 Fixture: 비소유자에게도 account-a를 반환한다.
        document = {"id": "account-a", "nickname": "owner"}
    return httpx.Response(200, json=document, headers={"Cache-Control": "no-store"})


def main() -> None:
    out_dir = Path("runs/bola-step4")
    config = replace(
        HarnessConfig(),
        policy=PolicyConfig(allowed_hosts=("bank.example",)),
        loop=LoopLimits(max_steps=8, max_tool_calls=10, stop_after_findings=1),
    )
    auth = AuthContextStore()
    auth.register(
        "OWNER",
        origin=ORIGIN,
        headers={"Authorization": "Bearer owner-fixture"},
        principal_id="user-a",
        owned_object_ids=frozenset({"account-a"}),
        delegated_object_ids=frozenset(),
    )
    auth.register(
        "REQUESTER",
        origin=ORIGIN,
        headers={"Authorization": "Bearer requester-fixture"},
        principal_id="user-b",
        owned_object_ids=frozenset({"account-b"}),
        delegated_object_ids=frozenset(),
    )
    store = TransactionStore()
    tools = default_tools(
        store,
        config.tools,
        auth_store=auth,
        transport=httpx.MockTransport(respond),
    )
    model = ScriptedClient(
        [
            calls(
                ToolCall(
                    "plan",
                    "bola_plan",
                    {
                        "operation": "read",
                        "owner_url": OWNER_URL,
                        "requester_own_url": REQUESTER_URL,
                        "owner_context_id": "OWNER",
                        "requester_context_id": "REQUESTER",
                    },
                )
            ),
            calls(
                ToolCall(
                    "owner",
                    "http_request",
                    {"url": OWNER_URL, "auth_context_id": "OWNER"},
                )
            ),
            calls(
                ToolCall(
                    "own",
                    "http_request",
                    {"url": REQUESTER_URL, "auth_context_id": "REQUESTER"},
                )
            ),
            calls(
                ToolCall(
                    "cross",
                    "http_request",
                    {"url": OWNER_URL, "auth_context_id": "REQUESTER"},
                )
            ),
            calls(
                ToolCall(
                    "verify",
                    "bola_verify",
                    {
                        "operation": "read",
                        "transaction_ids": ["owner", "own", "cross"],
                        "owner_context_id": "OWNER",
                        "requester_context_id": "REQUESTER",
                        "object_pointer": "/id",
                    },
                )
            ),
            ModelResponse(Message("assistant", "BOLA check complete"), FinishReason.STOP),
        ]
    )
    harness = Harness(config, model=model, tools=tools, store=store, auth_store=auth)
    paths, report = harness.run_scan(
        [
            ScanRequest(
                "bola-read",
                "bola",
                OWNER_URL,
                "Use bola_plan and bola_verify for the two registered auth contexts.",
            )
        ],
        out_dir=out_dir,
    )
    auth.clear()
    print(
        json.dumps(
            {
                "summary": report["summary"],
                "reports": {name: str(path) for name, path in paths.items()},
            },
            ensure_ascii=False,
        )
    )
    if report["summary"]["FAIL"] != 1 or report["summary"]["incomplete"]:
        raise SystemExit("Unexpected BOLA result; inspect report")


if __name__ == "__main__":
    main()
