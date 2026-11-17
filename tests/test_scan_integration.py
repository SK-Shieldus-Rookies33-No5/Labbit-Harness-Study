"""SQLi + 보안 헤더 통합 스캔을 로컬 픽스처에 대해 오프라인 스크립트로 검증한다.

예전 examples/run_scan.py의 오프라인 흐름(Harness.run_scan)을 보존한다.
"""

from dataclasses import replace
from pathlib import Path

from sqli_fixture import running_fixture

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall


def calls(*items: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)


def test_sqli_and_security_header_scan_against_local_fixture(tmp_path: Path) -> None:
    with running_fixture() as server:
        host = f"127.0.0.1:{server.server_port}"
        url = f"http://{host}/f?id=alpha"
        config = replace(
            HarnessConfig(),
            policy=PolicyConfig(allowed_hosts=(host,)),
            loop=LoopLimits(max_steps=16, max_tool_calls=20, repeat_call_limit=7),
        )
        script = [calls(ToolCall("plan", "sqli_plan", {"url": url, "parameter": "id"}))]
        script.extend(
            calls(
                ToolCall(
                    f"h{i}",
                    "http_request",
                    {"url": u, "headers": {"Cache-Control": "no-cache"}},
                )
            )
            for i, u in enumerate(probe_urls(url, "id"))
        )
        script.extend(
            [
                calls(
                    ToolCall(
                        "verify",
                        "sqli_verify",
                        {"parameter": "id", "transaction_ids": [f"h{i}" for i in range(9)]},
                    )
                ),
                ModelResponse(Message("assistant", "SQLi complete"), FinishReason.STOP),
                calls(ToolCall("h0", "http_request", {"url": url})),
                calls(
                    ToolCall(
                        "report",
                        "report_finding",
                        {
                            "check": "security-headers",
                            "verdict": "FAIL",
                            "target": url,
                            "title": "X-Content-Type-Options 누락",
                            "rationale": "응답 헤더에 없음",
                            "evidence": [{"call_id": "h0", "note": "수집한 응답 헤더 확인"}],
                            "remediation": "X-Content-Type-Options: nosniff 설정",
                        },
                    )
                ),
                ModelResponse(Message("assistant", "Header check complete"), FinishReason.STOP),
            ]
        )
        paths, report = Harness(config, model=ScriptedClient(script)).run_scan(
            [
                ScanRequest(
                    "sqli",
                    "sqli",
                    url,
                    "Use sqli_plan for parameter id. Execute ALL nine "
                    "requests in order, then sqli_verify. Repeat limit is 7.",
                ),
                ScanRequest(
                    "headers",
                    "security-headers",
                    url,
                    "Collect response headers with http_request. Check only whether "
                    "X-Content-Type-Options: nosniff is present. Use report_finding. "
                    "If absent record FAIL; if unobservable record REVIEW.",
                ),
            ],
            out_dir=tmp_path / "scan",
        )
    assert report["summary"]["incomplete"] == 0
    assert report["summary"]["FAIL"] == 2
    assert all(Path(p).exists() for p in paths.values())
