"""임시 로컬 서버에서 SQLi + 보안 헤더 점검을 통합 실행.

--live는 실제 LLM을 쓰며 --provider-file(또는 LLM_PROVIDER_FILE)의 provider-1 JSON이 필요하다.
기본(오프라인) 모드는 provider 파일을 읽지 않는다.
"""

import argparse
import json
from dataclasses import replace
from pathlib import Path

from run_sqli_check import calls
from sqli_fixture import running_fixture

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.types import FinishReason, Message, ModelResponse, ScanRequest, ToolCall


def main(argv=None, *, env=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument(
        "--provider-file",
        help="provider-1 JSON for --live (wins over LLM_PROVIDER_FILE)",
    )
    parser.add_argument("--out", type=Path, default=Path("runs/scan-step4"))
    args = parser.parse_args(argv)
    base = (
        HarnessConfig.from_env(env, provider_file=args.provider_file)
        if args.live
        else HarnessConfig()
    )
    with running_fixture() as server:
        host = f"127.0.0.1:{server.server_port}"
        url = f"http://{host}/f?id=alpha"
        config = replace(
            base,
            policy=PolicyConfig(allowed_hosts=(host,)),
            loop=LoopLimits(max_steps=16, max_tool_calls=20, repeat_call_limit=7),
        )
        model = None
        if not args.live:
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
            model = ScriptedClient(script)
        paths, report = Harness(config, model=model).run_scan(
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
            out_dir=args.out,
        )
        print(
            json.dumps(
                {"summary": report["summary"], "reports": {k: str(v) for k, v in paths.items()}},
                ensure_ascii=False,
            )
        )
        if report["summary"]["incomplete"] or report["summary"]["FAIL"] != 2:
            raise SystemExit("Unexpected result; inspect report")


if __name__ == "__main__":
    main()
