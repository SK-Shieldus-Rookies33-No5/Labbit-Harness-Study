"""SQLi 3단계 로컬 통합 실행. --live는 환경변수로 설정한 실제 LLM을 사용한다."""

import argparse
import json
from dataclasses import replace
from pathlib import Path

from sqli_fixture import running_fixture

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.model import ScriptedClient
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall


def calls(*items):
    return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--out", type=Path, default=Path("runs/sqli-step3"))
    args = parser.parse_args()
    base = HarnessConfig.from_env() if args.live else HarnessConfig()
    with running_fixture() as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        config = replace(
            base,
            policy=PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_port}",)),
            loop=LoopLimits(max_steps=16, max_tool_calls=20, repeat_call_limit=7),
        )
        for route, value, expected in [
            ("a", "1", "PASS"),
            ("f", "alpha", "FAIL"),
            ("j", "alpha", "REVIEW"),
        ]:
            url = f"{origin}/{route}?id={value}"
            model = None
            if not args.live:
                script = [calls(ToolCall("plan", "sqli_plan", {"url": url, "parameter": "id"}))]
                for i, request_url in enumerate(probe_urls(url, "id")):
                    script.append(
                        calls(
                            ToolCall(
                                f"h{i}",
                                "http_request",
                                {"url": request_url, "headers": {"Cache-Control": "no-cache"}},
                            )
                        )
                    )
                script.append(
                    calls(
                        ToolCall(
                            "verify",
                            "sqli_verify",
                            {"parameter": "id", "transaction_ids": [f"h{i}" for i in range(9)]},
                        )
                    )
                )
                script.append(ModelResponse(Message("assistant", "완료"), FinishReason.STOP))
                model = ScriptedClient(script)
            output = Harness(config, model=model).run(
                f"Use sqli_plan for {url}, parameter id. Execute ALL nine requests in order "
                "with http_request, then sqli_verify with their call IDs. The repeat limit is 7. "
                "Do not stop early or use report_finding if verification is possible.",
                out_dir=args.out / route,
            )
            actual = [f.verdict.value for f in output.result.findings]
            print(
                json.dumps(
                    {
                        "route": route,
                        "expected": expected,
                        "actual": actual,
                        "stop": output.result.stop_reason.value,
                        "report": str(output.reports["json"]),
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
            if actual != [expected]:
                raise SystemExit("Unexpected result: inspect event log")


if __name__ == "__main__":
    main()
