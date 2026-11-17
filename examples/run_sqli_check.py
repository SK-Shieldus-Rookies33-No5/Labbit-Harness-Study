"""SQLi 3단계 로컬 통합 실행.

--live는 --provider-file(또는 LLM_PROVIDER_FILE)의 provider-1 JSON으로 실제 LLM을 쓴다.
기본(오프라인) 모드는 provider 파일을 읽지 않는다.
"""

import argparse
import json
from dataclasses import replace
from pathlib import Path

from sqli_fixture import running_fixture

from base_harness.app import Harness
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.evaluation import (
    AccuracyObservation,
    verify_citation_integrity,
    write_accuracy_reports,
)
from base_harness.model import ScriptedClient
from base_harness.tools.builtin.sqli import probe_urls
from base_harness.types import FinishReason, Message, ModelResponse, ToolCall, Verdict

CASES = (
    ("a", "1", Verdict.PASS, "application-validation"),
    ("f", "alpha", Verdict.FAIL, "reproduced-database-error"),
    ("j", "alpha", Verdict.REVIEW, "unsupported-generic-error"),
)


def calls(*items):
    return ModelResponse(Message("assistant", tool_calls=items), FinishReason.TOOL_CALLS)


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be >= 1")
    return parsed


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true")
    parser.add_argument(
        "--provider-file",
        help="provider-1 JSON for --live (wins over LLM_PROVIDER_FILE)",
    )
    parser.add_argument("--out", type=Path, default=Path("runs/sqli-step3"))
    parser.add_argument("--repeats", type=positive_int, default=1)
    args = parser.parse_args(argv)
    base = (
        HarnessConfig.from_env(provider_file=args.provider_file) if args.live else HarnessConfig()
    )
    observations = []
    with running_fixture() as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        config = replace(
            base,
            policy=PolicyConfig(allowed_hosts=(f"127.0.0.1:{server.server_port}",)),
            loop=LoopLimits(
                max_steps=16,
                max_tool_calls=20,
                repeat_call_limit=7,
                stop_after_findings=1,
            ),
        )
        for repeat in range(1, args.repeats + 1):
            for route, value, expected, condition in CASES:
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
                                    {
                                        "url": request_url,
                                        "headers": {"Cache-Control": "no-cache"},
                                    },
                                )
                            )
                        )
                    script.append(
                        calls(
                            ToolCall(
                                "verify",
                                "sqli_verify",
                                {
                                    "parameter": "id",
                                    "transaction_ids": [f"h{i}" for i in range(9)],
                                },
                            )
                        )
                    )
                    script.append(ModelResponse(Message("assistant", "완료"), FinishReason.STOP))
                    model = ScriptedClient(script)
                output = Harness(config, model=model).run(
                    f"Use sqli_plan for {url}, parameter id. Execute ALL nine requests in order "
                    "with http_request, then sqli_verify with their call IDs. The repeat limit is "
                    "7. Do not stop early or use report_finding if verification is possible.",
                    out_dir=args.out / route / f"repeat-{repeat}",
                )
                first = output.result.findings[0] if output.result.findings else None
                citation = verify_citation_integrity(
                    output.result.findings, output.transactions_path
                )
                issue_codes = [issue.code for issue in citation.issues]
                observation = AccuracyObservation(
                    case_id=route,
                    repeat=repeat,
                    condition=condition,
                    human_verdict=expected,
                    ai_verdict=first.verdict if first else None,
                    stop_reason=output.result.stop_reason.value,
                    citation_integrity=citation.passed,
                    reason_code=first.reason_code if first else "",
                    note=(
                        f"Automated citation integrity {citation.verified}/{citation.references}; "
                        "not semantic human review. "
                        f"report={output.reports['json']}; transactions={output.transactions_path}"
                    ),
                )
                observations.append(observation)
                print(
                    json.dumps(
                        {
                            "case_id": route,
                            "repeat": repeat,
                            "condition": condition,
                            "expected": expected.value,
                            "actual": first.verdict.value if first else None,
                            "stop": output.result.stop_reason.value,
                            "citation_integrity": {
                                "passed": citation.passed,
                                "verified": citation.verified,
                                "references": citation.references,
                                "issues": issue_codes,
                                "scope": "syntactic citation integrity, not semantic human review",
                            },
                            "report": str(output.reports["json"]),
                            "transactions": str(output.transactions_path),
                        },
                        ensure_ascii=False,
                    ),
                    flush=True,
                )
    accuracy_paths = write_accuracy_reports(observations, args.out)
    print(
        json.dumps(
            {"accuracy_reports": {key: str(path) for key, path in accuracy_paths.items()}},
            ensure_ascii=False,
        ),
        flush=True,
    )
    if any(
        row.ai_verdict is not row.human_verdict or row.citation_integrity is not True
        for row in observations
    ):
        raise SystemExit("Unexpected result or broken citation integrity: inspect accuracy report")


if __name__ == "__main__":
    main()
