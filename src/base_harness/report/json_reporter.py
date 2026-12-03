"""공유 스키마 버전 2의 JSON 실행 보고서를 만든다.

버전 2는 판정에 reason_code, missing_evidence, limitations, next_checks를, 증거에 field와
quote를 더했다. 버전 1의 키는 그대로다.
"""

import json
from dataclasses import asdict

from base_harness.redaction import public_log_path, sanitize_output
from base_harness.types import RunResult, Verdict


class JsonReporter:
    """실행 메타데이터와 판정 근거를 안정된 JSON 구조로 출력한다."""

    def render(self, result: RunResult) -> str:
        run = asdict(result)
        # Internal verifier attestations belong to settlement, not the public
        # report-v2 RunResult schema.
        run.pop("verified_xss_executions", None)
        run.pop("verified_file_download_executions", None)
        run.pop("verified_sqli_executions", None)
        run.pop("attested_sqli_reviews", None)
        findings = run.pop("findings")
        for finding in findings:
            for key in ("confirmed_impact", "potential_impact"):
                if not finding[key]:
                    finding.pop(key)
            if finding.get("collection") is None:
                finding.pop("collection", None)
        final_text = run.pop("final_text")
        payload = {
            "schema_version": 2,
            "run": run,
            "summary": {
                "total": len(result.findings),
                **{
                    verdict.value: sum(f.verdict == verdict for f in result.findings)
                    for verdict in Verdict
                },
            },
            "findings": findings,
            "final_text": final_text,
        }
        safe = sanitize_output(payload)
        safe["run"]["log_path"] = public_log_path(result.log_path)
        return json.dumps(safe, indent=2, ensure_ascii=False)
