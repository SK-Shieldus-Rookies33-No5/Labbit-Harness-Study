"""The Artex report read model reads a published report the reporter actually renders.

`artex-web/src/lib/harness-report.test.mjs` checks the UI ordering, labels and tiers against
these two files. This test pins them to the current reporter, so a report change that the UI
would misread fails here first. Regenerate with ARTEX_REGEN_FIXTURES=1 after reviewing the diff.
"""

import os
from dataclasses import replace
from pathlib import Path

from test_oracle_checklist import attested, bound

from base_harness.report.exporter import render_report_json, render_report_markdown
from base_harness.types import Verdict

FIXTURES = Path(__file__).resolve().parents[1] / "artex-web/src/lib/fixtures"
JSON_FIXTURE = FIXTURES / "harness-report-mixed.json"
MARKDOWN_FIXTURE = FIXTURES / "harness-report-mixed.md"


def fixture_result():
    candidate = attested("candidate", "sqli", Verdict.REVIEW)
    candidate = replace(
        candidate, finding=replace(candidate.finding, reason_code="LLM_VERDICT_NOT_ADMITTED")
    )
    bola = attested("bola-read", "bola", Verdict.FAIL)
    bola = replace(bola, finding=replace(bola.finding, reason_code="BOLA_CASE_READ_CONFIRMED"))
    records = (
        attested("pass", "pass-rule", Verdict.PASS),
        attested("blocked", "sqli", Verdict.REVIEW),
        candidate,
        attested("llm-fail", "xss", Verdict.FAIL, tier="llm_assessed"),
        bola,
        attested("fail", "fail-rule"),
    )
    contract = {
        "catalog_id": "example-catalog",
        "items": [
            {"id": "p", "title": "Passive pass", "reason": "clean", "verdict": "PASS"},
            {"id": "f", "title": "Passive fail", "reason": "observed", "verdict": "FAIL"},
            {"id": "r", "title": "Passive review", "reason": "partial", "verdict": "REVIEW"},
        ],
    }
    # Planner and worker LLM token counts, as an engine run records them (the UI shows them).
    token_usage = {
        "planner": {"prompt_tokens": 12000, "completion_tokens": 800, "total_tokens": 12800,
                    "cached_tokens": 3000},
        "workers": {"prompt_tokens": 250000, "completion_tokens": 9000, "total_tokens": 259000,
                    "cached_tokens": 100000, "cache_creation_tokens": 2048},
    }
    return replace(bound(*records), contract=contract, token_usage=token_usage)


def test_artex_report_fixture_is_the_current_reporter_output():
    result = fixture_result()
    rendered = {
        JSON_FIXTURE: render_report_json(result),
        MARKDOWN_FIXTURE: render_report_markdown(result),
    }
    if os.environ.get("ARTEX_REGEN_FIXTURES") == "1":
        FIXTURES.mkdir(parents=True, exist_ok=True)
        for path, text in rendered.items():
            path.write_text(text, encoding="utf-8")
    for path, text in rendered.items():
        assert path.read_text(encoding="utf-8") == text, f"{path.name} is stale"
