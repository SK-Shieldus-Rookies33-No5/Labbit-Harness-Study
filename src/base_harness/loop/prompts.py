"""웹·API 점검 에이전트의 기본 시스템 지시문.

본문은 루트 `prompts/worker/system.md`, SQLi 판정 규칙은 `prompts/tools/sqli/`에
있다. 신뢰 경계와 판정 규칙은 day2 "AI 취약점 판정 프롬프트 구성"의 공통 정책에서 가져왔다.
"""

from base_harness.prompts import load_prompt

DEFAULT_SYSTEM_PROMPT = load_prompt(
    "worker/system.md",
    sqli_workflow=load_prompt("tools/sqli/workflow.md"),
    sqli_evidence=load_prompt("tools/sqli/evidence.md"),
    sqli_verdict=load_prompt("tools/sqli/verdict.md"),
)
