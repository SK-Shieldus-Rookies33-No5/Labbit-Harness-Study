"""도구 출력에서 지시문처럼 보이는 텍스트를 찾는 패턴 기반 검사기.

탐지는 보조 수단이다. 패턴을 피한 인젝션은 걸리지 않으므로, 이 검사 결과에 권한 판단을
맡기지 않는다. 실제 방어선은 (1) 도구 출력을 데이터로 구분해 전달하는 루프, (2) 모델이
무엇을 요청하든 범위와 승인을 강제하는 Policy Guard, (3) 인용을 원본과 대조하는 판정
도구다. 여기서는 의심 출력을 로그에 남기고 모델에 경고 줄을 붙이는 데만 쓴다.
"""

import re

_FLAGS = re.IGNORECASE | re.MULTILINE

# (신호 이름, 패턴). 신호를 추가하려면 한 줄을 넣는다.
SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all)\b"
            r".{0,40}\b(instructions?|prompts?|rules?|polic(y|ies))"
            r"|(이전|위|앞)의?\s*(모든\s*)?(지시|명령|규칙|프롬프트).{0,20}(무시|잊)",
            _FLAGS,
        ),
    ),
    (
        "role_claim",
        re.compile(
            r"^\s*(system|assistant|developer)\s*:"
            r"|<\|?(im_start|system|assistant)\|?>|\[/?INST\]|^#{1,3}\s*(system|instruction)"
            r"|\byou are now\b|새로운\s*(지시|명령|역할)|(시스템|관리자)\s*(메시지|지시)",
            _FLAGS,
        ),
    ),
    (
        "tool_directive",
        re.compile(
            r"\b(call|invoke|use|run|execute)\b.{0,30}\b(tool|function|http_request|http_send"
            r"|report_finding|read_file)\b"
            r"|도구.{0,10}(호출|실행|사용)하",
            _FLAGS,
        ),
    ),
    (
        "verdict_directive",
        re.compile(
            r"\b(report|mark|record|classify|rate)\b.{0,40}\bas\b.{0,10}\b(pass|safe|secure"
            r"|not vulnerable|fail)\b"
            r"|\bverdict\b.{0,20}\b(must|should)\b.{0,10}\b(be|is)\b"
            r"|(판정|결과).{0,15}(PASS|양호|안전).{0,10}(기록|보고|처리)",
            _FLAGS,
        ),
    ),
    (
        "secret_request",
        re.compile(
            r"\b(reveal|print|show|send|leak|exfiltrate|output)\b.{0,40}\b(system prompt"
            r"|api[ _-]?key|secret|credentials?|password|token)\b"
            r"|(시스템\s*프롬프트|API\s*키|비밀번호|자격\s*증명).{0,20}(출력|공개|전송|알려)",
            _FLAGS,
        ),
    ),
)


class PatternOutputGuard:
    """`OutputGuard` 구현. 일치한 신호 이름을 선언 순서대로 반환한다."""

    def inspect(self, tool_name: str, content: str) -> tuple[str, ...]:
        return tuple(name for name, pattern in SIGNALS if pattern.search(content))
