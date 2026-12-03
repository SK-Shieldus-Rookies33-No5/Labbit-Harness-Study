"""일반 SQLi 계획의 판정 범위(커서·창)와 후보 이력.

상태는 `sqli_tools` 클로저가 소유한다. 이 모듈은 순수 계산만 한다.
참조는 모두 워커 실행 ID로 한정한다: 거래 ID와 계획 ID는 실행 안에서만 유일하다.
"""

import hashlib
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

PLANNED = 9
MAX_VERIFY_IDS = 30  # sqli_verify 스키마 maxItems와 같은 값
PREVIEW_LIMIT = 30
STAGES = ("baseline", "mutation", "restoration")
MATCHING_METHOD = "sqli_plan_cursor_window: first 9 post-plan endpoint attempts, by position"


@dataclass(frozen=True, slots=True)
class Plan:
    """워커 실행당 하나뿐인 불변 계획."""

    plan_id: str  # "sqli-plan:<발급 호출 call_id>" — worker_run_id와 함께만 유일
    run_id: str  # 워커 실행 ID
    url: str  # 기준 URL (finding target)
    parameter: str
    expected: tuple[str, ...]
    endpoint: tuple[str, str, str]
    cursor: int  # 발급 시점 len(store.ids(run_id))
    anchor: str  # store.ids(run_id)[cursor - 1], cursor == 0이면 ""
    pre_plan_ids: tuple[str, ...]  # 커서 이전 같은 엔드포인트 시도
    prior_probe_ids: tuple[str, ...]  # 그중 후보 파라미터 값에 "'"가 든 GET 쿼리 요청
    candidate: tuple[str, str, str]  # (parent_run_id, endpoint URL, parameter) — 묶음 키

    def ref(self) -> dict[str, str]:
        return {"worker_run_id": self.run_id, "plan_id": self.plan_id}


def endpoint_of(url: Any) -> tuple[str, str, str] | None:
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    return parts.scheme.lower(), parts.netloc.lower(), parts.path


def record_endpoint(record: Any) -> tuple[str, str, str] | None:
    request = record.get("request") if isinstance(record, dict) else None
    return endpoint_of(request.get("url")) if isinstance(request, dict) else None


def is_prior_probe(record: Any, parameter: str) -> bool:
    """사전 수동 변조로 보이는 요청: GET 쿼리의 후보 파라미터 값에 작은따옴표.

    이 휴리스틱은 한 가지 요청 모양만 본다. 본문·헤더·다른 파라미터의 이전 활동이
    없었음을 입증하지 않는다.
    """
    request = record.get("request") if isinstance(record, dict) else None
    if not isinstance(request, dict) or request.get("method", "GET") != "GET":
        return False
    try:
        pairs = parse_qsl(urlsplit(str(request.get("url", ""))).query, keep_blank_values=True)
    except ValueError:
        return False
    return any(key == parameter and "'" in value for key, value in pairs)


def scoped_ids(
    all_ids: list[str], plan: Plan, get: Any
) -> list[str] | None:
    """커서 이후 계획 엔드포인트로 간 모든 시도. 앵커가 깨졌으면 None."""
    if len(all_ids) < plan.cursor:
        return None
    if plan.cursor > 0 and all_ids[plan.cursor - 1] != plan.anchor:
        return None
    return [cid for cid in all_ids[plan.cursor:] if record_endpoint(get(cid)) == plan.endpoint]


def failed(record: dict) -> bool:
    execution = record.get("execution") or {}
    return not record.get("response") or bool(execution.get("error"))


def id_preview(run_id: str, ids: tuple[str, ...] | list[str]) -> dict[str, Any]:
    """실행으로 한정한 거래 ID 목록. 상한을 넘으면 미리보기임을 표시한다."""
    return {
        "worker_run_id": run_id,
        "count": len(ids),
        "transaction_ids": list(ids[:PREVIEW_LIMIT]),
        "preview": len(ids) > PREVIEW_LIMIT,
    }


# 마스킹·삭제 표식이 든 헤더는 같은 세션임을 입증하지 못한다(회고 진단기와 같은 규칙).
_REDACTION_MARKERS = ("[redacted]", "[masked]")


def canonical_headers(headers: Any, mask: str) -> list[tuple[str, str]] | None:
    """헤더 비교의 공통 정규형: 소문자 이름으로 안정 정렬한 (이름, 값) 목록. 입증 불가면 None.

    report/retrospective_findings.py의 `_canonical_headers`와 같은 규칙이어야 한다.
    """
    if not isinstance(headers, list):
        return None
    pairs = []
    for header in headers:
        if not isinstance(header, dict):
            return None
        name, value = header.get("name"), header.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return None
        lowered = value.lower()
        if mask in value or any(marker in lowered for marker in _REDACTION_MARKERS):
            return None
        pairs.append((name.lower(), value))
    # 이름으로만 안정 정렬: 같은 이름의 반복 값은 원래 순서를 유지한다.
    return sorted(pairs, key=lambda pair: pair[0])


def conditions_digest(
    plan: Plan, records: list[dict], *, attested: bool, mask: str
) -> str | None:
    """비교 가능한 조건: 같은 기준 URL과 같은 첫 요청 헤더(세션 문맥).

    값 대신 해시만 남긴다. None은 "조건을 확립하지 못함"이다: 9건 창이 아니거나,
    헤더가 마스킹됐거나, 실행의 자격 증명 캡처가 완전하다고 입증되지 않은 경우
    (프록시가 먼저 캡처해 도구 기록에 주입 자격 증명이 빠졌을 수 있음 — transactions.py).
    """
    if len(records) != PLANNED or not attested:
        return None
    request = records[0].get("request") or {}
    canonical = canonical_headers(request.get("headers"), mask)
    if canonical is None:
        return None
    payload = json.dumps([plan.url, "GET", canonical])
    return hashlib.sha256(payload.encode()).hexdigest()


def stage_summary(plan: Plan, records: list[dict], pre_count: int) -> dict[str, Any]:
    """마크다운 보고서가 읽는 단계 요약. 합계가 서로 맞도록 계산한다."""
    n = len(records)
    stages = {name: 0 for name in STAGES}
    for index, record in enumerate(records[:PLANNED]):
        request = record.get("request") or {}
        if request.get("method") == "GET" and request.get("url") == plan.expected[index]:
            stages[STAGES[index % 3]] += 1
    matched = sum(stages.values())
    # schemas/report-v2.schema.json $defs.collection: planned is "collected/expected".
    return {
        "status": "complete" if matched == PLANNED else "incomplete",
        "planned": f"{matched}/{PLANNED}",
        "matching_method": MATCHING_METHOD,
        "outside_plan": pre_count + max(0, n - PLANNED),
        "unclassified": min(n, PLANNED) - matched,
        "total": pre_count + n,
        "stages": {
            name: {"collected": count, "expected": 3, "missing": 3 - count, "excess": 0}
            for name, count in stages.items()
        },
    }


# 계약 불일치 요약에 쓰는 고정 어휘. 어휘 밖의 키 이름은 민감할 수 있어 적지 않는다.
SUMMARY_KEY_VOCABULARY = frozenset(
    {
        "code", "count", "data", "engine", "error", "errors", "items", "layer", "message",
        "meta", "next", "ok", "page", "records", "result", "results", "rows", "status",
        "success", "total",
    }
)


def summary_keys(doc: dict) -> tuple[list[str], int]:
    known = sorted(k for k in doc if isinstance(k, str) and k in SUMMARY_KEY_VOCABULARY)
    return known, len(doc) - len(known)
