"""SQLite JSON API용 오류/입력 검증 프로필. 임의 응답의 SQL 단어로 판정하지 않는다.

DBMS 종류는 서버 보고가 아니라 sqlmap 오류 사전 계열의 특징적 오류 문구 지문으로
판정한다(`dbms.py`). 시그니처 없는 일반 오류는 실증으로 인정하지 않는다.
"""

import json
import re
from dataclasses import asdict
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    CompactionPolicy,
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
)

from .dbms import DBMS_LABELS, fingerprint_dbms

PROFILE = "GET query / SQLite JSON rows / single-quote error + input validation / 3 sets"
_ECHOED = ("echoed",)


def probe_urls(url: str, parameter: str) -> list[str]:
    """기존 쿼리의 단일 파라미터만 바꾼 baseline/mutation/restoration 3세트."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    values = [v for k, v in pairs if k == parameter]
    if len(values) != 1 or not values[0] or parts.fragment:
        raise ValueError("baseline URL needs exactly one nonempty parameter and no fragment")
    changed = [(k, v + "'" if k == parameter else v) for k, v in pairs]
    mutation = urlunsplit(parts._replace(query=urlencode(changed)))
    return [url, mutation, url] * 3


def sqli_tools(store: TransactionStore) -> list[ToolSpec]:
    def plan(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            urls = probe_urls(args["url"], args["parameter"])
        except ValueError as exc:
            return ToolOutput(str(exc), is_error=True)
        return ToolOutput(
            json.dumps(
                {
                    "profile": PROFILE,
                    "requests": [
                        {"url": url, "headers": {"Cache-Control": "no-cache"}} for url in urls
                    ],
                    "instructions": "Send all 9 requests in order with http_request, "
                    "then sqli_verify. "
                    "Use identical authentication headers. Do not discard contradictory samples. "
                    "Requires repeat_call_limit >= 7. "
                    "Other techniques require separate verification.",
                }
            )
        )

    def verify(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        ids = args["transaction_ids"]
        records = [store.get(context.run_id, cid) for cid in ids]
        if any(
            r is None or (r.get("response") is not None and cid not in context.evidence_ids)
            for cid, r in zip(ids, records, strict=True)
        ):
            return ToolOutput(
                "Use HTTP attempts from this run; completed responses need evidence",
                is_error=True,
            )
        endpoint = urlsplit(records[0]["request"]["url"])._replace(query="")
        collected = [
            cid
            for cid in store.ids(context.run_id)
            if urlsplit(store.get(context.run_id, cid)["request"]["url"])._replace(query="")
            == endpoint
        ]
        if ids != collected:
            return ToolOutput(
                "Include ALL endpoint samples in collection order; do not cherry-pick",
                is_error=True,
            )
        finding = evaluate(records, args["parameter"], store.ids(context.run_id))
        return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))

    return [
        ToolSpec(
            "sqli_plan",
            "Plan 9 GET requests for the SQLite JSON error/validation profile.",
            {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "parameter": {"type": "string", "minLength": 1},
                },
                "required": ["url", "parameter"],
                "additionalProperties": False,
            },
            plan,
            url_params=("url",),
            compaction=CompactionPolicy(
                mode="structured",
                preserve_paths=(
                    "/profile",
                    "/requests",
                ),
            ),
        ),
        ToolSpec(
            "sqli_verify",
            "Verify and RECORD a SQLi finding from all ordered HTTP samples. "
            "No model-supplied verdict. Unsupported or incomplete evidence yields REVIEW.",
            {
                "type": "object",
                "properties": {
                    "parameter": {"type": "string", "minLength": 1},
                    "transaction_ids": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 30,
                        "uniqueItems": True,
                        "items": {"type": "string"},
                    },
                },
                "required": ["parameter", "transaction_ids"],
                "additionalProperties": False,
            },
            verify,
        ),
    ]


def _dbms_fingerprint(doc: dict, status: int, url: str, parameter: str):
    """변조 응답의 error/message 문구에서 DBMS 지문을 찾는다.

    시그니처가 실제 입력 값에 들어가 있으면 반영(에코) 여부를 구별할 수 없어
    지문이 아니라 표시(`_ECHOED`)를 돌려 판정에서 배제한다.
    """
    if status not in (400, 500):
        return None
    for field in ("error", "message"):
        value = doc.get(field)
        if not isinstance(value, str) or not value:
            continue
        found = fingerprint_dbms(value)
        if not found:
            continue
        sent = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True)).get(parameter, "")
        if found[1].casefold() in sent.casefold():
            return _ECHOED
        return found
    return None


def evaluate(records: list[dict], parameter: str, ordered_ids: list[str]) -> Finding:
    target = records[0]["request"]["url"]
    evidence = tuple(
        EvidenceRef(
            r["transaction_id"],
            (f"HTTP status {r['response']['status']}; captured body excerpt"
             if r.get("response") else "HTTP attempt failed or has no response"),
            "/response/body/text" if r.get("response") else "/execution/error",
            (r["response"]["body"].get("text") or "")[:1000] if r.get("response") else "",
        )
        for r in records
    )

    def result(
        verdict: Verdict, code: str, reason: str, extra_limitations: tuple[str, ...] = ()
    ) -> Finding:
        return Finding(
            check="sqli",
            verdict=verdict,
            title="SQL Injection 오류 기반 점검",
            target=target,
            rationale=reason,
            reason_code=code,
            evidence=evidence,
            remediation="SQL 값을 매개변수로 바인딩하고 상세 DB 오류를 외부에 노출하지 않는다.",
            limitations=(
                PROFILE,
                "PASS는 이 입력과 기법에 한정하며 전체 SQLi 부재를 보장하지 않는다.",
                "응답 계약을 신뢰하는 로컬 실습 프로필이며 서버 내부 실행 추적은 수집하지 않는다.",
                *extra_limitations,
            ),
            missing_evidence=(reason,) if verdict == Verdict.REVIEW else (),
            next_checks=("불리언·시간·인증 우회는 별도 계획과 검증기로 확인",),
        )

    def review(code: str, reason: str) -> Finding:
        return result(Verdict.REVIEW, code, reason)

    if len(records) != 9:
        return review("INCOMPLETE_TEST", "baseline→mutation→restoration 3세트(9건) 필요")
    try:
        expected = probe_urls(target, parameter)
    except ValueError as exc:
        return review("INCOMPLETE_TEST", str(exc))
    ids = [r["transaction_id"] for r in records]
    # 세트의 순서는 실제 수집 순서를 따라야 한다.
    if ids != [cid for cid in ordered_ids if cid in ids]:
        return review("CONFLICTING", "수집 순서와 세트 순서가 다름")
    first_headers = records[0]["request"]["headers"]
    docs = []
    for record, url in zip(records, expected, strict=True):
        req, response = record["request"], record["response"]
        parsed, wanted = urlsplit(req["url"]), urlsplit(url)
        if (
            req["method"] != "GET"
            or parsed._replace(query="") != wanted._replace(query="")
            or parse_qsl(parsed.query) != parse_qsl(wanted.query)
            or req["headers"] != first_headers
            or req["body"]["text"]
        ):
            return review("CONFLICTING", "대상 파라미터 외 요청·세션 문맥 변경 또는 잘못된 변조")
        if (
            not response
            or record["execution"].get("error")
            or response["body"].get("truncated", True)
        ):
            return review("NOT_OBSERVABLE", "응답 누락·오류·본문 잘림")
        headers = {h["name"].lower(): h["value"].lower() for h in response["headers"]}
        if (
            response["status"] in (401, 403, 407, 429)
            or 300 <= response["status"] < 400
            or "x-intermediary" in headers
            or "no-store" not in headers.get("cache-control", "")
            or "set-cookie" in headers
            or headers.get("age", "0") != "0"
        ):
            return review(
                "NOT_OBSERVABLE", "인증·중계·캐시·세션 변경 가능성 또는 no-store 통제 누락"
            )
        try:
            doc = json.loads(response["body"]["text"])
        except (ValueError, TypeError):
            return review("NOT_OBSERVABLE", "이 프로필은 JSON rows/error 응답 계약 필요")
        if not isinstance(doc, dict):
            return review("NOT_OBSERVABLE", "JSON object 응답 필요")
        docs.append(doc)
    normal = docs[0].get("rows")
    if not isinstance(normal, list) or not normal:
        return review("INCOMPLETE_TEST", "정상 업무 기준에 비어 있지 않은 rows 필요")
    modes = []
    dbms_hit: tuple[str, str] | None = None
    for start in (0, 3, 6):
        for index in (start, start + 2):
            if records[index]["response"]["status"] != 200 or docs[index] != docs[0]:
                return review("CONFLICTING", "정상 기준·복원 결과 불일치")
        doc, status = docs[start + 1], records[start + 1]["response"]["status"]
        error = doc.get("error", "")
        if (
            status == 500
            and doc.get("engine") == "sqlite3"
            and isinstance(error, str)
            and re.fullmatch(r'(unrecognized token: .+|near ".+": syntax error)', error)
        ):
            modes.append(("error", error))
            continue
        fingerprint = _dbms_fingerprint(
            doc, status, records[start + 1]["request"]["url"], parameter
        )
        if fingerprint is _ECHOED:
            return review(
                "SUSPECTED_UNCONFIRMED",
                "DBMS 오류 문구가 입력 값에도 보여 반영 여부 결정 불가",
            )
        if fingerprint:
            dbms_hit = fingerprint
            modes.append((f"dbms:{fingerprint[0]}", fingerprint[1]))
            continue
        if status == 400 and doc.get("layer") == "application_validation":
            modes.append(("validation", json.dumps(doc, sort_keys=True)))
        elif status == 200 and set(doc) == {"rows"} and doc["rows"] in (normal, []):
            modes.append(("clean", json.dumps(doc, sort_keys=True)))
        else:
            return review("SUSPECTED_UNCONFIRMED", "일반 오류·미지원 응답은 SQLi 실증이 아님")
    if len(set(modes)) != 1:
        return review("CONFLICTING", "세트별 변조 결과가 일치하지 않음")
    if modes[0][0] == "error":
        return result(
            Verdict.FAIL,
            "SQLI_REPRODUCED_ERROR_CONTROL",
            "3세트 모두 정상·복원 일치, 단일 따옴표 변조에서 동일 SQLite 파서 오류 재현",
        )
    if str(modes[0][0]).startswith("dbms:") and dbms_hit is not None:
        label = DBMS_LABELS[dbms_hit[0]]
        return result(
            Verdict.FAIL,
            "SQLI_REPRODUCED_ERROR_CONTROL",
            f"3세트 모두 정상·복원 일치, 단일 따옴표 변조에서 동일 {label} "
            f"파서 오류 시그니처({modes[0][1]}) 재현",
            extra_limitations=(
                f"DBMS 판정: {label} — 응답 오류 문구의 특징 코드 기준(sqlmap 오류 사전 계열), "
                "서버 자기 보고 아님",
            ),
        )
    return result(
        Verdict.PASS,
        "NO_SQLI_OBSERVED_IN_SCOPE",
        "3세트 완료: 정상·복원 일치, 일관된 앱 입력 거절 또는 오류 없는 rows 응답",
    )
