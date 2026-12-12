"""SQLite JSON API용 오류/입력 검증 프로필. 임의 응답의 SQL 단어로 판정하지 않는다.

DBMS 종류는 서버 보고가 아니라 sqlmap 오류 사전 계열의 특징적 오류 문구 지문으로
판정한다(`dbms.py`). 시그니처 없는 일반 오류는 실증으로 인정하지 않는다.
"""

import json
import re
from dataclasses import asdict, dataclass, replace
from threading import Lock
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from base_harness.redaction import MASK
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
from .scope import (
    MAX_VERIFY_IDS,
    PLANNED,
    Plan,
    conditions_digest,
    endpoint_of,
    failed,
    id_preview,
    is_prior_probe,
    record_endpoint,
    scoped_ids,
    stage_summary,
    summary_keys,
)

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


def _error(message: str) -> ToolOutput:
    return ToolOutput(message, is_error=True)


_DUPLICATE = (
    "A finding was already recorded for this plan; "
    "do not call sqli_verify or report_finding again for it."
)


@dataclass(frozen=True, slots=True)
class SqliVerifierBinding:
    """The sqli tools built for one store. `verify` is the trust anchor for that store."""

    store: TransactionStore
    specs: tuple[ToolSpec, ...]
    verify: ToolSpec


def bind_sqli_verifier(store: TransactionStore) -> SqliVerifierBinding:
    """Build the sqli tools once for `store` and expose the exact `sqli_verify` spec."""
    specs = tuple(sqli_tools(store))
    verify = next(spec for spec in specs if spec.name == "sqli_verify")
    return SqliVerifierBinding(store, specs, verify)


def sqli_tools(store: TransactionStore) -> list[ToolSpec]:
    plans: dict[str, Plan] = {}
    finalized: dict[str, dict[str, Any]] = {}
    # 후보 → 기록된 계획 결과. 원 판정과 공개 판정을 모두 남긴다(D-1).
    candidates: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    lock = Lock()

    def get(run_id: str):
        return lambda cid: store.get(run_id, cid)

    def new_plan(url: str, parameter: str, urls: list[str], context: ToolContext) -> Plan:
        run = context.run_id
        ids = store.ids(run)
        endpoint = endpoint_of(url)
        pre = tuple(cid for cid in ids if record_endpoint(store.get(run, cid)) == endpoint)
        probes = tuple(cid for cid in pre if is_prior_probe(store.get(run, cid), parameter))
        binding = store.get_worker_binding(run)
        parent = binding[0] if binding else run
        parts = urlsplit(url)
        return Plan(
            plan_id=f"sqli-plan:{context.call_id}",
            run_id=run,
            url=url,
            parameter=parameter,
            expected=tuple(urls),
            endpoint=endpoint,
            cursor=len(ids),
            anchor=ids[-1] if ids else "",
            pre_plan_ids=pre,
            prior_probe_ids=probes,
            candidate=(parent, urlunsplit(parts._replace(query="", fragment="")), parameter),
        )

    def plan(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        try:
            urls = probe_urls(args["url"], args["parameter"])
        except ValueError as exc:
            return _error(str(exc))
        with lock:
            current = plans.get(context.run_id)
            if current is not None and (current.url, current.parameter) != (
                args["url"], args["parameter"]
            ):
                return _error("This run already has a different immutable SQLi plan.")
            if current is not None and context.run_id in finalized:
                return _error("This run's SQLi plan already recorded its finding.")
            if current is None:
                current = new_plan(args["url"], args["parameter"], urls, context)
                plans[context.run_id] = current
        decidable = not current.prior_probe_ids
        auth_context_id = _baseline_auth_context(store, context.run_id, current)
        instructions = (
            "Send all 9 requests in order with http_request, then call sqli_verify once. "
            "Requests sent to this endpoint before this plan are listed in the finding but "
            "not judged. Every attempt to this endpoint after this plan, including failures "
            "and retries, is judged; any extra attempt forces REVIEW. "
            "Use identical authentication headers. Do not discard contradictory samples. "
            "Requires repeat_call_limit >= 7. "
            "Other techniques require separate verification."
        )
        if not decidable:
            instructions += (
                " Earlier manual quote probes to this parameter exist in this run, so this "
                "plan can only record REVIEW; hand a decisive check to a fresh worker."
            )
        if auth_context_id:
            instructions += (
                " The baseline was sent with an auth context: send every request with the "
                "auth_context_id given on it."
            )
        return ToolOutput(
            json.dumps(
                {
                    "profile": PROFILE,
                    "plan_id": current.plan_id,
                    "worker_run_id": current.run_id,
                    "scope": {
                        "pre_plan_endpoint_attempts": len(current.pre_plan_ids),
                        "prior_probe_attempts": len(current.prior_probe_ids),
                        "decidable": decidable,
                    },
                    "requests": [
                        {
                            "url": url,
                            "headers": {"Cache-Control": "no-cache"},
                            **({"auth_context_id": auth_context_id} if auth_context_id else {}),
                        }
                        for url in current.expected
                    ],
                    "instructions": instructions,
                }
            )
        )

    def verify(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        run = context.run_id
        with lock:
            current = plans.get(run)
            done = run in finalized
        if current is None:
            return _error("Call sqli_plan in this run before sqli_verify.")
        if done:
            return _error(_DUPLICATE)
        if args["parameter"] != current.parameter:
            return _error("parameter must match this run's SQLi plan.")
        all_ids = store.ids(run)
        window = scoped_ids(all_ids, current, get(run))
        if window is None:
            return _error(
                "Transaction history changed since sqli_plan; this plan cannot be scoped."
            )
        if not window:
            return _error(
                "No HTTP attempts to the planned endpoint after sqli_plan; "
                "send the planned requests first."
            )
        records = [store.get(run, cid) for cid in window]
        if any(
            r is None or (r.get("response") is not None and cid not in context.evidence_ids)
            for cid, r in zip(window, records, strict=True)
        ):
            return _error("Use HTTP attempts from this run; completed responses need evidence")
        ids = args["transaction_ids"]
        if ids != window[:MAX_VERIFY_IDS]:
            return _error(
                "Include ALL endpoint samples in collection order; do not cherry-pick. "
                + json.dumps(
                    {
                        "worker_run_id": run,
                        "plan_id": current.plan_id,
                        "expected_transaction_ids": window[:MAX_VERIFY_IDS],
                        "expected_transaction_ids_total": len(window),
                        "pre_plan_excluded": len(current.pre_plan_ids),
                    }
                )
            )
        probes = []
        for cid in current.prior_probe_ids:
            record = store.get(run, cid)
            if record is None:
                continue
            if record.get("response") is None or cid in context.evidence_ids:
                probes.append(record)
        with lock:
            if run in finalized:
                return _error(_DUPLICATE)
            history = candidates.setdefault(current.candidate, [])
            attested = store.run_secret_index_state(run)[0]
            finding, entry = _evaluate_scope(
                current, records, all_ids, probes, list(history), attested=attested
            )
            history.append(entry)
            finalized[run] = entry
        return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))

    return [
        ToolSpec(
            "sqli_plan",
            "Plan 9 GET requests for the SQLite JSON error/validation profile. One immutable "
            "plan per worker run; the plan's cursor scopes which attempts sqli_verify judges.",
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
                    "/plan_id",
                    "/scope",
                    "/requests",
                ),
            ),
        ),
        ToolSpec(
            "sqli_verify",
            "Verify and RECORD a SQLi finding from every HTTP attempt sent to the planned "
            "endpoint after sqli_plan, in collection order. Records at most one finding per "
            "plan. No model-supplied verdict. Unsupported or incomplete evidence yields REVIEW.",
            {
                "type": "object",
                "properties": {
                    "parameter": {"type": "string", "minLength": 1},
                    "transaction_ids": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_VERIFY_IDS,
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


def _baseline_auth_context(store: TransactionStore, run_id: str, plan: Plan) -> str:
    """The auth context of this worker's latest pre-plan GET of exactly the planned URL.

    Planned requests sent without it would compare an unauthenticated mutation against an
    authenticated baseline. Only a real id of an own record is carried: a masked reference
    copy names no context the worker could send. "" when the baseline had none."""
    for cid in reversed(plan.pre_plan_ids):
        record = store.get(run_id, cid)
        request = record.get("request") if isinstance(record, dict) else None
        if (
            not isinstance(request, dict)
            or request.get("method", "GET") != "GET"
            or request.get("url") != plan.url
        ):
            continue
        context_id = request.get("auth_context_id")
        if (
            isinstance(context_id, str)
            and context_id.strip()
            and context_id not in (MASK, "[redacted]")
        ):
            return context_id
        return ""
    return ""


_PRIOR_PROBE = "PRIOR_PROBE_OUTSIDE_PLAN"
_PRIOR_PLAN = "CONFLICTING_PRIOR_PLAN"
_LIMIT_PRIOR_HEURISTIC = (
    "계획 이전 수동 변조 판별은 GET 쿼리의 후보 파라미터 값에 든 작은따옴표만 본다. "
    "다른 모양의 이전 활동이 없었음을 입증하지 않는다."
)
_LIMIT_ACCOUNTING = (
    "거래 집계는 저장소에 기록된 HTTP 시도만 센다. 반복 호출 가드 등으로 도구에 도달하지 "
    "않은 호출은 거래 기록이 없어 '거래 기록 없는 계획 요청'에만 반영되며, 실패 거래"
    "(증거 참조 /execution/error)와 구분된다."
)


def _evaluate_scope(
    plan: Plan,
    records: list[dict],
    all_ids: list[str],
    probes: list[dict],
    history: list[dict[str, Any]],
    *,
    attested: bool = True,
) -> tuple[Finding, dict[str, Any]]:
    """계획 창을 판정하고, 이전 활동과 같은 후보의 이전 계획으로 공개 판정을 정한다."""
    n = len(records)
    if n > PLANNED:
        base = evaluate(records, plan.parameter, all_ids, target=plan.url, force=(
            "PLAN_SCOPE_EXCEEDED",
            f"계획 발급 이후 대상 엔드포인트 시도 {n}건(계획 9건 초과): "
            "추가·재시도·실패 시도를 제외하지 않고 판정 보류",
        ))
    else:
        base = evaluate(records, plan.parameter, all_ids, target=plan.url)
    assessment = {"verdict": base.verdict.value, "reason_code": base.reason_code}
    digest = (
        conditions_digest(plan, records, attested=attested, mask=MASK)
        if base.verdict != Verdict.REVIEW else None
    )
    prior = []
    conflicts = []
    for entry in history:
        # True: 같은 조건 입증. False: 두 조건 모두 확립됐고 다름. None: 확립 불가(미상).
        other = entry["conditions_digest"]
        same = None if digest is None or other is None else digest == other
        decisive = entry["assessment"]["verdict"] in ("PASS", "FAIL")
        row = {
            **{k: entry[k] for k in ("plan_ref", "assessment", "published")},
            "comparable_conditions": same,
        }
        prior.append(row)
        if same is True and decisive and entry["assessment"]["verdict"] != base.verdict.value:
            conflicts.append(row)
    decisive_prior = [
        e for e in history if e["assessment"]["verdict"] in ("PASS", "FAIL")
    ]
    verdicts = {e["assessment"]["verdict"] for e in decisive_prior}
    if base.verdict != Verdict.REVIEW:
        verdicts.add(base.verdict.value)
    if conflicts:
        comparison = "disputed"
    elif len(verdicts) > 1:
        comparison = "differing_results_conditions_not_established_comparable"
    elif history:
        comparison = "no_conflict_observed"
    else:
        comparison = "first_plan_for_candidate"

    final = base
    extra_limits: list[str] = [_LIMIT_ACCOUNTING]
    if plan.pre_plan_ids or plan.prior_probe_ids:
        extra_limits.append(_LIMIT_PRIOR_HEURISTIC)
    probe_note = (
        f" 계획 이전에 같은 파라미터의 수동 변조 요청 {len(plan.prior_probe_ids)}건도 있음."
        if plan.prior_probe_ids else ""
    )
    # 확인된 모순은 사전 활동보다 우선한다: 사전 활동 사유로 덮으면 회고가 모순을 볼 수 없다.
    if conflicts:
        cited = ", ".join(
            f"{c['plan_ref']['worker_run_id']}/{c['plan_ref']['plan_id']}="
            f"{c['assessment']['verdict']}" for c in conflicts
        )
        reason = (
            "같은 후보·비교 가능한 조건(같은 기준 URL·같은 요청 헤더)의 이전 계획과 원 판정이 "
            f"다름: 이전 {cited}, 이번 {base.verdict.value}/{base.reason_code}. "
            f"확정하지 않으며 이전에 공개된 판정은 바꾸지 않음.{probe_note}"
        )
        final = replace(
            base, verdict=Verdict.REVIEW, reason_code="CONFLICTING_PRIOR_PLAN",
            rationale=reason, missing_evidence=(reason,),
        )
    elif base.verdict != Verdict.REVIEW and plan.prior_probe_ids:
        reason = (
            f"계획 이전에 같은 파라미터의 수동 변조 요청 {len(plan.prior_probe_ids)}건이 있어 "
            "계획 표본만으로 확정하지 않음 (계획 표본의 원 판정: "
            f"{base.verdict.value}/{base.reason_code})"
        )
        final = replace(
            base, verdict=Verdict.REVIEW, reason_code="PRIOR_PROBE_OUTSIDE_PLAN",
            rationale=reason, missing_evidence=(reason,),
        )
    window_ids = [r["transaction_id"] for r in records]
    failures = [r["transaction_id"] for r in records if failed(r)]
    summary = stage_summary(plan, records, len(plan.pre_plan_ids))
    extra_limits.insert(
        0,
        f"판정 범위: {plan.run_id}/{plan.plan_id} 발급 이후 이 엔드포인트 시도 {n}건. "
        f"발급 이전 같은 엔드포인트 시도 {len(plan.pre_plan_ids)}건은 판정하지 않음.",
    )
    probe_evidence = tuple(
        EvidenceRef(
            r["transaction_id"],
            "계획 이전 수동 변조 의심 시도 (판정 제외, 출처 근거)",
            "/request/url",
            "",
        )
        for r in probes
    ) if final.reason_code in (_PRIOR_PROBE, _PRIOR_PLAN) else ()
    collection = {
        **summary,
        "worker_run_id": plan.run_id,
        "plan_id": plan.plan_id,
        "assessment": assessment,
        "accounting": {
            "recorded_after_plan": id_preview(plan.run_id, window_ids),
            "failed_transactions": id_preview(plan.run_id, failures),
            "planned_requests_without_matching_transaction": PLANNED
            - int(summary["planned"].split("/")[0]),
        },
        "pre_plan_transactions": id_preview(plan.run_id, plan.pre_plan_ids),
        "prior_probe_transactions": {
            **id_preview(plan.run_id, plan.prior_probe_ids),
            "cited_in_evidence": len(probe_evidence),
        },
        "candidate": {
            "endpoint": plan.candidate[1],
            "parameter": plan.parameter,
            "comparison": comparison,
            "prior_plans": prior,
            "counts": {
                "worker_runs": len({e["plan_ref"]["worker_run_id"] for e in history}
                                   | {plan.run_id}),
                "plans": len(history) + 1,
                # 이 프로세스의 검증기가 만든 종결 finding 수.
                # 기록·공개 여부는 보관본으로만 확인된다.
                "terminal_findings_constructed_in_process": len(history) + 1,
            },
        },
    }
    finding = replace(
        final,
        evidence=final.evidence + probe_evidence,
        limitations=final.limitations + tuple(extra_limits),
        collection=collection,
    )
    entry = {
        "plan_ref": plan.ref(),
        "assessment": assessment,
        "published": {"verdict": finding.verdict.value, "reason_code": finding.reason_code},
        "conditions_digest": digest,
    }
    return finding, entry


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


def evaluate(
    records: list[dict],
    parameter: str,
    ordered_ids: list[str],
    *,
    target: str | None = None,
    force: tuple[str, str] | None = None,
) -> Finding:
    """정확히 9건이면 판정한다. `target`은 계획 기준 URL, `force`는 범위 판정 사유."""
    target = target if target is not None else records[0]["request"]["url"]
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
        verdict: Verdict,
        code: str,
        reason: str,
        extra_limitations: tuple[str, ...] = (),
        next_checks: tuple[str, ...] = ("불리언·시간·인증 우회는 별도 계획과 검증기로 확인",),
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
            next_checks=next_checks,
        )

    def review(code: str, reason: str) -> Finding:
        return result(Verdict.REVIEW, code, reason)

    if force is not None:
        return review(*force)
    if len(records) != PLANNED:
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
    if records[0]["response"]["status"] == 200 and not isinstance(normal, list):
        return _contract_mismatch(records, docs, result)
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


# 회고 진단기(report/retrospective_findings.py)가 같은 접두사를 대조한다.
MISMATCH_STABLE = "정상 기준·복원 응답 6건이 모두 이 프로필의 JSON rows 계약과 다름"
MISMATCH_UNSTABLE = (
    "정상 기준 응답이 이 프로필의 JSON rows 계약과 다르지만 기준·복원 응답 6건의 형태가 섞여 있음"
)


# 실행 11023254: items·groups·relatedInquiries 응답 엔드포인트 4곳에서 워커가 이 REVIEW에서
# 멈추고 sqlmap_sqli_scan을 부르지 않았다. 두 불일치 판정 모두 첫 next_check로 이 경로를 준다.
# 판정 근거(rationale)의 MISMATCH_STABLE·MISMATCH_UNSTABLE 접두사는 바꾸지 않는다.
SQLMAP_ROUTE_CHECK = (
    "sqli_verify는 정상 기준 응답이 JSON rows 배열인 엔드포인트에만 적용된다. 기준 응답이 "
    "다른 키(items, groups, data, relatedInquiries 등)를 쓰고 도구 목록에 sqlmap_sqli_scan이 "
    "있으면 이 계획을 다시 돌리지 말고, 관찰한 정상 기준 거래를 baseline_call_id로 넘겨 같은 "
    "입력에 sqlmap_sqli_scan을 한 번 호출"
)


def _contract_mismatch(records: list[dict], docs: list[dict], result) -> Finding:
    """정상 기준 응답이 rows 계약과 다를 때. 안정적 불일치와 일관되지 않은 첫 기준을 구분한다."""
    keys, omitted = summary_keys(docs[0])
    observed = f"관찰된 최상위 키(고정 어휘): {', '.join(keys) or '없음'}"
    if omitted:
        observed += f", 어휘 밖 키 {omitted}개는 이름을 적지 않음"
    baselines = (0, 2, 3, 5, 6, 8)
    stable = all(
        records[i]["response"]["status"] == 200
        and not isinstance(docs[i].get("rows"), list)
        and set(docs[i]) == set(docs[0])
        for i in baselines
    )
    if stable:
        return result(
            Verdict.REVIEW,
            "PROFILE_CONTRACT_MISMATCH",
            f"{MISMATCH_STABLE}({observed}). 같은 프로필을 표본만 바꿔 다시 실행하지 않는다.",
            next_checks=(
                SQLMAP_ROUTE_CHECK,
                "응답 계약이 맞는 프로필의 자체 계획·원본 거래, 또는 출처가 검증되는 서버 측 "
                "실행 근거로 확인",
            ),
        )
    mismatched = sum(
        records[i]["response"]["status"] == 200 and not isinstance(docs[i].get("rows"), list)
        for i in baselines
    )
    return result(
        Verdict.REVIEW,
        "PROFILE_CONTRACT_MISMATCH",
        f"{MISMATCH_UNSTABLE}(6건 중 rows 배열 없는 HTTP 200 응답 {mismatched}건; {observed}): "
        "안정적인 계약 불일치로 확정하지 않음",
        next_checks=(SQLMAP_ROUTE_CHECK, "기준 응답 형태가 일관된지 새 계획으로 다시 확인"),
    )
