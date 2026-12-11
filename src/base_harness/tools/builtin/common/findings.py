"""이번 실행의 증거를 참조하는 구조화 판정만 기록한다.

판정 형식은 day2 "AI 취약점 판정 프롬프트"의 출력 계약을 따른다: 판정, 사유 코드, 원문 인용
증거, 부족한 증거, 한계, 후속 확인. 인용(`quote`)은 저장된 HTTP 트랜잭션과 대조해 검증한다.
"""

import json
from dataclasses import replace
from typing import Any

from base_harness.retry_requests import (
    RETRY_HINT_SCHEMA,
    RETRY_REASONS,
    normalize_retry_hint,
    retry_metadata_problem,
)
from base_harness.tools.transactions import PointerError, TransactionStore, resolve_pointer
from base_harness.types import (
    EvidenceRef,
    Finding,
    RetryRequestFinding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
)
from base_harness.verdict_tiers import is_bola_check as _is_bola_check
from base_harness.verdict_tiers import is_file_download_check as _is_file_download_check
from base_harness.verdict_tiers import is_xss_check as _is_xss_check

DEFAULT_QUOTE_FIELD = "/response/body/text"
_STRINGS = {"type": "array", "items": {"type": "string"}, "default": []}


def report_finding_tool(
    store: TransactionStore | None = None,
    *,
    require_sqli_verifier: bool = False,
    require_bola_verifier: bool = False,
    require_xss_verifier: bool = False,
    require_file_download_verifier: bool = False,
) -> ToolSpec:
    """증거 참조와 판정의 일관성을 검사하는 도구를 만든다.

    `store`가 없으면 `quote`가 있는 증거를 검증할 수 없으므로 거부한다.
    """

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if (
            require_sqli_verifier
            and arguments["check"].lower().replace(" ", "")
            in {"sqli", "sqlinjection", "sql_injection"}
            and arguments["verdict"] != "REVIEW"
        ):
            return ToolOutput(
                "SQLi PASS/FAIL must be recorded by a deterministic program-level verifier: "
                "sqli_verify or blind_sqli_verify",
                is_error=True,
            )
        if (
            require_bola_verifier
            and _is_bola_check(arguments["check"])
            and arguments["verdict"] != "REVIEW"
        ):
            return ToolOutput("BOLA/IDOR findings from this tool must use REVIEW", is_error=True)
        if (
            require_xss_verifier
            and (_is_xss_check(arguments["check"]) or _is_xss_check(context.scan_check))
            and arguments["verdict"] != "REVIEW"
        ):
            return ToolOutput(
                "XSS PASS/FAIL must use a deterministic XSS verifier; this tool accepts REVIEW",
                is_error=True,
            )
        if (
            require_file_download_verifier
            and (
                _is_file_download_check(arguments["check"])
                or _is_file_download_check(context.scan_check)
            )
            and arguments["verdict"] != "REVIEW"
        ):
            return ToolOutput(
                "File download PASS/FAIL must use file_download_verify; "
                "this tool accepts REVIEW",
                is_error=True,
            )
        evidence = tuple(
            EvidenceRef(
                call_id=item["call_id"],
                note=item.get("note", ""),
                # Without a quote the field is kept as cited (for example /response/status): the
                # host reads that value at admission instead of trusting a model-written one.
                field=(
                    item.get("field", DEFAULT_QUOTE_FIELD)
                    if item.get("quote")
                    else item.get("field", "")
                ),
                quote=item.get("quote", ""),
            )
            for item in arguments.get("evidence", [])
        )
        evidence, read_calls = _bind_read_calls(evidence, context.run_id, store)
        verdict = Verdict(arguments["verdict"])
        retry_requested = arguments.get("retry_requested", False)
        retry_problem = retry_metadata_problem(
            verdict=verdict.value, retry_requested=retry_requested,
            retry_reason=arguments.get("retry_reason"), retry_hint=arguments.get("retry_hint"),
        )
        if retry_problem:
            return ToolOutput(retry_problem, is_error=True)
        if arguments.get("confirmed_impact") and (verdict is not Verdict.FAIL or not evidence):
            return ToolOutput(
                "Confirmed impact requires a FAIL finding with evidence", is_error=True
            )
        problem = _problem(verdict, evidence, context, store)
        if problem:
            return ToolOutput(problem, is_error=True)
        unbound_calls = []
        if store is not None:
            for item in evidence:
                if store.get(context.run_id, item.call_id) is not None:
                    continue
                unbound_calls.append(item.call_id)
                if store.get_reference(context.run_id, item.call_id) is not None:
                    # 참조 증거는 이 워커 소속 source='reference' 항목으로 남겨 Reporter가 검증한다.
                    failure = store.persist_reference(context.run_id, item.call_id)
                    if failure:
                        return ToolOutput(failure, is_error=True)
        fields: dict[str, Any] = dict(
            check=arguments["check"],
            verdict=verdict,
            title=arguments["title"],
            target=arguments["target"],
            rationale=arguments["rationale"],
            confirmed_impact=arguments.get("confirmed_impact", ""),
            potential_impact=arguments.get("potential_impact", ""),
            evidence=evidence,
            remediation=arguments.get("remediation", ""),
            reason_code=arguments.get("reason_code", ""),
            missing_evidence=tuple(arguments.get("missing_evidence", [])),
            limitations=tuple(arguments.get("limitations", [])),
            next_checks=tuple(arguments.get("next_checks", [])),
        )
        # A plain Finding unless a retry is asked for: its serialized form does not change.
        finding = (
            RetryRequestFinding(
                **fields, retry_requested=True, retry_reason=arguments["retry_reason"],
                retry_hint=normalize_retry_hint(arguments.get("retry_hint")),
            )
            if retry_requested
            else Finding(**fields)
        )
        content = f"finding recorded: {finding.check} [{finding.verdict}] {finding.title}"
        if retry_requested:
            content += (
                f". Retry requested ({arguments['retry_reason']}): the planner decides, within"
                " the run's retry caps, whether a later worker repeats this check."
            )
        if not evidence:
            content += ". The offline Judge has no anchor because no HTTP evidence was cited."
        elif store is None:
            content += ". HTTP evidence binding could not be checked without a transaction store."
        elif unbound_calls:
            calls = ", ".join(dict.fromkeys(unbound_calls))
            content += f". No worker-owned HTTP transaction for {calls}."
            if any(
                store.get_reference(context.run_id, call) is not None for call in unbound_calls
            ):
                content += (
                    " A read-only reference to an earlier worker's capture is kept for the "
                    "report, but the offline Judge admits only transactions this worker "
                    "captured: send the approved request in this worker and cite that "
                    "transaction ID to bind the finding."
                )
        if read_calls:
            pairs = ", ".join(f"{call} -> {tx}" for call, tx in read_calls.items())
            content += (
                f" Evidence that cited a read-only http_extract call was recorded under the "
                f"captured transaction that call read ({pairs})."
            )
        if not evidence or unbound_calls:
            content += (
                " An HTTP citation uses the original captured transaction ID in evidence[].call_id."
                " The host assigns snapshot IDs when archiving the finding."
            )
        return ToolOutput(content=content, findings=(finding,))

    return ToolSpec(
        name="report_finding",
        description=(
            "Record one verdict (PASS, FAIL or REVIEW) for one check. PASS and FAIL need "
            "evidence from successful tool calls of this run; report anything unverified as "
            "REVIEW and list what is missing. An evidence quote must be an exact substring of "
            "the stored transaction field (default field: /response/body/text). "
            "Evidence may also cite the transaction_id of an earlier worker's transaction "
            "that you already read with http_extract/http_compare in this worker; it is "
            "recorded as a read-only "
            "reference to that earlier capture, not as a new request. A blocked or skipped "
            "call is harness policy, not target evidence: mention it only in "
            "missing_evidence or limitations, never as evidence for PASS or FAIL, and never "
            "describe it as a target security control."
            + (" For BOLA/IDOR, this tool accepts REVIEW only." if require_bola_verifier else "")
            + (" For XSS, this tool accepts REVIEW only." if require_xss_verifier else "")
            + (
                " For file download, this tool accepts REVIEW only."
                if require_file_download_verifier
                else ""
            )
        ),
        parameters={
            "type": "object",
            "properties": {
                "check": {"type": "string"},
                "verdict": {"type": "string", "enum": ["PASS", "FAIL", "REVIEW"]},
                "reason_code": {"type": "string"},
                "title": {"type": "string"},
                "target": {"type": "string"},
                "rationale": {"type": "string"},
                "confirmed_impact": {
                    "type": "string",
                    "description": "Only the impact directly demonstrated by the cited "
                    "application-path evidence. Omit if unknown.",
                },
                "potential_impact": {
                    "type": "string",
                    "description": "Possible further harm, including the basis and what remains "
                    "unverified. Do not include raw sample values.",
                },
                "evidence": {
                    "type": "array",
                    "default": [],
                    "items": {
                        "type": "object",
                        "properties": {
                            "call_id": {
                                "type": "string",
                                "description": "For HTTP evidence, cite the original transaction "
                                "ID. Snapshot IDs are assigned by the host after reporting.",
                            },
                            "note": {"type": "string"},
                            "field": {
                                "type": "string",
                                "description": "JSON Pointer into the transaction record, "
                                "e.g. /response/status or /response/body/text",
                            },
                            "quote": {"type": "string"},
                        },
                        "required": ["call_id"],
                        "additionalProperties": False,
                    },
                },
                "missing_evidence": _STRINGS,
                "limitations": _STRINGS,
                "next_checks": _STRINGS,
                "remediation": {"type": "string"},
                "retry_requested": {
                    "type": "boolean",
                    "default": False,
                    "description": "REVIEW only. true when this check would reach a verdict "
                    "if it ran again under a changed condition named by retry_reason. Leave "
                    "false for a blocker that a retry cannot change (WAF block, missing "
                    "capability, incompatible response).",
                },
                "retry_reason": {
                    "type": "string",
                    "enum": list(RETRY_REASONS),
                    "description": "Required with retry_requested=true. budget_exhausted: "
                    "steps or tool calls ran out before the check finished. wrong_profile: "
                    "this worker profile lacks the tool the check needs. auth_expired: the "
                    "session or lease ended. precondition_missing: an input another intent "
                    "must produce first.",
                },
                "retry_hint": {
                    **RETRY_HINT_SCHEMA,
                    "description": "Optional with retry_requested=true: recommended_profile, "
                    "min_tool_calls, min_steps, precondition (a short identifier, never a "
                    "value copied from a response).",
                },
            },
            "required": ["check", "verdict", "title", "target", "rationale"],
            "additionalProperties": False,
        },
        handler=handler,
    )


REPORT_REVIEW_TOOL = "report_review"


def report_review_tool(store: TransactionStore | None = None) -> ToolSpec:
    """REVIEW-only form of report_finding for a profile whose PASS/FAIL belongs to a verifier.

    A verifier-only profile (sqli_proof) had no way to record "could not be assessed" when
    its verifier or scan never ran, so the intent ended with no finding and the planner
    scheduled it again. This tool records exactly one verdict, REVIEW, through the same
    handler and evidence checks as report_finding; it cannot record PASS or FAIL whatever the
    check is named, so no name-based gate is involved.
    """
    base = report_finding_tool(store)
    properties = {
        name: schema for name, schema in base.parameters["properties"].items()
        if name not in {"verdict", "confirmed_impact"}
    }
    required = [name for name in base.parameters.get("required", ()) if name in properties]
    for name in ("reason_code", "missing_evidence"):
        if name in properties and name not in required:
            required.append(name)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        allowed = {name: value for name, value in arguments.items() if name in properties}
        return base.handler({**allowed, "verdict": "REVIEW"}, context)

    return ToolSpec(
        name=REPORT_REVIEW_TOOL,
        description=(
            "Record REVIEW (not assessed) for one check when the verifier or scan of this "
            "profile did not run or could not decide: a missing approval, a baseline that "
            "could not be captured, an exhausted budget, a tool error. Give a reason_code and "
            "list in missing_evidence what a later worker needs. It cannot record PASS or "
            "FAIL, and it is not needed after a verifier or scan already recorded a finding "
            "for the same check and target. Evidence is optional and follows the "
            "report_finding rules. When a changed condition would let a later worker finish "
            "the check, set retry_requested=true with retry_reason; leave it false for a "
            "blocker a retry cannot change."
        ),
        parameters={**base.parameters, "properties": properties, "required": required},
        handler=handler,
    )


def _bind_read_calls(
    evidence: tuple[EvidenceRef, ...], run_id: str, store: TransactionStore | None
) -> tuple[tuple[EvidenceRef, ...], dict[str, str]]:
    """Point a citation of a read-only http_extract call at the transaction that call read.

    The host recorded the pair when the call ran (TransactionStore.note_read_call); no model
    text is trusted. Such a call captured nothing, so a finding that cites it gets a snapshot
    without a transaction and never reaches the offline Judge. Rebinding applies only when
    the cited call has no stored transaction of its own and the transaction it read is this
    worker's capture or a reference this worker already read; field and quote are then
    checked against that transaction like any other citation.
    """
    if store is None:
        return evidence, {}
    bound: list[EvidenceRef] = []
    resolved: dict[str, str] = {}
    for item in evidence:
        target = None
        if (
            store.get(run_id, item.call_id) is None
            and store.get_reference(run_id, item.call_id) is None
        ):
            target = store.read_call_transaction(run_id, item.call_id)
        if target is not None and (
            store.get(run_id, target) is not None
            or store.get_reference(run_id, target) is not None
        ):
            resolved[item.call_id] = target
            item = replace(item, call_id=target)
        bound.append(item)
    return tuple(bound), resolved


def _problem(
    verdict: Verdict,
    evidence: tuple[EvidenceRef, ...],
    context: ToolContext,
    store: TransactionStore | None,
) -> str:
    """판정을 받아들일 수 없는 이유. 문제가 없으면 빈 문자열."""
    for item in evidence:
        referenced = (
            store is not None
            and store.get(context.run_id, item.call_id) is None
            and store.get_reference(context.run_id, item.call_id) is not None
        )
        if item.call_id not in context.evidence_ids and not referenced:
            return f"unknown evidence call_id: {item.call_id}; use a successful call from this run"
        if item.field or item.quote:
            problem = _field_problem(item, context.run_id, store)
            if problem:
                return problem
    if verdict in {Verdict.FAIL, Verdict.PASS} and not evidence:
        return f"{verdict} requires evidence; report an unverified finding as REVIEW"
    return ""


def _field_problem(item: EvidenceRef, run_id: str, store: TransactionStore | None) -> str:
    record = store.get(run_id, item.call_id) if store is not None else None
    if record is None and store is not None:
        record = store.get_reference(run_id, item.call_id)
    if record is None:
        if not item.quote:
            return ""  # Activity-only references retain their original reporting contract.
        return (
            f"call {item.call_id} has no stored HTTP transaction, so its quote cannot be "
            "verified; quote only from http_request/http_send calls or drop the quote"
        )
    try:
        value = resolve_pointer(record, item.field)
    except PointerError as exc:
        return f"evidence field for call {item.call_id}: {exc}"
    if not item.quote:
        return ""
    if isinstance(value, str):
        found = item.quote in value or _in_json_strings(item.quote, value)
    else:
        found = item.quote.strip() == json.dumps(value, ensure_ascii=False)
    if found:
        return ""
    return (
        f"quote not found in {item.field} of call {item.call_id}; copy the exact text "
        "(use http_extract to read it) instead of paraphrasing"
    )


def _in_json_strings(quote: str, text: str) -> bool:
    """본문이 JSON이면 디코딩된 문자열 값에서도 찾는다.

    JSON 본문의 `"near \\"FROM\\""`를 모델은 보통 이스케이프를 푼 `near "FROM"`으로 인용한다.
    값 자체는 정확히 일치하므로 받아들인다(day2 오류 분석의 인용 실패 유형).
    """
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return False
    pending = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            if quote in node:
                return True
        elif isinstance(node, dict):
            pending.extend(node.keys())
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return False
