"""이번 실행의 증거를 참조하는 구조화 판정만 기록한다.

판정 형식은 day2 "AI 취약점 판정 프롬프트"의 출력 계약을 따른다: 판정, 사유 코드, 원문 인용
증거, 부족한 증거, 한계, 후속 확인. 인용(`quote`)은 저장된 HTTP 트랜잭션과 대조해 검증한다.
"""

import json
import re
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from base_harness.json_strings import iter_json_strings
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
# The status line http_request prints ("HTTP/1.1 403 Forbidden (24 ms)"). Every part a quote
# gives is compared with the stored record before it is recorded as the bare status code.
_STATUS_LINE = re.compile(
    r"(?:(?P<version>HTTP/\d(?:\.\d)?)\s+)?(?P<code>\d{3})(?P<reason>[^()]*?)"
    r"\s*(?:\((?P<ms>\d+) ms\))?"
)
# One header line as http_request prints it ("name: value"); the name is an RFC 9110 token.
_HEADER_LINE = re.compile(r"(?P<name>[!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*(?P<value>\S.*)")
_CITABLE_FIELDS = (
    "citable fields: /response/status, /response/body/text, /response/headers/<n>/value or "
    "/response/headers/<n>/name (n = 0-based header position), and /response/headers without a "
    "quote for the whole header list"
)
_CITABLE_ID_LIMIT = 16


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
                "File download PASS/FAIL must use file_download_verify or "
                "file_download_verify_flow; "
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
        evidence, read_calls = _bind_read_calls(
            evidence, context.run_id, store, context.evidence_ids
        )
        evidence, sandbox_calls, ambiguous_sandbox = _bind_sandbox_calls(
            evidence, arguments["target"], context.run_id, store, context.evidence_ids
        )
        evidence, normalized = _normalize_citations(evidence, context.run_id, store)
        verdict = Verdict(arguments["verdict"])
        if ambiguous_sandbox and (
            verdict in {Verdict.FAIL, Verdict.PASS}
            or any(item.call_id in ambiguous_sandbox and item.quote for item in evidence)
        ):
            return ToolOutput(
                _ambiguous_sandbox_problem(ambiguous_sandbox, context.run_id, store),
                is_error=True,
            )
        retry_requested = arguments.get("retry_requested", False)
        retry_problem = retry_metadata_problem(
            verdict=verdict.value, retry_requested=retry_requested,
            retry_reason=arguments.get("retry_reason"), retry_hint=arguments.get("retry_hint"),
        )
        if retry_problem:
            return ToolOutput(retry_problem, is_error=True)
        if arguments.get("confirmed_impact") and (verdict is not Verdict.FAIL or not evidence):
            return ToolOutput(
                "Confirmed impact requires a FAIL finding with evidence: for "
                f"{verdict.value}{'' if evidence else ' without evidence'} leave "
                "confirmed_impact out and describe the possible harm in potential_impact",
                is_error=True,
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
        resolved_target = _bind_bare_origin_target(
            arguments["target"], evidence, context.run_id, store
        )
        fields: dict[str, Any] = dict(
            check=arguments["check"],
            verdict=verdict,
            title=arguments["title"],
            target=resolved_target,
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
        if sandbox_calls:
            pairs = ", ".join(f"{call} -> {tx}" for call, tx in sandbox_calls.items())
            content += (
                f" Evidence that cited a code_sandbox call was recorded under its recorded "
                f"HTTP transaction ({pairs})."
            )
        if ambiguous_sandbox:
            content += " " + _ambiguous_sandbox_problem(ambiguous_sandbox, context.run_id, store)
        if normalized:
            content += " Citations recorded in canonical form: " + "; ".join(normalized) + "."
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
                                "description": "JSON Pointer into the transaction record: "
                                "/response/status, /response/body/text or "
                                "/response/headers/<n>/value (n = 0-based header position)",
                            },
                            "quote": {
                                "type": "string",
                                "description": "Exact substring of that field's stored value: "
                                "for /response/status only the code (\"403\"), for a header "
                                "only its value; never a display line such as \"[body: 0 bytes]\"",
                            },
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
    evidence: tuple[EvidenceRef, ...],
    run_id: str,
    store: TransactionStore | None,
    citable: frozenset[str] = frozenset(),
) -> tuple[tuple[EvidenceRef, ...], dict[str, str]]:
    """Point a citation of a read-only http_extract call at the transaction that call read.

    The host recorded the pair when the call ran (TransactionStore.note_read_call); no model
    text is trusted. Such a call captured nothing, so a finding that cites it gets a snapshot
    without a transaction and never reaches the offline Judge. Rebinding applies only when
    the cited call has no stored transaction of its own and the transaction it read is one this
    worker may cite: a capture of one of its own successful calls (`citable`) or a reference
    it already read. A transaction the host stored beside a call (a login's identity capture,
    a verifier's capture) is not citable, so rebinding to it would only swap an admissible
    citation for an inadmissible one (run 660f5810, login-test3-r15); the read call is then
    kept as cited. Field and quote are checked against the bound transaction like any other
    citation.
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
            (target in citable and store.get(run_id, target) is not None)
            or store.get_reference(run_id, target) is not None
        ):
            resolved[item.call_id] = target
            item = replace(item, call_id=target)
        bound.append(item)
    return tuple(bound), resolved


_MAX_AMBIGUOUS_CHILDREN_SHOWN = 12


def _url_matches_target(record: dict[str, Any], target: str) -> bool:
    if not isinstance(target, str):
        return False
    parsed = urlsplit(target.strip())
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
        or parsed.path in {"", "/"}
    ):
        return False
    req = record.get("request")
    req_url = req.get("url") if isinstance(req, dict) else None
    if not isinstance(req_url, str) or not req_url:
        return False
    rp = urlsplit(req_url)
    if (
        rp.scheme.lower() != parsed.scheme.lower()
        or rp.netloc.lower() != parsed.netloc.lower()
        or (rp.path or "/") != parsed.path
    ):
        return False
    return not parsed.query or rp.query == parsed.query


def _bind_sandbox_calls(
    evidence: tuple[EvidenceRef, ...],
    target: str,
    run_id: str,
    store: TransactionStore | None,
    citable: frozenset[str] = frozenset(),
) -> tuple[tuple[EvidenceRef, ...], dict[str, str], dict[str, tuple[str, ...]]]:
    """Rebind an outer `code_sandbox` call_id to its host-recorded `.http.NNNN` transaction.

    Only considers child IDs that are both in `citable` (`context.evidence_ids`) and stored as
    this worker's own HTTP transactions, so verifier-owned non-citable transactions are never
    touched. Rebinds deterministically when exactly one child exists, or when the cited quote
    or non-root target URL uniquely identifies one child. Returns `(evidence, resolved,
    ambiguous)`.
    """
    if store is None or not citable:
        return evidence, {}, {}
    bound: list[EvidenceRef] = []
    resolved: dict[str, str] = {}
    ambiguous: dict[str, tuple[str, ...]] = {}
    for item in evidence:
        if (
            store.get(run_id, item.call_id) is not None
            or store.get_reference(run_id, item.call_id) is not None
        ):
            bound.append(item)
            continue
        prefix = f"{item.call_id}.http."
        children = tuple(
            sorted(
                cid
                for cid in citable
                if cid.startswith(prefix) and store.get(run_id, cid) is not None
            )
        )
        if not children:
            bound.append(item)
            continue
        chosen: str | None = None
        if len(children) == 1:
            chosen = children[0]
        else:
            if item.quote:
                quote_matches: list[str] = []
                for cid in children:
                    rec = store.get(run_id, cid)
                    if rec is None:
                        continue
                    try:
                        val = resolve_pointer(rec, item.field or DEFAULT_QUOTE_FIELD)
                    except PointerError:
                        val = None
                    if (
                        (val is not None and _quote_matches(val, item.quote))
                        or _canonical_citation(replace(item, call_id=cid), rec) is not None
                    ):
                        quote_matches.append(cid)
                if len(quote_matches) == 1:
                    chosen = quote_matches[0]
            if chosen is None:
                url_matches = [
                    cid
                    for cid in children
                    if isinstance(rec := store.get(run_id, cid), dict)
                    and _url_matches_target(rec, target)
                ]
                if len(url_matches) == 1:
                    chosen = url_matches[0]
        if chosen is not None:
            resolved[item.call_id] = chosen
            bound.append(replace(item, call_id=chosen))
        else:
            ambiguous[item.call_id] = children
            bound.append(item)
    return tuple(bound), resolved, ambiguous


def _ambiguous_sandbox_problem(
    ambiguous: dict[str, tuple[str, ...]],
    run_id: str,
    store: TransactionStore | None,
) -> str:
    parts: list[str] = []
    for call_id, children in ambiguous.items():
        described: list[str] = []
        for cid in children[:_MAX_AMBIGUOUS_CHILDREN_SHOWN]:
            rec = store.get(run_id, cid) if store is not None else None
            if isinstance(rec, dict):
                req = rec.get("request") or {}
                resp = rec.get("response") or {}
                method = req.get("method", "?")
                url = req.get("url", "?")
                status = resp.get("status", "?")
                described.append(f"{cid} ({method} {url} -> {status})")
            else:
                described.append(cid)
        more = len(children) - _MAX_AMBIGUOUS_CHILDREN_SHOWN
        suffix = f" (+{more} more)" if more > 0 else ""
        parts.append(
            f"call {call_id} is a code_sandbox call with {len(children)} recorded HTTP "
            f"transactions; cite the specific .http.NNNN transaction ID(s) in "
            f"evidence[].call_id: {', '.join(described)}{suffix}"
        )
    return " | ".join(parts)


def _stored_record(
    store: TransactionStore | None, run_id: str, call_id: str
) -> dict[str, Any] | None:
    """This worker's capture for `call_id`, else a reference it read, else None."""
    if store is None:
        return None
    record = store.get(run_id, call_id)
    if record is None:
        record = store.get_reference(run_id, call_id)
    return record


def _quote_matches(value: Any, quote: str) -> bool:
    if isinstance(value, str):
        return quote in value or _in_json_strings(quote, value)
    return quote.strip() == json.dumps(value, ensure_ascii=False)


def _normalize_citations(
    evidence: tuple[EvidenceRef, ...], run_id: str, store: TransactionStore | None
) -> tuple[tuple[EvidenceRef, ...], list[str]]:
    """Rewrite a quote that only misses because of http_request's display format.

    Each rewrite is decided by the stored record alone, and every part of the model's quote
    is compared with that record first, so the recorded citation says exactly what the quote
    said and nothing else (run 660f5810):

    - `/response/status` quoted as the printed status line ("HTTP/1.1 403  (24 ms)"):
      version, code, reason and duration must all equal the stored values; the code is kept.
      The same line cited under `/response/headers` (it is printed above the headers) is
      moved to `/response/status` only when it names the HTTP version.
    - `/response/headers` quoted as one printed header line ("content-length: 0"): kept as
      `/response/headers/<n>/value` of the first header with that name (names compare
      case-insensitively, as in HTTP) whose stored value equals the quoted value. The
      printed line shows the whole value (credentials are masked, never shortened), so a
      value that is only part of the stored one ("store" of "no-store") was not printed.
    - `/response/body` with a quote: the body text is its only quotable string, so the field
      becomes `/response/body/text`.

    A quote that already matches, or that no rule fits exactly, is left untouched for the
    ordinary check to accept or reject. Returns the evidence and one note per rewrite.
    """
    if store is None:
        return evidence, []
    result: list[EvidenceRef] = []
    notes: list[str] = []
    for position, item in enumerate(evidence, start=1):
        fixed = None
        record = _stored_record(store, run_id, item.call_id) if item.quote else None
        if record is not None:
            try:
                matches = _quote_matches(resolve_pointer(record, item.field), item.quote)
            except PointerError:
                matches = False
            if not matches:
                fixed = _canonical_citation(item, record)
        if fixed is not None:
            notes.append(
                f"evidence #{position} ({item.call_id}) as {fixed.field} quote {fixed.quote!r}"
            )
            item = fixed
        result.append(item)
    return tuple(result), notes


def _canonical_citation(item: EvidenceRef, record: Any) -> EvidenceRef | None:
    response = record.get("response") if isinstance(record, dict) else None
    if not isinstance(response, dict):
        return None
    if item.field in {"/response/status", "/response/headers"}:
        code = _status_line_code(
            item.quote, record, require_version=item.field == "/response/headers"
        )
        if code is not None:
            return replace(item, field="/response/status", quote=str(code))
    if item.field == "/response/headers":
        header = _header_citation(item.quote, response)
        if header is not None:
            pointer, value = header
            return replace(item, field=pointer, quote=value)
    if item.field == "/response/body":
        body = response.get("body")
        if (
            isinstance(body, dict)
            and isinstance(text := body.get("text"), str)
            and _quote_matches(text, item.quote)
        ):
            return replace(item, field=DEFAULT_QUOTE_FIELD)
    return None


def _status_line_code(quote: str, record: dict[str, Any], *, require_version: bool) -> int | None:
    """The stored status code when `quote` is that response's printed status line, else None."""
    response = record["response"]
    status = response.get("status")
    match = _STATUS_LINE.fullmatch(quote.strip())
    if type(status) is not int or match is None or int(match["code"]) != status:
        return None
    version, reason, duration = match["version"], match["reason"].strip(), match["ms"]
    if require_version and not version:
        return None
    if version and version != response.get("http_version"):
        return None
    if reason and reason != str(response.get("reason") or "").strip():
        return None
    timing = record.get("timing")
    if duration and (not isinstance(timing, dict) or timing.get("duration_ms") != int(duration)):
        return None
    return status


def _header_citation(quote: str, response: dict[str, Any]) -> tuple[str, str] | None:
    """(pointer, value quote) of the header a printed "name: value" line names, else None."""
    match = _HEADER_LINE.fullmatch(quote.strip())
    if match is None:
        return None
    name, value = match["name"].lower(), match["value"]
    for index, header in enumerate(response.get("headers") or ()):
        if (
            isinstance(header, dict)
            and str(header.get("name", "")).lower() == name
            and isinstance(stored := header.get("value"), str)
            and stored == value
        ):
            return f"/response/headers/{index}/value", value
    return None


_MAX_BOUND_TARGET_URLS = 20


def _bind_bare_origin_target(
    target: str,
    evidence: tuple[EvidenceRef, ...],
    run_id: str,
    store: TransactionStore | None,
) -> str:
    """Expand a bare-origin target (`https://host` or `https://host/`) to cited same-origin URLs.

    Workers batching observations often write the bare origin as `target` while citing specific
    `/api/...` transactions. Binding `target` deterministically from the host's stored HTTP
    records prevents downstream `target_mismatch` drops without trusting model-written paths
    or widening across origins.
    """
    if store is None or not evidence or not isinstance(target, str):
        return target
    raw = target.strip()
    if not raw or any(ch.isspace() for ch in raw):
        return target
    parsed = urlsplit(raw)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.netloc
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        return target
    origin_key = (parsed.scheme.lower(), parsed.netloc.lower())
    urls: list[str] = []
    seen: set[str] = set()
    has_non_root = False
    for item in evidence:
        record = _stored_record(store, run_id, item.call_id)
        if not isinstance(record, dict):
            continue
        req = record.get("request")
        req_url = req.get("url") if isinstance(req, dict) else None
        if not isinstance(req_url, str) or not req_url:
            continue
        rp = urlsplit(req_url)
        if (rp.scheme.lower(), rp.netloc.lower()) != origin_key:
            continue
        path = rp.path or "/"
        if path != "/":
            has_non_root = True
        canonical_url = f"{rp.scheme.lower()}://{rp.netloc.lower()}{path}"
        if canonical_url not in seen:
            seen.add(canonical_url)
            urls.append(canonical_url)
            if len(urls) >= _MAX_BOUND_TARGET_URLS:
                break
    if not has_non_root or not urls:
        return target
    return ", ".join(urls)


def _problem(
    verdict: Verdict,
    evidence: tuple[EvidenceRef, ...],
    context: ToolContext,
    store: TransactionStore | None,
) -> str:
    """판정을 받아들일 수 없는 이유. 문제가 없으면 빈 문자열.

    Every rejected evidence item is named in one message, so the next call can fix all of
    them at once instead of discovering them one call at a time.
    """
    problems: list[str] = []
    unknown = False
    for item in evidence:
        referenced = (
            store is not None
            and store.get(context.run_id, item.call_id) is None
            and store.get_reference(context.run_id, item.call_id) is not None
        )
        if item.call_id not in context.evidence_ids and not referenced:
            unknown = True
            problems.append(_unknown_call_problem(item.call_id, context.run_id, store))
            continue
        if item.field or item.quote:
            problem = _field_problem(item, context.run_id, store)
            if problem:
                problems.append(problem)
    if problems:
        if len(problems) == 1:
            message = problems[0]
        else:
            message = (
                f"{len(problems)} evidence items were rejected and nothing was recorded; fix "
                "them all in the next call: "
                + " | ".join(f"({index}) {text}" for index, text in enumerate(problems, 1))
            )
        if unknown:
            message += _citable_ids(context.evidence_ids)
        return message
    if verdict in {Verdict.FAIL, Verdict.PASS} and not evidence:
        return f"{verdict} requires evidence; report an unverified finding as REVIEW"
    return ""


def _unknown_call_problem(call_id: str, run_id: str, store: TransactionStore | None) -> str:
    message = f"unknown evidence call_id: {call_id}; use a successful call from this run"
    if store is not None and store.get(run_id, call_id) is not None:
        return message + (
            ". That ID names a transaction the host stored beside another call (for example "
            "a login's identity capture or a verifier's own requests), not a call this worker "
            "can cite: cite the call that produced it without a quote, or leave it out"
        )
    return message + (
        ". A blocked, failed or errored call, a verifier or report call that recorded its own "
        "finding, and another worker's call not read here with http_extract are not evidence: "
        "name them in missing_evidence or limitations instead"
    )


def _citable_ids(evidence_ids: frozenset[str]) -> str:
    if not evidence_ids:
        return ". This worker has no citable call yet: record REVIEW without evidence"
    ids = sorted(evidence_ids)
    shown = ", ".join(ids[:_CITABLE_ID_LIMIT])
    more = len(ids) - _CITABLE_ID_LIMIT
    return f". Citable call_ids: {shown}" + (f" (+{more} more)" if more > 0 else "")


def _field_problem(item: EvidenceRef, run_id: str, store: TransactionStore | None) -> str:
    record = _stored_record(store, run_id, item.call_id)
    if record is None:
        if not item.quote:
            return ""  # Activity-only references retain their original reporting contract.
        return (
            f"call {item.call_id} has no stored HTTP transaction, so its quote cannot be "
            "verified; quote only from http_request/http_send calls (or the transaction_id an "
            "http_extract call read) or drop the quote"
        )
    try:
        value = resolve_pointer(record, item.field)
    except PointerError as exc:
        return f"evidence field for call {item.call_id}: {exc}; {_CITABLE_FIELDS}"
    if not item.quote or _quote_matches(value, item.quote):
        return ""
    return (
        f"quote not found in {item.field} of call {item.call_id}; "
        + _quote_hint(item, record, value)
    )


def _quote_hint(item: EvidenceRef, record: dict[str, Any], value: Any) -> str:
    """How to cite this field instead, from the stored record's shape (never its content,
    except the integer status code the model was already shown)."""
    response = record.get("response") if isinstance(record, dict) else None
    if item.field == "/response/status" and type(value) is int:
        return (
            f"that field is the status code {value}: quote exactly {str(value)!r} (not the "
            "printed status line) or omit the quote"
        )
    if item.field == "/response/headers":
        return (
            "that field is the whole header list: cite one header as field "
            "/response/headers/<n>/value (n = its 0-based position in the printed header "
            "list) with an exact substring of its value, or omit the quote to cite the whole "
            "list"
        )
    body = response.get("body") if isinstance(response, dict) else None
    if (
        item.field == DEFAULT_QUOTE_FIELD
        and isinstance(body, dict)
        and (body.get("text") == "" or item.quote.strip().startswith("[body:"))
    ):
        return (
            "a bracketed line such as '[body: 0 bytes]' is http_request's display note, not "
            "response text"
            + (", and this stored body is empty" if body.get("text") == "" else "")
            + ": cite /response/status without a quote, or a header as "
            "/response/headers/<n>/value"
        )
    return "copy the exact text (use http_extract to read it) instead of paraphrasing"


def _in_json_strings(quote: str, text: str) -> bool:
    """본문이 JSON이면 디코딩된 문자열 값에서도 찾는다.

    JSON 본문의 `"near \\"FROM\\""`를 모델은 보통 이스케이프를 푼 `near "FROM"`으로 인용한다.
    값 자체는 정확히 일치하므로 받아들인다(day2 오류 분석의 인용 실패 유형).
    """
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        return False
    return any(quote in node for node in iter_json_strings(document))
