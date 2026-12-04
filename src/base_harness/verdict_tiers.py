"""Host-issued assurance tiers for findings (verdict tier redesign, Phase 1, `assurance-1`).

The verdict stays PASS/FAIL/REVIEW. Beside it the host records which kind of producer the
verdict rests on, in a separate :class:`FindingAssessment`:

- `specialist_verifier`: a code-owned verifier whose outcome the loop attested.
- `host_contract`: a host contract item (never a finding row).
- `llm_assessed`: a model or model-directed rule whose claim passed the evidence gate.
- `unassessed`: every REVIEW, including a host rewrite of an inadmissible PASS/FAIL.

:func:`assess_finding` is the default-deny admission boundary the agent loop calls for every
tool-returned finding. :func:`effective_finding` applies an assessment to the producer's
finding for publication. Neither feeds settlement: the worker's own findings stay the
settlement input, so decision bytes do not depend on tiers.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any
from urllib.parse import urlsplit

from base_harness.contracts import PRODUCER_NOT_ADMITTED, worker_verdict_admitted
from base_harness.types import (
    ASSURANCE_NOT_RECORDED,
    ASSURANCE_TIERS,
    AssurancePolicy,
    Finding,
    FindingAssessment,
    Verdict,
)
from base_harness.worker_profiles import VERIFIER_GATES, VerifierRequirements

POLICY_VERSION = "assurance-1"

# Host reason codes. Admitted rows carry `VERIFIER_ATTESTED` or `EVIDENCE_ADMITTED`; a REVIEW from
# the producer keeps the producer's own code (or `PRODUCER_REVIEW` when it gave none).
VERIFIER_ATTESTED = "VERIFIER_ATTESTED"
EVIDENCE_ADMITTED = "EVIDENCE_ADMITTED"
PRODUCER_REVIEW = "PRODUCER_REVIEW"
VERIFIER_OUTCOME_UNATTESTED = "VERIFIER_OUTCOME_UNATTESTED"
VERIFIER_REQUIRED = "VERIFIER_REQUIRED"
FAMILY_AMBIGUOUS = "FAMILY_AMBIGUOUS"
PASS_NOT_ADMISSIBLE_FOR_FAMILY = "PASS_NOT_ADMISSIBLE_FOR_FAMILY"
EVIDENCE_NOT_LINKED = "EVIDENCE_NOT_LINKED"
ABSENCE_PASS_NOT_ADMISSIBLE = "ABSENCE_PASS_NOT_ADMISSIBLE"
SUBJECT_MISMATCH = "SUBJECT_MISMATCH"
MISSING_EVIDENCE_DECLARED = "MISSING_EVIDENCE_DECLARED"
# PRODUCER_NOT_ADMITTED (contract Phase 1 policy) is re-exported from `contracts`.

# Allowed (verdict, tier) pairs of a newly issued assessment. Every REVIEW is `unassessed`.
VALID_PAIRS: Mapping[str, frozenset[str]] = {
    "specialist_verifier": frozenset({"PASS", "FAIL"}),
    "host_contract": frozenset({"PASS", "FAIL"}),
    "llm_assessed": frozenset({"PASS", "FAIL"}),
    "unassessed": frozenset({"REVIEW"}),
}

VERIFIER_TOOLS: frozenset[str] = frozenset(
    tool for _, tools in VERIFIER_GATES.values() for tool in tools
)
HTTP_ANCHOR_TOOLS = frozenset({"http_request", "http_send"})

# Observation forms recorded on an assessment.
STATUS_OBSERVATION = "status_observation"
QUOTED_BODY = "quoted_body"
HEADER_OBSERVATION = "header_observation"
QUOTED_VALUE = "quoted_value"
ABSENCE_CONTAINER = "absence_container"
FIELD_REFERENCE = "field_reference"
LINKED_RESPONSE = "linked_response"
VERIFIER_ATTESTATION = "verifier_attestation"
_AFFIRMATIVE_FORMS = (QUOTED_BODY, HEADER_OBSERVATION, QUOTED_VALUE, STATUS_OBSERVATION)
_FORM_RANK = (*_AFFIRMATIVE_FORMS, ABSENCE_CONTAINER, FIELD_REFERENCE)
_CONTAINER_FIELDS = frozenset({
    "/response", "/response/headers", "/response/body", "/response/body/text",
})
_REFERENCE_KEY = "reference"  # code-written provenance of a cross-worker read-only reference

# Fixed limitations an admitted model row always carries.
LIMITATION_CITED_SAMPLES = (
    "LLM 평가 PASS: 인용된 표본 응답에서 관측한 내용에 한정됩니다 (cited samples only)."
)
LIMITATION_ABSENCE = "부재 주장 · 호스트 미검증 (absence claim on a complete container)."
LIMITATION_PRINCIPAL = (
    "BOLA 비교: 서로 다른 인증 문맥의 응답을 비교했지만 요청 주체는 증명되지 않았습니다."
)
LIMITATION_SCOPED_DISCLOSURE = (
    "BOLA 범위 축소: 단일 인증 문맥의 관측이므로 교차 주체 접근이 아닌 관측된 노출로만 "
    "평가합니다."
)


# --------------------------------------------------------------------------- families


def _words(check: str) -> list[str]:
    return re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", check).casefold())


def is_sqli_check(check: str) -> bool:
    words = _words(check)
    joined = "".join(words)
    return "sqli" in words or joined.startswith("sqli") or "sqlinjection" in joined


def is_bola_check(check: str) -> bool:
    words = _words(check)
    if {"bola", "idor"}.intersection(words):
        return True
    return "".join(words) in {
        "bola",
        "idor",
        "bolaidor",
        "idorbola",
        "brokenobjectlevelauthorization",
        "insecuredirectobjectreference",
        "insecuredirectobjectreferences",
    }


def is_xss_check(check: str) -> bool:
    words = _words(check)
    return "xss" in words or "xss" in "".join(words) or "crosssitescripting" in "".join(words)


def is_file_download_check(check: str) -> bool:
    return "".join(_words(check)) in {
        "filedownload",
        "filedownloadpathtraversal",
        "pathtraversal",
        "directorytraversal",
    }


_FAMILY_MATCHERS: tuple[tuple[str, Callable[[str], bool]], ...] = (
    ("bola", is_bola_check),
    ("file_download", is_file_download_check),
    ("sqli", is_sqli_check),
    ("xss", is_xss_check),
)


def families_of(check: str) -> frozenset[str]:
    """Specialist families a check name matches (empty for an ordinary check)."""
    if not isinstance(check, str) or not check:
        return frozenset()
    return frozenset(family for family, matches in _FAMILY_MATCHERS if matches(check))


def resolve_family(check: str, host_check: str = "") -> tuple[str | None, bool]:
    """(family, ambiguous). The host-assigned check decides first, then the claimed name.

    Ambiguous when either name matches several families or the two disagree."""
    host, claimed = families_of(host_check), families_of(check)
    if len(host) > 1 or len(claimed) > 1 or (host and claimed and host != claimed):
        return None, True
    chosen = host or claimed
    return (next(iter(chosen)) if chosen else None), False


def policy_from_requirements(
    requirements: VerifierRequirements,
    *,
    contract_mode: bool = False,
    judge_mode: str = "disabled",
) -> AssurancePolicy:
    """The run's frozen policy: a family is reserved when its verifier gate is on."""
    return AssurancePolicy(
        policy_version=POLICY_VERSION,
        reserved_families=tuple(
            family for family in VERIFIER_GATES if getattr(requirements, family)
        ),
        contract_mode=contract_mode,
        judge_mode=judge_mode,
    )


# --------------------------------------------------------------------------- pairs and readers


def is_valid_pair(verdict: Verdict | str, tier: str) -> bool:
    """Whether a newly issued assessment may pair this verdict with this tier."""
    value = verdict.value if isinstance(verdict, Verdict) else verdict
    return value in VALID_PAIRS.get(tier, frozenset())


def read_assurance_tier(record: Any) -> str:
    """Tier of a vulnerability record, its public JSON form, or an assessment.

    Records written before tiers existed read as `not_recorded`; a tier is never inferred."""
    if record is None:
        return ASSURANCE_NOT_RECORDED
    if isinstance(record, FindingAssessment):
        tier: Any = record.assurance_tier
    elif isinstance(record, Mapping):
        assessment = record.get("assessment", record)
        tier = assessment.get("assurance_tier") if isinstance(assessment, Mapping) else None
    else:
        assessment = getattr(record, "assessment", None)
        tier = getattr(assessment, "assurance_tier", None) if assessment is not None else None
    if tier is None:
        return ASSURANCE_NOT_RECORDED
    if tier not in ASSURANCE_TIERS:
        raise ValueError(f"unknown assurance tier: {tier!r}")
    return tier


def public_assessment(assessment: FindingAssessment) -> dict[str, Any]:
    """Explicit public projection of an assessment (every field is host-written)."""
    return {
        "assurance_tier": assessment.assurance_tier,
        "reason_code": assessment.reason_code,
        "producer_kind": assessment.producer_kind,
        "producer_tool": assessment.producer_tool,
        "producer_call_id": assessment.producer_call_id,
        "worker_run_id": assessment.worker_run_id,
        "finding_index": assessment.finding_index,
        "claim_digest": assessment.claim_digest,
        "proposed_verdict": assessment.proposed_verdict,
        "derived_scope": _plain(assessment.derived_scope),
        "decisive_evidence_refs": [_plain(ref) for ref in assessment.decisive_evidence_refs],
        "observation_form": assessment.observation_form,
    }


def public_policy(policy: AssurancePolicy) -> dict[str, Any]:
    return {
        "policy_version": policy.policy_version,
        "reserved_families": list(policy.reserved_families),
        "contract_mode": policy.contract_mode,
        "judge_mode": policy.judge_mode,
    }


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    return value


# --------------------------------------------------------------------------- claim digest


def claim_digest(finding: Finding) -> str:
    """SHA-256 over the canonical claim: check, target, verdict, reason code, ordered evidence."""
    canonical = [
        finding.check,
        finding.target,
        finding.verdict.value if isinstance(finding.verdict, Verdict) else str(finding.verdict),
        finding.reason_code,
        [[ref.call_id, ref.field, ref.quote] for ref in finding.evidence],
    ]
    encoded = json.dumps(canonical, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- evidence


class _Missing(LookupError):
    pass


def _resolve_pointer(document: Any, pointer: str) -> Any:
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise _Missing(pointer)
    node = document
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, Mapping) and token in node:
            node = node[token]
        elif isinstance(node, list) and token.isdigit() and int(token) < len(node):
            node = node[int(token)]
        else:
            raise _Missing(pointer)
    return node


def _quote_found(quote: str, value: Any) -> bool:
    if isinstance(value, str):
        if quote in value:
            return True
        try:
            pending = [json.loads(value)]
        except ValueError:
            return False
        while pending:
            node = pending.pop()
            if isinstance(node, str) and quote in node:
                return True
            if isinstance(node, dict):
                pending.extend(node.keys())
                pending.extend(node.values())
            elif isinstance(node, list):
                pending.extend(node)
        return False
    return quote.strip() == json.dumps(value, ensure_ascii=False)


def owned_http_anchor(record: Any, *, call_id: str, worker_run_id: str) -> bool:
    """A live capture of this worker with a real target response (a 401/403 counts).

    Missing, cross-worker reference, blocked, transport-error, timed-out, synthetic and
    response-less records never count."""
    if not isinstance(record, Mapping) or _REFERENCE_KEY in record or record.get("synthetic"):
        return False
    response, execution = record.get("response"), record.get("execution")
    status = response.get("status") if isinstance(response, Mapping) else None
    return (
        record.get("transaction_id") == call_id
        and record.get("run_id", worker_run_id) == worker_run_id
        and isinstance(response, Mapping)
        and bool(response)
        and type(status) is int
        and isinstance(execution, Mapping)
        and execution.get("error") is None
        and execution.get("timeout") is False
    )


def _origin(url: Any) -> str | None:
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        port = parts.port if parts is not None else None
    except ValueError:
        return None
    if parts is None or parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        return None
    scheme = parts.scheme.lower()
    default = 443 if scheme == "https" else 80
    host = parts.hostname.lower()
    return f"{scheme}://{host}" + (f":{port}" if port not in (None, default) else "")


def _anchor_scope(record: Mapping[str, Any]) -> dict[str, str]:
    request = record.get("request")
    request = request if isinstance(request, Mapping) else {}
    url = request.get("url")
    try:
        path = urlsplit(url).path if isinstance(url, str) else ""
    except ValueError:
        path = ""
    context_ref = request.get("context_ref")
    return {
        "method": str(request.get("method") or ""),
        "origin": _origin(url) or "",
        "path": path or "/",
        "context_ref": context_ref if isinstance(context_ref, str) else "",
    }


def _observation_form(ref: Any, record: Mapping[str, Any]) -> tuple[str, bool]:
    """(form, complete) for one cited field of an anchor record."""
    field, quote = ref.field, ref.quote
    response = record.get("response")
    body = response.get("body") if isinstance(response, Mapping) else None
    body_complete = not (isinstance(body, Mapping) and body.get("truncated") is True)
    if quote:
        pointer = field or "/response/body/text"
        try:
            value = _resolve_pointer(record, pointer)
        except _Missing:
            return "", False
        if not _quote_found(quote, value):
            return "", False
        if pointer.startswith("/response/body"):
            return QUOTED_BODY, body_complete
        if pointer.startswith("/response/headers"):
            return HEADER_OBSERVATION, True
        if pointer == "/response/status":
            return STATUS_OBSERVATION, True
        if pointer.startswith("/response/"):
            return QUOTED_VALUE, True
        return FIELD_REFERENCE, True  # a quote of the request is not an observation
    if field == "/response/status":
        return STATUS_OBSERVATION, True
    if field in _CONTAINER_FIELDS:
        complete = body_complete if field != "/response/headers" else True
        return ABSENCE_CONTAINER, complete
    if field:
        try:
            _resolve_pointer(record, field)
        except _Missing:
            return "", False
        return FIELD_REFERENCE, body_complete
    return "", True


def _best_form(forms: list[tuple[str, bool]]) -> tuple[str, bool]:
    for wanted in _FORM_RANK:
        for form, complete in forms:
            if form == wanted:
                return form, complete
    return LINKED_RESPONSE, True


# --------------------------------------------------------------------------- admission


def producer_kind_for(tool_name: str) -> str:
    if tool_name in VERIFIER_TOOLS:
        return "verifier"
    if tool_name == "report_finding":
        return "model"
    return "model_directed_rule"


def assess_finding(
    finding: Finding,
    *,
    policy: AssurancePolicy,
    producer_tool: str,
    producer_call_id: str,
    worker_run_id: str,
    finding_index: int,
    host_check: str = "",
    verifier_attested: bool = False,
    successful_calls: Mapping[str, str] | None = None,
    evidence_lookup: Callable[[str], Mapping[str, Any] | None] | None = None,
) -> FindingAssessment:
    """Default-deny admission of one tool-returned finding, in the Round 2 priority order.

    `finding` is the producer's own claim (before any host rewrite). `verifier_attested` is the
    loop's attestation of this exact outcome by trusted dispatch; `successful_calls` maps this
    worker's successful, non-truncated, non-synthetic call IDs to tool names; `evidence_lookup`
    returns this worker's stored transaction for a call ID. Model-supplied provenance is never
    read: the tier depends only on these host inputs.
    """
    kind = producer_kind_for(producer_tool)
    verdict = (
        finding.verdict.value if isinstance(finding.verdict, Verdict) else str(finding.verdict)
    )
    base = {
        "producer_kind": kind,
        "producer_tool": producer_tool,
        "producer_call_id": producer_call_id,
        "worker_run_id": worker_run_id,
        "finding_index": finding_index,
        "claim_digest": claim_digest(finding),
    }
    successful = successful_calls or {}
    verifier_refs = tuple(
        {"call_id": ref.call_id, "role": "verifier_evidence"}
        for ref in finding.evidence
    )

    def review(code: str, **extra: Any) -> FindingAssessment:
        return FindingAssessment(
            assurance_tier="unassessed",
            reason_code=code,
            proposed_verdict=verdict if verdict != "REVIEW" else None,
            **base,
            **extra,
        )

    # 1. Every REVIEW is unassessed; keep the producer's reason and any attestation.
    if verdict == "REVIEW":
        attested = kind == "verifier" and verifier_attested
        return review(
            finding.reason_code or PRODUCER_REVIEW,
            observation_form=VERIFIER_ATTESTATION if attested else "",
            decisive_evidence_refs=verifier_refs if attested else (),
        )
    if verdict not in ("PASS", "FAIL"):
        return review(EVIDENCE_NOT_LINKED)  # 7. default deny

    # 2. A registered verifier is specialist only when this exact outcome was attested.
    if kind == "verifier":
        if not verifier_attested:
            return review(VERIFIER_OUTCOME_UNATTESTED)
        return FindingAssessment(
            assurance_tier="specialist_verifier",
            reason_code=VERIFIER_ATTESTED,
            observation_form=VERIFIER_ATTESTATION,
            decisive_evidence_refs=verifier_refs,
            derived_scope=_scope_from(finding, successful, evidence_lookup, worker_run_id),
            **base,
        )

    # 3. A family reserved for a verifier in this run, or one the host cannot resolve.
    family, ambiguous = resolve_family(finding.check, host_check)
    if ambiguous:
        return review(FAMILY_AMBIGUOUS)
    if family is not None and family in policy.reserved_families:
        return review(VERIFIER_REQUIRED)

    # 4. Contract runs (Phase 1): worker-authored PASS/FAIL is not admitted.
    if policy.contract_mode and not worker_verdict_admitted(producer_tool):
        return review(PRODUCER_NOT_ADMITTED)

    # 5. An unreserved specialist family admits a model FAIL only.
    if family is not None and verdict == "PASS":
        return review(PASS_NOT_ADMISSIBLE_FOR_FAMILY)

    # 6. Evidence gate.
    if finding.missing_evidence:
        return review(MISSING_EVIDENCE_DECLARED)
    anchors: list[tuple[Any, Mapping[str, Any]]] = []
    for ref in finding.evidence:
        if successful.get(ref.call_id) not in HTTP_ANCHOR_TOOLS or evidence_lookup is None:
            continue
        record = evidence_lookup(ref.call_id)
        if record is not None and owned_http_anchor(
            record, call_id=ref.call_id, worker_run_id=worker_run_id
        ):
            anchors.append((ref, record))
    if not anchors:
        return review(EVIDENCE_NOT_LINKED)
    scopes = [_anchor_scope(record) for _, record in anchors]
    claimed_origin = _origin(finding.target)
    if claimed_origin is not None and any(s["origin"] != claimed_origin for s in scopes):
        return review(SUBJECT_MISMATCH)
    forms = [_observation_form(ref, record) for ref, record in anchors]
    form, complete = _best_form(forms)
    if verdict == "PASS":
        affirmative = [
            (f, c) for f, c in forms if f in _AFFIRMATIVE_FORMS and c
        ]
        if not affirmative:
            code = (
                ABSENCE_PASS_NOT_ADMISSIBLE
                if any(f == ABSENCE_CONTAINER for f, _ in forms)
                else EVIDENCE_NOT_LINKED
            )
            return review(code)
        form, complete = _best_form(affirmative)
    elif form in (ABSENCE_CONTAINER, FIELD_REFERENCE) and not complete:
        return review(EVIDENCE_NOT_LINKED)  # a truncated decisive container proves nothing
    claim_scope = "observation"
    if family == "bola" and verdict == "FAIL":
        contexts = {s["context_ref"] for s in scopes if s["context_ref"]}
        claim_scope = (
            "cross_principal_comparison" if len(contexts) >= 2 else "scoped_disclosure"
        )
    unique_scopes = [dict(item) for item in dict.fromkeys(
        tuple(sorted(scope.items())) for scope in scopes
    )]
    return FindingAssessment(
        assurance_tier="llm_assessed",
        reason_code=EVIDENCE_ADMITTED,
        derived_scope={"anchors": unique_scopes, "claim_scope": claim_scope},
        decisive_evidence_refs=tuple(
            {"call_id": ref.call_id, "field": ref.field, "observation_form": f or LINKED_RESPONSE}
            for (ref, _), (f, _c) in zip(anchors, forms, strict=True)
        ),
        observation_form=form,
        **base,
    )


def _scope_from(
    finding: Finding,
    successful: Mapping[str, str],
    lookup: Callable[[str], Mapping[str, Any] | None] | None,
    worker_run_id: str,
) -> dict[str, Any]:
    if lookup is None:
        return {}
    scopes = []
    for ref in finding.evidence:
        if successful.get(ref.call_id) not in HTTP_ANCHOR_TOOLS:
            continue
        record = lookup(ref.call_id)
        if record is not None and owned_http_anchor(
            record, call_id=ref.call_id, worker_run_id=worker_run_id
        ):
            scopes.append(tuple(sorted(_anchor_scope(record).items())))
    if not scopes:
        return {}
    return {"anchors": [dict(item) for item in dict.fromkeys(scopes)], "claim_scope": "verifier"}


# --------------------------------------------------------------------------- publication


def effective_finding(finding: Finding, assessment: FindingAssessment | None) -> Finding:
    """The finding as published under its assessment; None leaves a legacy finding unchanged.

    A rewrite to REVIEW keeps the proposed verdict in `limitations` (and in the assessment).
    An admitted model row gains the fixed limitations of its observation form and scope."""
    if assessment is None:
        return finding
    tier = assessment.assurance_tier
    if tier == "unassessed":
        if finding.verdict is Verdict.REVIEW:
            return finding
        effective = replace(
            finding,
            verdict=Verdict.REVIEW,
            reason_code=assessment.reason_code,
            limitations=(
                *finding.limitations,
                f"Proposed {finding.verdict.value} (reason code "
                f"{finding.reason_code or 'none'}) from {assessment.producer_tool} was not "
                f"admitted by the host: {assessment.reason_code}.",
            ),
        )
    elif tier == "llm_assessed":
        extra: list[str] = []
        if finding.verdict is Verdict.PASS:
            extra.append(LIMITATION_CITED_SAMPLES)
        if assessment.observation_form == ABSENCE_CONTAINER:
            extra.append(LIMITATION_ABSENCE)
        claim_scope = assessment.derived_scope.get("claim_scope")
        if claim_scope == "cross_principal_comparison":
            extra.append(LIMITATION_PRINCIPAL)
        elif claim_scope == "scoped_disclosure":
            extra.append(LIMITATION_SCOPED_DISCLOSURE)
        effective = replace(
            finding,
            limitations=(*finding.limitations, *(x for x in extra if x not in finding.limitations)),
        )
    else:
        effective = finding
    if not is_valid_pair(effective.verdict, tier):
        raise ValueError(f"invalid verdict/tier pair: {effective.verdict.value}/{tier}")
    return effective
