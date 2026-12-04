"""Host-issued assurance tiers for findings (verdict tier redesign, Phase 1, `assurance-1`).

The verdict stays PASS/FAIL/REVIEW. Beside it the host records which kind of producer the
verdict rests on, in a separate :class:`FindingAssessment`:

- `specialist_verifier`: a code-owned verifier whose outcome the loop attested.
- `host_contract`: a host contract item (never a finding row).
- `llm_assessed`: a model or model-directed rule whose claim passed the evidence gate.
- `unassessed`: every REVIEW, including a host rewrite of an inadmissible PASS/FAIL.

:func:`assess_finding` is the default-deny admission boundary the agent loop calls for every
tool-returned finding. :func:`finalize_assessment` is the engine boundary: it binds the
candidate to the exact occurrence (worker, ordinal, claim digest), rechecks it against the
accepted artifact and the built snapshots, and can only keep or lower it; a missing, swapped
or rejected candidate is REVIEW. :func:`effective_finding` applies an assessment to the
producer's finding; every public copy (events, state, summaries, artifacts, reports, archive)
carries that finalized finding, and the proposal survives only as `proposed_verdict`.

None of this feeds settlement: the worker's own findings stay the private settlement input,
and the evidence inventory of a tier-aware run is pinned to the accepted collection
(:func:`accepted_evidence_ids`), so decision and receipt bytes do not depend on tiers or on
report-only finding rows. :func:`validate_public_assurance` checks a publication's pairs,
tier summary and binding on publish and on read.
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
    SPECIALIST_FAMILIES,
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
# A cited capture is linked, but the cited field or quote is not a witness the host can read.
WITNESS_NOT_ADMISSIBLE = "WITNESS_NOT_ADMISSIBLE"
# An absence claim that does not cite the complete collection the absence is claimed of.
ABSENCE_COLLECTION_NOT_CITED = "ABSENCE_COLLECTION_NOT_CITED"
SUBJECT_UNRESOLVED = "SUBJECT_UNRESOLVED"
COMPARISON_NOT_SUPPORTED = "COMPARISON_NOT_SUPPORTED"
PRODUCER_OUTPUT_UNSUCCESSFUL = "PRODUCER_OUTPUT_UNSUCCESSFUL"
# Engine finalization: the worker returned no candidate, or one bound to another occurrence.
ASSESSMENT_MISSING = "ASSESSMENT_MISSING"
ASSESSMENT_BINDING_MISMATCH = "ASSESSMENT_BINDING_MISMATCH"
# PRODUCER_NOT_ADMITTED (contract Phase 1 policy) is re-exported from `contracts`.

# Tiers a finding row may carry. host_contract belongs to contract catalog rows only.
FINDING_TIERS: tuple[str, ...] = ("specialist_verifier", "llm_assessed", "unassessed")
# Value of host_family when the host-assigned work names several families.
AMBIGUOUS_FAMILY = "ambiguous"

# Allowed (verdict, tier) pairs of a newly issued assessment. Every REVIEW is unassessed.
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
_AFFIRMATIVE_FORMS = (QUOTED_BODY, HEADER_OBSERVATION, STATUS_OBSERVATION)
_FORM_RANK = (*_AFFIRMATIVE_FORMS, ABSENCE_CONTAINER)
_CONTAINER_FIELDS = frozenset({
    "/response", "/response/headers", "/response/body", "/response/body/text",
})
_HEADER_FIELD = re.compile(r"/response/headers/\d+/(?:name|value)")
# Redaction markers: a masked value is never a witness (redaction.MASK and report markers).
_REDACTION_MARKERS = ("[masked]", "[redacted]", "[path]")
_ABSENCE_WORDS = frozenset({
    "missing", "absent", "absence", "lack", "lacks", "lacking", "without", "unset",
})
_HEADER_WORDS = frozenset({"header", "headers"})
# Roles of a cited reference on an admitted model row.
ROLE_WITNESS = "witness"
ROLE_REQUEST_CONTEXT = "request_context"
ROLE_SUPPLEMENTAL = "supplemental"
_REFERENCE_KEY = "reference"  # code-written provenance of a cross-worker read-only reference

# Fixed limitations an admitted model row always carries.
LIMITATION_CITED_SAMPLES = (
    "LLM 평가 PASS: 인용된 표본 응답에서 관측한 내용에 한정됩니다 (cited samples only)."
)
LIMITATION_ABSENCE = "부재 주장 · 호스트 미검증 (absence claim on a complete container)."
LIMITATION_PRINCIPAL = (
    "BOLA 비교: 서로 다른 인증 문맥의 응답을 비교했지만 요청 주체는 증명되지 않았습니다."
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


def host_family_for_intent(
    *, profile_id: str = "", candidate_id: str = "", bola_candidate_id: str = "",
    xss_chain: str = "",
) -> str:
    """Specialist family of host-assigned work: "", one family, or AMBIGUOUS_FAMILY.

    Read from what the host dispatched (the specialist profile, a selected XSS or BOLA
    candidate, a declared XSS chain), never from a name the worker wrote."""
    families = {
        family for family, (gate_profile, _tools) in VERIFIER_GATES.items()
        if profile_id == gate_profile
    }
    if candidate_id or xss_chain:
        families.add("xss")
    if bola_candidate_id:
        families.add("bola")
    if len(families) > 1:
        return AMBIGUOUS_FAMILY
    return next(iter(families), "")


def resolve_family(
    check: str, host_check: str = "", host_family: str = ""
) -> tuple[str | None, bool]:
    """(family, ambiguous). Host-assigned work decides first, then the claimed name.

    Ambiguous when the host value is not a known family, when a name matches several
    families, or when host and claimed families disagree."""
    if host_family not in ("", *SPECIALIST_FAMILIES):
        return None, True
    host = families_of(host_check) | ({host_family} if host_family else frozenset())
    claimed = families_of(check)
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
    """SHA-256 over the canonical claim.

    Check, target, verdict, reason code, ordered evidence and the confirmed-impact assertion.
    Binding the impact text means an attested outcome cannot be republished with other
    impact prose."""
    canonical = [
        finding.check,
        finding.target,
        finding.verdict.value if isinstance(finding.verdict, Verdict) else str(finding.verdict),
        finding.reason_code,
        [[ref.call_id, ref.field, ref.quote] for ref in finding.evidence],
        finding.confirmed_impact,
    ]
    encoded = json.dumps(canonical, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def rebind_assessments(
    original: tuple[Finding, ...] | list[Finding],
    stored: tuple[Finding, ...] | list[Finding],
    assessments: tuple[FindingAssessment, ...],
) -> tuple[FindingAssessment, ...]:
    """Carry each assessment's digest across a host rewrite of its finding (secret masking).

    Only an assessment that was bound to the original occurrence is rebound; anything else is
    returned unchanged and fails the engine's binding check."""
    if not (len(original) == len(stored) == len(assessments)):
        return assessments
    return tuple(
        replace(assessment, claim_digest=claim_digest(after))
        if assessment.claim_digest == claim_digest(before)
        else assessment
        for before, after, assessment in zip(original, stored, assessments, strict=True)
    )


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
        elif isinstance(node, (list, tuple)) and token.isdigit() and int(token) < len(node):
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


def _redacted(text: Any) -> bool:
    return isinstance(text, str) and any(m in text.casefold() for m in _REDACTION_MARKERS)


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


def owned_http_anchor(record: Any, *, call_id: str, worker_run_id: str) -> bool:
    """A direct live capture of this worker with a real target response (a 401/403 counts).

    The record must name its owner and transaction explicitly; an absent owner never defaults
    to the expected worker. Missing, cross-worker reference, blocked, transport-error,
    timed-out, synthetic and response-less records never count, nor a status outside
    100..599 or a request whose origin cannot be resolved."""
    if not isinstance(record, Mapping) or _REFERENCE_KEY in record or record.get("synthetic"):
        return False
    response, execution = record.get("response"), record.get("execution")
    request = record.get("request")
    status = response.get("status") if isinstance(response, Mapping) else None
    owner = record.get("run_id")
    return (
        isinstance(call_id, str)
        and bool(call_id)
        and isinstance(worker_run_id, str)
        and bool(worker_run_id)
        and record.get("transaction_id") == call_id
        and isinstance(owner, str)
        and owner == worker_run_id
        and isinstance(response, Mapping)
        and type(status) is int
        and 100 <= status <= 599
        and isinstance(execution, Mapping)
        and execution.get("error") is None
        and execution.get("timeout") is False
        and isinstance(request, Mapping)
        and _origin(request.get("url")) is not None
    )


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


def _body_complete(response: Mapping[str, Any]) -> bool:
    body = response.get("body")
    return (
        isinstance(body, Mapping)
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and isinstance(body.get("text"), str)
    )


def _witness(ref: Any, record: Mapping[str, Any]) -> tuple[str, str]:
    """(observation form, role) of one cited field of an anchor; ("", "") when inadmissible.

    A witness is a value the host itself reads from the stored response: a quote found in the
    complete captured body text or in a header name/value, the status, or a complete container
    cited for an absence claim. Capture metadata, masked values, truncated bodies, an unresolved
    field and a bare transaction ID are never a witness. A matching quote of the request is
    kept as request context, not as an observation of the response."""
    field, quote = ref.field, ref.quote
    response = record["response"]
    if quote:
        pointer = field or "/response/body/text"
        try:
            value = _resolve_pointer(record, pointer)
        except _Missing:
            return "", ""
        if _redacted(quote) or (not isinstance(value, str) and pointer != "/response/status"):
            return "", ""
        if not _quote_found(quote, value):
            return "", ""
        if pointer == "/response/status":
            return STATUS_OBSERVATION, ROLE_WITNESS
        if pointer == "/response/body/text":
            return (QUOTED_BODY, ROLE_WITNESS) if _body_complete(response) else ("", "")
        if _HEADER_FIELD.fullmatch(pointer):
            return ("", "") if _redacted(value) else (HEADER_OBSERVATION, ROLE_WITNESS)
        if pointer.startswith("/request/"):
            return FIELD_REFERENCE, ROLE_REQUEST_CONTEXT
        return "", ""
    if field == "/response/status":
        return STATUS_OBSERVATION, ROLE_WITNESS
    if field in _CONTAINER_FIELDS:
        headers_exist = isinstance(response.get("headers"), (list, tuple))
        complete = {
            "/response/headers": headers_exist,
            "/response": headers_exist and _body_complete(response),
        }.get(field, _body_complete(response))
        return (ABSENCE_CONTAINER, ROLE_WITNESS) if complete else ("", "")
    return "", ""


def _best_form(forms: list[str]) -> str:
    return next((wanted for wanted in _FORM_RANK if wanted in forms), "")


def _absence_collection(finding: Finding) -> frozenset[str] | None:
    """Containers that can witness this claim when it is an absence claim, else None.

    Read from the check name and reason code. An absence of headers needs the headers
    collection; any other absence needs some complete container."""
    words = set(_words(finding.check)) | set(_words(finding.reason_code))
    if not words & _ABSENCE_WORDS:
        return None
    if words & _HEADER_WORDS:
        return frozenset({"/response/headers", "/response"})
    return _CONTAINER_FIELDS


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
    host_family: str = "",
    verifier_attested: bool = False,
    producer_succeeded: bool = True,
    successful_calls: Mapping[str, str] | None = None,
    evidence_lookup: Callable[[str], Mapping[str, Any] | None] | None = None,
) -> FindingAssessment:
    """Default-deny admission of one tool-returned finding, in the Round 2 priority order.

    The claim is the producer's own finding (before any host rewrite). The attestation flag is
    the loop's attestation of this exact outcome by trusted dispatch; the producer flag is
    false when the producing tool output was an error, blocked, timed out or synthetic. The
    successful calls map this worker's successful, non-truncated, non-synthetic call IDs to
    tool names; the lookup returns this worker's stored transaction for a call ID. The host
    family is the family of the host-assigned work (see host_family_for_intent).
    Model-supplied provenance is never read: the tier depends only on these host inputs.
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
        attested = kind == "verifier" and verifier_attested and producer_succeeded
        return review(
            finding.reason_code or PRODUCER_REVIEW,
            observation_form=VERIFIER_ATTESTATION if attested else "",
            decisive_evidence_refs=verifier_refs if attested else (),
        )
    if verdict not in ("PASS", "FAIL"):
        return review(EVIDENCE_NOT_LINKED)  # 7. default deny
    # A PASS/FAIL carried on an unsuccessful or synthetic tool output is never admitted.
    if not producer_succeeded:
        return review(PRODUCER_OUTPUT_UNSUCCESSFUL)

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
    family, ambiguous = resolve_family(finding.check, host_check, host_family)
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

    # 6. Evidence gate. Every cited reference is accounted for; none is silently dropped.
    if finding.missing_evidence:
        return review(MISSING_EVIDENCE_DECLARED)
    cited: list[dict[str, str]] = []
    witnesses: list[tuple[str, str, dict[str, str]]] = []  # (form, field, anchor scope)
    for ref in finding.evidence:
        tool = successful.get(ref.call_id)
        if tool is None:
            return review(EVIDENCE_NOT_LINKED)
        if tool not in HTTP_ANCHOR_TOOLS:
            # Another successful call of this worker may be named as context only. The host
            # cannot read a field or quote of it, so such a claim is not admitted.
            if ref.field or ref.quote:
                return review(EVIDENCE_NOT_LINKED)
            cited.append({"call_id": ref.call_id, "field": "", "observation_form": "",
                          "role": ROLE_SUPPLEMENTAL})
            continue
        record = evidence_lookup(ref.call_id) if evidence_lookup is not None else None
        if record is None or not owned_http_anchor(
            record, call_id=ref.call_id, worker_run_id=worker_run_id
        ):
            return review(EVIDENCE_NOT_LINKED)
        form, role = _witness(ref, record)
        if not form:
            return review(WITNESS_NOT_ADMISSIBLE)
        cited.append({"call_id": ref.call_id, "field": ref.field, "observation_form": form,
                      "role": role})
        if role == ROLE_WITNESS:
            witnesses.append((form, ref.field, _anchor_scope(record)))
    if not witnesses:
        return review(EVIDENCE_NOT_LINKED)
    scopes = [scope for _form, _field, scope in witnesses]
    claimed_origin = _origin(finding.target)
    if claimed_origin is None:
        return review(SUBJECT_UNRESOLVED)
    if any(scope["origin"] != claimed_origin for scope in scopes):
        return review(SUBJECT_MISMATCH)
    forms = [form for form, _field, _scope in witnesses]
    affirmative = [form for form in forms if form in _AFFIRMATIVE_FORMS]
    if verdict == "PASS":
        if not affirmative:
            return review(ABSENCE_PASS_NOT_ADMISSIBLE)
        form = _best_form(affirmative)
    else:
        form = _best_form(forms)
        collection = _absence_collection(finding)
        if collection is not None:
            # An absence claim is witnessed only by the complete collection it is about; a
            # quote elsewhere in the response shows what is present, not what is missing.
            if not any(f == ABSENCE_CONTAINER and field in collection
                       for f, field, _scope in witnesses):
                return review(ABSENCE_COLLECTION_NOT_CITED)
            form = ABSENCE_CONTAINER
    claim_scope = "observation"
    if family == "bola":
        # A cross-principal claim needs the same resource observed under distinct host-recorded
        # context handles. Anything less is not published under this claim at all.
        resources = {(s["method"], s["origin"], s["path"]) for s in scopes}
        contexts = {s["context_ref"] for s in scopes}
        if len(resources) != 1 or "" in contexts or len(contexts) < 2:
            return review(COMPARISON_NOT_SUPPORTED)
        claim_scope = "cross_principal_comparison"
    unique_scopes = [dict(item) for item in dict.fromkeys(
        tuple(sorted(scope.items())) for scope in scopes
    )]
    return FindingAssessment(
        assurance_tier="llm_assessed",
        reason_code=EVIDENCE_ADMITTED,
        derived_scope={"anchors": unique_scopes, "claim_scope": claim_scope},
        decisive_evidence_refs=tuple(cited),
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


def accepted_evidence_ids(artifacts: Mapping[str, Any]) -> list[str]:
    """Host-pinned evidence membership of a tier-aware run: its accepted collection.

    One ID per direct live capture with a real response that an accepted worker artifact
    holds under its own worker. It does not depend on which findings cite a capture, so
    report-only finding rows cannot change a settlement receipt built from it."""
    return sorted({
        f"collected-{artifact.worker_run_id}-{call_id}"
        for artifact in artifacts.values()
        for call_id, record in artifact.masked_transactions.items()
        if owned_http_anchor(record, call_id=call_id, worker_run_id=artifact.worker_run_id)
    })


# --------------------------------------------------------------------------- finalization


def finalize_assessment(
    proposed: Finding,
    candidate: Any,
    *,
    policy: AssurancePolicy,
    worker_run_id: str,
    finding_index: int,
    host_family: str = "",
    records: Mapping[str, Mapping[str, Any]] | None = None,
    call_tools: Mapping[str, str] | None = None,
    successful_calls: Mapping[str, str] | None = None,
    specialist_proof: bool = False,
) -> FindingAssessment:
    """Engine-side finalization of one finding occurrence. It can only keep or lower a row.

    The candidate is whatever assessment the worker returned for this ordinal; it is trusted
    for nothing. The occurrence (worker, ordinal, claim digest) is bound from host values. A
    specialist candidate keeps its tier only when the caller's per-finding proof predicate
    accepted it. A model candidate is assessed again from the stored transactions of the built
    snapshots. A missing, swapped, contract-tier or rejected candidate becomes REVIEW; the
    proposal is never published as it stands.

    The records are the transactions of this finding's built snapshots, by call ID. The call
    tools map every successful call of the worker to its tool name when the host summary
    recorded activities (None when it recorded none); the successful calls are the subset
    that may be cited as evidence."""
    verdict = (
        proposed.verdict.value if isinstance(proposed.verdict, Verdict) else str(proposed.verdict)
    )
    digest = claim_digest(proposed)
    bound = (
        isinstance(candidate, FindingAssessment)
        and candidate.worker_run_id == worker_run_id
        and candidate.finding_index == finding_index
        and candidate.claim_digest == digest
        and (
            call_tools is None
            or call_tools.get(candidate.producer_call_id) == candidate.producer_tool
        )
    )

    def review(code: str) -> FindingAssessment:
        # Producer fields are host-confirmed only for a bound candidate.
        tool = candidate.producer_tool if bound else ""
        return FindingAssessment(
            assurance_tier="unassessed",
            reason_code=code,
            producer_kind=producer_kind_for(tool) if tool else "model",
            producer_tool=tool,
            producer_call_id=candidate.producer_call_id if bound else "",
            worker_run_id=worker_run_id,
            finding_index=finding_index,
            claim_digest=digest,
            proposed_verdict=verdict if verdict in ("PASS", "FAIL") else None,
        )

    if not isinstance(candidate, FindingAssessment):
        return review(ASSESSMENT_MISSING)
    if not bound:
        return review(ASSESSMENT_BINDING_MISMATCH)
    kind = producer_kind_for(candidate.producer_tool)
    if candidate.producer_kind != kind or candidate.assurance_tier not in FINDING_TIERS:
        return review(ASSESSMENT_BINDING_MISMATCH)
    if candidate.assurance_tier == "unassessed":
        if verdict == "REVIEW" and candidate.proposed_verdict is None:
            return candidate
        if verdict in ("PASS", "FAIL") and candidate.proposed_verdict == verdict:
            return candidate
        # A REVIEW that was already rewritten before storage (contract admission) keeps the
        # loop's record of what was proposed.
        if verdict == "REVIEW" and candidate.proposed_verdict in ("PASS", "FAIL"):
            return candidate
        return review(ASSESSMENT_BINDING_MISMATCH)
    if verdict not in ("PASS", "FAIL"):
        return review(proposed.reason_code or PRODUCER_REVIEW)
    if candidate.assurance_tier == "specialist_verifier":
        if kind != "verifier" or not specialist_proof:
            return review(VERIFIER_OUTCOME_UNATTESTED)
        stored = records or {}
        calls = successful_calls if successful_calls is not None else {
            call_id: "http_request" for call_id in stored
        }
        return replace(
            candidate,
            proposed_verdict=None,
            derived_scope=_scope_from(proposed, calls, stored.get, worker_run_id),
        )
    # llm_assessed: assess again, from host inputs and the built snapshots only.
    stored = records or {}
    calls = successful_calls if successful_calls is not None else {
        call_id: "http_request" for call_id in stored
    }
    again = assess_finding(
        proposed,
        policy=policy,
        producer_tool=candidate.producer_tool,
        producer_call_id=candidate.producer_call_id,
        worker_run_id=worker_run_id,
        finding_index=finding_index,
        host_family=host_family,
        successful_calls=calls,
        evidence_lookup=stored.get,
    )
    return again if again.assurance_tier in ("llm_assessed", "unassessed") else review(
        VERIFIER_OUTCOME_UNATTESTED
    )


# --------------------------------------------------------------------------- publication


def effective_finding(finding: Finding, assessment: FindingAssessment | None) -> Finding:
    """The finding as published under its assessment; None leaves a legacy finding unchanged.

    A rewrite to REVIEW keeps the proposed verdict in limitations (and in the assessment).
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
                f"{finding.reason_code or 'none'}) from "
                f"{assessment.producer_tool or 'an unbound producer'} was not "
                f"admitted by the host: {assessment.reason_code}.",
            ),
        )
    elif tier == "llm_assessed":
        extra: list[str] = []
        if finding.verdict is Verdict.PASS:
            extra.append(LIMITATION_CITED_SAMPLES)
        if assessment.observation_form == ABSENCE_CONTAINER:
            extra.append(LIMITATION_ABSENCE)
        if assessment.derived_scope.get("claim_scope") == "cross_principal_comparison":
            extra.append(LIMITATION_PRINCIPAL)
        effective = replace(
            finding,
            limitations=(*finding.limitations, *(x for x in extra if x not in finding.limitations)),
        )
    else:
        effective = finding
    if tier not in FINDING_TIERS or not is_valid_pair(effective.verdict, tier):
        raise ValueError(f"invalid verdict/tier pair: {effective.verdict.value}/{tier}")
    return effective


def impact_is_bound(finding: Finding, assessment: FindingAssessment | None) -> bool:
    """Whether the published confirmed-impact text is the one a specialist verifier attested.

    True only for a specialist FAIL whose claim digest (which covers the impact assertion)
    still matches the published finding."""
    return (
        assessment is not None
        and assessment.assurance_tier == "specialist_verifier"
        and finding.verdict is Verdict.FAIL
        and bool(finding.confirmed_impact)
        and assessment.claim_digest == claim_digest(finding)
    )


# --------------------------------------------------------------------------- public views
# Explicit public field lists. A field added to one of these types later stays private until
# it is listed here.

PUBLIC_EVIDENCE_FIELDS: tuple[str, ...] = ("call_id", "note", "field", "quote")
PUBLIC_FINDING_FIELDS: tuple[str, ...] = (
    "check", "verdict", "title", "target", "rationale", "evidence", "remediation",
    "reason_code", "missing_evidence", "limitations", "next_checks", "collection",
    "confirmed_impact", "potential_impact",
)
PUBLIC_ASSESSMENT_FIELDS: tuple[str, ...] = (
    "assurance_tier", "reason_code", "producer_kind", "producer_tool", "producer_call_id",
    "worker_run_id", "finding_index", "claim_digest", "proposed_verdict", "derived_scope",
    "decisive_evidence_refs", "observation_form",
)
PUBLIC_VULNERABILITY_FIELDS: tuple[str, ...] = (
    "vulnerability_id", "run_id", "intent_id", "worker_run_id", "finding", "status",
    "revalidation_status", "snapshot_ids", "assessment",
)
PUBLIC_WORKER_RESULT_FIELDS: tuple[str, ...] = (
    "run_id", "task", "stop_reason", "final_text", "findings", "steps", "tool_calls",
    "started_at", "ended_at", "model", "usage", "error", "log_path",
)
# Everything on a worker summary except the verifier-derived proof records
# (sqli_chain_records, sqli_review_records), which stay settlement inputs.
PUBLIC_SUMMARY_FIELDS: tuple[str, ...] = (
    "intent_id", "worker_run_id", "round_index", "intent", "target", "stop_reason",
    "final_text", "steps", "tool_calls", "tool_activities", "findings", "evidence_ids",
    "transaction_ids", "discovered_assets", "error", "progressed", "tool_error_count",
    "discovered_input_candidates", "discovered_bola_candidates", "observed_js_captures",
    "completed_js_inventories", "bola_read_verifications", "bola_post_verifications",
    "bola_candidate_omitted_count", "bola_inventory_secret_blocked",
    "bola_inventory_partial_count", "bola_inventory_pending_fetches",
    "bola_completed_script_urls", "e2e_observations", "bola_inventory_examined_ok_count",
    "observed_html_documents", "observed_html_omitted_count", "inventoried_html_documents",
    "inventoried_html_omitted_count", "login_results", "discoveries",
)
PUBLIC_STATE_FIELDS: tuple[str, ...] = (
    "run_id", "round_index", "steps_used", "tool_calls_used", "planner_steps_used",
    "planner_tool_calls_used", "intents_executed", "no_progress_rounds", "decisions",
    "summaries", "assets", "nodes", "edges", "activity", "findings", "incomplete_work",
    "final_synthesis", "synthesis_status", "assessed_outcome", "input_candidates",
    "candidate_assessments", "bola_candidates", "e2e_observations",
)
PUBLIC_ARTIFACT_FIELDS: tuple[str, ...] = (
    "intent_id", "worker_run_id", "result", "log_path", "transactions_path", "reports",
    "summary", "masked_transactions",
)
PUBLIC_RESULT_FIELDS: tuple[str, ...] = (
    "run_id", "objective", "status", "stop_reason", "state", "vulnerabilities",
    "evidence_snapshots", "worker_artifacts", "skipped_intent_ids", "events_path", "reports",
    "exports", "started_at", "ended_at", "error", "settlement", "rounds_started",
    "rounds_decided", "planner_failure", "contract", "assurance_policy",
)


def _pick(raw: Any, names: tuple[str, ...]) -> dict[str, Any]:
    return {name: raw[name] for name in names if name in raw} if isinstance(raw, Mapping) else {}


def _public_finding_row(raw: Any) -> dict[str, Any]:
    row = _pick(raw, PUBLIC_FINDING_FIELDS)
    if isinstance(row.get("evidence"), (list, tuple)):
        row["evidence"] = [_pick(ref, PUBLIC_EVIDENCE_FIELDS) for ref in row["evidence"]]
    return row


def public_summary_view(raw: Any) -> dict[str, Any]:
    """Public keys of one plain (JSON-shaped) worker summary."""
    row = _pick(raw, PUBLIC_SUMMARY_FIELDS)
    if isinstance(row.get("findings"), (list, tuple)):
        row["findings"] = [_public_finding_row(item) for item in row["findings"]]
    return row


def public_state_view(raw: Any) -> dict[str, Any]:
    """Public keys of a plain exploration state, with allowlisted summaries and findings."""
    state = _pick(raw, PUBLIC_STATE_FIELDS)
    if isinstance(state.get("summaries"), (list, tuple)):
        state["summaries"] = [public_summary_view(item) for item in state["summaries"]]
    if isinstance(state.get("findings"), (list, tuple)):
        state["findings"] = [_public_finding_row(item) for item in state["findings"]]
    return state


def public_vulnerabilities_view(raw: Any) -> list[dict[str, Any]]:
    """Public keys of plain vulnerability records (a missing assessment is omitted)."""
    rows = []
    for item in raw or ():
        row = _pick(item, PUBLIC_VULNERABILITY_FIELDS)
        if "finding" in row:
            row["finding"] = _public_finding_row(row["finding"])
        if row.get("assessment") is None:
            row.pop("assessment", None)  # written before verdict tiers
        else:
            row["assessment"] = _pick(row["assessment"], PUBLIC_ASSESSMENT_FIELDS)
        rows.append(row)
    return rows


def public_artifacts_view(raw: Any) -> dict[str, Any]:
    """Public keys of plain worker artifacts: allowlisted result and summary."""
    artifacts = {}
    for intent_id, item in (raw or {}).items():
        artifact = _pick(item, PUBLIC_ARTIFACT_FIELDS)
        if isinstance(artifact.get("result"), Mapping):
            result = _pick(artifact["result"], PUBLIC_WORKER_RESULT_FIELDS)
            if isinstance(result.get("findings"), (list, tuple)):
                result["findings"] = [_public_finding_row(f) for f in result["findings"]]
            artifact["result"] = result
        if isinstance(artifact.get("summary"), Mapping):
            artifact["summary"] = public_summary_view(artifact["summary"])
        artifacts[intent_id] = artifact
    return artifacts


def public_result_view(raw: Any) -> dict[str, Any]:
    """Public keys of a plain engine result: result, state, summaries and artifacts."""
    payload = _pick(raw, PUBLIC_RESULT_FIELDS)
    if "state" in payload:
        payload["state"] = public_state_view(payload["state"])
    if "vulnerabilities" in payload:
        payload["vulnerabilities"] = public_vulnerabilities_view(payload["vulnerabilities"])
    if "worker_artifacts" in payload:
        payload["worker_artifacts"] = public_artifacts_view(payload["worker_artifacts"])
    if payload.get("assurance_policy") is None:
        payload.pop("assurance_policy", None)  # written before verdict tiers
    return payload


# --------------------------------------------------------------------------- archive binding

BINDING_KEY = "assurance_binding"
FINDING_DETAIL_KEY = "finding_detail"


def tier_matrix(rows: Any) -> dict[str, dict[str, int]]:
    """Writer matrix: the four issued tiers x verdict, from (tier, verdict) pairs."""
    matrix = {tier: {verdict.value: 0 for verdict in Verdict} for tier in ASSURANCE_TIERS}
    for tier, verdict in rows:
        if tier not in FINDING_TIERS or not is_valid_pair(verdict, tier):
            raise ValueError(f"invalid verdict/tier pair: {verdict}/{tier}")
        matrix[tier][verdict] += 1
    return matrix


def _binding_digest(doc: Mapping[str, Any]) -> str:
    """Digest over the run, its frozen policy and every finding row's verdict and assessment.

    It does not cover the embedded settlement: an operator correction republishes the same
    rows under a new decision, and a reader may select the decision from the archive when
    the document omits it."""
    canonical = {
        "run_id": doc.get("run_id"),
        "policy": doc.get("assurance_policy"),
        "finding_detail": doc.get(FINDING_DETAIL_KEY),
        "rows": [
            [
                row.get("vulnerability_id"),
                (row.get("finding") or {}).get("verdict"),
                row.get("assessment"),
            ]
            for row in doc.get("vulnerabilities") or ()
        ],
    }
    encoded = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def bind_public_assurance(doc: dict[str, Any]) -> None:
    """Bind the policy and the public assessments of a tier-aware document together.

    Called on the final (masked) payload of each revision. A document without a policy is left
    unchanged. The digest makes an edit of one row's tier, verdict or assessment, or of the
    policy, detectable wherever the publication is validated; it is not a signature."""
    if doc.get("assurance_policy") is None:
        return
    doc[BINDING_KEY] = {"algorithm": "sha256", "digest": _binding_digest(doc)}
    validate_public_assurance(doc)


def validate_public_assurance(doc: Any, *, check_binding: bool = True) -> None:
    """Reject a publication whose assurance data is impossible or not bound to it.

    A genuinely historical document has no policy, no assessment and no tier summary, and
    passes unchanged. A tier-aware document must carry a valid policy, a valid
    (verdict, tier) pair on every finding row (never host_contract, never a missing
    assessment), a tier summary that equals its rows, and the binding digest over them."""
    if not isinstance(doc, Mapping):
        raise ValueError("invalid publication JSON")
    policy = doc.get("assurance_policy")
    rows = doc.get("vulnerabilities")
    rows = rows if isinstance(rows, (list, tuple)) else ()
    summary = doc.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}
    if policy is None:
        if (
            BINDING_KEY in doc
            or "by_assurance" in summary
            or any(isinstance(row, Mapping) and row.get("assessment") is not None for row in rows)
        ):
            raise ValueError("assurance data without an assurance policy")
        return
    if not isinstance(policy, Mapping) or set(policy) != {
        "policy_version", "reserved_families", "contract_mode", "judge_mode",
    }:
        raise ValueError("invalid assurance policy")
    if type(policy["contract_mode"]) is not bool or not isinstance(
        policy["reserved_families"], (list, tuple)
    ):
        raise ValueError("invalid assurance policy")
    AssurancePolicy(
        policy_version=policy["policy_version"],
        reserved_families=tuple(policy["reserved_families"]),
        contract_mode=policy["contract_mode"],
        judge_mode=policy["judge_mode"],
    )
    detail = doc.get(FINDING_DETAIL_KEY)
    unavailable = isinstance(detail, Mapping) and detail.get("available") is False
    if detail is not None and not unavailable:
        raise ValueError("invalid finding detail marker")
    if unavailable and rows:
        raise ValueError("finding detail marked unavailable but rows are present")
    pairs: list[tuple[str, str]] = []
    for row in rows:
        assessment = row.get("assessment") if isinstance(row, Mapping) else None
        finding = row.get("finding") if isinstance(row, Mapping) else None
        if not isinstance(assessment, Mapping) or not isinstance(finding, Mapping):
            raise ValueError("tier-aware finding row without an assessment")
        tier, verdict = assessment.get("assurance_tier"), finding.get("verdict")
        if tier not in FINDING_TIERS or not is_valid_pair(str(verdict), tier):
            raise ValueError(f"invalid verdict/tier pair: {verdict}/{tier}")
        proposed = assessment.get("proposed_verdict")
        if proposed not in (None, "PASS", "FAIL") or (tier != "unassessed" and proposed):
            raise ValueError("invalid proposed verdict on an assessed row")
        if assessment.get("worker_run_id") != row.get("worker_run_id"):
            raise ValueError("assessment belongs to another worker")
        pairs.append((tier, str(verdict)))
    if not unavailable or "by_assurance" in summary:
        if summary.get("by_assurance") != tier_matrix(pairs):
            raise ValueError("tier summary does not match the finding rows")
        failures = sum(1 for tier, verdict in pairs if (tier, verdict) == ("llm_assessed", "FAIL"))
        specialist = sum(
            1 for tier, verdict in pairs if (tier, verdict) == ("specialist_verifier", "FAIL")
        )
        confirmed = summary.get("verifier_confirmed_findings")
        disputed = summary.get("verifier_disputed_findings")
        if (
            summary.get("llm_assessed_failures") != failures
            or type(confirmed) is not int
            or type(disputed) is not int
            or confirmed < 0
            or disputed < 0
            or confirmed + disputed > specialist
            or summary.get("assurance_policy") != policy
        ):
            raise ValueError("tier summary does not match the finding rows")
        verdicts = summary.get("verdicts")
        if verdicts is not None and verdicts != {
            verdict.value: sum(1 for _tier, v in pairs if v == verdict.value)
            for verdict in Verdict
        }:
            raise ValueError("verdict summary does not match the finding rows")
    if check_binding:
        binding = doc.get(BINDING_KEY)
        if not isinstance(binding, Mapping) or binding != {
            "algorithm": "sha256", "digest": _binding_digest(doc),
        }:
            raise ValueError("assurance binding does not match the publication")
