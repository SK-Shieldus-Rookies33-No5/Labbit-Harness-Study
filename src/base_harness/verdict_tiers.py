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
import ipaddress
import json
import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from base_harness.contracts import PRODUCER_NOT_ADMITTED, worker_verdict_admitted
from base_harness.json_strings import iter_json_strings
from base_harness.types import (
    ASSURANCE_NOT_RECORDED,
    ASSURANCE_POLICY_VERSION,
    ASSURANCE_TIERS,
    POLICY_VERSION_BY_ADMISSION,
    SPECIALIST_FAMILIES,
    STRICT_ASSURANCE_POLICY_VERSION,
    AssurancePolicy,
    Finding,
    FindingAssessment,
    HostVerifierAttestation,
    Verdict,
    published_token_usage,
)
from base_harness.worker_profiles import (
    HOST_VERIFIER_TOOLS,
    PRIVATE_VERIFIER_TOOLS,
    VERIFIER_GATES,
    VerifierRequirements,
)

POLICY_VERSION = ASSURANCE_POLICY_VERSION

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
LLM_VERDICT_NOT_ADMITTED = "LLM_VERDICT_NOT_ADMITTED"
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

# Tools whose finding is a verifier outcome. A name here only selects the verifier path: a
# PASS/FAIL without the loop's attestation of that exact call is VERIFIER_OUTCOME_UNATTESTED.
VERIFIER_TOOLS: frozenset[str] = frozenset(
    tool
    for gates in (VERIFIER_GATES, PRIVATE_VERIFIER_TOOLS)
    for _, tools in gates.values()
    for tool in tools
) | frozenset(HOST_VERIFIER_TOOLS)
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
_HEADER_WORDS = frozenset({"header", "headers", "csp", "hsts", "cors", "xfo"})
# Header names written out, matched in the joined words of the claim text.
_HEADER_NAMES = (
    "contentsecuritypolicy", "stricttransportsecurity", "xframeoptions",
    "xcontenttypeoptions", "referrerpolicy", "permissionspolicy",
)
# Words that negate a header: "No CSP header", "CSP header was not set", "isn't sent".
_NEGATION_WORDS = frozenset({
    "no", "not", "none", "never", "nor", "isn", "wasn", "aren", "weren", "doesn", "didn",
    "don", "hasn", "omitted", "omits", "omit", "removed", "disabled",
})
# A quoted span of a title is a quoted value (a directive such as object-src 'none'), not the
# claim's own wording. An apostrophe inside a word (isn't) does not open a span.
_QUOTED_SPAN = re.compile(r"""(?<!\w)'[^'\n]*'(?!\w)|"[^"\n]*\"""")
# After "not"/"never": the claim is that something is not there.
_NOT_THERE_WORDS = frozenset({
    "set", "present", "sent", "returned", "included", "configured", "enforced", "found",
    "provided", "defined", "specified", "supplied", "applied", "enabled", "implemented",
})
# Key of a derived scope that names the host's own witness of the confirmed-impact text.
IMPACT_WITNESS_KEY = "impact_witness"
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
    llm_admission: str = "admit",
) -> AssurancePolicy:
    """The run's frozen policy: a family is reserved when its verifier gate is on."""
    return AssurancePolicy(
        # An unknown mode keeps the default version and is refused by AssurancePolicy itself.
        policy_version=POLICY_VERSION_BY_ADMISSION.get(llm_admission, POLICY_VERSION),
        reserved_families=tuple(
            family for family in VERIFIER_GATES if getattr(requirements, family)
        ),
        contract_mode=contract_mode,
        judge_mode=judge_mode,
        llm_admission=llm_admission,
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
        "derived_scope": public_scope(assessment.derived_scope),
        "decisive_evidence_refs": public_evidence_refs(assessment.decisive_evidence_refs),
        "observation_form": assessment.observation_form,
    }


def public_policy(policy: AssurancePolicy) -> dict[str, Any]:
    return policy.public_fields()


# Nested public keys of an assessment. Anything else a candidate carried is dropped.
PUBLIC_EVIDENCE_REF_FIELDS: tuple[str, ...] = ("call_id", "field", "observation_form", "role")
PUBLIC_ANCHOR_FIELDS: tuple[str, ...] = ("method", "origin", "path", "context_ref")
PUBLIC_SCOPE_FIELDS: tuple[str, ...] = ("anchors", "claim_scope", IMPACT_WITNESS_KEY)


def _text_fields(raw: Any, names: tuple[str, ...]) -> dict[str, str]:
    if not isinstance(raw, Mapping):
        return {}
    return {name: raw[name] for name in names if isinstance(raw.get(name), str)}


def public_evidence_refs(raw: Any) -> list[dict[str, str]]:
    """Decisive evidence references reduced to their public text keys."""
    items = raw if isinstance(raw, (list, tuple)) else ()
    return [_text_fields(item, PUBLIC_EVIDENCE_REF_FIELDS) for item in items]


def public_scope(raw: Any) -> dict[str, Any]:
    """A derived scope reduced to its public keys (anchors, claim scope, impact witness)."""
    if not isinstance(raw, Mapping):
        return {}
    scope: dict[str, Any] = {}
    if isinstance(raw.get("anchors"), (list, tuple)):
        scope["anchors"] = [_text_fields(item, PUBLIC_ANCHOR_FIELDS) for item in raw["anchors"]]
    for name in ("claim_scope", IMPACT_WITNESS_KEY):
        if isinstance(raw.get(name), str):
            scope[name] = raw[name]
    return scope


# --------------------------------------------------------------------------- claim digest


def claim_digest(finding: Finding) -> str:
    """SHA-256 over the canonical claim.

    Check, target, verdict, reason code, ordered evidence and the confirmed-impact assertion.
    Binding the impact text means an attested outcome cannot be republished with other
    impact prose. It identifies the submitted claim; it is not a witness of that claim."""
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


def rebind_host_attestations(
    original: tuple[Finding, ...] | list[Finding],
    stored: tuple[Finding, ...] | list[Finding],
    proofs: tuple[HostVerifierAttestation, ...],
) -> tuple[HostVerifierAttestation, ...]:
    """Carry each host attestation's claim digest across the host's secret masking.

    Only a proof bound to the original finding of its ordinal is rebound to the stored one;
    anything else is returned unchanged and fails the engine's proof check. The other fields
    are identifiers, digests and enums, which masking does not change; `artifact_sha256` is
    the digest of an already masked artifact and is not computed again."""
    if len(original) != len(stored):
        return proofs
    return tuple(
        replace(proof, claim_digest=claim_digest(stored[proof.finding_index]))
        if (
            isinstance(proof, HostVerifierAttestation)
            and type(proof.finding_index) is int
            and 0 <= proof.finding_index < len(original)
            and proof.claim_digest == claim_digest(original[proof.finding_index])
        )
        else proof
        for proof in proofs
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


_REDACTION_SPAN = re.compile(
    "|".join(re.escape(marker) for marker in _REDACTION_MARKERS), re.IGNORECASE
)
_REDACTION_HOLE = "\ufffc"  # stands for a redacted span; no quote can match across or inside it
_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _redacted(text: Any) -> bool:
    return isinstance(text, str) and any(m in text.casefold() for m in _REDACTION_MARKERS)


def _unredacted(value: str) -> str:
    """The text a quote may be read from: every redaction marker is replaced by a hole, so a
    quote that equals a marker, falls inside one or spans one is not found."""
    return _REDACTION_SPAN.sub(_REDACTION_HOLE, value)


def _quote_found(quote: str, value: Any) -> bool:
    """Whether the quote is readable in the value outside every redaction marker.

    The raw text is searched with its JSON unicode escapes decoded, and a JSON document is
    also searched string by string after parsing, so a marker spelled with escapes
    (\\u005bMASKED\\u005d) hides its content exactly like the literal marker."""
    if isinstance(value, str):
        raw = _UNICODE_ESCAPE.sub(lambda match: chr(int(match.group(1), 16)), value)
        if quote in _unredacted(raw):
            return True
        try:
            document = json.loads(value)
        except ValueError:
            return False
        return any(quote in _unredacted(node) for node in iter_json_strings(document))
    return quote.strip() == json.dumps(value, ensure_ascii=False)


_URL_AUTHORITY = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*")
_HOST_LABELS = re.compile(r"[\w.-]+")


def _malformed_text(text: str) -> bool:
    """Whitespace (Unicode included) or a control, format or unassigned code point."""
    return any(ch.isspace() or unicodedata.category(ch).startswith("C") for ch in text)


def _origin(url: Any) -> str | None:
    """The scheme://host[:port] origin of an absolute HTTP(S) URL, or None if it has none.

    The scheme and authority are checked as written before urlsplit sees them: urlsplit
    silently drops tabs and newlines and strips leading whitespace, and it keeps a space or
    an invisible format character inside the host. Either way a malformed host could resolve
    to the same origin as the claim, so it has none. The path, query and fragment are not
    part of the origin and are not checked here."""
    if not isinstance(url, str):
        return None
    authority = _URL_AUTHORITY.match(url)
    if authority is None or _malformed_text(authority.group()):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    host = parts.hostname
    if parts.scheme.lower() not in {"http", "https"} or not host:
        return None
    # Only a plain IPv6 literal may carry a colon: urlsplit also admits bracketed IPvFuture
    # text ("v1." and then anything) and a zone ID, which names a local interface and may
    # hold any punctuation. Any other host is dot-separated name characters (IDN letters
    # included), never punctuation such as < or ".
    if ":" in host:
        try:
            if ipaddress.IPv6Address(host).scope_id is not None:
                return None
        except ValueError:
            return None
    elif _HOST_LABELS.fullmatch(host) is None:
        return None
    scheme = parts.scheme.lower()
    default = 443 if scheme == "https" else 80
    host = host.lower()
    return f"{scheme}://{host}" + (f":{port}" if port not in (None, default) else "")


def owned_http_anchor(record: Any, *, call_id: str, worker_run_id: str) -> bool:
    """A direct live capture of this worker with a real target response (a 401/403 counts).

    The record must name its owner and transaction explicitly; an absent owner never defaults
    to the expected worker. Missing, cross-worker reference, blocked, transport-error,
    timed-out, synthetic and response-less records never count, nor a status that is not a
    final HTTP status (200..599; an interim 1xx such as 103 is not a response witness), nor
    a request whose origin cannot be resolved."""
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
        and 200 <= status <= 599  # a final response; an interim 1xx is not one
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


def _resource_query(record: Mapping[str, Any]) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Normalized query of the captured request: the object a query parameter selects is part
    of the resource two captures must share to be compared.

    Keys are compared regardless of their order. The values of a repeated key keep the order
    they were sent in: which selector is first or last can decide which object is read."""
    request = record.get("request")
    url = request.get("url") if isinstance(request, Mapping) else None
    try:
        query = urlsplit(url).query if isinstance(url, str) else ""
    except ValueError:
        query = ""
    grouped: dict[str, list[str]] = {}
    for key, value in parse_qsl(query, keep_blank_values=True):
        grouped.setdefault(key, []).append(value)
    return tuple(sorted((key, tuple(values)) for key, values in grouped.items()))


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
    cited for an absence claim. Capture metadata, masked values (a redaction marker, or any
    part of one), truncated bodies, an unresolved field and a bare transaction ID are never a
    witness. A matching quote of the request is
    kept as request context, not as an observation of the response."""
    field, quote = ref.field, ref.quote
    response = record["response"]
    if quote:
        pointer = field or "/response/body/text"
        try:
            value = _resolve_pointer(record, pointer)
        except _Missing:
            return "", ""
        if (
            not quote.strip()
            or _redacted(quote)
            or _REDACTION_HOLE in quote
            or (not isinstance(value, str) and pointer != "/response/status")
        ):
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

    Read from the check name, the reason code and the title, so a claim worded as an absence
    only in its title is held to the same rule. A claim that names a header (the word, or a
    known security header) together with an absence or negation word ("No CSP header", "CSP
    header was not set", "without HSTS") needs the headers collection. Any other absence
    ("missing", "absent", "without", "not set", ...) needs some complete container.

    Only the claim's own wording counts: a value quoted in the title (object-src 'none') or a
    hyphenated directive or header name (no-store, X-Frame-Options) is not a negation, while
    the same word in the claim's prose is ("CSP headers returned: none")."""
    # Check name and reason code are identifiers: every word of them is claim wording.
    wording: list[str] = [*_words(finding.check), *_words(finding.reason_code)]
    naming: list[str] = list(wording)
    # The title is prose. A quoted span and a hyphenated token (object-src, no-store,
    # X-Frame-Options) can name a header but are values or names, not absence wording.
    for token in _QUOTED_SPAN.sub(" ", finding.title or "").split():
        naming.extend(_words(token))
        if "-" not in token.strip("-"):
            wording.extend(_words(token))
    naming.extend(_words(finding.title or ""))
    joined = "".join(naming)
    names_header = bool(set(naming) & _HEADER_WORDS) or any(
        name in joined for name in _HEADER_NAMES
    )
    present = set(wording)
    absent = bool(present & _ABSENCE_WORDS) or any(
        first in ("not", "never") and second in _NOT_THERE_WORDS
        for first, second in zip(wording, wording[1:], strict=False)
    )
    if names_header and (absent or present & _NEGATION_WORDS):
        return frozenset({"/response/headers", "/response"})
    return _CONTAINER_FIELDS if absent else None


# --------------------------------------------------------------------------- admission


def producer_kind_for(tool_name: str) -> str:
    if tool_name in VERIFIER_TOOLS:
        return "verifier"
    if tool_name in {"report_finding", "report_review"}:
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

    # 4b. Strict Mode: a PASS/FAIL of a producer that is not a verifier is not admitted. It sits
    # after 3 and 4 so their more specific reasons are kept, and before 5 and 6, the only steps
    # that could admit the claim as llm_assessed. The proposal stays in `proposed_verdict`.
    if policy.llm_admission == "review_only":
        return review(LLM_VERDICT_NOT_ADMITTED)

    # 5. An unreserved specialist family admits a model FAIL only.
    if family is not None and verdict == "PASS":
        return review(PASS_NOT_ADMISSIBLE_FOR_FAMILY)

    # 6. Evidence gate. Every cited reference is accounted for; none is silently dropped.
    if finding.missing_evidence:
        return review(MISSING_EVIDENCE_DECLARED)
    cited: list[dict[str, str]] = []
    witnesses: list[tuple[str, str, dict[str, str]]] = []  # (form, field, anchor scope)
    queries: list[Any] = []  # normalized query of each witness (see _resource_query)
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
            queries.append(_resource_query(record))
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
        # context handles. The resource includes the normalized query: two objects selected
        # by different query values on one path are not the same resource. Anything less is
        # not published under this claim at all.
        resources = {
            (s["method"], s["origin"], s["path"], query)
            for s, query in zip(scopes, queries, strict=True)
        }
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


_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def is_artifact_digest(value: Any) -> bool:
    """Whether the value is a lowercase hex SHA-256, the form of a verifier artifact digest."""
    return isinstance(value, str) and _SHA256_HEX.fullmatch(value) is not None


def host_attestation_accepted(
    artifact: Any,
    finding_index: int,
    candidate: Any,
    snapshots: Any,
    call_tools: Mapping[str, str] | None,
    *,
    run_id: str,
) -> bool:
    """Whether the loop's private host attestation accepts this finding occurrence.

    The per-finding proof predicate of the host verifier tools in
    `worker_profiles.HOST_VERIFIER_TOOLS` (the other specialist verifiers have theirs in
    settlement). Settlement also applies it to an xss_verify_stored_flow FAIL before that
    attestation counts as an XSS execution row. Every part is read from host records:

    - exactly one :class:`HostVerifierAttestation` of the worker's result names this ordinal,
      and its call is named by no other proof;
    - that proof names the engine's own run, this worker and the canonical claim of this
      finding (the loop wrote them, so a finding changed after the call has no proof even when
      a candidate digest was changed with it);
    - the proof's tool is a host verifier tool, and the candidate is bound to this worker,
      ordinal and claim and names that same tool and call;
    - the host activity record holds that call as a successful call of that tool (no activity
      record means no proof);
    - the finding's check is the attested check and one that tool may decide;
    - the attested verdict is the finding's own PASS or FAIL, and the attested evidence is the
      finding's ordered, nonempty evidence;
    - every cited capture has a built snapshot of this worker, check and target whose stored
      transaction is a direct capture of that worker with a real response and records the
      attested call as its producer;
    - the proof carries the SHA-256 of the call's artifact manifest.
    """
    result = getattr(artifact, "result", None)
    findings = getattr(result, "findings", ())
    worker = getattr(artifact, "worker_run_id", "")
    if (
        not isinstance(candidate, FindingAssessment)
        or type(finding_index) is not int
        or not 0 <= finding_index < len(findings)
        or not call_tools
        or not isinstance(run_id, str)
        or not run_id
    ):
        return False
    finding = findings[finding_index]
    recorded = [
        proof for proof in getattr(result, "host_attestations", ())
        if isinstance(proof, HostVerifierAttestation)
    ]
    proofs = [proof for proof in recorded if proof.finding_index == finding_index]
    if len(proofs) != 1:
        return False
    proof = proofs[0]
    binding = (
        HOST_VERIFIER_TOOLS.get(proof.producer_tool)
        if isinstance(proof.producer_tool, str) else None
    )
    if binding is None:
        return False
    ids = tuple(ref.call_id for ref in finding.evidence)
    digest = claim_digest(finding)
    return (
        sum(1 for other in recorded if other.verifier_call_id == proof.verifier_call_id) == 1
        and proof.run_id == run_id
        and isinstance(worker, str)
        and bool(worker)
        and proof.worker_run_id == worker
        and proof.claim_digest == digest
        and isinstance(proof.verifier_call_id, str)
        and bool(proof.verifier_call_id)
        and candidate.producer_tool == proof.producer_tool
        and candidate.producer_call_id == proof.verifier_call_id
        and candidate.worker_run_id == worker
        and candidate.finding_index == finding_index
        and candidate.claim_digest == digest
        and call_tools.get(proof.verifier_call_id) == proof.producer_tool
        and finding.check == proof.check
        and finding.check in binding.checks
        and finding.verdict in (Verdict.PASS, Verdict.FAIL)
        and proof.verdict is finding.verdict
        and not finding.missing_evidence
        and bool(ids)
        and len(set(ids)) == len(ids)
        and tuple(proof.evidence_call_ids) == ids
        and is_artifact_digest(proof.artifact_sha256)
        and all(
            any(
                snap.worker_run_id == worker
                and snap.call_id == call_id
                and snap.transaction_id == call_id
                and snap.finding_check == finding.check
                and snap.finding_target == finding.target
                and owned_http_anchor(
                    snap.masked_transaction, call_id=call_id, worker_run_id=worker
                )
                and snap.masked_transaction.get("producer_call_id") == proof.verifier_call_id
                for snap in snapshots
            )
            for call_id in ids
        )
    )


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
    attested_impact: str | None = None,
) -> FindingAssessment:
    """Engine-side finalization of one finding occurrence. It can only keep or lower a row.

    The candidate is whatever assessment the worker returned for this ordinal; it is trusted
    for nothing. The occurrence (worker, ordinal, claim digest) is bound from host values. A
    specialist candidate keeps its tier only when the caller's per-finding proof predicate
    accepted it. A model candidate is assessed again from the stored transactions of the built
    snapshots. A missing, swapped, contract-tier or rejected candidate becomes REVIEW; the
    proposal is never published as it stands.

    The records are the transactions of this finding's built snapshots, by call ID. The call
    tools map every successful call of the worker to its tool name, and the successful calls
    are the subset that may be cited as evidence. For both, None means the host has no
    activity record at all, while an empty mapping is a record of zero successful calls:
    nothing is bound and nothing can be cited.

    The attested impact is the confirmed-impact text an independent proof record of the
    verifier states for this occurrence (None when no such record exists). Only then is the
    impact witnessed; the candidate's own text and digest never are. Nested mappings a
    candidate carried are reduced to the public keys, so nothing else reaches a publication.
    """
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
    refs = tuple(public_evidence_refs(candidate.decisive_evidence_refs))
    if candidate.assurance_tier == "unassessed":
        kept = replace(
            candidate,
            derived_scope={},
            decisive_evidence_refs=refs,
            observation_form=(
                VERIFIER_ATTESTATION
                if candidate.observation_form == VERIFIER_ATTESTATION and kind == "verifier"
                else ""
            ),
        )
        if verdict == "REVIEW" and candidate.proposed_verdict is None:
            return kept
        if verdict in ("PASS", "FAIL") and candidate.proposed_verdict == verdict:
            return kept
        # A REVIEW that was already rewritten before storage (contract admission) keeps the
        # loop's record of what was proposed.
        if verdict == "REVIEW" and candidate.proposed_verdict in ("PASS", "FAIL"):
            return kept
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
        scope = _scope_from(proposed, calls, stored.get, worker_run_id)
        if attested_impact and attested_impact == proposed.confirmed_impact:
            scope = {**scope, IMPACT_WITNESS_KEY: impact_digest(attested_impact)}
        return replace(
            candidate,
            proposed_verdict=None,
            derived_scope=scope,
            decisive_evidence_refs=refs,
            observation_form=VERIFIER_ATTESTATION,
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


def impact_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def impact_is_witnessed(finding: Finding, assessment: FindingAssessment | None) -> bool:
    """Whether the published confirmed-impact text has a witness independent of the claim.

    True only for a specialist FAIL whose finalized scope names the host's witness of this
    exact text: engine finalization writes it when a proof record of the verifier states the
    impact. The claim digest covers the submitted text but is no witness of it, so a digest
    match alone is never enough. No verifier proof record states an impact yet, so no impact
    is listed as confirmed by a run of this version."""
    return (
        assessment is not None
        and assessment.assurance_tier == "specialist_verifier"
        and finding.verdict is Verdict.FAIL
        and bool(finding.confirmed_impact)
        and assessment.claim_digest == claim_digest(finding)
        and assessment.derived_scope.get(IMPACT_WITNESS_KEY)
        == impact_digest(finding.confirmed_impact)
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
    # Iter43: present only when a recorded discovery is not released (never zero).
    "discovery_withheld_count",
)
PUBLIC_ARTIFACT_FIELDS: tuple[str, ...] = (
    "intent_id", "worker_run_id", "result", "log_path", "transactions_path", "reports",
    "summary", "masked_transactions",
)
PUBLIC_RESULT_FIELDS: tuple[str, ...] = (
    "run_id", "objective", "status", "stop_reason", "state", "vulnerabilities",
    "evidence_snapshots", "worker_artifacts", "skipped_intent_ids", "events_path", "reports",
    "exports", "started_at", "ended_at", "error", "settlement", "rounds_started",
    "rounds_decided", "planner_failure", "contract", "assurance_policy", "finding_detail",
    "token_usage", "physical_stop_reason", "supersession_unavailable",
)


def _pick(raw: Any, names: tuple[str, ...]) -> dict[str, Any]:
    return {name: raw[name] for name in names if name in raw} if isinstance(raw, Mapping) else {}


def _public_finding_row(raw: Any) -> dict[str, Any]:
    row = _pick(raw, PUBLIC_FINDING_FIELDS)
    if isinstance(row.get("evidence"), (list, tuple)):
        row["evidence"] = [_pick(ref, PUBLIC_EVIDENCE_FIELDS) for ref in row["evidence"]]
    return row


# Keys of a JavaScript capture kept internal: the body digest only deduplicates inventory gaps.
PRIVATE_JS_CAPTURE_FIELDS: frozenset[str] = frozenset({"body_sha256"})


def _public_js_captures(row: dict[str, Any]) -> None:
    """Replace `row["observed_js_captures"]` by copies without private capture keys.

    Fail closed on shape: a value that is not a list (a single object, a tuple, a string, ...)
    is dropped, and so is any list item that is not a plain dict, so no container shape can carry
    a private key into a public view."""
    if "observed_js_captures" not in row:
        return
    captures = row["observed_js_captures"]
    if not isinstance(captures, list):
        del row["observed_js_captures"]
        return
    row["observed_js_captures"] = [
        {key: value for key, value in item.items() if key not in PRIVATE_JS_CAPTURE_FIELDS}
        for item in captures
        if isinstance(item, dict)
    ]


def public_summary_view(raw: Any) -> dict[str, Any]:
    """Public keys of one plain (JSON-shaped) worker summary."""
    row = _pick(raw, PUBLIC_SUMMARY_FIELDS)
    if isinstance(row.get("findings"), (list, tuple)):
        row["findings"] = [_public_finding_row(item) for item in row["findings"]]
    _public_js_captures(row)
    return row


def without_private_summary_fields(raw: Any) -> dict[str, Any]:
    """One plain worker summary without its non-public keys, in its original key order.

    For documents of runs written before tiers: their shape is kept, but a derived proof
    record is never published."""
    row = {key: value for key, value in raw.items() if key in PUBLIC_SUMMARY_FIELDS}
    _public_js_captures(row)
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
            assessment = _pick(row["assessment"], PUBLIC_ASSESSMENT_FIELDS)
            if "derived_scope" in assessment:
                assessment["derived_scope"] = public_scope(assessment["derived_scope"])
            if "decisive_evidence_refs" in assessment:
                assessment["decisive_evidence_refs"] = public_evidence_refs(
                    assessment["decisive_evidence_refs"]
                )
            row["assessment"] = assessment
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
    usage = published_token_usage(payload.pop("token_usage", None))
    if usage is not None:
        payload["token_usage"] = usage
    for optional in ("assurance_policy", "finding_detail"):
        if payload.get(optional) is None:
            # written before verdict tiers / detail available
            payload.pop(optional, None)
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


_BOUND_SUMMARY_KEYS = (
    "by_assurance", "verifier_confirmed_findings", "verifier_disputed_findings",
    "llm_assessed_failures", "verdicts", "assurance_policy",
)
_DISPUTED_REVALIDATION = ("refuted", "inconclusive")


def _finding_key(raw: Any) -> tuple[str, str, str, str]:
    """(check, target, verdict, reason code) of one plain public finding."""
    raw = raw if isinstance(raw, Mapping) else {}
    return (
        str(raw.get("check")), str(raw.get("target")), str(raw.get("verdict")),
        str(raw.get("reason_code")),
    )


def _matches_snapshot_owner(tx: Mapping[str, Any], snap: Mapping[str, Any]) -> bool:
    """A legacy inner run identifies the worker. Explicit owners bind the whole tuple."""
    worker = snap.get("worker_run_id")
    if not isinstance(worker, str) or not worker:
        return False
    if "worker_run_id" not in tx and "worker_id" not in tx:
        return tx.get("run_id", worker) == worker and (
            "intent_id" not in tx or tx["intent_id"] == snap.get("intent_id")
        )
    return (
        bool(snap.get("run_id"))
        and bool(snap.get("intent_id"))
        and tx.get("run_id") == snap["run_id"]
        and tx.get("intent_id") == snap["intent_id"]
        and tx.get("worker_run_id", worker) == worker
        and tx.get("worker_id", worker) == worker
    )


def _linked_http_row(doc: Mapping[str, Any], row: Mapping[str, Any]) -> bool:
    """Whether a plain finding row has linked stored HTTP evidence in its own document.

    The plain-document form of the report summary's rule: a snapshot the row lists, of the
    same run, intent, worker, check and target, cited by the finding, stored once, whose
    transaction belongs to that worker and holds a response."""
    finding = row.get("finding")
    finding = finding if isinstance(finding, Mapping) else {}
    cited = {
        ref.get("call_id") for ref in finding.get("evidence") or () if isinstance(ref, Mapping)
    }
    listed = row.get("snapshot_ids") or ()
    snapshots = [s for s in doc.get("evidence_snapshots") or () if isinstance(s, Mapping)]
    for snap in snapshots:
        tx = snap.get("masked_transaction")
        worker, transaction = snap.get("worker_run_id"), snap.get("transaction_id")
        if (
            snap.get("snapshot_id") in listed
            and snap.get("run_id") == row.get("run_id") == doc.get("run_id")
            and snap.get("intent_id") == row.get("intent_id")
            and worker == row.get("worker_run_id")
            and snap.get("finding_check") == finding.get("check")
            and snap.get("finding_target") == finding.get("target")
            and snap.get("call_id") in cited
            and isinstance(tx, Mapping)
            and tx.get("transaction_id", transaction) == transaction
            and _matches_snapshot_owner(tx, snap)
            and sum(1 for s in snapshots if s.get("snapshot_id") == snap.get("snapshot_id")) == 1
            and isinstance(tx.get("response"), Mapping)
            and bool(tx["response"])
        ):
            return True
    return False


def _state_finding_keys(doc: Mapping[str, Any]) -> tuple[list[Any], list[Any]]:
    """Finding keys of the state copy and of every summary copy of a document."""
    state = doc.get("state")
    state = state if isinstance(state, Mapping) else {}
    findings = state.get("findings")
    summaries = state.get("summaries")
    return (
        [_finding_key(item) for item in (findings if isinstance(findings, (list, tuple)) else ())],
        [
            [_finding_key(item) for item in (item_findings or ())]
            for summary in (summaries if isinstance(summaries, (list, tuple)) else ())
            if isinstance(summary, Mapping)
            for item_findings in (summary.get("findings"),)
            if isinstance(item_findings, (list, tuple))
        ],
    )


def _binding_digest(doc: Mapping[str, Any]) -> str:
    """Digest over the revision: run, revision number, frozen policy, every finding row's
    verdict and assessment, the state and summary copies of the findings (check, target,
    verdict, reason code) and the tier counts.

    A document without a revision number is the initial publication (revision 0). The digest
    does not cover the embedded settlement: an operator correction republishes the same rows
    under a new decision, and a reader may select the decision from the archive when the
    document omits it."""
    summary = doc.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}
    state_findings, summary_findings = _state_finding_keys(doc)
    canonical = {
        "run_id": doc.get("run_id"),
        "revision": doc.get("revision", 0),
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
        "state_findings": state_findings,
        "summary_findings": summary_findings,
        "summary": {key: summary.get(key) for key in _BOUND_SUMMARY_KEYS},
    }
    if "supersession_unavailable" in doc:
        canonical["supersession_unavailable"] = doc["supersession_unavailable"]
    if "supersession" in summary:
        canonical["supersession"] = [
            summary["supersession"], summary.get("open_review_findings"),
            [(row["vulnerability_id"], row["supersession"])
             for row in doc["vulnerabilities"] if "supersession" in row],
        ]
    encoded = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def bind_public_assurance(doc: dict[str, Any]) -> None:
    """Bind the assurance data of a tier-aware document to its revision.

    Called on the final (masked) payload of each revision. A document without a policy is left
    unchanged. The digest makes an edit of one row's tier, verdict or assessment, of a state
    or summary copy of a finding, of the tier counts, of the policy or of the revision number
    detectable wherever the publication is validated; it is not a signature."""
    if doc.get("assurance_policy") is None:
        return
    doc[BINDING_KEY] = {"algorithm": "sha256", "digest": _binding_digest(doc)}
    validate_public_assurance(doc)


def validate_public_assurance(
    doc: Any, *, check_binding: bool = True, revision: int | None = None
) -> None:
    """Reject a publication whose assurance data is impossible or not bound to it.

    A genuinely historical document has no policy, no assessment and no tier summary, and
    passes unchanged. A tier-aware document must carry a valid policy, a valid
    (verdict, tier) pair on every finding row (never host_contract, never a missing
    assessment), state and summary copies of the findings that agree with those rows, a tier
    summary that equals its rows, and the binding digest over all of them. When the caller
    names the revision the document is stored as, the document must be that revision."""
    if not isinstance(doc, Mapping):
        raise ValueError("invalid publication JSON")
    policy = doc.get("assurance_policy")
    rows = doc.get("vulnerabilities")
    rows = rows if isinstance(rows, (list, tuple)) else ()
    summary = doc.get("summary")
    summary = summary if isinstance(summary, Mapping) else {}
    if ("supersession" in doc or "supersession" in summary or "open_review_findings" in summary
            or any(isinstance(row, Mapping) and "supersession" in row for row in rows)):
        from base_harness.supersession import validate_report_links

        validate_report_links(doc, rows, summary)
    if "supersession_unavailable" in doc and (
        doc["supersession_unavailable"] is not True or policy is None or "supersession" in summary
    ):
        raise ValueError("invalid supersession availability")
    if policy is None:
        if (
            BINDING_KEY in doc
            or FINDING_DETAIL_KEY in doc
            or "by_assurance" in summary
            or any(isinstance(row, Mapping) and row.get("assessment") is not None for row in rows)
        ):
            raise ValueError("assurance data without an assurance policy")
        return
    if not isinstance(policy, Mapping):
        raise ValueError("invalid assurance policy")
    keys = {"policy_version", "reserved_families", "contract_mode", "judge_mode"}
    if policy.get("policy_version") == STRICT_ASSURANCE_POLICY_VERSION:
        keys.add("llm_admission")
    if set(policy) != keys:
        raise ValueError("invalid assurance policy")
    if type(policy["contract_mode"]) is not bool or not isinstance(
        policy["reserved_families"], (list, tuple)
    ):
        raise ValueError("invalid assurance policy")
    admission_policy = AssurancePolicy(
        policy_version=policy["policy_version"],
        reserved_families=tuple(policy["reserved_families"]),
        contract_mode=policy["contract_mode"],
        judge_mode=policy["judge_mode"],
        llm_admission=policy.get("llm_admission", "admit"),
    )
    stated = doc.get("revision", 0)
    if type(stated) is not int or (revision is not None and stated != revision):
        raise ValueError("publication is not the revision it is stored as")
    detail = doc.get(FINDING_DETAIL_KEY)
    unavailable = isinstance(detail, Mapping) and detail.get("available") is False
    if detail is not None and not unavailable:
        raise ValueError("invalid finding detail marker")
    state_findings, summary_findings = _state_finding_keys(doc)
    if unavailable and (rows or state_findings or any(summary_findings)):
        raise ValueError("finding detail marked unavailable but rows are present")
    pairs: list[tuple[str, str]] = []
    row_keys: list[tuple[str, str, str, str]] = []
    disputed_rows = confirmed_rows = 0
    for row in rows:
        assessment = row.get("assessment") if isinstance(row, Mapping) else None
        finding = row.get("finding") if isinstance(row, Mapping) else None
        if not isinstance(assessment, Mapping) or not isinstance(finding, Mapping):
            raise ValueError("tier-aware finding row without an assessment")
        tier, verdict = assessment.get("assurance_tier"), finding.get("verdict")
        if admission_policy.llm_admission == "review_only" and tier == "llm_assessed":
            raise ValueError("review-only policy forbids an llm_assessed row")
        if tier not in FINDING_TIERS or not is_valid_pair(str(verdict), tier):
            raise ValueError(f"invalid verdict/tier pair: {verdict}/{tier}")
        proposed = assessment.get("proposed_verdict")
        if proposed not in (None, "PASS", "FAIL") or (tier != "unassessed" and proposed):
            raise ValueError("invalid proposed verdict on an assessed row")
        if assessment.get("worker_run_id") != row.get("worker_run_id"):
            raise ValueError("assessment belongs to another worker")
        pairs.append((tier, str(verdict)))
        row_keys.append(_finding_key(finding))
        if (tier, verdict) == ("specialist_verifier", "FAIL"):
            if row.get("revalidation_status") in _DISPUTED_REVALIDATION:
                disputed_rows += 1
            elif _linked_http_row(doc, row):
                confirmed_rows += 1
    if not unavailable:
        # One finalized finding per occurrence: the state copy holds exactly the rows, and a
        # summary copy holds nothing the rows do not.
        if sorted(state_findings) != sorted(row_keys):
            raise ValueError("state findings do not match the finding rows")
        remaining = list(row_keys)
        for key in (key for group in summary_findings for key in group):
            if key not in remaining:
                raise ValueError("summary findings do not match the finding rows")
            remaining.remove(key)
    if not unavailable or "by_assurance" in summary:
        if summary.get("by_assurance") != tier_matrix(pairs):
            raise ValueError("tier summary does not match the finding rows")
        failures = sum(1 for tier, verdict in pairs if (tier, verdict) == ("llm_assessed", "FAIL"))
        confirmed = summary.get("verifier_confirmed_findings")
        disputed = summary.get("verifier_disputed_findings")
        if (
            summary.get("llm_assessed_failures") != failures
            or type(confirmed) is not int
            or type(disputed) is not int
            or disputed != disputed_rows
            # Recomputed from this document: undisputed specialist FAIL rows with linked
            # stored HTTP evidence. A stated count is never taken on trust.
            or confirmed != confirmed_rows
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
