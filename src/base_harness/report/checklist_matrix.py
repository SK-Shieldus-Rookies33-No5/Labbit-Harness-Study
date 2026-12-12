"""Checklist coverage matrix: the host adapter between a finalized run and the pure reducer.

`checklist_pdf.evaluate_checklist_matrix` decides each row from explicit inputs. This module
supplies those inputs and nothing else decides:

  * Evidence is read only from the result being rendered: its finalized, effective
    `VulnerabilityRecord` rows and the `FindingAssessment` persisted with each one. A record
    written before assurance tiers keeps the reader state `not_recorded`; no tier is inferred
    for it. A detached `run-judge` document lives outside the run and is never read here.
  * Only an explicit host-owned item attribution (`attributions`: finding id -> item ids) lets
    a finding decide a row. `verifier_attributions` is the one producer. It attributes a `FAIL`
    in the `specialist_verifier` tier whose producer is a verifier tool of that check (a tool of
    `HOST_VERIFIER_TOOLS`, or the browser XSS and file download verifiers), and a `FAIL` of a
    passive host contract rule (`result.contract`, tier `host_contract`), each only for a check
    or rule kind the tables below give an item to. A `PASS` or `REVIEW` is never attributed:
    one request's result is not the item's, so every other applicable item stays `REVIEW` /
    `unassessed`.
  * A contract item is not a finding row. A failed one enters the matrix as the evidence
    `contract:<item id>` only when it is attributed; every other contract item stays in the
    report's own contract section.
  * The host table below is a display hint only. A finding whose check belongs to exactly one
    family is listed beneath the one catalog title that family names, with its own verdict,
    tier and verified scope, as supporting evidence. A title match says nothing about which
    endpoint or obligation the finding covers, so it never fails (or passes) the item.
  * No item-to-obligation mapping exists yet, so no row can reach PASS.

The matrix has no settlement authority: it is derived at render time and feeds no rule.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping
from typing import Any

from base_harness.check_families import is_bola_check, is_file_download_check, is_xss_check
from base_harness.checklist_pdf import (
    ChecklistCatalog,
    ChecklistEvidenceInput,
    ChecklistItem,
    evaluate_checklist_matrix,
)
from base_harness.types import EngineRunResult, RevalidationStatus, VulnerabilityRecord
from base_harness.verdict_tiers import public_scope, read_assurance_tier
from base_harness.worker_profiles import (
    AUTH_TOKEN_TAMPER_TOOL,
    HOST_VERIFIER_TOOLS,
    PASSIVE_HTTP_VERIFY_TOOL,
    VERIFIER_GATES,
    HostVerifierBinding,
)

from .summary import detail_unavailable
from .target_summary import AI_CANDIDATE, is_ai_candidate

CHECKLIST_MATRIX_TITLE = "점검 기준표 항목별 결과 (Checklist Coverage Matrix)"
CHECKLIST_BINDING_VERSION = "checklist-binding-v2"
MAX_ROW_EVIDENCE = 8
MAX_SCOPE_ANCHORS = 3
MAX_SCOPE_CHARS = 200
MAX_CLAIM_SCOPE_CHARS = 40
_VERDICTS = ("PASS", "FAIL", "REVIEW", "NOT_APPLICABLE")
_DISPUTED = (RevalidationStatus.REFUTED, RevalidationStatus.INCONCLUSIVE)


def _is_sqli_check(check: str) -> bool:
    words = re.findall(r"[^\W_]+", unicodedata.normalize("NFKC", check).casefold())
    return "sqli" in words or "sqlinjection" in "".join(words)


def _is_reflection_or_xss_check(check: str) -> bool:
    # The oracle's reflection check is evidence about the XSS item; it is not an XSS proof.
    return check == "unescaped_reflection" or is_xss_check(check)


# checklist-binding-v2: (family, pattern over the NFKC whitespace-free title, check predicate).
# Used to place supporting evidence under a row. It is not an item attribution.
_BINDINGS: tuple[tuple[str, re.Pattern[str], Callable[[str], bool]], ...] = (
    ("sqli", re.compile(r"SQLInjection|SQL인젝션", re.IGNORECASE), _is_sqli_check),
    ("xss", re.compile(r"크로스사이트스크립팅"), _is_reflection_or_xss_check),
    ("file_download", re.compile(r"^파일다운로드"), is_file_download_check),
    ("bola", re.compile(r"소유주검증$|^부적절한이용자인가"), is_bola_check),
    ("open_redirect", re.compile(r"^리다이렉트"), lambda check: check == "open_redirect"),
    ("ssti", re.compile(r"템플릿인젝션"), lambda check: check == "ssti"),
)

# checklist-binding-v2: the exact check of a host verifier FAIL -> the family whose one item it
# fails. `unescaped_reflection` is absent on purpose: a reflection is related evidence for the
# XSS item, and that row is decided by the browser proof.
_FAIL_ATTRIBUTION: Mapping[str, str] = {
    "sqli": "sqli",
    "open_redirect": "open_redirect",
    "ssti": "ssti",
    # `xss_verify_stored_flow`, the one host verifier tool whose binding holds these checks.
    "xss": "xss",
    "stored_xss": "xss",
}

# Verifier tools outside `HOST_VERIFIER_TOOLS` whose `specialist_verifier` FAIL fails the one
# item of their family: family -> (producer tools, check predicate). The tier is the proof (the
# engine keeps it only under the verifier's own execution proof); the tool and the check only
# select the item. The SQLi and BOLA gate verifiers are absent on purpose and keep the paths
# they had (`sqli_verify` decides no row; BOLA has `_READ_FAIL_ATTRIBUTION`).
_GATE_FAIL_ATTRIBUTION: Mapping[str, tuple[frozenset[str], Callable[[str], bool]]] = {
    "xss": (
        VERIFIER_GATES["xss"][1],
        lambda check: check != "unescaped_reflection" and is_xss_check(check),
    ),
    "file_download": (VERIFIER_GATES["file_download"][1], is_file_download_check),
}

# The attested GET read FAIL of the BOLA gate verifier (built-in `bola_read_attestation`):
# (producer tool, exact check, reason code) -> the title of the one item it fails. It names the
# object-level authorization item directly because the `bola` family of `_BINDINGS` also
# matches the transaction ownership item, and a family with two items binds neither. A read of
# another user's object says nothing about a financial transaction, so that item is not failed.
_READ_FAIL_ATTRIBUTION: Mapping[tuple[str, str, str], re.Pattern[str]] = {
    ("bola_verify_case", "bola", "BOLA_CASE_READ_CONFIRMED"): re.compile(r"^부적절한이용자인가$"),
    ("bola_verify_case", "bola", "BOLA_CASE_FILE_READ_CONFIRMED"): re.compile(r"^부적절한이용자인가$"),
}

# A FAIL of a passive host contract rule (contract catalog v2): rule kind -> the title of the
# one item it fails. `cookie_attributes` is absent on purpose: a missing cookie flag is not
# cookie tampering, so it never fails the cookie tampering item. `identifier_sequence` is
# advisory and absent too.
_CONTRACT_FAIL_ATTRIBUTION: Mapping[str, re.Pattern[str]] = {
    "sensitive_value": re.compile(r"^화면내중요정보평문노출"),
    "directory_listing": re.compile(r"^디렉토리목록노출"),
    "debug_disclosure": re.compile(r"^시스템운영정보노출"),
    "cors_credentials": re.compile(r"^시스템운영정보노출"),
}
CONTRACT_FINDING_PREFIX = "contract:"

# Coverage Unlock host verifiers (RFC sections 3.6 and 4.3): (producer tool, exact check) -> the
# title of the one item its `specialist_verifier` FAIL fails. Like `_READ_FAIL_ATTRIBUTION` it
# names the item directly and adds no family to `_BINDINGS`, so the display placement of every
# existing finding is unchanged. The rows follow the passive contract rules above: a disclosed
# stack trace or a credentialed CORS reflection is operational information, a disclosed
# password or PIN is sensitive data on screen, and a forged session cookie the server accepts
# is cookie tampering. Header and cookie-flag checks, and the two JWT checks, fail no item: no
# catalog title names them exactly.
_COVERAGE_FAIL_ATTRIBUTION: Mapping[tuple[str, str], re.Pattern[str]] = {
    (PASSIVE_HTTP_VERIFY_TOOL, "debug_stack_trace_disclosure"): re.compile(r"^시스템운영정보노출"),
    (PASSIVE_HTTP_VERIFY_TOOL, "cors_credentialed_origin_reflection"): re.compile(
        r"^시스템운영정보노출"
    ),
    (PASSIVE_HTTP_VERIFY_TOOL, "credential_value_disclosure"): re.compile(
        r"^화면내중요정보평문노출"
    ),
    (AUTH_TOKEN_TAMPER_TOOL, "session_cookie_integrity"): re.compile(r"^쿠키변조"),
}
_NO_BINDING = HostVerifierBinding("", "", frozenset())


def strip_control_format(text: str) -> str:
    """Drop control (Cc) and format (Cf) characters; tab and line breaks become a space."""
    return "".join(
        " " if ch in "\t\n\r" else ch
        for ch in text
        if ch in "\t\n\r" or unicodedata.category(ch) not in ("Cc", "Cf")
    )


def _one_line(value: Any) -> str:
    return " ".join(strip_control_format(str(value)).split())


def display_text(value: Any, limit: int = 240) -> str:
    """Catalog text as shown to a reader: one bounded line without control/format characters."""
    text = _one_line(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def checklist_binding(catalog: ChecklistCatalog) -> dict[str, Any]:
    """What a run keeps of its bound catalog: provenance and the row index, no cell bodies.

    This is the value of `EngineRunResult.checklist`. Descriptions and mapping columns stay in
    the run directory's catalog file; `catalog_digest` still identifies the full catalog.
    """
    return {
        "schema_version": catalog.schema_version,
        "source_name": display_text(catalog.source_name),
        "pdf_sha256": catalog.pdf_sha256,
        "catalog_digest": catalog.catalog_digest,
        "page_count": catalog.page_count,
        "target_kind": catalog.target_kind,
        "items": [
            {
                "item_id": display_text(item.item_id, 64),
                "section": display_text(item.section, 64),
                "number": display_text(item.number, 16),
                "title": display_text(item.title),
                "pages": list(item.pages),
                "scope": item.scope,
                "applicable": item.applicable,
                "inapplicable_reason": item.inapplicable_reason,
            }
            for item in catalog.items
        ],
    }


def _row_index(binding: Mapping[str, Any]) -> ChecklistCatalog:
    """The reducer's view of a kept binding (identity, title, pages and applicability only)."""
    items = tuple(
        ChecklistItem(
            item_id=str(item["item_id"]),
            section=str(item["section"]),
            number=str(item["number"]),
            title=str(item["title"]),
            description="",
            web_mapping="",
            mobile_mapping="",
            pages=tuple(int(page) for page in item["pages"]),
            scope=item["scope"],
            applicable=item["applicable"] is True,
            inapplicable_reason=item.get("inapplicable_reason"),
        )
        for item in binding["items"]
    )
    if len({item.item_id for item in items}) != len(items):
        raise ValueError("duplicate checklist item id")
    return ChecklistCatalog(
        str(binding["source_name"]),
        str(binding["pdf_sha256"]),
        int(binding["page_count"]),
        binding["target_kind"],
        items,
    )


def _titled(catalog: ChecklistCatalog, pattern: re.Pattern[str]) -> str | None:
    """The one item whose normalized title the pattern names; None for no item or several."""
    hits = [
        item.item_id
        for item in catalog.items
        if pattern.search("".join(unicodedata.normalize("NFKC", item.title).split()))
    ]
    return hits[0] if len(hits) == 1 else None


def _family_items(catalog: ChecklistCatalog) -> dict[str, str]:
    """Family -> the one item whose title it names. Two matching controls bind neither."""
    owners: dict[str, str] = {}
    for family, pattern, _ in _BINDINGS:
        item_id = _titled(catalog, pattern)
        if item_id is not None:
            owners[family] = item_id
    return owners


def _fail_family(producer_tool: str, check: str) -> str | None:
    """The family whose item a verifier FAIL of this tool and check fails, if any."""
    binding = HOST_VERIFIER_TOOLS.get(producer_tool)
    if binding is not None:
        return _FAIL_ATTRIBUTION.get(check) if check in binding.checks else None
    families = [family for family, _, belongs in _BINDINGS if belongs(check)]
    for family, (tools, belongs) in _GATE_FAIL_ATTRIBUTION.items():
        # A check that names two families is ambiguous and decides neither.
        if producer_tool in tools and belongs(check) and families == [family]:
            return family
    return None


def _contract_fails(result: EngineRunResult) -> list[tuple[str, str, str, tuple[str, ...]]]:
    """(evidence id, rule kind, title, record hashes) of each failed host contract item.

    Read from the published contract payload of this result. The refs are the public record
    hashes of the cited transactions the evaluator graded `fail`; a FAIL that cites none, or a
    contract evaluation that ended in an error, yields nothing.
    """
    contract = result.contract
    if not contract or contract.get("error"):
        return []
    failed = []
    for item in contract.get("items", ()):
        if item.get("verdict") != "FAIL" or not str(item.get("id", "")).strip():
            continue
        refs = tuple(dict.fromkeys(
            str(cite["record_sha256"])
            for cite in item.get("citations", ())
            if cite.get("outcome") == "fail" and str(cite.get("record_sha256") or "").strip()
        ))
        if refs:
            failed.append((
                CONTRACT_FINDING_PREFIX + str(item["id"]), str(item.get("kind", "")),
                str(item.get("title") or ""), refs,
            ))
    return failed


def scope_summary(vuln: VulnerabilityRecord) -> str:
    """The verified unit of a finding, from its persisted public derived scope.

    A verifier assessment records `claim_scope="verifier"` and the decisive requests as
    anchors (method, origin, path), so the anchors are what tells a reviewer which unit was
    checked. The line is `<claim_scope>: <anchor>; <anchor>; ... +N more`, at most
    `MAX_SCOPE_CHARS` long. The claim scope comes first and the remaining room is divided
    among at most `MAX_SCOPE_ANCHORS` anchors, so a long anchor is shortened itself and never
    pushes the claim scope, another shown anchor or the omitted count off the end.
    """
    if vuln.assessment is None:
        return ""
    scope = public_scope(vuln.assessment.derived_scope)
    claim = display_text(scope.get("claim_scope", ""), MAX_CLAIM_SCOPE_CHARS)
    # Complete anchor texts are deduplicated before any shortening: distinct anchors that
    # share a long prefix stay distinct, so the shown count and "+N more" stay true.
    anchors = [
        _one_line(" ".join(filter(None, (anchor.get("method", ""),
                                         anchor.get("origin", "") + anchor.get("path", "")))))
        for anchor in scope.get("anchors", ())
    ]
    anchors = list(dict.fromkeys(text for text in anchors if text))
    if not anchors:
        return claim
    shown = anchors[:MAX_SCOPE_ANCHORS]
    prefix = f"{claim}: " if claim else ""
    more = f"; +{len(anchors) - len(shown)} more" if len(anchors) > len(shown) else ""
    room = MAX_SCOPE_CHARS - len(prefix) - len(more) - 2 * (len(shown) - 1)
    # Short anchors leave their unused share to the longer ones.
    parts = [""] * len(shown)
    order = sorted(range(len(shown)), key=lambda position: len(shown[position]))
    for rank, position in enumerate(order):
        parts[position] = display_text(shown[position], room // (len(shown) - rank))
        room -= len(parts[position])
    return prefix + "; ".join(parts) + more


def _evidence_input(
    vuln: VulnerabilityRecord, item_ids: tuple[str, ...]
) -> ChecklistEvidenceInput:
    finding = vuln.finding
    verdict = finding.verdict.value
    refs = tuple(dict.fromkeys(ref for ref in map(str, vuln.snapshot_ids) if ref.strip()))
    if vuln.revalidation_status in _DISPUTED or (verdict == "FAIL" and not refs):
        # A disputed finding, or a FAIL with no stored snapshot behind it, decides no item.
        item_ids = ()
    return ChecklistEvidenceInput(
        finding_id=vuln.vulnerability_id,
        item_ids=item_ids,
        check=finding.check,
        verdict=verdict,
        # The persisted tier as it is; `not_recorded` for a record without an assessment.
        assurance_tier=read_assurance_tier(vuln),
        scope_summary=scope_summary(vuln),
        evidence_refs=refs,
    )


def checklist_evidence(
    result: EngineRunResult,
    catalog: ChecklistCatalog,
    attributions: Mapping[str, tuple[str, ...]] | None = None,
) -> tuple[ChecklistEvidenceInput, ...]:
    """One reducer input per finalized vulnerability record of this result, in record order.

    `item_ids` comes only from `attributions` (host-owned, finding id -> catalog item ids);
    without one a finding is attributed to no item. A failed host contract item follows the
    records, as `contract:<item id>` in the `host_contract` tier, only when it is attributed:
    it is not a finding, so an unattributed one is not listed or counted here.
    """
    known = {item.item_id for item in catalog.items}
    chosen = attributions or {}
    evidence = [
        _evidence_input(
            vuln,
            tuple(item for item in chosen.get(vuln.vulnerability_id, ()) if item in known),
        )
        for vuln in result.vulnerabilities
    ]
    for finding_id, kind, title, refs in _contract_fails(result):
        item_ids = tuple(item for item in chosen.get(finding_id, ()) if item in known)
        if item_ids:
            evidence.append(ChecklistEvidenceInput(
                finding_id=finding_id,
                item_ids=item_ids,
                check=kind,
                verdict="FAIL",
                assurance_tier="host_contract",
                scope_summary=display_text(
                    "contract: " + title if title else "contract", MAX_SCOPE_CHARS
                ),
                evidence_refs=refs,
            ))
    return tuple(evidence)


def verifier_attributions(
    result: EngineRunResult, catalog: ChecklistCatalog
) -> dict[str, tuple[str, ...]]:
    """Finding id -> the one item a host verifier FAIL fails. Every condition must hold.

    The verdict is FAIL, the persisted tier is `specialist_verifier`, the producer is a tool of
    `HOST_VERIFIER_TOOLS` that may decide this exact check and the check has a family in
    `_FAIL_ATTRIBUTION` (or the producer is a browser XSS or file download verifier of
    `_GATE_FAIL_ATTRIBUTION` and the check is of that one family), and that family's title
    pattern names exactly one catalog item. The attested BOLA GET read FAIL of
    `_READ_FAIL_ATTRIBUTION` is another producer, under the same tier and single-item
    conditions. A disputed finding or a FAIL without a snapshot is still dropped by
    `_evidence_input`.

    A failed passive host contract item (`contract:<item id>`) is attributed the same way from
    its rule kind (`_CONTRACT_FAIL_ATTRIBUTION`): only a FAIL that cites a failing record, and
    only when the title pattern names exactly one catalog item.
    """
    owners = _family_items(catalog)
    chosen: dict[str, tuple[str, ...]] = {}
    for vuln in result.vulnerabilities:
        assessment = vuln.assessment
        check = vuln.finding.check
        if assessment is None or vuln.finding.verdict.value != "FAIL":
            continue
        if read_assurance_tier(vuln) != "specialist_verifier":
            continue
        read_title = _READ_FAIL_ATTRIBUTION.get(
            (assessment.producer_tool, check, vuln.finding.reason_code)
        )
        if read_title is None and check in HOST_VERIFIER_TOOLS.get(
            assessment.producer_tool, _NO_BINDING
        ).checks:
            read_title = _COVERAGE_FAIL_ATTRIBUTION.get((assessment.producer_tool, check))
        if read_title is not None:
            item_id = _titled(catalog, read_title)
            if item_id is not None:
                chosen[vuln.vulnerability_id] = (item_id,)
            continue
        item_id = owners.get(_fail_family(assessment.producer_tool, check) or "")
        if item_id is not None:
            chosen[vuln.vulnerability_id] = (item_id,)
    for finding_id, kind, _, _ in _contract_fails(result):
        pattern = _CONTRACT_FAIL_ATTRIBUTION.get(kind)
        item_id = None if pattern is None else _titled(catalog, pattern)
        # A contract evidence id never replaces the attribution of a finding of the same id.
        if item_id is not None and finding_id not in chosen:
            chosen[finding_id] = (item_id,)
    return chosen


def _shown(item: Any, attribution: str) -> dict[str, Any]:
    return {
        "finding_id": item.finding_id,
        "check": item.check,
        "verdict": item.verdict,
        "assurance_tier": item.assurance_tier,
        "scope_summary": item.scope_summary,
        "evidence_refs": list(item.evidence_refs),
        # "host_item": explicit host attribution, the only kind a row is decided from.
        # "check_family": placed by the title hint; related evidence, not a decision input.
        "attribution": attribution,
    }


def checklist_matrix(
    result: EngineRunResult, attributions: Mapping[str, tuple[str, ...]] | None = None
) -> dict[str, Any] | None:
    """The public matrix of a run with a bound checklist; None for every other run.

    Without explicit `attributions` the host's own are used (`verifier_attributions`).
    """
    binding = result.checklist
    if binding is None:
        return None
    catalog = _row_index(binding)
    if attributions is None:
        attributions = verifier_attributions(result, catalog)
    evidence = checklist_evidence(result, catalog, attributions)
    matrix = evaluate_checklist_matrix(catalog, evidence)
    owners = _family_items(catalog)
    related: dict[str, list[dict[str, Any]]] = {}
    placed: set[str] = set()
    for item in evidence:
        placed.update(item.finding_id for _ in item.item_ids)
        for item_id in item.item_ids:
            related.setdefault(item_id, []).append(_shown(item, "host_item"))
    for item in evidence:
        families = [family for family, _, belongs in _BINDINGS if belongs(item.check)]
        hinted = owners.get(families[0]) if len(families) == 1 else None
        if hinted is not None and hinted not in item.item_ids:
            related.setdefault(hinted, []).append(_shown(item, "check_family"))
            placed.add(item.finding_id)
    rows = []
    for row in matrix.rows:
        supporting = related.get(row.item_id, [])
        rows.append({
            "item_id": row.item_id,
            "section": row.section,
            "title": row.title,
            "pages": list(row.pages),
            "verdict": row.verdict,
            "assurance_tier": row.assurance_tier,
            "reason_code": row.reason_code,
            "supporting_evidence": supporting[:MAX_ROW_EVIDENCE],
            "supporting_evidence_omitted_count": max(0, len(supporting) - MAX_ROW_EVIDENCE),
        })
    return {
        "title": CHECKLIST_MATRIX_TITLE,
        "binding_version": CHECKLIST_BINDING_VERSION,
        "source_name": binding["source_name"],
        "pdf_sha256": binding["pdf_sha256"],
        "catalog_digest": binding["catalog_digest"],
        "target_kind": binding["target_kind"],
        "summary": {
            verdict: sum(1 for row in rows if row["verdict"] == verdict) for verdict in _VERDICTS
        },
        # False when this result was restored from a publication without finding rows: the
        # matrix then states no evidence, which is not the same as none having been recorded.
        "finding_detail_available": not detail_unavailable(result),
        # Findings shown under no row at all (no explicit attribution and no title hint).
        "unattributed_finding_count": sum(
            1 for item in evidence if item.finding_id not in placed
        ),
        "rows": rows,
    }


def checklist_lines(result: EngineRunResult, cell: Callable[[Any], str]) -> list[str]:
    """Markdown section of the matrix; empty for a run without a bound checklist."""
    matrix = checklist_matrix(result)
    if matrix is None:
        return []
    tally = matrix["summary"]
    lines = [
        "", f"## {CHECKLIST_MATRIX_TITLE}", "",
        f"- **기준표:** `{cell(matrix['source_name'])}` "
        f"(pdf sha256 `{cell(matrix['pdf_sha256'])}`, "
        f"catalog `{cell(matrix['catalog_digest'])}`, "
        f"target_kind `{cell(matrix['target_kind'])}`)",
        "- **집계:** " + " / ".join(f"{verdict} {tally[verdict]}" for verdict in _VERDICTS)
        + f" · 어느 항목에도 표시되지 않은 finding {matrix['unattributed_finding_count']}",
        "- **읽는 법:** `REVIEW` / `unassessed`는 호스트가 항목 전체 범위를 검증하지 못했다는 "
        "뜻이며 적합 판정이 아니다. supporting_evidence의 finding은 점검 계열이 같은 참고 "
        "증거이고, 함께 적힌 판정·등급·범위는 그 finding 자체의 것이다. 계열 일치만으로는 "
        "항목을 FAIL로 판정하지 않으며, 호스트가 항목에 명시적으로 귀속한 finding만 항목 "
        "판정에 쓰인다. 호스트가 귀속하는 것은 호스트 검증 도구가 확정한 FAIL과 호스트 계약 "
        "규칙(`contract:` 증거)의 FAIL뿐이고, 요청 하나의 PASS는 항목의 PASS가 아니다. "
        "`NOT_APPLICABLE`은 "
        "target_kind에 해당하지 않는 항목이며 증거가 있어도 판정하지 않는다. 이 표는 실행의 "
        "정산 판정과 종료 코드에 영향을 주지 않는다.",
    ]
    if not matrix["finding_detail_available"]:
        lines.append("- **주의:** 이 게시본에는 finding 상세가 없어 증거 칸이 비어 있다.")
    lines.extend([
        "",
        "| item_id | section | title | verdict | assurance_tier | supporting_evidence |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    candidates = {v.vulnerability_id for v in result.vulnerabilities if is_ai_candidate(v)}
    for row in matrix["rows"]:
        shown = []
        for item in row["supporting_evidence"]:
            verdict = item["verdict"]
            if verdict == "REVIEW" and item["finding_id"] in candidates:
                verdict = AI_CANDIDATE
            shown.append(
                f"`{cell(item['finding_id'])}` {cell(item['check'])} · {cell(verdict)} · "
                f"{cell(item['assurance_tier'])}"
                + (f" · {cell(item['scope_summary'])}" if item["scope_summary"] else "")
            )
        if row["supporting_evidence_omitted_count"]:
            shown.append(f"외 {row['supporting_evidence_omitted_count']}건")
        lines.append(
            f"| {cell(row['item_id'])} | {cell(row['section'])} | {cell(row['title'])} | "
            f"{row['verdict']} | {row['assurance_tier']} | {'<br>'.join(shown) or '-'} |"
        )
    return lines


__all__ = [
    "CHECKLIST_BINDING_VERSION",
    "CHECKLIST_MATRIX_TITLE",
    "checklist_binding",
    "checklist_evidence",
    "checklist_lines",
    "checklist_matrix",
    "display_text",
    "strip_control_format",
    "verifier_attributions",
]
