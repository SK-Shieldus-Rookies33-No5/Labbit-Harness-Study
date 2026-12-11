"""Link stored HTTP XSS evidence to trusted browser observations."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import asdict, replace
from datetime import datetime
from pathlib import Path
from threading import RLock
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from base_harness.prompts import load_prompt
from base_harness.redaction import mask_url
from base_harness.tools.transactions import REFERENCE_KEY, Record, TransactionStore
from base_harness.tools.urls import resolve_http_url
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict

from .evidence_criteria import classify_browser_proof
from .http_chain import (
    _account,
    _credential_headers,
    _credentials_match,
    _json_document,
    _origin,
    _sent_at,
    _write_account_id,
    inspect_baseline,
    inspect_http_chain,
)

_BROWSER_MISSING = "같은 표시 경로의 브라우저 DOM·probe 실행 관찰"


class XssObservationStore:
    """run/call ID별 브라우저 관찰을 보관한다. 모델은 내용 자체를 쓸 수 없다."""

    def __init__(self) -> None:
        self._lock = RLock()
        self._runs: dict[str, dict[str, dict[str, Any]]] = {}

    def add(self, run_id: str, call_id: str, observation: Mapping[str, Any]) -> None:
        snapshot = copy.deepcopy(dict(observation))
        if snapshot.get("source_kind") == "browser_runtime":
            raise ValueError("Runtime provenance is assigned by the registered collector")
        self._insert(run_id, call_id, snapshot)

    def _record_runtime(self, run_id: str, call_id: str, observation: Mapping[str, Any]) -> None:
        self._insert(
            run_id, call_id, {**copy.deepcopy(dict(observation)), "source_kind": "browser_runtime"}
        )

    def _insert(self, run_id: str, call_id: str, observation: dict[str, Any]) -> None:
        with self._lock:
            records = self._runs.setdefault(run_id, {})
            if call_id in records:
                raise ValueError("duplicate XSS observation call ID")
            records[call_id] = observation

    def get(self, run_id: str, call_id: str) -> dict[str, Any] | None:
        with self._lock:
            record = self._runs.get(run_id, {}).get(call_id)
            return copy.deepcopy(record) if record is not None else None

    def discard(self, run_id: str) -> None:
        with self._lock:
            self._runs.pop(run_id, None)

    def export(self, run_id: str, path: Path) -> None:
        """브라우저 관찰의 재현 근거를 원문 값·자격 증명 없이 JSONL로 남긴다."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            snapshot = tuple(self._runs.get(run_id, {}).items())
        with path.open("w", encoding="utf-8") as handle:
            for call_id, observation in snapshot:
                if observation.get("source_kind") != "browser_runtime":
                    continue
                observed_value = observation.get("observed_value")
                timestamp = _parse_time(observation.get("observed_at"))
                record = {
                    "run_id": run_id,
                    "call_id": call_id,
                    "source_kind": "browser_runtime",
                    "display_url": _display_target(observation.get("display_url")),
                    "observed_at": timestamp.isoformat() if timestamp else None,
                    "observed_value_sha256": (
                        hashlib.sha256(observed_value.encode("utf-8")).hexdigest()
                        if isinstance(observed_value, str)
                        else None
                    ),
                }
                for key in (
                    "literal_value_visible",
                    "dom_element_created",
                    "probe_executed",
                    "reproduced_after_reload",
                    "observation_complete",
                    "response_modified",
                    "devtools_injected",
                    "baseline_literal_value_visible",
                    "baseline_dom_element_created",
                    "baseline_probe_executed",
                    "baseline_reproduced_after_reload",
                    "baseline_observation_complete",
                ):
                    value = observation.get(key)
                    if type(value) is bool:
                        record[key] = value
                for key in (
                    "source_transaction_id",
                    "write_transaction_id",
                    "baseline_transaction_id",
                ):
                    value = observation.get(key)
                    if isinstance(value, str):
                        record[key] = value
                if observation.get("render_mode") in ("text", "html", "undetermined"):
                    record["render_mode"] = observation["render_mode"]
                if observation.get("observation_kind") in {"reflected", "dom"}:
                    record["observation_kind"] = observation["observation_kind"]
                    blocked = observation.get("blocked_requests")
                    matched = observation.get("matched_passive_font_blocks", 0)
                    if type(blocked) is int and blocked >= 0:
                        record["blocked_requests"] = blocked
                    if type(blocked) is int and type(matched) is int and 0 <= matched <= blocked:
                        record["matched_passive_font_blocks"] = matched
                    if observation.get("input_location") in {
                        "query", "fragment_query", "form_body"
                    }:
                        record["input_location"] = observation["input_location"]
                    if observation.get("request_method") == "POST":
                        record["request_method"] = "POST"
                        if observation.get("observation_role") in {"baseline", "probe"}:
                            record["observation_role"] = observation["observation_role"]
                        if isinstance(observation.get("probe_transaction_id"), str):
                            record["probe_transaction_id"] = observation["probe_transaction_id"]
                        if observation.get("navigation_method") == "POST":
                            record["navigation_method"] = "POST"
                        if observation.get("navigation_post_count") == 1:
                            record["navigation_post_count"] = 1
                        body_hash = observation.get("navigation_post_body_sha256")
                        if isinstance(body_hash, str) and len(body_hash) == 64:
                            record["navigation_post_body_sha256"] = body_hash
                        response_hash = observation.get("navigation_response_body_sha256")
                        if isinstance(response_hash, str) and len(response_hash) == 64:
                            record["navigation_response_body_sha256"] = response_hash
                    for field, label in (
                        ("baseline_url", "baseline_url_sha256"),
                        ("display_url", "probe_url_sha256"),
                    ):
                        value = observation.get(field)
                        if isinstance(value, str):
                            record[label] = hashlib.sha256(value.encode("utf-8")).hexdigest()
                elif observation.get("observation_kind") in {"stored_generic", "admin_stored"}:
                    record["observation_kind"] = observation["observation_kind"]
                    if observation.get("observation_kind") == "admin_stored":
                        if observation.get("action") in {
                            "click_payload", "ctrl_z", "attachment_preview",
                        }:
                            record["action"] = observation["action"]
                        for field in ("admin_action_completed", "admin_probe_before_action"):
                            if type(observation.get(field)) is bool:
                                record[field] = observation[field]
                    # Export only derived facts, never arbitrary browser property values.
                    before = observation.get("probe_before_render")
                    after = observation.get("probe_after_render")
                    after_reload = observation.get("probe_after_reload")
                    record["probe_absent_before_render"] = before is None
                    record["probe_absent_after_render"] = after is None
                    record["probe_absent_after_reload"] = after_reload is None
                    record["probe_effect_after_render"] = after not in (None, False, 0, "")
                    record["probe_stable_after_reload"] = after_reload == after and after not in (
                        None,
                        False,
                        0,
                        "",
                    )
                    blocked = observation.get("blocked_requests")
                    if type(blocked) is int and blocked >= 0:
                        record["blocked_requests"] = blocked
                elif observation.get("observation_kind") == "spa_surface":
                    record["observation_kind"] = "spa_surface"
                    for source, destination in (
                        ("inputs", "input_count"), ("buttons", "button_count")
                    ):
                        value = observation.get(source)
                        if isinstance(value, tuple):
                            record[destination] = len(value)
                    document_links = observation.get("document_links")
                    if isinstance(document_links, tuple) and len(document_links) <= 24:
                        hashes = [
                            item.get("exact_href_sha256")
                            for item in document_links if isinstance(item, dict)
                        ]
                        if len(hashes) == len(document_links) and all(
                            isinstance(value, str)
                            and re.fullmatch(r"[0-9a-f]{64}", value)
                            for value in hashes
                        ):
                            record["document_link_count"] = len(hashes)
                            record["document_link_href_sha256"] = hashes
                    changes = observation.get("document_link_input_changes")
                    if isinstance(changes, tuple) and len(changes) <= 4:
                        valid_changes = [
                            item for item in changes if isinstance(item, dict)
                            and isinstance(item.get("changed_query_key"), str)
                            and re.fullmatch(
                                r"[A-Za-z_][A-Za-z0-9_.-]{0,63}",
                                item["changed_query_key"],
                            )
                            and all(
                                isinstance(item.get(key), str)
                                and re.fullmatch(r"[0-9a-f]{64}", item[key])
                                for key in (
                                    "before_href_sha256", "after_href_sha256",
                                )
                            )
                        ]
                        if len(valid_changes) == len(changes):
                            record["document_link_input_change_count"] = len(changes)
                            record["document_link_changed_query_keys"] = [
                                item["changed_query_key"] for item in valid_changes
                            ]
                            record["document_link_before_href_sha256"] = [
                                item["before_href_sha256"] for item in valid_changes
                            ]
                            record["document_link_after_href_sha256"] = [
                                item["after_href_sha256"] for item in valid_changes
                            ]
                    blocked = observation.get("blocked_requests")
                    if type(blocked) is int and blocked >= 0:
                        record["blocked_requests"] = blocked
                elif observation.get("observation_kind") == "api_spa":
                    record["observation_kind"] = "api_spa"
                    for key in (
                        "surface_observation_call_id", "api_baseline_url_sha256",
                        "api_probe_url_sha256", "baseline_api_response_sha256",
                        "probe_api_response_sha256",
                    ):
                        value = observation.get(key)
                        if isinstance(value, str) and value:
                            record[key] = value
                    for key in ("input_index", "button_index", "blocked_requests"):
                        value = observation.get(key)
                        if type(value) is int and 0 <= value <= 1000:
                            record[key] = value
                window = observation.get("observation_window_ms")
                if type(window) is int and window >= 0:
                    record["observation_window_ms"] = window
                baseline_window = observation.get("baseline_observation_window_ms")
                if type(baseline_window) is int and baseline_window >= 0:
                    record["baseline_observation_window_ms"] = baseline_window
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def xss_verify_stored_tool(
    transactions: TransactionStore,
    observations: XssObservationStore,
    *,
    fixture_mode: bool = False,
) -> ToolSpec:
    """저장형 XSS의 쓰기·읽기·브라우저 증거를 연결해 판정하는 Tool."""

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        write_id = arguments["write_call_id"]
        read_id = arguments["read_call_id"]
        baseline_id = arguments.get("baseline_call_id")
        observation_id = arguments.get("observation_call_id")
        ids = [call_id for call_id in (baseline_id, write_id, read_id) if call_id is not None]
        if len(ids) != len(set(ids)):
            return ToolOutput("HTTP call IDs must be distinct", is_error=True)
        if (
            observation_id is not None
            and transactions.get(context.run_id, observation_id) is not None
        ):
            return ToolOutput("Browser and HTTP call IDs must differ", is_error=True)
        records = {call_id: transactions.get(context.run_id, call_id) for call_id in ids}
        if any(
            call_id not in context.evidence_ids
            or record is None
            or record.get("run_id") != context.run_id
            or record.get("transaction_id") != call_id
            or REFERENCE_KEY in record
            for call_id, record in records.items()
        ):
            return ToolOutput("Use successful HTTP calls from this run only", is_error=True)
        observation = (
            observations.get(context.run_id, observation_id) if observation_id is not None else None
        )
        if observation_id is not None and observation is None:
            return ToolOutput("Browser observation not found in this run", is_error=True)
        synthetic = (
            observation is not None
            and observation.get("source_kind") == "synthetic_browser_fixture"
        )
        if (
            observation_id is not None
            and observation_id not in context.evidence_ids
            and not synthetic
        ):
            return ToolOutput(
                "Use a successful browser observation call from this run", is_error=True
            )
        finding = evaluate_xss(
            records[write_id],
            records[read_id],
            records.get(baseline_id),
            observation,
            transactions.ids(context.run_id),
            observation_id if not synthetic else None,
            fixture_mode=fixture_mode,
        )
        selected = (records[write_id], records[read_id])
        related_ids = [
            call_id
            for call_id in transactions.ids(context.run_id)
            if (record := transactions.get(context.run_id, call_id)) is not None
            and any(_same_http_context(record, reference) for reference in selected)
        ]
        omitted = [call_id for call_id in related_ids if call_id not in ids]
        if omitted:
            finding = replace(
                finding,
                verdict=Verdict.REVIEW,
                reason_code="XSS_RELEVANT_HTTP_SAMPLES_OMITTED",
                rationale=(
                    "같은 요청 경로·인증 맥락에서 수집된 HTTP 기록이 판정 증거에서 빠졌습니다."
                ),
                remediation="",
                next_checks=(),
                missing_evidence=(
                    *finding.missing_evidence,
                    "관련 요청 전체의 순서·응답·상충 여부 확인: " + ", ".join(omitted),
                ),
            )
        observed_targets = (
            [(records[read_id].get("request") or {}).get("url", "")]
            if finding.verdict == Verdict.REVIEW
            else []
        )
        if observation is not None and not _browser_problem(
            records[write_id], records[read_id], observation
        ):
            observed_targets.append(observation.get("display_url", ""))
        finding = bind_xss_scan_finding(
            finding, context, variant="stored", observed_targets=observed_targets
        )
        return ToolOutput(
            json.dumps(asdict(finding), ensure_ascii=False),
            findings=(finding,),
            synthetic=synthetic,
        )

    return ToolSpec(
        name="xss_verify_stored",
        description=load_prompt("tools/xss_verify_stored/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "write_call_id": {"type": "string", "minLength": 1},
                "read_call_id": {"type": "string", "minLength": 1},
                "baseline_call_id": {"type": "string", "minLength": 1},
                "observation_call_id": {"type": "string", "minLength": 1},
            },
            "required": ["write_call_id", "read_call_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )


def _same_http_context(record: Record, reference: Record) -> bool:
    request = record.get("request") or {}
    expected = reference.get("request") or {}
    return (
        request.get("method") == expected.get("method")
        and request.get("url") == expected.get("url")
        and (_credential_headers(record) is None or _credentials_match(record, reference))
    )


def bind_xss_scan_finding(
    finding: Finding,
    context: ToolContext,
    *,
    variant: str,
    observed_targets: list[str],
    subject: Mapping[str, Any] | None = None,
) -> Finding:
    """Bind a verifier Finding to the operator's scan target only when evidence matches.

    `subject` is the verifier's Iter42 supersession stamp (`supersession.verifier_subject`),
    written to `collection["subject"]` of a finding that stays bound to what was collected.
    A scope-mismatch REVIEW names the planned target instead, so it carries no stamp."""
    if not context.scan_check and not context.scan_target:
        return _with_subject(finding, subject)
    checks = {"xss", f"{variant}_xss"}
    targets = {_canonical_target(value) for value in observed_targets}
    if context.scan_check in checks and context.scan_target and context.scan_target in targets:
        return _with_subject(
            replace(finding, check=context.scan_check, target=context.scan_target), subject,
        )
    return replace(
        finding,
        check=context.scan_check,
        target=_display_target(context.scan_target),
        remediation="",
        next_checks=(),
        verdict=Verdict.REVIEW,
        reason_code="XSS_SCAN_SCOPE_MISMATCH",
        rationale="계획한 점검 항목·대상이 수집된 XSS 표시 경로와 연결되지 않았습니다.",
        missing_evidence=(
            *finding.missing_evidence,
            "점검 요청의 XSS 유형과 실제 HTTP·브라우저 표시 경로에 일치하는 대상 URL",
        ),
    )


def _with_subject(finding: Finding, subject: Mapping[str, Any] | None) -> Finding:
    if subject is None:
        return finding
    return replace(finding, collection={**(finding.collection or {}), "subject": dict(subject)})


def _canonical_target(value: Any) -> str | None:
    safe = resolve_http_url(value)
    if not safe or urlsplit(safe).port == 0 or mask_url(safe) != safe:
        return None
    return safe


def _display_target(value: Any) -> str:
    safe = _canonical_target(value)
    if safe is None:
        return "unknown"
    parts = urlsplit(safe)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def evaluate_xss(
    write: Record,
    read: Record,
    baseline: Record | None,
    observation: Mapping[str, Any] | None,
    collected_ids: list[str],
    observation_id: str | None,
    *,
    fixture_mode: bool = False,
) -> Finding:
    """한 닉네임 표시 경로에 한정한 PASS/FAIL/REVIEW 규칙."""
    facts, missing = inspect_http_chain(write, read, collected_ids)
    http_linked = all(facts.values())
    if baseline is None:
        missing.append("변경 전 동일 조회 경로·인증 맥락의 기준값")
        baseline_linked = False
    else:
        before = inspect_baseline(baseline, write, read, collected_ids)
        baseline_linked = before["status"] == "linked"
        if not baseline_linked:
            missing.append("변경 전 기준값의 계정·세션·시각 연결")
    browser_problem = (
        _browser_problem(write, read, observation) if observation else _BROWSER_MISSING
    )
    if browser_problem:
        missing.append(browser_problem)
    evidence_items: list[EvidenceRef] = []
    for call_id in collected_ids:
        if baseline is not None and call_id == baseline["transaction_id"]:
            evidence_items.append(_http_ref(baseline, "변경 전 조회", "/response/body/text"))
        elif call_id == write["transaction_id"]:
            evidence_items.extend(
                [
                    _http_ref(write, "닉네임 쓰기 요청", "/request/body/text"),
                    _http_ref(write, "닉네임 쓰기 응답", "/response/body/text"),
                ]
            )
        elif call_id == read["transaction_id"]:
            evidence_items.append(_http_ref(read, "쓰기 이후 계정 조회", "/response/body/text"))
    if (
        observation_id is not None
        and observation is not None
        and observation.get("source_kind") == "browser_runtime"
    ):
        evidence_items.append(EvidenceRef(observation_id, "브라우저 런타임 관찰"))
    evidence = tuple(evidence_items)

    source_limit = (
        "브라우저 관찰은 합성 fixture이며 실제 대상에서 실행한 결과가 아니다."
        if observation is not None and observation.get("source_kind") == "synthetic_browser_fixture"
        else "실제 브라우저 관찰은 한 표시 경로·한 probe·기록된 관찰 시간에 한정한다."
        if observation is not None and observation.get("source_kind") == "browser_runtime"
        else "브라우저 관찰이 제공되지 않았다."
    )
    common_limit = "한 계정의 한 닉네임 표시 경로에 한정한다."
    target = (
        observation.get("display_url")
        if observation is not None and not browser_problem
        else (read.get("request") or {}).get("url")
    ) or "unknown"
    target = _display_target(target)
    synthetic = (
        observation is not None and observation.get("source_kind") == "synthetic_browser_fixture"
    )
    if fixture_mode and synthetic:
        target = f"synthetic-fixture:{target}"

    def finding(verdict: Verdict, code: str, reason: str) -> Finding:
        return Finding(
            check="xss",
            verdict=verdict,
            title=(
                "[SYNTHETIC] 닉네임 표시 경로 저장형 XSS 점검"
                if fixture_mode and synthetic
                else "닉네임 표시 경로 저장형 XSS 점검"
            ),
            target=target,
            rationale=reason,
            evidence=evidence,
            reason_code=code,
            missing_evidence=tuple(missing),
            limitations=(common_limit, source_limit),
            remediation=(
                "닉네임을 textContent로 삽입하고 불필요한 innerHTML 사용을 제거한다. "
                "HTML 출력이 필요한 위치에는 문맥별 인코딩을 적용한 뒤 같은 probe로 재검증한다."
                if verdict is Verdict.FAIL
                else "현재 확인한 텍스트 삽입 방식을 유지하고 해당 표시 경로의 회귀 테스트를 둔다."
                if verdict is Verdict.PASS
                else (
                    "표시 경로가 사용자 값을 HTML로 삽입한다면 "
                    "텍스트 삽입 또는 문맥별 인코딩을 적용한다."
                )
            ),
            next_checks=(
                "실제 브라우저 수집기로 같은 표시 경로를 재검증",
                "수정 후 같은 probe로 회귀 테스트"
                if verdict is Verdict.FAIL
                else "다른 닉네임 표시 경로는 별도로 검사"
                if verdict is Verdict.PASS
                else "누락·충돌 증거를 수집해 다시 판정",
            ),
        )

    if not http_linked or not baseline_linked or browser_problem:
        return finding(
            Verdict.REVIEW,
            "XSS_EVIDENCE_INCOMPLETE",
            "HTTP 저장·후속 조회, 변경 전 기준값, 브라우저 표시 증거의 연결이 불충분합니다.",
        )
    if synthetic:
        missing.append("실제 브라우저 수집기로 검증한 DOM 및 probe 실행 기록")
        return finding(
            Verdict.REVIEW,
            "XSS_SYNTHETIC_ONLY",
            "합성 브라우저 fixture만 있으므로 실제 대상의 XSS 여부를 확정할 수 없습니다.",
        )
    proof = classify_browser_proof(observation)
    if proof.reason_code == "XSS_BROWSER_INCOMPLETE":
        missing.append("초기 표시·새로고침과 각각 1초 이상의 브라우저 관찰 기록")
        return finding(
            Verdict.REVIEW,
            proof.reason_code,
            "브라우저 관찰이 완료되지 않아 실행 여부를 확정할 수 없습니다.",
        )
    if proof.verdict is Verdict.FAIL:
        return finding(
            Verdict.FAIL,
            proof.reason_code,
            "실제 브라우저에서 저장값의 DOM 생성과 probe 실행이 새로고침 후에도 재현됐습니다.",
        )
    if proof.verdict is Verdict.PASS:
        return finding(
            Verdict.PASS,
            proof.reason_code,
            "해당 표시 경로에서 값이 텍스트로 표시되고 "
            "관찰 시간과 새로고침 동안 실행이 관찰되지 않았습니다.",
        )
    missing.append("표시 방식과 probe 실행·비실행을 일관되게 재현한 관찰")
    return finding(
        Verdict.REVIEW, "XSS_BROWSER_CONFLICT", "브라우저 관찰이 충돌하거나 불완전합니다."
    )


def _http_ref(record: Record, label: str, field: str) -> EvidenceRef:
    request = record.get("request") or {}
    response = record.get("response") or {}
    section = request if field.startswith("/request/") else response
    if not isinstance(section.get("body"), dict) or "text" not in section["body"]:
        field = ""
    method = request.get("method") or "unknown"
    status = response.get("status")
    return EvidenceRef(
        call_id=record["transaction_id"],
        note=f"{label}: {method}, HTTP {status if status is not None else '미수신'}",
        field=field,
    )


def _browser_problem(write: Record, read: Record, observation: Mapping[str, Any] | None) -> str:
    if observation is None or observation.get("source_kind") not in {
        "synthetic_browser_fixture",
        "browser_runtime",
    }:
        return _BROWSER_MISSING
    read_body = _json_document(((read.get("response") or {}).get("body") or {}).get("text"))
    account_id = _write_account_id(write)
    read_account = _account(read_body, account_id)
    nickname = read_account.get("nickname") if read_account else None
    observed_at = _parse_time(observation.get("observed_at"))
    read_at = _sent_at(read)
    probe_id = observation.get("probe_id")
    if not (
        observation.get("source_transaction_id") == read.get("transaction_id")
        and (
            observation.get("source_kind") != "browser_runtime"
            or observation.get("write_transaction_id") == write.get("transaction_id")
        )
        and (
            observation.get("source_kind") != "browser_runtime"
            or observation.get("auth_context_id")
            == (read.get("request") or {}).get("auth_context_id")
        )
        and isinstance(account_id, str)
        and observation.get("account_id") == account_id
        and isinstance(nickname, str)
        and observation.get("observed_value") == nickname
        and isinstance(probe_id, str)
        and len(probe_id) >= 8
        and probe_id in nickname
        and _canonical_target(observation.get("display_url")) is not None
        and _origin(observation.get("display_url"))
        == _origin((read.get("request") or {}).get("url"))
        and observed_at is not None
        and read_at is not None
        and observed_at > read_at
        and observation.get("response_modified") is False
        and observation.get("devtools_injected") is False
    ):
        return "브라우저 관찰의 계정·값·표시 출처·시각 또는 무변조 조건 연결"
    return ""


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo is not None else None
    except ValueError:
        return None
