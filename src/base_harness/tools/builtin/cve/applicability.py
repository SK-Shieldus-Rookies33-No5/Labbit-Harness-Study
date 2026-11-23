"""CVE applicability triage, not exploit validation.

The caller provides an advisory excerpt and observed service facts. A matching
version only creates a candidate; this tool never reports a vulnerability or
sends a request. Advisory URLs are provenance labels, not fetched or trusted.
Only plain numeric version tuples are comparable; vendor-specific versions are
left for manual review instead of guessing their order.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator

from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec

_VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){0,3}\Z")
_CVE = re.compile(r"CVE-(?:1999|20[0-9]{2})-[0-9]{4,}\Z")
_LEVEL = {"anonymous": 0, "user": 1, "admin": 2}

_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "cve_id": {"type": "string", "pattern": r"^CVE-(?:1999|20[0-9]{2})-[0-9]{4,}$"},
        "advisory": {
            "type": "object",
            "properties": {
                "source_url": {"type": "string", "minLength": 10, "maxLength": 2048},
                "product": {"type": "string", "minLength": 1, "maxLength": 120},
                "aliases": {
                    "type": "array",
                    "maxItems": 10,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1, "maxLength": 120},
                },
                "affected_ranges": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 16,
                    "items": {
                        "type": "object",
                        "properties": {
                            "introduced": {"type": "string", "maxLength": 40},
                            "fixed_exclusive": {"type": "string", "maxLength": 40},
                        },
                        "minProperties": 1,
                        "additionalProperties": False,
                    },
                },
                "required_features": {
                    "type": "array",
                    "maxItems": 20,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1, "maxLength": 80},
                },
                "required_auth_level": {"enum": ["anonymous", "user", "admin"]},
            },
            "required": ["source_url", "product", "affected_ranges"],
            "additionalProperties": False,
        },
        "observed": {
            "type": "object",
            "properties": {
                "product": {"type": "string", "minLength": 1, "maxLength": 120},
                "version": {"type": "string", "minLength": 1, "maxLength": 40},
                "feature_states": {
                    "type": "object",
                    "maxProperties": 20,
                    "propertyNames": {"maxLength": 80},
                    "additionalProperties": {"enum": ["enabled", "disabled", "unknown"]},
                },
                "reachability": {"enum": ["reachable", "not_reachable", "unknown"]},
                "auth_level": {"enum": ["anonymous", "user", "admin", "unknown"]},
                "evidence_call_ids": {
                    "type": "array",
                    "maxItems": 8,
                    "uniqueItems": True,
                    "items": {"type": "string", "minLength": 1, "maxLength": 128},
                },
            },
            "required": ["product", "version", "reachability", "auth_level", "evidence_call_ids"],
            "additionalProperties": False,
        },
    },
    "required": ["cve_id", "advisory", "observed"],
    "additionalProperties": False,
}


def _version(value: str) -> tuple[int, ...] | None:
    if not _VERSION.fullmatch(value):
        return None
    return tuple(int(part) for part in value.split("."))


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a, b = left + (0,) * (width - len(left)), right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def _ranges(
    value: list[dict[str, str]],
) -> list[tuple[tuple[int, ...] | None, tuple[int, ...] | None]] | None:
    ranges = []
    for entry in value:
        lower = _version(entry["introduced"]) if "introduced" in entry else None
        upper = _version(entry["fixed_exclusive"]) if "fixed_exclusive" in entry else None
        if ("introduced" in entry and lower is None) or (
            "fixed_exclusive" in entry and upper is None
        ):
            return None
        if lower is not None and upper is not None and _compare(lower, upper) >= 0:
            return None
        ranges.append((lower, upper))
    return ranges


def _source_is_https(value: str) -> bool:
    try:
        url = urlsplit(value)
        _ = url.port
    except ValueError:
        return False
    return (
        url.scheme == "https"
        and bool(url.hostname)
        and url.username is None
        and url.password is None
        and not url.fragment
        and not url.query
    )


def _evidence_has_version(
    store: TransactionStore,
    context: ToolContext,
    ids: list[str],
    product: str,
    version: str,
) -> bool:
    if not ids or any(call_id not in context.evidence_ids for call_id in ids):
        return False
    for call_id in ids:
        record = store.get(context.run_id, call_id)
        if not isinstance(record, dict):
            continue
        response = record.get("response") or {}
        if not isinstance(response, dict):
            continue
        body = response.get("body") or {}
        if not isinstance(body, dict):
            continue
        headers = response.get("headers") or []
        if not (
            isinstance(response.get("status"), int)
            and 200 <= response["status"] < 400
            and body.get("state") == "captured"
            and body.get("truncated") is False
            and isinstance(body.get("text"), str)
        ):
            continue
        values = [body["text"]]
        if isinstance(headers, list):
            values.extend(
                header.get("value", "")
                for header in headers
                if isinstance(header, dict) and isinstance(header.get("value"), str)
            )
        evidence = "\n".join(values)
        version_pattern = re.compile(rf"(?<![0-9.]){re.escape(version)}(?![0-9.])")
        product_pattern = re.compile(rf"(?<![\w]){re.escape(product)}(?![\w])", re.IGNORECASE)
        if version_pattern.search(evidence) and product_pattern.search(evidence):
            return True
    return False


def _result(
    cve_id: str,
    status: str,
    reason_code: str,
    *,
    source_url: str,
    evidence_refs: list[str],
    missing: list[str] | None = None,
    notes: list[str] | None = None,
) -> ToolOutput:
    return ToolOutput(
        json.dumps(
            {
                "cve_id": cve_id,
                "applicability": status,
                "reason_code": reason_code,
                "advisory_source_url": source_url,
                "advisory_source_verified": False,
                "evidence_refs": evidence_refs,
                "missing_evidence": missing or [],
                "notes": notes or [],
                "exploit_verified": False,
                "vulnerability_verdict": "REVIEW",
            },
            ensure_ascii=False,
        )
    )


def cve_applicability_tool(store: TransactionStore) -> ToolSpec:
    """Classify a version/configuration match without claiming exploitation."""
    validator = Draft202012Validator(_SCHEMA)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if not validator.is_valid(arguments):
            return ToolOutput("invalid CVE applicability input", is_error=True)
        cve_id = arguments["cve_id"]
        advisory, observed = arguments["advisory"], arguments["observed"]
        source = advisory["source_url"]
        ids = observed["evidence_call_ids"]

        def review(code: str, missing: list[str]) -> ToolOutput:
            return _result(
                cve_id,
                "review",
                code,
                source_url=source,
                evidence_refs=ids,
                missing=missing,
            )

        if not _CVE.fullmatch(cve_id) or not _source_is_https(source):
            return review("CVE_ADVISORY_SOURCE_INVALID", ["유효한 CVE 식별자와 HTTPS 권고문 출처"])
        version = _version(observed["version"])
        ranges = _ranges(advisory["affected_ranges"])
        if version is None or ranges is None:
            return review(
                "CVE_VERSION_ORDER_UNCERTAIN",
                ["비교 가능한 숫자형 버전 및 모순 없는 영향 범위; 벤더식 버전은 수동 검토"],
            )
        if not _evidence_has_version(store, context, ids, observed["product"], observed["version"]):
            return review(
                "CVE_PRODUCT_VERSION_EVIDENCE_MISSING",
                ["같은 실행의 완전한 HTTP 응답에 함께 나타난 제품·버전 증거"],
            )
        products = {advisory["product"].strip().casefold()}
        products.update(alias.strip().casefold() for alias in advisory.get("aliases", []))
        if observed["product"].strip().casefold() not in products:
            return _result(
                cve_id,
                "not_applicable",
                "CVE_PRODUCT_MISMATCH",
                source_url=source,
                evidence_refs=ids,
                notes=["이 실행에서 식별된 제품명과 권고문의 제품명이 일치하지 않음"],
            )
        affected = any(
            (lower is None or _compare(version, lower) >= 0)
            and (upper is None or _compare(version, upper) < 0)
            for lower, upper in ranges
        )
        if not affected:
            return _result(
                cve_id,
                "not_applicable",
                "CVE_VERSION_OUTSIDE_AFFECTED_RANGE",
                source_url=source,
                evidence_refs=ids,
                notes=["제공된 영향 범위 기준이며 백포트·벤더 패치 여부는 별도 확인"],
            )
        states = observed.get("feature_states", {})
        required = advisory.get("required_features", [])
        if any(states.get(name) == "disabled" for name in required):
            # Feature states are caller-supplied. Without a bound configuration
            # artifact, treating "disabled" as a negative proof can hide a CVE.
            return review(
                "CVE_REQUIRED_FEATURE_DISABLED_UNVERIFIED",
                ["필수 기능이 실제로 비활성화됐음을 보여 주는 설정·런타임 근거"],
            )
        missing: list[str] = []
        if any(states.get(name) != "enabled" for name in required):
            missing.append("필수 기능의 활성화 상태")
        if observed["reachability"] != "reachable":
            missing.append("영향 기능의 실제 도달성")
        required_auth = advisory.get("required_auth_level", "anonymous")
        observed_auth = observed["auth_level"]
        if observed_auth == "unknown" or _LEVEL[observed_auth] < _LEVEL[required_auth]:
            missing.append("필요한 테스트 계정과 권한")
        if missing:
            return review("CVE_PREREQUISITES_UNCONFIRMED", missing)
        return _result(
            cve_id,
            "candidate",
            "CVE_CONDITIONS_MATCH_CANDIDATE_ONLY",
            source_url=source,
            evidence_refs=ids,
            notes=[
                "권고문은 이 도구에서 열람·검증하지 않음",
                "취약점 확정에는 별도의 안전한 재현 증거가 필요",
            ],
        )

    return ToolSpec(
        name="cve_applicability",
        description=(
            "Offline, conservative CVE applicability triage from an advisory range and "
            "same-run HTTP version evidence. Returns candidate/not_applicable/review only; "
            "never verifies an exploit or sends a request."
        ),
        parameters=_SCHEMA,
        handler=handler,
    )
