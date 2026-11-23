"""Evidence-backed planning and conservative review of observed downloads."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from base_harness.types import EvidenceRef, Finding, Verdict

from .case import decoded_input, url_key
from .surface import inspect_download_url
from .verifier import CHECK, REMEDIATION

_PROBE = re.compile(r"[A-Za-z0-9_./\\%-]{1,2048}\Z")


@dataclass(frozen=True)
class TraversalProfile:
    """Operator-chosen target, independent of a site's parameter names."""

    target_path: str
    max_depth: int = 4
    expected_markers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.target_path, str)
            or not self.target_path.startswith("/")
            or not self.target_path.lstrip("/")
            or not _PROBE.fullmatch(self.target_path)
            or ".." in self.target_path.split("/")
            or not isinstance(self.max_depth, int)
            or isinstance(self.max_depth, bool)
            or not 1 <= self.max_depth <= 6
            or not isinstance(self.expected_markers, tuple)
            or len(self.expected_markers) > 4
            or any(not isinstance(m, str) or not 4 <= len(m) <= 128 for m in self.expected_markers)
            or len(set(self.expected_markers)) != len(self.expected_markers)
        ):
            raise ValueError("Invalid bounded file-download traversal profile")

    def probes(self) -> tuple[str, ...]:
        relative = self.target_path.lstrip("/")
        values = [self.target_path]
        values.extend("../" * depth + relative for depth in range(1, self.max_depth + 1))
        values.append("....////" * self.max_depth + relative)
        return tuple(values)


def _headers(record: dict) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for item in (record.get("response") or {}).get("headers", []):
        result.setdefault(item["name"].lower(), []).append(item["value"])
    return result


def is_download_response(record: dict) -> bool:
    response = record.get("response") or {}
    if response.get("status") != 200 or response.get("body", {}).get("state") != "captured":
        return False
    headers = _headers(record)
    disposition = " ".join(headers.get("content-disposition", [])).lower()
    media = " ".join(headers.get("content-type", [])).split(";", 1)[0].lower().strip()
    return (
        "attachment" in disposition
        or "filename=" in disposition
        or media in {"application/pdf", "application/octet-stream", "application/zip"}
        or media.startswith("image/")
    )


@dataclass(frozen=True)
class ObservedDownloadCase:
    baseline_transaction_id: str
    baseline_url: str
    mutation_location: str
    parameter: str
    probe_values: tuple[str, ...]
    auth_context_id: str | None = None
    profile: TraversalProfile | None = None

    @classmethod
    def from_record(
        cls,
        record: dict,
        *,
        location: str,
        parameter: str,
        probe_values: list[str],
        profile: TraversalProfile | None = None,
    ) -> ObservedDownloadCase:
        request = record["request"]
        url = request["url"]
        if request.get("method") != "GET" or not is_download_response(record):
            raise ValueError("A successful observed GET download is required")
        points = inspect_download_url(url)
        if (location, parameter) not in {(p.location, p.parameter) for p in points}:
            raise ValueError("Select a file input from the observed download URL")
        baseline = (
            next(v for k, v in parse_qsl(urlsplit(url).query) if k == parameter)
            if location == "query"
            else parameter
        )
        baseline_parts = [part for part in re.split(r"[/\\]", baseline) if part not in {"", "."}]

        def derived_from_baseline(value: str) -> bool:
            parts = [
                part for part in re.split(r"[/\\]", decoded_input(value)) if part not in {"", "."}
            ]
            while parts and parts[0] == "..":
                parts.pop(0)
            return bool(baseline_parts) and parts == baseline_parts

        if (
            not isinstance(probe_values, list)
            or not 1 <= len(probe_values) <= 8
            or any(
                not isinstance(value, str) or not _PROBE.fullmatch(value) for value in probe_values
            )
            or len(set(probe_values)) != len(probe_values)
            or any(
                "%" in decoded_input(value)
                or not _PROBE.fullmatch(decoded_input(value))
                or re.search(r"%(?![0-9A-Fa-f]{2})", value)
                or (profile is None and not derived_from_baseline(value))
                for value in probe_values
            )
            or (profile is not None and tuple(probe_values) != profile.probes())
        ):
            raise ValueError("Use 1..8 bounded variations of the observed file value")
        if baseline in probe_values:
            raise ValueError("A probe must differ from the observed file value")
        auth_id = request.get("auth_context_id")
        if auth_id is not None and (not isinstance(auth_id, str) or not auth_id):
            raise ValueError("Invalid authentication context")
        return cls(
            record["transaction_id"],
            url,
            location,
            parameter,
            tuple(probe_values),
            auth_id,
            profile,
        )

    def probe_url(self, value: str) -> str:
        parts = urlsplit(self.baseline_url)
        if self.mutation_location == "query":
            pairs = [(k, value if k == self.parameter else v) for k, v in parse_qsl(parts.query)]
            return urlunsplit(parts._replace(query=urlencode(pairs)))
        segments = parts.path.split("/")
        segments[segments.index(self.parameter)] = quote(value, safe="")
        return urlunsplit(parts._replace(path="/".join(segments)))

    def plan(self) -> list[dict]:
        urls = [
            self.baseline_url,
            *(self.probe_url(v) for v in self.probe_values),
            self.baseline_url,
        ]
        roles = ["baseline", *("probe" for _ in self.probe_values), "restoration"]
        return [
            {
                "role": role,
                "url": url,
                "method": "GET",
                "headers": {"Cache-Control": "no-cache"},
                **({"auth_context_id": self.auth_context_id} if self.auth_context_id else {}),
            }
            for role, url in zip(roles, urls, strict=True)
        ]

    @property
    def allowed_urls(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item["url"] for item in self.plan()))


def evaluate_observed(
    case: ObservedDownloadCase, records: list[dict], failed_attempts: int
) -> Finding:
    """Ordinary downloads provide observations, not proof of an outside-root file."""
    if not records:
        raise ValueError("No successful stored HTTP evidence")
    refs = []
    summaries = []
    signatures = []
    for index, record in enumerate(records):
        response = record["response"]
        status = response["status"]
        body = response["body"]
        media = ",".join(_headers(record).get("content-type", []))
        media = media.split(";", 1)[0].strip().lower()
        if not re.fullmatch(r"[A-Za-z0-9.+-]+/[A-Za-z0-9.+-]+", media):
            media = "unknown"
        size = body.get("bytes")
        size = size if type(size) is int and size >= 0 else None
        signatures.append((status, size, media))
        summaries.append(
            f"{index + 1}: status={status}, bytes={size if size is not None else 'unknown'}, "
            f"content_type={media}"
        )
        refs.append(
            EvidenceRef(
                call_id=record["transaction_id"],
                note="관찰된 다운로드 HTTP 상태",
                field="/response/status",
                quote=json.dumps(status),
            )
        )
        if size is not None:
            refs.append(
                EvidenceRef(
                    call_id=record["transaction_id"],
                    note="관찰된 다운로드 응답 크기",
                    field="/response/body/bytes",
                    quote=json.dumps(size),
                )
            )
    expected_urls = [case.baseline_url, *(item["url"] for item in case.plan())]
    actual_urls = [record["request"]["url"] for record in records]
    missing = [
        "설정한 대상 파일의 내용 마커가 변형 응답에만 나타난 자료"
        if case.profile else "허용 범위 밖 제어 파일 및 해당 파일 내용의 신뢰 가능한 확인 자료"
    ]
    if actual_urls != expected_urls or failed_attempts:
        missing.append("관찰된 다운로드와 정상→시험→복원 요청의 완전한 순서 자료")
    elif len(signatures) >= 2 and signatures[1] != signatures[-1]:
        missing.append("정상 재요청과 복원 응답의 상태·크기·Content-Type 일치")
    if any(record["request"].get("auth_context_id") != case.auth_context_id for record in records):
        missing.append("모든 요청에서 동일한 인증 문맥")
    if any(record["response"]["body"].get("truncated") for record in records):
        missing.append("잘리지 않은 다운로드 응답")
    if any(
        url_key(url) not in {url_key(item) for item in case.allowed_urls} for url in actual_urls
    ):
        missing.append("계획한 다운로드 URL에 해당하는 증거")
    if (
        case.profile is not None
        and len(case.profile.expected_markers) >= 2
        and actual_urls == expected_urls
        and not failed_attempts
        and signatures[1] == signatures[-1]
        and records[1]["response"]["body"].get("text")
        == records[-1]["response"]["body"].get("text")
        and all(not record["response"]["body"].get("truncated") for record in records)
        and all(
            record["request"].get("auth_context_id") == case.auth_context_id for record in records
        )
    ):
        normal = "".join(
            record["response"]["body"].get("text") or ""
            for record in (records[0], records[1], records[-1])
        )
        markers = case.profile.expected_markers
        if not any(marker in normal for marker in markers):
            for record in records[2:-1]:
                body = record["response"]["body"]
                text = body.get("text") or ""
                if (
                    record["response"]["status"] == 200
                    and body.get("state") == "captured"
                    and all(marker in text for marker in markers)
                    and not any(marker in record["request"]["url"] for marker in markers)
                ):
                    return Finding(
                        check=CHECK,
                        verdict=Verdict.FAIL,
                        title="요청한 파일 내용 노출 확인",
                        target=case.baseline_url,
                        rationale=(
                            "변형 요청 응답에 설정된 내용 마커가 함께 있으며 "
                            "정상 요청과 복원 요청에는 없다."
                        ),
                        evidence=tuple(refs)
                        + tuple(
                            EvidenceRef(
                                call_id=record["transaction_id"],
                                note="설정된 파일 내용 마커",
                                field="/response/body/text",
                                quote=marker,
                            )
                            for marker in markers
                        ),
                        remediation=REMEDIATION,
                        reason_code="TRAVERSAL_TARGET_CONTENT_OBSERVED",
                        limitations=("설정한 대상 파일 및 관측한 다운로드 입력에 한정한다.",),
                    )
    return Finding(
        check=CHECK,
        verdict=Verdict.REVIEW,
        title="관찰된 파일 다운로드 경로 점검",
        target=case.baseline_url,
        rationale=(
            "수집 순서별 응답 메타데이터: " + "; ".join(summaries) + ". "
            "설정한 내용 마커와 안정적인 정상 응답이 확인되지 않아 "
            "파일 노출이나 경로 차단을 확정할 수 없다."
        ),
        evidence=tuple(refs),
        remediation=REMEDIATION,
        reason_code=(
            "TRAVERSAL_CONTENT_INCONCLUSIVE"
            if case.profile
            else "OBSERVED_DOWNLOAD_REQUIRES_CONTROLLED_FILE"
        ),
        missing_evidence=tuple(missing),
        limitations=(
            "관찰된 GET 다운로드 한 경로와 지정한 시험 값에 한정한다.",
            "상태·크기·Content-Type 비교는 파일 내용 동일성이나 서버 경로 정책의 증거가 아니다.",
        ),
        next_checks=("응답 본문과 서버의 파일 선택·경로 검사를 수동 확인",),
    )
