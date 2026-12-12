"""Evidence-backed planning and conservative review of observed downloads."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from base_harness.types import EvidenceRef, Finding, Verdict

from .case import decoded_input, url_key
from .signatures import signature_for
from .surface import MutationPoint, inspect_download_url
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

    @property
    def target_name(self) -> str:
        """The final component of the configured target, empty for a directory target."""
        return self.target_path.rsplit("/", 1)[1]

    def directory_probes(self, observed_directory: str) -> tuple[str, ...]:
        """Directory values that, joined with `target_name`, address the configured target.

        Used when an observed download splits the file path into a directory input and a
        filename input. The same bounded depths as `probes()` are used, so a coupled plan
        never sends more probes than a single-input plan. A trailing separator is kept only
        when the observed directory value has one, mirroring how the server joins the two.
        """
        head = self.target_path.rsplit("/", 1)[0]
        relative = head.lstrip("/")
        raw = [
            head or "/",
            *("../" * depth + relative for depth in range(1, self.max_depth + 1)),
            "....////" * self.max_depth + relative,
        ]
        trailing = observed_directory.endswith(("/", "\\"))
        values = []
        for value in raw:
            if trailing and not value.endswith("/"):
                value += "/"
            elif not trailing and value != "/":
                value = value.rstrip("/") or "/"
            values.append(value)
        return tuple(dict.fromkeys(values))

    def plan_size(self) -> dict[str, int]:
        """Deterministic request counts for one observed selector, before any request is sent.

        `planned_send_count` is what a worker sends after the observed GET (baseline, probes,
        restoration); `required_http_evidence_count` adds the observed GET the verifier needs.
        Both a single-input plan and a coupled directory+filename plan use these counts.
        """
        probes = len(self.probes())
        return {
            "probe_count": probes,
            "planned_send_count": probes + 2,
            "required_http_evidence_count": probes + 3,
        }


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


def coupled_filename_input(
    points: tuple[MutationPoint, ...], parameter: str, profile: TraversalProfile | None
) -> tuple[str, str, str] | None:
    """(filename input, target name, observed filename) for a coupled directory+filename plan.

    Only when the selected query input is directory-shaped and exactly one other query input
    is filename-shaped: substituting the whole target into the directory alone would make the
    server read `<probe>/<observed filename>`, which can never be the configured target.
    """
    if profile is None or not profile.target_name:
        return None
    selected = next(
        (p for p in points if p.location == "query" and p.parameter == parameter), None
    )
    if selected is None or selected.basis != "path-shaped value":
        return None
    names = [
        p for p in points
        if p.location == "query" and p.basis == "filename-shaped value"
        and p.parameter != parameter
    ]
    if len(names) != 1 or not _PROBE.fullmatch(profile.target_name):
        return None
    return names[0].parameter, profile.target_name, names[0].baseline_value


def describe_selector(location: str, parameter: str, baseline_url: str) -> str:
    """A model- and report-visible selector label; path segment values are not shown."""
    if location == "query":
        return f"query 매개변수 '{parameter}'"
    index = urlsplit(baseline_url).path.split("/").index(parameter)
    return f"경로 세그먼트 #{index}"


def bounded_input_value(value: object) -> bool:
    """The raw and decoded checks every value a plan writes into an observed input must pass."""
    return (
        isinstance(value, str)
        and _PROBE.fullmatch(value) is not None
        and "%" not in decoded_input(value)
        and _PROBE.fullmatch(decoded_input(value)) is not None
        and re.search(r"%(?![0-9A-Fa-f]{2})", value) is None
    )


def _tested_and_untested(case: ObservedDownloadCase) -> tuple[str, tuple[str, ...]]:
    tested = describe_selector(case.mutation_location, case.parameter, case.baseline_url)
    if case.companion_parameter is not None:
        tested += (
            f" (함께 설정 대상 파일명으로 바꾼 query 매개변수 '{case.companion_parameter}')"
        )
    try:
        points = inspect_download_url(case.baseline_url)
    except ValueError:
        return tested, ()
    untested = tuple(
        describe_selector(point.location, point.parameter, case.baseline_url)
        + (
            "(설정 대상 파일명으로만 함께 바꿨고 자체 경로 변형 값은 보내지 않음)"
            if point.location == "query" and point.parameter == case.companion_parameter
            else ""
        )
        for point in points
        if (point.location, point.parameter) != (case.mutation_location, case.parameter)
    )
    return tested, untested


@dataclass(frozen=True)
class ObservedDownloadCase:
    baseline_transaction_id: str
    baseline_url: str
    mutation_location: str
    parameter: str
    probe_values: tuple[str, ...]
    auth_context_id: str | None = None
    profile: TraversalProfile | None = None
    # A filename-shaped query input set to the configured target's name in every probe, when
    # the mutated input is a directory-shaped query value (coupled directory+filename plan).
    companion_parameter: str | None = None
    companion_value: str | None = None

    @classmethod
    def from_record(
        cls,
        record: dict,
        *,
        location: str,
        parameter: str,
        probe_values: list[str] | None,
        profile: TraversalProfile | None = None,
    ) -> ObservedDownloadCase:
        """Validate one observed selector; with `profile`, `probe_values` may be None so the
        profile's bounded values (single or coupled) are generated here."""
        request = record["request"]
        url = request["url"]
        if request.get("method") != "GET" or not is_download_response(record):
            raise ValueError("A successful observed GET download is required")
        points = inspect_download_url(url)
        if (location, parameter) not in {(p.location, p.parameter) for p in points}:
            raise ValueError("Select a file input from the observed download URL")
        companion = (
            coupled_filename_input(points, parameter, profile)
            if profile is not None and location == "query"
            else None
        )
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

        if profile is not None:
            expected = (
                profile.directory_probes(baseline) if companion is not None else profile.probes()
            )
            if probe_values is None:
                probe_values = list(expected)
        else:
            expected = None
        if (
            not isinstance(probe_values, list)
            or not 1 <= len(probe_values) <= 8
            or any(not bounded_input_value(value) for value in probe_values)
            or len(set(probe_values)) != len(probe_values)
            or any(
                profile is None and not derived_from_baseline(value) for value in probe_values
            )
            or (expected is not None and tuple(probe_values) != expected)
            # A coupled plan mutates two inputs; both pass the same decoded-value checks.
            or (companion is not None and not bounded_input_value(companion[1]))
        ):
            raise ValueError("Use 1..8 bounded variations of the observed file value")
        # A coupled probe also changes the filename input, so it differs from the observed
        # request even when a directory value happens to equal the observed directory.
        if baseline in probe_values and (companion is None or companion[2] == companion[1]):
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
            companion[0] if companion is not None else None,
            companion[1] if companion is not None else None,
        )

    @property
    def selector(self) -> dict:
        """The public selector this case mutates, in file_download_plan argument form."""
        if self.mutation_location == "query":
            result: dict = {"mutation_location": "query", "parameter": self.parameter}
        else:
            result = {
                "mutation_location": "path_segment",
                "path_segment_index": urlsplit(self.baseline_url).path.split("/").index(
                    self.parameter
                ),
            }
        if self.companion_parameter is not None:
            result["coupled_parameter"] = self.companion_parameter
        return result

    def probe_url(self, value: str) -> str:
        parts = urlsplit(self.baseline_url)
        if self.mutation_location == "query":
            pairs = [
                (
                    k,
                    value if k == self.parameter
                    else self.companion_value if k == self.companion_parameter
                    and self.companion_value is not None
                    else v,
                )
                # Unrelated blank fields stay in the request, as in the observed URL.
                for k, v in parse_qsl(parts.query, keep_blank_values=True)
            ]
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


def _content_observed(
    case: ObservedDownloadCase,
    refs: list[EvidenceRef],
    record: dict,
    quotes: tuple[str, ...],
    tested: str,
    selector_limit: str,
    reason: str,
    note: str,
    extra_limitations: tuple[str, ...],
) -> Finding:
    """FAIL for target-file content seen in one probe response only. `quotes` are operator
    markers or a signature's fixed anchors, never text copied out of the response."""
    return Finding(
        check=CHECK,
        verdict=Verdict.FAIL,
        title="요청한 파일 내용 노출 확인",
        target=case.baseline_url,
        rationale=f"시험한 입력: {tested}. {reason}",
        evidence=tuple(refs)
        + tuple(
            EvidenceRef(
                call_id=record["transaction_id"],
                note=note,
                field="/response/body/text",
                quote=quote,
            )
            for quote in quotes
        ),
        remediation=REMEDIATION,
        reason_code="TRAVERSAL_TARGET_CONTENT_OBSERVED",
        limitations=(
            "설정한 대상 파일 및 관측한 다운로드 입력에 한정한다.",
            selector_limit,
            *extra_limitations,
        ),
    )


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
    tested, untested = _tested_and_untested(case)
    selector_limit = f"시험한 입력은 {tested}에 한정한다."
    sibling_checks = tuple(
        f"같은 다운로드의 미시험 입력 {label}은 별도 계획으로 확인" for label in untested
    )
    expected_urls = [case.baseline_url, *(item["url"] for item in case.plan())]
    actual_urls = [record["request"]["url"] for record in records]
    missing = [
        "설정한 대상 파일의 내용 마커나 내장 형식 서명이 변형 응답에만 나타난 자료"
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
    markers = case.profile.expected_markers if case.profile is not None else ()
    file_signature = signature_for(case.profile.target_path) if case.profile is not None else None
    if case.profile is not None and file_signature is None and len(markers) < 2:
        missing.append(
            "내장 형식 서명이 없는 대상 파일은 서로 다른 내용 마커 2개 이상 설정 필요"
        )
    if (
        case.profile is not None
        and (len(markers) >= 2 or file_signature is not None)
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
        normals = (records[0], records[1], records[-1])
        normal = "".join(record["response"]["body"].get("text") or "" for record in normals)
        # Operator markers are substrings: the whole set must appear in a probe only, and never
        # in a normal response or the probe URL (a reflection).
        markers_usable = len(markers) >= 2 and not any(marker in normal for marker in markers)
        # A built-in signature recognises the whole body by the target file's grammar, so no
        # normal response may already be such a file (BUG-11).
        signature_usable = file_signature is not None and all(
            file_signature.match(record["response"]["body"].get("text")) is None
            for record in normals
        )
        baseline_text = records[1]["response"]["body"].get("text")
        for record in records[2:-1]:
            body = record["response"]["body"]
            text = body.get("text") or ""
            if record["response"]["status"] != 200 or body.get("state") != "captured":
                continue
            if (
                markers_usable
                and all(marker in text for marker in markers)
                and not any(marker in record["request"]["url"] for marker in markers)
            ):
                return _content_observed(
                    case, refs, record, markers, tested, selector_limit,
                    "변형 요청 응답에 설정된 내용 마커가 함께 있으며 "
                    "정상 요청과 복원 요청에는 없다.",
                    "설정된 파일 내용 마커",
                    (),
                )
            anchors = file_signature.match(text) if signature_usable else None
            if anchors is not None and text != baseline_text:
                return _content_observed(
                    case, refs, record, anchors, tested, selector_limit,
                    f"변형 요청 응답 본문 전체가 설정한 대상 파일의 내장 형식 서명"
                    f"({file_signature.label})과 일치하며 정상 요청과 복원 요청은 일치하지 않는다.",
                    "내장 형식 서명의 고정 기준 문자열",
                    (
                        "내장 서명은 본문의 모든 줄이 대상 파일 형식인지 검사한다. "
                        "증거 인용은 고정 기준 문자열만 쓰고 파일 내용은 옮기지 않는다.",
                    ),
                )
    return Finding(
        check=CHECK,
        verdict=Verdict.REVIEW,
        title="관찰된 파일 다운로드 경로 점검",
        target=case.baseline_url,
        rationale=(
            f"시험한 입력: {tested}. "
            "수집 순서별 응답 메타데이터: " + "; ".join(summaries) + ". "
            "설정한 내용 마커나 대상 파일 내장 형식 서명과 안정적인 정상 응답이 확인되지 않아 "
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
            selector_limit,
        ),
        next_checks=("응답 본문과 서버의 파일 선택·경로 검사를 수동 확인", *sibling_checks),
    )
