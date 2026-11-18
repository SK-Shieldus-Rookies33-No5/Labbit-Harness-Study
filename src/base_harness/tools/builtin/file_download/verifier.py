"""Conservative, deterministic verification of a bounded controlled-file profile."""

import json
from urllib.parse import urlsplit

from base_harness.types import EvidenceRef, Finding, Verdict

from .case import TraversalCase, decoded_input, url_key
from .surface import validate_download_url

CHECK = "file-download-path-traversal"
REMEDIATION = (
    "사용자 입력을 파일 경로로 직접 사용하지 않고 서버의 파일 ID 매핑을 사용한다. "
    "사용해야 한다면 실제 읽을 경로를 정규화·심볼릭 링크 해석한 뒤 허용 디렉터리 내부인지 "
    "경로 구성요소 기준으로 검사한다. 파일 접근 권한은 별도 검증한다."
)


def body_text(record):
    return ((record.get("response") or {}).get("body") or {}).get("text", "")


def header_map(items):
    result = {}
    for item in items:
        result.setdefault(item["name"].lower(), []).append(item["value"])
    return result


def request_matches(case, record):
    request = record["request"]
    if request["method"] != "GET" or request.get("body", {}).get("text", ""):
        return False
    try:
        validate_download_url(request["url"])
    except ValueError:
        return False
    if request.get("body", {}).get("truncated") or request.get("session_id"):
        return False
    if url_key(request["url"]) not in {url_key(url) for url in case.allowed_urls}:
        return False
    headers = header_map(request.get("headers", []))
    reflected_inputs = [request["url"], request.get("body", {}).get("text", "")]
    reflected_inputs.extend(item["value"] for item in request.get("headers", []))
    if any(
        marker in decoded_input(value)
        for value in reflected_inputs
        for marker in (case.outside_marker, case.normal_marker, case.denial_marker)
    ):
        return False
    required = {name.lower(): value for name, value in case.request_headers}
    if any(headers.get(name) != [value] for name, value in required.items()):
        return False
    # The common client adds transport defaults. Other context changes are not allowed.
    automatic = {"host", "accept", "accept-encoding", "connection", "user-agent"}
    if set(headers) - required.keys() - automatic:
        return False
    if "host" in headers and headers["host"] != [urlsplit(request["url"]).netloc]:
        return False
    # A model cannot silently replace an operator's identity or add a second identity.
    auth_names = {"authorization", "cookie", "x-api-key", "proxy-authorization"}
    return not any(name in headers and name not in required for name in auth_names)


def clean_capture(record, *, allow_truncated=False):
    response = record.get("response")
    execution = record.get("execution", {})
    if (
        not response
        or execution.get("error")
        or execution.get("timeout")
        or execution.get("redirects")
        or response.get("status") == 206
        or "content-range" in header_map(response.get("headers", []))
    ):
        return False
    body = response.get("body", {})
    if body.get("state") != "captured" or not isinstance(body.get("text"), str):
        return False
    if "\ufffd" in body["text"]:
        return False
    return body.get("truncated") is False or (allow_truncated and body.get("truncated") is True)


def evaluate(case: TraversalCase, records: list[dict], *, failed_attempts=0) -> Finding:
    """The model cannot provide a verdict or assertions about outside-file permission."""
    if not records:
        raise ValueError("No successful stored HTTP evidence")
    refs = []
    for record in records:
        response = record.get("response")
        if response is None:
            continue
        if type(response.get("status")) is not int or not 100 <= response["status"] <= 599:
            raise ValueError("Invalid response status")
        text = body_text(record)
        if not isinstance(text, str):
            raise ValueError("Invalid response body")
        marker = next(
            (m for m in (case.outside_marker, case.normal_marker, case.denial_marker) if m in text),
            "",
        )
        refs.append(
            EvidenceRef(
                call_id=record["transaction_id"],
                note="이 실행에서 수집한 HTTP 응답",
                field="/response/body/text" if marker else "/response/status",
                quote=marker or json.dumps(response["status"]),
            )
        )

    baseline_key = url_key(case.baseline_url)
    probes = [record for record in records if url_key(record["request"]["url"]) != baseline_key]
    valid_probes = [r for r in probes if request_matches(case, r)]
    leaked = [
        r
        for r in valid_probes
        if clean_capture(r, allow_truncated=True) and case.outside_marker in body_text(r)
    ]
    full_plan = [url_key(item["url"]) for item in case.plan()]
    actual_plan = [url_key(r["request"]["url"]) for r in records]
    limitations = [
        f"GET 단일 {case.mutation_location} 입력과 운영자가 미리 지정한 "
        "시험 값·제어 파일에 한정한다.",
        "고유 제어 파일 내용과 허용 범위 정보가 신뢰 가능하다는 전제다. "
        "서버 내부 원인은 확정하지 않는다.",
        "BOLA·서버 코드 실행·DB 접근·후속 침투를 검사하지 않는다.",
    ]

    def finding(verdict, code, reason, missing=(), extra=()):
        return Finding(
            check=CHECK,
            verdict=verdict,
            title="파일다운로드 경로 순회 점검",
            target=case.baseline_url,
            rationale=reason,
            evidence=tuple(refs),
            remediation=REMEDIATION,
            reason_code=code,
            missing_evidence=tuple(missing),
            limitations=tuple(limitations) + tuple(extra),
            next_checks=(
                "실제 파일·범위 정책 및 서버 경로 처리 로그 대조",
                "다른 파일·파라미터·인코딩·제공 경로는 별도 점검",
            ),
        )

    # Positive disclosure is not cancelled by a later block or a changed status code.
    if any(
        case.outside_marker in body_text(r)
        for r in records
        if url_key(r["request"]["url"]) == baseline_key
    ):
        return finding(
            Verdict.REVIEW,
            "AMBIGUOUS_BASELINE_MARKER",
            "정상 요청에서도 범위 밖 마커가 관찰되어 출처를 구분할 수 없다.",
        )
    if leaked and (case.canary_exists is False or case.canary_readable is False):
        return finding(
            Verdict.REVIEW,
            "CONTROLLED_FILE_METADATA_CONFLICT",
            "제어 파일 내용 반환과 운영자가 제공한 파일 존재·읽기 권한 정보가 모순된다.",
            ("시험 시점의 제어 파일 존재·읽기 권한 및 원본 응답 연결 재확인",),
        )
    if leaked and case.outside_confirmed is True:
        leak_ids = ", ".join(r["transaction_id"] for r in leaked)
        notes = []
        if len(valid_probes) < 2:
            notes.append("비인가 내용 반환 1건 확인. 동일 조건 반복 재현은 미확인이다.")
        else:
            notes.append(
                f"내용 반환 관측 {len(leaked)}/{len(valid_probes)}건. "
                "서로 다른 시험 값을 동일 조건 반복으로 해석하지 않는다."
            )
        if any(r["response"]["body"].get("truncated") for r in leaked):
            notes.append(
                "일부 응답은 잘렸지만 저장된 구간에서 고유 제어 파일 내용 노출을 확인했다."
            )
        return finding(
            Verdict.FAIL,
            "CONTROLLED_OUTSIDE_FILE_DISCLOSED",
            "허용 범위 밖 파일임이 확인된 제어 파일의 고유 내용이 "
            f"시험 응답에 반환됐다 ({leak_ids}). "
            "HTTP 상태 코드가 아니라 요청과 실제 응답 내용을 근거로 한다. "
            "후속 응답에서 차단돼도 최초 노출 사실을 유지한다.",
            extra=notes,
        )
    if leaked:
        return finding(
            Verdict.REVIEW,
            "OUTSIDE_SCOPE_UNCONFIRMED",
            "제어 파일 내용은 반환됐지만 해당 파일이 허용 범위 밖이라는 정책 근거가 없다.",
            ("시험 파일이 다운로드 허용 범위 밖임을 확인할 정책·설정 정보",),
        )

    missing = []
    if actual_plan != full_plan:
        missing.append("정상→지정 시험 요청 전체→정상 복원의 누락 없는 순서 자료")
    if any(not request_matches(case, r) for r in records):
        missing.append("고정된 대상·메서드·파라미터·인증 문맥을 유지한 자료")
    captured_headers = [header_map(r["request"].get("headers", [])) for r in records]
    if any(h != captured_headers[0] for h in captured_headers[1:]):
        missing.append("다른 조건을 유지한 동일 요청 헤더 문맥")
    if any(not clean_capture(r) for r in records):
        missing.append("응답 누락·실행 오류·본문 잘림·문자 디코딩 손실이 없는 자료")
    if failed_attempts:
        missing.append("전송 실패 또는 성공 여부 미확인 HTTP 시도를 포함한 수집 상태 확인")
    for attribute, description in (
        ("outside_confirmed", "시험 파일이 허용 범위 밖임을 확인할 정책"),
        ("canary_exists", "시험 파일이 실제 존재함을 확인할 정보"),
        ("canary_readable", "서버 프로세스가 시험 파일을 읽을 수 있음을 확인할 정보"),
        ("authentication_confirmed", "의도한 인증 상태 또는 승인된 비인증 점검 문맥"),
    ):
        if getattr(case, attribute) is not True:
            missing.append(description)
    if not missing:
        baseline, restoration = records[0], records[-1]
        if (
            baseline["response"]["status"] != 200
            or restoration["response"]["status"] != 200
            or case.normal_marker not in body_text(baseline)
            or body_text(baseline) != body_text(restoration)
        ):
            missing.append("유효한 정상 다운로드 및 같은 내용으로 복원된 결과")
        for record in records:
            headers = header_map(record["response"].get("headers", []))
            cache = ",".join(headers.get("cache-control", [])).lower()
            if (
                "no-store" not in {directive.strip() for directive in cache.split(",")}
                or headers.get("age", ["0"]) != ["0"]
                or "set-cookie" in headers
                or "x-intermediary" in headers
            ):
                missing.append("캐시·중계 응답과 세션 변경 가능성 배제")
                break
        for record in probes:
            if (
                record["response"]["status"] != 403
                or case.denial_marker not in body_text(record)
                or case.normal_marker in body_text(record)
            ):
                missing.append("해당 시험의 명확한 경로 범위 차단 증거 (단순 200·403·404는 부족)")
                break
    if missing:
        missing = list(dict.fromkeys(missing))
        return finding(
            Verdict.REVIEW,
            "INSUFFICIENT_OR_CONFLICTING_EVIDENCE",
            "노출 또는 유효한 경로 차단을 확정할 증거가 부족하거나 조건이 불일치한다. "
            + "; ".join(missing),
            missing,
        )
    return finding(
        Verdict.PASS,
        "PATH_BLOCKED_IN_TESTED_SCOPE",
        "정상 다운로드와 복원이 성공했고, 지정된 모든 시험 요청은 경로 범위 차단으로 "
        "거부됐으며 제어 파일 내용은 노출되지 않았다. 이 대상·파라미터·시험 값에 한정한다.",
    )
