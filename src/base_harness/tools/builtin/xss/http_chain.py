"""Inspect the HTTP write/read chain for stored XSS without registering a duplicate tool."""

import json
import re
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from base_harness.tools.transactions import Record
from base_harness.tools.urls import resolve_http_url


def inspect_http_chain(
    write: Record, read: Record, collected_ids: list[str]
) -> tuple[dict[str, bool], list[str]]:
    """지원하는 닉네임 JSON 응답 형식에서 확인 가능한 사실만 추출한다."""
    write_request, read_request = write.get("request") or {}, read.get("request") or {}
    write_response, read_response = write.get("response") or {}, read.get("response") or {}
    write_input = _json_document((write_request.get("body") or {}).get("text"))
    write_body = _json_document((write_response.get("body") or {}).get("text"))
    read_body = _json_document((read_response.get("body") or {}).get("text"))
    account_id = _write_account_id(write)
    nickname = write_input.get("nickname") if isinstance(write_input, dict) else None
    read_account = _account(read_body, account_id)
    sent_write = _sent_at(write)
    sent_read = _sent_at(read)
    facts = {
        "methods_post_then_get": (
            write_request.get("method") == "POST" and read_request.get("method") == "GET"
        ),
        "same_origin": _origin(write_request.get("url")) == _origin(read_request.get("url"))
        and _origin(write_request.get("url")) is not None,
        "matching_credentials": _credentials_match(write, read),
        "same_account_route": _same_account_route(
            write_request.get("url"), read_request.get("url"), account_id
        ),
        "successful_responses": _success(write_response) and _success(read_response),
        "transport_clean": all(
            not (record.get("execution") or {}).get("error")
            and not (record.get("execution") or {}).get("timeout")
            for record in (write, read)
        ),
        "complete_json_bodies": (
            (write_request.get("body") or {}).get("state") == "captured"
            and (write_request.get("body") or {}).get("truncated") is False
            and isinstance(write_input, dict)
            and isinstance(write_body, dict)
            and isinstance(read_body, dict)
            and _complete_json(write_response)
            and _complete_json(read_response)
        ),
        "write_response_matches_input": (
            isinstance(account_id, str)
            and bool(account_id)
            and isinstance(nickname, str)
            and bool(nickname)
            and write_body.get("nickname") == nickname
        )
        if isinstance(write_body, dict)
        else False,
        "same_account": read_account is not None,
        "same_nickname": (
            read_account is not None
            and isinstance(nickname, str)
            and bool(nickname)
            and read_account.get("nickname") == nickname
        ),
        "read_after_write": (
            sent_write is not None
            and sent_read is not None
            and sent_read > sent_write
            and collected_ids.index(write["transaction_id"])
            < collected_ids.index(read["transaction_id"])
        ),
    }
    reasons = {
        "methods_post_then_get": "별칭 POST와 계정 GET 기록",
        "same_origin": "동일 출처의 쓰기·읽기 기록",
        "matching_credentials": "동일한 쓰기·조회 인증 근거",
        "same_account_route": "동일 계정·고객 경로의 별칭 쓰기와 목록 조회",
        "successful_responses": "두 요청의 성공 응답",
        "transport_clean": "전송 오류·Timeout이 없는 기록",
        "complete_json_bodies": "잘리지 않은 JSON 요청·응답 본문",
        "write_response_matches_input": "입력값과 계정 ID가 일치하는 쓰기 응답",
        "same_account": "같은 계정의 후속 조회",
        "same_nickname": "같은 별칭 값의 후속 조회",
        "read_after_write": "쓰기 이후에 수집된 읽기 기록",
    }
    return facts, [description for key, description in reasons.items() if not facts[key]]


def inspect_baseline(
    baseline: Record, write: Record, read: Record, collected_ids: list[str]
) -> dict[str, Any]:
    """같은 조회 경로의 변경 전 값인지 확인한다. 원인 관계를 확정하지는 않는다."""
    write_input = _json_document(((write.get("request") or {}).get("body") or {}).get("text"))
    baseline_response = baseline.get("response") or {}
    baseline_body = _json_document((baseline_response.get("body") or {}).get("text"))
    account_id = _write_account_id(write)
    baseline_account = _account(baseline_body, account_id)
    input_nickname = write_input.get("nickname") if isinstance(write_input, dict) else None
    baseline_nickname = baseline_account.get("nickname") if baseline_account else None
    baseline_request = baseline.get("request") or {}
    read_request = read.get("request") or {}
    facts = {
        "same_read_endpoint": (
            baseline_request.get("method") == read_request.get("method") == "GET"
            and baseline_request.get("url") == read_request.get("url")
        ),
        "same_auth_context": _credentials_match(baseline, read),
        "complete_successful_response": (
            _success(baseline_response)
            and _complete_json(baseline_response)
            and isinstance(baseline_body, dict)
            and not (baseline.get("execution") or {}).get("error")
            and not (baseline.get("execution") or {}).get("timeout")
        ),
        "same_account": baseline_account is not None,
        "different_nickname_before_write": (
            isinstance(baseline_nickname, str)
            and isinstance(input_nickname, str)
            and baseline_nickname != input_nickname
        ),
        "collected_before_write": _ordered_before(baseline, write, collected_ids),
    }
    return {"status": "linked" if all(facts.values()) else "incomplete", "facts": facts}


def inspect_identity_pair(
    write_identity: Record,
    read_identity: Record,
    write: Record,
    read: Record,
    collected_ids: list[str],
) -> dict[str, Any]:
    """서버의 /me 역할 주장을 각 요청의 동일 인증 헤더에 연결한다."""
    write_role, write_subject = _identity_fields(write_identity)
    read_role, read_subject = _identity_fields(read_identity)
    facts = {
        "write_identity_response_valid": write_role is not None,
        "read_identity_response_valid": read_role is not None,
        "write_credentials_match": _credentials_match(write_identity, write),
        "read_credentials_match": _credentials_match(read_identity, read),
        "write_identity_precedes_request": _ordered_before(write_identity, write, collected_ids),
        "read_identity_precedes_request": _ordered_before(read_identity, read, collected_ids),
        "same_origin": (
            _origin((write_identity.get("request") or {}).get("url"))
            == _origin((write.get("request") or {}).get("url"))
            == _origin((read_identity.get("request") or {}).get("url"))
            == _origin((read.get("request") or {}).get("url"))
            and _origin((write.get("request") or {}).get("url")) is not None
        ),
    }
    linked = all(facts.values())
    return {
        "status": "linked" if linked else "incomplete",
        "facts": facts,
        "write_role_claim": write_role if linked else None,
        "read_role_claim": read_role if linked else None,
        "roles_differ": write_role != read_role if linked else None,
        "subjects_differ": write_subject != read_subject if linked else None,
        "interpretation": (
            "Server-reported /me roles tied to captured credentials; privileges unverified"
        ),
    }


def _identity_fields(record: Record) -> tuple[str | None, str | None]:
    request = record.get("request") or {}
    response = record.get("response") or {}
    try:
        path = urlsplit(request.get("url") or "").path.rstrip("/")
    except ValueError:
        return None, None
    if (
        request.get("method") != "GET"
        or not path.endswith("/me")
        or not _success(response)
        or not _complete_json(response)
        or (record.get("execution") or {}).get("error")
        or (record.get("execution") or {}).get("timeout")
    ):
        return None, None
    body = _json_document((response.get("body") or {}).get("text"))
    if not isinstance(body, dict):
        return None, None
    role, subject = body.get("role"), body.get("account_id")
    if not isinstance(role, str) or re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", role) is None:
        return None, None
    if not isinstance(subject, str) or not subject:
        return None, None
    return role, subject


def _credentials_match(left: Record, right: Record) -> bool:
    left_headers = _credential_headers(left)
    return left_headers is not None and left_headers == _credential_headers(right)


def _credential_headers(record: Record) -> tuple[tuple[str, str], ...] | None:
    headers = (record.get("request") or {}).get("headers") or []
    if not isinstance(headers, list):
        return None
    credentials = []
    for header in headers:
        if not isinstance(header, dict):
            return None
        name, value = header.get("name"), header.get("value")
        if isinstance(name, str) and name.lower() in {"authorization", "cookie", "x-api-key"}:
            if not isinstance(value, str) or not value or value in {"[masked]", "[REDACTED]"}:
                return None
            credentials.append((name.lower(), value))
    return tuple(sorted(credentials)) if credentials else None


def _ordered_before(left: Record, right: Record, collected_ids: list[str]) -> bool:
    left_time, right_time = _sent_at(left), _sent_at(right)
    return (
        left_time is not None
        and right_time is not None
        and left_time < right_time
        and collected_ids.index(left["transaction_id"])
        < collected_ids.index(right["transaction_id"])
    )


def _json_document(value: Any) -> Any:
    if not isinstance(value, str):
        return None
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return None


def _account(document: Any, account_id: Any) -> dict | None:
    if not isinstance(account_id, str) or not account_id:
        return None
    if isinstance(document, dict) and (
        document.get("account_id") == account_id or document.get("id") == account_id
    ):
        return document
    accounts = (
        document.get("accounts", document.get("items")) if isinstance(document, dict) else None
    )
    if not isinstance(accounts, list):
        return None
    matches = [
        item
        for item in accounts
        if isinstance(item, dict)
        and (item.get("account_id") == account_id or item.get("id") == account_id)
    ]
    return matches[0] if len(matches) == 1 else None


def _write_account_id(write: Record) -> str | None:
    """Accept a response ID or the exact nickname route ID, rejecting conflicts."""
    request = write.get("request") or {}
    response = write.get("response") or {}
    body = _json_document((response.get("body") or {}).get("text"))
    url = request.get("url")
    if not isinstance(url, str):
        return None
    try:
        segments = urlsplit(url).path.rstrip("/").split("/")
    except ValueError:
        return None
    if len(segments) < 2 or segments[-1] != "nickname" or not segments[-2]:
        return None
    route_id = segments[-2]
    if "/" in route_id or not isinstance(body, dict):
        return None
    response_ids = [body[key] for key in ("account_id", "accountId", "id") if key in body]
    if any(value != route_id for value in response_ids):
        return None
    return route_id


def _origin(value: Any) -> tuple[str, str, int] | None:
    resolved = resolve_http_url(value)
    if not resolved:
        return None
    try:
        url = urlsplit(resolved)
        if url.scheme not in {"http", "https"} or not url.hostname or url.port == 0:
            return None
        return url.scheme, url.hostname.lower(), url.port or (443 if url.scheme == "https" else 80)
    except ValueError:
        return None


def _repeat_safe_plain_get(url: str, targets: tuple[str, ...]) -> bool:
    """Match a reviewed queryless GET by normalized origin and exact path."""
    try:
        requested = urlsplit(url)
    except ValueError:
        return False
    origin = _origin(url)
    if (
        origin is None or requested.query or requested.fragment
        or requested.username is not None or requested.password is not None
    ):
        return False
    for target in targets:
        try:
            reviewed = urlsplit(target)
        except ValueError:
            continue
        if (
            _origin(target) == origin
            and (reviewed.path or "/") == (requested.path or "/")
            and not reviewed.query and not reviewed.fragment
            and reviewed.username is None and reviewed.password is None
        ):
            return True
    return False


def _same_account_route(write_url: Any, read_url: Any, account_id: Any) -> bool:
    if not isinstance(write_url, str) or not isinstance(read_url, str):
        return False
    if not isinstance(account_id, str) or not account_id or "/" in account_id:
        return False
    try:
        return urlsplit(write_url).path.rstrip("/") == (
            f"{urlsplit(read_url).path.rstrip('/')}/{account_id}/nickname"
        )
    except ValueError:
        return False


def _success(response: dict) -> bool:
    return isinstance(response.get("status"), int) and 200 <= response["status"] < 300


def _complete_json(response: dict) -> bool:
    body = response.get("body") or {}
    media_types = [
        header.get("value", "").split(";", 1)[0].strip().lower()
        for header in response.get("headers", [])
        if header.get("name", "").lower() == "content-type"
    ]
    return (
        response.get("status") != 206
        and not any(
            h.get("name", "").lower() == "content-range" for h in response.get("headers", [])
        )
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and len(media_types) == 1
        and (media_types[0] == "application/json" or media_types[0].endswith("+json"))
    )


def _sent_at(record: Record) -> datetime | None:
    value = (record.get("execution") or {}).get("sent_at")
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo is not None else None
    except ValueError:
        return None
