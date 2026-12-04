"""Link a customer write to an administrator's natural stored-XSS display."""

from __future__ import annotations

import json
import re
from secrets import token_hex
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from base_harness.config import PolicyConfig
from base_harness.redaction import is_sensitive_name
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import Record, TransactionStore
from base_harness.types import EvidenceRef, Finding, ToolContext, ToolOutput, ToolSpec, Verdict
from base_harness.xss_png_fixture import PNG_1X1_RGBA

from .browser_runtime import (
    _PROBE_ID, BrowserObservationRequest, BrowserObservationResult, BrowserObserver,
    _result_valid, _url_contains_probe,
)
from .evidence_criteria import classify_browser_proof
from .http_chain import _origin, _sent_at
from .stored_generic import _body_text, _records, _successful, _write_values
from .verdict import XssObservationStore, bind_xss_scan_finding


_ACTIONS = frozenset({"click_payload", "ctrl_z", "attachment_preview"})
_ID = re.compile(r"[A-Za-z0-9_-]{8,80}\Z")
_HTTP_ARGUMENTS = {
    "baseline_call_id": {"type": "string", "minLength": 1},
    "write_call_id": {"type": "string", "minLength": 1},
    "read_call_id": {"type": "string", "minLength": 1},
    "probe_id": {"type": "string", "minLength": 8, "maxLength": 80},
}


def _probe_value(probe_id: str, action: str) -> str | None:
    if _PROBE_ID.fullmatch(probe_id) is None:
        return None
    if action == "click_payload":
        return f'XSS-{probe_id}<span onclick="window.{probe_id}=1">확인</span>'
    if action == "ctrl_z":
        return f'XSS-{probe_id}<img src=x onerror="window.{probe_id}=1">'
    if action == "attachment_preview":
        return f"XSS-{probe_id}' onload='window.{probe_id}=1' x='.png"
    return None


def xss_admin_stored_probe_plan_tool() -> ToolSpec:
    """Create one inert, action-specific execution signal without network access."""

    def handler(args: dict[str, Any], _context: ToolContext) -> ToolOutput:
        action = args["action"]
        probe_id = "__xss_probe_" + token_hex(6)
        value = _probe_value(probe_id, action)
        assert value is not None
        field_hint = "original_filename" if action == "attachment_preview" else "text_field"
        return ToolOutput(json.dumps({
            "probe_id": probe_id,
            "value": value,
            "action": action,
            "field_hint": field_hint,
            "expected_browser_signal": {"window_property": probe_id, "value": 1},
            "limitation": "A plan is not a sent write or an XSS finding.",
        }, ensure_ascii=False))

    return ToolSpec(
        name="xss_admin_stored_probe_plan",
        description=(
            "Create one benign action-specific customer input for a linked "
            "administrator stored-XSS check. No HTTP request is sent. Use only "
            "an observed write field and a separately approved exact POST."
        ),
        parameters={
            "type": "object",
            "properties": {"action": {"type": "string", "enum": sorted(_ACTIONS)}},
            "required": ["action"], "additionalProperties": False,
        },
        handler=handler,
    )


@dataclass(frozen=True, slots=True)
class AdminStoredChain:
    value: str
    admin_origin: tuple[str, str, int]
    admin_auth_id: str
    created_id: str | None
    multipart_png: bool


def _json_unique(text: str) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON key")
        return result

    return json.loads(text, object_pairs_hook=unique)


def _created_id(write: Record) -> str | None:
    text = _body_text(write, response=True)
    if text is None:
        return None
    try:
        document = _json_unique(text)
    except (TypeError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    candidates: list[str] = []
    for source in (document, document.get("data"), document.get("item")):
        if not isinstance(source, dict):
            continue
        for key in ("id", "inquiryId", "inquiry_id"):
            value = source.get(key)
            if isinstance(value, str) and _ID.fullmatch(value):
                candidates.append(value)
    return candidates[0] if len(set(candidates)) == 1 and candidates else None


def _created_read_link(text: str, created_id: str, probe_id: str) -> bool:
    """Require the ID and marker in one JSON item, not unrelated list rows."""
    try:
        document = _json_unique(text)
    except (TypeError, ValueError):
        return False

    def visit(value: Any) -> bool:
        if isinstance(value, dict):
            if any(value.get(key) == created_id for key in ("id", "inquiryId", "inquiry_id")):
                return probe_id in json.dumps(value, ensure_ascii=False)
            return any(visit(child) for child in value.values())
        return isinstance(value, list) and any(visit(child) for child in value)

    return visit(document)


def _plain_get_url(url: object) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parts = urlsplit(url)
        return (
            parts.scheme == "https" and bool(parts.hostname)
            and parts.username is None and parts.password is None
            and not parts.query and not parts.fragment
            and bool(parts.path) and "//" not in parts.path
            and all(segment not in {".", ".."} for segment in parts.path.split("/"))
        )
    except ValueError:
        return False


def _multipart_filename_probe(
    store: TransactionStore, write: Record, probe_id: str,
) -> list[str]:
    """Read the private wire bytes; the exported multipart text is lossy for PNG."""
    request = write.get("request") or {}
    media_types = [
        item.get("value", "") for item in request.get("headers", ())
        if isinstance(item, dict) and str(item.get("name", "")).lower() == "content-type"
    ]
    match = re.fullmatch(
        r"multipart/form-data; boundary=(xss[0-9a-f]{24})", media_types[0]
    ) if len(media_types) == 1 and isinstance(media_types[0], str) else None
    if match is None:
        return []
    raw = store.raw_request_body(write.get("run_id", ""), write.get("transaction_id", ""))
    if raw is None or len(raw) > 65_536:
        return []
    boundary = ("--" + match[1]).encode("ascii")
    terminal = boundary + b"--\r\n"
    if not raw.startswith(boundary + b"\r\n") or not raw.endswith(terminal):
        return []
    sections = raw[: -len(terminal)].split(boundary + b"\r\n")
    if not sections or sections[0] != b"" or len(sections) > 9:
        return []
    filenames: list[str] = []
    for section in sections[1:]:
        if not section.endswith(b"\r\n") or b"\r\n\r\n" not in section:
            return []
        header, content = section[:-2].split(b"\r\n\r\n", 1)
        try:
            header_text = header.decode("utf-8")
        except UnicodeDecodeError:
            return []
        file_match = re.fullmatch(
            r'Content-Disposition: form-data; name="[A-Za-z][A-Za-z0-9_-]{0,63}"; '
            r'filename="([^"\r\n]+)"\r\nContent-Type: image/png',
            header_text,
        )
        if file_match is not None:
            # Only the dedicated sender's fixed PNG can certify this chain.
            if content != PNG_1X1_RGBA:
                return []
            filenames.append(file_match[1])
        elif (
            re.fullmatch(
                r'Content-Disposition: form-data; name="[A-Za-z][A-Za-z0-9_-]{0,63}"',
                header_text,
            ) is None or probe_id.encode("ascii") in content
        ):
            return []
    return filenames if len(filenames) == 1 and probe_id in filenames[0] else []


def _multipart_text_probe(
    store: TransactionStore, write: Record, probe_id: str,
) -> list[str]:
    """Extract one UTF-8 text field from captured wire bytes, never a file part."""
    request = write.get("request") or {}
    body = request.get("body") or {}
    media_types = [
        item.get("value", "") for item in request.get("headers", ())
        if isinstance(item, dict) and str(item.get("name", "")).lower() == "content-type"
    ]
    if (
        len(media_types) != 1 or not isinstance(media_types[0], str)
        or not isinstance(body, dict) or body.get("state") != "captured"
        or body.get("truncated") is not False
        or body.get("text_lossy") is True
        or not isinstance(body.get("text"), str)
    ):
        return []
    match = re.fullmatch(
        r"multipart/form-data; boundary=([A-Za-z0-9_.-]{1,70})",
        media_types[0], flags=re.IGNORECASE,
    )
    if match is None:
        return []
    raw = store.raw_request_body(
        write.get("run_id", ""), write.get("transaction_id", "")
    )
    if raw is None or len(raw) > 65_536:
        return []
    try:
        if raw.decode("utf-8") != body["text"]:
            return []
    except UnicodeDecodeError:
        return []
    delimiter = b"--" + match[1].encode("ascii")
    terminal = b"\r\n" + delimiter + b"--\r\n"
    if not raw.startswith(delimiter + b"\r\n") or not raw.endswith(terminal):
        return []
    sections = raw[len(delimiter) + 2:-len(terminal)].split(
        b"\r\n" + delimiter + b"\r\n"
    )
    if not 1 <= len(sections) <= 8:
        return []
    names: set[str] = set()
    found: list[str] = []
    for section in sections:
        header, separator, content = section.partition(b"\r\n\r\n")
        if not separator or b"\r\n" in header or b"\r\n" + delimiter in content:
            return []
        field = re.fullmatch(
            rb'Content-Disposition: form-data; name="([A-Za-z][A-Za-z0-9_-]{0,63})"',
            header,
        )
        if field is None:
            return []
        name = field[1].decode("ascii")
        if name in names or is_sensitive_name(name):
            return []
        names.add(name)
        try:
            value = content.decode("utf-8")
        except UnicodeDecodeError:
            return []
        if len(value) > 8192:
            return []
        if probe_id in value:
            found.append(value)
    return found if len(found) == 1 else []


def _linked_admin(
    baseline: Record, write: Record, read: Record,
    collected_ids: list[str], probe_id: str,
    *, store: TransactionStore, auth: AuthContextStore, run_id: str,
    policy: PolicyConfig,
) -> tuple[AdminStoredChain | None, list[str]]:
    """Require one ordered, captured cross-origin chain and a verified admin cookie."""
    missing: list[str] = []
    if not _PROBE_ID.fullmatch(probe_id):
        return None, ["유효한 고유 프로브 식별자"]
    requests = [record.get("request") or {} for record in (baseline, write, read)]
    before_req, write_req, after_req = requests
    before_url, write_url, after_url = (
        before_req.get("url"), write_req.get("url"), after_req.get("url")
    )
    if (
        before_req.get("method") != "GET" or write_req.get("method") != "POST"
        or after_req.get("method") != "GET"
        or not _plain_get_url(before_url) or not _plain_get_url(after_url)
        or not isinstance(write_url, str) or _url_contains_probe(after_url, probe_id)
    ):
        missing.append("관리자 기준·후속 GET과 고객 POST의 정확한 경로")
    origins = [_origin(url) for url in (before_url, write_url, after_url)]
    if (
        origins[0] is None or origins[1] is None or origins[0] != origins[2]
        or origins[0] == origins[1]
        or any(policy.url_scope_error("url", url) for url in (before_url, write_url, after_url))
    ):
        missing.append("범위 안의 분리된 고객 쓰기·관리자 읽기 출처")
    if any(not _successful(record) for record in (baseline, write, read)):
        missing.append("오류·리다이렉트 없는 세 성공 응답")
    before_body = _body_text(baseline, response=True)
    after_body = _body_text(read, response=True)
    write_body = write_req.get("body") or {}
    if (
        before_body is None or after_body is None
        or probe_id in before_body or probe_id not in after_body
    ):
        missing.append("기준 응답에는 없고 관리자 후속 응답에는 있는 고유 프로브")
    if (
        not isinstance(write_body, dict) or write_body.get("state") != "captured"
        or write_body.get("truncated") is not False
    ):
        missing.append("잘리지 않은 고객 쓰기 요청 본문")
    multipart = any(
        isinstance(item, dict)
        and str(item.get("name", "")).lower() == "content-type"
        and str(item.get("value", "")).lower().startswith("multipart/form-data;")
        for item in write_req.get("headers", ())
    )
    if multipart:
        filename_values = _multipart_filename_probe(store, write, probe_id)
        text_values = _multipart_text_probe(store, write, probe_id)
        values = (
            filename_values if filename_values and not text_values else
            text_values if text_values and not filename_values else []
        )
        multipart_png = bool(filename_values)
    else:
        values = _write_values(write, probe_id)
        multipart_png = False
    value = values[0] if len(values) == 1 else None
    if value is None:
        missing.append("고객 요청의 한 필드에 포함된 단일 고유 프로브")
    admin_auth_id = before_req.get("auth_context_id")
    write_auth_id = write_req.get("auth_context_id")
    if (
        not isinstance(admin_auth_id, str) or not admin_auth_id
        or admin_auth_id != after_req.get("auth_context_id")
        or not isinstance(write_auth_id, str) or not write_auth_id
        or write_auth_id == admin_auth_id
    ):
        missing.append("분리된 고객 인증 맥락과 동일한 관리자 쿠키 맥락")
    elif origins[0] is not None and origins[1] is not None:
        try:
            bound_run, bound_origin, _ = auth.xss_cookie_session_scope(admin_auth_id)
            customer_origin = auth.metadata(write_auth_id)["origin"]
            if (
                bound_run != run_id or _origin(bound_origin) != origins[0]
                or _origin(customer_origin) != origins[1]
            ):
                raise AuthContextError("context binding mismatch")
        except (AuthContextError, KeyError, TypeError):
            missing.append("실행·출처에 묶인 검증된 관리자 세션과 고객 세션")
    created_id = _created_id(write)
    if before_url != after_url:
        path = urlsplit(after_url).path if isinstance(after_url, str) else ""
        if (
            created_id is None or created_id not in path.split("/")
            or not _created_read_link(after_body or "", created_id, probe_id)
        ):
            missing.append("고객 생성 ID와 관리자 상세 조회의 연결")
    elif created_id is not None and not _created_read_link(
        after_body or "", created_id, probe_id,
    ):
        missing.append("고객 생성 ID가 나타나는 관리자 목록")
    sent = [_sent_at(record) for record in (baseline, write, read)]
    ids = [record["transaction_id"] for record in (baseline, write, read)]
    if (
        any(item is None for item in sent) or not sent[0] < sent[1] < sent[2]
        or len(set(ids)) != 3 or any(item not in collected_ids for item in ids)
        or not collected_ids.index(ids[0]) < collected_ids.index(ids[1]) < collected_ids.index(ids[2])
    ):
        missing.append("같은 워커의 기준 조회 → 쓰기 → 후속 조회 순서")
    if missing or value is None or origins[0] is None or not isinstance(admin_auth_id, str):
        return None, missing
    return AdminStoredChain(value, origins[0], admin_auth_id, created_id, multipart_png), []


def _display_allowed(
    display_url: str, chain: AdminStoredChain, policy: PolicyConfig,
) -> bool:
    if (
        not _plain_get_url(display_url) or _origin(display_url) != chain.admin_origin
    ):
        return False
    path = urlsplit(display_url).path
    if policy.url_scope_error("display_url", display_url) is None:
        return display_url in policy.repeat_safe_get_targets
    # The generated detail page is one segment below an operator-listed list
    # route. Do not treat an arbitrary URL containing the created ID as safe.
    if chain.created_id is None or not path.endswith("/" + chain.created_id):
        return False
    parent = path[: -(len(chain.created_id) + 1)] or "/"
    if parent not in policy.allowed_url_paths and not any(
        urlsplit(target).path == parent and _origin(target) == chain.admin_origin
        for target in policy.repeat_safe_get_targets
    ):
        return False
    return replace(policy, allowed_url_paths=(path,)).url_scope_error(
        "display_url", display_url,
    ) is None


def _admin_browser_policy(
    policy: PolicyConfig, baseline_url: str, read_url: str,
    display_url: str, verification_url: str,
) -> PolicyConfig:
    paths = tuple(dict.fromkeys((
        *policy.allowed_url_paths,
        *(urlsplit(url).path for url in (
            baseline_url, read_url, display_url, verification_url,
        )),
    )))
    targets = tuple(dict.fromkeys((
        *policy.repeat_safe_get_targets, baseline_url, read_url, display_url,
        verification_url,
    )))
    return replace(policy, allowed_url_paths=paths, repeat_safe_get_targets=targets)


def _parse_time(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value) if isinstance(value, str) else None
        return parsed if parsed is not None and parsed.tzinfo is not None else None
    except ValueError:
        return None


def xss_browser_observe_admin_stored_tool(
    store: TransactionStore, observations: XssObservationStore,
    auth: AuthContextStore, http_policy: PolicyConfig,
    browser_policy: PolicyConfig,
    observer: BrowserObserver | None,
) -> ToolSpec:
    """Observe one linked administrator action in a read-only scoped browser."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        records = _records(store, context, args)
        if records is None or observer is None:
            return ToolOutput("same-worker HTTP chain and browser observer required", is_error=True)
        baseline, write, read = records
        chain, missing = _linked_admin(
            baseline, write, read, store.ids(context.run_id), args["probe_id"],
            store=store, auth=auth, run_id=store.cookie_run_id(context.run_id),
            policy=http_policy,
        )
        if missing or chain is None:
            return ToolOutput("administrator stored chain incomplete: " + "; ".join(missing), is_error=True)
        display_url = args["display_url"]
        action = args["action"]
        selector = args.get("action_selector", "")
        if (
            not _display_allowed(display_url, chain, browser_policy)
            or _url_contains_probe(display_url, args["probe_id"])
            or args.get("auth_context_id") != chain.admin_auth_id
            or action not in _ACTIONS
            or chain.value != _probe_value(args["probe_id"], action)
            or (action == "attachment_preview") != chain.multipart_png
            or (action == "click_payload" and selector)
            or (action != "click_payload" and not selector)
        ):
            return ToolOutput("administrator browser action outside linked scope", is_error=True)
        before_url = baseline["request"]["url"]
        after_url = read["request"]["url"]
        try:
            auth_headers = auth.inject(chain.admin_auth_id, display_url, {})
            auth_cookies = auth.xss_browser_cookies(chain.admin_auth_id, display_url)
            verification_url = auth.xss_cookie_verification_url(chain.admin_auth_id)
        except AuthContextError:
            return ToolOutput("verified administrator session unavailable", is_error=True)
        bounded_policy = _admin_browser_policy(
            browser_policy, before_url, after_url, display_url, verification_url,
        )
        request = BrowserObservationRequest(
            display_url=display_url, probe_id=args["probe_id"],
            observed_value=chain.value, policy=bounded_policy,
            timeout_s=min(context.timeout_s, 30), max_requests=80,
            auth_headers=auth_headers, auth_cookies=auth_cookies,
            require_queryless_subrequests=True,
            admin_action=action, admin_action_selector=selector,
        )
        try:
            result = observer(request)
        except Exception:
            return ToolOutput("administrator browser observation failed", is_error=True)
        if (
            not isinstance(result, BrowserObservationResult)
            or not _result_valid(result, request.max_requests)
            or result.admin_action != action or not result.admin_action_completed
            or result.admin_probe_before_action is not False
        ):
            return ToolOutput("administrator browser action incomplete", is_error=True)
        observed_at = datetime.now(UTC)
        read_at = _sent_at(read)
        if read_at is None or observed_at <= read_at:
            return ToolOutput("administrator browser observation predates read", is_error=True)
        observation = {
            "source_kind": "browser_runtime", "observation_kind": "admin_stored",
            "baseline_transaction_id": args["baseline_call_id"],
            "write_transaction_id": args["write_call_id"],
            "source_transaction_id": args["read_call_id"],
            "observed_value": chain.value, "probe_id": args["probe_id"],
            "display_url": display_url, "observed_at": observed_at.isoformat(),
            "action": action, "admin_action_completed": result.admin_action_completed,
            "admin_probe_before_action": result.admin_probe_before_action,
            "render_mode": result.render_mode,
            "literal_value_visible": result.literal_value_visible,
            "dom_element_created": result.dom_element_created,
            "probe_executed": result.probe_executed,
            "reproduced_after_reload": result.reproduced_after_reload,
            "probe_before_render": result.probe_before_render,
            "probe_after_render": result.probe_after_render,
            "probe_after_reload": result.probe_after_reload,
            "observation_complete": result.observation_complete,
            "observation_window_ms": result.observation_window_ms,
            "blocked_requests": result.blocked_requests,
            "response_modified": False, "devtools_injected": False,
        }
        observations._record_runtime(context.run_id, context.call_id, observation)
        return ToolOutput(json.dumps({
            "observation_call_id": context.call_id,
            "source_kind": "browser_runtime", "observation_kind": "admin_stored",
            "baseline_transaction_id": args["baseline_call_id"],
            "write_transaction_id": args["write_call_id"],
            "source_transaction_id": args["read_call_id"],
            "action": action, "probe_executed": result.probe_executed,
            "reproduced_after_reload": result.reproduced_after_reload,
        }))

    return ToolSpec(
        name="xss_browser_observe_admin_stored",
        description=(
            "Observe a customer-created probe on one administrator display with a "
            "program-owned click, Ctrl+Z, or image-preview action. Uses only a linked "
            "same-worker HTTP chain and a verified administrator cookie session. "
            "A bounded text-only multipart write is supported for click/Ctrl+Z; "
            "an attachment filename needs the dedicated fixed-PNG sender. "
            "Browser networking remains read-only and exact-origin."
        ),
        parameters={
            "type": "object",
            "properties": {
                **_HTTP_ARGUMENTS,
                "display_url": {"type": "string", "minLength": 1},
                "auth_context_id": {"type": "string", "minLength": 1},
                "action": {"type": "string", "enum": sorted(_ACTIONS)},
                "action_selector": {"type": "string", "minLength": 1, "maxLength": 200},
            },
            "required": [*_HTTP_ARGUMENTS, "display_url", "auth_context_id", "action"],
            "additionalProperties": False,
        },
        handler=handler, url_params=("display_url",), timeout_s=45,
    )


def xss_verify_admin_stored_tool(
    store: TransactionStore, observations: XssObservationStore,
    auth: AuthContextStore, http_policy: PolicyConfig,
) -> ToolSpec:
    """Record only linked customer→administrator browser execution as a finding."""

    def handler(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        records = _records(store, context, args)
        if records is None:
            return ToolOutput("same-worker HTTP chain required", is_error=True)
        baseline, write, read = records
        chain, missing = _linked_admin(
            baseline, write, read, store.ids(context.run_id), args["probe_id"],
            store=store, auth=auth, run_id=store.cookie_run_id(context.run_id),
            policy=http_policy,
        )
        observation_id = args.get("observation_call_id")
        observation = None
        if observation_id in context.evidence_ids and observation_id not in {
            args["baseline_call_id"], args["write_call_id"], args["read_call_id"],
        }:
            observation = observations.get(context.run_id, observation_id)
        if observation is None:
            missing.append("관리자 화면의 프로그램 소유 상호작용 관찰")
        else:
            read_at = _sent_at(read)
            observed_at = _parse_time(observation.get("observed_at"))
            if not (
                chain is not None and observation.get("source_kind") == "browser_runtime"
                and observation.get("observation_kind") == "admin_stored"
                and observation.get("baseline_transaction_id") == args["baseline_call_id"]
                and observation.get("write_transaction_id") == args["write_call_id"]
                and observation.get("source_transaction_id") == args["read_call_id"]
                and observation.get("observed_value") == chain.value
                and observation.get("probe_id") == args["probe_id"]
                and observation.get("action") in _ACTIONS
                and chain.value == _probe_value(
                    args["probe_id"], observation.get("action", ""),
                )
                and (observation.get("action") == "attachment_preview")
                == chain.multipart_png
                and observation.get("admin_action_completed") is True
                and observation.get("admin_probe_before_action") is False
                and _origin(observation.get("display_url")) == chain.admin_origin
                and not _url_contains_probe(observation.get("display_url", ""), args["probe_id"])
                and read_at is not None and observed_at is not None and observed_at > read_at
                and observation.get("response_modified") is False
                and observation.get("devtools_injected") is False
            ):
                missing.append("고객 입력·관리자 조회·무변조 상호작용의 연결")
        evidence = (
            EvidenceRef(args["baseline_call_id"], "관리자 변경 전 조회"),
            EvidenceRef(args["write_call_id"], "고객 프로브 쓰기"),
            EvidenceRef(args["read_call_id"], "관리자 후속 조회"),
            *((EvidenceRef(observation_id, "관리자 브라우저 관찰"),) if observation else ()),
        )
        if missing:
            verdict, code = Verdict.REVIEW, "XSS_EVIDENCE_INCOMPLETE"
            rationale = "고객 쓰기와 관리자 브라우저 실행의 연결 증거가 부족합니다."
        else:
            proof = classify_browser_proof(observation)
            verdict, code = proof.verdict, proof.reason_code
            if verdict is Verdict.FAIL:
                rationale = "고객이 저장한 프로브가 관리자 상호작용 후 실행됐고 재방문에서도 재현됐습니다."
            elif verdict is Verdict.PASS:
                rationale = "관리자 화면에서 값이 문자 그대로 표시되고 상호작용·재방문 중 실행되지 않았습니다."
            else:
                rationale = "관리자 상호작용의 표시 또는 실행 신호가 불완전합니다."
                missing.append("관리자 상호작용 전후 실행 신호의 일관된 재현")
        target = observation.get("display_url") if observation else read["request"].get("url", "")
        parts = urlsplit(target)
        target = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        finding = Finding(
            check="xss", verdict=verdict, title="고객 입력의 관리자 저장형 XSS 점검",
            target=target, rationale=rationale, evidence=evidence,
            reason_code=code, missing_evidence=tuple(missing),
            limitations=("한 고객 쓰기와 한 관리자 화면·상호작용에 한정한다.",),
            remediation="고객 입력을 관리자 HTML에 넣을 때 문맥에 맞게 인코딩한다.",
            next_checks=("동일 고객 입력과 관리자 화면을 수정 후 재검증",),
        )
        finding = bind_xss_scan_finding(
            finding, context, variant="stored",
            observed_targets=[read["request"].get("url", ""), target],
        )
        return ToolOutput(json.dumps(asdict(finding), ensure_ascii=False), findings=(finding,))

    return ToolSpec(
        name="xss_verify_admin_stored",
        description=(
            "Verify the ordered customer POST, administrator GET and scoped browser action. "
            "A missing or synthetic browser observation remains REVIEW."
        ),
        parameters={
            "type": "object",
            "properties": {
                **_HTTP_ARGUMENTS,
                "observation_call_id": {"type": "string", "minLength": 1},
            },
            "required": [*_HTTP_ARGUMENTS, "observation_call_id"],
            "additionalProperties": False,
        },
        handler=handler,
    )
