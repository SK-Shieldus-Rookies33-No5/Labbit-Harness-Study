"""The `xss_verify_stored_flow` tool: one host-executed stored XSS check.

The model names a recorded write request of this run (a POST with a flat JSON or form body,
or a strictly framed multipart form of text fields only: any file part refuses it),
one field of it and the display URL the stored value appears on. Everything else is the
host's: it resolves the request, observes the display path before the write, sends the
recorded request once with only that field replaced by a canary, observes the display path
again (the observer reloads it), decides with `classify_browser_proof` and writes the
artifacts whose manifest digest the loop attests (`HostVerifierAttestation`).

The write approval is of the tool's own name and exact URL. It is checked without spending
before anything is sent and spent immediately before the write, so a refused baseline, a
missing display path or a failed baseline observation costs nothing.

Phase 1 of docs/engineering/stored-xss-one-call-design.md: POST only, no restore.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets as _secrets
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import httpx

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.protocols import OracleAuthorize
from base_harness.redaction import MASK, is_sensitive_name, mask_known_secrets, mask_text
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.builtin.common.http import (
    ProxySource,
    RecordedSendRefused,
    display_secrets,
    send_recorded,
)
from base_harness.tools.builtin.common.multipart_form import multipart_boundary, parse_multipart
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.oracle.adapter import artifact_directory
from base_harness.tools.builtin.oracle.baseline import (
    MULTIPART_LOCATION,
    BaselineError,
    BaselineRequest,
    is_replayable,
    resolve_baseline,
)
from base_harness.tools.transactions import Record, TransactionStore
from base_harness.types import (
    CompactionPolicy,
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
)
from base_harness.worker_profiles import XSS_STORED_FLOW_TOOL

from .admin_stored import _admin_browser_policy
from .browser_runtime import (
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    _result_valid,
)
from .evidence_criteria import classify_browser_proof
from .http_chain import _origin, _repeat_safe_plain_get
from .payload_portfolio import stored_img_onerror_canary
from .stored_generic import _body_text, _successful, _write_values
from .verdict import XssObservationStore, bind_xss_scan_finding

MANIFEST_SCHEMA = "base-harness-xss-flow-1"
PROBE_PREFIX = "__xss_probe_"
LOCATIONS = ("json_body", "form_body", MULTIPART_LOCATION)
WRITE_METHODS = ("POST",)  # PUT arrives with phase 3

ROLE_BASELINE_READ = "baseline_read"
ROLE_PROBE_WRITE = "probe_write"
ROLE_POST_WRITE_READ = "post_write_read"
_ROLE_NOTES = {
    ROLE_BASELINE_READ: "변경 전 조회",
    ROLE_PROBE_WRITE: "프로브 쓰기",
    ROLE_POST_WRITE_READ: "쓰기 후 조회",
}

# Reason codes. They are written to logs and reports: a compatibility contract.
XSS_FLOW_DISPLAY_URL_INVALID = "XSS_FLOW_DISPLAY_URL_INVALID"
XSS_FLOW_AUTH_CONTEXT_UNKNOWN = "XSS_FLOW_AUTH_CONTEXT_UNKNOWN"
XSS_FLOW_OBSERVER_UNAVAILABLE = "XSS_FLOW_OBSERVER_UNAVAILABLE"
XSS_FLOW_ARTIFACT_CONFLICT = "XSS_FLOW_ARTIFACT_CONFLICT"
XSS_FLOW_WRITE_NOT_APPROVED = "XSS_FLOW_WRITE_NOT_APPROVED"
XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE = "XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE"
XSS_FLOW_BASELINE_UNREPLAYABLE = "XSS_FLOW_BASELINE_UNREPLAYABLE"
XSS_FLOW_AUTH_SEPARATION = "XSS_FLOW_AUTH_SEPARATION"
XSS_FLOW_WRITE_AUTH_REQUIRED = "XSS_FLOW_WRITE_AUTH_REQUIRED"
XSS_FLOW_BASELINE_READ_FAILED = "XSS_FLOW_BASELINE_READ_FAILED"
XSS_FLOW_BASELINE_SIGNAL_PRESENT = "XSS_FLOW_BASELINE_SIGNAL_PRESENT"
XSS_FLOW_BASELINE_BROWSER_INCOMPLETE = "XSS_FLOW_BASELINE_BROWSER_INCOMPLETE"
XSS_FLOW_DEADLINE_BEFORE_WRITE = "XSS_FLOW_DEADLINE_BEFORE_WRITE"
XSS_FLOW_WRITE_REFUSED = "XSS_FLOW_WRITE_REFUSED"
XSS_FLOW_WRITE_REJECTED = "XSS_FLOW_WRITE_REJECTED"
XSS_FLOW_WRITE_NOT_SINGLE_FIELD = "XSS_FLOW_WRITE_NOT_SINGLE_FIELD"
XSS_FLOW_READ_FAILED = "XSS_FLOW_READ_FAILED"
XSS_FLOW_DISPLAY_NOT_LINKED = "XSS_FLOW_DISPLAY_NOT_LINKED"
XSS_FLOW_ARTIFACT_WRITE_FAILED = "XSS_FLOW_ARTIFACT_WRITE_FAILED"
XSS_BROWSER_BLOCKED_REQUESTS = "XSS_BROWSER_BLOCKED_REQUESTS"
XSS_BROWSER_INCOMPLETE = "XSS_BROWSER_INCOMPLETE"

CLEANUP_NOT_REQUESTED = "NOT_REQUESTED"

TOOL_TIMEOUT_S = 90.0
_HTTP_TIMEOUT_S = 10.0
_BROWSER_TIMEOUT_S = 20.0
_BROWSER_MAX_REQUESTS = 60
# What the write, the read after it and the second observation need. With less left after
# the baseline observation the write is not sent.
_POST_WRITE_BUDGET_S = 30.0

_DESCRIPTION = (
    "Preferred stored XSS check: ONE call. Give the call ID of a recorded normal write "
    "request of this run (write_baseline_call_id: a POST with a flat JSON or form body, or "
    "a multipart/form-data body: location multipart_body, target a text field, never a "
    "file part, and a form with any file or binary part is refused; the recorded parts and "
    "boundary are resent unchanged), "
    "where its field lies (location), the field (target_field) and the queryless page the "
    "stored value is shown on (display_url; read_url when the value is only in a JSON GET "
    "the page loads). The host observes the page, sends that request once with only the "
    "field replaced by its own canary, observes the page again with a reload and records "
    "the Finding. You supply no URL of the write, body, payload, probe ID or verdict. "
    "Needs an approval of this tool's own name for the exact write URL; it is spent only "
    "when the write is sent. Opaque auth context IDs only: write_auth_context_id for the "
    "write, display_auth_context_id for the page (omitted means anonymous). BLOCKED: report "
    "the missing approval and do not retry. REVIEW: report reason_code and write_sent; do "
    "not repeat the write. Not for CSRF-protected forms, file names, clicks or PUT."
)

_PARAMETERS: dict[str, Any] = {
    "type": "object",
    "properties": {
        "write_baseline_call_id": {"type": "string", "minLength": 1, "maxLength": 128},
        "source_worker_run_id": {"type": "string", "minLength": 1, "maxLength": 64},
        "location": {"type": "string", "enum": list(LOCATIONS)},
        "target_field": {"type": "string", "minLength": 1, "maxLength": 128},
        "display_url": {"type": "string", "minLength": 1, "maxLength": 2048},
        "read_url": {"type": "string", "minLength": 1, "maxLength": 2048},
        "write_auth_context_id": {"type": "string", "minLength": 1, "maxLength": 64},
        "display_auth_context_id": {"type": "string", "minLength": 1, "maxLength": 64},
        # Phase 1 does not restore, so the only value a model can ask for is "none".
        "cleanup_mode": {"type": "string", "enum": ["none"], "default": "none"},
    },
    "required": ["write_baseline_call_id", "location", "target_field", "display_url"],
    "additionalProperties": False,
}

_SCOPE_LIMITATION = (
    "한 구문(자동 실행 img onerror 카나리), 한 필드, 한 표시 경로, 한 관찰 시각에 한정한다."
)
_REMEDIATION = "사용자 입력을 HTML로 해석하지 말고 표시 문맥에 맞게 인코딩한다."
_DELAYED_FIRE = (
    "표시 경로를 이 실행에서 열 수 없으면 관리형 지연 발화 프로브"
    "(xss_fire_issue → 승인된 http_send → xss_fire_bind → xss_fire_poll)로 넘긴다."
)


def _error(code: str, detail: str) -> ToolOutput:
    return ToolOutput(f"{code}: {detail}", is_error=True)


def _blocked(code: str, detail: str) -> ToolOutput:
    """A policy refusal: the executor reports BLOCKED and the loop writes POLICY_BLOCK."""
    return replace(_error(code, f"{detail}; nothing was written, no approval was spent"),
                   policy_blocked=True)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_bytes(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


def _body_sha256(part: Any) -> str:
    body = part.get("body") if isinstance(part, Mapping) else None
    text = body.get("text") if isinstance(body, Mapping) else None
    return _sha256(text.encode("utf-8")) if isinstance(text, str) else ""


def _multipart_write_values(write: Record, content_type: str, probe_id: str) -> list[str]:
    """The values of the sent multipart write that hold the probe ID, read with the
    Content-Type it was sent with; [""] when that header or the form is not the recorded
    one, or the probe ID also lies outside a single part value (a name, a filename)."""
    request = write.get("request") or {}
    headers = request.get("headers") or []
    sent_types = [
        str(item.get("value", "")) for item in headers
        if isinstance(item, Mapping) and str(item.get("name", "")).lower() == "content-type"
    ]
    body = _body_text(write, response=False)
    boundary = multipart_boundary(content_type)
    parts = (
        parse_multipart(body, boundary)
        if sent_types == [content_type] and boundary is not None and body is not None
        else None
    )
    if parts is None or body is None:
        return [""]
    values = [part.value(body) for part in parts if probe_id in part.value(body)]
    if sum(value.count(probe_id) for value in values) != body.count(probe_id):
        return [""]
    return values


def _status(record: Mapping[str, Any]) -> int:
    response = record.get("response")
    status = response.get("status") if isinstance(response, Mapping) else None
    return status if type(status) is int else 0


# Request header names of an anti-CSRF token. The host never copies one, and no auth context
# supplies it, so a recorded write that carried one would be answered 4xx after the spend.
_CSRF_HEADER_MARKS = ("csrf", "xsrf")


def _recorded_credentials(record: Any) -> tuple[bool, bool]:
    """(authenticated, csrf) of a recorded write: whether it was sent with an auth context,
    a cookie session or a credential header, and whether it carried an anti-CSRF header.
    Names only; a reference copy keeps them while its values are masked."""
    request = record.get("request") if isinstance(record, Mapping) else None
    if not isinstance(request, Mapping):
        return False, False
    headers = request.get("headers")
    names = [
        str(item.get("name", "")).lower()
        for item in (headers if isinstance(headers, Sequence) and not isinstance(headers, str)
                     else ())
        if isinstance(item, Mapping)
    ]
    csrf = [name for name in names if any(mark in name for mark in _CSRF_HEADER_MARKS)]
    authenticated = bool(request.get("auth_context_id") or request.get("session_id")) or any(
        is_sensitive_name(name) for name in names if name not in csrf
    )
    return authenticated, bool(csrf)


def _plain_display_url(name: str, value: Any) -> str:
    """The canonical form of a queryless plain http(s) URL, else ValueError."""
    def refuse(detail: str) -> ValueError:
        return ValueError(f"{XSS_FLOW_DISPLAY_URL_INVALID}: {name} {detail}")

    if not isinstance(value, str) or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value):
        raise refuse("must be a URL without whitespace")
    if any(mark in value for mark in "?#*\\"):
        raise refuse("must have no query string, fragment or wildcard")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise refuse("is not a valid URL") from None
    scheme = parts.scheme.lower()
    if (
        scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or port == 0
    ):
        raise refuse("must be a plain http(s) URL without userinfo")
    host = parts.hostname.lower()
    host = f"[{host}]" if ":" in host else host
    default = {"http": 80, "https": 443}[scheme]
    authority = host if port in (None, default) else f"{host}:{port}"
    return f"{scheme}://{authority}{parts.path or '/'}"


# Observer, browser policy, auth headers and cookies of the display side.
_Session = tuple[BrowserObserver, PolicyConfig, dict[str, str], tuple[dict[str, object], ...]]


@dataclass(frozen=True, slots=True)
class _Stop:
    """Why a call ends as REVIEW before or without a browser verdict."""

    reason_code: str
    rationale: str
    missing: str
    next_check: str = ""
    handoff: bool = False


class _Flow:
    """The state of one tool call."""

    def __init__(
        self, *, baseline: BaselineRequest, context: ToolContext,
        arguments: Mapping[str, Any], known_secrets: tuple[str, ...],
    ) -> None:
        self.baseline = baseline
        self.context = context
        self.arguments = arguments
        self.target_field = str(arguments["target_field"])
        self.display_url = str(arguments["display_url"])
        self.read_url = str(arguments["read_url"])
        self.write_auth_id: str | None = arguments.get("write_auth_context_id")
        self.display_auth_id: str | None = arguments.get("display_auth_context_id")
        self.known_secrets = known_secrets
        self.probe_id = ""
        self.canary = ""
        self.sent: list[tuple[str, Record]] = []
        self.observations: list[tuple[str, str, dict[str, Any]]] = []  # (id, role, record)
        self.write_sent = False
        self.spent: dict[str, Any] = {}

    def secrets(self) -> tuple[str, ...]:
        found = set(self.known_secrets) | set(display_secrets(*(r for _, r in self.sent)))
        return tuple(sorted(found - {"", MASK}, key=len, reverse=True))

    def mask(self, value: Any) -> Any:
        return mask_known_secrets(value, self.secrets())

    def record(self, role: str) -> Record | None:
        return next((record for item, record in self.sent if item == role), None)


def xss_verify_stored_flow_tool(
    store: TransactionStore,
    observations: XssObservationStore,
    observer: BrowserObserver | None,
    *,
    policy: PolicyConfig,
    limits: ToolLimits,
    artifact_root: Path,
    authorize: OracleAuthorize,
    available: Callable[[str, str, str], bool],
    http_policy: PolicyConfig | None = None,
    auth_store: AuthContextStore | None = None,
    admin_observer: BrowserObserver | None = None,
    repeat_safe_target_check: Callable[[str], bool] | None = None,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    network_budget: NetworkRequestBudget | None = None,
    extra_secrets: Callable[[], Sequence[str]] | None = None,
    probe_id_factory: Callable[[], str] | None = None,
) -> ToolSpec:
    """Build the tool for one run.

    `policy` is the run's browser policy: its scope and confirmed repeat-safe GET targets
    bound the display and read URLs. `http_policy` (the run's HTTP scope; the browser
    policy when omitted) bounds the write URL. `available(method, url, worker_run_id)`
    answers whether an exact own-name approval is unspent, without spending it;
    `authorize` spends one. `admin_observer` serves a display on another origin than
    the write, under a verified XSS cookie session."""
    write_policy = http_policy if http_policy is not None else policy
    mint = probe_id_factory or (lambda: PROBE_PREFIX + _secrets.token_hex(6))

    def _source_record(
        arguments: Mapping[str, Any], context: ToolContext
    ) -> Mapping[str, Any] | None:
        """The recorded write as resolve_baseline finds it: this worker's own record first,
        else the masked reference copy of another worker's."""
        call_id = str(arguments["write_baseline_call_id"])
        recorded = store.get(context.run_id, call_id)
        if recorded is None:
            recorded, _ = store.resolve_reference(
                context.run_id, call_id, arguments.get("source_worker_run_id")
            )
        return recorded

    def _baseline(
        arguments: Mapping[str, Any], context: ToolContext
    ) -> BaselineRequest | BaselineError:
        call_id = str(arguments["write_baseline_call_id"])
        source = arguments.get("source_worker_run_id")
        # The origin of the record bounds nothing here: the write URL is held to the run's
        # scope and to an exact own-name approval before anything is sent.
        recorded = _source_record(arguments, context)
        request = recorded.get("request") if isinstance(recorded, Mapping) else None
        url = request.get("url") if isinstance(request, Mapping) else None
        try:
            parts = urlsplit(url) if isinstance(url, str) else None
        except ValueError:
            parts = None
        scope = (
            f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}/*"
            if parts is not None else "http://unresolved.invalid/*"
        )
        resolved: dict[str, Any] = {
            "baseline_call_id": call_id,
            "target_param": arguments["target_field"],
            "location": arguments["location"],
        }
        if source is not None:
            resolved["source_worker_run_id"] = source
        return resolve_baseline(
            store, context, resolved,
            SimpleNamespace(methods=WRITE_METHODS, kind="xss_stored_flow"),
            approval_url=scope, methods=WRITE_METHODS,
        )

    def resolve(arguments: dict[str, Any], context: ToolContext) -> dict[str, Any]:
        """Pure read: canonical URLs and a baseline the host can rebuild, or ValueError.

        Runs in the executor before the policy guard, so a call that fails here ends as
        invalid arguments with nothing checked, spent or sent."""
        display_url = _plain_display_url("display_url", arguments["display_url"])
        read_url = _plain_display_url("read_url", arguments.get("read_url", display_url))
        if _origin(read_url) != _origin(display_url):
            raise ValueError(
                f"{XSS_FLOW_DISPLAY_URL_INVALID}: read_url must be on the origin of display_url"
            )
        for name in ("write_auth_context_id", "display_auth_context_id"):
            auth_id = arguments.get(name)
            if auth_id is not None and (auth_store is None or not auth_store.exists(auth_id)):
                raise ValueError(
                    f"{XSS_FLOW_AUTH_CONTEXT_UNKNOWN}: {name} is not a known auth context"
                )
        baseline = _baseline(arguments, context)
        if isinstance(baseline, BaselineError):
            raise ValueError(f"{baseline.code}: {baseline.detail}")
        return {**arguments, "display_url": display_url, "read_url": read_url}

    # ------------------------------------------------------------------ handler

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        deadline = time.monotonic() + context.timeout_s
        try:
            # Already done by the executor; repeated so the handler never trusts its caller.
            arguments = resolve(dict(arguments), context)
        except ValueError as exc:
            return ToolOutput(str(exc), is_error=True)
        baseline = _baseline(arguments, context)
        if isinstance(baseline, BaselineError):
            return _error(baseline.code, baseline.detail)
        if observer is None:
            return _error(XSS_FLOW_OBSERVER_UNAVAILABLE, "no browser observer in this run")
        try:
            directory = artifact_directory(artifact_root, context.run_id, context.call_id)
        except (OSError, ValueError) as exc:
            return _error(XSS_FLOW_ARTIFACT_CONFLICT, type(exc).__name__)
        if directory.exists():
            return _error(
                XSS_FLOW_ARTIFACT_CONFLICT,
                "artifacts of this call ID already exist; nothing was sent",
            )
        known = tuple(extra_secrets()) if extra_secrets is not None else ()
        recorded = store.get(context.run_id, baseline.call_id) if baseline.owned else None
        if recorded is not None:
            known += tuple(secret for secret in display_secrets(recorded) if secret not in known)
        flow = _Flow(baseline=baseline, context=context, arguments=arguments, known_secrets=known)
        write_url = baseline.url_without_query

        # Step 0: policy gates. Nothing is sent and nothing is spent by any of them.
        for url in dict.fromkeys((flow.display_url, flow.read_url)):
            if (
                policy.url_scope_error("display_url", url) is not None
                or not _repeat_safe_plain_get(url, policy.repeat_safe_get_targets)
                or (repeat_safe_target_check is not None and not repeat_safe_target_check(url))
            ):
                return _blocked(
                    XSS_FLOW_DISPLAY_NOT_REPEAT_SAFE,
                    "display_url and read_url must be confirmed repeat-safe GET targets of "
                    "this run",
                )
        if write_policy.url_scope_error("url", write_url) is not None or not available(
            baseline.method, write_url, context.run_id
        ):
            return _blocked(
                XSS_FLOW_WRITE_NOT_APPROVED,
                f"no unspent {XSS_STORED_FLOW_TOOL} approval for the exact write URL "
                f"({baseline.method}) of this worker; do not retry, report the missing approval",
            )
        try:
            directory.mkdir(parents=True)
        except OSError:
            return _error(XSS_FLOW_ARTIFACT_CONFLICT, "artifact directory could not be created")
        value = baseline.value_of(flow.target_field) or ""
        if not (
            is_replayable(baseline, known)
            and not is_sensitive_name(flow.target_field)
            and mask_known_secrets(value, known) == value
            and mask_text(value) == value
        ):
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_UNREPLAYABLE,
                "기록된 쓰기 요청에 마스킹된 값, 자격 증명 이름의 필드 또는 비밀값이 있어 "
                "호스트가 이 요청을 다시 보내지 않았습니다.",
                "모든 값이 읽을 수 있고 비밀값이 없는, 이 워커가 기록한 쓰기 요청",
                "이 워커에서 정상 쓰기 요청을 다시 기록하거나 기존 다단계 저장형 절차를 쓴다.",
            ))
        authenticated, csrf = _recorded_credentials(_source_record(arguments, context))
        if csrf:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_UNREPLAYABLE,
                "기록된 쓰기 요청에 CSRF 토큰 헤더가 있어 호스트가 복사하지 않는 값 없이는 "
                "거부되므로 다시 보내지 않았습니다.",
                "CSRF 토큰 헤더 없이 성공한, 이 실행이 기록한 쓰기 요청",
                "CSRF 토큰 없이 받아들여지는 쓰기를 이 실행에서 관찰하지 못했으면 REVIEW로 "
                "남긴다. 기존 다단계 저장형 절차(xss_probe_plan stored 모드 → 승인된 "
                "http_send)도 CSRF 값을 옮기지 않으므로 같은 전제가 필요하다.",
            ))
        if authenticated and flow.write_auth_id is None:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_WRITE_AUTH_REQUIRED,
                "기록된 쓰기 요청은 인증된 요청이었으나 write_auth_context_id가 없어 익명으로 "
                "다시 보내지 않았습니다. 승인은 소비하지 않았습니다.",
                "기록된 쓰기와 같은 사용자의 쓰기용 인증 맥락(write_auth_context_id)",
                "쓰기를 기록한 사용자의 인증 맥락 ID를 write_auth_context_id로 주고 다시 호출한다.",
            ))
        session = _display_session(flow)
        if isinstance(session, _Stop):
            return _conclude(flow, directory, session)
        observe_with, observe_policy, auth_headers, auth_cookies = session
        flow.probe_id = mint()
        flow.canary = stored_img_onerror_canary(flow.probe_id)
        # Rebuilt before anything is sent or spent: a multipart form whose framing the canary
        # would change is refused here rather than after the approval is spent.
        try:
            url, body = baseline.rebuilt(flow.target_field, flow.canary)
        except ValueError:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_UNREPLAYABLE,
                "기록된 쓰기 요청에서 대상 필드 하나만 바꾼 요청을 만들 수 없어 보내지 "
                "않았습니다.",
                "대상 텍스트 필드 하나만 바꿀 수 있는, 이 워커가 기록한 쓰기 요청",
            ))

        def send(
            index: int, role: str, method: str, url: str, headers: Mapping[str, str],
            body: str | None, auth_id: str | None,
        ) -> Record:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("stored flow call deadline passed")
            request: dict[str, Any] = {"url": url, "method": method, "headers": dict(headers)}
            if auth_id is not None:
                request["auth_context_id"] = auth_id
            record = send_recorded(
                request, body,
                ToolContext(
                    run_id=context.run_id,
                    call_id=f"{context.call_id}.http.{index:04d}",
                    timeout_s=min(_HTTP_TIMEOUT_S, remaining),
                ),
                store=store, limits=limits, transport=transport, proxy=proxy,
                auth_store=auth_store, network_budget=network_budget,
                producer_call_id=context.call_id,
            )
            flow.sent.append((role, record))
            return record

        def observe(role: str) -> BrowserObservationResult | str:
            """The observer's valid result, else the reason code of an unusable one."""
            remaining = deadline - time.monotonic()
            if remaining <= 1:
                return XSS_BROWSER_INCOMPLETE
            request = BrowserObservationRequest(
                display_url=flow.display_url,
                probe_id=flow.probe_id,
                observed_value=flow.canary,
                policy=observe_policy,
                timeout_s=min(remaining, _BROWSER_TIMEOUT_S),
                max_requests=_BROWSER_MAX_REQUESTS,
                auth_headers=dict(auth_headers),
                auth_cookies=auth_cookies,
                record_blocked_requests=True,
                baseline_control=role == "baseline",
                require_queryless_subrequests=True,
            )
            try:
                result = observe_with(request)
            except Exception:
                return XSS_BROWSER_INCOMPLETE
            if not isinstance(result, BrowserObservationResult):
                return XSS_BROWSER_INCOMPLETE
            if type(result.blocked_requests) is int and result.blocked_requests > 0:
                return XSS_BROWSER_BLOCKED_REQUESTS
            if not _result_valid(result, request.max_requests):
                return XSS_BROWSER_INCOMPLETE
            return result

        # Step 1: the display path before the write.
        try:
            before = send(
                1, ROLE_BASELINE_READ, "GET", flow.read_url, {"Accept": "*/*"}, None,
                flow.display_auth_id,
            )
        except (RecordedSendRefused, TimeoutError, AuthContextError):
            before = None
        before_body = _body_text(before, response=True) if before is not None else None
        if before is None or not _successful(before) or before_body is None:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_READ_FAILED,
                "쓰기 전 조회가 완전한 2xx 응답을 받지 못해 쓰기를 보내지 않았습니다.",
                "리다이렉트·오류·잘림 없는 쓰기 전 조회 응답",
                "표시 경로와 표시용 인증 맥락을 확인한 뒤 다시 호출한다.",
                handoff=True,
            ))
        if PROBE_PREFIX in before_body:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_SIGNAL_PRESENT,
                "쓰기 전 조회 응답에 이미 프로브 표식이 있어 새 쓰기의 효과와 구분할 수 "
                "없으므로 쓰기를 보내지 않았습니다.",
                "프로브 표식이 없는 쓰기 전 표시 경로",
                "이전 시험 값이 남은 표시 경로를 정리한 뒤 다시 호출한다.",
            ))
        control = observe("baseline")
        if isinstance(control, str):
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_BROWSER_INCOMPLETE,
                "쓰기 전 브라우저 관찰이 완료되지 않아 쓰기를 보내지 않았습니다"
                + (" (차단된 요청)." if control == XSS_BROWSER_BLOCKED_REQUESTS else "."),
                "차단·오류 없이 완료된 쓰기 전 브라우저 관찰",
                "표시 경로가 이 실행의 브라우저 범위에서 열리는지 확인한다.",
            ))
        _keep_observation(flow, "baseline", control, before)
        if (
            control.probe_executed
            or control.dom_element_created
            or control.literal_value_visible
            or control.probe_before_render is not None
            or control.probe_after_render is not None
            or control.probe_after_reload is not None
        ):
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_SIGNAL_PRESENT,
                "쓰기 전 브라우저 관찰에 이미 실행·표시 신호가 있어 쓰기를 보내지 않았습니다.",
                "실행·요소·문자 표시 신호가 없는 쓰기 전 브라우저 관찰",
                "이전 시험 값이 남은 표시 경로를 정리한 뒤 다시 호출한다.",
            ))
        if control.reproduced_after_reload is not True:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_BASELINE_BROWSER_INCOMPLETE,
                "쓰기 전 브라우저 관찰이 새로고침 후 같은 상태로 재현되지 않아 쓰기를 "
                "보내지 않았습니다.",
                "새로고침 후에도 같은 쓰기 전 브라우저 관찰",
            ))
        if deadline - time.monotonic() < _POST_WRITE_BUDGET_S:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_DEADLINE_BEFORE_WRITE,
                "쓰기 후 관찰에 필요한 시간이 남지 않아 쓰기를 보내지 않았습니다.",
                "쓰기와 쓰기 후 관찰을 마칠 수 있는 남은 시간",
                "예산이 충분한 새 호출로 다시 시도한다.",
            ))

        # Step 2: the one controlled write. The approval is spent here and nowhere earlier.
        decision = authorize(baseline.method, write_url, context.run_id)
        if not decision.allowed:
            reason = decision.code or decision.rule or "denied"
            return _blocked(
                XSS_FLOW_WRITE_NOT_APPROVED,
                f"{reason}: {mask_text(decision.reason)[:300]}",
            )
        # Spent from here on, whatever happens next (as for http_send). Never resent.
        flow.spent = {
            "approval_ref": decision.approval_ref,
            "approval_remaining": decision.approval_remaining,
        }
        try:
            write = send(
                2, ROLE_PROBE_WRITE, baseline.method, url, dict(baseline.replay_headers),
                body, flow.write_auth_id,
            )
        except (RecordedSendRefused, TimeoutError, AuthContextError):
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_WRITE_REFUSED,
                "승인을 소비했으나 쓰기 요청을 보내지 못했습니다(인증 맥락 사용 중 또는 "
                "시간 초과).",
                "전송된 프로브 쓰기 요청",
                "새 쓰기 승인을 받아 다시 호출한다. 같은 승인으로 반복하지 않는다.",
            ))
        except Exception:
            flow.write_sent = True  # unknown: it may have reached the target
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_WRITE_REJECTED,
                "쓰기 요청 전송 중 오류가 발생해 결과를 알 수 없습니다. 다시 보내지 않았습니다.",
                "오류 없이 기록된 프로브 쓰기 요청과 응답",
            ))
        flow.write_sent = True
        if not _successful(write):
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_WRITE_REJECTED,
                "쓰기 요청이 2xx 응답을 받지 못했습니다(거부, 리다이렉트, 오류 또는 시간 "
                "초과). 결과를 알 수 없는 경우에도 다시 보내지 않았습니다.",
                "리다이렉트·오류 없는 2xx 쓰기 응답",
                "쓰기 요청에 CSRF 헤더 등 호스트가 복사하지 않는 값이 필요한지 확인하고, "
                "필요하면 기존 다단계 저장형 절차를 쓴다.",
            ))
        sent_body = (write.get("request") or {}).get("body") or {}
        written = (
            _multipart_write_values(write, baseline.body_content_type, flow.probe_id)
            if baseline.location == MULTIPART_LOCATION
            else _write_values(write, flow.probe_id)
        )
        if (
            not isinstance(sent_body, Mapping)
            or sent_body.get("truncated") is not False
            or sent_body.get("text") != body
            or written != [flow.canary]
        ):
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_WRITE_NOT_SINGLE_FIELD,
                "기록된 쓰기 요청이 한 필드만 바꾼 요청과 일치하지 않습니다.",
                "한 필드에만 카나리가 들어간 기록된 쓰기 요청",
            ))

        # Step 3: the display path after the write, with the observer's own reload.
        try:
            after = send(
                3, ROLE_POST_WRITE_READ, "GET", flow.read_url, {"Accept": "*/*"}, None,
                flow.display_auth_id,
            )
        except (RecordedSendRefused, TimeoutError, AuthContextError):
            after = None
        after_body = _body_text(after, response=True) if after is not None else None
        if after is None or not _successful(after) or after_body is None:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_READ_FAILED,
                "쓰기 후 조회가 완전한 2xx 응답을 받지 못했습니다.",
                "리다이렉트·오류·잘림 없는 쓰기 후 조회 응답",
            ))
        if flow.probe_id not in after_body:
            return _conclude(flow, directory, _Stop(
                XSS_FLOW_DISPLAY_NOT_LINKED,
                "쓰기는 성공했으나 쓰기 후 조회 응답에 프로브가 없습니다. 이 표시 경로에는 "
                "저장값이 나타나지 않습니다.",
                "쓰기 후 조회 응답에 나타난 고유 프로브",
                _DELAYED_FIRE + " 값이 JSON API 응답에만 있으면 그 GET을 read_url로 준다.",
                handoff=True,
            ))
        result = observe("probe")
        if isinstance(result, str):
            return _conclude(flow, directory, _Stop(
                result,
                "쓰기 후 브라우저 관찰이 완료되지 않았습니다"
                + (" (차단된 요청)." if result == XSS_BROWSER_BLOCKED_REQUESTS else "."),
                "차단·오류 없이 완료된 쓰기 후 브라우저 관찰",
            ))
        observation = _keep_observation(flow, "probe", result, after, control=control)
        proof = classify_browser_proof(observation, baseline_required=True)
        return _conclude(flow, directory, None, proof.verdict, proof.reason_code)

    # ------------------------------------------------------------------ auth

    def _display_session(flow: _Flow) -> _Session | _Stop:
        """Observer, policy and credentials of the display side (design 2.4), or why the
        display path cannot be opened with what the call named. The write context never
        reaches the browser."""
        def refuse(detail: str) -> _Stop:
            return _Stop(
                XSS_FLOW_AUTH_SEPARATION,
                f"표시 경로를 이 호출의 인증 맥락으로 열 수 없습니다: {detail}",
                "쓰기와 분리되어 검증된 표시용 인증 맥락",
                _DELAYED_FIRE,
                handoff=True,
            )

        assert observer is not None
        write_id, display_id = flow.write_auth_id, flow.display_auth_id
        write_url = flow.baseline.url_without_query
        cross_origin = _origin(flow.display_url) != _origin(write_url)
        headers: dict[str, str] = {}
        cookies: tuple[dict[str, object], ...] = ()
        try:
            if write_id is not None:
                assert auth_store is not None
                auth_store.inject(write_id, write_url, {}, method=flow.baseline.method)
            if display_id is not None:
                assert auth_store is not None
                headers = auth_store.inject(display_id, flow.display_url, {})
                cookies = auth_store.xss_browser_cookies(display_id, flow.display_url)
                if not headers and not cookies:
                    return refuse("표시용 인증 맥락에 자격 증명이 없습니다.")
            if not cross_origin:
                return observer, policy, headers, cookies
            if (
                admin_observer is None or auth_store is None
                or write_id is None or display_id is None
                or not auth_store.distinct(write_id, display_id)
            ):
                return refuse(
                    "쓰기와 다른 출처의 표시 경로는 쓰기 맥락과 구별되는 검증된 관리자 "
                    "쿠키 세션이 필요합니다."
                )
            bound_run, bound_origin, _ = auth_store.xss_cookie_session_scope(display_id)
            if (
                bound_run != store.cookie_run_id(flow.context.run_id)
                or _origin(bound_origin) != _origin(flow.display_url)
            ):
                return refuse("관리자 세션이 이 실행·표시 출처에 묶여 있지 않습니다.")
            verification_url = auth_store.xss_cookie_verification_url(display_id)
        except (AuthContextError, KeyError, TypeError, ValueError):
            return refuse("인증 맥락이 만료됐거나 대상 출처 밖입니다.")
        bounded = _admin_browser_policy(
            policy, flow.read_url, flow.read_url, flow.display_url, verification_url
        )
        return admin_observer, bounded, headers, cookies

    # ------------------------------------------------------------------ records

    def _keep_observation(
        flow: _Flow, role: str, result: BrowserObservationResult, read: Record,
        *, control: BrowserObservationResult | None = None,
    ) -> dict[str, Any]:
        """Store one program-owned observation; the post-write one carries the baseline's
        facts so the classifier sees both."""
        write = flow.record(ROLE_PROBE_WRITE)
        before = flow.record(ROLE_BASELINE_READ)
        observation: dict[str, Any] = {
            "source_kind": "browser_runtime",
            "observation_kind": "stored_flow",
            "observation_role": role,
            "source_transaction_id": read.get("transaction_id"),
            "observed_value": flow.canary,
            "probe_id": flow.probe_id,
            "display_url": flow.display_url,
            "observed_at": datetime.now(UTC).isoformat(),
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
            "requests_seen": result.requests_seen,
            "response_modified": False,
            "devtools_injected": False,
        }
        if before is not None:
            observation["baseline_transaction_id"] = before.get("transaction_id")
        if control is not None:
            observation.update({
                "write_transaction_id": write.get("transaction_id") if write else None,
                "baseline_probe_executed": control.probe_executed,
                "baseline_dom_element_created": control.dom_element_created,
                "baseline_literal_value_visible": control.literal_value_visible,
                "baseline_reproduced_after_reload": control.reproduced_after_reload,
                "baseline_observation_complete": control.observation_complete,
                "baseline_observation_window_ms": control.observation_window_ms,
            })
        observation_id = f"{flow.context.call_id}.browser.{role}"
        observations._record_runtime(flow.context.run_id, observation_id, observation)
        flow.observations.append((observation_id, role, observation))
        return observation

    # ------------------------------------------------------------------ deciding

    def _conclude(
        flow: _Flow, directory: Path, stop: _Stop | None,
        verdict: Verdict = Verdict.REVIEW, reason_code: str = "",
    ) -> ToolOutput:
        finding = _finding(flow, stop, verdict, reason_code)
        digest = ""
        try:
            digest = _write_artifacts(flow, finding, directory)
        except OSError:
            finding = replace(
                finding,
                verdict=Verdict.REVIEW,
                reason_code=XSS_FLOW_ARTIFACT_WRITE_FAILED,
                rationale=(
                    "검증 산출물을 기록하지 못해 매니페스트 다이제스트가 없으므로 판정을 "
                    "내리지 않습니다. " + finding.rationale
                ),
                missing_evidence=(*finding.missing_evidence, "이 호출의 산출물 매니페스트"),
                remediation="",
            )
        summary: dict[str, Any] = {
            "verdict": finding.verdict,
            "reason_code": finding.reason_code,
            "write_sent": flow.write_sent,
            "approval_spent": bool(flow.spent),
            "requests_recorded": len(flow.sent),
            "evidence_call_ids": [ref.call_id for ref in finding.evidence],
            "observation_call_ids": [item for item, _, _ in flow.observations],
            "cleanup": {"status": CLEANUP_NOT_REQUESTED},
        }
        if flow.probe_id:
            summary["probe_id"] = flow.probe_id
        if stop is not None and stop.handoff:
            summary["handoff"] = {
                "chain": "delayed_fire",
                "location": flow.baseline.location,
                "parameter": flow.target_field,
                "source_call_id": flow.baseline.call_id,
            }
        return ToolOutput(
            json.dumps(flow.mask(summary), ensure_ascii=False),
            findings=(finding,),
            verifier_artifact_sha256=digest,
            **flow.spent,
        )

    def _finding(
        flow: _Flow, stop: _Stop | None, verdict: Verdict, reason_code: str
    ) -> Finding:
        missing: tuple[str, ...] = ()
        next_checks: tuple[str, ...] = ("동일 입력·표시 경로를 수정 후 재검증",)
        if stop is not None:
            verdict, reason_code = Verdict.REVIEW, stop.reason_code
            rationale = stop.rationale
            missing = (stop.missing,)
            next_checks = (stop.next_check,) if stop.next_check else ()
        elif verdict is Verdict.FAIL:
            rationale = (
                "호스트가 한 필드만 바꿔 저장한 프로브가 표시 경로에서 요소로 생성되어 "
                "실행됐고 새로고침 후에도 재현됐습니다. 쓰기 전 같은 경로에는 신호가 없었습니다."
            )
        elif verdict is Verdict.PASS:
            rationale = (
                "호스트가 저장한 값이 표시 경로에 문자 그대로 표시됐고 관찰 시간과 "
                "새로고침 동안 요소 생성·실행이 없었습니다."
            )
        else:
            verdict = Verdict.REVIEW
            rationale = "표시 방식 또는 프로브 실행 관찰이 불완전하거나 충돌합니다."
            missing = ("표시·실행 여부의 일관된 재현",)
        limitations = [_SCOPE_LIMITATION]
        if flow.write_sent:
            limitations.append(
                "복구는 수행하지 않았다(cleanup NOT_REQUESTED): 실행 신호만 남기는 카나리 "
                f"값이 {urlsplit(flow.display_url).path or '/'} 표시 경로에 남아 있을 수 있다."
            )
        failed = verdict is Verdict.FAIL
        finding = Finding(
            check="xss",
            verdict=verdict,
            title=flow.mask(
                f"저장형 XSS 점검(호스트 1회 검증): {flow.baseline.method} "
                f"{flow.baseline.path} ({flow.target_field})"
            ),
            target=flow.mask(flow.display_url),
            rationale=flow.mask(rationale),
            evidence=tuple(
                EvidenceRef(str(record.get("transaction_id")), _ROLE_NOTES[role])
                for role, record in flow.sent
            ),
            remediation=_REMEDIATION if failed else "",
            reason_code=reason_code,
            missing_evidence=missing,
            limitations=tuple(limitations),
            next_checks=next_checks,
            confirmed_impact=(
                "저장된 입력이 표시 경로를 여는 브라우저에서 스크립트로 실행된다." if failed else ""
            ),
        )
        return bind_xss_scan_finding(
            finding, flow.context, variant="stored",
            observed_targets=[flow.read_url, flow.display_url],
        )

    # ------------------------------------------------------------------ artifacts

    def _write_artifacts(flow: _Flow, finding: Finding, directory: Path) -> str:
        """Write the private artifacts and return the SHA-256 of the manifest bytes."""
        baseline = flow.baseline
        files: dict[str, bytes] = {
            "request.json": _json_bytes(flow.mask({
                "arguments": dict(flow.arguments),
                "baseline": {
                    "call_id": baseline.call_id,
                    "owned": baseline.owned,
                    "method": baseline.method,
                    "origin": baseline.origin,
                    "path": baseline.path,
                    "location": baseline.location,
                    "body_names": [name for name, _ in baseline.body],
                    "header_names": [name for name, _ in baseline.replay_headers],
                },
                "target_field": flow.target_field,
                "display_url": flow.display_url,
                "read_url": flow.read_url,
                "probe_id": flow.probe_id,
                "timeout_s": flow.context.timeout_s,
            })),
            "observations.json": _json_bytes(flow.mask([
                {"observation_id": item, "role": role, **observation}
                for item, role, observation in flow.observations
            ])),
        }
        for name, data in files.items():
            _atomic_bytes(directory / name, data)
        binding = store.get_worker_binding(flow.context.run_id)
        manifest = {
            "schema_version": MANIFEST_SCHEMA,
            "tool": XSS_STORED_FLOW_TOOL,
            "run_id": binding[0] if binding else "",
            "worker_run_id": flow.context.run_id,
            "call_id": flow.context.call_id,
            "probe_id": flow.probe_id,
            "template_id": (
                f"stored_post_{baseline.location}_img_onerror_variable_v1"
                if flow.probe_id else ""
            ),
            "check": finding.check,
            "verdict": finding.verdict.value,
            "reason_code": finding.reason_code,
            "write_sent": flow.write_sent,
            "approvals": (
                [{"role": "write", "approval_ref": flow.spent["approval_ref"]}]
                if flow.spent else []
            ),
            "cleanup": {"status": CLEANUP_NOT_REQUESTED},
            "transactions": [
                {
                    "transaction_id": record.get("transaction_id"),
                    "role": role,
                    "status": _status(record),
                    "request_body_sha256": _body_sha256(record.get("request")),
                    "response_body_sha256": _body_sha256(record.get("response")),
                }
                for role, record in flow.sent
            ],
            "observations": [
                {
                    "observation_id": item,
                    "role": role,
                    "sha256": _sha256(_json_bytes(flow.mask(observation))),
                }
                for item, role, observation in flow.observations
            ],
            "files": {name: _sha256(data) for name, data in sorted(files.items())},
        }
        data = _json_bytes(flow.mask(manifest))
        _atomic_bytes(directory / "manifest.json", data)
        return _sha256(data)

    return ToolSpec(
        name="xss_verify_stored_flow",
        description=_DESCRIPTION,
        parameters=_PARAMETERS,
        handler=handler,
        # The write is authorized inside the handler, for the URL resolved from the record.
        mutating=False,
        timeout_s=TOOL_TIMEOUT_S,
        url_params=("display_url", "read_url"),
        compaction=CompactionPolicy("pinned"),
        self_authorizing=True,
        resolve_arguments=resolve,
    )


__all__ = [
    "CLEANUP_NOT_REQUESTED",
    "LOCATIONS",
    "MANIFEST_SCHEMA",
    "TOOL_TIMEOUT_S",
    "xss_verify_stored_flow_tool",
]
