"""ENH-10 `passive_http_verify`: one host-sent read graded by the host (Coverage Unlock Slice 1).

docs/engineering/coverage-unlock-rfc.md sections 4.1-4.4. One call is one host-sent GET (the
CORS probe adds only the host's own `Origin`) through the run's `HostGetSender`, so the
read passes exactly the gates of this worker's own `http_request` GET. The host grades its own
fresh capture, read raw from the worker's `TransactionStore`, and returns exactly one finding
whose only evidence is that capture (`producer_call_id` = this call), plus the SHA-256 of
the artifact manifest it wrote: what `AgentLoop._attest_host_verifier` needs (RFC F8).

Secrets (M2, S1): every declared password and PIN of the URL's origin is registered in the run
secret index and with the durable traffic sink (`TrafficStore.register_credentials`) before any
read is sent, so the persisted capture the finding cites holds none raw; a password hash the
grader matched is registered as soon as it is matched. No matched value, body excerpt or cookie
value ever reaches the tool output, the finding or the artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets as _secrets
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from base_harness.redaction import MASK, mask_known_secrets, mask_text
from base_harness.supersession import verifier_subject
from base_harness.tools.auth import AuthContextStore, canonical_http_origin
from base_harness.tools.builtin.common.auth_handoff import (
    HostGetSender,
    ensure_account_context,
)
from base_harness.tools.builtin.oracle.adapter import artifact_directory
from base_harness.tools.transactions import (
    REFERENCE_SOURCE,
    RunInputHistory,
    TransactionStore,
)
from base_harness.types import (
    CompactionPolicy,
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
)
from base_harness.worker_profiles import PASSIVE_HTTP_CHECKS, PASSIVE_HTTP_VERIFY_TOOL

from .checks import (
    HEADER_CHECKS,
    Grade,
    PassiveReason,
    RetiredInput,
    RunInputs,
    grade,
    retired_input,
)

MANIFEST_SCHEMA = "base-harness-passive-http-1"
READ_SUFFIX = ".read"
IDENTITY_SUFFIX = ".identity"
CONTENT_CHECKS = frozenset({"debug_stack_trace_disclosure", "credential_value_disclosure"})

# Fixed refusals (tool output; nothing was sent for any of them).
ARGUMENTS_INVALID = (
    "passive_http_verify: give exactly one of source_call_id and url, and a check from the "
    "enum; nothing was sent"
)
URL_INVALID = (
    "passive_http_verify: url must be an absolute http(s) URL with no credentials, fragment "
    "or masked part; nothing was sent"
)
SOURCE_UNKNOWN = (
    "passive_http_verify: source_call_id is not a recorded read of this run; nothing was sent"
)
SOURCE_NOT_A_READ = (
    "passive_http_verify: source_call_id must name a recorded GET request with a plain URL "
    "(this tool sends only GET); nothing was sent"
)
SOURCE_CONTEXT_UNAVAILABLE = (
    "passive_http_verify: the cited read used an auth context this call cannot reuse; pass "
    "account_id; nothing was sent"
)
NO_AUTH = (
    "passive_http_verify: account_id needs account contexts, which this run does not have; "
    "nothing was sent"
)
ACCOUNT_CONTEXT_INVALID = (
    "passive_http_verify: account_id could not be resolved to a usable account context; the "
    "read was not sent"
)
OUT_OF_SCOPE = (
    "passive_http_verify: url is outside this worker's assessment scope; nothing was sent"
)
CREDENTIALS_UNMASKABLE = (
    "passive_http_verify: this run's traffic store cannot mask declared credentials before "
    "it persists a capture; nothing was sent"
)
ARTIFACT_CONFLICT = (
    "passive_http_verify: artifacts of this call ID already exist or cannot be created; "
    "nothing was sent"
)

_CHECK_TITLES = {
    "missing_hsts": "HSTS(Strict-Transport-Security) 헤더",
    "missing_csp": "콘텐츠 보안 정책(Content-Security-Policy) 헤더",
    "missing_x_content_type_options": "X-Content-Type-Options: nosniff 헤더",
    "missing_clickjacking_protection": "클릭재킹 방어(X-Frame-Options / frame-ancestors)",
    "cors_credentialed_origin_reflection": "자격 증명 허용 CORS 출처 반사",
    "cookie_missing_httponly": "세션 쿠키 HttpOnly 속성",
    "cookie_missing_secure": "세션 쿠키 Secure 속성",
    "cookie_missing_samesite": "세션 쿠키 SameSite 속성",
    "debug_stack_trace_disclosure": "오류 응답의 스택 트레이스 노출",
    "credential_value_disclosure": "선언된 테스트 계정 비밀번호·PIN 또는 비밀번호 해시 노출",
}
_REMEDIATION = {
    "missing_hsts": "HTTPS 응답에 max-age가 0보다 큰 Strict-Transport-Security 헤더를 보낸다.",
    "missing_csp": "HTML 응답에 강제 적용되는 Content-Security-Policy 헤더를 보낸다.",
    "missing_x_content_type_options": "응답에 X-Content-Type-Options: nosniff 헤더를 보낸다.",
    "missing_clickjacking_protection": (
        "HTML 응답에 X-Frame-Options(DENY/SAMEORIGIN) 또는 CSP frame-ancestors를 지정한다."
    ),
    "cors_credentialed_origin_reflection": (
        "자격 증명을 허용하는 CORS 응답은 허용 목록의 출처만 반환하고 요청 Origin을 반사하지 "
        "않는다."
    ),
    "cookie_missing_httponly": "세션 쿠키에 HttpOnly 속성을 지정한다.",
    "cookie_missing_secure": "HTTPS 세션 쿠키에 Secure 속성을 지정한다.",
    "cookie_missing_samesite": "세션 쿠키에 SameSite(Lax 또는 Strict) 속성을 지정한다.",
    "debug_stack_trace_disclosure": (
        "운영 환경에서 디버그 오류 페이지를 끄고 일반화된 오류 메시지만 반환한다."
    ),
    "credential_value_disclosure": (
        "응답에서 비밀번호·PIN·비밀번호 해시 필드를 제거하고 서버 측에서만 검증한다."
    ),
}
_RATIONALE = {
    Verdict.FAIL: (
        "호스트가 이 요청을 직접 다시 보내 받은 응답에서 결정적 판정 조건이 충족됐습니다"
    ),
    Verdict.PASS: (
        "호스트가 이 요청을 직접 다시 보내 받은 이 응답에서는 판정 조건이 충족되지 않았습니다"
    ),
    Verdict.REVIEW: "호스트가 받은 응답만으로는 결정적 판정을 내릴 수 없습니다",
}
_SCOPE_LIMITATION = (
    "이 판정은 이 요청에 대한 이 응답 하나에 한정한다(다른 경로·메서드·인증 문맥은 별도 확인)."
)
_HEADER_LIMITATION = "보안 헤더 판정은 정책의 품질(약한 CSP·짧은 max-age)을 평가하지 않는다."

_DESCRIPTION = (
    "Host-graded passive HTTP check of ONE read. The host re-sends the read itself (a GET "
    "under the same scope and approval as your own http_request GET; the CORS check adds only "
    "an Origin of the host's own .invalid probe origin), grades its own fresh response and "
    "records exactly one finding: FAIL, PASS (scoped to this response to this request) or "
    "REVIEW with reason_code. Give check and either source_call_id (a recorded GET of this "
    "run, replayed with its auth context) or url (absolute, plain); account_id sends the read "
    "with that account's context. Checks: missing_hsts, missing_csp, "
    "missing_x_content_type_options, missing_clickjacking_protection (security headers), "
    "cors_credentialed_origin_reflection, cookie_missing_httponly / _secure / _samesite "
    "(session cookies the response sets; a login POST is out of reach), "
    "debug_stack_trace_disclosure, credential_value_disclosure (declared test-account "
    "passwords and PINs, password hashes). You supply no verdict, header or payload; do not "
    "report your own finding for a check this tool decided. Not for open_redirect "
    "(pentest_oracle decides it)."
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


def _atomic_bytes(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def _plain_url(value: Any) -> str | None:
    """An absolute http(s) URL with a host, no userinfo, no fragment, no masked part."""
    if not isinstance(value, str) or MASK in value or any(c.isspace() for c in value):
        return None
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
        # The strict origin the handler derives (port 0 and other forms it refuses raise
        # AuthContextError, a ValueError): refused here, inside the controlled refusal path.
        canonical_http_origin(value)
    except ValueError:
        return None
    if (
        parts.scheme not in ("http", "https")
        or not parts.hostname
        or "@" in parts.netloc
        or parts.fragment
        or "#" in value
    ):
        return None
    return value


def _in_worker_scope(store: TransactionStore, worker_run_id: str, url: str) -> bool:
    """The worker's bound objective scope check (`TransactionStore.bind_worker`) for `url`;
    True when none is bound. Read from the store's private map (it has no public reader)."""
    lock = getattr(store, "_lock", None)
    scopes = getattr(store, "_worker_scopes", None)
    if lock is None or not isinstance(scopes, dict):
        return True
    with lock:
        scope_check = scopes.get(worker_run_id)
    if scope_check is None:
        return True
    try:
        allowed, _reason = scope_check(url)
    except (TypeError, ValueError):
        return False
    return allowed is True


def summarize_retired_request(request: Any, captured: bool) -> tuple[str, RetiredInput]:
    """The `TransactionStore` retired-input summarizer of this tool (M3): the request's
    canonical origin ("" when it has none, which matches every origin) and its
    `RetiredInput`. Registered by `passive_http_verify_tool`."""
    if not isinstance(request, Mapping):
        return "", RetiredInput(False)
    url = request.get("url")
    try:
        origin = canonical_http_origin(url) if isinstance(url, str) else ""
    except ValueError:
        origin = ""
    return origin, retired_input(request, captured=captured)


def _sink_accounted(store: TransactionStore, history: RunInputHistory) -> bool:
    """Whether every durable capture row of the run belongs to a live worker of the run or to
    a worker whose inputs `discard` kept (M3). A row of any other worker has an unknown
    origin, so the whole run is incomplete. Without a countable sink only a run with a single
    capturing worker can be shown complete (the rows cannot be reconciled)."""
    sink = store.durable_sink
    if sink is None:
        return True
    count = getattr(sink, "count", None)
    if not callable(count):
        return not history.multiple and not history.retired
    parent = history.parent_run_id
    if any(retired.rows is None for retired in history.retired.values()):
        return False

    def captures(**scope: Any) -> int:
        return count(run_id=parent, **scope) - count(
            run_id=parent, source=REFERENCE_SOURCE, **scope,
        )

    try:
        total = captures()
        covered = sum(captures(worker_run_id=worker) for worker in history.workers)
    except Exception:  # any sink failure only makes the history incomplete (fail closed)
        return False
    covered += sum(retired.rows or 0 for retired in history.retired.values())
    return type(total) is int and total == covered


def run_requests(
    store: TransactionStore, worker_run_id: str, origin: str,
) -> tuple[list[Mapping[str, Any]], bool, list[RetiredInput]]:
    """Raw requests every worker of this worker's engine run stored for `origin` (M3).

    Returns (requests, complete, retired). `complete` is the run-level answer: False when a
    capture of the run cannot be attributed to an origin (a store this code does not know, a
    worker that finished without a summary, durable rows of an unknown worker). `retired` is
    what `discard` kept of finished workers' requests to `origin` only: a finished worker's
    requests to another origin never make this origin incomplete."""
    history_of = getattr(store, "run_input_history", None)
    if not callable(history_of):
        return [], False, []
    history: RunInputHistory = history_of(worker_run_id)
    complete = (
        not history.untracked
        and all(retired.summaries is not None for retired in history.retired.values())
        and _sink_accounted(store, history)
    )
    requests = []
    for record in history.records:
        request = record.get("request") if isinstance(record, Mapping) else None
        url = request.get("url") if isinstance(request, Mapping) else None
        try:
            same = isinstance(url, str) and canonical_http_origin(url) == origin
        except ValueError:
            same = False
        if same:
            requests.append(request)
    retired: list[RetiredInput] = []
    for worker in history.retired.values():
        for request_origin, summary in worker.summaries or ():
            if request_origin in (origin, ""):
                retired.append(
                    summary if isinstance(summary, RetiredInput) else RetiredInput(False)
                )
    return requests, complete, retired


@dataclass(frozen=True, slots=True)
class _Target:
    url: str
    auth_context_id: str | None
    source_call_id: str = ""


def passive_http_verify_tool(
    store: TransactionStore,
    sender: HostGetSender,
    *,
    auth_store: AuthContextStore | None,
    declared_secrets: Callable[[str], Sequence[str]],
    artifact_root: Path,
) -> ToolSpec:
    """The ENH-10 host verifier over this run's store and its `http_request` sending seam.

    - `store`: the worker's transactions; the fresh capture is read raw from it (section 4.1),
      and M3 scans the run's raw stored requests;
    - `sender`: the run's one `HostGetSender` (gate parity); the CORS probe passes
      `extra_headers={"Origin": ...}`;
    - `auth_store`: resolves an optional `account_id` to its context (None: no account reads);
    - `declared_secrets`: original declared passwords and PINs scoped to the supplied URL's
      origin (section 4.2 M2);
    - `artifact_root`: where each call's manifest is written (attestation, F8)."""
    # M3: a finishing worker's request inputs are summarized before its raw records go.
    set_summarizer = getattr(store, "set_retired_input_summarizer", None)
    if callable(set_summarizer):
        set_summarizer(summarize_retired_request)
    # One probe origin per tool instance (one per run): never resolvable (.invalid).
    probe_origin = f"https://pv-{_secrets.token_hex(6)}.invalid"

    def _resolve_target(arguments: Mapping[str, Any], context: ToolContext) -> _Target | str:
        source_call_id = arguments.get("source_call_id")
        if source_call_id is None:
            url = _plain_url(arguments.get("url"))
            return _Target(url, None) if url else URL_INVALID
        own = store.get(context.run_id, source_call_id)
        recorded = own
        if recorded is None:
            recorded, _ = store.resolve_reference(context.run_id, source_call_id)
        request = recorded.get("request") if isinstance(recorded, Mapping) else None
        if not isinstance(request, Mapping):
            return SOURCE_UNKNOWN
        url = _plain_url(request.get("url"))
        # The tool sends only GET: a HEAD, OPTIONS or any other recorded method is not replayed
        # as a GET, whose headers and behaviour may differ.
        if url is None or request.get("method") != "GET":
            return SOURCE_NOT_A_READ
        context_id = request.get("auth_context_id")
        if context_id is None and not request.get("context_ref"):
            return _Target(url, None, source_call_id)
        if (
            own is None
            or not isinstance(context_id, str)
            or auth_store is None
            or not auth_store.exists(context_id)
        ):
            return SOURCE_CONTEXT_UNAVAILABLE
        return _Target(url, context_id, source_call_id)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        check = arguments.get("check")
        if (
            check not in PASSIVE_HTTP_CHECKS
            or ("source_call_id" in arguments) == ("url" in arguments)
            or set(arguments) - {"check", "source_call_id", "url", "account_id"}
        ):
            return ToolOutput(ARGUMENTS_INVALID, is_error=True)
        target = _resolve_target(arguments, context)
        if isinstance(target, str):
            return ToolOutput(target, is_error=True)
        try:
            directory = artifact_directory(artifact_root, context.run_id, context.call_id)
        except (OSError, ValueError):
            return ToolOutput(ARTIFACT_CONFLICT, is_error=True)
        if directory.exists():
            return ToolOutput(ARTIFACT_CONFLICT, is_error=True)
        url = target.url
        origin = canonical_http_origin(url)  # _plain_url already accepted this origin
        auth_context_id = target.auth_context_id
        account_id = arguments.get("account_id")
        if account_id is not None and auth_store is None:
            return ToolOutput(NO_AUTH, is_error=True)
        # M2/S1: every declared password and PIN of this origin is in the run secret index and
        # masked by the durable traffic sink BEFORE any read (identity or graded) is sent, so
        # the persisted capture the finding cites never holds one raw. The sink's own literal
        # masking drops values shorter than 8 characters (every PIN).
        declared = tuple(s for s in declared_secrets(url) if isinstance(s, str) and s)
        if declared:
            sink = store.durable_sink
            register_credentials = getattr(sink, "register_credentials", None)
            if sink is not None and not callable(register_credentials):
                return ToolOutput(CREDENTIALS_UNMASKABLE, is_error=True)
            store.register_run_secrets(context.run_id, *declared)
            if callable(register_credentials):
                register_credentials(*declared)
        if account_id is not None:
            # The selected URL passes every gate that spends nothing (the http_request schema
            # and narrowing, the exact-GET scope check, the worker's objective scope) before an
            # identity GET may be sent for it.
            if not _in_worker_scope(store, context.run_id, url):
                return ToolOutput(OUT_OF_SCOPE, is_error=True, policy_blocked=True)
            blocked = sender.precheck(url, context, auth_context_id=auth_context_id)
            if blocked is not None:
                return ToolOutput(
                    blocked.refusal, is_error=True, policy_blocked=blocked.policy_blocked,
                )
            try:
                ensured = ensure_account_context(
                    auth_store, store, sender, context, origin, account_id,
                    identity_call_id=context.call_id + IDENTITY_SUFFIX,
                )
            except ValueError:  # AuthContextError included
                return ToolOutput(ACCOUNT_CONTEXT_INVALID, is_error=True)
            if ensured.is_error:
                return ensured
            auth_context_id = json.loads(ensured.content)["auth_context_id"]
        transaction_id = context.call_id + READ_SUFFIX
        sent = sender.get(
            url, context, transaction_id=transaction_id, auth_context_id=auth_context_id,
            extra_headers=(
                {"Origin": probe_origin}
                if check == "cors_credentialed_origin_reflection" else None
            ),
        )
        spent = {"approval_ref": sent.approval_ref, "approval_remaining": sent.approval_remaining}
        if sent.record is None:
            return ToolOutput(
                sent.refusal, is_error=True, policy_blocked=sent.policy_blocked, **spent,
            )
        # The raw fresh capture (the public copy is masked; F6).
        record = store.get(context.run_id, transaction_id) or sent.record
        graded_secrets = declared if check == "credential_value_disclosure" else ()

        def inputs() -> RunInputs:
            requests, complete, retired = run_requests(store, context.run_id, origin)
            return RunInputs.from_requests(requests, complete=complete, retired=retired)

        graded = grade(
            check, record, url=url, probe_origin=probe_origin, secrets=graded_secrets,
            inputs=inputs,
        )
        # M2: matched values (hashes too, which are not declared) enter the run secret index
        # before anything is written or shown.
        if graded.matched_secrets:
            store.register_run_secrets(context.run_id, *graded.matched_secrets)
        masking = tuple(sorted(
            {*declared, *graded.matched_secrets} - {""}, key=len, reverse=True,
        ))
        finding = _finding(check, graded, url, transaction_id, masking)
        digest = ""
        try:
            directory.mkdir(parents=True, exist_ok=False)
            digest = _write_artifacts(
                directory, arguments, context, target, check, finding, graded, record,
                transaction_id, auth_context_id is not None, masking,
                probe_origin if check == "cors_credentialed_origin_reflection" else "",
            )
        except OSError:
            finding = replace(
                finding,
                verdict=Verdict.REVIEW,
                reason_code=PassiveReason.ARTIFACT_WRITE_FAILED.value,
                rationale=(
                    "검증 산출물을 기록하지 못해 매니페스트 다이제스트가 없으므로 판정을 "
                    "내리지 않습니다."
                ),
                missing_evidence=("이 호출의 산출물 매니페스트",),
                remediation="",
            )
        # Header checks cover the origin. Other checks grade one URL: a singleton digest
        # makes the subject subset test require equality, even for a URL without a query.
        header_check = check in HEADER_CHECKS
        subject = verifier_subject(
            origin + "/" if header_check else url,
            () if header_check else (hashlib.sha256(url.encode()).hexdigest(),),
            authenticated=auth_context_id is not None, secrets=masking,
        )
        response = record.get("response") if isinstance(record, Mapping) else None
        summary: dict[str, Any] = {
            "check": check,
            "verdict": finding.verdict.value,
            "reason_code": finding.reason_code,
            "transaction_id": transaction_id,
            "status": response.get("status") if isinstance(response, Mapping) else None,
            "evidence_call_ids": [ref.call_id for ref in finding.evidence],
        }
        if target.source_call_id:
            summary["source_call_id"] = target.source_call_id
        return ToolOutput(
            json.dumps(_mask(summary, masking), ensure_ascii=False),
            findings=(finding,),
            verifier_artifact_sha256=digest,
            verifier_subject=subject,
            **spent,
        )

    return ToolSpec(
        name=PASSIVE_HTTP_VERIFY_TOOL,
        description=_DESCRIPTION,
        parameters={
            "type": "object",
            "properties": {
                "check": {"enum": sorted(PASSIVE_HTTP_CHECKS)},
                "source_call_id": {"type": "string", "pattern": "\\S"},
                "url": {"type": "string", "pattern": "\\S"},
                "account_id": {"type": "string", "pattern": "\\S"},
            },
            "required": ["check"],
            "additionalProperties": False,
        },
        handler=handler,
        compaction=CompactionPolicy("pinned"),
        # The host asks the guard itself for its one GET (HostGetSender).
        self_authorizing=True,
    )


def _mask(value: Any, secrets: Sequence[str]) -> Any:
    masked = mask_known_secrets(value, secrets)
    if isinstance(masked, str):
        return mask_text(masked, secrets)
    return masked


def _finding(
    check: str, graded: Grade, url: str, transaction_id: str, secrets: Sequence[str],
) -> Finding:
    verdict = graded.verdict
    failed = verdict is Verdict.FAIL
    title = f"패시브 HTTP 점검(호스트 검증): {_CHECK_TITLES[check]}"
    limitations = [_SCOPE_LIMITATION]
    if check in HEADER_CHECKS:
        limitations.append(_HEADER_LIMITATION)
    return Finding(
        check=check,
        verdict=verdict,
        title=title,
        target=_mask(url, secrets),
        rationale=f"{_RATIONALE[verdict]} (사유 코드 {graded.reason.value}).",
        evidence=(EvidenceRef(transaction_id, "호스트 재전송 조회"),),
        remediation=_REMEDIATION[check] if failed else "",
        reason_code=graded.reason.value,
        missing_evidence=(
            ("결정적 판정을 위한 완전한 응답 또는 실행 입력과 구별되는 증거",)
            if verdict is Verdict.REVIEW else ()
        ),
        limitations=tuple(limitations),
        next_checks=("수정 후 같은 요청으로 재검증",) if failed else (),
    )


def _write_artifacts(
    directory: Path, arguments: Mapping[str, Any], context: ToolContext, target: _Target,
    check: str, finding: Finding, graded: Grade, record: Mapping[str, Any],
    transaction_id: str, authenticated: bool, secrets: Sequence[str], probe_origin: str,
) -> str:
    """Write the private artifacts and return the SHA-256 of the manifest bytes. Nothing in
    them is a body excerpt, a cookie value or a matched secret (only facts and digests)."""
    response = record.get("response") if isinstance(record, Mapping) else None
    body = response.get("body") if isinstance(response, Mapping) else None
    text = body.get("text") if isinstance(body, Mapping) else None
    files = {
        "request.json": _json_bytes(_mask({
            "arguments": dict(arguments),
            "check": check,
            "url": target.url,
            "source_call_id": target.source_call_id,
            "authenticated": authenticated,
            "probe_origin": probe_origin,
        }, secrets)),
        "grade.json": _json_bytes(_mask({
            "verdict": graded.verdict.value,
            "reason_code": graded.reason.value,
            "facts": dict(graded.facts),
            "secrets_registered": len(graded.matched_secrets),
        }, secrets)),
    }
    for name, data in files.items():
        _atomic_bytes(directory / name, data)
    manifest = {
        "schema_version": MANIFEST_SCHEMA,
        "tool": PASSIVE_HTTP_VERIFY_TOOL,
        "worker_run_id": context.run_id,
        "call_id": context.call_id,
        "check": check,
        "verdict": finding.verdict.value,
        "reason_code": finding.reason_code,
        "transactions": [{
            "transaction_id": transaction_id,
            "role": "host_read",
            "status": response.get("status") if isinstance(response, Mapping) else None,
            "response_body_sha256": _sha256(text.encode("utf-8")) if isinstance(text, str) else "",
        }],
        "files": {name: _sha256(data) for name, data in sorted(files.items())},
    }
    # Host identifiers and digests only; masking them would break the digests it lists.
    data = _json_bytes(manifest)
    _atomic_bytes(directory / "manifest.json", data)
    return _sha256(data)


__all__ = [
    "MANIFEST_SCHEMA",
    "READ_SUFFIX",
    "passive_http_verify_tool",
    "run_requests",
    "summarize_retired_request",
]
