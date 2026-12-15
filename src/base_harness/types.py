"""하네스 전 모듈이 공유하는 데이터 계약.

이 파일은 값 객체만 담는다. 동작(I/O, 검증, 실행)은 각 모듈이 소유한다.
필드를 바꾸면 모든 모듈에 영향이 가므로, 추가는 기본값과 함께 하고 삭제·이름 변경은
README의 "계약 변경 절차"를 따른다.
"""

from __future__ import annotations

import copy
import hashlib
import math
import re
from collections.abc import Callable, Collection, Mapping, MutableSequence, Sequence
from dataclasses import dataclass, fields, is_dataclass, replace
from dataclasses import field as dc_field
from enum import Enum, StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Literal

from base_harness.requirements import RequirementError, normalize_requirement_texts
from base_harness.settlement import (
    COVERAGE_PRODUCER,
    XSS_EXECUTION_ARTIFACT,
    XSS_EXECUTION_COLUMNS,
    Criteria,
    Rule,
    check_contract_declaration,
    check_coverage_declaration,
)

if TYPE_CHECKING:  # write_policy imports this module; annotation only.
    from base_harness.policy.write_policy import WritePolicy

Role = Literal["system", "user", "assistant", "tool"]
REVIEW_PROFILE_ID = "reporting_audit"
# Worker profile identifiers (capability profiles and per-profile provider overrides).
WORKER_PROFILE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
REVIEW_TOOL_NAMES = ("capture_explorer", "run_db_read", "capture_graph")
# Tools a planner may request operator HTTP permission for (single source of truth).
PERMISSION_REQUEST_TOOLS: frozenset[str] = frozenset({
    "http_request", "http_send", "bola_send_normal_post_preview",
    "xss_send_marker_post", "xss_send_planned_post", "xss_browser_probe_post",
    "browser_login",
    "browser_e2e_flow",
    "browser_e2e_discover",
    "browser_e2e_probe",
    "xss_browser_cookie_login",
    "xss_send_png_attachment",
})
# Browser E2E tools: a grant is POST-only and binds the exact `url` (no wildcard, no
# prefix); their other URL parameters (login/page URLs) are scope-checked by the tool.
BROWSER_E2E_PERMISSION_TOOLS: frozenset[str] = frozenset({
    "browser_e2e_flow", "browser_e2e_discover", "browser_e2e_probe",
})
# Every URL parameter each browser E2E tool may declare; the tool scope-checks all of them.
BROWSER_E2E_URL_PARAMS: dict[str, frozenset[str]] = {
    "browser_e2e_flow": frozenset({
        "url", "login_url", "login_page_url", "action_page_url", "companion_status_url",
    }),
    "browser_e2e_discover": frozenset({
        "url", "login_url", "login_page_url", "companion_status_url",
    }),
    "browser_e2e_probe": frozenset({
        "url", "login_url", "login_page_url", "companion_status_url",
    }),
}
# Tools whose calls the policy guard matches against interactive HTTP permissions.
INTERACTIVE_HTTP_GUARD_TOOLS: frozenset[str] = PERMISSION_REQUEST_TOOLS - {
    "browser_login", "xss_browser_cookie_login",
}
# Permission tools granted through the approval ledger (state-changing) instead of read grants.
MUTATING_PERMISSION_TOOLS: frozenset[str] = PERMISSION_REQUEST_TOOLS - {"http_request"}


@dataclass(frozen=True, slots=True)
class CitedObservation:
    """Report-only attribution approved for publication; not authored evidence."""

    cited_by: str
    origin: tuple[str, str, str, int] = dc_field(repr=False)  # run, producer, transaction, seq

    def __post_init__(self):
        if (
            type(self.origin) is not tuple
            or len(self.origin) != 4
            or type(self.origin[3]) is not int
            or self.origin[3] <= 0
            or any(
                type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value)
                for value in (*self.origin[:3], self.cited_by)
            )
        ):
            raise ValueError("invalid citation identity")


# --------------------------------------------------------------------------- 메시지


@dataclass(frozen=True, slots=True)
class ToolCall:
    """모델이 요청한 도구 호출 하나.

    `arguments`는 JSON 파싱에 성공한 객체다. 파싱에 실패하면 `None`이고
    `parse_error`에 사유가 들어간다. 원문은 항상 `raw_arguments`에 남긴다.
    """

    id: str
    name: str
    arguments: dict[str, Any] | None
    raw_arguments: str = ""
    parse_error: str | None = None


@dataclass(frozen=True, slots=True)
class Message:
    """대화 기록의 한 항목. OpenAI chat 형식과 1:1로 대응한다."""

    role: Role
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None  # role == "tool" 일 때만
    name: str | None = None  # role == "tool" 일 때 도구 이름


class FinishReason(StrEnum):
    """프로바이더별 종료 사유를 정규화한 값."""

    STOP = "stop"
    TOOL_CALLS = "tool_calls"
    LENGTH = "length"  # 출력 토큰 한도로 잘림. 도구 인자가 불완전할 수 있다.
    REFUSAL = "refusal"  # 모델/제공자 안전 정책 거부 또는 콘텐츠 필터 차단
    OTHER = "other"


@dataclass(frozen=True, slots=True)
class ModelResponse:
    """모델 호출 1회의 결과."""

    message: Message
    finish_reason: FinishReason
    model: str = ""
    latency_s: float = 0.0
    usage: Mapping[str, int] = dc_field(default_factory=dict)  # prompt/completion/total_tokens
    # reasoning_content 를 주는 모델(Qwen 등)용. 기록에만 쓰고 재전송하지 않는다.
    reasoning: str = ""


# --------------------------------------------------------------------------- 판정


class Verdict(StrEnum):
    PASS = "PASS"  # 양호
    FAIL = "FAIL"  # 취약
    REVIEW = "REVIEW"  # 확인 필요(증거 부족 포함)


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """판정 근거가 된 도구 호출을 가리킨다. `call_id`는 이벤트 로그의 tool_call id와 같다.

    `quote`를 주면 그 호출이 남긴 HTTP 트랜잭션의 `field`(JSON Pointer) 값에 실제로 있는
    원문이어야 한다. 검증은 `report_finding` 도구가 한다.
    """

    call_id: str
    note: str = ""
    field: str = ""  # 트랜잭션 레코드 기준 JSON Pointer. 예: /response/body/text
    quote: str = ""


@dataclass(frozen=True, slots=True)
class Finding:
    """점검 항목 하나에 대한 판정."""

    check: str  # 점검 항목 식별자. 예: "sqli", "xss", "bola", "ssrf", "security-headers"
    verdict: Verdict
    title: str
    target: str  # 점검 대상 URL 또는 리소스
    rationale: str  # 판단 근거
    evidence: tuple[EvidenceRef, ...] = ()
    remediation: str = ""
    reason_code: str = ""  # 점검 항목별 사유 코드. 예: SQLI_DIRECT_QUERY_EVIDENCE
    missing_evidence: tuple[str, ...] = ()  # 판정을 확정하기에 부족한 증거
    limitations: tuple[str, ...] = ()  # 적용 범위와 수집 한계
    next_checks: tuple[str, ...] = ()  # 후속 확인
    collection: dict[str, Any] | None = None  # 계획 단계별 HTTP 수집 상태
    confirmed_impact: str = ""  # 실제 애플리케이션 경로에서 관찰한 영향만
    potential_impact: str = ""  # 추가 피해 가능성 (확인된 노출과 구분)


@dataclass(frozen=True, slots=True)
class RetryRequestFinding(Finding):
    """A REVIEW finding whose worker asks for the same check to run again (ENH-01).

    The worker says a changed precondition would finish the check; `base_harness.retry_requests`
    owns the rules. It is a separate type so that `Finding` keeps its field set: verifier tools
    and the loop compare `dataclasses.asdict(finding)` with stored bytes, so a new field on
    `Finding` itself would change every finding's serialized form. Only `report_finding` and
    `report_review` build this type, and only when a retry is requested. The public report-v2
    finding never carries these fields (`report/json_reporter.PUBLIC_FINDING_FIELDS`).
    """

    retry_requested: bool = False
    retry_reason: str | None = dc_field(default=None, metadata={"omit_default": True})
    retry_hint: dict[str, Any] | None = dc_field(default=None, metadata={"omit_default": True})


# --------------------------------------------------------------------------- 도구


class ToolStatus(StrEnum):
    OK = "ok"
    ERROR = "error"  # 핸들러가 예외를 던졌거나 실패를 반환
    INVALID_ARGS = "invalid_args"  # JSON 파싱 실패 또는 스키마 위반
    UNKNOWN_TOOL = "unknown_tool"
    BLOCKED = "blocked"  # Policy Guard가 거부
    TIMEOUT = "timeout"
    SKIPPED = "skipped"  # 루프가 실행하지 않음(잘린 응답, 한도 초과 등)


@dataclass(frozen=True, slots=True)
class PublicBound:
    """Host-only policy for the final masked text of a tool result."""

    max_bytes: int
    overflow: str
    project: Callable[[str], str] | None = None
    validate: Callable[[str], bool] | None = None

    def __post_init__(self) -> None:
        # Check at construction for both registered specs and per-result policies.
        if len(self.overflow.encode("utf-8")) > 512:
            raise ValueError("public overflow exceeds 512 bytes")
        if self.validate is not None and not self.validate(self.overflow):
            raise ValueError("public overflow failed validation")


@dataclass(frozen=True, slots=True)
class ToolOutput:
    """핸들러가 문자열 대신 반환할 수 있는 구조화 결과."""

    content: str
    findings: tuple[Finding, ...] = ()
    is_error: bool = False
    synthetic: bool = False  # 합성 테스트 관찰은 성공해도 판정 근거에서 제외한다.
    # SHA-256 (hex) of the manifest.json bytes a host verifier wrote for this call. The loop
    # copies it into a HostVerifierAttestation; it is never shown to the model.
    verifier_artifact_sha256: str = ""
    # Set by a handler that asks the Policy Guard itself, because the URL it acts on is not
    # among its arguments (pentest_oracle resolves it from a recorded request). The executor
    # copies them to the result only when its own check consumed no approval, so the loop
    # writes the same APPROVAL_USED / POLICY_BLOCK audit events as for an executor-checked call.
    approval_ref: str = ""
    approval_remaining: int | None = None
    policy_blocked: bool = False
    # Iter42 supersession subject of a registered host verifier's one finding
    # (`supersession.verifier_subject`). The executor copies it and the loop keeps it in process
    # (`RunResult.verifier_subjects`); it is never shown to the model or serialized. None: the
    # verifier names no subject (the row's target may stand in). A `VerifierSubjectRejection`:
    # the verifier refused its subject (a credential, unreadable records), so nothing may.
    verifier_subject: Mapping[str, Any] | VerifierSubjectRejection | None = None
    public_bound: PublicBound | None = dc_field(
        default=None, repr=False, compare=False, metadata={"serialize": False}
    )
    # Proxy-recorded HTTP subtransaction IDs (<call_id>.http.<seq>) owned by this call.
    child_evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolContext:
    """핸들러에 전달되는 실행 문맥. 핸들러는 이 값만으로 동작해야 한다."""

    run_id: str
    call_id: str
    evidence_ids: frozenset[str] = frozenset()  # 이번 실행에서 근거로 사용할 수 있는 호출 ID
    timeout_s: float = 30.0
    scan_check: str = ""  # run_scan에서 전달한 신뢰된 점검 이름
    scan_target: str = ""  # run_scan에서 전달한 신뢰된 점검 대상
    approval_ref: str = ""  # Policy Guard가 이 호출에 소비한 승인 기록; 모델 입력이 아님


ToolHandler = Callable[[dict[str, Any], ToolContext], "str | ToolOutput"]


@dataclass(frozen=True, slots=True)
class CompactionPolicy:
    """How context compaction treats one tool's results. Never sent to the model.

    `standard` truncates old bodies. `structured` keeps only `preserve_paths` (JSON
    pointer-like paths, `*` matches every list item or object member) of a JSON body.
    `pinned` leaves the body unchanged. The latest `keep_latest` results of a non-standard
    tool are kept out of turn rollup until every other stage has failed.
    """

    mode: Literal["standard", "structured", "pinned"] = "standard"
    preserve_paths: tuple[str, ...] = ()
    keep_latest: int = 2
    max_preserved_chars: int = 4096


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """등록 가능한 도구 정의.

    `parameters`는 JSON Schema(object)다. `mutating`은 대상의 상태를 바꾸는 도구
    (POST/PUT/DELETE, 파일 쓰기 등)에 True로 둔다. `url_params` / `path_params`는
    URL·파일 경로를 담는 인자 이름이다. Policy Guard는 이름을 추측하지 않고 이 선언만 본다.
    """

    name: str
    description: str
    parameters: Mapping[str, Any]
    handler: ToolHandler
    mutating: bool = False
    timeout_s: float | None = None  # None 이면 설정의 기본값
    url_params: tuple[str, ...] = ()
    path_params: tuple[str, ...] = ()
    compaction: CompactionPolicy = CompactionPolicy()
    # True only for a host tool whose handler asks the policy guard itself (for a URL it
    # resolves at run time). The executor accepts `ToolOutput.approval_ref`,
    # `approval_remaining` and `policy_blocked` from such a spec and from no other.
    self_authorizing: bool = False
    # Host-side expansion of the call arguments (for example a recorded baseline request into
    # its URL and method). The executor runs it after schema validation and before the policy
    # guard, so the guard and the handler both see the resolved arguments. It only reads; an
    # exception ends the call as invalid arguments with nothing checked, spent or sent.
    resolve_arguments: Callable[[dict[str, Any], ToolContext], dict[str, Any]] | None = None
    public_bound: PublicBound | None = dc_field(
        default=None, repr=False, compare=False, metadata={"serialize": False}
    )
    # Host-declared, non-secret account reference IDs a planner may name for this tool (today
    # only `auth_token_tamper_verify`). Never part of `function_schema()` or serialization, so
    # the worker-facing schema bytes do not depend on it.
    declared_accounts: tuple[str, ...] = dc_field(
        default=(), repr=False, compare=False, metadata={"serialize": False}
    )
    # Host-declared `$.write_policy` the planner may summarize (today only `http_send`, and only
    # when the run configures one). Non-wire like `declared_accounts`: the worker-facing schema
    # and serialized spec bytes never depend on it; the guard and ledger enforce the policy.
    declared_write_policy: WritePolicy | None = dc_field(
        default=None, repr=False, compare=False, metadata={"serialize": False}
    )
    # Run credential values and login user IDs masked out of the planner's view of
    # `declared_write_policy` paths (`WritePolicy.planner_manifest`). Non-wire and never repr'd.
    declared_write_policy_redactions: tuple[str, ...] = dc_field(
        default=(), repr=False, compare=False, metadata={"serialize": False}
    )

    def function_schema(self) -> dict[str, Any]:
        """OpenAI `tools` 배열에 넣는 function schema."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": dict(self.parameters),
            },
        }


@dataclass(frozen=True, slots=True)
class ToolResult:
    """도구 호출 하나의 최종 결과. 실행기는 예외 대신 항상 이 값을 반환한다."""

    call_id: str
    name: str
    status: ToolStatus
    content: str  # 모델에 그대로 전달되는 텍스트
    findings: tuple[Finding, ...] = ()
    duration_ms: int = 0
    truncated: bool = False
    approval_ref: str = ""  # 이 실행을 허용한 승인 기록(상태 변경 도구)
    synthetic: bool = False
    # Bounded, trusted tool data for in-process aggregation; never sent to the model or audit log.
    internal_content: str = dc_field(
        default="", repr=False, compare=False, metadata={"serialize": False}
    )
    internal_content_overflow: bool = dc_field(
        default=False, repr=False, compare=False, metadata={"serialize": False}
    )
    approval_remaining: int | None = None
    # The exact ToolSpec object whose handler the executor actually called to produce this
    # result. Set only by DefaultToolExecutor on a real handler execution; never serialized.
    # The loop compares it by identity (`is`) with its trust anchor (coverage_sqli, D-6).
    dispatched_spec: ToolSpec | None = dc_field(
        default=None, repr=False, compare=False, metadata={"serialize": False}
    )
    # ToolOutput.verifier_artifact_sha256 of a real handler execution (the executor copies it).
    child_evidence_ids: tuple[str, ...] = dc_field(
        default=(), repr=False, compare=False, metadata={"serialize": False}
    )
    # Not serialized with the result: the loop writes it to the worker's tool-result audit
    # event when it is set, so existing event bytes do not change.
    verifier_artifact_sha256: str = dc_field(
        default="", repr=False, compare=False, metadata={"serialize": False}
    )
    # ToolOutput.verifier_subject of a real handler execution (the executor copies it). Never
    # serialized and never in the audit log: only the agent loop reads it.
    verifier_subject: Mapping[str, Any] | VerifierSubjectRejection | None = dc_field(
        default=None, repr=False, compare=False, metadata={"serialize": False}
    )

    @property
    def ok(self) -> bool:
        return self.status is ToolStatus.OK


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    rule: str = ""  # 결정을 내린 규칙 이름. 로그에 남는다.
    reason: str = ""  # 차단 시 모델과 로그에 전달할 사유
    approval_ref: str = ""  # 허용 근거가 된 승인 기록
    # Structured block code (e.g. PERMISSION_OTHER_INTENT). Never carries another intent's
    # approval URL or ref; empty for rules without a code.
    code: str = ""
    approval_remaining: int | None = None

    @classmethod
    def allow(
        cls, approval_ref: str = "", *, approval_remaining: int | None = None
    ) -> PolicyDecision:
        return cls(
            allowed=True,
            approval_ref=approval_ref,
            approval_remaining=approval_remaining,
        )

    @classmethod
    def deny(cls, rule: str, reason: str, code: str = "") -> PolicyDecision:
        return cls(allowed=False, rule=rule, reason=reason, code=code)


# --------------------------------------------------------------------------- 실행 결과


class StopReason(StrEnum):
    COMPLETED = "completed"  # 모델이 도구 호출 없이 응답
    MAX_STEPS = "max_steps"
    MAX_TOOL_CALLS = "max_tool_calls"
    MODEL_ERROR = "model_error"
    MODEL_REFUSED = "model_refused"  # 모델/제공자가 안전 정책 등으로 응답을 거부함
    MODEL_EXCHANGE_CAPTURE_FAILED = "model_exchange_capture_failed"
    OUTPUT_TRUNCATED = "output_truncated"  # 잘린 응답이 한도를 넘겨 반복됨
    TIMEOUT = "timeout"  # 주입된 시간 예산(deadline)이 소진되어 다음 단계를 시작하지 않음


@dataclass(frozen=True, slots=True)
class VerifiedXssExecution:
    """Same-worker verifier call bound to one Finding in its RunResult."""

    verifier_call_id: str
    verifier_tool_name: str
    finding_index: int
    evidence_call_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VerifiedFileDownloadExecution:
    """Code-owned verifier result tied to ordered HTTP calls in one worker."""

    verifier_call_id: str
    finding_index: int
    evidence_call_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VerifiedSqliExecution:
    """Code-owned sqli_verify PASS/FAIL tied to its nine same-worker HTTP calls."""

    verifier_call_id: str
    finding_index: int
    parameter: str
    evidence_call_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class VerifiedBolaReadExecution:
    """Loop record of one attested bola_verify_case GET read PASS/FAIL (verdict tier only).

    Written by the agent loop for the trusted spec of a run with `bola_read_attestation`, and
    read by engine finalization. Never public and never a settlement or coverage input."""

    verifier_call_id: str
    finding_index: int
    verdict: Verdict  # PASS or FAIL
    reason_code: str
    evidence_call_ids: tuple[str, ...]  # owner baseline, requester baseline, cross request


HOST_ATTESTATION_VERSION = "host-verifier-1"


@dataclass(frozen=True, slots=True)
class HostVerifierAttestation:
    """One trusted host verifier call produced one PASS/FAIL finding, tied to its own captures.

    Written by the agent loop only (never from tool output or model text) and read by engine
    finalization of the verdict tier. It is not a settlement or coverage input. It exists in
    process only: it is not serialized and is in no public copy. It is not a cryptographic
    signature; the assurance is the identity of the dispatched ToolSpec object, the fact that
    the object cannot cross a serialization boundary, and the engine's second check against
    the stored evidence."""

    producer_tool: str  # a key of worker_profiles.HOST_VERIFIER_TOOLS
    run_id: str  # the engine run the worker belongs to
    worker_run_id: str
    verifier_call_id: str
    finding_index: int  # ordinal in the worker result
    # The canonical claim (verdict_tiers.claim_digest) of the finding the handler returned.
    # Only the host's own secret masking may carry it over
    # (verdict_tiers.rebind_host_attestations).
    claim_digest: str
    verdict: Verdict  # PASS or FAIL
    evidence_call_ids: tuple[str, ...]  # finding.evidence call IDs, in order
    artifact_sha256: str  # SHA-256 of that call's manifest.json bytes (already masked)
    check: str  # the Finding.check this tool decided
    oracle_kind: str = ""  # "" for sqlmap_sqli_scan
    attestation_version: str = HOST_ATTESTATION_VERSION


@dataclass(frozen=True, slots=True)
class VerifierSubjectRejection:
    """A registered host verifier's explicit refusal of its own Iter42 supersession subject.

    Distinct from absence (None): absence lets `supersession.subject_key` fall back to the
    row's target URL, a rejection never does. A verifier rejects when its subject would carry a
    credential or when it cannot rule one out (records it cannot read, an unsure run-secret
    index, a URL it cannot parse); the row's target usually names the same route, so falling
    back would rebuild the very subject the verifier refused. Carries no reason and no value:
    it stays in process like the subject itself and is never serialized."""


@dataclass(frozen=True, slots=True)
class VerifierSubjectStamp:
    """The Iter42 supersession subject a registered host verifier returned for one finding.

    Written by the agent loop only, from the `ToolResult` of a real handler execution of the
    call that produced the finding (never from tool content or model text). Read by the engine
    (`engine/run_state`), which keeps it beside the occurrence for `supersession.subject_key`.
    In process only: not serialized and in no public copy, so verifier findings, events and
    reports keep the bytes they had before subjects existed."""

    verifier_call_id: str
    finding_index: int  # ordinal in the worker result
    subject: Mapping[str, Any] | VerifierSubjectRejection


@dataclass(frozen=True, slots=True)
class AttestedSqliReview:
    """Loop-attested sqli_verify REVIEW (CONFLICTING / SUSPECTED_UNCONFIRMED).

    Used only to reopen a unit of the same parameter; never closes one."""

    verifier_call_id: str
    finding_index: int
    parameter: str
    reason_code: str
    evidence_call_ids: tuple[str, ...]


# --------------------------------------------------------------------------- 판정 등급
# Verdict tier redesign Phase 1 (assurance-1). The verdict stays PASS/FAIL/REVIEW; the host
# records, beside it, which kind of producer the verdict rests on. Never part of `Finding` or a
# tool schema. Rules and helpers live in `verdict_tiers`.

AssuranceTier = Literal["specialist_verifier", "host_contract", "llm_assessed", "unassessed"]
ProducerKind = Literal["verifier", "model_directed_rule", "model", "judge", "host_contract"]
ASSURANCE_TIERS: tuple[str, ...] = (
    "specialist_verifier", "host_contract", "llm_assessed", "unassessed",
)
PRODUCER_KINDS: tuple[str, ...] = (
    "verifier", "model_directed_rule", "model", "judge", "host_contract",
)
# Reader-only state of a record written before tiers existed. Writers never emit it.
ASSURANCE_NOT_RECORDED = "not_recorded"
SPECIALIST_FAMILIES: tuple[str, ...] = ("bola", "file_download", "sqli", "xss")
JUDGE_MODES: tuple[str, ...] = ("disabled", "post_collection", "offline")
# The published policy version of each LLM admission mode. This table is the only place a mode
# is mapped to its version; both strings are recorded in reports (compatibility contract).
ASSURANCE_POLICY_VERSION = "assurance-1"
STRICT_ASSURANCE_POLICY_VERSION = "assurance-2"
POLICY_VERSION_BY_ADMISSION: Mapping[str, str] = MappingProxyType({
    "admit": ASSURANCE_POLICY_VERSION,
    "review_only": STRICT_ASSURANCE_POLICY_VERSION,
})
LLM_ADMISSION_MODES: tuple[str, ...] = tuple(POLICY_VERSION_BY_ADMISSION)


@dataclass(frozen=True, slots=True)
class FindingAssessment:
    """Host-issued assurance for one finding occurrence; model input never sets any field.

    `claim_digest` binds the assessment to the producer's claim (check, target, proposed
    verdict, reason code, ordered evidence). `proposed_verdict` is set only when the host
    rewrote the producer's verdict to REVIEW. `derived_scope` comes from the decisive HTTP
    anchors, not from the model's target text.
    """

    assurance_tier: AssuranceTier
    reason_code: str
    producer_kind: ProducerKind
    producer_tool: str
    producer_call_id: str
    worker_run_id: str
    finding_index: int
    claim_digest: str
    proposed_verdict: str | None = None
    derived_scope: Mapping[str, Any] = dc_field(default_factory=dict)
    decisive_evidence_refs: tuple[Mapping[str, Any], ...] = ()
    observation_form: str = ""

    def __post_init__(self) -> None:
        if self.assurance_tier not in ASSURANCE_TIERS:
            raise ValueError(f"unknown assurance tier: {self.assurance_tier!r}")
        if self.producer_kind not in PRODUCER_KINDS:
            raise ValueError(f"unknown producer kind: {self.producer_kind!r}")
        if self.proposed_verdict not in (None, "PASS", "FAIL", "REVIEW"):
            raise ValueError(f"invalid proposed verdict: {self.proposed_verdict!r}")
        if type(self.finding_index) is not int or self.finding_index < 0:
            raise ValueError("finding_index must be a non-negative integer")
        object.__setattr__(self, "derived_scope", freeze_mapping(self.derived_scope))
        object.__setattr__(
            self,
            "decisive_evidence_refs",
            tuple(freeze_mapping(ref) for ref in self.decisive_evidence_refs),
        )


@dataclass(frozen=True, slots=True)
class AssurancePolicy:
    """Admission policy frozen with a run and published with its report."""

    policy_version: str = ASSURANCE_POLICY_VERSION
    reserved_families: tuple[str, ...] = ()
    contract_mode: bool = False
    judge_mode: str = "disabled"
    llm_admission: str = "admit"

    def __post_init__(self) -> None:
        families = tuple(self.reserved_families)
        if any(family not in SPECIALIST_FAMILIES for family in families):
            raise ValueError(f"unknown specialist family in {families!r}")
        object.__setattr__(self, "reserved_families", tuple(sorted(set(families))))
        if self.judge_mode not in JUDGE_MODES:
            raise ValueError(f"unknown judge mode: {self.judge_mode!r}")
        if self.llm_admission not in LLM_ADMISSION_MODES:
            raise ValueError(f"unknown LLM admission mode: {self.llm_admission!r}")
        expected = POLICY_VERSION_BY_ADMISSION[self.llm_admission]
        if self.policy_version != expected:
            raise ValueError(f"{self.llm_admission!r} requires policy version {expected!r}")

    def public_fields(self) -> dict[str, Any]:
        fields = {
            "policy_version": self.policy_version,
            "reserved_families": list(self.reserved_families),
            "contract_mode": self.contract_mode,
            "judge_mode": self.judge_mode,
        }
        if self.policy_version == STRICT_ASSURANCE_POLICY_VERSION:
            fields["llm_admission"] = self.llm_admission
        return fields


@dataclass(frozen=True, slots=True)
class RunResult:
    """Agent Loop 1회 실행의 결과. Reporter의 입력이다."""

    run_id: str
    task: str
    stop_reason: StopReason
    final_text: str
    findings: tuple[Finding, ...]
    steps: int
    tool_calls: int
    started_at: str  # ISO 8601 UTC
    ended_at: str
    model: str = ""
    usage: Mapping[str, int] = dc_field(default_factory=dict)
    error: str = ""
    log_path: str = ""  # 이벤트 로그 파일 경로(있을 때)
    # Internal provenance from a deterministic XSS verifier. This is not a
    # model-authored finding or a public report field.
    verified_xss_executions: tuple[VerifiedXssExecution, ...] = ()
    verified_file_download_executions: tuple[VerifiedFileDownloadExecution, ...] = ()
    # Internal provenance of the trusted sqli_verify spec (coverage_sqli); never public.
    verified_sqli_executions: tuple[VerifiedSqliExecution, ...] = ()
    attested_sqli_reviews: tuple[AttestedSqliReview, ...] = ()
    # Internal provenance of the trusted bola_verify_case spec of a `bola_read_attestation` run
    # (verdict tier only); never public and never serialized.
    verified_bola_read_executions: tuple[VerifiedBolaReadExecution, ...] = dc_field(
        default=(), metadata={"serialize": False}
    )
    # Internal provenance of the trusted host verifier specs (sqlmap_sqli_scan, pentest_oracle;
    # verdict tier only); never public and never serialized.
    host_attestations: tuple[HostVerifierAttestation, ...] = dc_field(
        default=(), metadata={"serialize": False}
    )
    # Loop-stage assessments, index-aligned with `findings` (assurance policy runs only).
    # Private like the attestations above: never serialized into a public view.
    assessments: tuple[FindingAssessment, ...] = dc_field(
        default=(), metadata={"serialize": False}
    )
    # Engine accounting normalizes each response before summing. The worker report's
    # existing usage field retains the provider's own keys and reported totals.
    engine_token_counts: Mapping[str, int] | None = dc_field(
        default=None, metadata={"serialize": False}
    )
    # Iter42 supersession subjects of registered host verifiers' findings
    # (`VerifierSubjectStamp`); never public and never serialized.
    verifier_subjects: tuple[VerifierSubjectStamp, ...] = dc_field(
        default=(), metadata={"serialize": False}
    )


# --------------------------------------------------------------------------- 이벤트


class EventType(StrEnum):
    """Logger가 기록하는 이벤트 종류. 값은 로그 파일에 그대로 쓰인다."""

    RUN_START = "run_start"
    MODEL_REQUEST = "model_request"
    MODEL_RESPONSE = "model_response"
    MODEL_ERROR = "model_error"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    POLICY_BLOCK = "policy_block"
    APPROVAL_USED = "approval_used"  # 승인 기록으로 상태 변경 도구가 실행됨
    FINDING = "finding"
    GUARD = "guard"  # 루프 가드 개입(반복 호출, 한도 도달, 잘린 응답, 인젝션 의심)
    RUN_END = "run_end"
    FINDING_SUPERSEDED = "finding_superseded"
    # Iter54 run notes (only in a `run_notes: true` run): a note stored, refused, and the notes
    # a worker received at start, so write, delivery and use can be measured apart (H30).
    RUN_NOTE_WRITTEN = "run_note_written"
    RUN_NOTE_REJECTED = "run_note_rejected"
    RUN_NOTE_DELIVERED = "run_note_delivered"


@dataclass(frozen=True, slots=True)
class ScanRequest:
    """통합 점검 계획의 한 항목. id는 계획 내에서 유일해야 한다."""

    id: str
    check: str
    target: str
    task: str


# --------------------------------------------------------------------------- JSON 직렬화


def _safe_repr(value: Any) -> str:
    try:
        return repr(value)
    except Exception:
        return "<unrepresentable>"


# --------------------------------------------------------------------------- 토큰 사용량

# Published token counts, in their published order. `cached_tokens` (cache reads) and
# `cache_creation_tokens` (cache writes) are parts of `prompt_tokens`, not additions to it.
TOKEN_USAGE_BASE_KEYS: tuple[str, ...] = ("prompt_tokens", "completion_tokens", "total_tokens")
TOKEN_USAGE_CACHE_KEYS: tuple[str, ...] = ("cached_tokens", "cache_creation_tokens")
TOKEN_USAGE_ROLES: tuple[str, ...] = ("planner", "workers")
# Largest count published: the largest integer every JSON reader (the UI included) reads
# exactly. A single provider count above it is malformed and skipped; a sum stops at it.
MAX_TOKEN_COUNT = 2**53 - 1
# Provider-native names accepted for a count an adapter did not rename.
_TOKEN_USAGE_ALIASES: Mapping[str, str] = {
    "cache_read_input_tokens": "cached_tokens",
    "cache_creation_input_tokens": "cache_creation_tokens",
}


def token_usage_counts(usage: Any) -> dict[str, int]:
    """Canonical token counts of one usage mapping; anything else in it is ignored.

    Only an `int` from 0 to MAX_TOKEN_COUNT counts (a bool, float, string, None, negative or
    larger value is skipped), so a partial or malformed provider usage can lower a sum but
    never break it.
    When prompt or completion tokens are known, `total_tokens` is at least their sum: a usage
    without a total (or with a smaller one) would otherwise publish a total below its parts.
    """
    if not isinstance(usage, Mapping):
        return {}

    def count(key: str) -> int | None:
        value = usage.get(key)
        return value if type(value) is int and 0 <= value <= MAX_TOKEN_COUNT else None

    counts: dict[str, int] = {}
    for key in (*TOKEN_USAGE_BASE_KEYS, *TOKEN_USAGE_CACHE_KEYS):
        if (value := count(key)) is not None:
            counts[key] = value
    for alias, key in _TOKEN_USAGE_ALIASES.items():
        # The canonical name wins, so one count reported under both names is not doubled.
        if key not in counts and (value := count(alias)) is not None:
            counts[key] = value
    if "prompt_tokens" in counts or "completion_tokens" in counts:
        parts = counts.get("prompt_tokens", 0) + counts.get("completion_tokens", 0)
        counts["total_tokens"] = min(max(counts.get("total_tokens", 0), parts), MAX_TOKEN_COUNT)
    return counts


def _token_usage_bucket(counts: Mapping[str, int]) -> dict[str, int]:
    bucket = {key: counts.get(key, 0) for key in TOKEN_USAGE_BASE_KEYS}
    bucket.update({key: counts[key] for key in TOKEN_USAGE_CACHE_KEYS if counts.get(key, 0) > 0})
    return bucket


def add_token_counts(totals: dict[str, int], counts: Mapping[str, int]) -> None:
    """Accumulate already normalized counts within the published integer range."""
    for key, value in counts.items():
        totals[key] = min(totals.get(key, 0) + value, MAX_TOKEN_COUNT)


def token_usage_report(by_role: Any) -> dict[str, dict[str, int]] | None:
    """Published `token_usage` object from per-role counts, or None when no token was counted.

    `planner` and `workers` always carry the three base counts; a cache count appears only
    when it is above zero. `total` is their key-wise sum and is recomputed here, so a supplied
    total cannot disagree with its parts.
    """
    if not isinstance(by_role, Mapping):
        return None
    roles = {role: token_usage_counts(by_role.get(role)) for role in TOKEN_USAGE_ROLES}
    total: dict[str, int] = {}
    for counts in roles.values():
        add_token_counts(total, counts)
    if not any(total.values()):
        return None
    return {
        **{role: _token_usage_bucket(counts) for role, counts in roles.items()},
        "total": _token_usage_bucket(total),
    }


def published_token_usage(value: Any) -> dict[str, dict[str, int]] | None:
    """Copy an exact published object at a public boundary; discard other shapes."""
    if not isinstance(value, dict):
        return None
    canonical = token_usage_report(value)
    if canonical is None or canonical != value:
        return None
    # JSON booleans and floats can compare equal to integers in Python.
    if any(type(count) is not int for counts in value.values() for count in counts.values()):
        return None
    return canonical


def published_token_usage_by_round(
    value: Any,
) -> dict[str, dict[str, dict[str, int]]] | None:
    """Copy an exact published `token_usage_by_round` object; discard any non-canonical shape."""
    if not isinstance(value, dict) or not value:
        return None
    out: dict[str, dict[str, dict[str, int]]] = {}
    for rnd_key, entry in value.items():
        if not isinstance(rnd_key, str) or not rnd_key.isdigit() or str(int(rnd_key)) != rnd_key:
            return None
        canonical = published_token_usage(entry)
        if canonical is None:
            return None
        out[rnd_key] = canonical
    return out


def to_jsonable(value: Any) -> Any:
    """중첩 데이터 계약과 알 수 없는 객체를 JSON 호환 값으로 바꾼다."""
    try:
        if isinstance(value, Enum):
            return to_jsonable(value.value)
        if value is None or isinstance(value, (str, int, float, bool)):
            return value
        if isinstance(value, Path):
            return str(value)
        if isinstance(value, AssurancePolicy):
            return value.public_fields()
        if is_dataclass(value) and not isinstance(value, type):
            return {
                item.name: to_jsonable(getattr(value, item.name))
                for item in fields(value)
                if item.metadata.get("serialize", True)
                and not (
                    # Additive opt-in fields stay out of published bytes while at their default.
                    item.metadata.get("omit_default")
                    and getattr(value, item.name) == item.default
                )
            }
        if isinstance(value, Mapping):
            return {str(to_jsonable(key)): to_jsonable(item) for key, item in value.items()}
        if isinstance(value, (set, frozenset)):
            items = [to_jsonable(item) for item in value]
            try:
                return sorted(items)
            except TypeError:
                return sorted(items, key=_safe_repr)
        if isinstance(value, (list, tuple)):
            return [to_jsonable(item) for item in value]
    except Exception:
        return _safe_repr(value)
    return _safe_repr(value)


class _FrozenDict(dict[str, Any]):
    """Read-only dict view preserving json/asdict/deepcopy compatibility."""

    def _readonly(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("mapping is immutable")

    __setitem__ = _readonly
    __delitem__ = _readonly
    clear = _readonly
    pop = _readonly
    popitem = _readonly
    setdefault = _readonly
    update = _readonly
    __ior__ = _readonly

    def __copy__(self) -> _FrozenDict:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> _FrozenDict:
        return _FrozenDict({k: copy.deepcopy(v, memo) for k, v in self.items()})


def _freeze_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return _FrozenDict({str(k): _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    return copy.deepcopy(value)


def freeze_mapping(value: Mapping[str, Any]) -> Mapping[str, Any]:
    """Return a defensively deep-copied, recursively immutable mapping view."""
    if not isinstance(value, Mapping):
        raise ValueError("expected a mapping")
    return _FrozenDict({str(k): _freeze_value(v) for k, v in value.items()})


_SECRET_KEY_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
    }
)
_SECRET_HEADER_NAMES = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key"}
)
# Credential header and auth-scheme lines of raw HTTP text inside free text. This is the one
# reading of such lines for UI event payloads (`redact_event_data` below) and for published text
# (`base_harness.redaction` builds its patterns from these); two copies drifted once, and the
# copy here kept the faults Iter13 13A removed from the other (Iter14 14B).
#
# Lines. A line ends at CRLF, at LF, or at a CR with no LF after it: `_HEADER_EOL`. The text may
# be raw HTTP or a rendered Markdown report, and Markdown ends a line at a bare CR too
# (`str.splitlines` does the same), so the three are one rule for where a header starts
# (`HEADER_LINE_START`: the start of the text or the character after a line end), where its name
# and its value end, and what a blank is (`_HEADER_BLANKS`: `\s` without CR and LF). `\s*:\s*`
# read through the line end and took the line after an empty `Cookie:\r\n` for its value,
# `Bearer\s+` did the same after a bare scheme, and a value that ended only at LF masked
# `## Public heading` after `Cookie: private\r` (gpt-6.2-astra, Iter13 13A R3).
#
# Folds. The one line end that does belong to a value is an obs-fold (RFC 9112 5.2: a line end
# followed by a space or tab continues the value): `HEADER_OBS_FOLD` is the line end, that space
# or tab, and the rest of the blanks. A credential header is masked as the whole field:
#   - before the value, `_HEADER_OBS_FOLDS`: the first line may hold no value, and a
#     continuation line may itself hold indentation alone and be followed by another one
#     (`X-Api-Key:\r\n \r\n secret`, R1);
#   - after the first line of the value, `HEADER_FOLDED_LINES`: every continuation line that
#     holds text, with the indentation-only lines before it
#     (`Cookie: session=first;\r\n theme=second` published the second line, R3).
# Both stop at a blank line and at an unindented line, and neither is read as the value.
# Indentation-only lines with no text after them are not part of the match and stay as they
# are.
#
# Auth schemes. `AUTH_SCHEME_TOKEN_RE` finds `Bearer <token>` anywhere, also in prose, so it
# reads one line only: the token follows the scheme after blanks on the same line. Across a fold
# it masked `Includes` in a Markdown list item that ended in `Basic` (R3). The folded
# `Authorization: Bearer\r\n <token>` is a header field and the header pattern masks it whole.
#
# Time. No two neighbouring quantifiers below can give characters to each other: every run is
# possessive and what follows it starts on another character. A fold starts on a line end that
# no blank run and no value run can hold; the fold repeats and the continuation repeat are
# possessive, so a run of lines is read once and never given back. A match starts only at a
# line start that is followed by a header name, so a failed match is not tried again from
# inside its own lines.
#
# Memory. Every repeat is of a single character class (constant memory), but for the fold and
# continuation repeats, which are possessive repeats of a group and keep no state per
# repetition.
_HEADER_EOL = r"(?:\r\n?|\n)"
HEADER_LINE_START = r"(?<![^\r\n])"
_HEADER_BLANKS = r"[^\S\r\n]"
HEADER_NAME_END = rf"{_HEADER_BLANKS}*:"
HEADER_OBS_FOLD = rf"{_HEADER_EOL}[ \t]{_HEADER_BLANKS}*+"
_HEADER_OBS_FOLDS = rf"(?:{HEADER_OBS_FOLD})*+"
HEADER_FOLDED_LINES = rf"(?:(?:{HEADER_OBS_FOLD})++[^\r\n]++)*+"
# The value of a credential header field: the rest of its first line, at least one character,
# and its continuation lines. The line end after it is not part of it, so masking the value
# keeps the framing (`.+` took the CR with the value and wrote `Cookie: [masked]\n`). The
# blanks before it are already taken, so a value of blanks alone is empty.
_HEADER_FIELD_VALUE = rf"[^\r\n]++{HEADER_FOLDED_LINES}"
AUTH_SCHEME_TOKEN_RE = re.compile(rf"(?i)\b(Bearer|Basic){_HEADER_BLANKS}++[A-Za-z0-9\-._~+/]+=*")
_HEADER_NAME_TOKEN_RE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\Z")


def credential_header_line_re(names: Sequence[str]) -> re.Pattern[str]:
    """Compile the pattern of a whole credential header field for the given lowercase names.

    Group 1 is the name, the colon, and the blanks and folds before the value; the rest of the
    match is the value with its continuation lines. Matching ignores case. The names go into
    the pattern as written, so anything but a lowercase header token is refused.
    """
    if isinstance(names, str) or not names:
        raise ValueError("names must be a nonempty sequence of header names")
    for name in names:
        if not isinstance(name, str) or _HEADER_NAME_TOKEN_RE.match(name) is None:
            raise ValueError(f"not a lowercase header name: {name!r}")
    return re.compile(
        rf"(?i){HEADER_LINE_START}"
        rf"((?:{'|'.join(names)})"
        rf"{HEADER_NAME_END}{_HEADER_BLANKS}*+{_HEADER_OBS_FOLDS}){_HEADER_FIELD_VALUE}"
    )


_EVENT_HEADER_LINE_RE = credential_header_line_re(sorted(_SECRET_HEADER_NAMES))


def redact_event_data(value: Any, *, max_str_chars: int = 400) -> Any:
    """Mask credential fields/headers and bound string lengths for UI event payloads."""
    if isinstance(value, str):
        masked = AUTH_SCHEME_TOKEN_RE.sub(r"\1 [masked]", value)
        masked = _EVENT_HEADER_LINE_RE.sub(r"\1[masked]", masked)
        if len(masked) > max_str_chars:
            return masked[:max_str_chars] + f"... [truncated {len(masked) - max_str_chars} chars]"
        return masked
    if isinstance(value, Mapping):
        header_name = value.get("name")
        mask_header_value = (
            isinstance(header_name, str)
            and "value" in value
            and header_name.lower() in _SECRET_HEADER_NAMES
        )
        redacted: dict[str, Any] = {}
        for key, item in value.items():
            key_str = str(key)
            if (mask_header_value and key_str == "value") or key_str.lower() in _SECRET_KEY_NAMES:
                redacted[key_str] = "[masked]"
            else:
                redacted[key_str] = redact_event_data(item, max_str_chars=max_str_chars)
        return redacted
    if isinstance(value, (list, tuple)):
        return [redact_event_data(item, max_str_chars=max_str_chars) for item in value]
    return value


# --------------------------------------------------------------------------- 반복 계획·실행·관리


@dataclass(frozen=True, slots=True)
class ScopeSpec:
    """반복 탐색 실행에 허용된 대상 범위(전역 PolicyConfig를 좁히는 용도만 가능)."""

    allowed_hosts: tuple[str, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    target_urls: tuple[str, ...] = ()
    notes: str = ""

    def __post_init__(self) -> None:
        for attr in ("allowed_hosts", "allowed_paths", "target_urls"):
            raw = getattr(self, attr)
            if not isinstance(raw, (tuple, list)) or any(
                not isinstance(item, str) or not item.strip() for item in raw
            ):
                raise ValueError(f"{attr} must be a sequence of nonempty strings")
            object.__setattr__(self, attr, tuple(item.strip() for item in raw))
        if not isinstance(self.notes, str):
            raise ValueError("notes must be a string")


# Planner context modes (RFC v6, section 8). Not selectable from any input parser until the
# Wave 3 enabling commit; the default keeps every legacy byte unchanged.
CONTEXT_MODE_LEGACY = "legacy"
CONTEXT_MODE_INTENT_LINEAGE = "intent_lineage"
# Iter53 opt-in A/B baseline: the legacy decision schema with Pi coding agent's chronological
# full-text stacking and LLM compaction of the planner conversation (`planner.pi_compaction`).
CONTEXT_MODE_PI_COMPACTION = "pi_compaction"
# Iter94 opt-in A/B baselines: NORMA v0.4.3 (recent 8 messages) & Strix e458d8a (recent 8K tokens).
CONTEXT_MODE_NORMA_COMPACTION = "norma_compaction"
CONTEXT_MODE_STRIX_COMPACTION = "strix_compaction"
COMPACTION_CONTEXT_MODES: tuple[str, ...] = (
    CONTEXT_MODE_PI_COMPACTION,
    CONTEXT_MODE_NORMA_COMPACTION,
    CONTEXT_MODE_STRIX_COMPACTION,
)
NORMA_COMPACTION_KEEP_RECENT_MESSAGES_DEFAULT = 8
STRIX_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT = 8_000
CONTEXT_MODES: tuple[str, ...] = (
    CONTEXT_MODE_LEGACY,
    CONTEXT_MODE_INTENT_LINEAGE,
    CONTEXT_MODE_PI_COMPACTION,
    CONTEXT_MODE_NORMA_COMPACTION,
    CONTEXT_MODE_STRIX_COMPACTION,
)
# Upper bound of RunConstraints.max_retries_per_reason / max_retries_per_target.
MAX_RETRY_CAP = 10
# Upper bound of RunConstraints.max_final_review_sweep_rounds.
MAX_FINAL_REVIEW_SWEEP_ROUNDS = 2


@dataclass(frozen=True, slots=True)
class RunConstraints:
    """반복 탐색 엔진의 유한 예산·동시성·무진전 보호·플래너 도구 제약.

    시간 예산(주 정지 조건, 단위: 초, 단조 시계)
      max_run_seconds        실행 전체 벽시계 한도. 기본 1800. None이면 시간 제한 없음.
      planner_round_timeout_s 플래너 한 라운드(결정 1회, 플래너 도구 포함) 한도. 기본 300.
                              실제 라운드 마감은 min(이 값, 남은 실행 시간). None이면 비활성.
      request_timeout_s      모델 호출 1회의 상한(공급자 timeout_s·남은 시간과 min). 기본 None
                              = 공급자 timeout_s를 따른다. 도구 타임아웃은 ToolLimits 값을
                              남은 시간으로만 줄인다.
      finalize_reserve_s     최종 합성용으로 전체 마감에서 떼어 두는 시간. 기본 120.
                              작업(라운드·워커)은 max_run_seconds - finalize_reserve_s 에
                              멈추고, 합성 호출은 이 예약분 안에서만 실행된다.
                              max_run_seconds가 None이면 무시된다.
    최대 벽시계 경계(정확히): 작업 마감(= max_run_seconds - finalize_reserve_s) 뒤 버려진
    스레드(ABANDON_GRACE_SECONDS=1초 유예 후)가 있어도, 최종 합성은 작업이 멈춘 뒤 새 예약분
    finalize_reserve_s를 받는다. 따라서 실행 전체 소요 ≤ max_run_seconds + 약 2 × 1초 + 폴링 주기
    (0.02초). 취소는 이 경계와 무관하게 실시간 1초 유예 후 CANCELLED로 끝난다.
    기본 max_run_seconds=1800은 이전에 시간 제한이 없던 라이브러리 호출자에게 동작 변경이다
    (30분을 넘는 실행은 deadline_exceeded로 끝난다; 무제한이 필요하면 None).
    호출·토큰 예산(max_total_*, max_planner_*)은 비용 보호용 보조 한도다.
    min_intent_*는 도구를 선택한 워커 intent의 계획 예산 하한이다(기본 8단계·16호출).
    플래너가 더 작은 값을 정해도 결정 검증에서 이 값까지 올리되 loop.max_*를 넘지 않고,
    전체 잔여 예산이 부족하면 엔진의 배정 단계에서 낮아질 수 있다.
    max_total_steps가 2 이상이면 마지막 1단계를 선택적 종료 평가용으로 예약한다.
    max_total_steps=1이면 플래너 결정 1회만 허용하고 종료 평가는 생략한다.
    플래너 라운드당 상한(max_planner_steps_per_round / max_planner_tool_calls_per_round)의
    기본값은 8/8이다
    (이전 기본값 2/2는 플래너 도구 사용을 사실상 막았다). 두 값은 planner_tools를 쓸 때만
    의미가 있다.

    호환성: 새 필드는 모두 기본값이 있어 기존 생성자 호출은 그대로 동작한다. 시간 한도는
    스레드·원격 요청을 강제로 죽이지 못한다. 대기·시작을 제한하고 I/O 타임아웃을 줄일 뿐이며,
    늦게 끝난 결과는 버려진다(engine/runtime.py 참고).
    """

    max_rounds: int = 4  # 0이면 실행 시간 제한을 따르는 자동 모드
    max_intents_per_round: int = 4
    max_total_intents: int = 8
    max_total_steps: int = 24
    max_total_tool_calls: int = 60
    min_intent_steps: int = 8
    min_intent_tool_calls: int = 16
    max_concurrency: int = 2
    max_no_progress_rounds: int = 2
    stop_on_worker_failure: bool = False
    planner_tools: tuple[str, ...] = ()
    max_planner_steps_per_round: int = 8
    max_planner_tool_calls_per_round: int = 8
    max_plan_chars: int = 32_000
    max_run_seconds: float | None = 1800.0
    planner_round_timeout_s: float | None = 300.0
    request_timeout_s: float | None = None
    finalize_reserve_s: float = 120.0
    max_permission_revisions: int = 1
    # Opt-in round-level planner recovery; 0 (default) keeps fail-immediately behaviour and is
    # left out of serialized constraints so existing report bytes stay unchanged.
    max_consecutive_planner_errors: int = dc_field(default=0, metadata={"omit_default": True})
    # Opt-in planner context mode; omitted from serialized constraints at its default.
    context_mode: str = dc_field(default=CONTEXT_MODE_LEGACY, metadata={"omit_default": True})
    # Hard caps of the worker retry queue (ENH-01, base_harness.retry_requests), counted per
    # logical (target, check): retries answering one retry_reason, and retries over all
    # reasons. 0 refuses every retry. Omitted from serialized constraints at their defaults.
    max_retries_per_reason: int = dc_field(default=1, metadata={"omit_default": True})
    max_retries_per_target: int = dc_field(default=3, metadata={"omit_default": True})
    # Rounds of the pre-Judge final REVIEW sweep (ENH-02, engine/runtime.py): when the planner
    # declares the run complete while a worker retry request is still open and resolvable, the
    # engine runs up to this many retry-only rounds first, once per run. Used in
    # context_mode="intent_lineage" only (the legacy schema has no retry_of); 0 turns the sweep
    # off. Omitted from serialized constraints at its default.
    max_final_review_sweep_rounds: int = dc_field(default=1, metadata={"omit_default": True})

    def __post_init__(self) -> None:
        if type(self.context_mode) is not str or self.context_mode not in CONTEXT_MODES:
            raise ValueError("context_mode must be one of " + ", ".join(CONTEXT_MODES))
        positive_ints = (
            "max_intents_per_round",
            "max_total_intents",
            "max_total_steps",
            "max_total_tool_calls",
            "max_concurrency",
            "max_no_progress_rounds",
            "max_planner_steps_per_round",
            "max_plan_chars",
        )
        for key in positive_ints:
            value = getattr(self, key)
            if type(value) is not int or value < 1:
                raise ValueError(f"{key} must be a positive integer")
        for key in ("min_intent_steps", "min_intent_tool_calls"):
            value = getattr(self, key)
            if type(value) is not int or value < 0:
                raise ValueError(f"{key} must be a non-negative integer")
        if type(self.max_rounds) is not int or self.max_rounds < 0:
            raise ValueError("max_rounds must be a non-negative integer")
        if (
            type(self.max_planner_tool_calls_per_round) is not int
            or self.max_planner_tool_calls_per_round < 0
        ):
            raise ValueError("max_planner_tool_calls_per_round must be a non-negative integer")
        for key in (
            "max_run_seconds",
            "planner_round_timeout_s",
            "request_timeout_s",
            "finalize_reserve_s",
        ):
            value = getattr(self, key)
            if value is None and key != "finalize_reserve_s":
                continue
            if type(value) not in (int, float) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{key} must be a finite number > 0 (or null where allowed)")
            object.__setattr__(self, key, float(value))
        if self.max_run_seconds is not None and self.finalize_reserve_s >= self.max_run_seconds:
            raise ValueError("finalize_reserve_s must be less than max_run_seconds")
        if self.max_rounds == 0 and self.max_run_seconds is None:
            raise ValueError("max_rounds=0 requires max_run_seconds")
        if type(self.stop_on_worker_failure) is not bool:
            raise ValueError("stop_on_worker_failure must be a boolean")
        if type(self.max_permission_revisions) is not int or self.max_permission_revisions not in (
            0,
            1,
        ):
            raise ValueError("max_permission_revisions must be 0 or 1")
        if (
            type(self.max_consecutive_planner_errors) is not int
            or not 0 <= self.max_consecutive_planner_errors <= 10
        ):
            raise ValueError("max_consecutive_planner_errors must be an integer in 0..10")
        for key in ("max_retries_per_reason", "max_retries_per_target"):
            value = getattr(self, key)
            if type(value) is not int or not 0 <= value <= MAX_RETRY_CAP:
                raise ValueError(f"{key} must be an integer in 0..{MAX_RETRY_CAP}")
        if (
            type(self.max_final_review_sweep_rounds) is not int
            or not 0 <= self.max_final_review_sweep_rounds <= MAX_FINAL_REVIEW_SWEEP_ROUNDS
        ):
            raise ValueError(
                "max_final_review_sweep_rounds must be an integer in"
                f" 0..{MAX_FINAL_REVIEW_SWEEP_ROUNDS}"
            )
        raw_tools = self.planner_tools
        if not isinstance(raw_tools, (tuple, list)) or any(
            not isinstance(name, str) or not name.strip() for name in raw_tools
        ):
            raise ValueError("planner_tools must be a sequence of nonempty strings")
        tools = tuple(raw_tools)
        if len(set(tools)) != len(tools):
            raise ValueError("planner_tools must contain unique names")
        object.__setattr__(self, "planner_tools", tools)


# Operator input surfaces (experiment JSON, UI job writes, HTTP run start) reject this key.
# ObjectiveSpec.required_work stays for programmatic callers and for reading stored runs.
REQUIRED_WORK_UNSUPPORTED = (
    "required_work is no longer supported; declare the success condition with criteria instead"
)


def normalize_required_work(value: Mapping[str, Sequence[str]]) -> Mapping[str, tuple[str, ...]]:
    """Operator-defined work IDs and the alternative intent IDs that may finish each one."""
    if not isinstance(value, Mapping):
        raise ValueError("required_work must be an object")
    normalized = {}
    seen: set[str] = set()
    for key, attempts in value.items():
        if not isinstance(attempts, (list, tuple)) or not attempts:
            raise ValueError("required_work entries must list at least one intent ID")
        if any(
            not isinstance(i, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", i)
            for i in (key, *attempts)
        ):
            raise ValueError("invalid required_work ID")
        if seen.intersection(attempts) or len(set(attempts)) != len(attempts):
            raise ValueError("required_work intent IDs must be unique")
        normalized[key] = tuple(attempts)
        seen.update(attempts)
    return freeze_mapping(normalized)


PLANNER_GUIDANCE_METADATA_KEY = "planner_guidance"
# Comma-separated oracle kinds a run enabled (private_tools.pentest_oracle bundles). Set by the
# run entry points; it switches on the planner's oracle guidance and is not echoed to the model.
ORACLE_KINDS_METADATA_KEY = "oracle_kinds"
PLANNER_GUIDANCE_FAMILIES = ("bola", "xss", "sqli", "file_download")
_PLANNER_GUIDANCE_FAMILY_SET = frozenset(PLANNER_GUIDANCE_FAMILIES)


def declared_planner_guidance(metadata: Mapping[str, str]) -> frozenset[str]:
    """Return known planner guidance families declared in ObjectiveSpec metadata."""
    raw = metadata.get(PLANNER_GUIDANCE_METADATA_KEY, "")
    if not raw:
        return frozenset()
    return frozenset(
        item for part in raw.split(",") if (item := part.strip()) in _PLANNER_GUIDANCE_FAMILY_SET
    )


# The specialist worker profile each guidance family plans work for. A family's guidance is
# never shown to a run that cannot dispatch this profile (the capability ceiling).
PLANNER_GUIDANCE_PROFILE: Mapping[str, str] = MappingProxyType({
    "bola": "bola_idor",
    "xss": "xss_proof",
    "sqli": "sqli_proof",
    "file_download": "file_download_proof",
})
SCAN_PROFILES_METADATA_KEY = "scan_profiles"
# Structured marker set by run_plan/ui_jobs when the experiment configures file_download.
FILE_DOWNLOAD_METADATA_KEY = "file_download"
FILE_DOWNLOAD_METADATA_VALUE = "configured"
# Declared coverage ledger artifact -> the specialist profile that alone can close its units.
COVERAGE_REQUIRED_PROFILE: Mapping[str, str] = MappingProxyType({
    "coverage_bola": "bola_idor",
    "coverage_sqli": "sqli_proof",
})


def scan_profile_ids(metadata: Mapping[str, str]) -> frozenset[str]:
    """Profiles of a scan-only selection (`metadata.scan_profiles`); empty otherwise."""
    raw = metadata.get(SCAN_PROFILES_METADATA_KEY, "")
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def planner_guidance_dispatchable(
    family: str, metadata: Mapping[str, str], profile_ids: Collection[str] | None,
) -> bool:
    """Whether the run can dispatch the family's specialist profile (the capability ceiling).

    `profile_ids` is the profile set of the run's capability snapshot. None means the caller
    does not know it; an unknown set never establishes dispatchability. A scan-only selection
    that leaves the profile out rules the family out as well."""
    if profile_ids is None:
        return False
    profile = PLANNER_GUIDANCE_PROFILE[family]
    selected = scan_profile_ids(metadata)
    if selected and profile not in selected:
        return False
    return profile in profile_ids


def run_planner_guidance(
    spec: ObjectiveSpec, profile_ids: Collection[str] | None,
) -> frozenset[str]:
    """Guidance families this run requests for its whole lifetime, limited to what it can dispatch.

    A family is requested by a structured signal only: the planner_guidance declaration, a
    scan-only profile selection, or the family's structural configuration (BOLA coverage rule,
    verifier criterion, goal or browser marker, file_download block). `spec.objective` is never
    read, so wording, negation and profile ids written in prose have no effect."""
    metadata = spec.metadata
    requested = set(declared_planner_guidance(metadata))
    selected = scan_profile_ids(metadata)
    requested.update(
        family for family, profile in PLANNER_GUIDANCE_PROFILE.items() if profile in selected
    )
    producers = {rule.producer for rule in spec.criteria.rules}
    if any(
        rule.producer == COVERAGE_PRODUCER and rule.artifact == "coverage_bola"
        for rule in spec.criteria.rules
    ):
        requested.add("bola")
    if (
        metadata.get("goal_kind") == "xss_execution"
        or metadata.get("xss_browser") == "enabled"
        or "xss_verifier" in producers
    ):
        requested.add("xss")
    if (
        metadata.get(FILE_DOWNLOAD_METADATA_KEY) == FILE_DOWNLOAD_METADATA_VALUE
        or "file_download_verifier" in producers
    ):
        requested.add("file_download")
    return frozenset(
        family for family in requested
        if planner_guidance_dispatchable(family, metadata, profile_ids)
    )


def undispatchable_coverage(
    spec: ObjectiveSpec, profile_ids: Collection[str] | None,
) -> tuple[tuple[str, str], ...]:
    """Declared coverage ledgers whose closing profile the run cannot dispatch.

    Returns (artifact, profile) pairs, sorted. Such a ledger is an obligation no worker of the
    run can close, so a run must be rejected before planning rather than carry it. An unknown
    profile set (None) is no evidence of the closing profile: every declared ledger is listed."""
    selected = scan_profile_ids(spec.metadata)
    missing = {
        (rule.artifact, COVERAGE_REQUIRED_PROFILE[rule.artifact])
        for rule in spec.criteria.rules
        if rule.producer == COVERAGE_PRODUCER and rule.artifact in COVERAGE_REQUIRED_PROFILE
        and (
            profile_ids is None
            or COVERAGE_REQUIRED_PROFILE[rule.artifact] not in profile_ids
            or (selected and COVERAGE_REQUIRED_PROFILE[rule.artifact] not in selected)
        )
    }
    return tuple(sorted(missing))


def require_dispatchable_coverage(
    spec: ObjectiveSpec, profile_ids: Collection[str] | None,
) -> None:
    """Reject a declared coverage ledger the run's capability snapshot cannot close.

    None (the caller cannot show its profile set) is refused like a set without the profile."""
    missing = undispatchable_coverage(spec, profile_ids)
    if missing:
        detail = ", ".join(f"{artifact} needs {profile}" for artifact, profile in missing)
        known = "" if profile_ids is not None else " (the planner exposes no capability snapshot)"
        raise ValueError(f"declared coverage cannot be dispatched in this run{known}: {detail}")


# Iter51: the planner views of the lineage intent ledger an experiment may select.
LEDGER_PROJECTION_DEFAULT = "sliding_window"
LEDGER_PROJECTIONS = (LEDGER_PROJECTION_DEFAULT, "stable_prefix")


# Iter52: the planner system prompt an experiment may select. `default` is the legacy prompt
# (`iterative_system.md` / `iterative_system_lineage.md`); `compact_schema` is the lean
# run-invariant prompt `iterative_system_compact.md` with run-fixed conditional blocks and the
# strict requirement enum in the decision schema (`planner.iterative`).
PLANNER_PROMPT_MODE_DEFAULT = "default"
PLANNER_PROMPT_MODE_COMPACT = "compact_schema"
PLANNER_PROMPT_MODES = (PLANNER_PROMPT_MODE_DEFAULT, PLANNER_PROMPT_MODE_COMPACT)


def check_planner_prompt_mode(planner_prompt_mode: Any) -> None:
    """Raise ValueError unless `planner_prompt_mode` is one of PLANNER_PROMPT_MODES. The
    message names the accepted values only, never the given value."""
    if type(planner_prompt_mode) is not str or planner_prompt_mode not in PLANNER_PROMPT_MODES:
        raise ValueError(
            "planner_prompt_mode must be one of: " + ", ".join(PLANNER_PROMPT_MODES)
        )


# Iter53: Pi compaction defaults (`badlogic/pi-mono` DEFAULT_COMPACTION_SETTINGS).
PI_COMPACTION_RESERVE_TOKENS_DEFAULT = 16384
PI_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT = 20000
# Upper bound of every Pi compaction token setting (a sanity cap, not a provider limit).
PI_COMPACTION_TOKENS_MAX = 10_000_000


@dataclass(frozen=True, slots=True)
class PiCompactionConfig:
    """The optional `pi_compaction` block of an experiment (context_mode="pi_compaction").

    `context_window` None derives the window from the planner model's configured
    `context_window_tokens`, with a fixed fallback (`planner.pi_compaction`). Every field is
    published only when it differs from its default.
    """

    reserve_tokens: int = dc_field(
        default=PI_COMPACTION_RESERVE_TOKENS_DEFAULT, metadata={"omit_default": True}
    )
    keep_recent_tokens: int = dc_field(
        default=PI_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT, metadata={"omit_default": True}
    )
    context_window: int | None = dc_field(default=None, metadata={"omit_default": True})

    def __post_init__(self) -> None:
        for key in ("reserve_tokens", "keep_recent_tokens"):
            value = getattr(self, key)
            if type(value) is not int or not 1 <= value <= PI_COMPACTION_TOKENS_MAX:
                raise ValueError(
                    f"pi_compaction.{key} must be an integer in 1..{PI_COMPACTION_TOKENS_MAX}"
                )
        window = self.context_window
        if window is not None and (
            type(window) is not int or not 1 <= window <= PI_COMPACTION_TOKENS_MAX
        ):
            raise ValueError(
                "pi_compaction.context_window must be null or an integer in "
                f"1..{PI_COMPACTION_TOKENS_MAX}"
            )
        if window is not None and self.reserve_tokens >= window:
            raise ValueError("pi_compaction.reserve_tokens must be less than context_window")

    def to_dict(self) -> dict[str, int]:
        """The experiment JSON form: only the fields that differ from their defaults."""
        out: dict[str, int] = {}
        if self.reserve_tokens != PI_COMPACTION_RESERVE_TOKENS_DEFAULT:
            out["reserve_tokens"] = self.reserve_tokens
        if self.keep_recent_tokens != PI_COMPACTION_KEEP_RECENT_TOKENS_DEFAULT:
            out["keep_recent_tokens"] = self.keep_recent_tokens
        if self.context_window is not None:
            out["context_window"] = self.context_window
        return out


def check_ledger_options(
    ledger_projection: Any, ledger_fold_threshold_bytes: Any, core_compat: Any,
) -> None:
    """Raise ValueError unless the three Iter51 opt-ins are well formed. Messages name the
    field and the accepted values only, never the given value."""
    if ledger_projection not in LEDGER_PROJECTIONS or type(ledger_projection) is not str:
        raise ValueError("ledger_projection must be one of: " + ", ".join(LEDGER_PROJECTIONS))
    if ledger_fold_threshold_bytes is not None and (
        type(ledger_fold_threshold_bytes) is not int or ledger_fold_threshold_bytes < 1
    ):
        raise ValueError("ledger_fold_threshold_bytes must be a positive integer or null")
    if ledger_fold_threshold_bytes is not None and ledger_projection != "stable_prefix":
        # The sliding window folds by age on every round and reads no byte threshold.
        raise ValueError("ledger_fold_threshold_bytes requires ledger_projection stable_prefix")
    if type(core_compat) is not bool:
        raise ValueError("core_compat must be a boolean")


@dataclass(frozen=True, slots=True)
class ObjectiveSpec:
    """엔진 실행의 목표·범위·제약·메타데이터 계약."""

    objective: str
    scope: ScopeSpec = dc_field(default_factory=ScopeSpec)
    constraints: RunConstraints = dc_field(default_factory=RunConstraints)
    metadata: Mapping[str, str] = dc_field(default_factory=dict)
    required_work: Mapping[str, tuple[str, ...]] = dc_field(default_factory=dict)
    criteria: Criteria = dc_field(default_factory=Criteria)
    document_hashes: Mapping[str, str] = dc_field(default_factory=dict)
    # Run requirements issued as `U1..Un` (base_harness.requirements): unique, non-blank texts,
    # stored stripped. Empty (the default) keeps every payload and serialization unchanged.
    requirements: tuple[str, ...] = dc_field(default=(), metadata={"omit_default": True})
    # Iter51 opt-ins (all omitted from serialized output at their defaults, so a run that sets
    # none of them keeps every payload, digest and checkpoint byte): the planner view of the
    # lineage intent ledger (`sliding_window` or `stable_prefix`, `planner.projection`), its
    # fold threshold in UTF-8 bytes (None derives one from the planner input budget), and the
    # intent-lineage-core compatibility checks (`core_compat`, `base_harness.core_compat`).
    ledger_projection: str = dc_field(
        default=LEDGER_PROJECTION_DEFAULT, metadata={"omit_default": True}
    )
    ledger_fold_threshold_bytes: int | None = dc_field(
        default=None, metadata={"omit_default": True}
    )
    core_compat: bool = dc_field(default=False, metadata={"omit_default": True})
    # Iter52 opt-in: the planner system prompt (`default` or `compact_schema`); omitted from
    # serialized output and the spec shape digest at its default.
    planner_prompt_mode: str = dc_field(
        default=PLANNER_PROMPT_MODE_DEFAULT, metadata={"omit_default": True}
    )
    # Iter53 opt-in: Pi compaction settings, read only when constraints.context_mode is
    # pi_compaction. None (the default) uses the Pi defaults and is omitted from output.
    pi_compaction: PiCompactionConfig | None = dc_field(
        default=None, metadata={"omit_default": True}
    )
    # Iter54 opt-in: shared, screened, advisory worker run notes (`base_harness.run_notes`).
    # False (the default) is omitted from output and changes no prompt, tool list or payload.
    run_notes: bool = dc_field(default=False, metadata={"omit_default": True})

    def __post_init__(self) -> None:
        if not isinstance(self.objective, str) or not self.objective.strip():
            raise ValueError("objective must not be blank")
        if not isinstance(self.scope, ScopeSpec):
            raise ValueError("scope must be a ScopeSpec")
        if not isinstance(self.constraints, RunConstraints):
            raise ValueError("constraints must be a RunConstraints")
        if not isinstance(self.metadata, Mapping) or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in self.metadata.items()
        ):
            raise ValueError("metadata must be a mapping of string keys and values")
        object.__setattr__(self, "metadata", freeze_mapping(self.metadata))
        object.__setattr__(self, "required_work", normalize_required_work(self.required_work))
        criteria = Criteria.parse(self.criteria)
        if self.metadata.get("goal_kind") == "xss_execution":
            proof_rule = Rule(
                artifact=XSS_EXECUTION_ARTIFACT,
                kind="csv",
                columns=XSS_EXECUTION_COLUMNS,
                producer="xss_verifier",
            )
            existing = next(
                (rule for rule in criteria.rules if rule.artifact == XSS_EXECUTION_ARTIFACT),
                None,
            )
            if existing is not None and existing != proof_rule:
                raise ValueError("xss_execution goal conflicts with its verifier criterion")
            if existing is None:
                criteria = Criteria(
                    rules=(*criteria.rules, proof_rule),
                    selection=criteria.selection,
                )
        check_coverage_declaration(criteria, self.metadata)
        check_contract_declaration(criteria)
        object.__setattr__(self, "criteria", criteria)
        if not isinstance(self.document_hashes, Mapping) or any(
            not isinstance(k, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", k)
            or not isinstance(v, str)
            or not re.fullmatch(r"[0-9a-f]{64}", v)
            for k, v in self.document_hashes.items()
        ):
            raise ValueError("document_hashes must map document IDs to SHA-256 digests")
        object.__setattr__(self, "document_hashes", freeze_mapping(self.document_hashes))
        try:
            requirements = normalize_requirement_texts(self.requirements)
        except RequirementError as exc:
            raise ValueError(str(exc)) from None
        object.__setattr__(self, "requirements", requirements)
        check_ledger_options(
            self.ledger_projection, self.ledger_fold_threshold_bytes, self.core_compat,
        )
        check_planner_prompt_mode(self.planner_prompt_mode)
        if self.pi_compaction is not None and not isinstance(
            self.pi_compaction, PiCompactionConfig
        ):
            raise ValueError("pi_compaction must be a PiCompactionConfig or None")
        if type(self.run_notes) is not bool:
            raise ValueError("run_notes must be a bool")


@dataclass(frozen=True, slots=True)
class IntentTask:
    """플래너가 워커에 배정하는 단일 탐색 Intent 작업."""

    id: str
    intent: str
    task: str
    instructions: str
    tools: tuple[str, ...]
    max_steps: int
    max_tool_calls: int
    target: str = ""
    rationale: str = ""
    candidate_id: str = ""  # 선택한 XSS 입력 후보. 빈 값은 기존 일반 작업을 뜻한다.
    profile_id: str = "general"
    inputs: tuple[str, ...] = ()
    depends_on: tuple[str, ...] = ()
    bola_candidate_id: str = ""  # 선택한 관찰 API 후보; 실행 승인이나 검증 판정이 아니다.
    discovery_ids: tuple[str, ...] = ()  # 이 intent가 이어받는 워커 발견 기록.
    # Declared XSS verification chain (xss_proof only); empty when none was declared.
    xss_chain: str = ""
    # Planner-declared, host-validated references to intents of earlier rounds (intent-lineage
    # mode only); omitted from serialized output at its default.
    prior_intent_refs: tuple[str, ...] = dc_field(default=(), metadata={"omit_default": True})
    # The earlier intent whose retry request this intent answers (ENH-01): the same target and
    # check again under a changed precondition. The intent ID itself is always new. Host
    # validated (base_harness.retry_requests); omitted from serialized output at its default.
    retry_of: str | None = dc_field(default=None, metadata={"omit_default": True})
    # Open run requirements (`U<n>`, base_harness.requirements) this intent works toward;
    # required on a planner intent only when the run declares requirements. Omitted from
    # serialized output at its default.
    requirement_ids: tuple[str, ...] = dc_field(default=(), metadata={"omit_default": True})

    def __post_init__(self) -> None:
        # A frozen task must not change through a caller-owned list. Mutable sequences are
        # copied into a tuple element by element, so a malformed element keeps its position
        # and validation can still report it there; other types are left for validation.
        refs = self.prior_intent_refs
        if type(refs) is not tuple and isinstance(refs, (MutableSequence, tuple)):
            object.__setattr__(self, "prior_intent_refs", tuple(refs))


class PlannerAction(StrEnum):
    CONTINUE = "continue"
    COMPLETE = "complete"
    ABORT = "abort"


@dataclass(frozen=True, slots=True)
class PlannerDecision:
    """한 라운드의 플래너 결정. CONTINUE는 후속 Intent 목록을, COMPLETE/ABORT는 종료를 뜻한다."""

    round_index: int
    action: PlannerAction
    summary: str
    intents: tuple[IntentTask, ...] = ()
    stop_reason: str = ""
    planner_steps: int = 1
    planner_tool_calls: int = 0
    permission_requests: tuple[dict[str, Any], ...] = ()
    permission_intents: Mapping[int, tuple[str, ...]] = dc_field(default_factory=dict)
    proposed_outcome: str | None = None
    # Validated closures of run requirements (`{"id", "status", "reports", "reason"}`,
    # base_harness.requirements); the requirement state is derived from these alone. Omitted
    # from serialized output at its default.
    requirement_closures: tuple[dict[str, Any], ...] = dc_field(
        default=(), metadata={"omit_default": True}
    )
    # Iter51 core_compat runs only: the planner's reviews of pending worker proposals
    # (`{"proposal_id", "verdict", "reason", "intent_ids"}`, `core_compat.ProposalReview`).
    # A review binds a proposal to intents only here; it never adds `prior_intent_refs` or any
    # disclosure. Omitted from serialized output at its default.
    proposal_reviews: tuple[dict[str, Any], ...] = dc_field(
        default=(), metadata={"omit_default": True}
    )

    def __post_init__(self) -> None:
        if self.proposal_reviews or isinstance(self.proposal_reviews, list):
            object.__setattr__(self, "proposal_reviews", _freeze_value(self.proposal_reviews))


@dataclass(frozen=True, slots=True)
class ToolActivitySummary:
    """워커가 수행한 도구 호출의 요약. 저장되는 요약은 전체를 유지한다.

    플래너 입력에는 호출 메타데이터(call_id, tool_name, status, target)만 가고,
    preview 는 ok 가 아닌 호출의 사유 문구일 때만 잘린 형태로 전달된다.
    """

    call_id: str
    tool_name: str
    status: ToolStatus
    target: str = ""
    preview: str = ""


@dataclass(frozen=True, slots=True)
class XssDocumentLinkLead:
    """Passive input-to-document-link observation; never a Finding or GET approval."""

    surface_call_id: str
    document_url: str
    changed_query_key: str
    input_index: int
    requires_repeat_safe_approval: bool = True


@dataclass(frozen=True, slots=True)
class XssInputCandidate:
    """HTTP/HTML/JS에서 발견한 XSS 입력 후보. 발견 자체는 실행 허가나 취약점 근거가 아니다.

    `evidence_call_ids`는 `source_worker_run_id`에서만 유효하다. 후속 워커는
    해당 입력을 검사하기 전에 HTTP 증거를 새로 수집해야 한다.
    """

    candidate_id: str
    method: str
    url: str
    location: str
    parameter: str
    requires_approval: bool
    evidence_call_ids: tuple[str, ...] = ()
    source_intent_id: str = ""
    source_worker_run_id: str = ""
    source_call_id: str = ""
    observed_in: tuple[str, ...] = ()
    discovered_by: tuple[str, ...] = ()
    priority_score: int = 0
    probe_permission_status: str = ""
    get_side_effects_assessed: bool = False
    probe_authorized: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_call_ids", tuple(self.evidence_call_ids))
        object.__setattr__(self, "observed_in", tuple(self.observed_in))
        object.__setattr__(self, "discovered_by", tuple(self.discovered_by))
        # Surface discovery cannot grant a probe or assess GET repeat safety.
        object.__setattr__(self, "get_side_effects_assessed", False)
        object.__setattr__(self, "probe_authorized", False)


@dataclass(frozen=True, slots=True)
class XssCandidateAssessment:
    """한 Worker가 명시적으로 선택한 XSS 입력 후보의 제한된 점검 결과."""

    candidate_id: str
    intent_id: str
    worker_run_id: str
    verdict: Verdict
    reason_code: str
    evidence_call_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_call_ids", tuple(self.evidence_call_ids))


@dataclass(frozen=True, slots=True)
class BolaApiCandidate:
    """Observed API-inventory lead; JavaScript POSTs are non-executable routes."""

    candidate_id: str
    method: str
    url: str
    source_kind: str
    source_intent_id: str
    source_worker_run_id: str
    source_call_id: str
    source_transaction_id: str
    location: str = ""
    selector_json: str = ""
    original_id: str = ""
    source_request_sha256: str = ""


@dataclass(frozen=True, slots=True)
class BolaReadVerification:
    """Successful same-worker verifier call bound to its exact saved GET transactions."""

    call_id: str
    transaction_ids: tuple[str, ...]
    request_urls: tuple[str, ...]
    case_id: str = ""
    # Coverage ledger inputs (stage 1b). Filled by the worker summarizer from the verifier's own
    # finding event and the masked transactions; the defaults mean "not recorded".
    verdict: str = ""
    reason_code: str = ""
    # How far the verifier evaluated the request chain, independent of the public verdict.
    chain_evaluation: str = ""
    # Evidence call IDs of the finding without the operator policy reference, deduplicated.
    evidence_call_ids: tuple[str, ...] = ()
    # Response status per cited transaction; 0 for a missing response, error or timeout.
    response_statuses: tuple[int, ...] = ()
    # Opaque public context reference per cited transaction; "" when the request had none.
    context_refs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class BolaHtmlDocument:
    """One untruncated 2xx text/html response of the target, identified without its query."""

    transaction_id: str
    url: str  # scheme://host/path
    body_sha256: str
    # True when the document holds a reference that resolves against its own path.
    relative_references: bool = False


@dataclass(frozen=True, slots=True)
class InventoryApiEndpoint:
    """One in-scope API route an inventory tool released (Iter64b frontier input).

    `url` is `scheme://host/path` without query or fragment; `parameters` holds query parameter
    names only. `visited` is True when the inventory saw a captured request for the route.
    `source_tool` is `api_inventory` or `run_api_inventory`.
    """

    method: str
    url: str
    source_tool: str
    parameters: tuple[str, ...] = ()
    visited: bool = False


@dataclass(frozen=True, slots=True)
class LoginResult:
    """Outcome of one browser login. The account is an opaque hash of origin and user."""

    account_ref: str
    ok: bool


@dataclass(frozen=True, slots=True)
class BolaPostVerification:
    """Actual observed POST proof call and its exact source/cross transactions."""

    call_id: str
    case_id: str
    source_transaction_id: str
    cross_transaction_id: str
    transaction_ids: tuple[str, ...]
    verdict: Verdict = Verdict.REVIEW
    source_worker_run_id: str = ""
    source_request_sha256: str = ""
    source_url: str = ""
    final_state_confirmed: bool = False


@dataclass(frozen=True, slots=True)
class E2EFieldVerdict:
    """Per-field client-side transport verdict for one form input."""

    selector: str
    verdict: str


@dataclass(frozen=True, slots=True)
class E2EObservation:
    """Sanitized per-request E2E transport observation."""

    url: str
    fields: tuple[E2EFieldVerdict, ...] = ()


_E2E_VALID_VERDICTS = frozenset({"transformed", "plain", "not_sent", "unknown"})
_E2E_DEFINITIVE_VERDICTS = frozenset({"transformed", "plain"})


def merge_e2e_observations(
    existing: Sequence[E2EObservation],
    incoming: Sequence[E2EObservation],
    *,
    limit: int = 50,
) -> tuple[E2EObservation, ...]:
    """Deduplicate observations by (url, selector), keeping latest definitive verdicts."""
    by_url: dict[str, dict[str, str]] = {}
    for obs in (*existing, *incoming):
        if not obs.url or not obs.fields:
            continue
        url_fields = by_url.pop(obs.url, {})
        for field in obs.fields:
            if field.selector and field.verdict in _E2E_VALID_VERDICTS:
                prev = url_fields.get(field.selector)
                if (
                    prev in _E2E_DEFINITIVE_VERDICTS
                    and field.verdict not in _E2E_DEFINITIVE_VERDICTS
                ):
                    continue
                url_fields[field.selector] = field.verdict
        if url_fields:
            by_url[obs.url] = url_fields
    items = list(by_url.items())
    if limit > 0 and len(items) > limit:
        items = items[-limit:]
    return tuple(
        E2EObservation(
            url=url,
            fields=tuple(E2EFieldVerdict(selector=s, verdict=v) for s, v in fields.items()),
        )
        for url, fields in items
        if fields
    )


@dataclass(frozen=True, slots=True)
class BolaJsCapture:
    """Saved JavaScript source identified within one worker's transaction store.

    `body_sha256` is the SHA-256 of the captured (masked, untruncated) response body. An empty
    value is a capture recorded before the field existed: it is never deduplicated against
    another worker's inventory and stays bound to its own worker and transaction.
    """

    transaction_id: str
    url: str
    body_sha256: str = ""


DISCOVERY_KINDS = ("host", "url", "path", "parameter", "file", "other")
DISCOVERY_ID_PATTERN = r"^disc_[a-f0-9]{12}$"


def discovery_id(kind: str, value: str) -> str:
    """Stable ID for one discovered thing; the same kind and value give the same ID."""
    digest = hashlib.sha256(f"{kind}\0{value}".encode()).hexdigest()
    return f"disc_{digest[:12]}"


@dataclass(frozen=True, slots=True)
class Discovery:
    """워커가 record_discovery로 남긴 발견 1건. 값과 메모는 대상에서 온 비신뢰 데이터다.

    `in_scope`는 host/url 종류에서만 정책으로 계산한다. None은 판단하지 않았음을 뜻한다.
    """

    discovery_id: str
    kind: str
    value: str
    source_intent_id: str
    source_worker_run_id: str
    source_call_id: str
    note: str = ""
    in_scope: bool | None = None


@dataclass(frozen=True, slots=True)
class SqliChainRecord:
    """Facts of one attested sqli_verify chain, computed from the unmasked captures."""

    verifier_call_id: str
    parameter: str
    origin: str  # scheme://netloc of the baseline request
    path: str  # actual path of the baseline request
    transaction_ids: tuple[str, ...]
    request_sha256: tuple[str, ...]  # execution.prepared_request_sha256 of each transaction
    response_statuses: tuple[int, ...]  # coverage.transaction_status(); 0 without a response
    chain_exact: bool
    bodies_complete: bool
    verdict: str
    reason_code: str


@dataclass(frozen=True, slots=True)
class SqliReviewRecord:
    """Unit attribution of one attested sqli_verify REVIEW, from its first cited capture."""

    verifier_call_id: str
    parameter: str
    origin: str
    path: str
    reason_code: str
    transaction_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class IntentExecutionSummary:
    """워커 실행 1건의 구조화 요약."""

    intent_id: str
    worker_run_id: str
    round_index: int
    intent: str
    target: str
    stop_reason: StopReason
    final_text: str
    steps: int
    tool_calls: int
    tool_activities: tuple[ToolActivitySummary, ...] = ()
    findings: tuple[Finding, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    transaction_ids: tuple[str, ...] = ()
    discovered_assets: tuple[str, ...] = ()
    error: str = ""
    progressed: bool = False
    tool_error_count: int = 0  # ToolStatus.ERROR activity count (engine fills when 0)
    discovered_input_candidates: tuple[XssInputCandidate, ...] = ()
    document_link_input_leads: tuple[XssDocumentLinkLead, ...] = ()
    discovered_bola_candidates: tuple[BolaApiCandidate, ...] = ()
    observed_js_captures: tuple[BolaJsCapture, ...] = ()
    completed_js_inventories: tuple[str, ...] = ()
    bola_read_verifications: tuple[BolaReadVerification, ...] = ()
    bola_post_verifications: tuple[BolaPostVerification, ...] = ()
    bola_candidate_omitted_count: int = 0
    bola_inventory_secret_blocked: bool = False
    bola_inventory_partial_count: int = 0
    # Unresolved, pending-script-only inventory attempts. Each tuple is one attempt.
    bola_inventory_pending_fetches: tuple[tuple[str, ...], ...] = ()
    # Exact request URLs backed by a complete inventory of the captured JS body.
    bola_completed_script_urls: tuple[str, ...] = ()
    e2e_observations: tuple[E2EObservation, ...] = ()
    # Coverage ledger inputs (stage 1b). Each list is capped at 50; the omitted counts say how
    # many entries did not fit and count as a coverage gap.
    # Complete inventory attempts that examined at least one 2xx response of their origin.
    bola_inventory_examined_ok_count: int = 0
    observed_html_documents: tuple[BolaHtmlDocument, ...] = ()
    observed_html_omitted_count: int = 0
    inventoried_html_documents: tuple[BolaHtmlDocument, ...] = ()
    inventoried_html_omitted_count: int = 0
    login_results: tuple[LoginResult, ...] = ()
    discoveries: tuple[Discovery, ...] = ()
    # Iter64b: API routes released by api_inventory/run_api_inventory, folded into the live
    # frontier only (never the planner's prior_summaries). Omitted from serialized output at its
    # default, so summaries without inventory routes keep their stored and published bytes.
    discovered_api_endpoints: tuple[InventoryApiEndpoint, ...] = dc_field(
        default=(), metadata={"omit_default": True}
    )
    # coverage_sqli inputs: built only from loop attestations of the trusted verifier spec.
    sqli_chain_records: tuple[SqliChainRecord, ...] = ()
    sqli_review_records: tuple[SqliReviewRecord, ...] = ()
    # Iter51 core_compat runs only: the worker's proposals for the planner (`{"issue",
    # "suggestion"}` rows, `core_compat.WorkerProposal`). Data, never work: only a planner review
    # turns one into intents. The engine drops them in every other run and screens them in a
    # core_compat run. Omitted from serialized output at its default.
    proposals: tuple[dict[str, str], ...] = dc_field(
        default=(), metadata={"omit_default": True}
    )

    def __post_init__(self) -> None:
        if self.proposals or isinstance(self.proposals, list):
            object.__setattr__(self, "proposals", _freeze_value(self.proposals))


@dataclass(frozen=True, slots=True)
class DiscoveredAsset:
    """탐색 중 관측된 호스트·URL·파라미터·파일 자산."""

    kind: str
    value: str
    source_intent_id: str
    source_call_id: str = ""


@dataclass(frozen=True, slots=True)
class ExplorationNode:
    """탐색 그래프의 정점(objective / intent / asset / finding)."""

    node_id: str
    kind: str
    label: str
    metadata: Mapping[str, Any] = dc_field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_mapping(self.metadata))


@dataclass(frozen=True, slots=True)
class ExplorationEdge:
    """탐색 그래프의 방향 간선."""

    source_id: str
    target_id: str
    relation: str


@dataclass(frozen=True, slots=True)
class ActivityRecord:
    """워커 활동 이력 레코드."""

    round_index: int
    intent_id: str
    worker_run_id: str
    action: str
    status: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class IncompleteWork:
    """Work the run could not finish: tool-error-only intents, budget-dropped or cancelled intents.

    `reason` is one of: tool_errors, no_progress (candidate produced no new evidence), budget,
    cancelled, worker_error, worker_stopped, model_refused, skipped, timeout (time budget
    exhausted before/while the intent ran), round_timeout (the planner round did not produce
    a decision in time; `intent_id` is `planner-round-<n>`), interrupted (ENH-06: the process
    died while the intent, or the planner round `planner-round-<n>`, was in flight; its effect
    on the target is possible) and result_lost (ENH-06: the archive records the intent's
    completion, but its result was never checkpointed). An `interrupted` or `result_lost`
    intent never counts as a clean completion.
    """

    intent_id: str
    round_index: int
    reason: str
    detail: str = ""
    tool_error_count: int = 0


class SynthesisStatus(StrEnum):
    """Outcome of the single bounded final-synthesis planner call."""

    NOT_ATTEMPTED = "not_attempted"  # run ended for a reason that does not trigger synthesis
    COMPLETED = "completed"
    UNAVAILABLE = "unavailable"  # no budget left or planner has no finalize capability
    FAILED = "failed"  # the (metered) call was made but failed or returned unusable text


@dataclass(frozen=True, slots=True)
class PlannerFinalization:
    """Terminal assessment of existing results; legacy text-only callers omit outcome."""

    text: str
    planner_steps: int = 1
    planner_tool_calls: int = 0
    objective_outcome: ObjectiveOutcome | None = None


@dataclass(frozen=True, slots=True)
class IntentBudgetClamp:
    """One intent whose per-intent budgets were clamped to the remaining aggregate budget."""

    intent_id: str
    original_max_steps: int
    original_max_tool_calls: int
    max_steps: int
    max_tool_calls: int


@dataclass(frozen=True, slots=True)
class BudgetFit:
    """Result of fit_intents_to_budget: effective intents plus what was dropped/clamped."""

    kept: tuple[IntentTask, ...]
    dropped: tuple[IntentTask, ...]
    clamped: tuple[IntentBudgetClamp, ...]

    @property
    def adjusted(self) -> bool:
        return bool(self.dropped or self.clamped)


def fit_intents_to_budget(
    intents: Sequence[IntentTask],
    *,
    remaining_intents: int,
    remaining_steps: int,
    remaining_tool_calls: int,
) -> BudgetFit:
    """Shared pure fitting of ordered intents into remaining aggregate budgets.

    Intents are kept in order while they fit. The first intent that only partly fits has its
    per-intent budgets clamped (never raised) to what remains: steps to >=1, tool calls to >=0.
    Zero-tool intents (max_tool_calls == 0) are valid and never need a tool call. An intent that
    wants tools (max_tool_calls > 0) cannot be clamped to zero tools, so it is dropped when no
    tool budget remains; it and every later intent are dropped (order is never reshuffled).
    Per-intent schema caps (upper bounds) are preserved because values only shrink.
    """
    rem_i, rem_s, rem_t = (
        max(0, remaining_intents),
        max(0, remaining_steps),
        max(0, remaining_tool_calls),
    )
    kept: list[IntentTask] = []
    clamps: list[IntentBudgetClamp] = []
    items = tuple(intents)
    for index, item in enumerate(items):
        if rem_i < 1 or rem_s < 1 or (item.max_tool_calls > 0 and rem_t < 1):
            return BudgetFit(tuple(kept), items[index:], tuple(clamps))
        steps = min(item.max_steps, rem_s)
        tools = min(item.max_tool_calls, rem_t)
        if steps != item.max_steps or tools != item.max_tool_calls:
            clamps.append(
                IntentBudgetClamp(item.id, item.max_steps, item.max_tool_calls, steps, tools)
            )
            item = replace(item, max_steps=steps, max_tool_calls=tools)
        kept.append(item)
        rem_i -= 1
        rem_s -= steps
        rem_t -= tools
    return BudgetFit(tuple(kept), (), tuple(clamps))


@dataclass(frozen=True, slots=True)
class DiscoveryReleaseState:
    """Private run snapshot. Suspension is temporary, individual withdrawals persist."""

    withheld_ids: frozenset[str] = frozenset()
    suspended: bool = False
    withdrawals: int = 0


@dataclass(frozen=True, slots=True)
class ExplorationState:
    """반복 탐색 누적 상태: 그래프·자산·활동·결정·워커 요약."""

    run_id: str
    round_index: int = 0
    steps_used: int = 0
    tool_calls_used: int = 0
    planner_steps_used: int = 0
    planner_tool_calls_used: int = 0
    intents_executed: int = 0
    no_progress_rounds: int = 0
    decisions: tuple[PlannerDecision, ...] = ()
    summaries: tuple[IntentExecutionSummary, ...] = ()
    assets: tuple[DiscoveredAsset, ...] = ()
    nodes: tuple[ExplorationNode, ...] = ()
    edges: tuple[ExplorationEdge, ...] = ()
    activity: tuple[ActivityRecord, ...] = ()
    findings: tuple[Finding, ...] = ()
    incomplete_work: tuple[IncompleteWork, ...] = ()
    final_synthesis: str = ""
    synthesis_status: SynthesisStatus = SynthesisStatus.NOT_ATTEMPTED
    assessed_outcome: ObjectiveOutcome | None = None
    input_candidates: tuple[XssInputCandidate, ...] = ()
    candidate_assessments: tuple[XssCandidateAssessment, ...] = ()
    bola_candidates: tuple[BolaApiCandidate, ...] = ()
    e2e_observations: tuple[E2EObservation, ...] = ()
    # Iter42 supersession: positions in `findings` whose REVIEW occurrence a later host-settled
    # result superseded (settled links of the round's visible lineage only). Planner input in
    # intent-lineage mode drops those rows and the retry ledger resolves the requests they
    # raised (`retry_requests.superseded_sources`); public state never carries it
    # (`_RunAccumulator.build_public_state`).
    superseded_finding_indexes: tuple[int, ...] = dc_field(
        default=(), metadata={"omit_default": True}
    )
    discovery_release: DiscoveryReleaseState | None = dc_field(
        default=None, repr=False, metadata={"omit_default": True}
    )
    discovery_withheld_count: int = dc_field(default=0, metadata={"omit_default": True})


def released_discoveries(
    state: ExplorationState, summary: IntentExecutionSummary
) -> tuple[Discovery, ...]:
    """Return only records allowed by this snapshot, preserving worker order."""
    release = state.discovery_release
    if release is None:
        return summary.discoveries
    if release.suspended:
        return ()
    return tuple(d for d in summary.discoveries if d.discovery_id not in release.withheld_ids)


def discovery_records(state: ExplorationState) -> tuple[Discovery, ...]:
    """First released record of each ID, in recording order."""
    seen: dict[str, Discovery] = {}
    for summary in state.summaries:
        for item in released_discoveries(state, summary):
            seen.setdefault(item.discovery_id, item)
    return tuple(seen.values())


def discovery_followers(state: ExplorationState) -> dict[str, tuple[str, ...]]:
    """Discovery ID -> IDs of the intents a planner decision assigned to follow it."""
    followers: dict[str, list[str]] = {}
    for decision in state.decisions:
        for intent in decision.intents:
            for identifier in intent.discovery_ids:
                followers.setdefault(identifier, []).append(intent.id)
    return {key: tuple(value) for key, value in followers.items()}


@dataclass(frozen=True, slots=True)
class EvidenceSnapshot:
    """취약점 레코드가 참조하는 불변 증거 스냅샷(마스킹된 HTTP 트랜잭션 사본 포함)."""

    snapshot_id: str
    run_id: str
    intent_id: str
    worker_run_id: str
    call_id: str
    transaction_id: str
    finding_check: str
    finding_target: str
    note: str = ""
    field: str = ""
    quote: str = ""
    masked_transaction: Mapping[str, Any] = dc_field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "masked_transaction", freeze_mapping(self.masked_transaction))


class VulnerabilityStatus(StrEnum):
    OPEN = "open"
    REVIEW = "review"
    PASSED = "passed"


class RevalidationStatus(StrEnum):
    NOT_RUN = "not_run"
    CONFIRMED = "confirmed"
    INCONCLUSIVE = "inconclusive"
    REFUTED = "refuted"


@dataclass(frozen=True, slots=True)
class VulnerabilityRecord:
    """Finding과 별도 추적되는 취약점 레코드. 재검증 상태와 스냅샷 ID를 분리 보관한다."""

    vulnerability_id: str
    run_id: str
    intent_id: str
    worker_run_id: str
    finding: Finding
    status: VulnerabilityStatus
    revalidation_status: RevalidationStatus = RevalidationStatus.NOT_RUN
    snapshot_ids: tuple[str, ...] = ()
    # Finalized host assessment of `finding` (None: written before assurance tiers existed).
    assessment: FindingAssessment | None = None


@dataclass(frozen=True, slots=True)
class RevalidationResult:
    """선택적 취약점 재검증 확장이 돌려주는 결과."""

    vulnerability_id: str
    status: RevalidationStatus
    detail: str = ""


CSV_COLUMNS: tuple[str, ...] = (
    "run_id",
    "vulnerability_id",
    "intent_id",
    "worker_run_id",
    "status",
    "revalidation_status",
    "check",
    "verdict",
    "title",
    "target",
    "reason_code",
    "rationale",
    "remediation",
    "snapshot_ids",
    "evidence_call_ids",
    "evidence_quotes",
    "missing_evidence",
    "limitations",
    "next_checks",
)


class ExportFormat(StrEnum):
    JSON = "json"
    MARKDOWN = "markdown"
    CSV = "csv"
    EVIDENCE_ZIP = "evidence_zip"


@dataclass(frozen=True, slots=True)
class ExportArtifact:
    """내보내기 산출물 경로."""

    format: ExportFormat
    path: str
    description: str = ""


class RunLifecycleStatus(StrEnum):
    """Engine/manager lifecycle. COMPLETED means only "the engine settled normally" (it may be
    a budget/no-progress stop); it does NOT say the objective was achieved - see ObjectiveOutcome.
    """

    QUEUED = "queued"
    RUNNING = "running"
    # Pause sub-states of an active run (never terminal). PAUSE_REQUESTED: the engine has not
    # reached a safe checkpoint yet; PAUSED: it is parked there until resumed or cancelled.
    PAUSE_REQUESTED = "pause_requested"
    PAUSED = "paused"
    CANCEL_REQUESTED = "cancel_requested"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"

    @property
    def is_terminal(self) -> bool:
        return self in {self.COMPLETED, self.CANCELLED, self.FAILED}


class ObjectiveOutcome(StrEnum):
    """Whether the objective was met, independent of the lifecycle status.

    achieved: a settlement confirms completion. Without a settlement a normal stop
    is incomplete, regardless of a planner or model assessment.
    failed: planner error/abort or worker failure.
    cancelled: cooperative cancellation.
    """

    ACHIEVED = "achieved"
    INCOMPLETE = "incomplete"
    FAILED = "failed"
    CANCELLED = "cancelled"


class EngineStopReason(StrEnum):
    PLANNER_COMPLETED = "planner_completed"
    VERIFIED_GOAL_ACHIEVED = "verified_goal_achieved"
    XSS_REVIEW = "xss_review"  # XSS evidence chain could not be planned within approval/budget
    PLANNER_ABORTED = "planner_aborted"
    MAX_ROUNDS = "max_rounds"
    MAX_TOTAL_INTENTS = "max_total_intents"
    MAX_TOTAL_STEPS = "max_total_steps"
    MAX_TOTAL_TOOL_CALLS = "max_total_tool_calls"
    NO_PROGRESS = "no_progress"
    WORKER_FAILED = "worker_failed"
    PLANNER_ERROR = "planner_error"
    PLANNER_ROUND_BUDGET = "planner_round_budget"
    MODEL_EXCHANGE_CAPTURE_FAILED = "model_exchange_capture_failed"
    CANCELLED = "cancelled"
    DEADLINE_EXCEEDED = "deadline_exceeded"  # 실행 전체 시간(max_run_seconds - 예약분) 소진
    PERMISSION_DENIED = "permission_denied"
    PERMISSION_RECOVERY_COMPLETED = "permission_recovery_completed"


def needs_auth_assessment(work: Sequence[IncompleteWork]) -> bool:
    return any(item.reason == "authentication_failed" for item in work)


def derive_objective_outcome(
    status: RunLifecycleStatus,
    stop_reason: EngineStopReason | None,
    assessed_outcome: ObjectiveOutcome | None = None,
    incomplete_work: Sequence[IncompleteWork] = (),
) -> ObjectiveOutcome | None:
    """Conservative fallback for an unsettled result; model opinions are not proof."""
    if not status.is_terminal or stop_reason is None:
        return None
    if status is RunLifecycleStatus.CANCELLED or stop_reason is EngineStopReason.CANCELLED:
        return ObjectiveOutcome.CANCELLED
    if status is RunLifecycleStatus.FAILED:
        return ObjectiveOutcome.FAILED
    if stop_reason in {
        EngineStopReason.PLANNER_ABORTED,
        EngineStopReason.PLANNER_ERROR,
        EngineStopReason.WORKER_FAILED,
        EngineStopReason.MODEL_EXCHANGE_CAPTURE_FAILED,
    }:
        return ObjectiveOutcome.FAILED
    return ObjectiveOutcome.INCOMPLETE


def objective_exit_code(outcome: ObjectiveOutcome | None) -> int:
    """The ONE process exit-code mapping: achieved 0, failed 1, incomplete 2, cancelled 130
    (conventional SIGINT code). A missing/non-terminal outcome is treated as failed (1).
    """
    codes = {
        ObjectiveOutcome.ACHIEVED: 0,
        ObjectiveOutcome.FAILED: 1,
        ObjectiveOutcome.INCOMPLETE: 2,
        ObjectiveOutcome.CANCELLED: 130,
    }
    return codes.get(outcome, 1) if outcome is not None else 1


class EngineEventType(StrEnum):
    ENGINE_RUN_STARTED = "engine_run_started"
    PLANNER_ROUND_STARTED = "planner_round_started"
    PLANNER_TOOL_CALL = "planner_tool_call"
    PLANNER_TOOL_RESULT = "planner_tool_result"
    PLANNER_DECISION = "planner_decision"
    PERMISSION_DECISION = "permission_decision"
    INTENT_SCHEDULED = "intent_scheduled"
    INTENT_STARTED = "intent_started"
    WORKER_EVENT = "worker_event"
    INTENT_COMPLETED = "intent_completed"
    INTENT_SKIPPED = "intent_skipped"
    VULNERABILITY_RECORDED = "vulnerability_recorded"
    CANCEL_REQUESTED = "cancel_requested"
    RUN_PAUSED = "run_paused"
    RUN_RESUMED = "run_resumed"
    ENGINE_RUN_FINISHED = "engine_run_finished"
    PLANNER_DECISION_ADJUSTED = "planner_decision_adjusted"
    FINAL_SYNTHESIS = "final_synthesis"
    REPORT_UPDATED = "report_updated"
    REVALIDATION_COMPLETED = "revalidation_completed"
    LATE_RESULT_DISCARDED = "late_result_discarded"
    PLANNER_ROUND_TIMEOUT = "planner_round_timeout"
    PLANNER_ROUND_RETRY = "planner_round_retry"
    # ENH-02: the planner's COMPLETE was held back for retry-only rounds, and why they ended.
    FINAL_REVIEW_SWEEP_STARTED = "final_review_sweep_started"
    FINAL_REVIEW_SWEEP_FINISHED = "final_review_sweep_finished"
    DISCOVERY_RELEASE_CHANGED = "discovery_release_changed"
    # ENH-06: a recovery was admitted (the admission's witness), and a checkpoint store was
    # closed (its witness; `reason` is a run_checkpoint.CloseReason value and nothing else).
    RUN_RECOVERED = "run_recovered"
    CHECKPOINT_CLOSED = "checkpoint_closed"
    # Iter58a: the run-secret index first became incomplete (once per run). `gap` is a
    # CoverageGap value, `producer` a GapProducer value; counters only, never a secret.
    SECRET_COVERAGE_FIRST_GAP = "secret_coverage_first_gap"


@dataclass(frozen=True, slots=True)
class EngineEvent:
    """RunManager가 커서 기반으로 제공하는 순서 보장 이벤트."""

    seq: int
    ts: str
    run_id: str
    event: str
    round_index: int = 0
    intent_id: str = ""
    worker_run_id: str = ""
    data: Mapping[str, Any] = dc_field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", freeze_mapping(self.data))


@dataclass(frozen=True, slots=True)
class EventPage:
    """커서 기반 이벤트 조회 결과."""

    run_id: str
    events: tuple[EngineEvent, ...]
    next_cursor: int
    has_more: bool = False


@dataclass(frozen=True, slots=True)
class RunSnapshot:
    """UI/서비스 계층이 조회하는 실행 상태 스냅샷."""

    run_id: str
    objective: ObjectiveSpec
    status: RunLifecycleStatus
    stop_reason: EngineStopReason | None = None
    objective_outcome: ObjectiveOutcome | None = None  # None until terminal
    round_index: int = 0
    steps_used: int = 0
    tool_calls_used: int = 0
    planner_steps_used: int = 0
    planner_tool_calls_used: int = 0
    intents_scheduled: int = 0
    intents_completed: int = 0
    active_intent_ids: tuple[str, ...] = ()
    findings_count: int = 0
    vulnerabilities_count: int = 0
    evidence_snapshots_count: int = 0
    last_event_seq: int = 0
    started_at: str = ""
    ended_at: str = ""
    error: str = ""
    out_dir: str = ""
    settlement: Mapping[str, Any] | None = None
    # Cumulative time the run spent parked by a pause; the engine extends its run deadline
    # by the same amount (bounded by the manager's pause allowance).
    paused_seconds: float = 0.0


@dataclass(frozen=True, slots=True)
class WorkerExecutionArtifact:
    """워커 실행 1건의 산출물과 요약."""

    intent_id: str
    worker_run_id: str
    result: RunResult
    log_path: str
    transactions_path: str
    reports: Mapping[str, str] = dc_field(default_factory=dict)
    summary: IntentExecutionSummary | None = None
    masked_transactions: Mapping[str, Mapping[str, Any]] = dc_field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reports", freeze_mapping(self.reports))
        object.__setattr__(self, "masked_transactions", freeze_mapping(self.masked_transactions))


class PlannerRoundFailureCode(StrEnum):
    BUDGET_EXHAUSTED = "planner_round_budget_exhausted"


class PlannerRoundLimitSource(StrEnum):
    ROUND = "round"
    REMAINING_RUN_STEPS = "remaining_run_steps"


@dataclass(frozen=True, slots=True)
class PlannerRoundFailure:
    """Public metadata for a planner round that ended without a decision."""

    round_index: int
    configured_limit: int
    effective_limit: int
    attempt_limit: int
    limited_by: PlannerRoundLimitSource
    code: PlannerRoundFailureCode = PlannerRoundFailureCode.BUDGET_EXHAUSTED


@dataclass(frozen=True, slots=True)
class RunOperationResult:
    """A post-run result and the optional report revision captured with it."""

    result: EngineRunResult
    revision: Any | None = None


@dataclass(frozen=True, slots=True)
class SupersessionLink:
    """Public report relation between two occurrence IDs in the same run."""

    superseded_id: str
    by_id: str
    relation: str
    match: str


@dataclass(frozen=True)
class EngineRunResult:
    """반복 탐색 엔진 실행 전체 결과."""

    run_id: str
    objective: ObjectiveSpec
    status: RunLifecycleStatus
    stop_reason: EngineStopReason
    state: ExplorationState
    vulnerabilities: tuple[VulnerabilityRecord, ...] = ()
    evidence_snapshots: tuple[EvidenceSnapshot, ...] = ()
    worker_artifacts: Mapping[str, WorkerExecutionArtifact] = dc_field(default_factory=dict)
    skipped_intent_ids: tuple[str, ...] = ()
    events_path: str = ""
    reports: Mapping[str, str] = dc_field(default_factory=dict)
    exports: tuple[ExportArtifact, ...] = ()
    started_at: str = ""
    ended_at: str = ""
    error: str = ""
    settlement: Mapping[str, Any] | None = None
    rounds_started: int | None = None
    rounds_decided: int | None = None
    planner_failure: PlannerRoundFailure | None = None
    # Host contract-check results (contract_checks runs only). Kept apart from vulnerabilities:
    # never a VulnerabilityRecord or Finding, never counted in confirmed_findings.
    contract: Mapping[str, Any] | None = None
    # Assurance admission policy of a tier-aware run; None for runs written before tiers.
    assurance_policy: AssurancePolicy | None = None
    # Set only on a result restored from an abbreviated publication: the finding detail was
    # recorded by the run but is not in that document (available is False, with counts).
    finding_detail: Mapping[str, Any] | None = None
    # Bound checklist PDF of a run that declares one (provenance and row index only). The
    # coverage matrix is derived from it when a report is rendered; it settles nothing.
    checklist: Mapping[str, Any] | None = None
    # LLM token counts the engine observed (planner / workers / total); None when the model
    # clients reported none, so results and reports of such runs keep their bytes.
    token_usage: Mapping[str, Any] | None = dc_field(default=None, metadata={"omit_default": True})
    token_usage_by_round: Mapping[str, Any] | None = dc_field(
        default=None, metadata={"omit_default": True}
    )
    supersession: tuple[SupersessionLink, ...] = dc_field(
        default=(), metadata={"omit_default": True}
    )
    # Loop stop that yielded to a held COMPLETE at finalization.
    physical_stop_reason: EngineStopReason | None = dc_field(
        default=None, metadata={"omit_default": True}
    )
    supersession_unavailable: bool = dc_field(default=False, metadata={"omit_default": True})

    def __post_init__(self) -> None:
        if self.token_usage is not None:
            # One shape for every producer: canonical keys, non-negative ints, recomputed total.
            usage = token_usage_report(self.token_usage)
            object.__setattr__(
                self, "token_usage", None if usage is None else freeze_mapping(usage)
            )
        if self.checklist is not None:
            object.__setattr__(self, "checklist", freeze_mapping(self.checklist))
        if self.finding_detail is not None:
            object.__setattr__(self, "finding_detail", freeze_mapping(self.finding_detail))
        if self.contract is not None:
            object.__setattr__(self, "contract", freeze_mapping(self.contract))
        if self.settlement is not None:
            object.__setattr__(self, "settlement", freeze_mapping(self.settlement))
        object.__setattr__(self, "worker_artifacts", freeze_mapping(self.worker_artifacts))
        object.__setattr__(self, "reports", freeze_mapping(self.reports))

    def planner_diagnostics(self) -> dict[str, Any]:
        """Project observed terminal fields without inventing values for older results."""
        return {
            key: to_jsonable(value)
            for key, value in (
                ("rounds_started", self.rounds_started),
                ("rounds_decided", self.rounds_decided),
                ("planner_failure", self.planner_failure),
                ("physical_stop_reason", self.physical_stop_reason),
            )
            if value is not None
        }

    @property
    def completed(self) -> bool:
        return self.objective_outcome is ObjectiveOutcome.ACHIEVED

    @property
    def objective_outcome(self) -> ObjectiveOutcome:
        if self.settlement is not None:
            return ObjectiveOutcome(self.settlement["objective_outcome"])
        outcome = derive_objective_outcome(
            self.status, self.stop_reason, self.state.assessed_outcome, self.state.incomplete_work
        )
        return outcome if outcome is not None else ObjectiveOutcome.FAILED

    @property
    def exit_code(self) -> int:
        return objective_exit_code(self.objective_outcome)

    @property
    def incomplete_work(self) -> tuple[IncompleteWork, ...]:
        return self.state.incomplete_work

    @property
    def final_synthesis(self) -> str:
        return self.state.final_synthesis

    @property
    def synthesis_status(self) -> SynthesisStatus:
        return self.state.synthesis_status
