"""조립 루트: 설정으로 각 모듈의 구현을 묶는 유일한 곳.

구현을 바꾸거나 도구를 추가할 때 고치는 파일은 여기 하나다. 다른 모듈은 서로를
import하지 않는다(README "의존 규칙").
"""

from __future__ import annotations

import hashlib
import inspect
import json
import re
import sqlite3
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from secrets import token_bytes
from threading import Condition, Lock, RLock
from time import monotonic
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

from base_harness import worker_profiles
from base_harness.audit import JsonlEventLog
from base_harness.config import Approval, HarnessConfig, LoopLimits, PolicyConfig
from base_harness.documents import read_document
from base_harness.engine import CancellationToken, ExplorationEngine, RunManager
from base_harness.errors import (
    ModelError,
    ModelExchangeCaptureError,
    PermissionRequestDenied,
    ToolRegistrationError,
    TrafficReadWait,
    TrafficStoreBusy,
    TrafficStoreUnreadable,
)
from base_harness.loop import DEFAULT_SYSTEM_PROMPT, AgentLoop
from base_harness.model import OpenAICompatClient
from base_harness.model.exchanges import ExchangeCapture
from base_harness.planner import (
    Plan,
    Planner,
    PlannerError,
    PlannerLimits,
    RestrictedCatalog,
    RestrictedExecutor,
)
from base_harness.policy import DefaultPolicyGuard
from base_harness.prompts import load_prompt
from base_harness.protocols import (
    IntentWorker,
    ModelClient,
    RunExporter,
    ToolCatalog,
    ToolExecutor,
    VulnerabilityRevalidator,
)
from base_harness.redaction import (
    harvest_record_secrets,
    is_sensitive_name,
    mask_known_secrets,
    mask_text,
    sanitize_output,
    sanitize_output_markdown,
    sanitize_output_text,
)
from base_harness.report import write_reports
from base_harness.report.exporter import (
    DefaultRunExporter,
    render_report_json,
    render_report_markdown,
)
from base_harness.report.reporter import (
    ReportHistory,
    ReportRevisionResult,
    TrafficReporter,
    load_report_history,
    url_in_scope,
)
from base_harness.report.revalidation import (
    DEFAULT_REQUIRED_SECURITY_HEADERS,
    SafeHttpVulnerabilityRevalidator,
)
from base_harness.report.revision_export import export_report_revision
from base_harness.report.revision_view import load_revision_view
from base_harness.report.scan import write_scan_report
from base_harness.run_db import (
    NAME,
    REVIEW_OPERATIONS,
    ReviewArchive,
    ReviewBinding,
    ReviewFailure,
    ReviewSelection,
    RunDB,
    RunDBReviewReader,
    close_review_connection,
    review_error,
    review_identifier,
    review_object,
)
from base_harness.safety import PatternOutputGuard
from base_harness.settlement import SettlementStore
from base_harness.text_tools import PrivateTextCatalog
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.adapters.skill import SkillDefinition
from base_harness.tools.auth import (
    OPERATOR_PHP_AUTH_CONTEXT_ID,
    AuthContextError,
    AuthContextStore,
    CapturedCookie,
    canonical_http_origin,
    validate_captured_cookies,
    validate_php_session_value,
)
from base_harness.tools.builtin import XssObservationStore, default_tools, sqlmap_scan_tool
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.builtin.run_archive import run_archive_tools
from base_harness.tools.builtin.xss.browser_runtime import (
    STATIC_ASSET_SUFFIXES,
    BrowserObservationRequest,
    BrowserObservationResult,
    BrowserObserver,
    _recoverable_external_static_url,
    normalize_external_static_origin,
)
from base_harness.tools.builtin.xss.linked_candidates import select_linked_get_candidates
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import HttpForwardProxy, ProxyConfig, TrafficEntry, TrafficStore
from base_harness.traffic.page_snapshot import TrafficPageSnapshots
from base_harness.traffic.store import TrafficSchemaError
from base_harness.types import (
    REVIEW_PROFILE_ID,
    REVIEW_TOOL_NAMES,
    CitedObservation,
    EngineEvent,
    EngineRunResult,
    EventType,
    ExplorationState,
    IntentExecutionSummary,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    PlannerDecision,
    RunResult,
    ScanRequest,
    ScopeSpec,
    StopReason,
    ToolActivitySummary,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolSpec,
    ToolStatus,
    WorkerExecutionArtifact,
    XssInputCandidate,
    redact_event_data,
    to_jsonable,
)
from base_harness.worker_profiles import CapabilitySnapshot, WorkerProfileDefinition
from base_harness.xss_discovery_followup import extract_xss_discovery_followups


@dataclass(frozen=True, eq=False, slots=True)
class ReviewInvocation:
    """A fresh host-owned identity; equal-looking replacements have no authority."""

    run: str
    worker: str
    profile: str = REVIEW_PROFILE_ID
    phase: str = "retrospective"


@dataclass(frozen=True, slots=True)
class _ReviewGrant:
    binding: ReviewBinding
    invocation: ReviewInvocation
    expires: float


class ReviewGrantStore:
    def __init__(self, clock):
        self.clock = clock
        self.lock = Condition(RLock())
        self.grants = {}
        self.active = {}
        self.retiring = set()
        self.cursor_key = token_bytes(32)
        self.generation = 0

    def revoke(self, key):
        with self.lock:
            grant = self.grants.pop(key, None)
            if grant is None:
                self.lock.wait_for(lambda: key not in self.retiring)
                return
            self.retiring.add(key)
            try:
                if key in self.active:
                    self.active[key].interrupt()
                self.lock.wait_for(lambda: key not in self.active)
                grant.binding.archive.close()
            finally:
                self.retiring.remove(key)
                self.lock.notify_all()


class _ReviewGuard:
    def __init__(self, store, key, invocation):
        self.store = store
        self.key = key
        self.invocation = invocation

    def check(self, operation):
        with self.store.lock:
            grant = self.store.grants.get(self.key)
            if (
                grant is None
                or grant.invocation is not self.invocation
                or self.store.clock() >= grant.expires
                or (operation is not None and operation not in grant.binding.selection.operations)
            ):
                raise ReviewFailure("denied")
            return grant

    @contextmanager
    def connection(self, operation, open_db):
        with self.store.lock:
            self.check(operation)
            if self.key in self.store.active:
                raise ReviewFailure("unavailable")
            db = open_db()
            self.store.active[self.key] = db
        try:
            yield db
        finally:
            with self.store.lock:
                try:
                    close_review_connection(db)
                finally:
                    del self.store.active[self.key]
                    self.store.lock.notify_all()

    @contextmanager
    def delivery(self, operation):
        with self.store.lock:
            self.check(operation)
            yield


@dataclass(frozen=True, slots=True)
class _ReviewCitationHandle:
    grant_id: bytes
    transaction: str


_REVIEW_STATUS = {
    "ok": ToolStatus.OK,
    "missing": ToolStatus.ERROR,
    "invalid_request": ToolStatus.INVALID_ARGS,
    "denied": ToolStatus.BLOCKED,
    "unavailable": ToolStatus.ERROR,
    "timeout": ToolStatus.TIMEOUT,
}


class ReviewEventSink:
    """Private bounded telemetry, not an adapter for general app events."""

    def __init__(self):
        self._entries = deque(maxlen=128)

    def record(self, operation, outcome):
        self._entries.append(
            (
                operation if operation in REVIEW_OPERATIONS else "unknown",
                outcome if outcome in _REVIEW_STATUS else "unavailable",
            )
        )

    @property
    def entries(self):
        return tuple(self._entries)


class ReviewExecutor:
    def __init__(self, coordinator, handle, *, max_output_chars, timeout_s):
        if type(max_output_chars) is not int or max_output_chars < 512:
            raise ValueError("review output cap must be at least 512")
        if type(timeout_s) not in (int, float) or not 0.1 < timeout_s <= 30:
            raise ValueError("invalid review timeout")
        self._coordinator = coordinator
        self._key = handle
        self._cap = min(16384, max_output_chars - 1)
        self._timeout_s = timeout_s
        self._catalog = {spec.name: spec for spec in _review_specs()}
        self.sink = ReviewEventSink()

    def schemas(self):
        return deepcopy([spec.function_schema() for spec in self._catalog.values()])

    def execute(self, call, invocation):
        deadline = monotonic() + self._timeout_s - 0.1
        operation = "unknown"
        name = "unknown"
        try:
            reader = self._coordinator.verify(self._key, invocation)
            if type(call.name) is not str or call.name not in self._catalog:
                raise ReviewFailure("invalid_request")
            name = call.name
            if name == REVIEW_TOOL_NAMES[0]:
                operation = "capture"
            args = review_object(call.raw_arguments)
            if name == REVIEW_TOOL_NAMES[1]:
                query = args.pop("query", None)
                if query not in ("summary", "events", "revisions"):
                    raise ReviewFailure("invalid_request")
                operation = query
            reader.guard.check(operation)
            if args.keys() - (set() if operation == "summary" else {"limit", "cursor"}):
                raise ReviewFailure("invalid_request")
            if "cursor" in args and type(args["cursor"]) is not str:
                raise ReviewFailure("invalid_request")
            content = reader.read(operation, deadline=deadline, cap=self._cap, **args)
            status = "missing" if content == review_error("missing") else "ok"
        except ReviewFailure as error:
            status = (
                error.status
                if (type(error.status) is str and error.status in _REVIEW_STATUS)
                else "unavailable"
            )
            content = review_error(status)
        except Exception:
            status = "unavailable"
            content = review_error(status)
        self.sink.record(operation, status)
        return ToolResult("", name, _REVIEW_STATUS[status], content)


def _review_specs():
    page = {
        "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        "cursor": {"type": "string", "maxLength": 128},
    }

    def schema(properties, **rules):
        return {"type": "object", "properties": properties, "additionalProperties": False, **rules}

    def not_a_general_handler(*_):
        raise ReviewFailure("denied")

    return (
        ToolSpec(
            REVIEW_TOOL_NAMES[0],
            "Check previously selected recorded responses.",
            schema(page),
            not_a_general_handler,
        ),
        ToolSpec(
            REVIEW_TOOL_NAMES[1],
            "Read authorized retrospective archive references.",
            schema(
                {"query": {"enum": ["summary", "events", "revisions"]}, **page},
                required=["query"],
                allOf=[
                    {
                        "if": {"properties": {"query": {"const": "summary"}}},
                        "then": {
                            "not": {"anyOf": [{"required": ["limit"]}, {"required": ["cursor"]}]}
                        },
                    }
                ],
            ),
            not_a_general_handler,
        ),
    )


class ReviewModelAdapter:
    """Host attestation for a bounded completion function with tracing/logging off.

    Do not pass a general worker adapter, even if it offers a similar API.
    The service function must stop by the absolute monotonic deadline.
    """

    def __init__(self, complete):
        self._complete = complete

    def complete(self, messages, schemas, *, deadline):
        return self._complete(messages, schemas, deadline=deadline)


class _ReviewSession:
    def __init__(self, executor, model, invocation):
        self.executor = executor
        self._model = model
        self._invocation = invocation

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.executor._coordinator.retire(self.executor._key)

    def run(self):
        # The adapter is trusted to avoid tracing/logging and enforce its own
        # deadline. This private transcript is never returned to the composer.
        messages = [
            Message(
                "system",
                "Review preselected evidence only. To select citations, "
                'finish with {"citations":["<observation transaction alias>"]}. '
                "Use an empty list for no citations.",
            )
        ]
        offered = set()
        remaining = 32
        try:
            for _ in range(12):
                coordinator = self.executor._coordinator
                coordinator.verify(self.executor._key, self._invocation)
                model_deadline = monotonic() + 15
                response = self._model.complete(
                    tuple(messages), self.executor.schemas(), deadline=model_deadline
                ).message
                if monotonic() >= model_deadline:
                    return ()
                calls = response.tool_calls
                if not calls:
                    self.executor._coordinator.verify(self.executor._key, self._invocation)
                    answer = review_object(response.content, max_bytes=8192, max_depth=2)
                    aliases = answer.get("citations")
                    if (
                        answer.keys() != {"citations"}
                        or type(aliases) is not list
                        or len(aliases) > 256
                        or any(type(alias) is not str or alias not in offered for alias in aliases)
                    ):
                        return ()
                    return tuple(
                        _ReviewCitationHandle(self.executor._key, alias)
                        for alias in dict.fromkeys(aliases)
                    )
                if len(calls) > remaining:
                    return ()
                remaining -= len(calls)
                messages.append(response)
                for call in calls:
                    result = self.executor.execute(call, self._invocation)
                    if result.ok and result.name == REVIEW_TOOL_NAMES[0]:
                        offered.update(
                            row["transaction"] for row in json.loads(result.content)["observations"]
                        )
                    messages.append(Message("tool", result.content, tool_call_id=call.id))
                    if result.status is ToolStatus.BLOCKED:
                        # An operation denial need not end the session; invalid
                        # assignment (notably expiry) always does.
                        self.executor._coordinator.verify(self.executor._key, self._invocation)
        except Exception:
            pass
        return ()


class ReportReviewCoordinator:
    """Explicit host-only API; no manager, route, or general worker owns it.

    `authorize` is trusted report policy over a previously selected assignment.
    `issue` takes an owned archive pin under the caller's directory lease.
    Hosts must retire grants on cancellation, teardown and owning run end.
    """

    def __init__(self, authorize, *, clock=monotonic):
        self._authorize = authorize
        self._store = ReviewGrantStore(clock)

    def issue(self, archive, invocation, selection, *, ttl=300):
        if (
            type(archive) is not ReviewArchive
            or type(invocation) is not ReviewInvocation
            or type(selection) is not ReviewSelection
            or invocation.run != archive.run
            or invocation.profile != REVIEW_PROFILE_ID
            or invocation.phase != "retrospective"
            or not review_identifier(invocation.worker)
            or type(ttl) not in (int, float)
            or not 0 < ttl <= 300
            or self._authorize(archive, invocation, selection) is not True
        ):
            raise ReviewFailure("denied")
        store = self._store
        with store.lock:
            for key in tuple(store.grants):
                current = store.grants.get(key)
                if current is not None and store.clock() >= current.expires:
                    store.revoke(key)
            if len(store.grants) >= 256 or any(
                grant.invocation is invocation or grant.binding.archive is archive
                for grant in store.grants.values()
            ):
                raise ReviewFailure("denied")
            if archive.closed:
                raise ReviewFailure("unavailable")
            store.generation += 1
            key = token_bytes(16)
            binding = ReviewBinding(
                archive, selection, key, store.generation, store.cursor_key, token_bytes(32)
            )
            grant = _ReviewGrant(binding, invocation, store.clock() + ttl)
            store.grants[key] = grant
        try:
            summary, head = self.verify(key, invocation).freeze(monotonic() + 2)
            with store.lock:
                _ReviewGuard(store, key, invocation).check(None)
                store.grants[key] = replace(
                    grant, binding=replace(binding, summary=summary, head=head)
                )
        except BaseException:
            store.revoke(key)
            raise
        return key

    def verify(self, handle, invocation):
        if type(handle) is not bytes or len(handle) != 16:
            raise ReviewFailure("denied")
        guard = _ReviewGuard(self._store, handle, invocation)
        return RunDBReviewReader(guard.check(None).binding, guard)

    def open_session(self, handle, invocation, *, model, max_output_chars=20_000, timeout_s=2):
        self.verify(handle, invocation)
        if not isinstance(model, ReviewModelAdapter):
            raise ValueError("retrospective review requires a private model adapter")
        return _ReviewSession(
            ReviewExecutor(self, handle, max_output_chars=max_output_chars, timeout_s=timeout_s),
            model,
            invocation,
        )

    def retire(self, handle):
        self._store.revoke(handle)

    def end_run(self, run):
        with self._store.lock:
            handles = tuple(
                key for key, grant in self._store.grants.items() if grant.invocation.run == run
            )
        for handle in handles:
            self.retire(handle)

    def publish(self, handle, invocation, citations, compose, *, authorize_publication):
        """Publish verified citations under a separate policy for disclosure of raw IDs.

        Both callbacks are trusted local host code and must be bounded: the grant
        lock serializes publication against retirement. A review grant alone is
        not authority to publish externally supplied correlation IDs.
        """
        with self._store.lock:
            reader = self.verify(handle, invocation)
            binding = reader.binding
            try:
                if type(citations) is not tuple or len(citations) > 256:
                    raise ReviewFailure("denied")
                origins = {
                    binding.alias("transaction", worker, tx): (seq, worker, tx)
                    for seq, worker, tx in binding.selection.captures
                }
                resolved = {}
                for citation in citations:
                    if (
                        type(citation) is not _ReviewCitationHandle
                        or citation.grant_id != handle
                        or type(citation.transaction) is not str
                        or citation.transaction not in origins
                    ):
                        raise ReviewFailure("denied")
                    seq, worker, tx = origins[citation.transaction]
                    ids = (binding.archive.run, worker, tx, invocation.worker)
                    if any(sanitize_output_text(value) != value for value in ids):
                        raise ReviewFailure("denied")
                    observation = CitedObservation(ids[3], (*ids[:3], seq))
                    if authorize_publication(observation) is not True:
                        raise ReviewFailure("denied")
                    resolved[citation.transaction] = observation
                reader.freeze(monotonic() + 2)
                self.verify(handle, invocation)
                compose(tuple(resolved.values()))
            finally:
                self.retire(handle)


def _profile_instructions(profile: WorkerProfileDefinition) -> tuple[str, ...]:
    root = (profile.source.parents[2] / "skills").resolve()
    instructions = []
    for index, raw in enumerate(profile.skill_paths):
        try:
            skill = SkillDefinition.from_file(root / raw, skill_root=root)
        except (OSError, ValueError, ToolRegistrationError) as exc:
            raise ValueError(f"{profile.source}: skill_paths[{index}] {raw!r}: {exc}") from exc
        instructions.append(skill.instructions)
    return tuple(instructions)


def _task_tooling(
    snapshot: CapabilitySnapshot,
    profile: WorkerProfileDefinition,
    names: tuple[str, ...],
    budget: int,
    public: ToolCatalog,
    executor: DefaultToolExecutor,
    private_sqlmap_tool: ToolSpec | None = None,
) -> tuple[ToolCatalog, ToolExecutor]:
    if budget > 0 and profile.private_tools:
        if names or not isinstance(executor, DefaultToolExecutor):
            raise ValueError("private tools require empty public tools and the scoped executor")
        tools = tuple(snapshot.tools[name] for name in profile.private_tools)
        if (
            profile.allowed_tools != ()
            or profile.selection is None
            or any(profile.id not in tool.eligible_profiles for tool in tools)
        ):
            raise ValueError("private tool is not eligible for this profile")
        catalog = PrivateTextCatalog(tools)
        return catalog, executor.with_catalog(catalog)
    restricted = RestrictedCatalog(public, profile.tools_for(names))
    if profile.id == "sqli_proof" and budget > 0 and private_sqlmap_tool is not None:
        combined = ToolRegistry(allow_run_archive=True)
        combined.register_all(public.get(name) for name in restricted.names())
        combined.register(private_sqlmap_tool)
        return combined, executor.with_catalog(combined)
    return restricted, RestrictedExecutor(executor, restricted)


def _with_traffic_db(revision: ReportRevisionResult, db_path: Path) -> ReportRevisionResult:
    """Augment the revision's result reports with the durable traffic DB path."""
    updated = revision.result
    if db_path.exists() and "traffic_db" not in updated.reports:
        updated = replace(updated, reports={**dict(updated.reports), "traffic_db": str(db_path)})
        return replace(revision, result=updated)
    return revision


def _load_history(run_id: str, run_dir: Path) -> ReportHistory:
    """Load persisted report history, or an empty history when no revision exists yet."""
    if not Path(run_dir).is_file() and not (Path(run_dir) / NAME).exists():
        return ReportHistory(run_id=run_id)
    return load_report_history(Path(run_dir), expected_run_id=run_id)


@dataclass(frozen=True, slots=True)
class RunOutput:
    """실행 결과와 산출물 경로."""

    result: RunResult
    log_path: Path
    transactions_path: Path  # HTTP 요청·응답 원본(JSONL, 자격 증명 마스킹)
    reports: dict[str, Path]  # {"json": ..., "markdown": ...}
    browser_observations_path: Path | None = None


@dataclass(frozen=True, slots=True)
class PlanOutput:
    """Outputs in plan order; unstarted tasks are explicit after an incomplete loop."""

    plan: Plan
    outputs: dict[str, RunOutput]
    skipped_task_ids: tuple[str, ...]

    @property
    def completed(self) -> bool:
        return not self.skipped_task_ids and all(
            output.result.stop_reason is StopReason.COMPLETED for output in self.outputs.values()
        )


_TEXT_QUERY_MAX_SCAN = 5000
_TEXT_QUERY_MAX_MATCHES = 500


class Harness:
    """설정 하나로 조립된 하네스. `run`을 여러 번 불러도 실행끼리 상태를 공유하지 않는다."""

    def __init__(
        self,
        config: HarnessConfig,
        *,
        model: ModelClient | None = None,
        tools: Sequence[ToolSpec] | None = None,
        store: TransactionStore | None = None,
        xss_observations: XssObservationStore | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
        use_http_proxy: bool = False,
        proxy_config: ProxyConfig | None = None,
        original_receipt_public_key: bytes | None = None,
        private_sqlmap: tuple[Path, int, float] | None = None,
        worker_auth_header: tuple[str, str, str] | None = None,
        xss_browser_observer: BrowserObserver | None = None,
    ) -> None:
        """`model`과 `tools`를 주면 기본 구현 대신 쓴다(테스트, 점검 항목별 도구 구성).

        직접 만든 도구가 HTTP 원본을 남기려면 같은 `store`를 도구와 여기에 함께 넘긴다.
        `system_prompt`는 점검 항목별 판정 기준을 담은 프롬프트로 바꿀 때 쓴다.
        """
        if (use_http_proxy or proxy_config is not None) and tools is not None:
            raise ValueError(
                "use_http_proxy / proxy_config requires default tools (tools must be None)"
            )
        if original_receipt_public_key is not None and (
            not isinstance(original_receipt_public_key, bytes)
            or len(original_receipt_public_key) != 32
        ):
            raise ValueError("reviewer verification requires a 32-byte Ed25519 public key")
        self._original_receipt_public_key = original_receipt_public_key
        self._private_sqlmap = private_sqlmap
        self._traffic_pages = TrafficPageSnapshots()
        self._custom_tools = tuple(tools) if tools is not None else None
        self._worker_auth_header = worker_auth_header
        self._xss_browser_observer = xss_browser_observer
        self._config = config
        self._use_http_proxy = bool(use_http_proxy or proxy_config is not None)
        self._proxy_config = proxy_config
        self._model = model if model is not None else OpenAICompatClient(
            config.model, capture_transport=config.capture_model_exchanges
        )
        self._store = store if store is not None else TransactionStore()
        self._xss_observations = (
            xss_observations if xss_observations is not None else XssObservationStore()
        )
        self._registry = ToolRegistry()
        self._registry.register_all(
            tools
            if tools is not None
            else default_tools(
                self._store,
                config.tools,
                xss_observations=self._xss_observations,
                file_download_profile=config.file_download_profile,
            )
        )
        self._executor = DefaultToolExecutor(
            self._registry, DefaultPolicyGuard(config.policy), config.tools
        )
        self._output_guard = PatternOutputGuard()
        self._system_prompt = system_prompt

    def open_traffic_store(self, path: Path | str) -> TrafficStore:
        """Open a run-scoped or shared `TrafficStore` bounded by configured tool response caps."""
        return TrafficStore(path, max_body_bytes=max(1, self._config.tools.max_response_bytes))

    def run(
        self,
        task: str,
        *,
        out_dir: Path | None = None,
        scan_check: str = "",
        scan_target: str = "",
    ) -> RunOutput:
        """점검 1회를 실행하고 이벤트 로그, HTTP 원본, 보고서를 `out_dir`에 쓴다."""
        if self._custom_tools is None and self._use_http_proxy:
            target_dir = out_dir if out_dir is not None else self._config.log_dir
            run_id = uuid4().hex
            traffic_store = self.open_traffic_store(target_dir / f"{run_id}.traffic.sqlite3")
            proxy_policy = _proxy_policy(self._config.policy)
            proxy: HttpForwardProxy | None = None
            try:
                proxy = HttpForwardProxy(
                    traffic_store,
                    policy=proxy_policy,
                    guard=DefaultPolicyGuard(proxy_policy),
                    run_id=run_id,
                    config=self._proxy_config,
                ).start()
                run_store = TransactionStore(durable_sink=traffic_store)
                run_observations = self._xss_observations
                run_registry = ToolRegistry()
                run_registry.register_all(
                    default_tools(
                        run_store,
                        self._config.tools,
                        proxy=proxy,
                        xss_observations=run_observations,
                        file_download_profile=self._config.file_download_profile,
                    )
                )
                run_executor = DefaultToolExecutor(
                    run_registry, DefaultPolicyGuard(self._config.policy), self._config.tools
                )
                return self._run(
                    task,
                    out_dir=target_dir,
                    catalog=run_registry,
                    executor=run_executor,
                    limits=self._config.loop,
                    system_prompt=self._system_prompt,
                    store=run_store,
                    observations=run_observations,
                    run_id=run_id,
                    scan_check=scan_check,
                    scan_target=scan_target,
                )
            finally:
                try:
                    if proxy is not None:
                        proxy.close()
                finally:
                    traffic_store.close()

        return self._run(
            task,
            out_dir=out_dir,
            catalog=self._registry,
            executor=self._executor,
            limits=self._config.loop,
            system_prompt=self._system_prompt,
            scan_check=scan_check,
            scan_target=scan_target,
        )

    def _run(
        self,
        task: str,
        *,
        out_dir: Path | None,
        catalog: ToolCatalog,
        executor: ToolExecutor,
        limits: LoopLimits,
        system_prompt: str,
        store: TransactionStore | None = None,
        observations: XssObservationStore | None = None,
        capability_digest: str | None = None,
        run_id: str | None = None,
        scan_check: str = "",
        scan_target: str = "",
        exchange_dir: Path | None = None,
    ) -> RunOutput:
        out_dir = out_dir if out_dir is not None else self._config.log_dir
        effective_run_id = run_id if run_id is not None else uuid4().hex
        model = self._model
        capture = ExchangeCapture.for_models(
            self._config.capture_model_exchanges,
            exchange_dir if exchange_dir is not None else out_dir / effective_run_id,
            model,
        )
        model = ExchangeCapture.bind(model, capture)
        active_store = store if store is not None else self._store
        active_observations = observations if observations is not None else self._xss_observations
        log_path = out_dir / f"{effective_run_id}.events.jsonl"
        transactions_path = out_dir / f"{effective_run_id}.transactions.jsonl"
        browser_observations_path = out_dir / f"{effective_run_id}.browser-observations.jsonl"
        try:
            with JsonlEventLog(log_path, effective_run_id) as raw_sink:
                sink = (
                    _ForwardingEventSink(raw_sink, effective_run_id, None, lambda: capture.keys)
                    if capture is not None else raw_sink
                )
                loop = AgentLoop(
                    model,
                    catalog,
                    executor,
                    sink,
                    limits,
                    system_prompt=system_prompt,
                    output_guard=self._output_guard,
                    trusted_xss_verifiers=self._custom_tools is None,
                )
                result = loop.run(
                    task,
                    run_id=effective_run_id,
                    capability_digest=capability_digest,
                    scan_check=scan_check,
                    scan_target=scan_target,
                )
                if capture is not None:
                    result = _mask_worker_result(result, capture.keys)
            active_store.export(effective_run_id, transactions_path)
            active_observations.export(effective_run_id, browser_observations_path)
        finally:
            active_store.discard(effective_run_id)
            active_observations.discard(effective_run_id)
        result = replace(result, log_path=str(log_path))
        return RunOutput(
            result=result,
            log_path=log_path,
            transactions_path=transactions_path,
            reports=write_reports(result, out_dir, transactions_path=transactions_path),
            browser_observations_path=browser_observations_path,
        )

    def plan(
        self,
        objective: str,
        *,
        planner_model: ModelClient | None = None,
        limits: PlannerLimits | None = None,
        run_dir: Path | None = None,
    ) -> Plan:
        """Generate a validated plan from the injected tool registry, without executing tools."""
        model = planner_model if planner_model is not None else self._model
        capture = ExchangeCapture.for_models(
            self._config.capture_model_exchanges,
            run_dir if run_dir is not None else self._config.log_dir / uuid4().hex,
            model,
        )
        return Planner(
            ExchangeCapture.bind(model, capture),
            self._registry,
            limits=limits,
            loop_limits=self._config.loop,
        ).plan(objective)

    def run_plan(
        self,
        plan: Plan,
        *,
        limits: PlannerLimits | None = None,
        out_dir: Path | None = None,
    ) -> PlanOutput:
        """Validate every task first, then stop on the first incomplete task loop."""
        directory = (out_dir if out_dir is not None else self._config.log_dir) / uuid4().hex
        return self._run_plan(plan, limits, directory)

    def _run_plan(self, plan: Plan, limits: PlannerLimits | None, directory: Path) -> PlanOutput:
        snapshot = worker_profiles.load_snapshot()
        plan = Planner(
            self._model,
            self._registry,
            limits=limits,
            loop_limits=self._config.loop,
            snapshot=snapshot,
        ).validate(plan)
        outputs: dict[str, RunOutput] = {}
        for task in plan.tasks:
            profile = snapshot.profiles[task.profile_id]
            catalog, executor = _task_tooling(
                snapshot, profile, task.tools, task.max_tool_calls, self._registry, self._executor,
                (sqlmap_scan_tool(
                    self._store, executable=self._private_sqlmap[0],
                    artifact_root=directory / "sqlmap", max_request_cap=self._private_sqlmap[1],
                    timeout_s=self._private_sqlmap[2],
                ) if self._private_sqlmap else None),
            )
            output = self._run(
                task.task,
                out_dir=directory,
                exchange_dir=directory,
                catalog=catalog,
                executor=executor,
                capability_digest=snapshot.digest,
                limits=replace(
                    self._config.loop, max_steps=task.max_steps, max_tool_calls=task.max_tool_calls
                ),
                system_prompt=(
                    self._system_prompt
                    + "\n\n"
                    + load_prompt(
                        "worker/specialist_task.md",
                        task_id=task.id,
                        instructions=task.instructions,
                    )
                    + "".join(
                        "\n\n" + instructions for instructions in _profile_instructions(profile)
                    )
                ),
            )
            outputs[task.id] = output
            if output.result.stop_reason is not StopReason.COMPLETED:
                break
        return PlanOutput(plan, outputs, tuple(t.id for t in plan.tasks if t.id not in outputs))

    def run_planned(
        self,
        objective: str,
        *,
        planner_model: ModelClient | None = None,
        limits: PlannerLimits | None = None,
        out_dir: Path | None = None,
    ) -> PlanOutput:
        """Plan and execute independent tasks with the existing policy-protected AgentLoop."""
        if self._config.capture_model_exchanges and not ExchangeCapture.supports(self._model):
            raise ModelExchangeCaptureError()
        directory = (out_dir if out_dir is not None else self._config.log_dir) / uuid4().hex
        plan = self.plan(objective, planner_model=planner_model, limits=limits, run_dir=directory)
        return self._run_plan(plan, limits, directory)

    def run_scan(
        self, requests: Sequence[ScanRequest], *, out_dir: Path | None = None
    ) -> tuple[dict[str, Path], dict]:
        """계획 항목별 격리된 실행 후 통합 보고서를 만든다. 모델 오류도 결과로 남는다."""
        if not requests or len({r.id for r in requests}) != len(requests):
            raise ValueError("scan needs nonempty requests with unique ids")
        if any(
            not all((r.id.strip(), r.check.strip(), r.target.strip(), r.task.strip()))
            for r in requests
        ):
            raise ValueError("id/check/target/task must not be blank")
        scan_id = uuid4().hex
        directory = (out_dir if out_dir is not None else self._config.log_dir) / scan_id
        entries = []
        for request in requests:
            task = (
                f"{request.task}\nRequired finding check: {request.check}\n"
                f"Required finding target: {request.target}\n"
                "Record a finding for this check and target; unverified results need REVIEW. "
                "If sqli_verify already recorded a finding, do not call report_finding to "
                "cross-reference, summarize, or duplicate it. "
                "Cite original http_request/http_send call IDs for HTTP evidence. "
                "For an absent header, put the observation in evidence.note and omit quote/field; "
                "absence is not a literal quote in the response. "
                "After recording the finding, finish with plain text and no further tool call."
            )
            output = self.run(
                task,
                out_dir=directory,
                scan_check=request.check,
                scan_target=request.target,
            )
            entries.append((request, output.result, output.transactions_path))
        return write_scan_report(scan_id, entries, directory)

    def decide(
        self,
        spec: ObjectiveSpec | str,
        state: ExplorationState | None = None,
        *,
        planner_model: ModelClient | None = None,
        run_dir: Path | None = None,
    ) -> PlannerDecision:
        """Plan one iterative round against current exploration state and validated scope."""
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        scoped_policy = _scoped_policy(self._config.policy, objective_spec.scope)
        scoped_executor = DefaultToolExecutor(
            self._registry, DefaultPolicyGuard(scoped_policy), self._config.tools
        )
        model = planner_model if planner_model is not None else self._model
        capture = ExchangeCapture.for_models(
            self._config.capture_model_exchanges,
            run_dir if run_dir is not None else self._config.log_dir / uuid4().hex,
            model,
        )
        return Planner(
            ExchangeCapture.bind(model, capture),
            self._registry,
            loop_limits=self._config.loop,
        ).decide(
            objective_spec,
            state,
            executor=scoped_executor,
        )

    def run_iterative(
        self,
        spec: ObjectiveSpec | str,
        *,
        planner_model: ModelClient | None = None,
        out_dir: Path | None = None,
        cancel_token: CancellationToken | None = None,
        revalidator: VulnerabilityRevalidator | None = None,
        exporter: RunExporter | None = None,
        use_http_proxy: bool | None = None,
        proxy_config: ProxyConfig | None = None,
    ) -> EngineRunResult:
        """Run iterative Planner -> Intent Workers -> State Feedback -> Planner exploration."""
        snapshot = worker_profiles.load_snapshot()
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        _scoped_policy(self._config.policy, objective_spec.scope)
        run_id = uuid4().hex
        base_dir = out_dir if out_dir is not None else self._config.log_dir
        run_dir = base_dir / run_id
        run_dir.mkdir(parents=True, exist_ok=False)
        events_path = run_dir / NAME
        archive = RunDB(events_path)
        archive.initialize(run_id)

        def on_event(event: EngineEvent) -> None:
            archive.append_events([sanitize_output(to_jsonable(event))])

        engine = self._build_engine(
            objective_spec,
            run_dir,
            snapshot=snapshot,
            planner_model=planner_model,
            revalidator=revalidator,
            exporter=exporter,
            use_http_proxy=use_http_proxy,
            proxy_config=proxy_config,
        )
        reports = {}
        result = engine.run(
            objective_spec,
            settlement_store=SettlementStore(events_path),
            publish_result=lambda r: reports.update(
                _write_engine_reports(r, run_dir, provider_keys=self._provider_keys(planner_model))
            ),
            run_id=run_id,
            cancel_token=cancel_token,
            on_event=on_event,
        )
        return replace(result, events_path=str(events_path), reports=reports)

    def _provider_keys(self, planner_model: ModelClient | None) -> tuple[str, ...]:
        if not self._config.capture_model_exchanges:
            return ()
        return tuple({
            model.exchange_api_key
            for model in (self._model, planner_model)
            if type(model) is OpenAICompatClient and model.can_capture_exchanges
        })

    def create_manager(
        self,
        *,
        planner_model: ModelClient | None = None,
        model_resolver: Callable[[ObjectiveSpec], ModelClient] | None = None,
        out_dir: Path | None = None,
        max_concurrent_runs: int = 4,
        revalidator: VulnerabilityRevalidator | None = None,
        exporter: RunExporter | None = None,
        use_http_proxy: bool | None = None,
        proxy_config: ProxyConfig | None = None,
        permission_reviewer: Callable[[tuple[Approval, ...]], bool] | None = None,
        permission_approval_mode: str = "interactive",
    ) -> RunManager:
        """Create a framework-independent RunManager for concurrent UI/service lifecycle control."""
        base_dir = out_dir if out_dir is not None else self._config.log_dir
        cleanup_lock = Lock()
        pending_cleanups: dict[Path, Callable[[], None]] = {}
        run_provider_keys: dict[Path, tuple[str, ...]] = {}

        def register_cleanup(run_dir: Path, cleanup_fn: Callable[[], None]) -> None:
            with cleanup_lock:
                pending_cleanups[run_dir] = cleanup_fn

        def run_cleanup(run_dir: Path) -> None:
            with cleanup_lock:
                fn = pending_cleanups.pop(run_dir, None)
            if fn is not None:
                fn()

        def factory(spec: ObjectiveSpec, run_dir: Path) -> ExplorationEngine:
            run_model = model_resolver(spec) if model_resolver is not None else self._model
            selected_planner = planner_model if planner_model is not None else run_model
            engine = self._build_engine(
                spec,
                run_dir,
                planner_model=selected_planner,
                run_model=run_model,
                revalidator=revalidator,
                exporter=exporter,
                use_http_proxy=use_http_proxy,
                proxy_config=proxy_config,
                permission_reviewer=permission_reviewer,
                permission_approval_mode=permission_approval_mode,
                register_cleanup=register_cleanup,
                pop_cleanup=run_cleanup,
            )
            with cleanup_lock:
                run_provider_keys[run_dir] = tuple(dict.fromkeys(
                    self._provider_keys(selected_planner) + self._provider_keys(run_model)
                ))
            return engine

        def on_complete(result: EngineRunResult, run_dir: Path) -> tuple[dict[str, str], str]:
            events_path = str(run_dir / NAME)
            with cleanup_lock:
                provider_keys = run_provider_keys.pop(run_dir, self._provider_keys(planner_model))
            reports = _write_engine_reports(
                result, run_dir, events_path=events_path,
                provider_keys=provider_keys,
            )
            return reports, events_path

        def revalidate_cb(
            result: EngineRunResult, run_dir: Path, **options: Any
        ) -> ReportRevisionResult:
            return self.revalidate_run(
                result,
                run_dir,
                use_http_proxy=use_http_proxy,
                proxy_config=proxy_config,
                **options,
            )

        effective_exporter = exporter if exporter is not None else DefaultRunExporter()
        return RunManager(
            factory,
            out_dir=base_dir,
            max_concurrent_runs=max_concurrent_runs,
            exporter=effective_exporter,
            on_run_complete=on_complete,
            update_report=self.update_report,
            revalidate=revalidate_cb,
            search_traffic=self.search_traffic,
            search_traffic_page=self.search_traffic_page,
            report_history=_load_history,
            revision_view=partial(
                load_revision_view, receipt_public_key=self._original_receipt_public_key
            ),
            _revision_export=partial(
                export_report_revision, receipt_public_key=self._original_receipt_public_key
            ),
            on_run_cleanup=run_cleanup,
        )

    def search_traffic(
        self, run_id: str, run_dir: Path, **filters: Any
    ) -> tuple[TrafficEntry, ...]:
        """Search masked durable traffic strictly scoped to `run_id` inside `run_dir`."""
        return self.search_traffic_page(run_id, run_dir, **filters)["entries"]

    def search_traffic_page(self, run_id: str, run_dir: Path, **filters: Any) -> dict[str, Any]:
        """Describe coverage of a bounded, read-only search over one run."""
        text_query = filters.pop("text_query", None)
        offset = filters.pop("offset", 0)
        limit = filters.pop("limit", None)
        if limit is None:
            limit = _TEXT_QUERY_MAX_MATCHES if text_query else 100
        if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
            raise ValueError("invalid traffic pagination")
        allowed = {
            "intent_id",
            "worker_run_id",
            "transaction_id",
            "call_id",
            "source",
            "method",
            "url_prefix",
            "target",
            "status_code",
            "as_of_seq",
        }
        if set(filters) - allowed:
            raise ValueError("unsupported search_traffic filter(s)")
        requested_seq = filters.pop("as_of_seq", None)
        if requested_seq is not None and (type(requested_seq) is not int or requested_seq < 0):
            raise ValueError("invalid as_of_seq")
        search = {
            "storage": "not_configured",
            "coverage": "complete",
            "scanned": 0,
            "scan_limit": _TEXT_QUERY_MAX_SCAN if text_query else None,
            "as_of_seq": None,
        }
        missing = {
            "run_id": run_id,
            "entries": (),
            "total": 0,
            "returned_count": 0,
            "matched_total": None,
            "has_more": False,
            "search": search,
        }

        def query(store: TrafficStore) -> dict[str, Any]:
            seq = store.last_seq(run_id)
            if requested_seq is not None:
                seq = min(seq, requested_seq)
            scope = dict(filters, run_id=run_id, as_of_seq=seq)
            page_search = dict(search, storage="available", as_of_seq=seq)
            if not text_query:
                matched = store.count(**scope)
                entries = (
                    store.search(**scope, limit=limit, offset=offset) if offset < matched else ()
                )
                page_search["scanned"] = len(entries)
                more = offset + len(entries) < matched
            else:
                needle = str(text_query).lower()
                page_hits = []
                match_count = 0
                scanned = 0
                while scanned < _TEXT_QUERY_MAX_SCAN:
                    batch = store.search(**scope, limit=200, offset=scanned)
                    scanned += len(batch)
                    for entry in batch:
                        record_text = json.dumps(to_jsonable(entry.record), ensure_ascii=False)
                        if needle in record_text.lower():
                            if offset <= match_count < offset + limit:
                                page_hits.append(entry)
                            match_count += 1
                    if len(batch) < 200:
                        break
                limited = scanned == _TEXT_QUERY_MAX_SCAN and store.has_after(
                    **scope, after_seq=batch[-1].seq
                )
                page_search.update(
                    scanned=scanned, coverage="scan_limited" if limited else "complete"
                )
                entries = tuple(page_hits)
                matched = None if limited else match_count
                more = match_count > offset + limit
                if limited and not more:
                    more = None
            store.verify_snapshot()
            return dict(
                missing,
                search=page_search,
                entries=entries,
                total=len(entries),
                returned_count=len(entries),
                matched_total=matched,
                has_more=more,
            )

        try:
            return self._traffic_pages.read(
                run_id, run_dir if run_dir.is_file() else run_dir / NAME, query
            )
        except FileNotFoundError:
            return missing
        except (sqlite3.Error, TrafficSchemaError, OSError) as exc:
            raise TrafficStoreUnreadable("traffic store is unreadable") from exc

    def update_report(
        self, result: EngineRunResult, run_dir: Path, **options: Any
    ) -> ReportRevisionResult:
        """Bind durable traffic evidence and persist an atomic report revision."""
        allowed_keys = {
            "bindings_by_vulnerability",
            "original_evidence_ids",
            "original_unavailable_reason",
            "vulnerability_ids",
            "max_auto_candidates",
            "auto_discover",
            "note",
            "strict",
            "include_persisted_revalidation",
        }
        unknown = sorted(set(options) - allowed_keys)
        if unknown:
            raise ValueError(f"unsupported update_report option(s): {unknown}")

        return self._audit_revision(result, run_dir, **options)

    def _audit_revision(
        self, result: EngineRunResult, run_dir: Path, **options: Any
    ) -> ReportRevisionResult:
        db_path = run_dir / NAME

        def render(
            store: TrafficStore | None, storage: str, wait_reason: TrafficReadWait | None = None
        ) -> ReportRevisionResult:
            return TrafficReporter(
                store,
                storage=storage,
                wait_reason=wait_reason,
                original_receipt_public_key=self._original_receipt_public_key,
            ).verify_and_bind(result, out_dir=run_dir, **options)

        try:
            if db_path.exists():
                # Prepare restored DELETE-mode archives before pinning the traffic snapshot.
                RunDB(db_path).initialize(result.run_id)
            store = TrafficStore(db_path, read_only=True)
        except FileNotFoundError:
            revision = render(None, "not_configured")
        except TrafficStoreBusy as exc:
            revision = render(None, "busy", exc.reason)
        except (sqlite3.Error, TrafficSchemaError, OSError):
            revision = render(None, "unreadable")
        else:
            try:
                with store:
                    revision = render(store, "available")
            except TrafficStoreBusy as exc:
                revision = render(None, "busy", exc.reason)
            except (sqlite3.Error, TrafficSchemaError):
                revision = render(None, "unreadable")
        return _with_traffic_db(revision, db_path)

    def revalidate_run(
        self,
        result: EngineRunResult,
        run_dir: Path,
        *,
        use_http_proxy: bool | None = None,
        proxy_config: ProxyConfig | None = None,
        **options: Any,
    ) -> ReportRevisionResult:
        """Perform fresh guarded revalidation, persist fresh evidence, and update report."""
        allowed_keys = {"required_headers", "note", "strict"}
        unknown = sorted(set(options) - allowed_keys)
        if unknown:
            raise ValueError(f"unsupported revalidate_run option(s): {unknown}")

        effective_proxy = (
            self._use_http_proxy
            if use_http_proxy is None
            else bool(use_http_proxy or proxy_config is not None)
        )
        effective_proxy_cfg = proxy_config if proxy_config is not None else self._proxy_config
        if (effective_proxy or effective_proxy_cfg is not None) and self._custom_tools is not None:
            raise ValueError(
                "use_http_proxy / proxy_config requires default tools (tools must be None)"
            )

        run_path = Path(run_dir)
        db_path = run_path / NAME
        scoped_policy = _scoped_policy(self._config.policy, result.objective.scope)
        required_headers = options.get("required_headers") or DEFAULT_REQUIRED_SECURITY_HEADERS
        note = str(options.get("note", "") or "Independent revalidation and report revision")
        strict = bool(options.get("strict", False))

        with TrafficStore(
            db_path,
            max_body_bytes=max(1, self._config.tools.max_response_bytes),
            open_on_append=True,
        ) as traffic_store:
            proxy_server: HttpForwardProxy | None = None
            try:
                if effective_proxy and self._custom_tools is None:
                    proxy_policy = _proxy_policy(scoped_policy)
                    proxy_server = HttpForwardProxy(
                        traffic_store,
                        policy=proxy_policy,
                        scope=result.objective.scope,
                        guard=DefaultPolicyGuard(proxy_policy),
                        config=effective_proxy_cfg,
                    ).start()
                reval_store = TransactionStore(durable_sink=traffic_store)
                reval_registry = ToolRegistry()
                reval_registry.register_all(
                    default_tools(
                        reval_store,
                        self._config.tools,
                        proxy=proxy_server if proxy_server is not None else None,
                        file_download_profile=self._config.file_download_profile,
                    )
                )
                reval_guard = DefaultPolicyGuard(scoped_policy)
                reval_executor = DefaultToolExecutor(
                    reval_registry, reval_guard, self._config.tools
                )
                revalidator = SafeHttpVulnerabilityRevalidator(
                    reval_executor,
                    transaction_store=reval_store,
                    traffic_store=traffic_store,
                    policy_guard=reval_guard,
                    catalog=reval_registry,
                    out_dir=run_path,
                    expected_run_id=result.run_id,
                    required_headers=required_headers,
                )
                reval_report = revalidator.revalidate_run(result, out_dir=run_path)
            finally:
                if proxy_server is not None:
                    proxy_server.close()

        revalidated_result = _merge_revalidation_snapshots(reval_report.result, reval_report)
        return self._audit_revision(
            revalidated_result, run_path, revalidation=reval_report, note=note, strict=strict
        )

    def _build_engine(
        self,
        spec: ObjectiveSpec,
        run_dir: Path,
        *,
        planner_model: ModelClient | None,
        run_model: ModelClient | None = None,
        revalidator: VulnerabilityRevalidator | None,
        exporter: RunExporter | None,
        use_http_proxy: bool | None = None,
        proxy_config: ProxyConfig | None = None,
        permission_reviewer: Callable[[tuple[Approval, ...]], bool] | None = None,
        permission_approval_mode: str = "interactive",
        register_cleanup: Callable[[Path, Callable[[], None]], None] | None = None,
        pop_cleanup: Callable[[Path], None] | None = None,
        snapshot: CapabilitySnapshot | None = None,
    ) -> ExplorationEngine:
        snapshot = snapshot or worker_profiles.load_snapshot()
        effective_model = run_model if run_model is not None else self._model
        planning_model = planner_model if planner_model is not None else effective_model
        capture = ExchangeCapture.for_models(
            self._config.capture_model_exchanges, run_dir, planning_model, effective_model
        )
        planning_model = ExchangeCapture.bind(planning_model, capture)
        worker_model = ExchangeCapture.bind(effective_model, capture)
        effective_proxy = (
            self._use_http_proxy
            if use_http_proxy is None
            else bool(use_http_proxy or proxy_config is not None)
        )
        effective_proxy_cfg = proxy_config if proxy_config is not None else self._proxy_config
        if (effective_proxy or effective_proxy_cfg is not None) and self._custom_tools is not None:
            raise ValueError(
                "use_http_proxy / proxy_config requires default tools (tools must be None)"
            )
        if spec.metadata.get("goal_kind") == "xss_execution" and self._custom_tools is not None:
            raise ValueError("xss_execution goal requires the built-in verifier tools")

        scoped_policy = _scoped_policy(self._config.policy, spec.scope)
        linked_xss_get_scope: _XssLinkedGetScope | None = None
        xss_browser = (
            _run_xss_browser_configuration(
                spec,
                scoped_policy,
                self._xss_browser_observer,
                linked_target_approved=lambda target: (
                    linked_xss_get_scope is not None
                    and linked_xss_get_scope.is_approved(target)
                ),
            )
            if self._custom_tools is None else None
        )
        if xss_browser is not None:
            linked_xss_get_scope = _XssLinkedGetScope(
                scoped_policy,
                xss_browser[0].repeat_safe_get_targets,
            )

        def permission_gate(
            requests: tuple[dict[str, Any], ...],
            guard: DefaultPolicyGuard,
            proxy_guard: DefaultPolicyGuard | None = None,
            commit_grant: Callable[[Callable[[], None]], bool] | None = None,
            review_details: Mapping[str, Any] | None = None,
        ) -> bool:
            if permission_reviewer is None:
                raise PermissionRequestDenied("reviewer_unavailable")
            proposals: list[Approval] = []
            for index, request in enumerate(requests):
                tool = run_registry.get(request["tool"])
                raw_url = request["url"]
                if tool is None or request["tool"] not in {
                    "http_request",
                    "http_send",
                    "browser_login",
                }:
                    raise PermissionRequestDenied("unsupported_tool", index)
                methods = (
                    {"POST", "PUT", "PATCH", "DELETE"}
                    if tool.mutating
                    else {"GET", "HEAD", "OPTIONS"}
                )
                if request["method"] not in methods:
                    raise PermissionRequestDenied("method_not_allowed", index)
                if tool.url_params != ("url",):
                    raise PermissionRequestDenied("unsupported_url_parameters", index)
                try:
                    parsed = urlsplit(raw_url)
                except ValueError:
                    raise PermissionRequestDenied("invalid_url", index) from None
                if (
                    parsed.scheme not in {"http", "https"}
                    or not parsed.hostname
                    or "*" in parsed.netloc
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.query
                    or parsed.fragment
                ):
                    raise PermissionRequestDenied("invalid_url", index)
                if scoped_policy.url_scope_error("url", raw_url) is not None:
                    raise PermissionRequestDenied("url_scope_rejected", index)
                proposals.append(
                    Approval(
                        approval_ref=f"RUN-{uuid4().hex[:12]}",
                        tool=request["tool"],
                        method=request["method"],
                        url=raw_url,
                        max_calls=request["max_calls"],
                    )
                )
            try:
                accepts_details = len(inspect.signature(permission_reviewer).parameters) >= 2
            except (TypeError, ValueError):
                accepts_details = False
            reviewer_result = (
                permission_reviewer(tuple(proposals), review_details)
                if review_details is not None and accepts_details
                else permission_reviewer(tuple(proposals))
            )
            if reviewer_result == "request_revision":
                raise PermissionRequestDenied("request_revision")
            if reviewer_result == "reviewer_timeout":
                raise PermissionRequestDenied("reviewer_timeout")
            if reviewer_result is not True:
                raise PermissionRequestDenied("reviewer_declined")

            def grant_all() -> None:
                for approval in proposals:
                    if approval.tool in {"http_send", "browser_login"}:
                        guard.grant_approval(approval)
                    else:
                        guard.grant_http_permission(approval)
                    if proxy_guard is not None and approval.tool == "http_send":
                        proxy_guard.grant_approval(replace(approval, tool="http_proxy"))
                    if linked_xss_get_scope is not None:
                        linked_xss_get_scope.grant_approved_get(approval)

            if commit_grant is not None:
                if not commit_grant(grant_all):
                    raise PermissionRequestDenied("gate_unavailable")
            else:
                grant_all()
            return True

        if self._custom_tools is not None:
            run_store = self._store
            run_registry = ToolRegistry(allow_run_archive=True)
            run_registry.register_all(self._custom_tools)
            run_registry.register_all(run_archive_tools(run_dir / NAME, run_dir.name))
            run_guard = DefaultPolicyGuard(
                scoped_policy, require_http_permissions=permission_reviewer is not None
            )
            run_executor = DefaultToolExecutor(run_registry, run_guard, self._config.tools)
            planner = Planner(
                planning_model,
                run_registry,
                snapshot=snapshot,
                loop_limits=self._config.loop,
            )
            worker = _LoopIntentWorker(
                snapshot=snapshot,
                model=worker_model,
                registry=run_registry,
                executor=run_executor,
                store=run_store,
                config=self._config,
                system_prompt=self._system_prompt,
                output_guard=self._output_guard,
                run_dir=run_dir,
                scope=spec.scope,
                candidate_policy=scoped_policy,
                document_hashes=spec.document_hashes,
                trusted_xss_verifiers=False,
                provider_keys=capture.keys if capture is not None else (),
            )
            return _ResourceScopedEngine(
                planner=planner,
                worker=worker,
                model_capture=capture,
                planner_executor=run_executor,
                permission_gate=lambda requests: permission_gate(requests, run_guard),
                permission_recovery_gate=lambda requests, commit, details: permission_gate(
                    requests, run_guard, commit_grant=commit, review_details=details
                ),
                document_reader=lambda identifier, digest: read_document(
                    run_dir, identifier, digest
                ),
                permission_approval_mode=permission_approval_mode,
                revalidator=revalidator,
                exporter=exporter,
                on_open_resources=lambda: lambda: run_store.cookie_sessions.discard(run_dir.name),
            )

        run_store = TransactionStore()
        run_auth_store = AuthContextStore()
        run_xss_observations = XssObservationStore()
        if self._worker_auth_header is not None:
            name, value, origin = self._worker_auth_header
            run_auth_store.register("experiment_auth", origin=origin, headers={name: value})
        active_proxy_url: HttpForwardProxy | None = None

        def proxy_url_source() -> HttpForwardProxy | None:
            return active_proxy_url

        run_registry = ToolRegistry(allow_run_archive=True)
        run_registry.register_all(
            default_tools(
                run_store,
                self._config.tools,
                auth_store=run_auth_store,
                proxy=proxy_url_source,
                browser_login_policy=scoped_policy,
                xss_observations=run_xss_observations,
                xss_live_browser=xss_browser is not None,
                xss_browser_policy=xss_browser[0] if xss_browser else None,
                xss_browser_observer=xss_browser[1] if xss_browser else None,
                xss_repeat_safe_target_check=(
                    linked_xss_get_scope.is_approved
                    if linked_xss_get_scope is not None else None
                ),
                file_download_profile=self._config.file_download_profile,
            )
        )
        run_registry.register_all(run_archive_tools(run_dir / NAME, run_dir.name))
        run_guard = DefaultPolicyGuard(
            scoped_policy, require_http_permissions=permission_reviewer is not None
        )
        run_executor = DefaultToolExecutor(run_registry, run_guard, self._config.tools)
        proxy_guard: DefaultPolicyGuard | None = None
        planner = Planner(
            planning_model,
            run_registry,
            snapshot=snapshot,
            loop_limits=self._config.loop,
        )
        worker = _LoopIntentWorker(
            snapshot=snapshot,
            model=worker_model,
            registry=run_registry,
            executor=run_executor,
            store=run_store,
            config=self._config,
            system_prompt=self._system_prompt,
            output_guard=self._output_guard,
            run_dir=run_dir,
            scope=spec.scope,
            candidate_policy=scoped_policy,
            on_xss_candidates=(
                linked_xss_get_scope.observe_candidates
                if linked_xss_get_scope is not None else None
            ),
            private_sqlmap_tool=(sqlmap_scan_tool(
                run_store, executable=self._private_sqlmap[0],
                artifact_root=run_dir / "sqlmap", max_request_cap=self._private_sqlmap[1],
                timeout_s=self._private_sqlmap[2], auth_store=run_auth_store,
            ) if self._private_sqlmap else None),
            document_hashes=spec.document_hashes,
            provider_keys=capture.keys if capture is not None else (),
            experiment_auth_name=(
                self._worker_auth_header[0] if self._worker_auth_header is not None else None
            ),
            trusted_xss_verifiers=True,
        )

        def open_resources() -> Callable[[], None]:
            nonlocal active_proxy_url, proxy_guard
            traffic_store = self.open_traffic_store(run_dir / NAME)
            proxy_server: HttpForwardProxy | None = None
            closed_flag = False
            close_lock = Lock()
            try:
                run_store.set_durable_sink(traffic_store)
                if effective_proxy:
                    proxy_policy = _proxy_policy(scoped_policy)
                    proxy_guard = DefaultPolicyGuard(proxy_policy)
                    proxy_server = HttpForwardProxy(
                        traffic_store,
                        policy=proxy_policy,
                        scope=spec.scope,
                        guard=proxy_guard,
                        config=effective_proxy_cfg,
                    ).start()
                    active_proxy_url = proxy_server
            except Exception:
                active_proxy_url = None
                run_store.set_durable_sink(None)
                if proxy_server is not None:
                    proxy_server.close()
                traffic_store.close()
                raise

            def close_resources() -> None:
                nonlocal active_proxy_url, closed_flag
                with close_lock:
                    if closed_flag:
                        return
                    closed_flag = True
                active_proxy_url = None
                run_store.set_durable_sink(None)
                run_store.cookie_sessions.discard(run_dir.name)
                run_auth_store.clear()
                try:
                    if proxy_server is not None:
                        proxy_server.close()
                finally:
                    traffic_store.close()

            if register_cleanup is not None:
                register_cleanup(run_dir, close_resources)

            def release_and_close() -> None:
                if pop_cleanup is not None:
                    pop_cleanup(run_dir)
                else:
                    close_resources()

            return release_and_close

        return _ResourceScopedEngine(
            planner=planner,
            worker=worker,
            model_capture=capture,
            planner_executor=run_executor,
            permission_gate=lambda requests: permission_gate(requests, run_guard, proxy_guard),
            permission_recovery_gate=lambda requests, commit, details: permission_gate(
                requests, run_guard, proxy_guard, commit, details
            ),
            document_reader=lambda identifier, digest: read_document(run_dir, identifier, digest),
            permission_approval_mode=permission_approval_mode,
            revalidator=revalidator,
            exporter=exporter,
            on_open_resources=open_resources,
            operator_auth_store=run_auth_store,
            operator_auth_origins=frozenset(
                canonical_http_origin(url) for url in spec.scope.target_urls
            ),
        )


def _proxy_policy(policy: PolicyConfig) -> PolicyConfig:
    """Mirror `http_send` approvals onto `http_proxy` for independent proxy enforcement."""
    proxy_approvals: list[Approval] = []
    for item in policy.approvals:
        proxy_approvals.append(item)
        if item.tool == "http_send":
            proxy_approvals.append(replace(item, tool="http_proxy"))
    return replace(policy, approvals=tuple(proxy_approvals))


class _ResourceScopedEngine(ExplorationEngine):
    """ExplorationEngine subclass that opens and closes run-local traffic/proxy resources."""

    def __init__(
        self,
        *,
        planner: Planner,
        worker: IntentWorker,
        planner_executor: ToolExecutor | None,
        revalidator: VulnerabilityRevalidator | None,
        exporter: RunExporter | None,
        default_planner_tools: tuple[str, ...] = (),
        permission_gate: Callable[[tuple[dict[str, Any], ...]], bool] | None,
        permission_recovery_gate: Callable[
            [tuple[dict[str, Any], ...], Callable[[Callable[[], None]], bool], Mapping[str, Any]],
            bool,
        ]
        | None = None,
        on_open_resources: Callable[[], Callable[[], None]],
        operator_auth_store: AuthContextStore | None = None,
        operator_auth_origins: frozenset[str] = frozenset(),
        document_reader: Callable[[str, str], str] | None = None,
        permission_approval_mode: str = "interactive",
        model_capture: ExchangeCapture | None = None,
    ) -> None:
        super().__init__(
            planner,
            worker,
            capability_digest=planner.snapshot.digest,
            planner_executor=planner_executor,
            revalidator=revalidator,
            exporter=exporter,
            permission_gate=permission_gate,
            permission_recovery_gate=permission_recovery_gate,
            document_reader=document_reader,
            permission_approval_mode=permission_approval_mode,
            model_capture=model_capture,
        )
        self._on_open_resources = on_open_resources
        self._default_planner_tools = default_planner_tools
        self._operator_auth_store = operator_auth_store
        self._operator_auth_origins = operator_auth_origins

    def register_operator_php_session(self, *, origin: str, value: str) -> str:
        """Install one origin-bound PHP session in this run's memory-only auth store."""
        parts = urlsplit(origin)
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise AuthContextError("Operator PHP session requires a bare origin")
        canonical_origin = canonical_http_origin(origin)
        if (
            self._operator_auth_store is None
            or canonical_origin not in self._operator_auth_origins
            or not isinstance(self._worker, _LoopIntentWorker)
        ):
            raise AuthContextError("Operator PHP session is unavailable for this run and origin")
        session_value = validate_php_session_value(value)
        self._operator_auth_store.register(
            OPERATOR_PHP_AUTH_CONTEXT_ID,
            origin=canonical_origin,
            headers={"Cookie": f"PHPSESSID={session_value}"},
        )
        self._worker.enable_operator_php_session(canonical_origin)
        return OPERATOR_PHP_AUTH_CONTEXT_ID

    def register_operator_browser_session(
        self, *, origin: str, cookies: tuple[CapturedCookie, ...]
    ) -> str:
        """Install target-scoped browser cookies in this run's memory-only store."""
        parts = urlsplit(origin)
        if parts.path not in {"", "/"} or parts.query or parts.fragment:
            raise AuthContextError("Operator browser session requires a bare origin")
        canonical_origin = canonical_http_origin(origin)
        if (
            self._operator_auth_store is None
            or canonical_origin not in self._operator_auth_origins
            or not isinstance(self._worker, _LoopIntentWorker)
        ):
            raise AuthContextError(
                "Operator browser session is unavailable for this run and origin"
            )
        validated = validate_captured_cookies(cookies, canonical_origin)
        self._operator_auth_store.register(
            OPERATOR_PHP_AUTH_CONTEXT_ID,
            origin=canonical_origin,
            browser_cookies=validated,
        )
        self._worker.enable_operator_browser_session(canonical_origin)
        return OPERATOR_PHP_AUTH_CONTEXT_ID

    def run(self, spec: ObjectiveSpec | str, **kwargs: Any) -> EngineRunResult:
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        if not objective_spec.constraints.planner_tools and self._default_planner_tools:
            objective_spec = replace(
                objective_spec,
                constraints=replace(objective_spec.constraints,
                                    planner_tools=self._default_planner_tools),
            )
        try:
            close_resources = self._on_open_resources()
            try:
                return super().run(objective_spec, **kwargs)
            finally:
                close_resources()
        finally:
            if self._operator_auth_store is not None:
                self._operator_auth_store.clear()


def _parse_scope_host(entry: str) -> tuple[str, int | None]:
    if (
        not entry
        or "*" in entry
        or "://" in entry
        or "@" in entry
        or any(ch in entry for ch in ("/", "?", "#", " ", "\t", "\n"))
    ):
        raise PlannerError(f"unsupported scope allowed_hosts entry: {entry!r}")
    parsed = urlsplit(f"//{entry}")
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise PlannerError(f"invalid scope host: {entry!r}")
    return parsed.hostname.lower(), parsed.port


def _host_covered_by(host: str, port: int | None, base_hosts: tuple[str, ...]) -> bool:
    for entry in base_hosts:
        allowed = urlsplit(f"//{entry}")
        if (
            allowed.hostname
            and allowed.hostname.lower() == host
            and (allowed.port is None or allowed.port == port)
        ):
            return True
    return False


def _format_host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _scope_check(scope: ScopeSpec) -> Callable[[str], tuple[bool, str]]:
    """실행 ObjectiveSpec 범위로 URL을 검사하는 코드 측 바인딩(Reporter와 같은 판정 함수)."""

    def check(url: str) -> tuple[bool, str]:
        return url_in_scope(url, scope)

    return check


def _scoped_policy(base: PolicyConfig, scope: ScopeSpec) -> PolicyConfig:
    """Narrow PolicyConfig using ScopeSpec; reject any attempt to widen or unsupported syntax."""
    allowed_hosts = base.allowed_hosts
    if scope.allowed_hosts:
        for requested in scope.allowed_hosts:
            host, port = _parse_scope_host(requested)
            if not _host_covered_by(host, port, base.allowed_hosts):
                raise PlannerError(f"scope host {requested!r} is outside configured allowed_hosts")
        allowed_hosts = scope.allowed_hosts

    if scope.target_urls:
        target_hosts: list[str] = []
        seen_target_hosts: set[str] = set()
        for raw_url in scope.target_urls:
            if "*" in raw_url:
                raise PlannerError(f"unsupported wildcard in scope target_url: {raw_url!r}")
            parsed = urlsplit(raw_url)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise PlannerError(f"invalid scope target_url: {raw_url!r}")
            port = (
                parsed.port
                if parsed.port is not None
                else (443 if parsed.scheme == "https" else 80)
            )
            host_lower = parsed.hostname.lower()
            if not _host_covered_by(host_lower, port, allowed_hosts):
                raise PlannerError(
                    f"scope target_url {raw_url!r} is outside configured allowed_hosts"
                )
            formatted = _format_host_port(host_lower, port)
            if formatted not in seen_target_hosts:
                seen_target_hosts.add(formatted)
                target_hosts.append(formatted)
        if not scope.allowed_hosts:
            allowed_hosts = tuple(target_hosts)

    allowed_paths = base.allowed_paths
    if scope.allowed_paths:
        allowed_roots = [Path(root).resolve() for root in base.allowed_paths]
        for requested in scope.allowed_paths:
            if "*" in requested:
                raise PlannerError(f"unsupported wildcard in scope allowed_paths: {requested!r}")
            resolved = Path(requested).resolve()
            if not any(resolved.is_relative_to(root) for root in allowed_roots):
                raise PlannerError(f"scope path {requested!r} is outside configured allowed_paths")
        allowed_paths = scope.allowed_paths

    return replace(base, allowed_hosts=allowed_hosts, allowed_paths=allowed_paths)


def _canonical_linked_get_target(value: str) -> str | None:
    """Only plain, queryless paths may become additional browser GET targets."""
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        return None
    try:
        parts = urlsplit(value)
        path = parts.path or "/"
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or not path.startswith("/")
            or path.startswith("//")
            or any(char in path for char in "%\\;*?#")
            or any(ord(char) <= 32 or ord(char) == 127 for char in value)
            or any(segment in {".", ".."} for segment in path.split("/"))
            or urlunsplit(parts) != value
        ):
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return f"{parts.scheme}://{_format_host_port(parts.hostname.lower(), port)}{path}"


class _XssLinkedGetScope:
    """Run-local intersection of observed HTML links and approved repeat-safe GETs."""

    def __init__(self, policy: PolicyConfig, seed_targets: tuple[str, ...]) -> None:
        self._policy = policy
        self._seed_targets = frozenset(seed_targets)
        self._observed: set[str] = set()
        self._approved: set[str] = set()
        self._lock = Lock()

    def observe_candidates(
        self,
        candidates: tuple[XssInputCandidate, ...],
        transactions: Mapping[str, dict[str, Any]],
    ) -> None:
        """Recheck a surface-map lead against the actual complete HTML anchor."""
        for candidate in candidates[:50]:
            target = _canonical_linked_get_target(candidate.url)
            if (
                target is None
                or target in self._seed_targets
                or candidate.method != "GET"
                or candidate.location != "query"
                or candidate.requires_approval
                or "html_link" not in candidate.observed_in
                or "http_html" not in candidate.discovered_by
                or self._policy.url_scope_error("linked XSS target", target) is not None
            ):
                continue
            path = urlsplit(target).path
            surface_row = {
                "candidate_id": candidate.candidate_id,
                "method": candidate.method,
                "url": candidate.url,
                "location": candidate.location,
                "parameter": candidate.parameter,
                "requires_approval": False,
                "observed_in": ["html_link"],
                "evidence_call_ids": list(candidate.evidence_call_ids),
            }
            for call_id in candidate.evidence_call_ids[:10]:
                record = transactions.get(call_id)
                if not isinstance(record, dict) or not _xss_source_record_usable(record):
                    continue
                response = record.get("response") or {}
                headers = response.get("headers") or []
                if (
                    not isinstance(headers, list)
                    or not any(
                        isinstance(header, dict)
                        and str(header.get("name", "")).lower() == "content-type"
                        and str(header.get("value", "")).split(";", 1)[0].strip().lower()
                        == "text/html"
                        for header in headers
                    )
                ):
                    continue
                request_url = str((record.get("request") or {}).get("url", ""))
                html = ((response.get("body") or {}).get("text"))
                if not isinstance(html, str):
                    continue
                try:
                    links = select_linked_get_candidates(
                        seed_url=request_url,
                        seed_html=html,
                        surface_candidates=[surface_row],
                        allowed_paths=(path,),
                        limit=1,
                    )
                except ValueError:
                    continue
                if any(
                    link.get("parameter") == candidate.parameter
                    and link.get("surface_candidate_id") == candidate.candidate_id
                    for link in links
                ):
                    with self._lock:
                        self._observed.add(target)
                    break

    def grant_approved_get(self, approval: Approval) -> None:
        """A discovered link gains no replay authority until its exact GET is approved."""
        target = _canonical_linked_get_target(approval.url)
        if (
            approval.tool != "http_request"
            or approval.method != "GET"
            or approval.max_calls < 2
            or target is None
        ):
            return
        with self._lock:
            if target in self._observed:
                self._approved.add(target)

    def is_approved(self, target: str) -> bool:
        canonical = _canonical_linked_get_target(target)
        if canonical is None:
            return False
        with self._lock:
            return canonical in self._seed_targets or canonical in self._approved


def _run_xss_browser_configuration(
    spec: ObjectiveSpec,
    scoped_policy: PolicyConfig,
    observer: BrowserObserver | None,
    *,
    linked_target_approved: Callable[[str], bool] | None = None,
) -> tuple[PolicyConfig, BrowserObserver] | None:
    """Build a run-local, exact-target browser capability only after operator opt-in."""
    if spec.metadata.get("xss_browser") != "enabled":
        return None
    if spec.metadata.get("xss_repeat_safe_get") != "confirmed":
        raise PlannerError("xss_browser requires confirmed repeat-safe GET targets")
    auto_static_recovery = spec.metadata.get("xss_auto_static_recovery", "")
    if auto_static_recovery not in {"", "enabled"}:
        raise PlannerError("xss_auto_static_recovery must be enabled or omitted")
    raw_candidate_budget = spec.metadata.get("xss_browser_requests_per_candidate", "2000")
    if (
        type(raw_candidate_budget) is not str
        or re.fullmatch(r"[1-9][0-9]{0,3}", raw_candidate_budget) is None
        or not 128 <= int(raw_candidate_budget) <= 2000
    ):
        raise PlannerError(
            "xss_browser_requests_per_candidate must be an integer string in 128..2000"
        )
    candidate_budget_limit = int(raw_candidate_budget)
    if observer is None:
        raise PlannerError("xss_browser requires a network-confined observer")
    if not spec.scope.target_urls:
        raise PlannerError("xss_browser requires scoped target_urls")

    targets: list[str] = []
    target_paths: list[str] = []
    origins: set[tuple[str, str, int]] = set()
    for raw_url in spec.scope.target_urls:
        try:
            parts = urlsplit(raw_url)
            if (
                len(raw_url) > 2048
                or parts.scheme not in {"http", "https"}
                or not parts.hostname
                or parts.username is not None
                or parts.password is not None
                or "*" in raw_url
                or any(ord(char) <= 32 or ord(char) == 127 for char in raw_url)
            ):
                raise ValueError
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            raise PlannerError("xss_browser has an invalid target URL") from None
        host = parts.hostname.lower()
        origin = (parts.scheme, host, port)
        origins.add(origin)
        path = parts.path or "/"
        target = f"{parts.scheme}://{_format_host_port(host, port)}{path}"
        if scoped_policy.url_scope_error("url", target) is not None:
            raise PlannerError("xss_browser target is outside configured scope")
        if target not in targets:
            targets.append(target)
        if path not in target_paths:
            target_paths.append(path)
    if len(origins) != 1:
        raise PlannerError("xss_browser target URLs must share one exact origin")
    scheme, host, port = next(iter(origins))
    target_origin = f"{scheme}://{_format_host_port(host, port)}"

    def metadata_list(name: str, maximum: int) -> tuple[str, ...]:
        raw = spec.metadata.get(name, "")
        if not raw:
            return ()
        if len(raw) > 20_000:
            raise PlannerError(f"{name} is too large")
        try:
            values = json.loads(raw)
        except ValueError:
            raise PlannerError(f"{name} must be a JSON string list") from None
        if (
            type(values) is not list
            or len(values) > maximum
            or any(type(value) is not str for value in values)
        ):
            raise PlannerError(f"{name} must contain at most {maximum} strings")
        return tuple(values)

    static_paths: list[str] = []
    for path in metadata_list("xss_static_paths", 64):
        if (
            not 1 <= len(path) <= 256
            or not path.startswith("/")
            or "//" in path
            or any(char in path for char in "?#*%\\;")
            or any(ord(char) <= 32 or ord(char) == 127 for char in path)
            or any(segment in {".", ".."} for segment in path.split("/"))
            or urlsplit(path).path != path
            or Path(path).suffix.lower() not in STATIC_ASSET_SUFFIXES
            or scoped_policy.url_scope_error("url", target_origin + path) is not None
        ):
            raise PlannerError("xss_static_paths must contain exact in-scope static paths")
        if path not in static_paths and path not in target_paths:
            static_paths.append(path)

    versioned_font_paths: list[str] = []
    for value in metadata_list("xss_versioned_font_paths", 16):
        try:
            parts = urlsplit(value)
            path = parts.path
            valid = (
                1 <= len(value) <= 320
                and path.startswith("/")
                and "//" not in path
                and not parts.scheme
                and not parts.netloc
                and not parts.fragment
                and not any(char in path for char in "%*\\;")
                and not any(ord(char) <= 32 or ord(char) == 127 for char in value)
                and not any(segment in {".", ".."} for segment in path.split("/"))
                and Path(path).suffix.lower() in {".woff", ".woff2", ".ttf"}
                and re.fullmatch(r"v=[0-9]+(?:\.[0-9]+){0,3}", parts.query) is not None
                and scoped_policy.url_scope_error("url", target_origin + path) is None
            )
        except ValueError:
            valid = False
        if not valid:
            raise PlannerError("xss_versioned_font_paths must contain exact versioned font paths")
        if path not in static_paths and path not in target_paths:
            static_paths.append(path)
        if value not in versioned_font_paths:
            versioned_font_paths.append(value)
    if len(static_paths) > 64:
        raise PlannerError("xss_static_paths and versioned fonts exceed 64 paths")

    external_origins: list[str] = []
    for value in metadata_list("xss_external_static_origins", 4):
        try:
            origin = normalize_external_static_origin(value)
        except ValueError:
            raise PlannerError("xss_external_static_origins must be exact HTTPS origins") from None
        if origin != value or (
            scheme == "https" and port == 443 and origin == f"https://{host}"
        ):
            raise PlannerError("xss_external_static_origins must be distinct HTTPS origins")
        if origin not in external_origins:
            external_origins.append(origin)

    browser_policy = replace(
        scoped_policy,
        allowed_hosts=(_format_host_port(host, port),),
        allowed_url_paths=tuple((*target_paths, *static_paths)),
        repeat_safe_get_targets=tuple(targets),
    )
    recovered_paths = list(static_paths)
    recovered_fonts = list(versioned_font_paths)
    # Reflected/DOM browser pairs share only the exact external URLs learned
    # from their own benign baseline. Other candidates cannot borrow them.
    recovered_external_urls: dict[str, list[str]] = {}
    recovery_lock = Lock()
    # Bound each input-check worker and all browser sends in this run. Atomic
    # child/parent reservations prevent concurrent workers from overspending
    # the shared ceiling while preserving a separate quota for each worker.
    shared_browser_budget = NetworkRequestBudget(2500)
    candidate_budgets: dict[str, NetworkRequestBudget] = {}
    unallocated_budget = NetworkRequestBudget(0)

    def budget_for(request: BrowserObservationRequest) -> NetworkRequestBudget:
        group_id = request.budget_group_id or request.recovery_group_id or "ungrouped"
        with recovery_lock:
            if group_id not in candidate_budgets:
                if len(candidate_budgets) >= spec.constraints.max_total_intents:
                    return unallocated_budget
                candidate_budgets[group_id] = NetworkRequestBudget(
                    candidate_budget_limit, parent=shared_browser_budget
                )
            return candidate_budgets[group_id]

    def bounded_observer(request: BrowserObservationRequest) -> BrowserObservationResult:
        deadline = monotonic() + request.timeout_s
        last_result: BrowserObservationResult | None = None
        try:
            displayed = urlsplit(request.display_url)
            displayed_port = displayed.port or (
                443 if displayed.scheme == "https" else 80
            )
            displayed_target = (
                f"{displayed.scheme}://"
                f"{_format_host_port((displayed.hostname or '').lower(), displayed_port)}"
                f"{displayed.path or '/'}"
            )
        except ValueError:
            raise ValueError("invalid XSS browser target") from None
        dynamic_target = ""
        if displayed_target not in targets:
            if (
                _canonical_linked_get_target(displayed_target) != displayed_target
                or (displayed.scheme, displayed.hostname, displayed_port)
                != (scheme, host, port)
                or scoped_policy.url_scope_error("linked XSS target", displayed_target)
                is not None
                or linked_target_approved is None
                or not linked_target_approved(displayed_target)
            ):
                raise ValueError("XSS browser target lacks exact linked GET approval")
            dynamic_target = displayed_target
        dynamic_paths = (urlsplit(dynamic_target).path,) if dynamic_target else ()
        dynamic_targets = (dynamic_target,) if dynamic_target else ()
        # The run-local candidate quota is mandatory even when automatic
        # static recovery is off. An upstream budget cannot be silently
        # replaced, because that could widen an operator's traffic limit.
        if request.network_budget is not None:
            raise ValueError("browser request already has a network budget")
        browser_budget = budget_for(request)
        # A same-origin stylesheet can reveal an external CSS URL, which can
        # reveal its font URL only after the CSS is loaded. The fourth load
        # confirms the complete chain under the final scoped policy.
        for _ in range(4 if auto_static_recovery else 1):
            remaining = deadline - monotonic()
            if remaining < 5 and last_result is not None:
                return last_result
            with recovery_lock:
                active_policy = replace(
                    browser_policy,
                    allowed_url_paths=tuple((*target_paths, *dynamic_paths, *recovered_paths)),
                    repeat_safe_get_targets=tuple((*targets, *dynamic_targets)),
                )
                active_fonts = tuple(recovered_fonts)
                active_external_urls = tuple(
                    recovered_external_urls.get(request.recovery_group_id, ())
                ) if request.recovery_group_id else ()
            last_result = observer(replace(
                request,
                policy=active_policy,
                timeout_s=min(request.timeout_s, max(5.0, remaining)),
                network_budget=browser_budget,
                external_static_origins=tuple(external_origins),
                external_static_urls=active_external_urls,
                exact_display_or_queryless_get=True,
                repeat_safe_read_paths=(),
                repeat_safe_query_paths=(),
                versioned_font_paths=active_fonts,
                record_blocked_requests=True,
            ))
            if not auto_static_recovery or last_result.blocked_requests == 0:
                return last_result
            added = False
            with recovery_lock:
                for path in last_result.recovery_static_paths:
                    if (
                        path not in recovered_paths
                        and path not in target_paths
                        and len(recovered_paths) < 64
                        and 1 <= len(path) <= 256
                        and path.startswith("/")
                        and "//" not in path
                        and not any(char in path for char in "?#*%\\;")
                        and not any(ord(char) <= 32 or ord(char) == 127 for char in path)
                        and not any(segment in {".", ".."} for segment in path.split("/"))
                        and Path(path).suffix.lower() in STATIC_ASSET_SUFFIXES
                        and scoped_policy.url_scope_error("url", target_origin + path) is None
                    ):
                        recovered_paths.append(path)
                        added = True
                for value in last_result.recovery_versioned_font_paths:
                    parts = urlsplit(value)
                    if (
                        value not in recovered_fonts
                        and len(recovered_fonts) < 16
                        and parts.path in recovered_paths
                        and Path(parts.path).suffix.lower() in {".woff", ".woff2", ".ttf"}
                        and re.fullmatch(r"v=[0-9]+(?:\.[0-9]+){0,3}", parts.query)
                        and not parts.scheme and not parts.netloc and not parts.fragment
                    ):
                        recovered_fonts.append(value)
                        added = True
                if request.baseline_control and request.recovery_group_id:
                    group_urls = recovered_external_urls.setdefault(
                        request.recovery_group_id, []
                    )
                    known_origins = set(external_origins)
                    known_origins.update(
                        f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
                        for url in group_urls
                    )
                    for url in last_result.recovery_external_static_urls:
                        if (
                            url in group_urls
                            or len(group_urls) >= 16
                            or _recoverable_external_static_url(
                                url, "GET", "stylesheet", request.probe_id
                            ) is None
                        ):
                            continue
                        parts = urlsplit(url)
                        origin = f"{parts.scheme}://{parts.netloc}"
                        if origin not in known_origins and len(known_origins) >= 4:
                            continue
                        group_urls.append(url)
                        known_origins.add(origin)
                        added = True
            with recovery_lock:
                policy_changed = (
                    active_policy.allowed_url_paths
                    != tuple((*target_paths, *dynamic_paths, *recovered_paths))
                    or active_fonts != tuple(recovered_fonts)
                    or active_external_urls != tuple(
                        recovered_external_urls.get(request.recovery_group_id, ())
                    )
                )
            if not added and not policy_changed:
                return last_result
        assert last_result is not None
        return last_result

    return browser_policy, bounded_observer


class _CancellableModelClient:
    def __init__(self, inner: ModelClient, cancel_check: Callable[[], bool] | None) -> None:
        self._inner = inner
        self._cancel_check = cancel_check

    def complete(
        self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]
    ) -> ModelResponse:
        if self._cancel_check is not None and self._cancel_check():
            raise ModelError("run cancelled")
        return self._inner.complete(messages, tools)


class _WorkerSecrets:
    """Credential values observed in one worker's raw HTTP transactions.

    Values are harvested from the in-memory `TransactionStore` only while the worker runs and
    are never persisted. They let worker-authored prose (findings, final text, event payloads)
    be masked before it leaves the worker boundary, while the raw records stay available to
    tools for evidence verification.
    """

    def __init__(
        self, store: TransactionStore, worker_run_id: str, provider_keys: Sequence[str] = ()
    ) -> None:
        self._store = store
        self._worker_run_id = worker_run_id
        self._seen = -1
        self._secrets: tuple[str, ...] = ()
        self._provider_keys = tuple(provider_keys)

    def __call__(self) -> tuple[str, ...]:
        ids = self._store.ids(self._worker_run_id)
        if len(ids) != self._seen:
            records = (self._store.get(self._worker_run_id, tx_id) for tx_id in ids)
            self._secrets = harvest_record_secrets(r for r in records if r is not None)
            self._seen = len(ids)
        return self._provider_keys + self._secrets


def _mask_worker_result(result: RunResult, secrets: Sequence[str]) -> RunResult:
    """Mask observed credential values in model-authored text of a worker `RunResult`."""
    if not secrets:
        return result

    def text(value: str) -> str:
        return mask_known_secrets(value, secrets)

    def texts(values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(text(value) for value in values)

    findings = tuple(
        replace(
            finding,
            title=text(finding.title),
            target=text(finding.target),
            rationale=text(finding.rationale),
            confirmed_impact=text(finding.confirmed_impact),
            potential_impact=text(finding.potential_impact),
            remediation=text(finding.remediation),
            evidence=tuple(
                replace(ref, note=text(ref.note), quote=text(ref.quote)) for ref in finding.evidence
            ),
            missing_evidence=texts(finding.missing_evidence),
            limitations=texts(finding.limitations),
            next_checks=texts(finding.next_checks),
        )
        for finding in result.findings
    )
    return replace(
        result,
        final_text=text(result.final_text),
        findings=findings,
        error=text(result.error),
    )


def _xss_blocked_browser_preview(content: str) -> str | None:
    """Keep only bounded, non-secret static retry hints in a public worker preview."""
    try:
        blocked = json.loads(content)
    except (TypeError, ValueError):
        return None
    if not isinstance(blocked, dict) or blocked.get("reason_code") != (
        "XSS_BROWSER_BLOCKED_REQUESTS"
    ):
        return None
    paths = blocked.get("blocked_request_paths", [])
    origins = blocked.get("blocked_other_origins", [])
    if not isinstance(paths, list) or not isinstance(origins, list):
        return None
    safe_paths = [
        path for path in paths[:12]
        if isinstance(path, str)
        and len(path) <= 160
        and (path == "[other-origin]" or (
            path.startswith("/")
            and "//" not in path
            and "?" not in path
            and "#" not in path
            and Path(path).suffix.lower() in STATIC_ASSET_SUFFIXES
        ))
    ]
    safe_origins: list[str] = []
    for origin in origins[:4]:
        if not isinstance(origin, str):
            continue
        try:
            if normalize_external_static_origin(origin) == origin:
                safe_origins.append(origin)
        except ValueError:
            continue
    return json.dumps({
        "reason_code": "XSS_BROWSER_BLOCKED_REQUESTS",
        "blocked_request_paths": safe_paths,
        "blocked_other_origins": safe_origins,
    }, ensure_ascii=False)


class _ForwardingEventSink:
    def __init__(
        self,
        jsonl_sink: JsonlEventLog,
        worker_run_id: str,
        callback: Callable[[dict[str, Any]], None] | None,
        known_secrets: Callable[[], Sequence[str]] | None = None,
    ) -> None:
        self._jsonl = jsonl_sink
        self._worker_run_id = worker_run_id
        self._callback = callback
        self._known_secrets = known_secrets
        self.records: list[dict[str, Any]] = []
        # The audit preview is intentionally short. Keep only successful, bounded
        # surface-map documents in memory until this worker is summarized.
        self.xss_surface_maps: list[tuple[str, dict[str, Any]]] = []

    def emit(self, event: EventType, **data: Any) -> None:
        raw_data = to_jsonable(data)
        if self._known_secrets is not None:
            raw_data = mask_known_secrets(raw_data, self._known_secrets())
        if event is EventType.TOOL_RESULT and isinstance(raw_data, dict):
            content = raw_data.get("content")
            if (
                raw_data.get("name") == "xss_surface_map"
                and raw_data.get("status") == ToolStatus.OK.value
                and raw_data.get("truncated") is False
                and raw_data.get("synthetic") is not True
                and isinstance(content, str)
                and len(content) <= 200_000
            ):
                try:
                    document = json.loads(content)
                except (ValueError, RecursionError):
                    pass
                else:
                    if isinstance(document, dict):
                        self.xss_surface_maps.append((str(raw_data.get("call_id", "")), document))
        if isinstance(raw_data, dict):
            self._jsonl.emit(event, **raw_data)
        else:
            self._jsonl.emit(event, **data)
        if event is EventType.MODEL_RESPONSE and isinstance(raw_data, dict):
            raw_data = {
                "step": raw_data.get("step"),
                "finish_reason": raw_data.get("finish_reason"),
                "tool_call_count": len(raw_data.get("tool_calls") or ()),
                "model": raw_data.get("model", ""),
                "latency_s": raw_data.get("latency_s", 0.0),
            }
        elif event is EventType.TOOL_RESULT and isinstance(raw_data, dict):
            content = str(raw_data.get("content", ""))
            safe_browser_preview = (
                _xss_blocked_browser_preview(content)
                if raw_data.get("name") == "xss_browser_probe"
                and raw_data.get("status") == ToolStatus.ERROR.value
                else None
            )
            raw_data = {
                "step": raw_data.get("step"),
                "call_id": raw_data.get("call_id"),
                "name": raw_data.get("name"),
                "status": raw_data.get("status"),
                "synthetic": raw_data.get("synthetic", False),
                "duration_ms": raw_data.get("duration_ms"),
                "truncated": raw_data.get("truncated"),
                "preview": (
                    safe_browser_preview
                    if safe_browser_preview is not None
                    else redact_event_data(content, max_str_chars=240)
                ),
            }
        else:
            raw_data = redact_event_data(raw_data, max_str_chars=240)
        payload = {
            "run_id": self._worker_run_id,
            "event": event.value,
            "data": raw_data,
        }
        self.records.append(payload)
        if self._callback is not None:
            self._callback(payload)


@dataclass(frozen=True, slots=True)
class WorkerProfile:
    """Resolved inputs for an intent's worker loop."""

    model: ModelClient
    allowed_tool_names: tuple[str, ...]
    loop_limits: LoopLimits
    skill_ids: tuple[str, ...] = ()

    @classmethod
    def general(
        cls, *, model: ModelClient, intent: IntentTask, limits: LoopLimits
    ) -> WorkerProfile:
        """Bind the general worker to the model and already-validated intent budget."""
        return cls(
            model=model,
            allowed_tool_names=intent.tools,
            loop_limits=replace(
                limits, max_steps=intent.max_steps, max_tool_calls=intent.max_tool_calls
            ),
        )


class _PinnedComparisonExecutor:
    """Bind both comparison operands to verified run-local bytes at execution time."""

    def __init__(self, delegate: ToolExecutor, texts: tuple[str, str]) -> None:
        self._delegate = delegate
        self._texts = texts

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        if call.name == "text_compare_documents":
            call = replace(
                call,
                arguments={"before": self._texts[0], "after": self._texts[1]},
                raw_arguments="",
                parse_error=None,
            )
        return self._delegate.execute(call, context)


class _LoopIntentWorker:
    """Executes one IntentTask inside a fresh, tool-restricted, policy-guarded AgentLoop."""

    def __init__(
        self,
        *,
        model: ModelClient,
        registry: ToolCatalog,
        snapshot: CapabilitySnapshot,
        executor: DefaultToolExecutor,
        store: TransactionStore,
        config: HarnessConfig,
        system_prompt: str,
        output_guard: PatternOutputGuard,
        run_dir: Path,
        scope: ScopeSpec | None = None,
        candidate_policy: PolicyConfig | None = None,
        on_xss_candidates: Callable[
            [tuple[XssInputCandidate, ...], Mapping[str, dict[str, Any]]], None
        ] | None = None,
        private_sqlmap_tool: ToolSpec | None = None,
        document_hashes: Mapping[str, str] | None = None,
        experiment_auth_name: str | None = None,
        trusted_xss_verifiers: bool = False,
        provider_keys: Sequence[str] = (),
    ) -> None:
        self._snapshot = snapshot
        self._scope = scope
        self._candidate_policy = candidate_policy
        self._on_xss_candidates = on_xss_candidates
        self._private_sqlmap_tool = private_sqlmap_tool
        self._model = model
        self._registry = registry
        self._executor = executor
        self._store = store
        self._config = config
        self._system_prompt = system_prompt
        self._output_guard = output_guard
        self._run_dir = run_dir
        self._document_hashes = dict(document_hashes or {})
        self._experiment_auth_name = experiment_auth_name
        self._trusted_xss_verifiers = trusted_xss_verifiers
        self._provider_keys = provider_keys

    def enable_operator_php_session(self, origin: str) -> None:
        """Tell workers the non-secret context ID without exposing the session value."""
        self._system_prompt += (
            "\n\nAn operator supplied a PHP session for the exact origin "
            f"{json.dumps(origin)}. Use auth_context_id "
            f"{OPERATOR_PHP_AUTH_CONTEXT_ID!r} on same-origin HTTP and XSS tool requests. "
            "Never place the Cookie header or its value in tool arguments or reports. "
            "Do not use this auth context for other origins."
        )

    def enable_operator_browser_session(self, origin: str) -> None:
        """Tell workers that captured target cookies are available by context ID."""
        self._system_prompt += (
            "\n\nAn operator supplied a browser session for the exact origin "
            f"{json.dumps(origin)}. Use auth_context_id "
            f"{OPERATOR_PHP_AUTH_CONTEXT_ID!r} on same-origin HTTP and XSS tool requests. "
            "Never place Cookie headers or values in tool arguments or reports. "
            "Do not use this auth context for other origins."
        )

    def execute_intent(
        self,
        intent: IntentTask,
        *,
        run_id: str,
        round_index: int,
        event_callback: Callable[[dict[str, Any]], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> WorkerExecutionArtifact:
        worker_run_id = uuid4().hex
        worker_dir = self._run_dir / "workers" / intent.id
        worker_dir.mkdir(parents=True, exist_ok=True, mode=0o700 if intent.inputs else 0o777)
        if intent.inputs:
            worker_dir.chmod(0o700)
        log_path = worker_dir / f"{worker_run_id}.events.jsonl"

        definition = self._snapshot.profiles[intent.profile_id]
        profile = WorkerProfile.general(model=self._model, intent=intent, limits=self._config.loop)
        catalog, executor = _task_tooling(
            self._snapshot,
            definition,
            profile.allowed_tool_names,
            intent.max_tool_calls,
            self._registry,
            self._executor,
            self._private_sqlmap_tool,
        )
        pinned_texts: tuple[str, ...] = ()
        if intent.inputs:
            from base_harness.documents import read_document

            pinned_texts = tuple(
                read_document(self._run_dir, identifier, self._document_hashes[identifier])
                for identifier in intent.inputs
            )
            if intent.profile_id == "document_comparison":
                if len(pinned_texts) != 2 or any(len(text) > 8192 for text in pinned_texts):
                    raise ValueError("input_unavailable")
                executor = _PinnedComparisonExecutor(executor, pinned_texts)
        prompt_parts = [
            self._system_prompt,
            load_prompt("worker/intent_header.md", intent_id=intent.id, intent=intent.intent),
        ]
        if intent.target:
            prompt_parts.append(load_prompt("worker/intent_target.md", target=intent.target))
        if self._experiment_auth_name is not None:
            prompt_parts.append(
                "This experiment has an operator-provided authentication header named "
                f"{self._experiment_auth_name}. For authenticated HTTP tool calls, set "
                "auth_context_id to experiment_auth. The credential is held by the HTTP "
                "tool; do not supply its value or combine this context with session_id. "
                "Omit auth_context_id for anonymous requests."
            )
        if intent.candidate_id:
            prompt_parts.append(
                f"Selected XSS input candidate: {intent.candidate_id}. "
                "Collect new HTTP evidence in this worker; previous-worker call IDs only "
                "identify where the candidate was discovered. Do not infer PASS or FAIL "
                "from a candidate URL, response text, or another parameter's test."
            )
        prompt_parts.append(intent.instructions)
        if pinned_texts:
            prompt_parts.append(
                "Pinned document inputs in declared order:\n"
                + "\n".join(
                    f"[{identifier}]\n{text}"
                    for identifier, text in zip(intent.inputs, pinned_texts, strict=True)
                )
            )
        prompt_parts.extend(_profile_instructions(definition))
        system_prompt = "\n\n".join(prompt_parts)

        masked_transactions: dict[str, dict[str, Any]] = {}
        try:
            with (
                self._store.worker_binding(
                    worker_run_id,
                    run_id,
                    intent.id,
                    _scope_check(self._scope) if self._scope is not None else None,
                ),
                JsonlEventLog(log_path, worker_run_id) as raw_sink,
            ):
                known_secrets = _WorkerSecrets(self._store, worker_run_id, self._provider_keys)
                sink = _ForwardingEventSink(
                    raw_sink,
                    worker_run_id,
                    None if intent.inputs else event_callback,
                    known_secrets,
                )
                loop = AgentLoop(
                    _CancellableModelClient(profile.model, cancel_check),
                    catalog,
                    executor,
                    sink,
                    profile.loop_limits,
                    system_prompt=system_prompt,
                    output_guard=self._output_guard,
                    trusted_xss_verifiers=self._trusted_xss_verifiers,
                )
                result = _mask_worker_result(
                    loop.run(
                        intent.task, run_id=worker_run_id, capability_digest=self._snapshot.digest
                    ),
                    known_secrets(),
                )
            masked_transactions = self._store.records(worker_run_id)
        finally:
            self._store.discard(worker_run_id)

        if intent.inputs:
            # The model may quote either document or a comparison excerpt. Keep the
            # detailed worker log private; publish only a fixed completion marker.
            result = replace(
                result,
                final_text=(
                    "Private document work completed."
                    if result.stop_reason is StopReason.COMPLETED else ""
                ),
                findings=(),
                verified_xss_executions=(),
                error="document_worker_failed" if result.error else "",
            )
            sink.records.clear()
        result = replace(result, log_path=str(log_path))
        summary = _summarize_worker(
            intent=intent,
            worker_run_id=worker_run_id,
            round_index=round_index,
            result=result,
            records=sink.records,
            masked_transactions=masked_transactions,
            surface_maps=sink.xss_surface_maps,
            candidate_policy=self._candidate_policy,
        )
        if self._on_xss_candidates is not None and summary.discovered_input_candidates:
            self._on_xss_candidates(summary.discovered_input_candidates, masked_transactions)
        return WorkerExecutionArtifact(
            intent_id=intent.id,
            worker_run_id=worker_run_id,
            result=result,
            log_path=str(log_path),
            transactions_path="",
            reports={},
            summary=summary,
            masked_transactions=masked_transactions,
        )


_XSS_INPUT_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,79}\Z")
_XSS_INPUT_ID = re.compile(r"input_[a-f0-9]{16}\Z")


def _xss_candidate_origin(value: str) -> tuple[str, str, int] | None:
    """Return a strict HTTP origin; tool text is data, not a URL authorization."""
    if not isinstance(value, str) or len(value) > 2048 or value != value.strip():
        return None
    try:
        parts = urlsplit(value)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
            or urlunsplit(parts) != value
            or any(ord(char) < 33 for char in value)
        ):
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return parts.scheme, parts.hostname.lower(), port


def _xss_source_origin(value: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(value)
        clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    except ValueError:
        return None
    return _xss_candidate_origin(clean)


def _xss_source_record_usable(record: dict[str, Any]) -> bool:
    response = record.get("response") or {}
    body = response.get("body") or {}
    execution = record.get("execution") or {}
    status = response.get("status")
    return (
        type(status) is int
        and 200 <= status < 300
        and body.get("state") == "captured"
        and body.get("truncated") is False
        and not execution.get("error")
        and execution.get("timeout") is not True
    )


def _xss_observed_link_url(
    row: dict[str, Any], evidence_ids: list[str],
    transactions: Mapping[str, dict[str, Any]], policy: PolicyConfig,
) -> str:
    """Recover an original detail URL only when it matches a saved HTML anchor."""
    if (
        row.get("method") != "GET"
        or row.get("location") != "query"
        or "html_link" not in row.get("observed_in", [])
    ):
        return ""
    path = urlsplit(row["url"]).path
    for call_id in evidence_ids:
        record = transactions[call_id]
        response = record.get("response") or {}
        headers = response.get("headers") or []
        if not any(
            isinstance(header, dict)
            and str(header.get("name", "")).lower() == "content-type"
            and str(header.get("value", "")).split(";", 1)[0].strip().lower() == "text/html"
            for header in headers
        ):
            continue
        html = (response.get("body") or {}).get("text")
        source_url = (record.get("request") or {}).get("url")
        if not isinstance(html, str) or not isinstance(source_url, str):
            continue
        try:
            links = select_linked_get_candidates(
                seed_url=source_url,
                seed_html=html,
                surface_candidates=[row],
                allowed_paths=(path,),
                limit=1,
            )
        except (ValueError, TypeError):
            continue
        for link in links:
            candidate_url = link.get("url")
            if (
                link.get("surface_candidate_id") == row["candidate_id"]
                and link.get("parameter") == row["parameter"]
                and isinstance(candidate_url, str)
                and mask_text(candidate_url) == candidate_url
                and policy.url_scope_error("observed link", candidate_url) is None
            ):
                return candidate_url
    return ""


def _extract_xss_input_candidates(
    surface_maps: Sequence[tuple[str, dict[str, Any]]],
    masked_transactions: dict[str, dict[str, Any]],
    policy: PolicyConfig | None,
) -> tuple[XssInputCandidate, ...]:
    """Promote only compact, same-worker, in-scope input leads from a Tool result.

    `xss_surface_map` describes possible inputs. Its JSON is untrusted evidence,
    so every source call and URL is checked against captured HTTP and Policy Guard
    scope. Prior-worker call IDs are provenance only, never reusable HTTP evidence.
    """
    if policy is None:
        return ()
    found: dict[str, XssInputCandidate] = {}
    for map_call_id, document in surface_maps[:10]:
        input_ids = document.get("input_call_ids")
        rows = document.get("candidates")
        if (
            document.get("source_kind") != "same_run_saved_http"
            or not isinstance(input_ids, list)
            or not 1 <= len(input_ids) <= 10
            or any(
                not isinstance(item, str) or item not in masked_transactions for item in input_ids
            )
            or len(set(input_ids)) != len(input_ids)
            or not isinstance(rows, list)
            or len(rows) > 50
            or not map_call_id
        ):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            candidate_id = row.get("candidate_id")
            method = row.get("method")
            url = row.get("url")
            location = row.get("location")
            parameter = row.get("parameter")
            evidence_ids = row.get("evidence_call_ids")
            requires_approval = row.get("requires_approval")
            priority = row.get("priority_score")
            if (
                not isinstance(candidate_id, str)
                or _XSS_INPUT_ID.fullmatch(candidate_id) is None
                or not isinstance(method, str)
                or method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
                or not isinstance(url, str)
                or _xss_candidate_origin(url) is None
                or mask_text(url) != url
                or policy.url_scope_error("candidate", url) is not None
                or not isinstance(location, str)
                or location not in {"query", "form_body", "json_body"}
                or not isinstance(parameter, str)
                or _XSS_INPUT_PARAMETER.fullmatch(parameter) is None
                or is_sensitive_name(parameter)
                or mask_text(parameter) != parameter
                or type(requires_approval) is not bool
                or requires_approval != (method not in {"GET", "HEAD", "OPTIONS"})
                or type(priority) is not int
                or not -100 <= priority <= 1000
                or not isinstance(evidence_ids, list)
                or not evidence_ids
                or len(evidence_ids) > 10
                or any(not isinstance(item, str) or item not in input_ids for item in evidence_ids)
                or len(set(evidence_ids)) != len(evidence_ids)
            ):
                continue
            expected_id = (
                "input_"
                + hashlib.sha256(
                    "\x00".join((method, url, location, parameter)).encode("utf-8")
                ).hexdigest()[:16]
            )
            if candidate_id != expected_id:
                continue
            origin = _xss_candidate_origin(url)
            if any(
                not _xss_source_record_usable(masked_transactions[call_id])
                or _xss_source_origin(
                    str((masked_transactions[call_id].get("request") or {}).get("url", ""))
                )
                != origin
                for call_id in evidence_ids
            ):
                continue
            observed = row.get("observed_in", [])
            discovered = row.get("discovered_by", [])
            if (
                not isinstance(observed, list)
                or len(observed) > 10
                or any(
                    not isinstance(item, str)
                    or item
                    not in {"request", "html_form", "html_link", "inline_script", "script_response"}
                    for item in observed
                )
                or not isinstance(discovered, list)
                or len(discovered) > 10
                or any(
                    not isinstance(item, str) or item not in {"http_html", "static_js"}
                    for item in discovered
                )
            ):
                continue
            candidate = XssInputCandidate(
                candidate_id=candidate_id,
                method=method,
                url=url,
                location=location,
                parameter=parameter,
                requires_approval=requires_approval,
                evidence_call_ids=tuple(evidence_ids),
                source_call_id=map_call_id,
                priority_score=priority,
                observed_url=_xss_observed_link_url(
                    row, evidence_ids, masked_transactions, policy
                ),
                observed_in=tuple(observed),
                discovered_by=tuple(discovered),
                probe_permission_status=(
                    "exact_write_approval_required"
                    if requires_approval
                    else "repeat_safety_unassessed"
                ),
            )
            previous = found.get(candidate_id)
            if previous is None and len(found) < 50:
                found[candidate_id] = candidate
            elif previous is not None and candidate.observed_url and not previous.observed_url:
                # A later saved HTML page can reveal the concrete record link
                # for the same path and parameter. Keep its own provenance.
                found[candidate_id] = candidate
    return tuple(found.values())


def _summarize_worker(
    *,
    intent: IntentTask,
    worker_run_id: str,
    round_index: int,
    result: RunResult,
    records: list[dict[str, Any]],
    masked_transactions: dict[str, dict[str, Any]],
    surface_maps: Sequence[tuple[str, dict[str, Any]]] = (),
    candidate_policy: PolicyConfig | None = None,
) -> IntentExecutionSummary:
    call_targets: dict[str, str] = {}
    finding_calls: set[str] = set()
    for rec in records:
        if rec["event"] == EventType.TOOL_CALL.value:
            data = rec["data"]
            args = data.get("arguments") or {}
            target = ""
            if isinstance(args, dict):
                for key in ("url", "path", "target"):
                    val = args.get(key)
                    if isinstance(val, str) and val.strip():
                        target = val.strip()
                        break
            call_targets[str(data.get("call_id", ""))] = target
        elif rec["event"] == EventType.FINDING.value:
            finding_calls.add(str(rec["data"].get("call_id", "")))

    activities: list[ToolActivitySummary] = []
    evidence_ids: list[str] = []
    discovered_assets: list[str] = []
    seen_assets: set[str] = set()

    def add_asset(value: str) -> None:
        if value and value not in seen_assets:
            seen_assets.add(value)
            discovered_assets.append(value)

    for rec in records:
        if rec["event"] != EventType.TOOL_RESULT.value:
            continue
        data = rec["data"]
        call_id = str(data.get("call_id", ""))
        status = ToolStatus(str(data.get("status", ToolStatus.ERROR.value)))
        target = call_targets.get(call_id, "")
        raw_content = str(data.get("preview", data.get("content", "")))
        preview_limit = 300
        if str(data.get("name", "")) == "xss_browser_probe" and status is ToolStatus.ERROR:
            safe_browser_preview = _xss_blocked_browser_preview(raw_content)
            if safe_browser_preview is not None:
                raw_content = safe_browser_preview
                preview_limit = 1200
        activities.append(
            ToolActivitySummary(
                call_id=call_id,
                tool_name=str(data.get("name", "")),
                status=status,
                target=target,
                preview=str(redact_event_data(raw_content, max_str_chars=preview_limit)),
            )
        )
        if status is ToolStatus.OK and call_id not in finding_calls and not data.get("synthetic"):
            evidence_ids.append(call_id)
            if target:
                add_asset(target)

    for tx in masked_transactions.values():
        req_url = (tx.get("request") or {}).get("url")
        if isinstance(req_url, str) and req_url.strip():
            add_asset(req_url.strip())

    for finding in result.findings:
        if finding.target.strip():
            add_asset(finding.target.strip())

    candidates = _extract_xss_input_candidates(surface_maps, masked_transactions, candidate_policy)
    candidates = tuple(
        replace(
            item,
            source_intent_id=intent.id,
            source_worker_run_id=worker_run_id,
        )
        for item in candidates
    )
    discovery_followups = extract_xss_discovery_followups(
        surface_maps, masked_transactions, candidate_policy
    )

    # A budget stop describes why the worker stopped, not whether the work it
    # completed before stopping produced evidence.  The engine performs the
    # authoritative, cross-round novelty check when it records this summary.
    progressed = (
        bool(result.findings)
        or bool(masked_transactions)
        or bool(discovered_assets)
        or any(act.status is ToolStatus.OK for act in activities)
        or bool(result.final_text.strip())
    )
    return IntentExecutionSummary(
        intent_id=intent.id,
        worker_run_id=worker_run_id,
        round_index=round_index,
        intent=intent.intent,
        target=intent.target,
        stop_reason=result.stop_reason,
        final_text=result.final_text,
        steps=result.steps,
        tool_calls=result.tool_calls,
        tool_activities=tuple(activities),
        findings=result.findings,
        evidence_ids=tuple(evidence_ids),
        transaction_ids=tuple(masked_transactions.keys()),
        discovered_assets=tuple(discovered_assets),
        discovered_input_candidates=candidates,
        discovery_followups=discovery_followups,
        error=result.error,
        progressed=progressed,
    )


def _merge_revalidation_snapshots(result: EngineRunResult, reval_report: Any) -> EngineRunResult:
    """Append any fresh revalidation snapshots onto `result` without altering originals."""
    merged = list(result.evidence_snapshots)
    seen = {snap.snapshot_id for snap in merged}
    added = False
    for outcome in getattr(reval_report, "outcomes", ()):
        fresh = getattr(outcome, "fresh_snapshot", None)
        if fresh is not None and fresh.run_id == result.run_id and fresh.snapshot_id not in seen:
            merged.append(fresh)
            seen.add(fresh.snapshot_id)
            added = True
    return replace(result, evidence_snapshots=tuple(merged)) if added else result


def _write_engine_reports(
    result: EngineRunResult, run_dir: Path, *, events_path: str = "",
    provider_keys: Sequence[str] = (),
) -> dict[str, str]:
    run_dir.mkdir(parents=True, exist_ok=True)
    enriched = replace(
        result,
        events_path=events_path or result.events_path,
    )
    archive = RunDB(run_dir / NAME)
    archive.initialize(result.run_id)
    report_json = render_report_json(enriched)
    report_md = sanitize_output_markdown(render_report_markdown(enriched), enriched)
    archive.publish(
        result.run_id,
        0,
        {
            "run_id": result.run_id,
            "revision": 0,
            "created_at": result.ended_at,
            "note": "Initial engine report",
            "json_path": "",
            "markdown_path": "",
            "vulnerabilities_count": len(result.vulnerabilities),
            "evidence_snapshots_count": len(result.evidence_snapshots),
        },
        mask_known_secrets(report_json, provider_keys).encode(),
        mask_known_secrets(report_md, provider_keys).encode(),
        previous=None,
    )
    reports = {"run_db": str(archive.path)}
    if archive.has_traffic():
        reports["traffic_db"] = str(archive.path)
    return reports
