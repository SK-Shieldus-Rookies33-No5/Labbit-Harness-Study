"""조립 루트: 설정으로 각 모듈의 구현을 묶는 유일한 곳.

구현을 바꾸거나 도구를 추가할 때 고치는 파일은 여기 하나다. 다른 모듈은 서로를
import하지 않는다(README "의존 규칙").
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from base_harness.audit import JsonlEventLog
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig
from base_harness.engine import CancellationToken, ExplorationEngine, RunManager
from base_harness.errors import ModelError
from base_harness.loop import DEFAULT_SYSTEM_PROMPT, AgentLoop
from base_harness.model import OpenAICompatClient
from base_harness.planner import (
    Plan,
    Planner,
    PlannerError,
    PlannerLimits,
    RestrictedCatalog,
    RestrictedExecutor,
)
from base_harness.policy import DefaultPolicyGuard
from base_harness.protocols import (
    ModelClient,
    RunExporter,
    ToolCatalog,
    ToolExecutor,
    VulnerabilityRevalidator,
)
from base_harness.report import write_reports
from base_harness.report.scan import write_scan_report
from base_harness.safety import PatternOutputGuard
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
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
    ToolSpec,
    ToolStatus,
    WorkerExecutionArtifact,
    redact_event_data,
    to_jsonable,
)


@dataclass(frozen=True, slots=True)
class RunOutput:
    """실행 결과와 산출물 경로."""

    result: RunResult
    log_path: Path
    transactions_path: Path  # HTTP 요청·응답 원본(JSONL, 자격 증명 마스킹)
    reports: dict[str, Path]  # {"json": ..., "markdown": ...}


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


class Harness:
    """설정 하나로 조립된 하네스. `run`을 여러 번 불러도 실행끼리 상태를 공유하지 않는다."""

    def __init__(
        self,
        config: HarnessConfig,
        *,
        model: ModelClient | None = None,
        tools: Sequence[ToolSpec] | None = None,
        store: TransactionStore | None = None,
        system_prompt: str = DEFAULT_SYSTEM_PROMPT,
    ) -> None:
        """`model`과 `tools`를 주면 기본 구현 대신 쓴다(테스트, 점검 항목별 도구 구성).

        직접 만든 도구가 HTTP 원본을 남기려면 같은 `store`를 도구와 여기에 함께 넘긴다.
        `system_prompt`는 점검 항목별 판정 기준을 담은 프롬프트로 바꿀 때 쓴다.
        """
        self._custom_tools = tuple(tools) if tools is not None else None
        self._config = config
        self._model = model if model is not None else OpenAICompatClient(config.model)
        self._store = store if store is not None else TransactionStore()
        self._registry = ToolRegistry()
        self._registry.register_all(
            tools if tools is not None else default_tools(self._store, config.tools)
        )
        self._executor = DefaultToolExecutor(
            self._registry, DefaultPolicyGuard(config.policy), config.tools
        )
        self._output_guard = PatternOutputGuard()
        self._system_prompt = system_prompt

    def run(self, task: str, *, out_dir: Path | None = None) -> RunOutput:
        """점검 1회를 실행하고 이벤트 로그, HTTP 원본, 보고서를 `out_dir`에 쓴다."""
        return self._run(
            task,
            out_dir=out_dir,
            catalog=self._registry,
            executor=self._executor,
            limits=self._config.loop,
            system_prompt=self._system_prompt,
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
    ) -> RunOutput:
        out_dir = out_dir if out_dir is not None else self._config.log_dir
        run_id = uuid4().hex
        log_path = out_dir / f"{run_id}.events.jsonl"
        transactions_path = out_dir / f"{run_id}.transactions.jsonl"
        try:
            with JsonlEventLog(log_path, run_id) as sink:
                loop = AgentLoop(
                    self._model,
                    catalog,
                    executor,
                    sink,
                    limits,
                    system_prompt=system_prompt,
                    output_guard=self._output_guard,
                )
                result = loop.run(task, run_id=run_id)
            self._store.export(run_id, transactions_path)
        finally:
            self._store.discard(run_id)
        result = replace(result, log_path=str(log_path))
        return RunOutput(
            result=result,
            log_path=log_path,
            transactions_path=transactions_path,
            reports=write_reports(result, out_dir),
        )

    def plan(
        self,
        objective: str,
        *,
        planner_model: ModelClient | None = None,
        limits: PlannerLimits | None = None,
    ) -> Plan:
        """Generate a validated plan from the injected tool registry, without executing tools."""
        return Planner(
            planner_model if planner_model is not None else self._model,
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
        plan = Planner(
            self._model,
            self._registry,
            limits=limits,
            loop_limits=self._config.loop,
        ).validate(plan)
        outputs: dict[str, RunOutput] = {}
        directory = (out_dir if out_dir is not None else self._config.log_dir) / uuid4().hex
        for task in plan.tasks:
            catalog = RestrictedCatalog(self._registry, task.tools)
            output = self._run(
                task.task,
                out_dir=directory,
                catalog=catalog,
                executor=RestrictedExecutor(self._executor, catalog),
                limits=replace(
                    self._config.loop, max_steps=task.max_steps, max_tool_calls=task.max_tool_calls
                ),
                system_prompt=(
                    self._system_prompt
                    + "\n\nAssigned specialist task: "
                    + task.id
                    + "\n"
                    + task.instructions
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
        plan = self.plan(objective, planner_model=planner_model, limits=limits)
        return self.run_plan(plan, limits=limits, out_dir=out_dir)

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
            output = self.run(task, out_dir=directory)
            entries.append((request, output.result, output.transactions_path))
        return write_scan_report(scan_id, entries, directory)

    def decide(
        self,
        spec: ObjectiveSpec | str,
        state: ExplorationState | None = None,
        *,
        planner_model: ModelClient | None = None,
    ) -> PlannerDecision:
        """Plan one iterative round against current exploration state and validated scope."""
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        scoped_policy = _scoped_policy(self._config.policy, objective_spec.scope)
        scoped_executor = DefaultToolExecutor(
            self._registry, DefaultPolicyGuard(scoped_policy), self._config.tools
        )
        return Planner(
            planner_model if planner_model is not None else self._model,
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
    ) -> EngineRunResult:
        """Run iterative Planner -> Intent Workers -> State Feedback -> Planner exploration."""
        objective_spec = ObjectiveSpec(spec) if isinstance(spec, str) else spec
        _scoped_policy(self._config.policy, objective_spec.scope)
        run_id = uuid4().hex
        base_dir = out_dir if out_dir is not None else self._config.log_dir
        run_dir = base_dir / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        events_path = run_dir / "engine.events.jsonl"

        def on_event(event: EngineEvent) -> None:
            with events_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(to_jsonable(event), ensure_ascii=False) + "\n")

        engine = self._build_engine(
            objective_spec,
            run_dir,
            planner_model=planner_model,
            revalidator=revalidator,
            exporter=exporter,
        )
        result = engine.run(
            objective_spec,
            run_id=run_id,
            cancel_token=cancel_token,
            on_event=on_event,
        )
        reports = _write_engine_reports(result, run_dir, events_path=str(events_path))
        return replace(result, events_path=str(events_path), reports=reports)

    def create_manager(
        self,
        *,
        planner_model: ModelClient | None = None,
        out_dir: Path | None = None,
        max_concurrent_runs: int = 4,
        revalidator: VulnerabilityRevalidator | None = None,
        exporter: RunExporter | None = None,
    ) -> RunManager:
        """Create a framework-independent RunManager for concurrent UI/service lifecycle control."""
        base_dir = out_dir if out_dir is not None else self._config.log_dir

        def factory(spec: ObjectiveSpec, run_dir: Path) -> ExplorationEngine:
            return self._build_engine(
                spec,
                run_dir,
                planner_model=planner_model,
                revalidator=revalidator,
                exporter=exporter,
            )

        def on_complete(result: EngineRunResult, run_dir: Path) -> tuple[dict[str, str], str]:
            events_path = str(run_dir / "engine.events.jsonl")
            reports = _write_engine_reports(result, run_dir, events_path=events_path)
            return reports, events_path

        return RunManager(
            factory,
            out_dir=base_dir,
            max_concurrent_runs=max_concurrent_runs,
            exporter=exporter,
            on_run_complete=on_complete,
        )

    def _build_engine(
        self,
        spec: ObjectiveSpec,
        run_dir: Path,
        *,
        planner_model: ModelClient | None,
        revalidator: VulnerabilityRevalidator | None,
        exporter: RunExporter | None,
    ) -> ExplorationEngine:
        scoped_policy = _scoped_policy(self._config.policy, spec.scope)
        if self._custom_tools is None:
            run_store = TransactionStore()
            run_registry = ToolRegistry()
            run_registry.register_all(default_tools(run_store, self._config.tools))
        else:
            run_store = self._store
            run_registry = self._registry

        run_executor = DefaultToolExecutor(
            run_registry, DefaultPolicyGuard(scoped_policy), self._config.tools
        )
        planner = Planner(
            planner_model if planner_model is not None else self._model,
            run_registry,
            loop_limits=self._config.loop,
        )
        worker = _LoopIntentWorker(
            model=self._model,
            registry=run_registry,
            executor=run_executor,
            store=run_store,
            config=self._config,
            system_prompt=self._system_prompt,
            output_guard=self._output_guard,
            run_dir=run_dir,
        )
        return ExplorationEngine(
            planner,
            worker,
            planner_executor=run_executor,
            revalidator=revalidator,
            exporter=exporter,
        )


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
            port = parsed.port if parsed.port is not None else (
                443 if parsed.scheme == "https" else 80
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


class _ForwardingEventSink:
    def __init__(
        self,
        jsonl_sink: JsonlEventLog,
        worker_run_id: str,
        callback: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        self._jsonl = jsonl_sink
        self._worker_run_id = worker_run_id
        self._callback = callback
        self.records: list[dict[str, Any]] = []

    def emit(self, event: EventType, **data: Any) -> None:
        self._jsonl.emit(event, **data)
        raw_data = to_jsonable(data)
        if event is EventType.MODEL_RESPONSE and isinstance(raw_data, dict):
            raw_data = {
                "step": raw_data.get("step"),
                "finish_reason": raw_data.get("finish_reason"),
                "tool_call_count": len(raw_data.get("tool_calls") or ()),
                "model": raw_data.get("model", ""),
                "latency_s": raw_data.get("latency_s", 0.0),
            }
        elif event is EventType.TOOL_RESULT and isinstance(raw_data, dict):
            raw_data = {
                "step": raw_data.get("step"),
                "call_id": raw_data.get("call_id"),
                "name": raw_data.get("name"),
                "status": raw_data.get("status"),
                "duration_ms": raw_data.get("duration_ms"),
                "truncated": raw_data.get("truncated"),
                "preview": redact_event_data(str(raw_data.get("content", "")), max_str_chars=240),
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


class _LoopIntentWorker:
    """Executes one IntentTask inside a fresh, tool-restricted, policy-guarded AgentLoop."""

    def __init__(
        self,
        *,
        model: ModelClient,
        registry: ToolCatalog,
        executor: ToolExecutor,
        store: TransactionStore,
        config: HarnessConfig,
        system_prompt: str,
        output_guard: PatternOutputGuard,
        run_dir: Path,
    ) -> None:
        self._model = model
        self._registry = registry
        self._executor = executor
        self._store = store
        self._config = config
        self._system_prompt = system_prompt
        self._output_guard = output_guard
        self._run_dir = run_dir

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
        worker_dir.mkdir(parents=True, exist_ok=True)
        log_path = worker_dir / f"{worker_run_id}.events.jsonl"
        transactions_path = worker_dir / f"{worker_run_id}.transactions.jsonl"

        catalog = RestrictedCatalog(self._registry, intent.tools)
        executor = RestrictedExecutor(self._executor, catalog)
        limits = replace(
            self._config.loop,
            max_steps=intent.max_steps,
            max_tool_calls=intent.max_tool_calls,
        )
        prompt_parts = [
            self._system_prompt,
            f"Assigned exploration intent ({intent.id}): {intent.intent}",
        ]
        if intent.target:
            prompt_parts.append(f"Assigned target: {intent.target}")
        prompt_parts.append(intent.instructions)
        system_prompt = "\n\n".join(prompt_parts)

        masked_transactions: dict[str, dict[str, Any]] = {}
        try:
            with JsonlEventLog(log_path, worker_run_id) as raw_sink:
                sink = _ForwardingEventSink(raw_sink, worker_run_id, event_callback)
                loop = AgentLoop(
                    _CancellableModelClient(self._model, cancel_check),
                    catalog,
                    executor,
                    sink,
                    limits,
                    system_prompt=system_prompt,
                    output_guard=self._output_guard,
                )
                result = loop.run(intent.task, run_id=worker_run_id)
            masked_transactions = self._store.records(worker_run_id)
            self._store.export(worker_run_id, transactions_path)
        finally:
            self._store.discard(worker_run_id)

        result = replace(result, log_path=str(log_path))
        reports = write_reports(result, worker_dir)
        summary = _summarize_worker(
            intent=intent,
            worker_run_id=worker_run_id,
            round_index=round_index,
            result=result,
            records=sink.records,
            masked_transactions=masked_transactions,
        )
        return WorkerExecutionArtifact(
            intent_id=intent.id,
            worker_run_id=worker_run_id,
            result=result,
            log_path=str(log_path),
            transactions_path=str(transactions_path),
            reports={k: str(v) for k, v in reports.items()},
            summary=summary,
            masked_transactions=masked_transactions,
        )


def _summarize_worker(
    *,
    intent: IntentTask,
    worker_run_id: str,
    round_index: int,
    result: RunResult,
    records: list[dict[str, Any]],
    masked_transactions: dict[str, dict[str, Any]],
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
        activities.append(
            ToolActivitySummary(
                call_id=call_id,
                tool_name=str(data.get("name", "")),
                status=status,
                target=target,
                preview=str(redact_event_data(raw_content, max_str_chars=300)),
            )
        )
        if status is ToolStatus.OK and call_id not in finding_calls:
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

    progressed = result.stop_reason is StopReason.COMPLETED and (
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
        error=result.error,
        progressed=progressed,
    )


def _write_engine_reports(
    result: EngineRunResult, run_dir: Path, *, events_path: str = ""
) -> dict[str, str]:
    run_dir.mkdir(parents=True, exist_ok=True)
    json_path = run_dir / "run.report.json"
    md_path = run_dir / "run.report.md"
    reports = {"json": str(json_path), "markdown": str(md_path)}
    enriched = replace(
        result,
        events_path=events_path or result.events_path,
        reports=reports,
    )
    json_path.write_text(
        json.dumps(to_jsonable(enriched), indent=2, ensure_ascii=False), encoding="utf-8"
    )
    lines = [
        "# Iterative Exploration Report",
        "",
        f"- **Run ID:** `{result.run_id}`",
        f"- **Status:** `{result.status.value}`",
        f"- **Stop Reason:** `{result.stop_reason.value}`",
        f"- **Objective:** {result.objective.objective}",
        f"- **Rounds:** {result.state.round_index}",
        f"- **Intents Executed:** {result.state.intents_executed}",
        f"- **Total Steps Used (Planner + Workers):** {result.state.steps_used} "
        f"(planner={result.state.planner_steps_used})",
        f"- **Total Tool Calls Used (Planner + Workers):** {result.state.tool_calls_used} "
        f"(planner={result.state.planner_tool_calls_used})",
        f"- **Vulnerabilities Recorded:** {len(result.vulnerabilities)}",
        f"- **Evidence Snapshots:** {len(result.evidence_snapshots)}",
    ]
    if result.error:
        lines.append(f"- **Error:** {result.error}")
    if result.skipped_intent_ids:
        lines.append(f"- **Skipped Intents:** {', '.join(result.skipped_intent_ids)}")
    lines.extend(["", "## Vulnerabilities", ""])
    if not result.vulnerabilities:
        lines.append("No vulnerabilities recorded.")
    else:
        for vuln in result.vulnerabilities:
            lines.append(
                f"- `{vuln.vulnerability_id}` [{vuln.finding.verdict.value}] "
                f"**{vuln.finding.check}** on `{vuln.finding.target}` "
                f"(status={vuln.status.value}, revalidation={vuln.revalidation_status.value}, "
                f"snapshots={len(vuln.snapshot_ids)})"
            )
    lines.extend(["", "## Intent Summaries", ""])
    for summary in result.state.summaries:
        lines.append(
            f"- Round {summary.round_index} `{summary.intent_id}` ({summary.stop_reason.value}): "
            f"{summary.final_text[:200]}"
        )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return reports
