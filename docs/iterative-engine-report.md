# Iterative Exploration Engine & RunManager Implementation Report

## 1. Files Modified and Added

### Core & Contracts
- [src/base_harness/types.py](../src/base_harness/types.py): Added `to_jsonable`, `freeze_mapping` (deep-copied read-only mappings preserving `asdict`/`deepcopy`/`json`), `redact_event_data`, `ScopeSpec`, `RunConstraints`, `ObjectiveSpec`, `IntentTask`, `PlannerAction`, `PlannerDecision`, `ToolActivitySummary`, `IntentExecutionSummary`, `DiscoveredAsset`, `ExplorationNode`, `ExplorationEdge`, `ActivityRecord`, `ExplorationState` (including `planner_steps_used` / `planner_tool_calls_used`), `EvidenceSnapshot`, `VulnerabilityStatus`, `RevalidationStatus`, `VulnerabilityRecord`, `RevalidationResult`, `ExportFormat`, `ExportArtifact`, `RunLifecycleStatus`, `EngineStopReason`, `EngineEventType`, `EngineEvent`, `EventPage`, `RunSnapshot`, `WorkerExecutionArtifact`, `EngineRunResult`.
- [src/base_harness/protocols.py](../src/base_harness/protocols.py): Added `IntentPlanner`, `IntentWorker`, `VulnerabilityRevalidator`, and `RunExporter` protocols, and documented thread-safety requirements for `ModelClient`, `ToolCatalog`, `PolicyGuard`, and `ToolExecutor`. Removed unimplemented `TrafficInterceptor` placeholder.
- [src/base_harness/errors.py](../src/base_harness/errors.py): Added `PlanningError` (shared base for `PlannerError`) and `EngineError`.

### Thread-Safe Stores, Clients & Audit Reuse
- [src/base_harness/audit/events.py](../src/base_harness/audit/events.py): Re-exported `to_jsonable` from `base_harness.types` to eliminate duplicate serialization code.
- [src/base_harness/tools/transactions.py](../src/base_harness/tools/transactions.py): Added `threading.Lock` synchronization across `TransactionStore` methods and `records(run_id)` returning masked transaction copies.
- [src/base_harness/policy/approvals.py](../src/base_harness/policy/approvals.py): Added `threading.Lock` synchronization in `ApprovalLedger.check`.
- [src/base_harness/model/openai_compat.py](../src/base_harness/model/openai_compat.py): Added `threading.Lock` protecting `_tool_call_ids` normalization across concurrent workers.
- [src/base_harness/model/scripted.py](../src/base_harness/model/scripted.py): Added `threading.Lock` protecting `calls` recording and scripted response iteration under concurrency.

### Iterative Planner & Engine / Manager
- [src/base_harness/planner/iterative.py](../src/base_harness/planner/iterative.py): Added strict iterative decision schema, budget calculation, prompt builder, policy-guarded planner tool loop (`RestrictedCatalog` + `RestrictedExecutor`), and decision validation helpers.
- [src/base_harness/planner/planning.py](../src/base_harness/planner/planning.py): Subclassed `PlannerError` from `PlanningError`, reused `parse_strict_json`, and added `Planner.decide`, `Planner.parse_decision`, and `Planner.validate_decision` (including post-planner remaining budget checks) while preserving `plan`/`parse`/`validate`.
- [src/base_harness/engine/runtime.py](../src/base_harness/engine/runtime.py): Implemented `CancellationToken`, `ExplorationEngine`, and `_RunAccumulator` with planner cost accounting, pre-schedule global budget reservation across concurrent workers, `redact_event_data` UI sanitization, stable semantic no-progress detection, exploration graph/assets/activity, vulnerability records, immutable evidence snapshots, and optional `VulnerabilityRevalidator` hook.
- [src/base_harness/engine/manager.py](../src/base_harness/engine/manager.py): Implemented framework-independent `RunManager` (`start_run`, `run`, `wait`, `get_snapshot`, `list_runs`, `cancel_run`, `get_events`, `get_state`, `get_result`, `get_artifacts`, `export_run`, `shutdown`) returning defensively copied snapshots/events/states/results/frozen artifacts, preserving terminal statuses, and cleanly cancelling queued futures.
- [src/base_harness/engine/__init__.py](../src/base_harness/engine/__init__.py): Public exports for `engine`.
- [src/base_harness/app.py](../src/base_harness/app.py): Added `Harness.decide`, `Harness.run_iterative`, `Harness.create_manager`, strict `_scoped_policy` (validating `allowed_hosts`, `target_urls`, and `allowed_paths`, rejecting wildcards/schemes/widening, and narrowing policy `allowed_hosts` from `target_urls` when `allowed_hosts` is omitted), `_LoopIntentWorker`, `_CancellableModelClient`, redacted `_ForwardingEventSink`, and `_write_engine_reports`, while preserving `run`, `plan`, `run_plan`, `run_planned`, and `run_scan`.

### Examples, Tests & Documentation
- [examples/run_iterative.py](../examples/run_iterative.py): Offline 3-round iterative + `RunManager` cursor-pagination demo (`--live` optional).
- [tests/test_architecture.py](../tests/test_architecture.py): Added `"engine"` to `MODULES` dependency boundary checks.
- [tests/test_engine.py](../tests/test_engine.py): Added 37 offline tests covering feedback, budgets (including planner call accounting and pre-schedule concurrent reservation), concurrency cap, cancellation/terminal preservation, malformed decisions, planner/worker tool & policy restrictions, strict `ScopeSpec` enforcement, credential redaction in UI events/previews, defensive immutability, client thread safety, evidence/run isolation, cursor events, serialization, and extension protocols.
- [docs/planner.md](./planner.md) & [README.md](../README.md): Added target vs actual Mermaid diagrams, contracts, defaults, extension boundaries, and limitations while preserving existing one-shot planner docs.

---

## 2. Public Contracts Summary

- **Objective / Scope / Constraints:** `ObjectiveSpec`, `ScopeSpec` (strictly narrows `PolicyConfig` host/path scope; `target_urls` narrow `allowed_hosts` when `allowed_hosts` is omitted; wildcards/schemes/widening raise `PlannerError`), `RunConstraints` (`max_rounds=4`, `max_intents_per_round=4`, `max_total_intents=8`, `max_total_steps=24`, `max_total_tool_calls=60`, `max_concurrency=2`, `max_no_progress_rounds=2`, `stop_on_worker_failure=False`, `planner_tools=()`, `max_planner_steps_per_round=2`, `max_planner_tool_calls_per_round=2`, `max_plan_chars=32000`).
- **Planner Decisions:** `IntentTask`, `PlannerAction` (`continue`, `complete`, `abort`), `PlannerDecision`.
- **Exploration & Evidence Separation:** `ExplorationState` (`nodes`, `edges`, `assets`, `activity`, `summaries`, `decisions`, `findings`, `planner_steps_used`, `planner_tool_calls_used`), `VulnerabilityRecord` (`status`, `revalidation_status`, `snapshot_ids`), `EvidenceSnapshot` (immutable masked transaction copy + `call_id`/`field`/`quote`).
- **Lifecycle & UI-Ready Events:** `RunLifecycleStatus` (`queued`, `running`, `cancel_requested`, `completed`, `cancelled`, `failed`), `EngineStopReason`, `EngineEvent` (frozen & redacted `data`), `EventPage`, `RunSnapshot`, `WorkerExecutionArtifact`, `EngineRunResult`.
- **Extension Protocols:** `IntentPlanner`, `IntentWorker`, `VulnerabilityRevalidator`, `RunExporter`.

---

## 3. Implemented vs Deferred Target Architecture & Residual Limitations

| Target Component | Status | Notes |
|---|---|---|
| Objective / Scope / Constraints -> Manager -> Engine -> Planner -> N Workers | **Implemented** | `ObjectiveSpec`, `RunManager`, `ExplorationEngine`, `Planner.decide`, `_LoopIntentWorker` |
| Common Guard / Intercept on Planner & Worker tool calls | **Implemented** | `RestrictedCatalog` + `RestrictedExecutor` + `DefaultToolExecutor` + `DefaultPolicyGuard` |
| Dynamic Tool Discovery | **Implemented** | `ToolCatalog` schemas injected at runtime; no hardcoded domain tool names |
| Exploration Graph / Assets / Activity -> Planner | **Implemented** | `ExplorationState` nodes, edges, discovered assets, activity records, redacted previews |
| Traffic Store -> Vulnerability Records -> Evidence Snapshots | **Implemented** | `TransactionStore` (per-run isolated, masked) -> `VulnerabilityRecord` -> `EvidenceSnapshot` |
| JSON & Markdown Reports | **Implemented** | Per-worker reports via `write_reports` + engine `run.report.json` & `run.report.md` |
| External Proxy Traffic Store / Intercept | **Deferred** | Per-run `TransactionStore` stores HTTP tool traffic; external MITM proxy daemon omitted |
| Separate Revalidation | **Extension Contract** | `VulnerabilityRevalidator` protocol wired into `ExplorationEngine`; concrete revalidator deferred |
| Server HTTP/WS API & CSV / Evidence ZIP Exports | **Extension Contract** | `RunManager` provides framework-independent API; `RunExporter` handles `CSV`/`EVIDENCE_ZIP` (`NotImplementedError` without exporter) |
| Skill / MCP / Shell Runners | **Deferred / Injectable** | Any tool can be injected via `ToolSpec` without changing planner/engine |

**Residual Limitations:**
1. **Daemon-thread tool timeouts vs terminal status:** `DefaultToolExecutor` executes each tool handler inside a daemon thread bounded by `ToolLimits.timeout_s`. An unresponsive blocking I/O or external socket call inside a timed-out handler can outlive its timeout in the background until OS/I/O returns. Consequently, terminal status (`COMPLETED`, `CANCELLED`, `FAILED`) confirms that engine/worker orchestration stopped and artifacts finalized—not that any timed-out background handler thread's external side effects were forcibly terminated.
2. **Cooperative cancellation:** `cancel_run()` marks non-terminal runs `CANCEL_REQUESTED` immediately; queued tasks never started transition directly to `CANCELLED`, while active runs settle to `CANCELLED` once owned orchestration finishes.
3. **No-progress protection:** Stops after `max_no_progress_rounds` consecutive rounds without new findings, new `DiscoveredAsset`s, new `OK` tool observation `(tool_name, target, preview)` tuples, or novel tool-free `(target, final_text)` conclusions.

---

## 4. Maintainability Review

1. **Minimal abstractions & module isolation:** `engine/` and `planner/` depend strictly on `SHARED = {"types", "protocols", "errors", "config"}` (enforced by `tests/test_architecture.py`), while `app.py` remains the sole composition root.
2. **No loop duplication:** Worker execution reuses `AgentLoop`, `JsonlEventLog`, `TransactionStore`, `PatternOutputGuard`, and `write_reports` directly via `_LoopIntentWorker`.
3. **Thread safety & defensive isolation:** `OpenAICompatClient`, `ScriptedClient`, `TransactionStore`, `ApprovalLedger`, `ExplorationEngine`, and `RunManager` synchronize shared state with locks; `RunManager` returns deep copies and freezes mapping views (`freeze_mapping`), and `redact_event_data` masks credentials/bounds payload size in UI events.
4. **Small tool-extension surface & lean contracts:** Unused placeholder protocols were omitted; adding a new `ToolSpec` automatically exposes it to `Planner.decide`, `RestrictedCatalog`, `RestrictedExecutor`, `DefaultToolExecutor`, and `DefaultPolicyGuard`.

---

## 5. Verification Commands & Results

- `uv run pytest`: **451 passed** (all existing 414 tests including `test_architecture.py` and `test_planner.py`, plus 37 tests in `tests/test_engine.py`).
- `uv run ruff check .`: **All checks passed!**
- `uv run python examples/run_planner.py --out-dir /tmp/harness-planner-smoke`: exited **0** (`scope: completed`, `evidence: completed`).
- `uv run python examples/run_iterative.py --out-dir /tmp/harness-iterative-smoke`: exited **0** (`status=completed`, `stop_reason=planner_completed`, `rounds=3`, `intents=2`, `vulns=1`, `snapshots=1`, `events=36`).
