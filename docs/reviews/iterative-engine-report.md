# Iterative Exploration Engine & RunManager Implementation Report

Sections 1–2 and 4–5 record baseline `d3ea043`. Section 3 is updated for the 2026-11-17 backend implementation; final review and validation (including the reporter-workflow feature review) are in [backend-implementation-review.md](backend-implementation-review.md).

## 1. Files Modified and Added

### Core & Contracts
- [src/base_harness/types.py](../../src/base_harness/types.py): Added `to_jsonable`, `freeze_mapping` (deep-copied read-only mappings preserving `asdict`/`deepcopy`/`json`), `redact_event_data`, `ScopeSpec`, `RunConstraints`, `ObjectiveSpec`, `IntentTask`, `PlannerAction`, `PlannerDecision`, `ToolActivitySummary`, `IntentExecutionSummary`, `DiscoveredAsset`, `ExplorationNode`, `ExplorationEdge`, `ActivityRecord`, `ExplorationState` (including `planner_steps_used` / `planner_tool_calls_used`), `EvidenceSnapshot`, `VulnerabilityStatus`, `RevalidationStatus`, `VulnerabilityRecord`, `RevalidationResult`, `ExportFormat`, `ExportArtifact`, `RunLifecycleStatus`, `EngineStopReason`, `EngineEventType`, `EngineEvent`, `EventPage`, `RunSnapshot`, `WorkerExecutionArtifact`, `EngineRunResult`.
- [src/base_harness/protocols.py](../../src/base_harness/protocols.py): Added `IntentPlanner`, `IntentWorker`, `VulnerabilityRevalidator`, and `RunExporter` protocols, and documented thread-safety requirements for `ModelClient`, `ToolCatalog`, `PolicyGuard`, and `ToolExecutor`. Removed unimplemented `TrafficInterceptor` placeholder.
- [src/base_harness/errors.py](../../src/base_harness/errors.py): Added `PlanningError` (shared base for `PlannerError`) and `EngineError`.

### Thread-Safe Stores, Clients & Audit Reuse
- [src/base_harness/audit/events.py](../../src/base_harness/audit/events.py): Re-exported `to_jsonable` from `base_harness.types` to eliminate duplicate serialization code.
- [src/base_harness/tools/transactions.py](../../src/base_harness/tools/transactions.py): Added `threading.Lock` synchronization across `TransactionStore` methods and `records(run_id)` returning masked transaction copies.
- [src/base_harness/policy/approvals.py](../../src/base_harness/policy/approvals.py): Added `threading.Lock` synchronization in `ApprovalLedger.check`.
- [src/base_harness/model/openai_compat.py](../../src/base_harness/model/openai_compat.py): Added `threading.Lock` protecting `_tool_call_ids` normalization across concurrent workers.
- [src/base_harness/model/scripted.py](../../src/base_harness/model/scripted.py): Added `threading.Lock` protecting `calls` recording and scripted response iteration under concurrency.

### Iterative Planner & Engine / Manager
- [src/base_harness/planner/iterative.py](../../src/base_harness/planner/iterative.py): Added strict iterative decision schema, budget calculation, prompt builder, policy-guarded planner tool loop (`RestrictedCatalog` + `RestrictedExecutor`), and decision validation helpers.
- [src/base_harness/planner/planning.py](../../src/base_harness/planner/planning.py): Subclassed `PlannerError` from `PlanningError`, reused `parse_strict_json`, and added `Planner.decide`, `Planner.parse_decision`, and `Planner.validate_decision` (including post-planner remaining budget checks) while preserving `plan`/`parse`/`validate`.
- [src/base_harness/engine/runtime.py](../../src/base_harness/engine/runtime.py): Implemented `CancellationToken`, `ExplorationEngine`, and `_RunAccumulator` with planner cost accounting, pre-schedule global budget reservation across concurrent workers, `redact_event_data` UI sanitization, stable semantic no-progress detection, exploration graph/assets/activity, vulnerability records, immutable evidence snapshots, and optional `VulnerabilityRevalidator` hook.
- [src/base_harness/engine/manager.py](../../src/base_harness/engine/manager.py): Implemented framework-independent `RunManager` (`start_run`, `run`, `wait`, `get_snapshot`, `list_runs`, `cancel_run`, `get_events`, `get_state`, `get_result`, `get_artifacts`, `export_run`, `shutdown`) returning defensively copied snapshots/events/states/results/frozen artifacts, preserving terminal statuses, and cleanly cancelling queued futures.
- [src/base_harness/engine/__init__.py](../../src/base_harness/engine/__init__.py): Public exports for `engine`.
- [src/base_harness/app.py](../../src/base_harness/app.py): Added `Harness.decide`, `Harness.run_iterative`, `Harness.create_manager`, strict `_scoped_policy` (validating `allowed_hosts`, `target_urls`, and `allowed_paths`, rejecting wildcards/schemes/widening, and narrowing policy `allowed_hosts` from `target_urls` when `allowed_hosts` is omitted), `_LoopIntentWorker`, `_CancellableModelClient`, redacted `_ForwardingEventSink`, and `_write_engine_reports`, while preserving `run`, `plan`, `run_plan`, `run_planned`, and `run_scan`.

### Examples, Tests & Documentation
- `examples/run_iterative.py`: Offline 3-round iterative + `RunManager` cursor-pagination demo (`--live` optional). **historical (script removed in examples cleanup; see examples/README.md)**; replaced by [examples/03_planner/planner_rounds.py](../../examples/03_planner/planner_rounds.py) (real provider, user-supplied target) and the offline maintainer acceptance `tests/support/backend_acceptance.py`.
- [tests/test_architecture.py](../../tests/test_architecture.py): Added `"engine"` to `MODULES` dependency boundary checks.
- [tests/test_engine.py](../../tests/test_engine.py): Added 37 offline tests covering feedback, budgets (including planner call accounting and pre-schedule concurrent reservation), concurrency cap, cancellation/terminal preservation, malformed decisions, planner/worker tool & policy restrictions, strict `ScopeSpec` enforcement, credential redaction in UI events/previews, defensive immutability, client thread safety, evidence/run isolation, cursor events, serialization, and extension protocols.
- [docs/runtime/planner.md](../runtime/planner.md) & [README.md](../../README.md): Added target vs actual Mermaid diagrams, contracts, defaults, extension boundaries, and limitations while preserving existing one-shot planner docs.

---

## 2. Public Contracts Summary

- **Objective / Scope / Constraints:** `ObjectiveSpec`, `ScopeSpec` (strictly narrows `PolicyConfig` host/path scope; `target_urls` narrow `allowed_hosts` when `allowed_hosts` is omitted; wildcards/schemes/widening raise `PlannerError`), `RunConstraints` (baseline d3ea043 values, historical; the current defaults, including 8/8 planner caps, are in [execution-limits.md](../runtime/execution-limits.md)) (`max_rounds=4`, `max_intents_per_round=4`, `max_total_intents=8`, `max_total_steps=24`, `max_total_tool_calls=60`, `max_concurrency=2`, `max_no_progress_rounds=2`, `stop_on_worker_failure=False`, `planner_tools=()`, `max_planner_steps_per_round=2`, `max_planner_tool_calls_per_round=2`, `max_plan_chars=32000`).
- **Planner Decisions:** `IntentTask`, `PlannerAction` (`continue`, `complete`, `abort`), `PlannerDecision`.
- **Exploration & Evidence Separation:** `ExplorationState` (`nodes`, `edges`, `assets`, `activity`, `summaries`, `decisions`, `findings`, `planner_steps_used`, `planner_tool_calls_used`), `VulnerabilityRecord` (`status`, `revalidation_status`, `snapshot_ids`), `EvidenceSnapshot` (immutable masked transaction copy + `call_id`/`field`/`quote`).
- **Lifecycle & UI-Ready Events:** `RunLifecycleStatus` (`queued`, `running`, `cancel_requested`, `completed`, `cancelled`, `failed`), `EngineStopReason`, `EngineEvent` (frozen & redacted `data`), `EventPage`, `RunSnapshot`, `WorkerExecutionArtifact`, `EngineRunResult`.
- **Extension Protocols:** `IntentPlanner`, `IntentWorker`, `VulnerabilityRevalidator`, `RunExporter`.

---

## 3. Implemented vs Deferred Target Architecture & Residual Limitations

### 목표 구조도

아래는 목표 구조이며, 모든 노드가 구현 완료된 것은 아니다. 실제 구현 범위는 다음 점검표를 따른다.

```mermaid
flowchart TD
    U[사용자 목표·범위·제약] --> S[Server / Manager]
    S --> E[Engine 실행·동시성·종료 관리]
    E --> P[Planner 계획과 후속 작업 결정]
    P --> I[Intent 탐색 작업]
    I --> W[Worker N개]
    P -->|도구 호출| G[Guard / Intercept 훅]
    W -->|도구 호출| G
    G --> T[도메인 도구·Skill·MCP·셸·HTTP]
    T --> R[실행 결과]
    R --> D[(탐색 그래프·자산·활동)]
    D --> P
    T --> H[(프록시 경유 HTTP 트래픽)]
    T -->|report_finding| V[취약점 기록]
    V -->|기록 시 트래픽 참조| C[(증거 스냅샷)]
    H --> RP[Reporter: 트래픽 검색·증거 바인딩·상세 보고서 갱신]
    V --> RP
    RP --> C
    V --> Q[별도 재검증 실행]
    Q --> V
    V --> X[서버 내보내기 + report 포매터]
    C --> X
    X --> F[Markdown·CSV·증거 ZIP]
```

### 구체적인 구현 범위 점검표

기준 구현 `d3ea043` 이후 백엔드 통합 상태 (2026-11-17). 아래의 구현 표시는 명시된 지원 범위에 한정된다. UI는 이번 범위에 포함하지 않았다.

| 구조도 구성요소 | 상태 | 현재 구현 범위 및 검증 |
|---|---|---|
| 사용자 목표·범위·제약 | 구현 | `ObjectiveSpec`, `ScopeSpec`, `RunConstraints`; 범위 축소·예산·안전한 run ID 검증 |
| Server / Manager | 구현 | 로컬 HTTP 시작·목록·상태·취소·결과·산출물 API, 커서 이벤트와 SSE; 단일 사용자 loopback 기본값, UI 없음 |
| Engine | 구현 | 반복 실행, 동시성, 전체 예산, 협력적 취소·무진행 종료; 예산 초과 결정은 fit 규칙으로 보정(PLAN-001), 생명주기와 `objective_outcome` 분리·종료 코드·1회 최종 종합(PLAN-003); 오프라인 회귀 검증 |
| Planner | 구현 | `Planner.decide` 결과 피드백(남은 예산은 planner 최대 비용을 뺀 값); 선택적 도구 없는 `finalize` 1회; 오프라인 및 실제 provider 3라운드 완료; live JSON 모드 및 보안 재검증 범위는 아래 참조 |
| Intent → Worker N개 | 구현 | 기존 `AgentLoop`, 작업별 도구·예산, 격리된 worker ID |
| Guard / Intercept | 구현 (지원 범위) | 공통 정책 검사 및 실제 HTTP 프록시의 대상·변경 요청 승인 검사, 연결 수·시간 제한 |
| 도메인 도구·Skill·MCP·셸·HTTP | 구현 (지원 범위) | 같은 run의 이전 worker 트랜잭션을 읽기 전용 참조로 `http_extract`/`http_compare`에서 읽기(PLAN-002); 기존 도구 + 로컬 Skill 조합, stdio MCP, opt-in argv allowlist 셸; 프로세스 그룹 정리, 원격 MCP/OS sandbox 미지원 |
| 실행 결과 → 탐색 그래프·자산·활동 → Planner | 구현 | `ExplorationState` 누적 및 후속 계획; 오프라인 discover → audit → complete 검증 |
| 프록시 경유 HTTP 트래픽 | 구현 (HTTP 한정) | `HttpForwardProxy` 실제 전달·수집, SQLite `TrafficStore`, run/intent/worker/request 상관관계·검색·재시작 조회; HTTPS MITM/CONNECT 미지원 |
| 취약점 기록 | 구현 | `VulnerabilityRecord`, 원본 finding 보존, 독립 재검증 상태 갱신 |
| 증거 스냅샷 | 구현 | 불변 마스킹 사본, Reporter 검증 바인딩, 원본과 새 재검증 증거 동시 보존 |
| Reporter | 구현 (오프라인 검증) | `TrafficReporter` 검색 → 범위·pointer·quote 검증 → 취약점별 증거 워크플로 outcome(`bound`/`already_bound`/`no_evidence`/`rejected`/`skipped`)과 상세 Markdown/JSON revision/history; 교차 run 바인딩 거부; Manager·HTTP로 취약점별 트래픽 검색, 명시적 바인딩, revision 이력 조회. quote 없는 자동 발견 스냅샷은 관찰 증거일 뿐 verdict를 바꾸지 않음. 이 기능은 오프라인 검증만 수행 ([reporter.md](../api/reporter.md)); 교차 worker `reference` 증거는 출처를 코드로 재검증(`REFERENCE_PROVENANCE_INVALID`) |
| 별도 재검증 | 구현 (안전한 헤더 검사 한정) | fresh GET 및 명시적 지원 헤더 규칙, 결과·상태·새 증거 이력; unsupported/error/redirect는 inconclusive |
| 서버 내보내기 + 포매터 | 구현 | Manager 기본 `DefaultRunExporter`, HTTP export endpoint; 원시 로그·임의 경로 제외 |
| Markdown·CSV·증거 ZIP | 구현 | JSON/Markdown, formula-safe CSV, 마스킹 증거 ZIP·manifest; 원본 및 재검증 증거 포함 |

오프라인 전체 경로는 `tests/support/backend_acceptance.py`(과거 `examples/run_backend.py`)와 `tests/test_backend_e2e.py`에서 3라운드·2 intent·실제 프록시 수집·Reporter·재검증·HTTP/SSE·네 가지 export로 검증한다. 실제 Spark vLLM의 후속 3회 제한 진단에서 원인은 Markdown fence가 붙은 정상 종료 응답으로 확인했다. Planner 전용 JSON 응답 모드와 완료 판단 예산 수정 후 `backend_live_324d833b`가 3라운드·2 intent·후속 endpoint 탐색·`planner_completed`를 달성했다. 단, 해당 live 실행에서 합성 cookie 값이 보고서 문장에 유출되어 당시 `ok` 판정은 잘못된 것이었다. 모델 표시 헤더 및 worker 출력 경계의 수정은 오프라인 회귀로 검증했으며, 수정 후 live 재실행은 하지 않았다. 최종 전체 테스트 수와 명령별 종료 코드는 [통합 검토 보고서](backend-implementation-review.md), provider별 증거는 [backend-example.md](../api/backend-example.md)를 참조한다.

**Residual Limitations:**
1. **Daemon-thread tool timeouts vs terminal status:** `DefaultToolExecutor` executes each tool handler inside a daemon thread bounded by `ToolLimits.timeout_s`. An unresponsive blocking I/O or external socket call inside a timed-out handler can outlive its timeout in the background until OS/I/O returns. Consequently, terminal status (`COMPLETED`, `CANCELLED`, `FAILED`) confirms that engine/worker orchestration stopped and artifacts finalized—not that any timed-out background handler thread's external side effects were forcibly terminated.
2. **Cooperative cancellation:** `cancel_run()` marks non-terminal runs `CANCEL_REQUESTED` immediately; queued tasks never started transition directly to `CANCELLED`, while active runs settle to `CANCELLED` once owned orchestration finishes.
3. **No-progress protection:** A worker budget stop is independent from progress. New findings,
   transactions, `DiscoveredAsset`s, `OK` tool observations `(tool_name, target, preview)`, or
   `(target, final_text)` conclusions count as progress even when the worker stops at `max_steps`
   or `max_tool_calls`. A no-evidence candidate is recorded and shown to the next planner round;
   `NO_PROGRESS` is reached only when the same ineffective candidate action repeats for
   `max_no_progress_rounds`, not merely because different fallback candidates failed.

---

## 4. Maintainability Review

1. **Minimal abstractions & module isolation:** `engine/` and `planner/` depend strictly on `SHARED = {"types", "protocols", "errors", "config"}` (enforced by `tests/test_architecture.py`), while `app.py` remains the sole composition root.
2. **No loop duplication:** Worker execution reuses `AgentLoop`, `JsonlEventLog`, `TransactionStore`, `PatternOutputGuard`, and `write_reports` directly via `_LoopIntentWorker`.
3. **Thread safety & defensive isolation:** `OpenAICompatClient`, `ScriptedClient`, `TransactionStore`, `ApprovalLedger`, `ExplorationEngine`, and `RunManager` synchronize shared state with locks; `RunManager` returns deep copies and freezes mapping views (`freeze_mapping`), and `redact_event_data` masks credentials/bounds payload size in UI events.
4. **Small tool-extension surface & lean contracts:** Unused placeholder protocols were omitted; adding a new `ToolSpec` automatically exposes it to `Planner.decide`, `RestrictedCatalog`, `RestrictedExecutor`, `DefaultToolExecutor`, and `DefaultPolicyGuard`.

---

## 5. Historical Verification Commands & Results — baseline d3ea043

- `uv run pytest`: **451 passed** (all existing 414 tests including `test_architecture.py` and `test_planner.py`, plus 37 tests in `tests/test_engine.py`).
- `uv run ruff check .`: **All checks passed!**
- `uv run python examples/run_planner.py --out-dir /tmp/harness-planner-smoke` (historical (script removed in examples cleanup; see examples/README.md)): exited **0** (`scope: completed`, `evidence: completed`).
- `uv run python examples/run_iterative.py --out-dir /tmp/harness-iterative-smoke` (historical (script removed in examples cleanup; see examples/README.md)): exited **0** (`status=completed`, `stop_reason=planner_completed`, `rounds=3`, `intents=2`, `vulns=1`, `snapshots=1`, `events=36`).

---

## 6. Enduring Engine Contracts and Automated Evidence

Consolidated from the retired parallel-contract audit and offline example verification reports (line-number citations dropped; names of the guarding tests retained).

| Contract | Where enforced | Automated verification |
|---|---|---|
| `ScopeSpec` only narrows `PolicyConfig`; wildcards, schemes, userinfo, paths and widening raise `PlannerError`; omitted `allowed_hosts` narrows to `target_urls` hosts | `app._scoped_policy` | `test_scope_narrows_policy_and_rejects_widening`, `test_contract_validation_planner_guards_and_manager_error_paths` |
| Global budgets: planner round cost is capped by remaining budget and deducted; worker budgets are pre-reserved before concurrent submission; an over-budget custom planner fails with `PLANNER_ERROR` before any worker starts | `engine/runtime.py`, `planner/planning.py`, `planner/iterative.py` | `test_finite_total_budgets_and_max_rounds_terminate_run`, `test_pre_schedule_budget_reservation_blocks_concurrent_overshoot` |
| UI events/previews pass `redact_event_data`; read-only `freeze_mapping`; `RunManager` returns deep copies | `types.py`, `engine/manager.py`, `app.py` | `test_ui_events_redact_secrets_and_manager_returns_defensive_copies` |
| `OpenAICompatClient`, `ScriptedClient`, `TransactionStore`, `ApprovalLedger` are thread-safe; each run has its own approval ledger and guard | respective modules, `Harness._build_engine` | `test_model_clients_thread_safety_under_concurrency`, `test_concurrent_runs_isolate_approval_ledger_and_builtin_exports` |
| Semantic no-progress: findings, transactions, assets, `OK` observations or final text are novelty regardless of worker stop reason; failed candidates are recorded and distinct fallbacks do not share one no-progress streak | `engine/runtime.py`, `planner/iterative.py` | `test_budget_stopped_worker_with_new_evidence_is_progress_and_remains_incomplete`, `test_distinct_failed_candidate_gets_next_planner_round_before_no_progress_stop`, `test_no_progress_with_repeated_ok_tool_observations` |
| Round N+1 planning receives round N worker summaries; event `seq` is strictly `1..N` | `planner/iterative.py`, `engine/runtime.py` | `tests/test_engine.py`, `examples/run_iterative.py` offline run (historical, removed) |
| `EvidenceSnapshot` keeps a masked transaction copy after the worker `TransactionStore` is discarded | `_LoopIntentWorker`, `_RunAccumulator` | `test_evidence_isolation_snapshots_and_concurrent_runs` |

---

## 7. Run Settlement, Objective Outcome and Budget Fit Semantics

- **Lifecycle vs objective.** `RunLifecycleStatus.COMPLETED` only means the engine settled. The engine derives `objective_outcome` from lifecycle status, `EngineStopReason`, and the optional terminal assessment. Planner completion and a valid achieved assessment both produce `achieved`. Limit stops with no achieved assessment produce `incomplete`. Cancellation and failures take precedence, and the outcome is `None` until the run settles. A planner `COMPLETE` stays `achieved` even if earlier intents were dropped or errored, because the planner's final judgement is not overridden (the dropped work is still listed in `incomplete_work`).
- **Exit codes** (`objective_exit_code`, used by the removed `examples/run_iterative.py`; historical): `0` achieved, `2` incomplete, `1` failed (or non-terminal), `130` cancelled.
- **Exposed fields.** `objective_outcome` is on `RunSnapshot`, the SSE `stream_end` frame and the `engine_run_finished` event; The HTTP result, exports, and revision reports include the effective outcome and synthesis. `ExplorationState.assessed_outcome` records a valid verdict when the assessment supplies one. `EngineRunResult.completed` and the HTTP result’s `completed` flag indicate an achieved objective.
- **`incomplete_work`** entries (`intent_id`, `round_index`, `reason`, `detail`, `tool_error_count`) are recorded for reasons `budget` (dropped to fit), `cancelled`, `worker_error`, `skipped`, `tool_errors` (a worker whose tool calls only errored, with no finding and no OK observation; not counted as progress), `worker_stopped`, and `no_progress` (an executed candidate produced no new evidence). A budget-stopped worker remains incomplete even when its evidence counts as progress.
- **Final synthesis.** For `max_total_steps >= 2`, ordinary planner and worker work shares the total minus one step. The engine can spend that reserved step on one tool-free `finalize` call after a round, budget, no-progress, or time limit. The summary and assessment use existing results and preserve the original stop reason. A planner without `finalize` or a total budget of one step yields `synthesis_status=unavailable` at a limit stop. A malformed, failed, or timed-out call leaves the objective incomplete. A legacy text-only result supplies a summary and defaults to incomplete. Statuses: `not_attempted`, `completed`, `failed`, `unavailable`.
- **Planner budget.** The planner is shown remaining steps/tool calls net of its own maximum per-round cost, and its actual cost is charged once per decision.
- **Fit order** (`fit_intents_to_budget`, applied to the planned intents after the planner call): intents are kept in order while they fit the remaining intent, step and tool-call budgets (intent count is also capped by `max_intents_per_round`); the first partly-fitting intent is clamped (steps to at least 1, tool calls to at least 0, values only shrink); that boundary intent's later siblings are dropped and recorded as `incomplete_work` with reason `budget` plus `intent_skipped`; order is never reshuffled; zero-tool intents (`max_tool_calls == 0`) stay valid with no tool budget; an intent that needs tools is dropped when no tool budget remains. Any adjustment emits `planner_decision_adjusted`. If nothing fits, the run stops with `max_total_intents`/`max_total_steps`/`max_total_tool_calls` (lifecycle `completed`, with the outcome determined by the terminal assessment if available). A `CONTINUE` with zero intents is still `planner_error` (`failed`). Hard caps are never exceeded.

---

## Known integration defects

Retained defect register. Entries are never deleted: once fixed they are marked **Resolved** with their fix evidence. PLAN-001..003 retain their historical provenance below. PLAN-004 was reported and code-verified on 2026-11-17 (Asia/Seoul) from a Basalt two-round termination analysis. Fix verification is offline unless an entry explicitly says otherwise.

### PLAN-001 — Planner does not adapt to remaining total budget

- **Status:** Resolved — fixed in the uncommitted working tree of branch `chanhyeong/reporter-workflow` (no commit yet).
- **Source:** user-provided experiment summary (actual provider, Spark discovery/no-hint run).
- **Observation:** the planner emitted intents whose steps exceeded the remaining total step budget. The engine rejected the decision ("planner decision exceeds remaining global budget" / "decision exceeds remaining total step budget") and the whole run ended `FAILED` with `planner_error`.
- **Code-verified root cause:** the engine passes the planner `remaining_steps = rem - 1`, but the planner then consumes its own planner steps (`record_decision` adds `planner_steps` to `steps_used`). The post-planning remaining budget is therefore smaller than the one the planner validated against. Any overflow ends as `FAILED`/`planner_error` instead of being adapted (`src/base_harness/engine/runtime.py` round loop; `src/base_harness/planner/iterative.py` `validate_decision_payload`).
- **Impact:** a recoverable budget miscalculation discards the run and the evidence already gathered.
- **Expected behavior:** hard caps are never exceeded. When the plan does not fit, the system adapts (for example, trims or re-plans within the true remaining budget) or terminates honestly on budget, and does not fail the whole run.
- **Fix summary:** the planner is shown remaining budgets net of its own maximum per-round cost and its actual cost is charged once per decision. Decisions that exceed the remaining budget are fitted (boundary clamp, later intents dropped and recorded, zero-tool intents valid, intent count fitted) instead of failing the run; if nothing fits, the run stops on the matching `max_total_*` reason. See section 7.
- **Fix evidence:** `tests/test_planner_defects.py` (`test_fit_function_clamps_boundary_drops_rest_and_keeps_order`, `test_zero_tool_intent_stays_valid_and_never_needs_a_tool_call`, `test_plan001_planner_overspend_clamps_boundary_intent_and_run_continues`, `test_plan001_dropped_intents_are_skipped_budget_and_make_outcome_incomplete`, `test_plan001_zero_feasible_intents_stop_on_budget_not_planner_error`, `test_plan001_planner_sees_remaining_budget_net_of_its_own_max_cost`, `test_plan001_end_to_end_decision_exceeding_remaining_total_steps_no_longer_fatal`) and updated `tests/test_engine.py`. Verification is offline deterministic scripted-provider only; it has **not** been re-verified against live Spark or Basalt providers.

### PLAN-002 — No cross-worker transaction continuity

- **Status:** Resolved — fixed in the uncommitted working tree of branch `chanhyeong/reporter-workflow` (no commit yet).
- **Source:** user-provided experiment summary (actual provider, Spark no-hint run).
- **Observation:** later-round workers called `http_extract` with transaction IDs from earlier rounds. This produced 23 "unknown transaction_id" errors, large JavaScript refetches and wasted tool calls.
- **Code-verified root cause:** `http_extract` and `http_compare` (`_stored_response` in `src/base_harness/tools/builtin/common/http.py`) read only the worker-local `TransactionStore`, keyed by `worker_run_id`. The same-run durable `TrafficStore` is not consulted.
- **Impact:** evidence already captured in the same run cannot be reused by later workers, which costs budget and tool calls.
- **Expected behavior:** an explicit, verifiable same-run cross-worker read of earlier transactions. Cross-run isolation is preserved: transaction IDs from another run must still be rejected.
- **Fix summary:** `http_extract` accepts an earlier worker's transaction id of the same run and `http_compare` both sides; an optional selector (`source_worker_run_id`, `baseline_source_worker_run_id`, `test_source_worker_run_id`) disambiguates. The read goes through the durable `TrafficStore` with a code-bound run id, sends no request, is scope-checked, cached per worker and labeled `reference`; findings citing it persist a `source='reference'` entry whose provenance the reporter re-verifies (`REFERENCE_PROVENANCE_INVALID`). Cross-run ids stay unknown. See [reporter.md](../api/reporter.md).
- **Fix evidence:** `tests/test_cross_worker_traffic.py` (`test_cross_worker_read_after_source_store_discard`, `test_cross_run_id_is_not_resolvable`, `test_out_of_scope_source_rejected`, `test_ambiguous_id_needs_selector`, `test_fake_provenance_rejected`, `test_finding_in_later_worker_quotes_reference_and_reporter_binds`). Verification is offline deterministic scripted-provider only; it has **not** been re-verified against live Spark or Basalt providers.

### PLAN-003 — Incomplete work settles as `completed`/`no_progress`

- **Status:** Resolved — fixed in the uncommitted working tree of branch `chanhyeong/reporter-workflow` (no commit yet).
- **Source:** user-provided experiment summary (actual provider, Basalt run).
- **Observation:** the run ended with lifecycle `completed` and stop reason `no_progress` after 2 rounds with much budget left. The requested final JSON synthesis, SQLi validation and final assessment were missing. Repeated tool errors were not surfaced as failed or incomplete work. `examples/run_iterative.py` (historical, removed) exited 1, which disagreed with the `completed` lifecycle.
- **Code-verified root cause:** `NO_PROGRESS` maps to `RunLifecycleStatus.COMPLETED`, while `EngineRunResult.completed` requires `PLANNER_COMPLETED`. There is no final synthesis step, and tool errors are not counted as incomplete work.
- **Impact:** a lifecycle that says `completed` hides unmet objectives, and callers and exit codes disagree on success.
- **Expected behavior:** lifecycle settlement is separate from objective success. Incomplete or erroring work is reported as such, a bounded final synthesis step runs, and no findings are invented to fill the gap.
- **Fix summary:** lifecycle settlement is separated from `objective_outcome` with centralized exit codes (0/2/1/130); tool-error-only workers and dropped/cancelled intents are recorded as `incomplete_work` and are not progress; a bounded tool-free final synthesis runs once for non-planner stops; `examples/run_iterative.py` (historical, removed) exited with the objective exit code. See section 7.
- **Fix evidence:** `tests/test_planner_defects.py` (`test_objective_outcome_mapping_and_exit_codes_are_centralised`, `test_planner_complete_stays_achieved_even_with_earlier_budget_dropped_work`, `test_finalize_called_once_on_no_progress_and_stored_without_changing_outcome`, `test_finalize_uses_last_reserved_step`, `test_repeated_tool_errors_are_incomplete_work_not_progress`, `test_plan003_basalt_shape_no_progress_with_budget_left_is_incomplete_end_to_end`, `test_plan003_http_result_and_snapshot_expose_objective_outcome`) and updated `tests/test_engine.py`. Verification is offline deterministic scripted-provider only; it has **not** been re-verified against live Spark or Basalt providers.

### PLAN-004 — Budget-stopped evidence is misclassified as no progress

- **Status:** Resolved — fixed and offline-verified on 2026-11-17 (Asia/Seoul).
- **Discovered:** 2026-11-17 (Asia/Seoul), while diagnosing a Basalt run that terminated after two rounds.
- **Source:** user-provided Basalt execution analysis. The run found successful HTTP observations and new path/API candidates before each worker exhausted its local step/tool-call budget.
- **Observation:** a worker discovered new routes and API candidates, then stopped at `max_steps` or `max_tool_calls`. The engine classified the round as no progress. After two such classifications, it stopped with `no_progress` before the planner could select another candidate. This was not “no candidates remain”; it was “new evidence was discarded by the progress classifier.”
- **Code-verified root cause:** worker summarization required normal completion before any evidence could count:

  ```python
  progressed = result.stop_reason is StopReason.COMPLETED and (
      has_findings
      or has_transactions
      or has_assets
      or has_successful_tool_activity
      or has_final_text
  )
  ```

  `_RunAccumulator.record_summary` then gated its own semantic novelty result on that boolean. The engine also accumulated no-progress strikes across different candidates, so switching from one failed candidate to another could still exhaust the global streak. Although prior summaries and `incomplete_work` were present, the planner received no explicit excluded-candidate list or instruction to switch.
- **Impact:** valid observations and discovered attack surface were retained in artifacts but did not advance engine state for termination purposes. The run could stop early with budget remaining, suppressing candidate fallback and later validation work.
- **Rejected workaround:** increasing `max_no_progress_rounds` only delays the same incorrect classification and increases cost; it does not repair progress semantics or candidate selection.
- **Resolution:** progress is now derived from novel findings, transactions, assets, successful observations, or final text without requiring `StopReason.COMPLETED`. A budget stop remains in `incomplete_work`, but evidence collected before the stop counts as progress. The engine overwrites the legacy summary hint with its authoritative novelty result. No-evidence executions are recorded as `no_progress`; planner payloads include `failed_candidates`, their reasons, and guidance to choose a different candidate. The no-progress streak is candidate-specific: a distinct fallback starts a new streak, while a semantically identical action (ignoring regenerated intent IDs) increments the existing streak. Exhaustion is therefore decided by planner `complete`/`abort`, hard budgets, or repeated ineffective behavior—not by two unrelated candidate failures.
- **Correct progress rule:** conceptually:

  ```python
  progressed = (
      has_new_findings
      or has_new_transactions
      or has_new_assets
      or has_new_successful_observations
      or has_new_final_text
  )
  ```

- **Fix evidence:** `tests/test_planner_defects.py` adds `test_budget_stopped_worker_with_new_evidence_is_progress_and_remains_incomplete` and `test_distinct_failed_candidate_gets_next_planner_round_before_no_progress_stop`; the existing tool-error planner-state regression now verifies `failed_candidates` and candidate-switch guidance. On 2026-11-17 the complete pytest suite, full Ruff check, and `git diff --check` passed. The fix has **not** yet been re-verified against the live Basalt provider.

### PLAN-005 — Planner emits a query-bearing permission URL that the gate rejects

- **Status:** Open — recorded 2026-11-20 (Asia/Seoul). The planner prompt now states the query-free permission URL contract; decision validation, recovery, and a live rerun remain unverified.
- **Source:** `runs/experiments/bank-file-download/bank-file-download-23dc785d/engine.events.jsonl`, round 17, events 550–553; `run.report.md` in the same directory.
- **Observation:** after discovering the bundle's `keyword` search contract, the planner proposed `GET https://bank.ctype.cloud/notices/search?keyword=*` and `GET https://bank.ctype.cloud/faqs/archive-search?keyword=*` as `permission_requests`. The permission decision was `approved: false`, the `search_observed_public_boards` intent was skipped with `permission_denied`, and the run ended `failed`/`planner_aborted` with `permission request denied`. The run never issued either search request with `keyword`, found no attachment, and performed no download comparison. Earlier query-free GET requests to those paths returned 400.
- **Code-verified cause:** `prompts/planner/iterative_system.md` asks the model for a narrow URL pattern without saying that permission URLs must omit query strings. `decision_schema()` in `src/base_harness/planner/iterative.py` accepts any nonempty URL string. The permission gate in `src/base_harness/app.py` rejects `parsed.query` before invoking the reviewer. Approval matching in `src/base_harness/policy/approvals.py` deliberately compares only scheme, host, port, and path, so a query in a permission URL could not constrain the actual query value. The model produces the URL; no code constructs that particular `keyword=*` value.
- **Impact:** a recoverable planner formatting error aborts the entire exploration and prevents final synthesis, despite remaining budget and already observed evidence. The `permission_decision` event records only `approved: false`, so the precise gate rejection is not visible in the run artifact without reading code.
- **Expected behavior:** the planner requests permission for the query-free endpoint path, then the worker sends the observed `keyword` query in the actual HTTP request. Invalid permission requests should be rejected with a specific, visible reason and an opportunity to correct the plan without discarding the run.
- **Suggested fix location:** teach the planner's permission-request prompt and decision validation the query-free approval contract; keep request-specific query construction in worker instructions and the HTTP tool call. Add an offline regression for a query-bearing permission proposal and its recovery. Tool descriptions alone are insufficient because the planner creates `permission_requests` before a worker invokes an HTTP tool.
