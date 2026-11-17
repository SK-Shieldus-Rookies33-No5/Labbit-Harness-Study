# Iterative Exploration Engine & RunManager Implementation Report

Sections 1–2 and 4–5 record baseline `d3ea043`. Section 3 is updated for the 2026-11-17 backend implementation; final review and validation are in [backend-implementation-review.md](backend-implementation-review.md).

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
| Engine | 구현 | 반복 실행, 동시성, 전체 예산, 협력적 취소·무진행 종료; 오프라인 회귀 검증 |
| Planner | 구현 | `Planner.decide` 결과 피드백; 오프라인 및 실제 provider 3라운드 완료; live JSON 모드 및 보안 재검증 범위는 아래 참조 |
| Intent → Worker N개 | 구현 | 기존 `AgentLoop`, 작업별 도구·예산, 격리된 worker ID |
| Guard / Intercept | 구현 (지원 범위) | 공통 정책 검사 및 실제 HTTP 프록시의 대상·변경 요청 승인 검사, 연결 수·시간 제한 |
| 도메인 도구·Skill·MCP·셸·HTTP | 구현 (지원 범위) | 기존 도구 + 로컬 Skill 조합, stdio MCP, opt-in argv allowlist 셸; 프로세스 그룹 정리, 원격 MCP/OS sandbox 미지원 |
| 실행 결과 → 탐색 그래프·자산·활동 → Planner | 구현 | `ExplorationState` 누적 및 후속 계획; 오프라인 discover → audit → complete 검증 |
| 프록시 경유 HTTP 트래픽 | 구현 (HTTP 한정) | `HttpForwardProxy` 실제 전달·수집, SQLite `TrafficStore`, run/intent/worker/request 상관관계·검색·재시작 조회; HTTPS MITM/CONNECT 미지원 |
| 취약점 기록 | 구현 | `VulnerabilityRecord`, 원본 finding 보존, 독립 재검증 상태 갱신 |
| 증거 스냅샷 | 구현 | 불변 마스킹 사본, Reporter 검증 바인딩, 원본과 새 재검증 증거 동시 보존 |
| Reporter | 구현 | `TrafficReporter` 검색 → 범위·pointer·quote 검증 → 상세 Markdown/JSON revision/history; 교차 run 바인딩 거부 |
| 별도 재검증 | 구현 (안전한 헤더 검사 한정) | fresh GET 및 명시적 지원 헤더 규칙, 결과·상태·새 증거 이력; unsupported/error/redirect는 inconclusive |
| 서버 내보내기 + 포매터 | 구현 | Manager 기본 `DefaultRunExporter`, HTTP export endpoint; 원시 로그·임의 경로 제외 |
| Markdown·CSV·증거 ZIP | 구현 | JSON/Markdown, formula-safe CSV, 마스킹 증거 ZIP·manifest; 원본 및 재검증 증거 포함 |

오프라인 전체 경로는 `examples/run_backend.py`와 `tests/test_backend_e2e.py`에서 3라운드·2 intent·실제 프록시 수집·Reporter·재검증·HTTP/SSE·네 가지 export로 검증한다. 실제 Spark vLLM의 후속 3회 제한 진단에서 원인은 Markdown fence가 붙은 정상 종료 응답으로 확인했다. Planner 전용 JSON 응답 모드와 완료 판단 예산 수정 후 `backend_live_324d833b`가 3라운드·2 intent·후속 endpoint 탐색·`planner_completed`를 달성했다. 단, 해당 live 실행에서 합성 cookie 값이 보고서 문장에 유출되어 당시 `ok` 판정은 잘못된 것이었다. 모델 표시 헤더 및 worker 출력 경계의 수정은 오프라인 회귀로 검증했으며, 수정 후 live 재실행은 하지 않았다. 최종 전체 테스트 수와 명령별 종료 코드는 [통합 검토 보고서](backend-implementation-review.md), provider별 증거는 [backend-example.md](backend-example.md)를 참조한다.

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

## 5. Historical Verification Commands & Results — baseline d3ea043

- `uv run pytest`: **451 passed** (all existing 414 tests including `test_architecture.py` and `test_planner.py`, plus 37 tests in `tests/test_engine.py`).
- `uv run ruff check .`: **All checks passed!**
- `uv run python examples/run_planner.py --out-dir /tmp/harness-planner-smoke`: exited **0** (`scope: completed`, `evidence: completed`).
- `uv run python examples/run_iterative.py --out-dir /tmp/harness-iterative-smoke`: exited **0** (`status=completed`, `stop_reason=planner_completed`, `rounds=3`, `intents=2`, `vulns=1`, `snapshots=1`, `events=36`).
