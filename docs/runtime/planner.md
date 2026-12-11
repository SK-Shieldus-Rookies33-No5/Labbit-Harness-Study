# Model-driven task planner
수정 일시: 2026-12-12 00:28 KST (UTC+09:00)

`Harness.run_planned(objective)` asks a model to assign independent specialist tasks,
validates the entire plan, then creates a fresh `AgentLoop` for each task in plan order.
Each loop gets its own instructions, conversation, run ID, tool allowlist and budgets.
Existing single-run and `run_scan` behavior is unchanged.

Execution limits (budgets, time clipping, stop reasons, exit codes) are defined once in
[execution-limits.md](execution-limits.md).

## 실행 구조

`run_planned`는 아래 계획 생성과 실행을 연결한다. `plan`과 `run_plan`을 따로 호출하면
실행 전에 계획을 확인하거나 저장할 수 있다.

```mermaid
flowchart TD
    A["목표 objective"] --> B["Harness.plan / Planner.plan"]
    C["주입된 ToolCatalog의 도구 스키마"] --> B
    B --> D["ModelClient: 계획 JSON 생성<br/>도구 실행 없는 모델 요청 1회"]
    D --> E["Planner 검증<br/>형식 · ID · 도구 이름 · 작업별/전체 예산"]
    E -->|유효| F["Plan: 독립적인 PlannedTask 목록"]
    E -->|무효 또는 잘린 응답| X["PlannerError: 작업 실행 전 종료"]
    F --> G["Harness.run_plan<br/>현재 카탈로그와 한도로 전체 계획 재검증"]
    G -->|무효| X
    G -->|유효| H["다음 작업의 새 AgentLoop 생성<br/>프롬프트 · 도구 목록 · 실행 한도 설정"]
    H --> I["작업 루프 실행<br/>별도 대화 · run_id · 증거 상태"]
    I --> J["RunOutput 저장<br/>결과 · 로그 · 트랜잭션 · 보고서"]
    J --> K{"stop_reason == COMPLETED?"}
    K -->|아니오| L["남은 작업을 skipped_task_ids에 기록"]
    K -->|예| M{"남은 작업이 있는가?"}
    M -->|예| H
    M -->|아니오| N["PlanOutput 반환"]
    L --> N
```

작업별 도구 제한은 모델에 보여주는 목록과 실제 실행 경로 모두에 적용된다.
허용된 도구도 기존 실행기의 검증과 정책 검사를 거친다.

```mermaid
flowchart LR
    C["RestrictedCatalog<br/>작업에 배정된 스키마만 제공"] --> L["AgentLoop / ModelClient"]
    L -->|도구 호출| R{"RestrictedExecutor<br/>배정된 도구인가?"}
    R -->|아니오| B["차단 결과"]
    R -->|예| E["기존 ToolExecutor<br/>인자 검증 · PolicyGuard<br/>타임아웃 · 출력 제한"]
    E --> T["ToolResult"]
    B --> L
    T --> L
```

작업 간 결과나 증거는 자동 전달되지 않는다. 수집 후 검증처럼 증거를 공유해야 하는
단계들은 하나의 작업 루프 안에 배치한다. `COMPLETED`는 루프의 정상 종료이며,
보안 판정의 PASS나 모든 도구 호출의 성공을 뜻하지 않는다.

Run the planner example against your own authorized target (see
[examples/README.md](../../examples/README.md); the former `examples/run_planner.py` was removed
in the examples cleanup). It needs a real provider; there is no offline or scripted-model mode.
Select a provider-1 JSON file (`--provider-file` > `LLM_PROVIDER_FILE`; model settings live only in
that JSON; the experiment runner can select planner and worker providers separately, see below) and export the key named by its `api_key_env`:

For a `run-plan run` that uses pinned document profiles, pass each input as
`--document ID=PATH` (at most 20 UTF-8 files, 1 MiB each). The runner pins the
bytes before work starts. A document worker's raw model output stays in its
private worker log; public summaries record a fixed completion marker.

```sh
uv run python examples/03_planner/planner_rounds.py --target http://127.0.0.1:8080/ \
  --provider-file providers/<name>.json --out-dir runs/examples/planner
```

The same run can be described declaratively with `experiments/*.json`
(`uv run python app.py <experiment.json>` or `uv run run-plan run <experiment.json>`;
see [experiments/README.md](../../experiments/README.md)). The earlier standalone planner
example uses registered default tools and its task plan does not grant permissions.
For iterative experiment runs, the planner may include `permission_requests` in a
`continue` decision. Each request identifies an HTTP tool, method, URL pattern, and
call budget. It also maps every request index to its intended task IDs through
`permission_intents`; task prerequisites use `depends_on`. Document tasks name pinned
input IDs in `inputs`, with bytes supplied when the run starts. After a policy denial,
an independent document task with verified pinned inputs can run while one bounded
revised application is reviewed. Approval of that revised batch allows the original
pending tasks and their dependents to resume in the same run. The runner asks for `y`
or `r` to request a revision; `--auto-approve-in-scope`
accepts valid requests automatically. Both paths reject requests outside
`target.allowed_hosts`. For a supported objective without explicit `criteria`,
the same flag also adopts the fixed reporting criteria proposal before the run.
The effective config and public report record that adoption. Live model/provider paths were not verified in the
2026-11-17 maintenance.

The private `.permission-review.jsonl` in a managed run records the original
denial and any candidate. After the run ends, a caller can explicitly use
`prepare_revision` to draft a separate candidate and
`python -m base_harness.review_approvals <draft.json> --revision
--private-record <run/.permission-review.jsonl> --archive <run/run.sqlite3>`
to obtain a URL-masked review receipt. The receipt is not an approval file and
does not restart or change the settled run.

## Public API

```python
from base_harness.app import Harness, PlanOutput
from base_harness.config import HarnessConfig
from base_harness.planner import PlannerLimits

harness = Harness(
    HarnessConfig.from_env(provider_file="providers/basalt.json"),
    tools=my_tool_specs,
)
limits = PlannerLimits(max_tasks=3, max_total_steps=18, max_total_tool_calls=30)
plan = harness.plan("Inspect the authorized API", limits=limits)
# Inspect or save dataclasses.asdict(plan) here if desired.
output: PlanOutput = harness.run_plan(plan, limits=limits)
# Or: harness.run_planned(objective, limits=limits)
for task_id, run_output in output.outputs.items():
    print(task_id, run_output.result.stop_reason, run_output.reports)
```

- `Harness.plan` optionally accepts a separate `planner_model: ModelClient`. Otherwise
  planning uses `HarnessConfig.planner_model` when set, else the harness (worker) model.
  If a `Harness` is constructed with an injected `model`, `config.planner_model` is ignored.
  It makes one tool-free model request.
- `Planner(model, catalog, limits=..., loop_limits=...)` is independently usable with any
  injected `ToolCatalog`. `plan(objective)` returns an immutable `Plan`; `parse(objective,
  json_text)` validates saved/model JSON, and `validate(plan)` revalidates constructed plans.
- `Plan` contains `objective` and a tuple of `PlannedTask`. Each task requires `id`, `task`,
  `instructions`, `tools` (tuple of names), `max_steps`, and `max_tool_calls`.
- Model JSON is exactly `{"tasks": [{...}]}`. Unknown fields, dependencies, duplicate IDs
  or tool names, unknown tools, blank instructions/tasks, malformed JSON, duplicate JSON
  keys, noninteger or out-of-range budgets, tool-call responses and truncated responses
  raise `PlannerError` before any task starts. Task IDs use 1–64 letters/digits/`_`/`-`.
- Defaults: at most 4 tasks, 24 total task model steps, 60 total tool calls, and 32,000
  characters of plan output. Per-task ceilings also respect `HarnessConfig.loop`.
  Steps must be positive; tool calls may be zero. The planning request is additional to
  the task step budget. Provider retries/timeouts and token limits remain model settings.
- `run_plan` revalidates the *whole* plan against the current catalog and limits before
  starting any loop, including plans built manually. Pass the same custom limits to
  planning and execution. Other loop guards retain the harness configuration.
- `PlanOutput.outputs` maps task IDs to existing `RunOutput` objects in execution order,
  preserving results, errors, stop reasons, event logs, transactions and reports.
  On the first non-`COMPLETED` loop, execution stops; `skipped_task_ids` names all remaining
  tasks. `completed` means all loops finished normally, **not** that findings are PASS
  or every tool call succeeded. Individual tool errors/blocks remain in normal loop
  messages and audit logs and may be recovered from by the task model.

## Invariants and extension points

Planning/validation lives in `planner`; it depends only on shared contracts. `app.py`
remains the composition root and constructs existing `AgentLoop` instances without
copying loop logic. Architecture tests enforce this boundary.

`RestrictedCatalog` advertises only assigned tools. `RestrictedExecutor` rejects any
other call before delegating allowed calls to the existing executor, preserving schema
validation, policy, timeout and output enforcement. The base system prompt and output
injection guard are retained. Generated instructions are task guidance, never authority.

New tools require only ordinary `ToolSpec` registration/injection into `Harness`, or a
new catalog passed to `Planner`; no planner tool names or branch-specific knowledge
need updating. Catalogs/executors are trusted host components, not model-controlled code.
Keep injected catalogs stable while planning/executing.

Tasks are deliberately independent and sequential: no dependencies, DAGs, result
handoffs, shared evidence IDs, automatic retries/replanning, or synthesized final verdict.
A task that needs a collection/verification chain must keep the whole chain and its tools
inside one loop. Tool selection cannot prove semantic completeness of a check; dedicated
verifiers retain that responsibility. No new vulnerability-specific verifier is implied.

Plans and aggregate `PlanOutput` stay in memory; callers can persist their dataclasses.
Task artifacts are written under a unique child output directory. The planning response
itself has no task event log. Model output length is checked after receipt, so configure
provider output-token/time limits as well when bounding request cost.

---

# Iterative exploration engine and UI-ready RunManager

`Harness.run_iterative(spec)` and `Harness.create_manager()` extend the one-shot planner
into a bounded iterative loop while preserving existing `Harness.run`, `Harness.plan`,
`Harness.run_plan`, `Harness.run_planned`, and `Harness.run_scan` compatibility:

`Engine -> Planner -> Intent Workers -> ExplorationState / VulnerabilityRecords / EvidenceSnapshots -> Planner`

In Harness iterative and manager runs, the planner can read the current run's capture graph
through `capture_graph` when the run opts in with `constraints.planner_tools` (for example
`"planner_tools": ["capture_graph"]`); it is not enabled by default. Workers write captured responses to the run archive;
the graph tool reads only that host-bound archive and returns observed response provenance,
response kind, and bounded script-element structure. It omits response bodies, URLs, headers,
and script attribute values. The planner may use these observations as leads for a later
ordinary intent, but they are neither authorization nor a vulnerability verdict. The tool
accepts only a numeric cursor and a page limit of 1–5; at most eight script elements per
response appear in a page, and omitted elements are counted. Pages over 12,000 characters
return unavailable. Planner calls consume the
existing per-round and total budgets. Any follow-up intent still passes through the normal
scheduler, scope guard, permission review, cancellation, and deadline checks.

Within one planner round, `run_planner_conversation` withdraws `capture_graph` from the tool
list it sends to the model once there is no reason to call it again: a successful empty page
or `already_exhausted` (`empty_result`), a request whose cursor (`after`, default 0) falls
inside a page already returned this round, that is inside that page's `[after, next_after)`
range, regardless of `limit` (`already_read`), or a failed read (`tool_error`). The range
rule applies call by call, also to several `capture_graph` calls in one response; a request
for the returned `next_after` is the next page and is read. `already_read` withdraws the
whole tool, not one position: after a single accidental re-read, the legitimate next page
(`next_after`) cannot be read in that round either; the next round can read it. A withdrawn call is answered with a skipped result and never executed. The
planner loop tells the model the reason once and records a `guard` event with
`kind=planner_tool_withdrawn`, `scope=planner`, `name` and `reason`; these reason strings are
log values. Other planner tools stay available, so withdrawal does not by itself demand a
decision. When no planner tool remains, the step is decision-only: a model that supports
`tool_choice="none"` keeps the round's original tool list (preserving the cached prefix) with
`tool_choice="none"`, otherwise the list is empty. A partial withdrawal removes only that tool
from the list because `tool_choice` cannot exclude a single tool. On a model that supports
`tool_choice="none"`, a partial withdrawal therefore changes the tool list twice in one round
(full list → reduced list → full list with `tool_choice="none"` on the reserved final step
or another decision-only step), so the cached prompt prefix stops matching from the
withdrawal to the end of the round. This is a cost, not a correctness issue, and arises only
when two or more planner tools are enabled.

Requests for withdrawn tools are bounded without failing the run on the first sign of a
confused model:

- A response that also calls an offered planner tool is productive and is not counted; only
  its withdrawn calls are closed as skipped without execution.
- Two responses that request only withdrawn tools while other planner tools remain move the
  rest of the round to decision-only steps (the model is told "No planner tools remain for
  this round…") and record a `guard` event with `kind=planner_decision_required`,
  `scope=planner`, `reason=withdrawn_tool_requests`.
- In a decision-only step (no tool offered because of withdrawal, the exhausted tool-call
  budget, the zero budget, or the forced decision above), every response with a tool call is
  counted, whatever the tool name, and closed as skipped, so a confused model cannot consume
  the round's remaining steps. The stop depends on why the step is decision-only:
  - Withdrawal (no planner tool left) or the forced decision: two such responses end the
    round with the planner error "planner did not return a decision with no tools
    available" (`FAILED`, `planner_error`). When `capture_graph` is the only planner tool,
    this is the same limit as before withdrawal existed.
  - The tool-call budget alone (`tool_calls_used >= max_planner_tool_calls_per_round`, or a
    zero budget, with tools still offered and no forced decision): a decision after up to two
    such responses is still accepted, as before this limit existed; a third raises
    `PlannerRoundBudgetExhausted` ("planner kept requesting tools after the planner tool-call
    budget was exhausted"). The engine keeps classifying it as `planner_round_budget` with a
    `budget` incomplete item and `planner_failure`, the same settlement and handoff path as a
    tool call on the reserved final step, not as a run failure. The exception's `steps` is the
    number of model steps the attempt actually used.

Withdrawal is round-local. `Planner.decide` creates one `PlannerContextRecovery` per round and
passes it to every `run_planner_conversation` attempt, so withdrawn tools, the returned page
ranges, and a forced decision survive a decision-validation retry within the same round; the
two request counters above restart with each attempt. The next round offers the tool again,
and the tool's own exhausted generation decides whether it reads the archive or answers
`already_exhausted`. The final-step reservation and the planner tool-call budget still apply
to every tool.

## Target architecture vs implemented boundaries

The full target architecture supplied for the platform separates exploration state,
HTTP traffic capture, vulnerability records, immutable evidence snapshots, revalidation,
and server exports. Solid/implemented nodes reflect concrete code in this repository;
extension/deferred nodes mark explicit `Protocol` boundaries or future server features.

```mermaid
flowchart TD
    OBJ["User Objective / Scope / Constraints (Implemented: ObjectiveSpec)"] --> MGR["Server / RunManager (Implemented: RunManager; HTTP API deferred)"]
    MGR --> ENG["ExplorationEngine: rounds, budgets, concurrency, cancellation, no-progress (Implemented)"]
    ENG --> PLN["Planner: initial & follow-up decisions (Implemented: Planner.decide)"]
    PLN --> INT["Intent exploration tasks (Implemented: IntentTask)"]
    INT --> WRK["N Isolated Workers (Implemented: AgentLoop via _LoopIntentWorker)"]

    PLN -->|planner_tools| GRD["Common Guard / Intercept (Implemented: RestrictedExecutor + DefaultToolExecutor + DefaultPolicyGuard; External proxy intercept deferred)"]
    WRK -->|worker tool calls| GRD

    GRD --> DOM["Domain Tools / HTTP / File (Implemented) | Skill / MCP / Shell (Deferred / injectable via ToolSpec)"]
    DOM --> RES["Execution Results & Masked Transactions (Implemented: RunResult, TransactionStore)"]
    RES --> GPH["Exploration Graph / Assets / Activity (Implemented: ExplorationState)"]
    GPH --> PLN

    DOM --> PRX["Proxy Traffic Store (Implemented: per-run TransactionStore; External MITM proxy store deferred)"]
    DOM -->|report_finding / verifiers| VREC["Vulnerability Records (Implemented: VulnerabilityRecord)"]
    VREC --> ESNP["Evidence Snapshots referencing traffic (Implemented: EvidenceSnapshot)"]
    PRX --> ESNP

    RPT["Reporter / Evidence Binder (Implemented: run-report.json/md + scan.py; Traffic search/re-binding beyond run_id deferred)"] --> VREC
    REV["Separate Revalidation (Extension Protocol: VulnerabilityRevalidator; concrete impl deferred)"] --> VREC
    EXP["Server Export / Report Formatters (Implemented: JSON/Markdown; CSV & Evidence ZIP via RunExporter Protocol)"] --> OUT["Markdown / JSON (Implemented) | CSV / Evidence ZIP (Deferred)"]
```

## Actual implemented iterative flow

```mermaid
flowchart TD
    U["ObjectiveSpec / ScopeSpec / RunConstraints"] --> RM["RunManager (start_run / cancel_run / get_snapshot / get_events / get_artifacts)"]
    RM -->|per-run isolated dir & scoped PolicyGuard| EE["ExplorationEngine.run"]
    EE --> CHK{"Cancelled or total budget exhausted?"}
    CHK -->|Cancelled| CAN["RunLifecycleStatus.CANCELLED (EngineStopReason.CANCELLED)"]
    CHK -->|Budget exhausted| LIM["RunLifecycleStatus.COMPLETED (MAX_TOTAL_INTENTS / STEPS / TOOL_CALLS)"]
    CHK -->|Within budget| PD["Planner.decide(ObjectiveSpec, ExplorationState)"]

    PD -->|optional planner_tools| PGUARD["RestrictedCatalog -> RestrictedExecutor -> DefaultToolExecutor -> PolicyGuard"]
    PGUARD --> PD
    PD -->|PlannerError / ModelError| ERR["RunLifecycleStatus.FAILED (PLANNER_ERROR)"]
    PD -->|action=abort| ABRT["RunLifecycleStatus.FAILED (PLANNER_ABORTED)"]
    PD -->|action=complete| DONE["RunLifecycleStatus.COMPLETED (PLANNER_COMPLETED)"]
    PD -->|action=continue + IntentTasks| POOL["Bounded ThreadPoolExecutor(max_concurrency)"]

    POOL --> WK["Worker per Intent: RestrictedCatalog -> RestrictedExecutor -> AgentLoop"]
    WK --> TS["TransactionStore (worker_run_id isolated, masked before discard)"]
    WK --> SUM["IntentExecutionSummary + ToolActivitySummary"]
    SUM --> STATE["Update ExplorationState (nodes, edges, assets, activity, findings)"]
    TS --> SNAP["Create EvidenceSnapshot + VulnerabilityRecord (+ optional VulnerabilityRevalidator)"]
    STATE --> PROG{"Progress made or max_no_progress_rounds hit?"}
    SNAP --> PROG
    PROG -->|No progress limit| NOP["RunLifecycleStatus.COMPLETED (NO_PROGRESS)"]
    PROG -->|Continue within max_rounds| CHK
    CHK -->|max_rounds reached| MAXR["RunLifecycleStatus.COMPLETED (MAX_ROUNDS)"]
```

## Examples and acceptance

`examples/run_iterative.py` was removed in the examples cleanup; see
[examples/README.md](../../examples/README.md). Multi-round planner runs against your own authorized
target use a real provider (no offline/scripted mode in the examples):

```sh
uv run python examples/03_planner/planner_rounds.py --target http://127.0.0.1:8080/ \
  --provider-file providers/<name>.json
```

The `RunManager` + HTTP/SSE flow is documented in [server.md](../api/server.md); maintainers verify it
offline with `tests/support/backend_acceptance.py` and `tests/test_backend_e2e.py`.

## Public API & contracts

### Input and decision contracts (`src/base_harness/types.py`)

- `ScopeSpec(allowed_hosts=(), allowed_paths=(), target_urls=(), notes="")`:
  Narrows configured `PolicyConfig` host/path allowlists per run. Rejects wildcards, schemes,
  or any attempt to widen beyond `HarnessConfig.policy` with `PlannerError` before execution.
  When `target_urls` are provided without `allowed_hosts`, `PolicyConfig.allowed_hosts` is
  narrowed to those target `host:port` entries so `DefaultPolicyGuard` enforces them on every
  tool execution.
- `RunConstraints`: the field list, defaults, time-budget semantics, and cost caps are defined
  once in [execution-limits.md](execution-limits.md) (§1, §3, §4). Fields: `max_rounds`,
  `max_intents_per_round`, `max_total_intents`, `max_total_steps`, `max_total_tool_calls`,
  `max_concurrency`, `max_no_progress_rounds`, `stop_on_worker_failure`, `planner_tools`,
  `max_planner_steps_per_round`, `max_planner_tool_calls_per_round`, `max_plan_chars`,
  `max_run_seconds`, `planner_round_timeout_s`, `request_timeout_s`, `finalize_reserve_s`.
- `ObjectiveSpec(objective, scope=ScopeSpec(), constraints=RunConstraints(), metadata={})`
- `IntentTask(id, intent, task, instructions, tools, max_steps, max_tool_calls, target="", rationale="")`
- `PlannerAction`: `continue | complete | abort`
- `PlannerDecision(round_index, action, summary, intents=(), stop_reason="", planner_steps=1, planner_tool_calls=0, permission_requests=())`

### State, vulnerabilities, snapshots, and lifecycle (`src/base_harness/types.py`)

- `ExplorationState`: tracks `round_index`, `steps_used`, `tool_calls_used`,
  `planner_steps_used`, `planner_tool_calls_used`, `intents_executed`,
  `no_progress_rounds`, `decisions`, `summaries`
  (`IntentExecutionSummary` with redacted `ToolActivitySummary` previews), `assets`
  (`DiscoveredAsset`), `nodes` (`ExplorationNode`), `edges` (`ExplorationEdge`),
  `activity` (`ActivityRecord`), and `findings`.
- `EvidenceSnapshot`: immutable snapshot preserving `snapshot_id`, `run_id`, `intent_id`,
  `worker_run_id`, `call_id`, `transaction_id`, `finding_check`, `finding_target`, `note`,
  `field`, `quote`, and `masked_transaction` (copied before `TransactionStore.discard`).
- `VulnerabilityRecord`: tracks `vulnerability_id`, `run_id`, `intent_id`, `worker_run_id`,
  `finding`, `status` (`open | review | passed`), `revalidation_status`
  (`not_run | confirmed | inconclusive | refuted`), and `snapshot_ids`.
- `RunLifecycleStatus`: `queued | running | pause_requested | paused | cancel_requested |
  completed | cancelled | failed` with `.is_terminal` (only `completed`, `cancelled`, `failed`).
  `pause_requested`/`paused` are projected by `RunManager` from the run's `PauseControl`
  onto a queued or running run; see [execution-limits.md §7](execution-limits.md).
- `EngineStopReason`: `planner_completed | verified_goal_achieved | xss_review | planner_aborted | max_rounds | max_total_intents | max_total_steps | max_total_tool_calls | no_progress | worker_failed | planner_error | planner_round_budget | cancelled` 등. 종료 의미와 종료 코드는 [실행 한도](execution-limits.md#6-결과-중단-사유-목표-결과-종료-코드)를 따른다.
- `EngineEvent` & `EventPage`: ordered events with monotonic `seq` (1..N), `ts`, `run_id`,
  `event` (`EngineEventType`), `round_index`, `intent_id`, `worker_run_id`, `data`, and
  cursor pagination (`next_cursor`, `has_more`).
- `RunSnapshot`: live UI-ready status snapshot (`active_intent_ids`, counts, `last_event_seq`,
  `stop_reason`, `error`, `out_dir`).
- `EngineRunResult`: final run result with `completed` property (`True` when
  settlement confirms `objective_outcome == achieved`, including a verified XSS execution goal).

### Manager & Harness API (`src/base_harness/engine/`, `src/base_harness/app.py`)

```python
from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.types import ObjectiveSpec, RunConstraints, ScopeSpec

harness = Harness(HarnessConfig.from_env(provider_file="providers/basalt.json"))
spec = ObjectiveSpec(
    objective="Discover endpoints and check security headers",
    scope=ScopeSpec(allowed_hosts=("127.0.0.1:8080",)),
    constraints=RunConstraints(max_rounds=4, max_concurrency=2),
)

# Synchronous iterative run:
result = harness.run_iterative(spec)

# Or framework-independent RunManager for UI / server control:
manager = harness.create_manager(max_concurrent_runs=4)
snap = manager.start_run(spec, background=True)
page = manager.get_events(snap.run_id, after_seq=0, limit=50)
final = manager.wait(snap.run_id)
artifacts = manager.get_artifacts(snap.run_id)
manager.shutdown()
```

- `RunManager` methods:
  - `start_run(spec, *, run_id=None, out_dir=None, background=False) -> RunSnapshot`
  - `run(spec, *, run_id=None, out_dir=None) -> EngineRunResult`
  - `wait(run_id, *, timeout_s=None) -> RunSnapshot`
  - `get_snapshot(run_id) -> RunSnapshot`
  - `list_runs(*, status=None) -> tuple[RunSnapshot, ...]`
  - `cancel_run(run_id, *, reason="cancelled by caller") -> RunSnapshot`
  - `get_events(run_id, *, after_seq=0, limit=None, intent_id=None) -> EventPage`
  - `get_state(run_id) -> ExplorationState`
  - `get_result(run_id) -> EngineRunResult | None`
  - `get_artifacts(run_id) -> Mapping[str, Any]`
  - `export_run(run_id, fmt: ExportFormat) -> ExportArtifact`
  - `shutdown(*, wait=True) -> None`

## Extension points & deferred target components

| Target Component | Status | Boundary / Notes |
|---|---|---|
| `IntentPlanner` / `Planner.decide` | Implemented | Supports `planner_tools` via `RestrictedCatalog` + `RestrictedExecutor` + `DefaultToolExecutor` + `DefaultPolicyGuard` |
| `IntentWorker` / `_LoopIntentWorker` | Implemented | Reuses `AgentLoop`, `JsonlEventLog`, `TransactionStore`, `PatternOutputGuard`, `write_reports` |
| `ExplorationEngine` & `RunManager` | Implemented | Bounded rounds, global budget reservation (planner + concurrent workers), concurrency, cooperative cancellation, no-progress guard, redacted cursor events, defensive immutable copies |
| External Proxy Traffic Capture | Deferred | Per-run `TransactionStore` captures HTTP tool traffic; an external MITM proxy daemon is not included |
| `VulnerabilityRevalidator` (`protocols.py`) | Extension Contract | Optional hook invoked per recorded `VulnerabilityRecord` + `EvidenceSnapshot`s; no concrete revalidator shipped |
| `RunExporter` (`protocols.py`) | Extension Contract | Built-in `JSON` and `MARKDOWN` engine reports work; `CSV` and `EVIDENCE_ZIP` raise `NotImplementedError` unless a `RunExporter` is injected |
| Web/HTTP UI server | Deferred | `RunManager` provides the framework-independent state/event/artifact boundary; HTTP/WebSocket handlers are intentionally omitted |
| Shell / MCP / Skill runners | Deferred | Any new tool can be injected via `ToolSpec` into `Harness(..., tools=...)` without planner or engine changes |

## Ownership, concurrency, and cancellation limitations

Time budgets, cancellation grace, abandoned threads, and the wall-clock bound are specified in
[execution-limits.md](execution-limits.md) (§3, §7); the bullets below keep only planner-specific detail.

- **State & run isolation:** Each `RunManager` run owns its own `_ManagedRun` lock,
  `CancellationToken`, monotonic event sequence (`engine.events.jsonl`), output directory,
  scoped `DefaultPolicyGuard` / `ApprovalLedger`, and `TransactionStore` (when using default tools).
  Within a run, each worker runs with its own `worker_run_id`, conversation, and `evidence_ids`,
  preventing cross-intent evidence citation in `report_finding`. Shared `ModelClient`,
  `ToolCatalog`, `PolicyGuard`, and `ToolExecutor` implementations must be thread-safe when
  `max_concurrency > 1` or concurrent runs execute (`OpenAICompatClient`, `ScriptedClient`,
  `TransactionStore`, and `ApprovalLedger` synchronize shared state with `threading.Lock`).
- **Defensive immutability & UI event redaction:** `RunSnapshot`, `EngineEvent`,
  `ExplorationState`, `EvidenceSnapshot`, `EngineRunResult`, and `RunManager` query methods
  freeze nested mappings and return deep copies so callers cannot mutate engine internals.
  UI `EngineEvent` payloads and `ToolActivitySummary` previews mask secret headers/keys
  (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `Bearer`/`Basic`, `token`/`secret`)
  and bound raw string lengths (`redact_event_data`).
- **Global budget reservation:** Planner round costs (`planner_steps_used`,
  `planner_tool_calls_used`) count toward `max_total_steps` and `max_total_tool_calls`.
  For totals of at least 2, one step is reserved for the optional tool-free terminal
  assessment after a limit stop. A total of 1 allows a planner decision only. A planner
  without `finalize` leaves the reserved step unused. The
  assessment returns a concise summary and `achieved` or `incomplete` based on existing
  results; unsupported or legacy text-only assessments default to `incomplete`.
  Before launching a concurrent worker batch, `ExplorationEngine` validates and reserves
  each scheduled `IntentTask`'s worst-case `max_steps`/`max_tool_calls` against remaining
  global budgets, preventing parallel workers from overshooting aggregate caps.
- **Cooperative cancellation & daemon-thread timeout residual limitation:** `cancel_run()`
  immediately marks non-terminal runs `CANCEL_REQUESTED` and sets `CancellationToken`.
  Queued tasks never started by the pool transition directly to `CANCELLED`; running tasks
  remain `CANCEL_REQUESTED` until owned orchestration stops and artifacts settle.
  Blocking I/O inside a running handler or model call is not forcibly terminated; abandoned
  threads are described in [execution-limits.md §7](execution-limits.md). Terminal status
  (`COMPLETED`, `CANCELLED`, `FAILED`) means orchestration stopped and artifacts were finalized,
  not that external side effects of an abandoned tool call were stopped.
- **Terminal status preservation:** Once a run reaches `COMPLETED`, `CANCELLED`, or `FAILED`,
  subsequent `cancel_run()` calls preserve that terminal status without mutating it.
- **Stable no-progress semantics:** Progress is evaluated from new findings
  `(check, verdict, target, reason_code, title)`, captured transactions, new `DiscoveredAsset`
  `(kind, value)`, new `OK` tool observations `(tool_name, target, preview)`, or novel
  `(target, final_text)` conclusions. Worker `max_steps`/`max_tool_calls` termination does not
  cancel evidence already collected; it is recorded separately in `incomplete_work`. A candidate
  with no new evidence is exposed to the next planner call in `failed_candidates`, with its failure
  reason and guidance to switch. Different fallback candidates do not accumulate one shared
  no-progress streak; only a repeated semantically identical ineffective action reaches
  `max_no_progress_rounds` (`EngineStopReason.NO_PROGRESS`).

## Intent-lineage planner view: ledger folding and the minimal-context retry (Iteration 29)

Applies only to `context_mode="intent_lineage"`; legacy payloads are not touched.

- **Who folds what.** After `LineagePayloadBuilder.decide_payload` has built the decide payload,
  `build_decision_messages` passes it through `planner/ledger_folding.fold_planner_ledger`. The
  pass reads only that payload plus the IDs the caller pins. It never reads or writes the
  `IntentContextStore`, the snapshot or the `LineageHandoff`: every record stays stored,
  archived in `run.sqlite3` and citable through `prior_intent_refs`. Only the text the planner
  model reads changes. The finalize payload is not folded.
- **Window.** A card of the last 5 rounds (`round >= round_index - 5`) keeps its bytes. An older
  card also stays full when it is unresolved (a REVIEW outcome, a blocker, not clean, skipped or
  with omitted outcomes, and no later settled card of the same subject and profile) or pinned:
  an intent of an open `required_work` entry, an overlay record, a `pinned_facts` blocker or
  REVIEW matrix row, `incomplete_work`, `worker_budget_stops`, `failed_candidates`, an
  unassessed or REVIEW input candidate, a BOLA candidate that is not `attempted` or
  `out_of_scope`, a SQLi queue unit whose last verdict is not PASS or FAIL or whose path template
  still shows more than one parameter (the verdict is per template, and the card label is where
  the planner reads which parameter an intent tested), and per account the latest intent with a
  successful login.
- **Compact row.** Every other older card becomes `{id, round, profile, subject, end,
  folded: true, pass, fail}` (plus `review`, `vis`, `skip`, `attempt` when they are not the
  default) at the card's position in `intent_ledger`, so `intent_ledger_total` and the
  compaction identities hold. At most 128 compact rows keep their ID; older ones merge into one
  `rollup` row of the compaction ladder's shape. `folded_completed` (after
  `intent_ledger_total`) carries the totals and the sentence that explains the rows to the
  model. A payload in which nothing folds is byte-identical to the unfolded one.
- **Minimal-context retry.** When a planner model call of a lineage round is refused
  (`finish_reason=refusal`, or a non-retryable `ModelError` carrying a provider content-filter
  code or message; `iterative.is_model_refusal`), `Planner._decide` rebuilds the round's state
  message once with `minimal_context=True`: every card folded, overlay records moved to their
  omitted counts, findings reduced to their structured keys and prior decision summaries cut.
  The retry is the next ordinary attempt and model step of the round, so it needs one of each
  left (`_MAX_DECISION_ATTEMPTS`, `max_planner_steps_per_round`) and extends neither. The
  system prompt, host briefs, decision validation, approvals and tool policy are the same. The
  planner records a `guard` event with `kind=planner_minimal_context_retry`,
  `scope=planner`, `attempt`, `error`, `retrying`, `payload_chars_before` and
  `payload_chars_after` (or `rebuild_error`); the kind string is a log value. A second
  refusal, or a minimal payload that is not smaller, ends the round as before: a
  `PlannerRefusalError` stays terminal for the engine.
- **Not verified.** Scripted models only (`tests/test_planner_context_folding.py`). Whether a
  real provider accepts the minimal payload after refusing the full one has not been measured.

## Cross-round planner conversation for session-resuming models (Iteration 35)

Applies only to a planner model that declares `resumes_sessions`
(`protocols.model_resumes_sessions`; today `ClaudeCliClient` and its exchange-capture
wrapper) in a round without `planner_tools`. Every other model is sent the same two messages
as before, with no `prompt_cache_key`.

- **Why.** `ClaudeCliClient` resumes a CLI session (`--resume`) only when a call extends the
  previous call's messages plus its reply, and it scoped sessions to the calling thread. Each
  planning round built a new `[system, user(whole state)]` pair, and the engine runs each
  round on a new thread, so every round started a new session and wrote the whole state to
  the provider's prompt cache again. In run
  `bank-full-checklist-mythos-qwen4-opus-hybrid-19751271` the private exchange log shows 45
  rounds with `--session-id` and 44 KB to 555 KB of stdin, and `--resume` only for the four
  same-round correction turns.
- **Who builds what.** `Planner.decide` opens a `RoundTurn` on the planner's
  `PlannerRoundSession` (`planner/round_session.py`). `build_decision_messages` still builds
  the whole state of the round (the *snapshot*); nothing in the payload builders, the lineage
  transform, ledger folding or redaction changed. `RoundTurn.start` then decides what the
  round sends first: the snapshot, or the previous round's messages, the decision text the
  model returned, and one user message `{"planner_state_update": {round_index,
  previous_round_index, how_to_read, changes}}`. `changes` comes from
  `planner/round_delta.state_delta(previous payload, this payload)`; `how_to_read` is
  `prompts/planner/round_update.md`. Every request of a run carries
  that run's own `prompt_cache_key="planner-<random>"`, which is what lets the CLI client find
  the session from another thread. The key is created per run, never per planner: two runs
  that share a `Planner` (and a client) keep separate conversations and never resume or
  delete each other's sessions. A planner keeps the conversations of its 8 most recently
  planned runs (`MAX_RUNS`).
- **What the model has read equals what the host validates.** A change list is sent only after
  `apply_state_delta` rebuilt the new payload from the old one exactly. Records with an
  identity field (`id`, `*_id`, or another unique short field such as `round_index`) are
  addressed by it; lists without one change by appended items or by `splice` positions.
  Decision parsing, validation, salvage and the ID checks still read the whole payload of the
  round, never the update.
- **When the round is a snapshot again.** No accepted previous round of this run; a different
  system prompt; a round that is not the one right after the accepted round; the engine's
  record of the previous decision (`state.decisions[-1]`: its round, action, summary, intent
  IDs; an older round's identical record does not count) differs
  from the decision the planner returned, or there is none (the engine records the effective
  decision, so a budget fit or a lineage admission that dropped intents, a discarded decision
  and a round asked again all end here); the client no longer keeps the run's session
  (`protocols.model_holds_session`: the CLI compacted it, a call on it failed, or newer
  sessions replaced it); the new state no longer carries some value of a field whose name contains `guidance` that
  the previous state had; the round uses `planner_tools` (the run's kept sessions are released
  then); the call names no run (no state `run_id` and no `run_id` argument: such calls get no
  conversation and no `prompt_cache_key`, so unrelated callers never share one); 8 rounds already extended the same snapshot (`MAX_DELTA_ROUNDS`); a change list
  longer than half the state; a continued conversation over 60% of the input budget
  (`SESSION_BUDGET_SHARE`); the previous round's snapshot was compacted to fit; any request of
  the previous round was a compacted projection; the previous round used the minimal-context
  retry, ended on a salvaged decision or an error, or was abandoned at its deadline (a round
  that begins while the previous `decide` has not returned).
- **Inside a round.** Correction turns after a rejected decision, the frontier-gate re-prompt
  and the truncation nudge are appended as before and stay in the conversation the next round
  extends. Before any compaction of a continued round, proactive or after a provider
  context-limit error, `PlannerContextRecovery.rebase_session` swaps the earlier rounds for
  the round's snapshot in place and keeps what the round appended; compaction and
  `reproject_initial_user` therefore only ever see the two-message form. A rebase after a
  context-limit error does not spend one of the round's reactive compactions. The
  minimal-context retry rebases first, so it replaces this round's state message.
- **Guidance that is taken back.** The update text (`round_update.md`) says that a field
  applies only while it is part of the state. The host does not rely on that for
  instructions: the values of every `*guidance*` field, at any depth and one per item when
  the field is a list, are compared by content and field name between the previous and the
  new state (`round_delta.marked_values`). When any is missing from the new state, whether
  removed or replaced by another, also in the same list slot, the round is a snapshot, so the
  revoked text is in nothing the model is sent. Only added guidance is sent as an update.
- **Host briefs after the state.** `Planner._decide` writes some of a round's instructions as
  user messages after the state message, outside the payload (a BOLA case, a discovery stage,
  a lead that remains REVIEW). It passes them to `RoundTurn.start(instructions=...)`, which
  sends them last in either form and keeps them with the accepted round. The next round is a
  snapshot when it does not repeat every brief of the round it extends (one withdrawn or
  reworded), so a withdrawn brief is never left in the conversation. A brief added this round
  is sent after the update.
- **What the CLI client does with it.** A matching call resumes; a call that does not extend
  the kept session (the truncation nudge, a lost transcript) sends the conversation as the
  planner holds it in a new session and deletes the stale one. A kept session always holds
  exactly what was sent and answered: when the CLI's event stream of a call contains a
  `compact_boundary` event, the reply is used but the session is dropped and its transcript
  deleted (`holds_session` is then False, and the next round is a snapshot). Whenever a run
  starts again from a snapshot, at round start or by a rebase inside a round, the planner
  calls `release_sessions(prompt_cache_key)`, which deletes the transcripts of the
  conversation it replaces; `_take_session` alone cannot, because the new first message
  differs. A call that is still running when its key is released (an abandoned round)
  deletes its session when it returns instead of keeping it. The exchange log records each request as it
  was sent, so a resumed round's `request_body` holds only the update.
- **Expected effect.** Replaying the 45 recorded round states of the run above through
  `state_delta` (every change list rebuilt the next state): later updates are 6-12% of the
  state, and with the limits above 5 of 45 rounds send a snapshot. Counted in request bytes,
  87% of the planner input would be read from the session instead of 7% (the run reported
  8.9% in tokens), and the bytes written fresh fall from 15.9 MB to 3.4 MB.
- **Stateless Responses clients (Iter42, opt-in).** A provider file with `cross_round_delta:
  true` (`api_format` `openai_responses` only; default off in every checked-in file) makes
  `OpenAICompatClient` declare `replays_transcript`. The same conversation is then sent whole
  with every request, so the provider's prefix cache can reuse the previous request and reply.
  Differences from the CLI path: no per-run `prompt_cache_key` (the file's static key, if any,
  is kept); at most `cross_round_delta_rounds` (default 4) rounds per snapshot; a snapshot
  again when the conversation would exceed 2× the round's snapshot (`MAX_REPLAY_GROWTH`); and
  one `guard` event `kind=planner_round_shape` (`request`, `projected`, `mode`
  `snapshot`|`delta`, `delta_rounds`, `prefix_chars`, `total_chars`) per HTTP send the
  client reports (`OpenAICompatClient.observe_sends`), adapter retries included, also in
  rounds without a run ID. A request refused before sending (deadline preflight, an OAuth
  token not obtained, a deadline ending in the retry backoff) has no event. See
  `docs/engineering/iter42-planner-replay.md`.
- **Not verified.** The synthetic CLI and scripted models only
  (`tests/test_planner_round_session.py`, `tests/test_planner_round_delta.py`). The cache hit
  rate a real provider reports, and how well a real model plans from update turns, have not
  been measured. A round with `planner_tools` is not continued: its tool list and reply mode
  change within the round, and each change starts a new CLI session. Whether the CLI prints
  `compact_boundary` in `-p --output-format stream-json` output exactly as the test stream
  does was taken from the event's documented shape, not from a real compaction.
- **Independent review.** Astra 6.2 (`high`) reviewed `5d84591..fc6d01e` (implementation) and
  blocked on four findings; all four are addressed in `bac8dc7`. The re-review of
  `bac8dc7` passed those and named five edge cases, addressed in the commit after it, which
  has not been reviewed again: guidance replaced in the same list slot; a running call that
  kept its session after a release; no release when a run switches to `planner_tools`; an
  older round's identical decision record accepted as the previous round's; calls without a
  run ID sharing one scope.

  | Finding | Change |
  |---|---|
  | A CLI `compact_boundary` left the planner extending a compacted session | The client drops such a session; the planner asks `holds_session` before it continues |
  | One `prompt_cache_key` per planner let two runs share a client scope | Conversation and key are per run |
  | `round_update.md` said earlier guidance still applies after its field was removed | Text corrected; a removed guidance field forces a snapshot |
  | The conversation advanced on a decision the engine might not record as made; a routine rebase left the old transcript | Continued only when the engine's record matches; superseded sessions are released |

## Worker retry requests and the bounded retry queue (ENH-01, Iteration 37)

One module owns the contract: `src/base_harness/retry_requests.py`. It is pure; every user
below calls it and none re-implements a rule.

- **Why.** A worker's `REVIEW` covered two outcomes: a blocker no retry changes (a WAF block, a
  missing capability) and work a changed condition would finish (budget ran out before the
  baseline, wrong profile, expired session, missing precondition). The planner had to read the
  difference from prose and often left the second kind unfinished.
- **Who records the request.** The worker, through `report_review` or `report_finding` with
  verdict `REVIEW`: `retry_requested=true`, `retry_reason` (`budget_exhausted`,
  `wrong_profile`, `auth_expired`, `precondition_missing`) and an optional `retry_hint`
  (`recommended_profile`, `min_tool_calls` 1..1000, `min_steps` 1..200, `precondition`; closed
  identifiers and bounded integers only, so a hint cannot carry a secret or free text). The
  tool refuses invalid metadata and records nothing. A request is recorded as a
  `types.RetryRequestFinding`, a subclass that adds the three fields; a report without a
  request stays a plain `Finding`. `Finding` itself gains no field because verifier tools and
  the loop compare `dataclasses.asdict(finding)` with stored bytes. The fields are not part of
  the public report-v2 finding (`report/json_reporter.PUBLIC_FINDING_FIELDS`); they appear in
  the worker `finding` event and in the planner's `findings`.
- **Who derives the queue.** `build_retry_ledger(state.decisions, state.summaries, caps,
  assessed=...)` recomputes the ledger from the recorded decisions and worker summaries each
  time it is needed; nothing is stored. The planner and the engine pass the same
  `assessed_verdicts(round_input)` (the round snapshot's assessed outcome facts; `None` for a
  run without an assurance policy, where the worker's own verdict applies). A request is
  `active`, `retried` (an intent whose `retry_of` names it has run), `resolved` (a decided,
  and in an assurance run host-admitted, PASS or FAIL for the same target and check, from any
  worker including a later finding of the requesting worker's own summary) or
  `cap_exhausted`. Every dispatched retry is charged to both caps: one that ran, even when a
  same-round sibling settled its source first, and one whose worker raised (an
  `incomplete_work` entry with reason `worker_error`; its request stays open, since it
  produced no answer). A retry that was scheduled but never started spends nothing.
- **Unlinked repeats.** An intent carries no check, and a planner names a parameter only in
  its text, so the host cannot tell before dispatch which (target, check) key a new intent
  will report on. Two rules follow, so that independent work on the same URL (another
  parameter, another check) is never refused:
  - Before dispatch, only a repeat of a whole work order is refused. `work_identity(task)` is
    the normalized target, the `profile_id`, the intent, task and instruction text (whitespace
    folded, case kept: `userId` and `userid` differ) and the host selectors (`inputs`,
    candidate IDs, `xss_chain`); IDs, budgets and links are not part of it. An identity is
    fenced only by the disclosed requests its own attempts made, never by another request on
    the same key. In lineage mode an intent without `retry_of` with
    the identity of an attempt on a key that has an open, disclosed request is refused
    `retry_unlinked` (link it). One on a key whose disclosed requests were retried without a
    new request, or ran out of retries, is refused `retry_work_closed` (the REVIEW is final).
    A key whose latest event is a decided outcome refuses nothing. A request the round
    withholds fences nothing, so the planner is never refused for a request it cannot see.
  - After dispatch, an intent without `retry_of` scheduled after a request, whose findings
    report on the request's key without deciding it, is charged to both caps as a repeat (once
    per undecided key it reports on);
    the request stays open. One that decides the key settles the request and is not charged.
  Legacy mode, whose planner neither sees requests nor writes `retry_of`, keeps its intents.
- **Caps.** `budgets.max_retries_per_reason` (default 1) and `budgets.max_retries_per_target`
  (default 3), each 0..10, counted per logical key `(target, check)`. A retry inherits the key
  of its source, so a chain `wrong_profile -> budget_exhausted -> auth_expired` counts against
  one key even when a worker words the target differently. Once a cap is spent the request is
  a terminal `REVIEW` and leaves the planner's list.
- **What the planner reads.** In `context_mode="intent_lineage"`, once any worker has asked,
  `LineagePayloadBuilder` adds `retry_requests`, `retry_requests_total` and
  `retry_requests_omitted` to `lineage_unresolved`. A row is `{source_intent_id, check,
  retry_reason, retry_hint, retries_left: {reason, target}}`. Only active requests are listed;
  a row is omitted and counted when its source is not a visible record of the round's snapshot
  (a tombstone or a private document) or an identifier is excluded; an excluded check is
  shown as `other`. The rows come from `retry_projection(ledger, round_input)`, which both
  `retry_of` gates use: a `retry_of` naming a withheld request or any intent the round does
  not show as a record is refused `retry_source_unknown` (also when that intent asked for
  nothing), so admission accepts exactly what egress could show and tells nothing about
  hidden intents. A run in which no worker asked keeps the earlier
  four keys, so its payload bytes are unchanged. Legacy mode has no projection.
- **Where a hint is not.** The planner's raw `findings` (and `prior_summaries` findings) drop
  `retry_hint`; `retry_requested` and `retry_reason` stay. Worker-result masking drops a
  hint value that is a known secret (the closed grammar cannot hold a masked value). The
  public vulnerability export (`report/exporter.py`) drops all three retry fields.
- **`retry_of` versus a follow-up intent.** `IntentTask.retry_of` (lineage decision schema
  only; the intent ID is still new) means the same target and check again under a changed
  condition. `check_retries` refuses it unless it names an active request, a cap remains, the
  target is unchanged and the condition the reason names changed: a larger `max_tool_calls` or
  `max_steps` for `budget_exhausted` (compared after the `min_intent_*` floor) that also
  reaches the request's hint floor (`budget_floor`: each `retry_hint.min_tool_calls` /
  `min_steps` the worker listed, capped at the planner's per-intent maximum `LoopLimits`, so
  it is always reachable; a caller that knows no per-intent maximum applies the hint as listed
  and the engine's post-fit check compares it with what the run can give), another
  `profile_id` for `wrong_profile`, a new `depends_on`, `prior_intent_refs` (a reference to
  the source alone does not count), `discovery_ids`, input or candidate for `auth_expired`
  and `precondition_missing`; removing a link the source had is not a change. Targets are
  compared normalized. Work that must first produce a precondition is an ordinary intent
  linked by `depends_on` / `prior_intent_refs`; it carries no `retry_of` and spends no retry.
- **Who enforces.** `validate_decision_payload` reports a refusal by position and code
  (`retry_of rejected for intents[<i>]: <code>. <hint>`), so the planner model can correct the
  decision in the same round. The engine applies the same check to every planner
  (`without_rejected_retries` in `engine/runtime.py`): a refused retry is skipped with reason
  `input_unavailable` and `incomplete_work.detail = retry_of:<code>`; two consecutive rounds
  that proposed only refused retries end the run as an incomplete planner completion. When a
  refused retry owned a permission request, the lineage admission's `current_requests` (the
  original index of each request position) is remapped with the filter's `kept_requests` and
  the refused intents are recorded as removed, so grants and the grant fence keep their
  original indexes. After `fit_intents_to_budget` the engine checks each retry again with
  `unchanged_retries`: a retry whose budget the fit clamped back to its source's, or below
  the hint floor, is skipped
  the same way, every grant the permission gate gave only to such retries is withdrawn
  through the grant fence (`RoundAdmission.fence_grants_of`; the skip event carries
  `permission_fenced`), and intents the fit dropped are still skipped for `budget`. A
  same-round intent whose `depends_on` reaches a refused intent, directly or through another
  dependent, could never start: it is skipped with it, `input_unavailable` and
  `incomplete_work.detail = retry_of:retry_dependency_refused` (`retry_requests.dependents_of`).
  Before the gate its permission requests are removed with the refused intent's; after the fit
  its grants are fenced the same way, also when the fit itself dropped the dependent for
  budget. A round that goes through permission recovery
  (`_handle_permission_denial`) applies the same post-fit check to every wave it schedules,
  so recovery cannot dispatch a retry the ordinary approval path would refuse, and withdraws a
  grant kept for a later wave once the wave's fit drops its last outstanding owners. An admitted
  retry carries `retry_of` in its `intent_scheduled` event.
- **Not done.** The published report still lists the source intent's interim `REVIEW` next to
  the retry's outcome; settlement is unchanged. `retry_hint.recommended_profile` and
  `precondition` are advice; the two minimums are enforced for `budget_exhausted` only (see
  above). A reworded repeat is not refused before dispatch; it runs
  once and is charged by its findings' key afterwards. Grants are withdrawn only in lineage
  mode, where the admission tracks them. Verified with scripted models and a scripted worker
  only (`tests/test_retry_requests.py`, including the regressions of both reviews); no
  provider run has exercised the fields.

## Pre-Judge final REVIEW sweep (ENH-02, Iteration 38)

The sweep answers one case ENH-01 left open: a worker asked for a retry early, the condition
it named was met later (budget freed, a login ran, a seed was produced), and the planner
declared the run complete without going back. It adds no second queue: a sweep retry is an
ordinary `retry_of` intent checked and charged by the ENH-01 rules above.

- **Who decides there is something to sweep.** `retry_requests.sweep_candidates(ledger,
  projection, facts)`, a pure function: the requests that are `active`, disclosed by the
  round's projection (the planner can name them) and `resolvable`. A terminal `REVIEW` never
  enters the ledger and a retried, resolved or cap-exhausted request is excluded by its
  state. `resolvable(entry, facts)` checks one host fact per reason, from the `SweepFacts` the
  engine builds with `build_sweep_facts`:

  | `retry_reason` | Resolvable when |
  | --- | --- |
  | `budget_exhausted` | the run can still give one intent strictly more steps or tool calls than the source had (remaining run budget, capped at the per-intent maximum) and at least the hint floor |
  | `wrong_profile` | the run's capability snapshot holds a profile other than the source's |
  | `auth_expired` | an intent that finished after the source recorded a successful login and is a shareable record, so the retry can name it in `prior_intent_refs` |
  | `precondition_missing` | a shareable record of a later round than the request exists that the source did not already name |

  A request that is not resolvable is left as its worker reported it.
- **When the engine starts it.** In the `COMPLETE` branch of `engine/runtime.py`, after the
  BOLA/coverage replan check, once per run (a latch), only when all of these hold:
  `context_mode="intent_lineage"` (the legacy schema has no `retry_of`),
  `max_final_review_sweep_rounds > 0`, at least one candidate, and room to finish: the sweep
  rounds plus the round of the closing `COMPLETE` fit in `max_rounds` (the sweep is shortened
  to fit), two intent slots are left (the retry's and one so the closing round can start), the
  candidate check counts one tool call fewer than remain, the step budget covers two planner
  rounds and one worker, and the work deadline has time. Without room the `COMPLETE` is
  terminal as before, so a run that could complete does not end on a limit because of the
  sweep. Candidates are also re-checked against the host's exclusion state read at that moment
  (`LineageHost.exclusion_state`), not only the one the round was issued with: a source or
  hint value excluded while the planner decided is no candidate, and a host that gives no valid
  state starts no sweep. The engine records the triggering decision as `CONTINUE` without a
  `proposed_outcome` and emits `final_review_sweep_started` (`rounds`, `intent_ids` = the
  remaining candidates' source intents).
- **What a sweep round is.** An ordinary planner round with two differences. The planner
  payload carries `lineage_unresolved.final_review_sweep = {"active": true, "round": <1-based>,
  "rounds_left": <sweep rounds after this one>}` beside the unchanged `retry_requests` rows
  (built by `retry_requests.sweep_marker`; the payload builder accepts nothing else). And the
  engine accepts only intents with `retry_of`: any other intent is skipped before the
  permission gate with reason `input_unavailable` and
  `incomplete_work.detail = retry_of:retry_sweep_only`, through the same filter as a refused
  retry, so a permission request owned only by skipped intents is never shown to the operator
  and the lineage admission records the removal; a retry that `depends_on` a skipped intent is
  skipped with it (`retry_dependency_refused`) before the gate, so it holds no grant. The
  budget fit of a sweep round keeps one intent, one step and one tool call for the closing
  round; when nothing fits beside that reserve the sweep ends as `refused_only` and the
  planner is asked again. The planner's own decision validation does not apply the
  retries-only rule; the engine does, for every planner.
- **How it ends.** `final_review_sweep_finished` carries `outcome` and `rounds_used`:
  `rounds_exhausted` (every allowed round started), `planner_completed` (a `COMPLETE` during
  the sweep, which is terminal), `refused_only` (a sweep round proposed nothing the host
  accepts; the remaining sweep rounds are dropped and the round counts toward the shared
  two-in-a-row refused-retry stop) or `run_stopped` (a limit, cancel or error ended the run
  first). After `rounds_exhausted` or `refused_only` planning is ordinary again; the latch
  stays set, so the next `COMPLETE` is terminal even when a request is still open.
- **Outcome.** The `planner_outcome` handed to the settlement is the `proposed_outcome` of
  the terminal `COMPLETE`, never the one that started the sweep. Settlement itself is
  unchanged.
- **Caps and cost.** Sweep retries spend `max_retries_per_reason` / `max_retries_per_target`
  like any retry, and sweep rounds count toward `max_rounds` and every run budget. If the run
  then stops on `max_total_intents`, `max_total_steps`, `max_total_tool_calls` or
  `max_rounds` before the planner declares complete again, and no ordinary round continued
  the run after the sweep, the `COMPLETE` that started the sweep stands: the run ends
  `planner_completed` with that `proposed_outcome` (without the sweep it would have ended
  there). A sweep round that goes through permission recovery keeps the same reserve in every
  recovery wave, and since recovery ends the run, a recovery that completes, is denied or
  leaves work unfinished also ends `planner_completed` with that outcome (the recovery's
  diagnostic stays in the run's error text). A deadline, cancel or error still ends the run on
  its own cause.
- **Not done.** An early `REVIEW` whose worker did not set `retry_requested` is not swept: it
  is not in the ledger. `resolvable` is a filter on host facts, not proof that the retry will
  succeed; `precondition_missing` in particular is satisfied by any later shareable intent,
  because `retry_hint.precondition` is a worker-chosen label the host cannot match. A planner
  whose `decide` does not take the `final_review_sweep` keyword still gets the sweep rounds
  and the engine rule, without the marker. Verified with scripted models and a scripted
  worker only (`tests/test_final_review_sweep.py`); no provider run has shown a planner model
  using the marker.

## Backend extensions added after d3ea043 (2026-11-17)

The earlier target-versus-actual diagrams and deferred-component table above describe the
`d3ea043` baseline. The backend integration now adds concrete implementations; see
[backend implementation review](../reviews/backend-implementation-review.md) for final acceptance status
and [traffic](../api/traffic.md), [Reporter/revalidation](../api/reporter.md), [server/exports](../api/server.md),
and [adapters](adapters.md) for exact supported behavior.

`Harness(..., use_http_proxy=True)` opts default iterative HTTP tools into the local HTTP
forward proxy. Each default iterative run persists masked traffic in `traffic.sqlite3` beneath
its run directory. HTTPS CONNECT traffic is inspected with an ephemeral CA that default tools
trust automatically; custom injected tool handlers must arrange their own capture. Durable
traffic remains searchable after worker memory is discarded.

Manager adds:

- `search_traffic(run_id, **filters)`: scoped, bounded durable queries.
- `update_report(run_id, **options)`: verified evidence binding and a persisted report revision.
- `revalidate_run(run_id, **options)`: fresh supported safe HTTP checks, retained history,
  and fresh immutable snapshots alongside original evidence.

Post-run mutations require settlement, serialize with exports for the same run, preserve run
identity and original snapshots, and append `report_updated` / `revalidation_completed` events.
They do not restart or change the completed engine lifecycle. Revalidation is a deliberately
limited security-header check; unsupported checks are inconclusive. A finding's original
snapshot references remain intact. Run directories require a single owning process/Manager.

`base_harness.server.LocalRunServer(manager)` provides local HTTP run lifecycle/results/artifacts,
traffic/report/revalidation endpoints, and SSE cursor streaming. It has no UI or multi-tenant
authentication; loopback single-user use is the default. Server cancellation retains Manager's
cooperative semantics. The caller owns Manager lifecycle unless explicitly transferred.

`DefaultRunExporter` supports CSV and evidence ZIP as well as JSON and Markdown. ZIP evidence
comes from structured immutable snapshots, never arbitrary raw log files. Subprocess/MCP
adapters own their resources through context managers; the caller retains ownership of adapters
injected as ToolSpecs. Their cwd/environment restrictions are not an operating-system sandbox.

### Planner/worker model split

`HarnessConfig.planner_model` (optional) configures the planner client; `config.model` is the worker
model, and the runtime `WorkerProfile.model` uses it. `profiles/workers/*.json` carry no model settings
(capability contract). Per role R, `run-plan` selects the provider file with: CLI `--R-provider-file` >
CLI `--provider-file` > experiment JSON `R_provider_file` > JSON `provider_file` > env
`LLM_R_PROVIDER_FILE` > env `LLM_PROVIDER_FILE` (see [experiments/README.md](../../experiments/README.md)).
API keys come only from each provider JSON's `api_key_env`, so the roles may use different key variables.
`timeouts.request_s` is one cap shared by both roles; the effective timeout is
`min(provider timeout_s, request_s, remaining deadline)`. Model-exchange key masking covers both roles'
keys only while capture is enabled (`HARNESS_CAPTURE_MODEL_EXCHANGES=1`, the default).
When the planner endpoint is `https://api.openai.com/v1`, the planner client gets a JSON
`response_format` hint (evaluated on the planner config).

### Per-profile worker model routing

Workers may use a different model per capability profile. `HarnessConfig.worker_profile_models`
maps `profile_id` to a `ModelConfig`; each intent's worker model is
`worker_profile_models.get(Intent.profile_id, default worker model)` (`HarnessConfig.worker_model_for`).
The planner prompt never sees per-profile model information (no `spec.metadata`), and the
capability profiles JSON and `CapabilitySnapshot.digest` are unchanged. Model-exchange key
masking covers the keys of all profile clients. Configuration (experiment JSON
`worker_profile_provider_files`, precedence, privacy note) is in
[experiments/README.md](../../experiments/README.md).

### Live provider compatibility and observed-credential masking

For providers supporting JSON mode, a separate planner client may be injected with
`OpenAICompatClient(model_config, response_format={"type": "json_object"})` via
`create_manager(planner_model=...)`. The option is sent only on tool-free requests; unsupported
providers may reject it. Strict local JSON/schema validation remains mandatory. The live backend
example uses this planner-only mode and verifies completion rather than budget termination.

Iterative workers additionally mask exact occurrences of observed credential values (8+ characters)
in outgoing findings, final text, and events. HTTP credential header values are masked in tool
presentation while raw in-memory exchanges remain available for verification. This is not general
secret detection: transformed, unknown, short, or body-only free-text secrets may remain; response
bodies stay model-visible, and single-loop `Harness.run` has only the header presentation change.
See the dated live diagnosis and offline leak regression in [backend-example.md](../api/backend-example.md).
