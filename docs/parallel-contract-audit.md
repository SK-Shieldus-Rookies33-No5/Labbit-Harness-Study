# Iterative Engine, Planner, and RunManager Contract Audit

This audit verifies five concurrency, isolation, and safety contracts across the iterative exploration engine, planner, and `RunManager`.

## Summary Verdict

| # | Contract Area | Primary Modules | Status | Automated Verification |
|---|---|---|---|---|
| 1 | `ScopeSpec` narrowing & wildcard/scheme/widening rejection | [src/base_harness/app.py](src/base_harness/app.py), [src/base_harness/types.py](src/base_harness/types.py) | **Verified** | `test_scope_narrows_policy_and_rejects_widening`, `test_contract_validation_planner_guards_and_manager_error_paths` |
| 2 | Global budget reservation (planner costs + worker pre-reservation) | [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py), [src/base_harness/planner/planning.py](src/base_harness/planner/planning.py), [src/base_harness/planner/iterative.py](src/base_harness/planner/iterative.py) | **Verified** | `test_finite_total_budgets_and_max_rounds_terminate_run`, `test_worker_and_planner_tools_enforce_restrictions_and_policy`, `test_pre_schedule_budget_reservation_blocks_concurrent_overshoot` |
| 3 | UI event/preview redaction & `freeze_mapping`/`deepcopy` immutability | [src/base_harness/types.py](src/base_harness/types.py), [src/base_harness/engine/manager.py](src/base_harness/engine/manager.py), [src/base_harness/app.py](src/base_harness/app.py), [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py) | **Verified** | `test_ui_events_redact_secrets_and_manager_returns_defensive_copies`, `test_evidence_isolation_snapshots_and_concurrent_runs` |
| 4 | Thread safety of `OpenAICompatClient`, `ScriptedClient`, `TransactionStore`, `ApprovalLedger` | [src/base_harness/model/openai_compat.py](src/base_harness/model/openai_compat.py), [src/base_harness/model/scripted.py](src/base_harness/model/scripted.py), [src/base_harness/tools/transactions.py](src/base_harness/tools/transactions.py), [src/base_harness/policy/approvals.py](src/base_harness/policy/approvals.py) | **Verified** | `test_model_clients_thread_safety_under_concurrency`, `test_evidence_isolation_snapshots_and_concurrent_runs`, `test_concurrent_runs_isolate_approval_ledger_and_builtin_exports` |
| 5 | Semantic no-progress detection | [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py), [src/base_harness/app.py](src/base_harness/app.py) | **Verified** | `test_no_progress_protection_stops_stalled_rounds`, `test_no_progress_with_repeated_ok_tool_observations` |

---

## 1. `ScopeSpec` Narrowing and Wildcard/Scheme/Widening Rejection

- **Contract definition:** `ScopeSpec` in [src/base_harness/types.py](src/base_harness/types.py) (`L404-L423`) validates that `allowed_hosts`, `allowed_paths`, and `target_urls` are sequences of non-blank strings and normalizes them into stripped tuples.
- **Pre-execution enforcement:** `_scoped_policy(base, scope)` in [src/base_harness/app.py](src/base_harness/app.py) (`L448-L499`) is invoked prior to execution in `Harness.decide` (`L278`), `Harness.run_iterative` (`L304`), and `Harness._build_engine` (`L374`, covering `RunManager` runs).
- **Host syntax & coverage (`_parse_scope_host`, `_host_covered_by` at `L410-L441`):**
  - Rejects empty entries, wildcards (`*`), URL schemes (`://`), userinfo (`@`), paths/queries/fragments (`/`, `?`, `#`), and whitespace in `scope.allowed_hosts` with `PlannerError`.
  - `_host_covered_by` requires a matching lowercase hostname in `base.allowed_hosts` where `allowed.port is None` or `allowed.port == port`. A portless scope entry cannot widen a port-restricted base policy host, and any uncovered host raises `PlannerError("scope host ... is outside configured allowed_hosts")`.
- **Target URL validation & implicit host narrowing (`L458-L485`):**
  - Rejects wildcards (`*`), schemes outside `{"http", "https"}`, missing hostnames, and embedded credentials (`username`/`password`) in `scope.target_urls` with `PlannerError`.
  - Infers default ports (`80`/`443`) when omitted, verifies coverage against the effective `allowed_hosts`, and formats entries via `_format_host_port` (`[ipv6]:port` or `host:port`).
  - When `scope.allowed_hosts` is empty, `allowed_hosts` is narrowed to `tuple(target_hosts)` (`L484-L485`), blocking sibling hosts that were present in `base.allowed_hosts` but omitted from `target_urls`.
- **Path validation & narrowing (`L487-L496`):**
  - Rejects wildcards (`*`) in `scope.allowed_paths` and resolves paths via `Path.resolve()`, requiring `resolved.is_relative_to(root)` for at least one resolved root in `base.allowed_paths`; otherwise raises `PlannerError`.

---

## 2. Global Budget Reservation (Planner Round Costs & Concurrent Worker Pre-Reservation)

- **Pre-round remaining budget checks:** `ExplorationEngine.run` in [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py) (`L220-L235`) computes `rem_intents`, `rem_steps`, and `rem_tools` by subtracting both used (`acc.intents_executed`, `acc.steps_used`, `acc.tool_calls_used`) and reserved (`acc.reserved_intents`, `acc.reserved_steps`, `acc.reserved_tool_calls`) counters from `constraints.max_total_*`, terminating with `MAX_TOTAL_INTENTS`, `MAX_TOTAL_STEPS`, or `MAX_TOTAL_TOOL_CALLS` when exhausted.
- **Planner round cost capping & deduction:**
  - `ExplorationEngine.run` (`L246-L268`) caps `max_planner_steps_per_round` to `min(constraints.max_planner_steps_per_round, rem_steps)` and `max_planner_tool_calls_per_round` to `min(constraints.max_planner_tool_calls_per_round, rem_tools)`, and passes `remaining_steps=max(0, rem_steps - 1)` to reserve the mandatory planner decision step upfront.
  - `Planner.decide` in [src/base_harness/planner/planning.py](src/base_harness/planner/planning.py) (`L219-L259`) executes `run_planner_conversation` in [src/base_harness/planner/iterative.py](src/base_harness/planner/iterative.py) (`L234-L302`) to obtain `(content, planner_steps, planner_tool_calls)`, deducts the actual planner steps and tool calls into `post_steps` and `post_tools` (`L229-L248`), and validates the decision via `validate_decision_payload` (`L424-L429`).
  - `_RunAccumulator.record_decision` in [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py) (`L688-L694`) immediately adds `decision.planner_steps` and `decision.planner_tool_calls` to `planner_steps_used`, `planner_tool_calls_used`, `steps_used`, and `tool_calls_used`.
- **Post-decision guard & concurrent worker pre-reservation (`L314-L342`, `L497-L498`, `L654-L663`):**
  - After recording the planner decision, the engine recomputes `post_rem_intents`, `post_rem_steps`, and `post_rem_tools` and verifies `planned_intents <= post_rem_intents`, `sum(item.max_steps) <= post_rem_steps`, and `sum(item.max_tool_calls) <= post_rem_tools` (`L324-L339`), failing with `EngineStopReason.PLANNER_ERROR` before any worker starts if a custom `IntentPlanner` overshoots.
  - `acc.reserve(planned_intents, planned_steps, planned_tools)` (`L341`) pre-reserves the aggregate worker budgets prior to submitting workers to `ThreadPoolExecutor`.
  - After worker completion, `acc.release_reservation(1, item.max_steps, item.max_tool_calls)` (`L498`) releases each intent's reservation while `acc.record_summary` (`L714-L718`) commits actual `summary.steps`, `summary.tool_calls`, and `intents_executed += 1`.

---

## 3. UI Event/Preview Redaction and `freeze_mapping`/`deepcopy` Defensive Immutability

- **UI event & preview redaction:**
  - `redact_event_data` in [src/base_harness/types.py](src/base_harness/types.py) (`L346-L398`) masks mapping keys in `_SECRET_KEY_NAMES` (`authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `api_key`, `apikey`, `password`, `passwd`, `secret`, `token`, `access_token`, `refresh_token`, `client_secret`), masks `{"name": ..., "value": ...}` header mappings matching `_SECRET_HEADER_NAMES`, scrubs inline `Bearer`/`Basic` tokens (`_BEARER_RE`) and raw header lines (`_HEADER_LINE_RE`), and truncates strings at `max_str_chars` (`400` default).
  - Applied in `ExplorationEngine.run` (`emit` in [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py) `L174`), `_ForwardingEventSink.emit` in [src/base_harness/app.py](src/base_harness/app.py) (`L526-L556`, stripping raw model output/tool arguments and bounding worker previews to `240` chars), `_summarize_worker` in [src/base_harness/app.py](src/base_harness/app.py) (`L705`, bounding `ToolActivitySummary.preview` to `300` chars), and `RunManager.cancel_run` in [src/base_harness/engine/manager.py](src/base_harness/engine/manager.py) (`L220`).
- **Recursive mapping immutability (`freeze_mapping`):**
  - `_FrozenDict` and `freeze_mapping` in [src/base_harness/types.py](src/base_harness/types.py) (`L309-L344`) recursively convert nested mappings to read-only `_FrozenDict` instances, sequences to `tuple`, and leaf values via `copy.deepcopy`, raising `TypeError("mapping is immutable")` on mutation while remaining compatible with `json.dumps`, `dataclasses.asdict`, and `copy.deepcopy`.
  - Applied in `__post_init__` on `ObjectiveSpec.metadata` (`L496`), `ExplorationNode.metadata` (`L586`), `EvidenceSnapshot.masked_transaction` (`L649`), `EngineEvent.data` (`L760`), `WorkerExecutionArtifact.reports` and `.masked_transactions` (`L813-L814`), `EngineRunResult.worker_artifacts` and `.reports` (`L838-L839`), and in `RunManager.get_artifacts` ([src/base_harness/engine/manager.py](src/base_harness/engine/manager.py) `L300`).
- **Defensive `copy.deepcopy` in `RunManager`:**
  - `start_run` (`L168`, `L171`), `wait` (`L191`), `get_snapshot` (`L194`), `list_runs` (`L199`), `cancel_run` (`L209`, `L253`), `get_events` (`L271`), `get_state` (`L288`), and `get_result` (`L293`) in [src/base_harness/engine/manager.py](src/base_harness/engine/manager.py) all return `copy.deepcopy(...)` under lock so external callers cannot mutate internal run state.

---

## 4. Thread Safety of `OpenAICompatClient`, `ScriptedClient`, `TransactionStore`, and `ApprovalLedger`

- **`OpenAICompatClient` ([src/base_harness/model/openai_compat.py](src/base_harness/model/openai_compat.py) `L44-L45`, `L76-L78`, `L102-L127`):** Protects `self._tool_call_ids` with `self._lock = Lock()` inside `_tool_call`, ensuring concurrent workers normalize colliding provider tool-call IDs (e.g., `"call_1"`) into unique `call_<uuid4().hex>` IDs without race conditions.
- **`ScriptedClient` ([src/base_harness/model/scripted.py](src/base_harness/model/scripted.py) `L19-L30`):** Guards `self.calls.append(...)` and `next(self._responses)` under `self._lock = Lock()`, ensuring deterministic call recording and iterator consumption across worker threads.
- **`TransactionStore` ([src/base_harness/tools/transactions.py](src/base_harness/tools/transactions.py) `L66-L107`):** Synchronizes `add`, `get`, `ids`, `records` (returning deep-copied masked records via `mask_record`), `export` (snapshotting run records under lock before file I/O), and `discard` with `self._lock = Lock()`. In addition, `Harness._build_engine` ([src/base_harness/app.py](src/base_harness/app.py) `L375-L379`) creates a dedicated `TransactionStore` per iterative run when default tools are used, and `_LoopIntentWorker` scopes records by `worker_run_id` and discards them in `finally` (`L628-L631`).
- **`ApprovalLedger` ([src/base_harness/policy/approvals.py](src/base_harness/policy/approvals.py) `L38-L72`):** Guards expiration checks (`self._clock()`) and call-budget consumption (`self._used[approval.approval_ref]`) with `self._lock = Lock()`, preventing concurrent workers within a run from double-spending an approval's `max_calls`. Across concurrent runs, `Harness._build_engine` (`L383-L385`) instantiates an isolated `DefaultPolicyGuard(scoped_policy)` per run.

---

## 5. Semantic No-Progress Detection

- **Worker-level completion gate:** `_summarize_worker` in [src/base_harness/app.py](src/base_harness/app.py) (`L722-L728`) and fallback `_ensure_summary` in [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py) (`L584-L586`) set `summary.progressed = True` only when `result.stop_reason is StopReason.COMPLETED` and the worker produced findings, transactions, discovered assets, an `OK` tool activity, or non-empty final text.
- **Engine-level semantic deduplication:** `_RunAccumulator.record_summary` in [src/base_harness/engine/runtime.py](src/base_harness/engine/runtime.py) (`L631-L636`, `L714-L782`) evaluates four novelty signals against run-wide signature sets:
  1. `new_assets`: `DiscoveredAsset` `(kind, value)` not in `_seen_assets` (which is pre-seeded with `("target", url)` from `spec.scope.target_urls`).
  2. `new_observations`: `ToolStatus.OK` activity tuple `(act.tool_name, act.target.strip(), act.preview.strip())` not in `_seen_tool_observations` (ignoring per-call `call_id`s and assistant prose when tools are used).
  3. `new_findings`: `Finding` signature `(check, verdict.value, target, reason_code, title)` not in `_seen_finding_signatures`.
  4. `novel_text`: Only when `not summary.tool_activities`, non-empty `(summary.target.strip(), summary.final_text.strip())` not in `_seen_text_signatures`.
- **Stall termination:** `ExplorationEngine.run` (`L367-L375`) resets `acc.no_progress_rounds = 0` when any worker in the round yields `made_progress == True`; otherwise it increments `acc.no_progress_rounds` and stops with `RunLifecycleStatus.COMPLETED` and `EngineStopReason.NO_PROGRESS` upon reaching `constraints.max_no_progress_rounds`.

---

## Verification

- `uv run pytest -q tests/test_architecture.py tests/test_planner.py tests/test_engine.py`: **85 passed**
- `uv run ruff check .`: **All checks passed!**
