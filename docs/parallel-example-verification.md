# Offline Example Verification Report

## 1. Execution Summary

Both offline example entrypoints were executed and inspected without modifying any source or test files:

1. **One-Shot Planner Smoke Test** ([examples/run_planner.py](../examples/run_planner.py)):
   ```sh
   uv run python examples/run_planner.py --out-dir /tmp/parallel-verify-planner
   ```
   - **Exit Code:** `0`
   - **Output Summary:**
     - `scope`: `completed` (`Record authorized hosts and actions.`) — 4 worker events (`seq` `1..4` in `6a2965c534bc42bfadc024f466217466.events.jsonl`), `.json` and `.md` reports, and empty `.transactions.jsonl` (`max_tool_calls=0`).
     - `evidence`: `completed` (`Keep reproducible requests and responses.`) — 4 worker events (`seq` `1..4` in `e11e696e6d864bdf87e58405353839c7.events.jsonl`), `.json` and `.md` reports, and empty `.transactions.jsonl` (`max_tool_calls=0`).

2. **Iterative Exploration & `RunManager` Demo** ([examples/run_iterative.py](../examples/run_iterative.py)):
   ```sh
   uv run python examples/run_iterative.py --out-dir /tmp/parallel-verify-iterative
   ```
   - **Exit Code:** `0`
   - **Output Summary:** `run=bee73758f7b449b2b75ef1f85e59b2fd status=completed stop_reason=planner_completed`, `rounds=3 intents=2 vulns=1 snapshots=1 events=36`, `runs_listed=1`.
   - **Generated Artifacts:** `run.report.json`, `run.report.md`, `engine.events.jsonl`, and isolated worker bundles under `workers/discover_endpoints/` (`f839bb875a554408a4e87efec5747266`) and `workers/inspect_api_headers/` (`e8a7adf8d7a7459896ac8bce9e0d8407`).

---

## 2. Verification of Required Invariants

### (1) Round 2 Planner Decision Uses Round 1 Worker Discovery Output
- **Verified in Artifacts (`run.report.json`, `run.report.md`, `engine.events.jsonl`, worker logs):**
  - In **Round 1**, the planner scheduled `discover_endpoints` targeting `http://127.0.0.1:18080/` (`engine.events.jsonl` `seq=3..5`).
  - Worker `f839bb875a554408a4e87efec5747266` executed `call_root_1` (`http_request` `GET http://127.0.0.1:18080/`), receiving `{"service":"demo-api","endpoints":["/api/items?id=1"]}` (`workers/discover_endpoints/f839bb875a554408a4e87efec5747266.events.jsonl` `seq=4..5` and `.transactions.jsonl`), and finished with `final_text`: `"Observed API endpoint /api/items?id=1 in root response."`.
  - `_LoopIntentWorker` summarized this execution into `state.summaries[0]` (`IntentExecutionSummary`) with both `final_text` and the `tool_activities[0].preview` containing `/api/items?id=1` ([src/base_harness/app.py](../src/base_harness/app.py#L655-L746)).
  - In **Round 2**, `build_decision_messages` serialized `prior_summaries` into the planner prompt ([src/base_harness/planner/iterative.py](../src/base_harness/planner/iterative.py#L195-L231)), and `_DemoOfflineModel._planner_turn` extracted `/api/items?id=1` from `summaries[0]` ([examples/run_iterative.py](../examples/run_iterative.py#L68-L95)).
  - Consequently, `state.decisions[1]` (`engine.events.jsonl` `seq=16..18`) recorded `summary: "Round 2: inspect discovered endpoint /api/items?id=1."` and scheduled `inspect_api_headers` with `target: "http://127.0.0.1:18080/api/items?id=1"` and `task: "Fetch http://127.0.0.1:18080/api/items?id=1 and record a finding for security-headers if X-Content-Type-Options is missing."`.

### (2) `EngineEvent` Sequences Are Strictly `1..N` with Credentials Redacted
- **Verified in `engine.events.jsonl` and Code Contracts:**
  - `engine.events.jsonl` contains **36 events** with `seq` strictly monotonic from `1` (`engine_run_started`) through `36` (`engine_run_finished`), matching the cursor pagination loop in [examples/run_iterative.py](../examples/run_iterative.py#L244-L251) (`after_seq=cursor, limit=5` -> `events=36`).
  - Worker logs also maintain per-worker monotonic sequences: `discover_endpoints` has `seq` `1..8` and `inspect_api_headers` has `seq` `1..13`.
  - Every `EngineEvent` emitted by `ExplorationEngine.run` passes through `redact_event_data(to_jsonable(data))` under `event_lock` before serialization ([src/base_harness/engine/runtime.py](../src/base_harness/engine/runtime.py#L151-L178)), and forwarded worker events are sanitized via `_ForwardingEventSink.emit` ([src/base_harness/app.py](../src/base_harness/app.py#L526-L556)).
  - `redact_event_data` ([src/base_harness/types.py](../src/base_harness/types.py#L346-L398)) masks secret dictionary keys (`authorization`, `cookie`, `set-cookie`, `x-api-key`, `token`, `password`, etc.), secret HTTP header `{name, value}` pairs, inline `Bearer`/`Basic` tokens, and raw credential header lines with `[masked]` while bounding string previews (`max_str_chars`), as also verified by `test_ui_events_redact_secrets_and_manager_returns_defensive_copies` in [tests/test_engine.py](../tests/test_engine.py#L1163-L1224).

### (3) `EvidenceSnapshot` Preserves Masked HTTP Transactions After Worker Store Discard
- **Verified in `run.report.json`, Worker Transactions, and Store Lifecycle:**
  - In `_LoopIntentWorker.execute_intent` ([src/base_harness/app.py](../src/base_harness/app.py#L614-L632)), after `AgentLoop.run` finishes, `masked_transactions = self._store.records(worker_run_id)` and `self._store.export(worker_run_id, transactions_path)` run inside the `try` block, and `self._store.discard(worker_run_id)` runs unconditionally in the `finally` block ([src/base_harness/tools/transactions.py](../src/base_harness/tools/transactions.py#L86-L107)).
  - `TransactionStore.records` returns deep-copied records passed through `mask_record` ([src/base_harness/tools/transactions.py](../src/base_harness/tools/transactions.py#L48-L60)), which masks `authorization`, `proxy-authorization`, `cookie`, `x-api-key`, and `set-cookie` values before the live worker store entry is discarded.
  - When `_RunAccumulator.record_findings_and_snapshots` processes the Round 2 `security-headers` finding ([src/base_harness/engine/runtime.py](../src/base_harness/engine/runtime.py#L806-L825)), it constructs `EvidenceSnapshot` `snap-e8a7adf8-1` referencing `call_id: "call_api_2"` and `transaction_id: "call_api_2"`, storing an immutable deep-copied `masked_transaction` (`freeze_mapping` in [src/base_harness/types.py](../src/base_harness/types.py#L632-L650)).
  - In `run.report.json`, `evidence_snapshots[0]` (`snap-e8a7adf8-1`, linked from `vulnerabilities[0].snapshot_ids`) retains the full `base-harness-tx-1` HTTP transaction (`GET http://127.0.0.1:18080/api/items?id=1` -> `200 OK`, body `{"items":[{"id":1,"name":"sample"}]}` matching `field: "/response/body/text"` and `quote: "items"`) identical to `workers/inspect_api_headers/e8a7adf8d7a7459896ac8bce9e0d8407.transactions.jsonl`, even after `self._store.discard(worker_run_id)` has cleared the worker's in-memory `TransactionStore` state (also covered by `test_evidence_isolation_snapshots_and_concurrent_runs` in [tests/test_engine.py](../tests/test_engine.py#L712-L840)).
