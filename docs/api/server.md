# Local HTTP API, SSE Streaming & Run Exports

수정 일시: 2026-12-14 17:59 KST (UTC+09:00)

현재 반복 실행의 공개 JSON/Markdown은 `run.sqlite3`에 게시된다. 최신 바이트는 `GET /runs/{id}/exports/{json|markdown}`, 특정 리비전의 바이트는 `GET /runs/{id}/report/revisions/{n}/published/{json|markdown}`으로 조회한다. 기존 `revisions/{n}/exports/json`은 인용 추적용 JSON이며 게시된 문서 자체와 다르다. [DB 전달 및 복구](../engineering/portable-run-storage.md).

`base_harness.server` provides a bounded, loopback-only stdlib HTTP control plane and Server-Sent Events (SSE) stream over `RunManager`, paired with `base_harness.report.exporter.DefaultRunExporter` for formula-safe CSV and deterministic Evidence ZIP exports.

The download boundary also applies to custom exporters. CSV requires the built-in columns and matching run IDs. JSON and ZIP require supported schemas, and Markdown must be the run’s registered report with the matching report header and run ID. Unrecognized formats return a generic `500 invalid_export`; the response omits the artifact bytes. Path and symlink violations retain the separate `403 unsafe_export_path` response.

Public structured output preserves nonnegative integer `token_budget` values. For `auth_context_id`, the public audit spelling is `ctx-` followed by a positive decimal index of up to six digits (no leading zero). Other values are masked. A private scan JSON report retains its local `run.log_path` for offline navigation. The public projection removes this field.

## Architecture & Module Boundaries

Both components reuse shared contracts (`base_harness.types`, `base_harness.protocols`, `base_harness.errors`, `base_harness.config`, and `base_harness.redaction`) and the Python standard library:

- `src/base_harness/server/` (`LocalRunServer`, `ServerConfig`, `ServerError`, `RunManagerProtocol`) wraps `base_harness.engine.RunManager` (the `server -> engine` boundary explicitly permitted in `tests/test_architecture.py`), without importing `base_harness.report`.
- `src/base_harness/report/exporter.py` (`DefaultRunExporter`, `ExportOperationResult`, `CsvVulnerabilityRow`, `EvidenceZipManifest`) implements `base_harness.protocols.RunExporter` using only immutable `EngineRunResult`, `VulnerabilityRecord`, and `EvidenceSnapshot` dataclasses and shared `base_harness.redaction` masking—never importing `base_harness.report.reporter` or reading raw disk logs.

## Trust Scope & Security Model

> [!WARNING]
> **Localhost single-user trust scope (no authentication):** `LocalRunServer` implements **no authentication, bearer tokens, or multi-tenant authorization**. It assumes a single trusted local user on the loopback interface.

- **Loopback bind default:** `ServerConfig.host` defaults to `"127.0.0.1"`. Non-loopback bind addresses (`0.0.0.0`, `::`, LAN/public IPs, external hostnames) are rejected with `ValueError` unless `allow_non_loopback=True` is explicitly set.
- **No arbitrary path reads:** Request payloads cannot supply `out_dir`, `path`, `file`, or `log_dir`. Query parameters containing path overrides on `/artifacts` or `/exports/*` are rejected with `400 Bad Request`, and `..` traversal segments are rejected with `403 Forbidden`.
- **Safe artifact & export serving:** `GET /runs/{run_id}/artifacts` strips `out_dir`, `events_path`, `log_path`, and `transactions_path`, returning only basenames and API download paths. Export serving validates that the artifact is a regular non-symlink file inside the run's `out_dir`, is not a raw `.events.jsonl` / `.transactions.jsonl` / `.log` file, and for ZIP archives contains only safe relative POSIX members with no symlink attributes.
- **Secret redaction:** Served snapshots, results, state, events, exports, and error messages mask `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key` / `X-*-Token` headers, `Bearer`/`Basic` tokens, URL userinfo, sensitive query parameters, and sensitive JSON fields (`[masked]`), while stripping host filesystem paths from errors and JSON exports.

## Ownership, Shutdown & Resource Bounds

- **Caller owns `RunManager` by default:** `ServerConfig.owns_manager` defaults to `False`. Calling `server.close(wait_s=5.0)` or `server.shutdown()` stops accepting new connections, signals `stop_event` (blocking new mutations with `503` and waking active SSE streams), calls `sock.shutdown(SHUT_RDWR)` + `sock.close()` on all tracked active sockets to abort pending I/O, performs a bounded join on active handler threads within `wait_s`, and leaves the caller's `RunManager` running.
- **Shutdown limitation for in-flight synchronous `RunManager` callbacks:** Already-running synchronous `RunManager` calls inside a request handler (`update_report`, `revalidate_run`, `export_run`, `search_traffic`) run in Python threads and cannot be forcibly interrupted mid-execution; handler threads exit once their active call returns or its underlying socket I/O unblocks.
- **Opt-in manager ownership:** Pass `owns_manager=True` to `ServerConfig` or `LocalRunServer(..., owns_manager=True)` (or `server.close(shutdown_manager=True)`) to shut down `RunManager` when the server closes.

Default bounds in `ServerConfig`:

| Setting | Default | Purpose |
|---|---|---|
| `host` | `"127.0.0.1"` | Loopback-only bind host unless `allow_non_loopback=True` |
| `port` | `0` | Ephemeral free port (`server.port` / `server.url` after `start()`) |
| `max_request_body_bytes` | `65_536` | Rejects oversized request bodies with `413 Payload Too Large` |
| `max_concurrent_connections` | `16` | Non-blocking semaphore cap returning `503 Service Unavailable` when full |
| `max_concurrent_streams` | `8` | Non-blocking SSE stream cap returning `429 Too Many Requests` when full |
| `max_stream_duration_s` | `30.0` | Upper bound on a single SSE stream before `stream_timeout` close |
| `stream_poll_interval_s` | `0.05` | Event polling cadence while streaming live runs |
| `stream_heartbeat_interval_s` | `5.0` | `: keep-alive` SSE comment interval |
| `request_timeout_s` | `10.0` | Per-socket I/O timeout |
| `max_events_limit` | `500` | Maximum `limit` accepted by paginated event queries |
| `default_events_limit` | `100` | Default `limit` when omitted |
| `max_export_bytes` | `10_485_760` | Maximum export payload size served over HTTP |

## HTTP API Reference

### `POST /runs`
Starts an iterative run via `RunManager.start_run`. Requires `Content-Type: application/json`, bounded body, and no duplicate JSON keys.

Request body (strictly validated; unknown keys rejected with `400`):

```json
{
  "run_id": "optional_id",
  "objective": "Inspect security headers on local API",
  "scope": {
    "allowed_hosts": ["127.0.0.1:8080"],
    "allowed_paths": [],
    "target_urls": ["http://127.0.0.1:8080/items"],
    "notes": "authorized local check"
  },
  "constraints": {
    "max_rounds": 4,
    "max_intents_per_round": 4,
    "max_total_intents": 8,
    "max_total_steps": 24,
    "max_total_tool_calls": 60,
    "max_concurrency": 2,
    "max_no_progress_rounds": 2,
    "stop_on_worker_failure": false,
    "planner_tools": [],
    "max_planner_steps_per_round": 8,
    "max_planner_tool_calls_per_round": 8,
    "max_plan_chars": 32000
  },
  "metadata": {"ticket": "LOCAL-1"},
  "background": true
}
```

The `constraints` keys, their defaults, and the time-budget rules are defined in
[execution-limits.md](../runtime/execution-limits.md) (§1, §3, §4); unknown keys are rejected with `400`.

Alternatively, `objective`/`scope`/`constraints`/`metadata` may be nested under `"spec": {...}` (cannot be combined with top-level spec fields). `background` defaults to `true`; `"background": false` is rejected with `400` (`sync_run_not_supported`) so HTTP request handlers do not block indefinitely on run completion. Returns `201 Created` with sanitized `RunSnapshot` (`409` on duplicate `run_id`, `413` on oversized body, `415` on non-JSON `Content-Type`).

### `GET /runs`
Lists runs (`?status=queued|running|pause_requested|paused|cancel_requested|completed|cancelled|failed` optional). Returns `200 OK`:

```json
{"runs": ["<RunSnapshot>"], "total": 1}
```

### `GET /runs/{run_id}`
Returns `200 OK` with the sanitized `RunSnapshot` (including `"is_terminal": bool`, `objective_outcome` (`null` until terminal) and `paused_seconds` (cumulative time parked by pauses); excluding `out_dir`). `pause_requested` and `paused` are never terminal. A terminal assessment can mark a limit-stopped run `achieved` while preserving its original `stop_reason`. The result endpoint reports `completed: true` and `exit_code: 0` for achieved objectives. Returns `404` for unknown `run_id`.

### `POST /runs/{run_id}/cancel`
Requests cooperative cancellation. Accepts an empty body or `{"reason": "..."}`. Returns `200 OK` with the updated `RunSnapshot` (preserving any already-terminal status). Cancelling a paused run wakes it at once.

### `POST /runs/{run_id}/pause` and `POST /runs/{run_id}/resume`
The operator (through the UI or an API client) asks the `RunManager` to toggle the run's pause gate. Both accept an empty body or `{}` (any field is `400 unknown_field`; a non-JSON body is `415`) and return `200 OK` with the updated `RunSnapshot`.

- `pause` is valid for a `queued` or `running` run with no pending pause or cancellation that has not begun finalization. It returns `pause_requested`; the engine never interrupts a model call, tool call or publication. Each thread parks at its next safe checkpoint and only then records `run_paused` with that `checkpoint`: the engine thread at `before_planner_round` or `before_intent_dispatch`, and every running worker between two steps, right before its next model call (`before_worker_step`, with `intent_id` and `step`).
- The status reads `paused` only once the run is quiescent: every active worker has parked or finished (with no worker running, as soon as the engine thread parks). While any worker is still inside a model or tool call it stays `pause_requested`, and only quiescent time counts toward `paused_seconds`. A permission-revision call has no checkpoint and keeps running during a pause.
- `resume` is valid for a `pause_requested` or `paused` run. It returns `running` and wakes the engine at once; each parked thread records `run_resumed` (`paused_seconds`, `credited_seconds`, `cancelled`, `pause_limit_reached`) and the quiescent time is added to the run deadline once. A resume that arrives before any thread parked leaves no event and no credit. Pause allowance and deadline rules are in [execution-limits.md §7](../runtime/execution-limits.md#7-취소와-버려진-작업).
- Any other state is `409 Conflict` with `invalid_run_state`; unknown runs are `404 run_not_found`; during server shutdown `503 server_shutting_down`.

The lifecycle controls (`cancel`, `pause`, `resume`) accept an empty body without a `Content-Type`, which a web page could send as a CORS "simple" request. They therefore refuse browser cross-site requests with `403 cross_origin_forbidden`: an `Origin` header whose `scheme://host:port` authority differs from the request `Host` (including `Origin: null`), or `Sec-Fetch-Site: cross-site|same-site`. Requests without those headers (curl, SDKs, the local UI proxy) are unaffected.

### `GET /runs/{run_id}/result` (alias `GET /runs/{run_id}/results`)
Returns `200 OK` with masked, host-path-free `EngineRunResult` JSON, including `completed`, `objective_outcome` (`achieved`/`incomplete`/`failed`/`cancelled`), `exit_code` (0/2/1/130), `synthesis_status`, `final_synthesis` and `incomplete_work`. Lifecycle `completed` only means the run settled; use `objective_outcome` for success (`409 Conflict` with `run_not_finished` if still running, `404` if unknown).

### `GET /runs/{run_id}/state`
Returns `200 OK` with masked `ExplorationState` JSON.

### `GET /runs/{run_id}/artifacts`
Returns `200 OK` with sanitized artifact metadata (`reports` basenames, `exports` download descriptors, `available_export_formats`, masked `vulnerabilities`, masked `evidence_snapshots`, and worker `worker_run_id`/report keys without raw log paths).

### `GET /runs/{run_id}/events`
Paginated cursor query:
- Query params: `after_seq` (`int >= 0`, default `0`), `limit` (`1..max_events_limit`, default `default_events_limit`), `intent_id` (optional filter).
- Setting `?stream=true` or `Accept: text/event-stream` delegates to the SSE stream handler.
- Returns `200 OK`: `{"run_id": "...", "events": [...], "next_cursor": 10, "has_more": false}`.

### `GET /runs/{run_id}/events/stream`
Server-Sent Events (`text/event-stream`) endpoint:
- **Cursor resume:** Pass `after_seq=<int>`, `cursor=<int>`, or HTTP header `Last-Event-ID: <int>`. Emits only events with `seq > cursor`.
- **Event frames:** `id: <seq>`, `event: <EngineEvent.event>`, `data: <JSON EngineEvent>`.
- **Terminal completion:** Drains all events through terminal settlement, emits `event: stream_end` (`{"run_id", "status", "stop_reason", "objective_outcome", "last_seq", "reason": "terminal"}`), and closes the stream.
- **Bounded duration:** `max_stream_duration_s` is enforced on every iteration, including continuous `has_more=true` event backlogs, terminal backlog drains, and socket write timeouts. When elapsed, emits `event: stream_timeout` (`{"run_id", "next_cursor", "reason": "max_stream_duration_reached"}`) and closes cleanly.
- **Disconnect cleanup:** Detects client socket close / broken pipe and releases connection and stream semaphores immediately in `finally`.

### `GET /runs/{run_id}/traffic`
Searches masked durable traffic strictly scoped to `run_id` via `RunManager.search_traffic(run_id, **filters)`.
- Allowlisted query params: `intent_id`, `worker_run_id`, `transaction_id`, `target`, `status_code` (`100..599`), `text_query`, `limit` (`1..max_events_limit`), `offset` (`>= 0`), `as_of_seq` (`>= 0`), `vulnerability_id`. Unknown query params (including `run_id` or `path`) return `400 Bad Request`.
- `vulnerability_id` derives the intent/worker/target scope from that vulnerability record; it cannot be combined with `intent_id`, `worker_run_id` or `target` (`400 invalid_query_param`), and an unknown id returns `404 vulnerability_not_found`.
- `text_query` is applied before `limit`/`offset` pagination.
- The built-in reader returns `entries`, `total` and `returned_count` (both page length), `matched_total`, `has_more`, and `search`. Reuse `search.as_of_seq` on subsequent pages to exclude later inserts. SQL filters share the count query's scope. Text matching inspects up to 5,000 scoped records before pagination. In a partial search, `matched_total` is null and `has_more` is null unless a later match was observed.
- `search` reports `storage`, `coverage`, `scanned`, `scan_limit` and the pinned sequence. For direct SQL pages, `scanned` counts records materialized in the page. Missing DB returns `not_configured` with unknown total and no next page. A valid empty DB returns `available` and an exact count of zero. An existing zero-byte file has no valid schema. A `503 traffic_store_busy` response includes `error.reason` and `error.next_action`. A nonempty rollback journal yields `rollback_journal_present` and `consult_store_owner`. The reader cannot determine whether recovery is needed and leaves the journal untouched. An unstable snapshot or elapsed copy budget yields `snapshot_unavailable` and `retry_after_writes_settle`. An unreadable DB returns `500 traffic_store_unreadable`. Unknown run, unconfigured search and cross-run rows retain their 404, 501 and 500 responses. Legacy custom search callbacks keep their earlier response shape.

### 조회 전용 보관 서버의 활동·상태 계약

`python -m base_harness.read_runs` 및 Next 조회 게이트는 실행별 `/events`, `/events/stream`, `/state`, `/traffic`의 GET을 허용한다. 실행 ID를 찾을 수 없으면 `404 run_not_found`다. 독립 보관 파일에 WAL·SHM·저널이 있으면 네 경로에서 `503 traffic_store_busy`를 반환하며 곁파일 링크도 열지 않는다. `--out-dir` 아래 게시 전 닫힌 DB의 이벤트 페이지와 트래픽은 읽을 수 있다. 상세·상태·SSE는 같은 트랜잭션에서 게시 head가 비어 있으면 `409 run_not_finished`, 게시 행·판정·식별자 등 손상이 있으면 500 조회 오류다. 입력과 HTTP 경계의 규칙은 [4단계 인수 조건](../engineering/artex-ui-stage4.md#설계와-인수-조건)에 정리했다.

- `/events`는 `after_seq`, `limit`만 받는다. `Accept: text/event-stream`을 보내거나 이벤트 경로에 `Last-Event-ID`를 보내면 `400 invalid_query_param`이다. 페이지의 `events[]` 및 SSE 기록 프레임의 JSON은 `seq`, `ts`, `run_id`, `event`, `round_index`, `intent_id`, `worker_run_id`만 담는다. 읽기 전용의 상태·활동 응답은 자유 텍스트 내용을 제공하지 않는다.
- `/events/stream`은 `after_seq`만 사용하며 보관 사본의 마지막 이벤트 번호를 넘으면 `400 invalid_query_param`이다. 이벤트는 동일한 `id`와 `seq`를 사용한다. `stream_end`의 JSON은 `run_id`, `status`, `last_seq`, `reason`, `stream_timeout`의 JSON은 `run_id`, `next_cursor`, `reason`이다. `status`는 당시 수명주기다. 이벤트 배수 뒤 종료하며 독립 조회 프로세스는 CLI 생산자의 메모리 상태를 구독하지 않는다. 헤더를 보낸 뒤 사본 조회가 실패하면 종료 프레임 없이 연결을 닫는다. 읽기 전용 스트림의 연결 한도는 `429 too_many_streams`로 알린다.
- `/state`는 `run_id`, `nodes[{node_id,kind}]`, `edges[{source_id,target_id,relation}]`, `summaries[{intent_id,worker_run_id,round_index,stop_reason}]`만 담는다. 목표·인텐트 사이에 보존된 `scheduled` 간선을 제공한다. 상태가 남지 않은 옛 기록의 배열은 비어 있을 수 있다.
- `/traffic`은 `limit`, `offset`, `as_of_seq`, `text_query`만 받는다. 숫자형 인자는 정규 십진수, `limit`은 1–500, 그 밖의 숫자형 인자는 0–9,007,199,254,740,991이다. `text_query`는 UTF-8 폼 디코딩 후 유니코드 코드 포인트 1–200개다. 유니코드 공백만 있는 값, C0·DEL·C1 및 잘못된 UTF-8을 거부한다. `search.as_of_seq`를 후속 페이지에 사용한다.

### UI job server: read-only CLI runs (`--cli-runs-dir`)

This subsection describes `run-jobs-server` (`base_harness.ui_jobs`), the server behind the Web UI, not `LocalRunServer`. Its lifecycle routes share the pause semantics above.

The operator opts in with `run-jobs-server --cli-runs-dir <dir>`. The CLI is the only writer of that folder; the server discovers `<dir>/<run_id>/run.sqlite3` and `<dir>/experiments/<exp>/<run_id>/run.sqlite3` and only reads them, so the UI user can open CLI results.

- **Visibility:** only the `local` principal lists and opens CLI runs; any other principal gets `404 run_not_found`. A UI-registered run with the same ID always wins, and a duplicate CLI ID resolves to the first match (top level by name, then experiments by name).
- **Discovery hygiene:** a symlinked root, run folder or archive, an archive that is not a regular file, an invalid run ID and direct children of the UI `--out-dir` are skipped. One scan processes at most 2,048 directory entries and returns at most 1,000 runs.
- **Snapshot shape:** `GET /runs` and `GET /runs/{run_id}` add `"source": "cli"` to CLI snapshots; UI snapshots carry no `source` field. `job_id` is synthesized, not read from the archive: `cli` for a top-level run. For an experiment run it is `cli-<exp>` after normalization: each run of characters outside `A-Z a-z 0-9 . _ -` becomes one `-`, the result is cut to 64 characters and trailing `.`, `-`, `_` are stripped. If what remains contains `..` or is not a valid ID, it falls back to `cli`. Distinct experiment folders can therefore share one `job_id`, and it is not a key into the job definitions.
- **`409 cli_run_read_only`:** no in-process manager owns a CLI run, so `POST /runs/{run_id}/cancel|pause|resume`, `POST /runs/{run_id}/documents/{dNN}/analyze` and the XSS routes (`GET /runs/{run_id}/xss/probes`, `/xss/fires`, `/xss/fires/{fire_id}` and its `artifact/{dom|cookies|screenshot}`) are refused before the CLI archive, the XSS fire store or a run manager is opened. Authorization still comes first: it looks the run ID up in the UI job registry over that registry's ordinary read-write SQLite connection, then re-scans the CLI folder (directory metadata only). For a CLI run that lookup is a `SELECT` and writes no row; if another principal registered the same ID in the UI, the answer is that run's `403 forbidden` with its `read_denied` audit row, not this code. The code is distinct from `409 invalid_run_state`, so a client can explain "read-only" instead of "already ended".
- **`422 run_unreadable`:** a CLI archive is outside input, so a corrupt or empty `run.sqlite3` is a `422`, not a `500`, on `GET /runs/{run_id}`, `/events`, `/permissions`, `/report/revisions` and `/report/revisions/{n}/published/{json|markdown}` (`/state` answers `422 state_unreadable`). `GET /runs` keeps the run as a row with `"status": "read_error"` and `"read_error": true`. Lifecycle control on such a run is still `409 cli_run_read_only`.
- **Permission-review sidecar:** `GET /runs/{run_id}/permissions` reads `.permission-review.jsonl` without following a final symlink, at most 2 MiB. For any run, a sidecar that is a symlink, FIFO or directory, is oversized, or resolves outside the run folder is `422 run_unreadable`; an absent sidecar is an empty list. A CLI sidecar is closed input, so invalid UTF-8 or a line that is not a JSON object is also `422`. A UI run's sidecar is appended by the live engine, so such lines are skipped instead.

### UI job server: run options, start flags and profile catalog (Iter81)

`run-jobs-server` reads the experiment files and profile JSON (the source of truth) and projects them for the Web UI. The UI shows these values read-only; an unrelated sheet save keeps the stored declarations byte for byte.

- **`GET /jobs` and `GET /jobs/{id}` summaries** add `run_options` (`ledger_projection`, `ledger_fold_threshold_bytes`, `core_compat`, `planner_prompt_mode`, `run_notes`, `pi_compaction` as "declared", `requirements` as a count; always the effective values), `coverage_unlock` (`passive_http_verify`, `auth_token_tamper_verify`, and a `write_policy` shape of mode, lab confirmation and counts, without accounts, paths or deny rules), `start_refusals` and `start_notices`. `verification_options` keeps its earlier keys so older clients still compare it exactly.
- **`start_refusals`** lists the exact `error.code` the start answers from the configuration alone: `contract_checks_unsupported`, `checklist_pdf_unsupported`, `write_policy_unsupported`. Such a job starts from `run-plan`; the UI disables its start button. **`start_notices`** holds `sandbox_proxy_unavailable` when the selection includes a sandbox-first profile (`sandbox_only`, `sandbox_recon`): this server starts no recording proxy, so `code_sandbox(allow_network=true)` answers `proxy_required`, and the in-scope sandbox `POST` allowance of `run-plan --auto-approve-in-scope` (Iter80c) never applies.
- **`GET /jobs`** also returns `server_options`: `permission_approval` (`auto_in_scope`, `interactive` or `none`, as written to each run's effective record), `judge_on_cancel` and `recording_proxy` (always `false`). `run-jobs-server --judge-on-cancel` mirrors `run-plan --judge-on-cancel`: a cancelled run with evidence is judged by its opt-in judge provider. `start-server.sh` passes it when `HARNESS_JUDGE_ON_CANCEL=1`.
- **`GET /worker-profiles`** marks each profile with `comparison_arm` (`STANDALONE_PROFILE_IDS`: left out of a run that omits `worker_profiles`, valid alone) and `requires_recording_proxy` (`SANDBOX_PROXY_PROFILE_IDS`). Both sets are named by the runtime, so their profiles cannot be deleted from the UI.

### `POST /runs/{run_id}/report`
Triggers post-run report revision and evidence binding via `RunManager.update_report(run_id, **options)`.
- Accepts an empty body or JSON object with allowlisted options: `auto_discover` (`bool`), `note` (`str <= 1000`), `strict` (`bool`), `include_persisted_revalidation` (`bool`), `vulnerability_ids` (list of 1..200 unique non-blank strings; unknown ids are a `400`), `max_auto_candidates` (`int` 1..50, not bool), and `bindings` (`{vulnerability_id: [{"transaction_id": "...", "field"?: "/pointer", "quote"?: "...", "quote_start"?: 4, "note"?: "..."}]}`; at most 50 vulnerabilities and 20 items each, strings `<= 2000` chars, `transaction_id` required and non-blank, `field` empty or starting with `/`, unknown item keys rejected with `400`). The server passes `bindings` to the reporter as `bindings_by_vulnerability`; sending that key directly is rejected with `400`. Rejected bindings (cross-run transaction, quote mismatch, `REFERENCE_PROVENANCE_INVALID`, ...) appear in `binding_outcomes` with reason codes and add no snapshot.
- Returns `200 OK` with sanitized `EngineRunResult` plus `"report_revision_available"`. `"report_revision"` (`{revision, created_at, added_snapshot_ids, vulnerability_outcomes, binding_outcomes, issues}`, no filesystem paths) also carries `note` and is the exact revision produced by this call (taken from `RunManager.update_report_operation` / `revalidate_run_operation`, which return the result and revision atomically), so concurrent calls never receive each other's revision; `report_revision_available` is `false` only when the manager offers no operation methods or the operation produced no revision. (`409` if run has not settled, `404` if unknown, `501` if not configured.) Per-vulnerability outcome statuses are `bound`, `already_bound`, `no_evidence`, `rejected`, `skipped` (see [reporter.md](reporter.md)).

- If the existing publication archive is zero-byte, corrupt or unreadable, a valid request returns `500 run_store_unreadable` without a new revision or changes to the database or its sidecars. The error contains no path or SQLite details. Contention, including a nonempty rollback journal, returns `503 traffic_store_busy`.

#### Original evidence receipts

A report POST accepts `original_evidence_ids`, up to 64 distinct opaque IDs. The service verifies each Ed25519 receipt against the request run ID and its pinned public key. Invalid, cross-run and unconfigured references return 400 without publishing a revision. With no IDs, `original_unavailable_reason` can be `already_masked`, `not_collected`, `stored_copy`, `empty_submission`, `storage_failed` or `submission_too_large`.

The new JSON revision's `original_evidence` contains `status` and `ids`. `receipt_verified` identifies a verified preservation receipt. `not_submitted` means this revision received no receipt. A declared absence uses `unavailable` with a `reason`. Historical reads present missing metadata as `legacy_unknown`. Reading a stored revision with a receipt requires the trusted public key after restart. An unverifiable reference returns 422 before serving the revision or trace. Original submission and recovery use a separate local reviewer CLI. The report API accepts no original bytes, vault path or reviewer secret. [Usage and verification](../evidence-management/verification/original-preservation-results.md) · [Use cases](../evidence-management/diagrams/original-preservation-usecases.svg)

### `GET /runs/{run_id}/report/revisions`
Returns `200 OK` with `{"run_id": "...", "revisions": [...]}`: sanitized persisted revision metadata (including baseline revision `0` when pre-existing reports were archived) (revision, note, counts, added snapshot ids, binding and vulnerability outcomes, revalidation statuses) without filesystem paths. `404` if unknown run, `501` if report history is not configured.

The list reads the registration manifest and returns registrations in numeric revision order.
Each row has `registered: true`, `readable: null`, and `unreadable_reason: null`. The two nullable
fields denote an unchecked archive. Clients can use the revision GET to check a registered
archive. A missing, replaced or damaged archive remains listed until its registration changes.
The built-in manager also returns `run_loaded`. After restart a stored report can be available
while its execution-status endpoint returns 404.

The standalone `read_runs` server checks directory-read support at startup. Where the
directory primitives are unavailable, the list includes `"latest_only": true`. The server
reads the publication head recorded by the publisher in `run.sqlite3` and returns a single
row with `run_id`, `revision`, `registered: true`, `readable: null`, and
`unreadable_reason: null`. A consistent unpublished archive returns an empty list.
The viewer opens the listed revision directly and hides the revision picker.

In that mode the reader validates the archive identity, supported ruleset and head before
using the SQLite registration. A mismatched run ID returns `409 revision_identity_mismatch`,
an unsupported version returns `422 revision_schema_unsupported`, and an inconsistent head
returns `422 revision_unreadable`. Unsafe paths return `403 unsafe_revision_path`.
Unreadable SQLite databases return `500 internal_error`, and temporary contention or a
standalone archive with sidecars returns `503 traffic_store_busy`. An unknown run returns
`404 run_not_found`, a recognized file-only history returns `501 revision_unavailable`, and
a custom manager without a SQLite archive lookup returns `501 not_implemented`.

The standalone server still serves explicitly requested registered SQLite publications
through `published/json` and `published/markdown`. It checks the selected report and
decision in the same snapshot. For v2 publications, both formats use the selected JSON
to verify original references with the configured Ed25519 public key or to verify a
declared absence reason. The selected JSON determines the Markdown format. A detailed
report must identify its run and revision exactly once in its metadata table. A correction
keeps the original format and ends with the publisher's correction block. The reader checks
the revision, parent and corrected decision IDs, outcome, exit code and reason against the
selected publication. It validates the stored decision before applying the publisher's public
projection to compare the JSON settlement, correction metadata and Markdown footer. Ordinary
reports can contain similar headings in their body.
Approval attachments retain their publication and decision checks. The structured revision
URL returns `501 revision_unavailable` in this mode. The standalone server's route allowlist
returns `404` for item and trace export URLs.

### Stored revision and item GETs

- `GET /runs/{run_id}/report/revisions/{revision}` returns the sanitized archived report, its recorded conclusion, and per-item evidence states.
- `GET /runs/{run_id}/report/revisions/{revision}/items/{vulnerability_id}` returns the recorded finding and search scope, linked citation spans, excerpts and rejection reasons. Each excerpt includes up to 120 Unicode codepoints on either side of the recorded quote.
- Both resources accept decimal revisions from 0 to 9999 and an empty query parameter set. The manager reads the run’s manifest and registered JSON through directory file descriptors. DB removal and process restart leave these resources readable if the archive is intact.
- A missing registration or item returns 404. A missing registered file returns 410, an unsafe path returns 403, an identity mismatch returns 409, and invalid content or unsupported schema returns 422. Embedded evidence from another run returns 500. Error bodies contain public codes. Missing historical data is reported as `legacy_unknown`.

A binding can specify `quote_start`, a nonnegative Unicode codepoint offset in the stored,
masked string. A mismatched offset yields a rejected binding with `QUOTE_POSITION_MISMATCH`.
Without an offset, a unique literal match can carry a span. A repeated match with no proven
selection yields `quote_check: "ambiguous"`, `quote_span: null`, and an empty excerpt. This
also applies to historical spans that picked the first occurrence without recording an explicit
selection. Older bindings with no span field retain `legacy_unknown`. An excerpt can contain
HTTP evidence paths present in the sanitized response body. [Follow-up verification](../evidence-management/verification/evidence-stage2b-followup-results.md)

The acceptance record includes the error matrix and citation rules. [Revision read results](../evidence-management/verification/evidence-stage2b-revision-read-results.md)

### `GET /runs/{run_id}/report/revisions/{revision}/exports/{format}`

Select `json` or `evidence_zip` with no query parameters. The built-in manager reads the registered revision once and atomically publishes `exports/rev-NNNN/<run_id>.rev-NNNN.{json,evidence.zip}`. The response carries the published bytes and the same attachment filename. An archived run remains exportable after restart and removal of its traffic DB.

For v2 archives, the JSON schema is `base-harness-revision-trace-1`. Each item includes its stored finding, search scope, accepted citations and rejection reasons. The runtime-only field `run_loaded` is null in durable exports, so a restart preserves attachment bytes. The ZIP adds `evidence_member` to each citation in `trace.json`. Its `base-harness-revision-export-1` manifest records member names, uncompressed sizes and SHA-256 hashes. To check a verified citation offline, open its named evidence member, resolve the JSON pointer into the masked transaction and compare the indicated Unicode codepoint slice with the quote.

For approval archives, the selected revision exports `base-harness-revision-trace-2` with the decision, work items, work records, reference records, and reviewed evidence supply states. The evidence ZIP contains the same JSON as `trace.json`, followed by canonical public work evidence copies at `evidence/0000.json` onward, ordered by item ID and evidence key. A mounted archive produces the attachment in memory.

For approval traces, the selected JSON is checked against the smaller of the stored-report limit (32 MiB) and `max_export_bytes`. The paired Markdown and any required ancestors are verified against the stored-report limit. Both the attachment and the sum of uncompressed ZIP members must fit within `max_export_bytes`.

For v2, trace `items[]` entries contain `vulnerability_id`, `verdict`, `snapshot_ids`, `evidence_state`, `finding`, `search`, `snapshots` and `rejected`. An item carries `unverified_reason` when recorded by the read model. `verdict` and `snapshot_ids` come from the revision summary. The per-item GET also returns the envelope fields `run_id`, `revision` and `run_loaded`. In the export these appear only at the top level.

Unsupported formats return 400, a loaded nonterminal run returns 409 and an unconfigured manager returns 501. For v2, `max_export_bytes` applies separately to each opened input file (registration history and revision), the attachment, and the sum of all uncompressed ZIP entries including the manifest. Oversized inputs return 413 before parsing. A bounded read detects growth beyond the limit and returns 413, or 422 when a change in size is observed within the limit. Checking the history can precede revision lookup errors. Input and output budgets are independent comparisons against the same setting. Allowed files can require substantially more Python heap than their byte size and processing has no hard deadline or RSS ceiling.

On a local POSIX filesystem, publishers take an exclusive lock on the opened revision export directory. A later publisher can reclaim the reserved staging file left by a terminated process after acquiring that lock. Legacy UUID temporary files are left for maintenance after writers are stopped. The server synchronizes newly linked directories, staging file contents and the directory after the atomic replacement. A publication I/O error returns a generic 500. A failure synchronizing the directory after replacement can leave the new complete file visible with uncertain durability. Unsafe output paths return 403. [Follow-up verification](../evidence-management/verification/evidence-stage3-export-limits-results.md)


### `POST /runs/{run_id}/revalidate`
Triggers post-run independent safe HTTP revalidation via `RunManager.revalidate_run(run_id, **options)`.
- Accepts an empty body or JSON object with allowlisted options only: `note` (`str <= 1000`), `strict` (`bool`), `required_headers` (list of up to 32 header names). `auto_discover` and `timeout_s` are no longer accepted and return `400`.
- Returns `200 OK` with sanitized `EngineRunResult` plus `report_revision_available` and, when it provably matches, `report_revision` (`409` if run has not settled, `404` if unknown, `501` if not configured).

### Export Endpoints
- `GET /runs/{run_id}/exports/{format}` (`csv`, `evidence_zip`, `json`, `markdown`)
- `GET /runs/{run_id}/export?format={format}`
- `POST /runs/{run_id}/exports` with body `{"format": "..."}`

Returns `409` if the run has not finished, `501` if no `RunExporter` supports the format, `403` on unsafe/symlink/raw-log paths, and `200 OK` with safe masked content and `Content-Disposition: attachment`.

## `DefaultRunExporter` (`src/base_harness/report/exporter.py`)

`DefaultRunExporter` implements `RunExporter` for `ExportFormat.CSV`, `ExportFormat.EVIDENCE_ZIP`, `ExportFormat.JSON`, and `ExportFormat.MARKDOWN`:

```python
from base_harness.report.exporter import DefaultRunExporter
from base_harness.server import LocalRunServer, ServerConfig

exporter = DefaultRunExporter()
# manager = harness.create_manager(exporter=exporter)
with LocalRunServer(manager, ServerConfig(host="127.0.0.1", port=0), exporter=exporter) as srv:
    print(srv.url)
```

Key guarantees:
- **Structured dataclasses:** Returns `ExportArtifact` from `export()` and `ExportOperationResult` (with SHA-256, byte size, counts, and ZIP members) from `export_detailed()`.
- **Objective outcome in exports:** JSON and Markdown exports include `objective_outcome`, `exit_code`, `synthesis_status`, `final_synthesis` (masked) and `incomplete_work`. The default CSV does not include an `objective_outcome` column. Lifecycle `completed` alone does not mean the objective was achieved.
- **Formula-safe CSV:** `sanitize_csv_cell` neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, and leading whitespace followed by `=`, `+`, `-`, `@` with a leading `'`.
- **Deterministic safe Evidence ZIP:** Fixed `ZipInfo` timestamps (`2026-01-01 00:00:00`), POSIX `0o644` mode, sanitized member filenames (`vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/<idx>_<safe_id>.json`, `evidence/<idx>_<safe_id>.json`, `manifest.json` with per-member SHA-256 digests).
- **Masked immutable evidence only:** Reads exclusively from `EngineRunResult`, `VulnerabilityRecord`, and `EvidenceSnapshot` (validating `run_id` isolation across every record), never touching raw event or transaction `.jsonl` files.
- **Atomic writes:** Writes to a temporary file inside the validated non-symlink output directory, flushes + `os.fsync`, and atomically swaps via `os.replace`.
- **Revision integration seam:** `resolve_export_result` supports `result_resolver` hooks, explicit `revised_result=`, or concurrent reporter revision wrappers exposing `.revised_result` / `.result` without coupling `exporter.py` to `reporter.py`.
