# Local HTTP API, SSE Streaming & Run Exports

`base_harness.server` provides a bounded, loopback-only stdlib HTTP control plane and Server-Sent Events (SSE) stream over `RunManager`, paired with `base_harness.report.exporter.DefaultRunExporter` for formula-safe CSV and deterministic Evidence ZIP exports.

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
[execution-limits.md](execution-limits.md) (§1, §3, §4); unknown keys are rejected with `400`.

Alternatively, `objective`/`scope`/`constraints`/`metadata` may be nested under `"spec": {...}` (cannot be combined with top-level spec fields). `background` defaults to `true`; `"background": false` is rejected with `400` (`sync_run_not_supported`) so HTTP request handlers do not block indefinitely on run completion. Returns `201 Created` with sanitized `RunSnapshot` (`409` on duplicate `run_id`, `413` on oversized body, `415` on non-JSON `Content-Type`).

### `GET /runs`
Lists runs (`?status=queued|running|cancel_requested|completed|cancelled|failed` optional). Returns `200 OK`:

```json
{"runs": ["<RunSnapshot>"], "total": 1}
```

### `GET /runs/{run_id}`
Returns `200 OK` with the sanitized `RunSnapshot` (including `"is_terminal": bool` and `objective_outcome`, `null` until terminal; excluding `out_dir`). A terminal assessment can mark a limit-stopped run `achieved` while preserving its original `stop_reason`. The result endpoint reports `completed: true` and `exit_code: 0` for achieved objectives. Returns `404` for unknown `run_id`.

### `POST /runs/{run_id}/cancel`
Requests cooperative cancellation. Accepts an empty body or `{"reason": "..."}`. Returns `200 OK` with the updated `RunSnapshot` (preserving any already-terminal status).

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
- Allowlisted query params: `intent_id`, `worker_run_id`, `transaction_id`, `target`, `status_code` (`100..599`), `text_query`, `limit` (`1..max_events_limit`), `offset` (`>= 0`), `vulnerability_id`. Unknown query params (including `run_id` or `path`) return `400 Bad Request`.
- `vulnerability_id` derives the intent/worker/target scope from that vulnerability record; it cannot be combined with `intent_id`, `worker_run_id` or `target` (`400 invalid_query_param`), and an unknown id returns `404 vulnerability_not_found`.
- `text_query` is applied before `limit`/`offset` pagination.
- Returns `200 OK` with `{"run_id": "...", "entries": [...], "total": N}` (`404` if unknown `run_id`, `501` if traffic search is not configured, `500` on cross-run entry leak).

### `POST /runs/{run_id}/report`
Triggers post-run report revision and evidence binding via `RunManager.update_report(run_id, **options)`.
- Accepts an empty body or JSON object with allowlisted options: `auto_discover` (`bool`), `note` (`str <= 1000`), `strict` (`bool`), `include_persisted_revalidation` (`bool`), `vulnerability_ids` (list of 1..200 unique non-blank strings; unknown ids are a `400`), `max_auto_candidates` (`int` 1..50, not bool), and `bindings` (`{vulnerability_id: [{"transaction_id": "...", "field"?: "/pointer", "quote"?: "...", "note"?: "..."}]}`; at most 50 vulnerabilities and 20 items each, strings `<= 2000` chars, `transaction_id` required and non-blank, `field` empty or starting with `/`, unknown item keys rejected with `400`). The server passes `bindings` to the reporter as `bindings_by_vulnerability`; sending that key directly is rejected with `400`. Rejected bindings (cross-run transaction, quote mismatch, `REFERENCE_PROVENANCE_INVALID`, ...) appear in `binding_outcomes` with reason codes and add no snapshot.
- Returns `200 OK` with sanitized `EngineRunResult` plus `"report_revision_available"`. `"report_revision"` (`{revision, created_at, added_snapshot_ids, vulnerability_outcomes, binding_outcomes, issues}`, no filesystem paths) also carries `note` and is the exact revision produced by this call (taken from `RunManager.update_report_operation` / `revalidate_run_operation`, which return the result and revision atomically), so concurrent calls never receive each other's revision; `report_revision_available` is `false` only when the manager offers no operation methods or the operation produced no revision. (`409` if run has not settled, `404` if unknown, `501` if not configured.) Per-vulnerability outcome statuses are `bound`, `already_bound`, `no_evidence`, `rejected`, `skipped` (see [reporter.md](reporter.md)).

### `GET /runs/{run_id}/report/revisions`
Returns `200 OK` with `{"run_id": "...", "revisions": [...]}`: sanitized persisted revision metadata (including baseline revision `0` when pre-existing reports were archived) (revision, note, counts, added snapshot ids, binding and vulnerability outcomes, revalidation statuses) without filesystem paths. `404` if unknown run, `501` if report history is not configured.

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
- **Objective outcome in exports:** JSON and Markdown exports include `objective_outcome`, `exit_code`, `synthesis_status`, `final_synthesis` (masked) and `incomplete_work`; each CSV row carries an `objective_outcome` column. Lifecycle `completed` alone does not mean the objective was achieved.
- **Formula-safe CSV:** `sanitize_csv_cell` neutralizes leading `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`, and leading whitespace followed by `=`, `+`, `-`, `@` with a leading `'`.
- **Deterministic safe Evidence ZIP:** Fixed `ZipInfo` timestamps (`2026-01-01 00:00:00`), POSIX `0o644` mode, sanitized member filenames (`vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/<idx>_<safe_id>.json`, `evidence/<idx>_<safe_id>.json`, `manifest.json` with per-member SHA-256 digests).
- **Masked immutable evidence only:** Reads exclusively from `EngineRunResult`, `VulnerabilityRecord`, and `EvidenceSnapshot` (validating `run_id` isolation across every record), never touching raw event or transaction `.jsonl` files.
- **Atomic writes:** Writes to a temporary file inside the validated non-symlink output directory, flushes + `os.fsync`, and atomically swaps via `os.replace`.
- **Revision integration seam:** `resolve_export_result` supports `result_resolver` hooks, explicit `revised_result=`, or concurrent reporter revision wrappers exposing `.revised_result` / `.result` without coupling `exporter.py` to `reporter.py`.
