# Callable Reporter & Independent Safe Vulnerability Revalidation

수정 일시: 2026-11-24 17:27 KST (UTC+09:00)

현재 반복 실행에서는 아래의 레거시 파일 예시 대신 `run.sqlite3`가 정본이다. 리포터는 공개 JSON·Markdown 바이트와 인용 메타데이터를 같은 리비전에 게시한다. `load_report_history`와 `RunDB.report`는 기존 실행 경로가 아닌 DB 속 실행 ID·리비전을 사용한다. [최신 저장 계약](../engineering/portable-run-storage.md).

This document describes the concrete `TrafficReporter` and `SafeHttpVulnerabilityRevalidator`
implementations in `src/base_harness/report/reporter.py` and
`src/base_harness/report/revalidation.py`, and how they are integrated into `RunManager`,
`Harness`, and the local HTTP API (section 3).

---

## 1. Architecture & Data Flow

```mermaid
flowchart TD
    W["Worker Execution<br/>(TransactionStore discarded)"] -->|masked records| TS[("Durable TrafficStore<br/>(run_id / intent_id / worker_run_id)")]
    RES["EngineRunResult<br/>(vulnerabilities + original snapshots)"] --> RPT["TrafficReporter (callable)"]
    TS -->|scoped search & lookup| RPT
    RPT -->|verify run/worker/intent/target/pointer/quote| BND{"Binding Verification"}
    BND -->|accepted| SNP["New Immutable EvidenceSnapshot<br/>+ Updated VulnerabilityRecord copies"]
    BND -->|rejected| AUD["EvidenceBindingOutcome audit"]
    SNP --> REV["Atomic Report Revisions<br/>revisions/run-report-rev-NNNN.{json,md}<br/>revisions/report.history.json<br/>run-report.{json,md}"]
    AUD --> REV

    RES --> RVL["SafeHttpVulnerabilityRevalidator (callable)"]
    RVL -->|unsupported / cross-run / invalid target| INC["RevalidationStatus.INCONCLUSIVE"]
    RVL -->|security-headers only: fresh GET, no replay| EXE["ToolExecutor -> PolicyGuard -> http_request"]
    EXE -->|blocked / non-2xx / error / incomplete| INC
    EXE -->|2xx headers only| EVL{"Evaluate Required Headers"}
    EVL -->|missing/invalid vs finding verdict| CON["CONFIRMED / REFUTED"]
    INC --> HIS["revalidation.history.json<br/>(retains status, detail, fresh_snapshot;<br/>original evidence unchanged)"]
    CON --> HIS
    HIS -->|optional input to revision| RPT
```

### Design Invariants
1. **Module isolation (`tests/test_architecture.py`):** `reporter.py` and `revalidation.py` live under `src/base_harness/report/` and import only Python stdlib plus shared contracts (`base_harness.types`, `base_harness.protocols`, `base_harness.errors`, `base_harness.redaction`). They communicate with `TrafficStore`, `TransactionStore`, `ToolExecutor`, and `PolicyGuard` via protocols/duck-typing.
2. **Original evidence preservation & fresh snapshot visibility:** Both `TrafficReporter` and `SafeHttpVulnerabilityRevalidator` never mutate or delete existing `EvidenceSnapshot` objects or `VulnerabilityRecord.snapshot_ids`. `TrafficReporter` appends new immutable `EvidenceSnapshot`s to copies of `EngineRunResult` and `VulnerabilityRecord`; `SafeHttpVulnerabilityRevalidator.revalidate_run` appends fresh `reval-snap-*` snapshots (prefixed `"revalidation"` in `note` and `worker_run_id="reval-..."`) to `EngineRunResult.evidence_snapshots` so server results and Evidence ZIP exports include independent revalidation evidence, while keeping `VulnerabilityRecord.snapshot_ids` untouched and recording full history in `revalidation.history.json` (with a valid RFC 6901 `/response/headers` JSON quote).
3. **Shared secret redaction before snapshot & report persistence:** Both modules reuse `base_harness.redaction` (`mask_record`, `redact_traffic_record`, `mask_url`, `mask_text`, `is_sensitive_name`) rather than duplicating masking rules. `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, URL userinfo/path session/secret query parameters, `Bearer`/`Basic` tokens, and JSON secret fields are masked before storing `TrafficEntryView`, `EvidenceSnapshot`, `RevalidationHistoryEntry`, or report JSON/Markdown files. Secret-bearing `finding.target` query strings are masked on `RevalidationHistoryEntry`, `EvidenceSnapshot`, and report outputs, and never replayed.
4. **No arbitrary replay & conservative `INCONCLUSIVE`:** `SafeHttpVulnerabilityRevalidator` never replays stored `POST`/mutating methods, bodies, cookies, auth headers, or credential-bearing target URLs. Unsupported checks (e.g., `sqli`, `xss`), unsupported header names (e.g., `permissions-policy`), ambiguous multi-header titles, CSP strength claims, cross-run mismatches, invalid/credentialed URLs, `PolicyGuard` blocks, transport errors, incomplete/truncated bodies, redirects (`3xx`), and non-`2xx` responses (`1xx`, `4xx`, `5xx`) all settle honestly to `RevalidationStatus.INCONCLUSIVE` with explicit `reason_code` and `detail`.
5. **Per-file atomic writes, ordered multi-file revisions, and in-process concurrency:** Every single artifact write (`run-report-rev-NNNN.{json,md}`, `run-report.{json,md}`, `report.history.json`, `revalidation.history.json`) uses temp-file + flush + `os.fsync` + `os.replace` for per-file crash safety. Multi-file updates are **ordered** (`rev-NNNN.*` -> `run-report.*` -> `report.history.json`) rather than an atomic multi-file filesystem transaction: if a crash occurs mid-sequence, already-written `rev-NNNN` artifacts remain durable and `report.history.json` is updated last. Concurrency locking (`_get_path_lock` and `RunManager` locks) is **in-process only**: multiple processes or separate `RunManager` instances writing to the same run directory concurrently are unsupported and require a single owner. Both `load_report_history` and `load_revalidation_history` verify `run_id` consistency across manifest and entries.

---

## 2. Public Contracts

### `src/base_harness/report/reporter.py`
- **`TrafficReporter(traffic_store, *, clock=...)`** (aliases: `CallableReporter`, `EvidenceReporter`):
  - `search_traffic(*, run_id, intent_id=None, worker_run_id=None, transaction_id=None, target=None, status_code=None, text_query=None, limit=100, offset=0) -> tuple[TrafficEntryView, ...]`
    - Requires non-empty `run_id`, enforces `entry.run_id == run_id`, and returns immutable masked `TrafficEntryView` items even after `TransactionStore.discard()`.
  - `verify_and_bind(result, *, bindings_by_vulnerability=None, auto_discover=True, revalidation=None, out_dir=None, note="", strict=False, include_persisted_revalidation=True, vulnerability_ids=None, max_auto_candidates=5) -> ReportRevisionResult`
    - `vulnerability_ids`: `None` selects all; unknown ids raise `ValueError` before any write. Unselected vulnerabilities are copied unchanged (`skipped`, no search, no binding).
    - `max_auto_candidates` (1..50, default 5): auto-discovery requests at most `max_auto_candidates + 1` usable hits (within the bounded scan), binds at most `max_auto_candidates`, and sets `search_truncated` for omitted candidates or incomplete coverage of the scoped input.
    - `bindings_by_vulnerability` items may be `EvidenceBindingSpec`, `EvidenceRef`, or plain mappings with keys from `{transaction_id, worker_run_id, intent_id, field, quote, note}` (all `str`); other keys/types raise `ValueError`.
  - `__call__(...)` delegates directly to `verify_and_bind(...)`.
- **Scoped Binding Rules (`EvidenceBindingOutcome`):**
  - Verifies `vuln.run_id == result.run_id == entry.run_id` (`CROSS_RUN_OR_MISSING_TRAFFIC`).
  - Verifies `entry.worker_run_id == vuln.worker_run_id` (`WORKER_SCOPE_MISMATCH`) and `intent_id` scope (`INTENT_SCOPE_MISMATCH`).
  - Verifies transaction `request.url` matches `vuln.finding.target` and respects `ObjectiveSpec.scope` (`TARGET_MISMATCH`).
  - For `source='reference'` entries (cross-worker reads, see below) re-verifies provenance in code (`REFERENCE_PROVENANCE_INVALID`).
  - Verifies non-`None` `response` (`MISSING_RESPONSE`), RFC 6901 JSON Pointer (`INVALID_POINTER`), and quote match via `verify_quote_in_value()` (`QUOTE_MISMATCH`).
  - If `strict=True`, any rejected candidate raises `EvidenceBindingError`.
- **Per-File Atomic Revisions & Retained History:**
  - Each file write uses temp file + flush + `os.fsync` + `os.replace` under `_get_path_lock(out_dir)` (ordered writes: `rev-NNNN.*` -> `run-report.*` -> `report.history.json`; not a multi-file atomic transaction).
  - If `run-report.json` / `run-report.md` or legacy `run.report.json` / `run.report.md` already exist before revision 1, verifies the JSON `run_id`, archives them to `revisions/run-report-rev-0000.{json,md}`, and records revision `0` in `revisions/report.history.json`. Legacy source files are retained.
  - Writes `revisions/run-report-rev-NNNN.{json,md}`, updates `run-report.{json,md}`, and updates `revisions/report.history.json`. Existing history entries keep their original paths, including legacy revision names.
  - `load_report_history(out_dir, *, expected_run_id=None) -> ReportHistory` reloads persisted revision metadata and enforces `run_id` consistency.

### `src/base_harness/report/revalidation.py`
- **`SafeHttpVulnerabilityRevalidator(executor, *, transaction_store=None, traffic_store=None, policy_guard=None, catalog=None, out_dir=None, expected_run_id=None, required_headers=DEFAULT_REQUIRED_SECURITY_HEADERS, http_tool_name="http_request", timeout_s=10.0, clock=...)`** (aliases: `IndependentRevalidator`, `CallableRevalidator`):
  - Implements `VulnerabilityRevalidator.revalidate(record, snapshots) -> RevalidationResult`.
  - `revalidate_record(record, snapshots=(), *, expected_run_id=None, out_dir=None) -> RevalidationHistoryEntry`
  - `revalidate_run(result, *, out_dir=None) -> RunRevalidationReport`
  - `__call__(target, ...)` accepts either `VulnerabilityRecord` or `EngineRunResult`.
- **Supported Check Boundary & Conservative Header Semantics:**
  - `SUPPORTED_REVALIDATION_CHECKS`: `{"security-headers", "security_headers", "headers", "http-security-headers", "missing-security-headers"}`.
  - **2xx-only responses:** Only successful `2xx` HTTP responses with complete (non-truncated, non-error) captures yield `CONFIRMED` or `REFUTED`. Redirects (`3xx`), `1xx`, `4xx` (`401`/`403`/`404`/`405`), `5xx`, timeouts, and truncated bodies return `INCONCLUSIVE`.
  - **Explicitly supported headers (`SUPPORTED_HEADER_RULES`):**
    - `x-content-type-options`: valid only when exact lowercased value equals `"nosniff"` (rejects `"notnosniff"`, multiple/conflicting values).
    - `x-frame-options`: valid only when exact lowercased value is `"deny"` or `"sameorigin"`.
    - `strict-transport-security`: valid only with positive integer `max-age=<N>` (`N > 0`) and valid HSTS directives (`includesubdomains`, `preload`).
    - `referrer-policy`: valid only when effective policy token is in `{"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}`.
    - `cross-origin-opener-policy`: valid only when `"same-origin"` or `"same-origin-allow-popups"`.
    - `cross-origin-resource-policy`: valid only when `"same-origin"` or `"same-site"`.
    - `content-security-policy`: **presence-only** (`content-security-policy (presence-only)` explicitly labeled in `detail`). Missing CSP is flagged as absent; present CSP with unrecognized directives or `'unsafe-inline'`/`'unsafe-eval'`/`*` tokens returns `INCONCLUSIVE`; CSP strength claims in findings return `INCONCLUSIVE`; `PASS` findings mentioning CSP return `INCONCLUSIVE` when CSP is present (since presence-only cannot verify strength).
  - **No prose header inference:** Target header selection inspects only `finding.title` and `finding.reason_code`, ignoring unrelated headers mentioned in `rationale`/`missing_evidence`/`evidence.note`. Unsupported headers or ambiguous multi-header titles return `INCONCLUSIVE`.
  - **Credential-bearing target URLs refused:** URLs containing embedded userinfo, session path segments, or sensitive query parameters (`token`, `api_key`, `secret`, `password`, etc.) return `INCONCLUSIVE` (`INVALID_TARGET`) with zero HTTP requests sent and are masked in `target`, `detail`, `fresh_snapshot`, and `revalidation.history.json`.
- **Durable History:**
  - Appends `RevalidationHistoryEntry` via per-file atomic write (`revalidation.history.json`) serialized under `_get_path_lock(out_dir)`, preserving prior entries across restarts and enforcing `run_id` consistency.
  - `load_revalidation_history(history_path, *, expected_run_id=None) -> RevalidationHistory` validates manifest/entry `run_id` integrity.

---

## 3. Per-Vulnerability Evidence Workflow Outcomes

Every vulnerability in a `ReportRevisionResult` has exactly one `VulnerabilityEvidenceOutcome` (in `ReportRevisionResult.vulnerability_outcomes`, persisted in `ReportRevisionMetadata.vulnerability_outcomes` / `report.history.json`, and in the revision JSON as top-level `vulnerability_outcomes` with per-status summary counts). The Markdown report prints an "Evidence Workflow" entry per vulnerability, with explicit "No verified evidence found" / "All candidate evidence rejected" text.

| Status | Meaning |
|---|---|
| `bound` | at least one new snapshot was verified and bound in this invocation |
| `already_bound` | no new snapshot; the vulnerability already has populated verified snapshots (no search is run, so repeated invocations are stable and never duplicate snapshots) |
| `no_evidence` | search ran with zero usable hits, or search is disabled and there were no candidates |
| `rejected` | candidates existed, all were rejected, and nothing was previously bound |
| `skipped` | not selected via `vulnerability_ids`; record copied unchanged |

Each new item also records `search.storage` (available, not_configured, busy, unreadable), `coverage` (complete, scan_limited, not_searched), `scanned`, `scan_limit` (2,000), `candidate_limited`, `no_response_count` and `as_of_seq`. Counts describe examined records. The returned candidate cap and scanned input coverage are independent. A matched request lacking a response contributes to `no_response_count`. An explicit binding to a missing store is rejected with `TRAFFIC_STORE_MISSING`. Contention rejects explicit bindings with `TRAFFIC_STORE_BUSY`; a zero-byte, corrupt or incompatible store uses `TRAFFIC_STORE_UNREADABLE`. Both report `coverage=not_searched`. Busy outcomes additionally retain `search.reason` and `search.next_action`. A nonempty rollback journal yields `rollback_journal_present` and `consult_store_owner`. Other snapshot contention or timeout yields `snapshot_unavailable` and `retry_after_writes_settle`. The report Markdown shows the same reason and action. The built-in explicit lookup shares the automatic search read transaction and its committed view. Older outcomes have no recorded search metadata.

Outcome fields: `vulnerability_id`, `status`, `searched`, `search_filters` (run/intent/worker/target masked/limit), `discovered_count`, `search_truncated`, `accepted_count`, `rejected_count`, `added_snapshot_ids`, `bound_snapshot_ids`, `reason_codes` (sorted distinct binding reason codes), `detail` (masked). New snapshot ids never collide with existing ones (`snap-{worker[:8]}-{seq}` increments until unique). Old `report.history.json` files without `vulnerability_outcomes` still load; unknown status values are rejected fail-closed. The reporter never changes `finding.verdict` or `status`.

## 4. Integrated API

### Manager (`RunManager`, `src/base_harness/engine/manager.py`)
`RunManager` does not import `base_harness.report` (architecture test); callbacks are injected by `Harness.create_manager`.
- `update_report(run_id, **options) -> EngineRunResult` and `revalidate_run(run_id, **options) -> EngineRunResult` (return types unchanged). The injected callbacks may return an `EngineRunResult` or an object with `.result` (a `ReportRevisionResult`); the manager unwraps it, keeps run identity/original-snapshot checks, and records the latest revision.
- `get_report_revision(run_id) -> Any | None`: deep copy of the latest revision object produced through this manager.
- `get_report_history(run_id) -> Any`: durable revision history via the injected `report_history` callback (`NotImplementedError` if absent). Harness wires it to `load_report_history(run_dir, expected_run_id=run_id)` and returns an empty `ReportHistory` when no history file exists.
- `search_traffic(run_id, *, vulnerability_id=None, **filters)`: with `vulnerability_id`, the vulnerability must exist in the run (otherwise `EngineError("unknown vulnerability_id: ...")`); combining it with `intent_id`/`worker_run_id`/`target` raises `ValueError`; scope filters are derived from the vulnerability record.

### Harness callbacks (`src/base_harness/app.py`)
- `Harness.update_report(...)` / `Harness.revalidate_run(...)` return the `ReportRevisionResult`. New options: `vulnerability_ids`, `max_auto_candidates`. With a `traffic_db` configured, the report is augmented on the revision result.
- `Harness.search_traffic` applies `text_query` before pagination over a bounded scan (earlier it filtered an already-limited page).

### HTTP endpoints (`LocalRunServer`; see [server.md](server.md))
- `GET /runs/{id}/traffic?vulnerability_id=...`: combining it with `intent_id`/`worker_run_id`/`target` returns `400 invalid_query_param`; an unknown vulnerability returns `404 vulnerability_not_found`.
- `POST /runs/{id}/report`: options `auto_discover`, `note`, `strict`, `include_persisted_revalidation`, `vulnerability_ids` (1..200 unique non-blank), `max_auto_candidates` (1..50, not bool), `bindings` (`{vuln_id: [{transaction_id, field?, quote?, note?}]}`; ≤50 vulnerabilities, ≤20 items each, strings ≤2000 chars, `field` empty or starting with `/`, unknown keys → `400`). The server maps `bindings` to `bindings_by_vulnerability`; sending the `bindings_by_vulnerability` key itself is rejected.
- `POST /runs/{id}/revalidate`: only `note`, `strict` and `required_headers` are accepted; `auto_discover` and `timeout_s` now return `400` (this corrects an earlier contract that allowed them).
- Both POST responses carry the serialized result plus `report_revision_available`. `report_revision` (`revision`, `created_at`, `added_snapshot_ids`, `vulnerability_outcomes`, `binding_outcomes`, `issues`; no filesystem paths) also carries `note` and is exactly the revision produced by that call (`RunManager.update_report_operation` / `revalidate_run_operation` return a `RunOperationResult(result, revision)` atomically), so concurrent calls never receive each other's revision; `report_revision_available` is `false` only when the manager has no operation methods or the operation produced no revision. `get_report_revision()` remains the latest-revision getter for UI polling, not per-call correlation.
- `GET /runs/{id}/report/revisions` → `{"run_id", "revisions": [...]}` sanitized metadata. When pre-existing current or legacy reports are archived before the first revision, the history includes baseline revision `0` (`revisions/run-report-rev-0000.*`).

### Korean human reports and legacy runs

New engine and revision Markdown renders its headings and field labels in Korean. The default worker prompt asks the existing worker model to write finding prose in Korean, and the existing tool-free planner finalization is the Korean synthesis stage; no extra translation call receives raw HTTP traffic. Captured HTTP text, URLs, IDs, status codes, verdicts, and machine-readable JSON values remain unchanged. A custom worker prompt, custom planner/finalizer, older English finding, or failed/unavailable finalization can still leave English prose in Markdown; the renderer does not invent a Korean translation and continues to write the report if synthesis fails.

For an existing run such as `runs/experiments/bank-file-download/bank-file-download-c07e7da2`, leave `run.report.json` and `run.report.md` untouched. Copy the run directory to a separate location first, then copy those files there as `run-report.json` and `run-report.md`; translate only prose in the copied Markdown after checking that evidence excerpts, code blocks, URLs, IDs, status codes, verdicts, and JSON are byte-for-byte unchanged. The `04_reporting` example can read either JSON filename and write new-name revisions and exports to its separate output directory, but its partial state reconstruction does not reproduce every section of the original engine report or provide a model translation of historical prose.

### Events
`report_updated` (`EngineEventType.REPORT_UPDATED`) and `revalidation_completed` (`REVALIDATION_COMPLETED`) carry `vulnerabilities_count`, `evidence_snapshots_count` and, when a revision object was returned, `revision`, `added_snapshot_ids` (≤50), `vulnerability_outcomes` (≤100 entries of `vulnerability_id`/`status`/`accepted_count`/`rejected_count`) and `issues_count`. All event data is redacted.

### Cross-worker transaction reads
A later-round worker may pass an earlier worker's transaction id of the **same run** to `http_extract` (and `http_compare`). `TransactionStore.resolve_reference` reads it from the durable `TrafficStore` using the code-bound run id; the tool argument is only a selector: `http_extract.source_worker_run_id`, `http_compare.baseline_source_worker_run_id` / `test_source_worker_run_id`. The selector is required only when the id is ambiguous (captured by several workers). Rules: no request is sent; the result is a labeled read-only masked reference cached per worker; a worker's own transactions win; another run's ids stay unknown; sources outside the objective scope, unscoped workers and re-pointing a cached id to another worker are refused. When a finding cites a referenced transaction, `report_finding` persists it as a `source='reference'` entry owned by the reading worker with provenance (`source_worker_run_id`, `source_intent_id`, `source_transaction_id`). The reporter re-verifies it (original capture in this run, same intent, in scope, identical masked request/response, not a reference of a reference, no forged provenance on non-reference records) and otherwise rejects with `REFERENCE_PROVENANCE_INVALID`. Markdown reports label reference snapshots.

### Objective outcome fields in reports
Revision JSON/Markdown include `objective_outcome`, `exit_code`, `synthesis_status`, `final_synthesis` and `incomplete_work` (see [iterative-engine-report.md](../reviews/iterative-engine-report.md)). Lifecycle `completed` only means the run settled.

### Limitations
- Auto-discovered snapshots without a `quote` are observation evidence only and never change verdicts; verdict-relevant evidence needs an explicit, verified `field`/`quote` binding.
- No replay: only stored traffic is searched; revalidation remains the existing fresh safe GET for supported header checks.
- `report_revision` may be omitted from a response (`report_revision_available: false`) when it cannot be proven to match.
- Locking is in-process; one Manager/process must own each run directory. Revision writes are ordered per-file atomic, not a multi-file transaction.
- Verification of this feature is offline-only (deterministic local fixtures, no live model or network). Historical live evidence is unchanged: the live 3-round traversal succeeded earlier, and the credential-masking fix is only offline-verified.

---

## 5. Optional Standalone Post-Run Prose via Claude Code CLI (`base_harness.postprocess`)

`python -m base_harness.postprocess --mode report|evaluate` provides an optional, standalone text-processing wrapper over the official `claude` CLI, completely independent of `AgentLoop`, `TrafficReporter`, and `provider-1` configuration.

- **Sanitized finalized `stdin` -> text `stdout`:** Callers must pipe only finalized, already-sanitized text (e.g., masked `run-report.md` or `<scan_id>.scan.md`; never raw worker `.events.jsonl` logs or secrets), up to `131,072` bytes (`128 KiB`). `postprocess.py` does not run `base_harness.redaction` itself and transfers `stdin` to the local `claude` CLI and its upstream service under the operator's native Claude Code setup.
- **Auth, isolation, and verification limits:** Read-only `--help` review of installed Claude Code `2.1.330` found that `--bare` precludes OAuth/subscription sign-in, so `postprocess.py` omits `--bare` and combines `--setting-sources ""`, restriction/tool-disabling flags, a `/tmp` `cwd`, and `claude_code_environment()` (omitting `ANTHROPIC_API_KEY` from the shell while keeping `HOME`/`CLAUDE_CONFIG_DIR`/keyring paths). Managed hooks may still apply, and this does not guarantee full isolation or any specific billing mode, subscription, or quota. Only the offline fake-`claude` boundary (`tests/test_postprocess_cli.py`), architecture checks, and CLI help were verified; live `claude` execution is untested.
- **Advisory prose vs. canonical records:** `base_harness.postprocess` writes generated prose only to `stdout` (emitting nothing to `stdout` on failure) and never creates or mutates `Finding`, `VulnerabilityRecord`, `EvidenceSnapshot`, `revisions/`, `revalidation.history.json`, or `accuracy-1` (`base_harness.evaluation`) outputs.
- **Request vs. attempt metadata:** Optional `--metadata` writes `request_id` (task) vs. `attempt_id` (concrete CLI invocation, `null` on pre-launch input failure) to `stderr`, keeping unverified remote `"confirmed"` fields as `null`.

See [postprocess.md](../runtime/postprocess.md) for the complete CLI contract, limits, exit codes, and offline example.
