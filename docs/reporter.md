# Callable Reporter & Independent Safe Vulnerability Revalidation

This document describes the concrete `TrafficReporter` and `SafeHttpVulnerabilityRevalidator`
implementations in `src/base_harness/report/reporter.py` and
`src/base_harness/report/revalidation.py`, along with exact integration recommendations for
`RunManager`, `Harness`, and future HTTP server endpoints.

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
    SNP --> REV["Atomic Report Revisions<br/>revisions/run.report.rev-NNNN.{json,md}<br/>revisions/report.history.json<br/>run.report.{json,md}"]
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
5. **Per-file atomic writes, ordered multi-file revisions, and in-process concurrency:** Every single artifact write (`run.report.rev-NNNN.{json,md}`, `run.report.{json,md}`, `report.history.json`, `revalidation.history.json`) uses temp-file + flush + `os.fsync` + `os.replace` for per-file crash safety. Multi-file updates are **ordered** (`rev-NNNN.*` -> `run.report.*` -> `report.history.json`) rather than an atomic multi-file filesystem transaction: if a crash occurs mid-sequence, already-written `rev-NNNN` artifacts remain durable and `report.history.json` is updated last. Concurrency locking (`_get_path_lock` and `RunManager` locks) is **in-process only**: multiple processes or separate `RunManager` instances writing to the same run directory concurrently are unsupported and require a single owner. Both `load_report_history` and `load_revalidation_history` verify `run_id` consistency across manifest and entries.

---

## 2. Public Contracts

### `src/base_harness/report/reporter.py`
- **`TrafficReporter(traffic_store, *, clock=...)`** (aliases: `CallableReporter`, `EvidenceReporter`):
  - `search_traffic(*, run_id, intent_id=None, worker_run_id=None, transaction_id=None, target=None, status_code=None, text_query=None, limit=100, offset=0) -> tuple[TrafficEntryView, ...]`
    - Requires non-empty `run_id`, enforces `entry.run_id == run_id`, and returns immutable masked `TrafficEntryView` items even after `TransactionStore.discard()`.
  - `verify_and_bind(result, *, bindings_by_vulnerability=None, auto_discover=True, revalidation=None, out_dir=None, note="", strict=False, include_persisted_revalidation=True) -> ReportRevisionResult`
  - `__call__(...)` delegates directly to `verify_and_bind(...)`.
- **Scoped Binding Rules (`EvidenceBindingOutcome`):**
  - Verifies `vuln.run_id == result.run_id == entry.run_id` (`CROSS_RUN_OR_MISSING_TRAFFIC`).
  - Verifies `entry.worker_run_id == vuln.worker_run_id` (`WORKER_SCOPE_MISMATCH`) and `intent_id` scope (`INTENT_SCOPE_MISMATCH`).
  - Verifies transaction `request.url` matches `vuln.finding.target` and respects `ObjectiveSpec.scope` (`TARGET_MISMATCH`).
  - Verifies non-`None` `response` (`MISSING_RESPONSE`), RFC 6901 JSON Pointer (`INVALID_POINTER`), and quote match via `verify_quote_in_value()` (`QUOTE_MISMATCH`).
  - If `strict=True`, any rejected candidate raises `EvidenceBindingError`.
- **Per-File Atomic Revisions & Retained History:**
  - Each file write uses temp file + flush + `os.fsync` + `os.replace` under `_get_path_lock(out_dir)` (ordered writes: `rev-NNNN.*` -> `run.report.*` -> `report.history.json`; not a multi-file atomic transaction).
  - If `run.report.json` / `run.report.md` already exist before revision 1, verifies `run_id`, archives them to `revisions/run.report.rev-0000.{json,md}`, and records revision `0` in `revisions/report.history.json`.
  - Writes `revisions/run.report.rev-NNNN.{json,md}`, updates `run.report.{json,md}`, and updates `revisions/report.history.json`.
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

## 3. Exact Integration Recommendations (For Integration Owner)

The files below are owned by the orchestrator/integration owner (`contracts.txt`) and were intentionally not modified by this module:

### A. `src/base_harness/report/__init__.py`
Re-export the public symbols so callers can import directly from `base_harness.report`:
```python
from .reporter import (
    CallableReporter,
    EvidenceBindingError,
    EvidenceBindingOutcome,
    EvidenceBindingSpec,
    EvidenceReporter,
    ReportHistory,
    ReportRevisionMetadata,
    ReportRevisionResult,
    TrafficEntryView,
    TrafficReporter,
    load_report_history,
)
from .revalidation import (
    CallableRevalidator,
    IndependentRevalidator,
    RevalidationError,
    RevalidationHistory,
    RevalidationHistoryEntry,
    RunRevalidationReport,
    SafeHttpVulnerabilityRevalidator,
    load_revalidation_history,
)
```

### B. `src/base_harness/engine/manager.py` (`RunManager`)
Add optional `traffic_store: Any | None = None`, `reporter: TrafficReporter | None = None`, and `revalidator: SafeHttpVulnerabilityRevalidator | VulnerabilityRevalidator | None = None` dependencies (or per-run factories) to `RunManager.__init__`, plus the following thread-safe methods:

1. **`search_traffic(self, run_id: str, *, intent_id: str | None = None, worker_run_id: str | None = None, transaction_id: str | None = None, target: str | None = None, status_code: int | None = None, text_query: str | None = None, limit: int = 100, offset: int = 0) -> tuple[TrafficEntryView, ...]`**
   - Validate run exists via `self._require(run_id)`.
   - Delegate to `TrafficReporter(self._traffic_store).search_traffic(run_id=run_id, ...)` so `run_id` isolation and masking are strictly enforced.

2. **`rebind_evidence(self, run_id: str, *, bindings_by_vulnerability: Mapping[str, Sequence[EvidenceBindingSpec | EvidenceRef]] | None = None, auto_discover: bool = True, note: str = "", strict: bool = False) -> ReportRevisionResult`**
   - Require `entry = self._require(run_id)` and verify `entry.result is not None` (terminal/completed result exists; raise `EngineError` if still running).
   - Run `TrafficReporter(self._traffic_store).verify_and_bind(current_result, bindings_by_vulnerability=bindings_by_vulnerability, auto_discover=auto_discover, out_dir=entry.run_dir, note=note, strict=strict)`.
   - Under `with entry.lock:`:
     - Replace `entry.vulnerabilities = rev.result.vulnerabilities`
     - Replace `entry.evidence_snapshots = rev.result.evidence_snapshots` (contains all originals plus newly added snapshots)
     - Replace `entry.result = rev.result`
     - Append an `EngineEvent` (e.g. `report_revised` / `evidence_bound`) with redacted summary (`revision`, `added_snapshot_ids`, `issues`).
   - Return `copy.deepcopy(rev)`.

3. **`revalidate_run(self, run_id: str, *, vulnerability_ids: Sequence[str] | None = None, revise_report: bool = True) -> RunRevalidationReport`**
   - Require `entry = self._require(run_id)` and verify `entry.result is not None`.
   - Use a run-scoped `SafeHttpVulnerabilityRevalidator` built with that run's scoped `DefaultToolExecutor` (enforcing `ObjectiveSpec.scope` via `DefaultPolicyGuard`), `TransactionStore`, `TrafficStore`, and `out_dir=entry.run_dir`.
   - Call `revalidator.revalidate_run(current_result, out_dir=entry.run_dir)` (or filter target `vulnerability_ids` and merge statuses into updated `VulnerabilityRecord` copies while keeping `snapshot_ids` & `evidence_snapshots` unchanged).
   - Under `with entry.lock:`:
     - Update `entry.vulnerabilities = reval_report.result.vulnerabilities`
     - Update `entry.result = reval_report.result`
     - Append an `EngineEvent` summarizing revalidation counts (`confirmed`, `refuted`, `inconclusive`).
   - If `revise_report=True` and `self._traffic_store is not None`, invoke `self.rebind_evidence(run_id, auto_discover=False, note="Updated after independent revalidation")` so `run.report.json` / `run.report.md` receive an atomic new revision with the revalidation history section.

4. **`get_report_history(self, run_id: str) -> ReportHistory` & `get_revalidation_history(self, run_id: str) -> RevalidationHistory`**
   - Require `entry = self._require(run_id)` and return `load_report_history(entry.run_dir)` and `load_revalidation_history(entry.run_dir / "revalidation.history.json")`.

5. **Recommended HTTP Server Endpoints (for future `server` layer):**
   - `GET /runs/{run_id}/traffic` -> `RunManager.search_traffic(...)`
   - `POST /runs/{run_id}/report/revisions` -> `RunManager.rebind_evidence(...)`
   - `GET /runs/{run_id}/report/revisions` -> `RunManager.get_report_history(run_id)`
   - `POST /runs/{run_id}/revalidate` -> `RunManager.revalidate_run(...)`
   - `GET /runs/{run_id}/revalidation/history` -> `RunManager.get_revalidation_history(run_id)`

### C. `src/base_harness/app.py` (`Harness`)
1. In `Harness.__init__` / `_build_engine`:
   - Accept or initialize the durable `TrafficStore(base_dir / "traffic.sqlite3")` (with explicit lifecycle `close()` on shutdown).
   - Bind worker `TransactionStore` sink to `TrafficStore` (`bind_worker(worker_run_id, run_id, intent.id)` / `unbind` in `finally` around `loop.run(...)`).
   - When `revalidator` is not explicitly provided to `run_iterative` / `create_manager`, construct a `SafeHttpVulnerabilityRevalidator(run_executor, transaction_store=run_store, traffic_store=traffic_store, out_dir=run_dir)` if the caller enables default safe revalidation, ensuring it shares the run's `_scoped_policy`.
2. In `Harness.run_iterative` and `RunManager` `on_complete`:
   - After `_write_engine_reports` writes the initial `run.report.{json,md}`, optionally invoke `TrafficReporter(traffic_store).verify_and_bind(...)` to archive `rev-0000` and produce `rev-0001` with verified durable traffic bindings and detailed Markdown/JSON output.
