# Durable Traffic Storage, Shared Redaction & HTTP Forward Proxy

Proxy and store limits below are specific to this subsystem. Run-level limits (time budgets,
cancellation, abandoned threads, raw-record behaviour after a run settles) are defined in
[execution-limits.md](../runtime/execution-limits.md).

The traffic and redaction subsystem provides:

1. **Shared Redaction (`base_harness.redaction`)** ([`src/base_harness/redaction.py`](../../src/base_harness/redaction.py)): Single source of truth for credential redaction and UTF-8 body bounding across `TrafficStore`, `TransactionStore`, and `Reporter`/revalidation modules.
2. **`TrafficStore` & `TrafficEntry`** ([`src/base_harness/traffic/store.py`](../../src/base_harness/traffic/store.py)): SQLite-backed durable, thread-safe, run-scoped storage for masked and bounded HTTP transactions.
3. **`HttpForwardProxy` & `ProxyConfig`** ([`src/base_harness/traffic/proxy.py`](../../src/base_harness/traffic/proxy.py)): Concrete, loopback-default, policy-enforced HTTP/1.1 forward proxy that forwards allowed HTTP and HTTPS requests, enforces explicit `PolicyGuard` approval on mutating methods, bounds accepted connections and cumulative request duration, settles handlers cleanly on `close()`, and captures exchanges into `TrafficStore`.
4. **`TransactionStore` & `Harness` Integration** ([`src/base_harness/tools/transactions.py`](../../src/base_harness/tools/transactions.py), [`src/base_harness/tools/builtin/common/http.py`](../../src/base_harness/tools/builtin/common/http.py), [`src/base_harness/app.py`](../../src/base_harness/app.py)): Persists per-run `traffic.sqlite3` automatically for default iterative tools, correlates worker calls via `worker_binding`, avoids duplicate keys when `HttpForwardProxy` and `http_tools` capture the same call, and settles all run-local resources deterministically in both `Harness.run_iterative` and `Harness.create_manager`.

---

## Architecture & Module Isolation

- `src/base_harness/redaction.py` imports only `base_harness.types.to_jsonable` and the Python standard library (belongs in `SHARED`).
- `src/base_harness/traffic/` imports only from `SHARED` (`types`, `protocols`, `errors`, `config`, `redaction`), itself, and the Python standard library; it never reads `os.environ`.
- `src/base_harness/tools/transactions.py` imports `MASK` and `mask_record` from `base_harness.redaction` and accepts a structural `durable_sink` without importing `base_harness.traffic`.

```mermaid
flowchart LR
    W["Worker Loop (worker_run_id)"] -->|raw record| TS["TransactionStore (worker-local)"]
    TS -->|worker_binding -> masked append| DB[("TrafficStore (traffic.sqlite3)")]
    HT["http_request / http_send (opt-in proxy)"] -->|HTTP/HTTPS + X-Harness-*| PRX["HttpForwardProxy (127.0.0.1:port)"]
    PRX -->|strip X-Harness-* & hop-by-hop| TGT["Allowed Target"]
    PRX -->|masked append source='proxy'| DB
    RPT["Reporter / Export / Restart"] -->|search / get (run_id required)| DB
```

---

## Shared Redaction (`base_harness.redaction`)

```python
from base_harness.redaction import (
    DEFAULT_MAX_BODY_BYTES,
    MASK,
    is_sensitive_name,
    mask_record,
    mask_text,
    mask_transaction_record,
    mask_url,
    redact_traffic_record,
)
```

- `redact_traffic_record(record, *, max_body_bytes=262_144) -> dict[str, Any]` deep-copies via `to_jsonable` without mutating the caller's dictionary, masks credentials across headers (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` preserving attributes, `X-API-Key`, token/session/secret headers), URLs (userinfo, matrix `;jsessionid=`/session tokens, query params, and `request["query"]`), JSON/form bodies, `Bearer`/`Basic` tokens, inline header lines/URLs, harvested secret literals (`len >= 4`) in bodies/errors, and bounds UTF-8 body text to `max_body_bytes` (updating `bytes` and `truncated=True`).
- `mask_record(record)` and `mask_transaction_record(record, *, max_body_bytes=None)` share the exact same implementation while defaulting to `max_body_bytes=None` (non-truncating) for `TransactionStore` and `Reporter` compatibility.

---

## SQLite Schema & Lifecycle (`TrafficStore`)

- **Schema version constant:** `TRAFFIC_DB_SCHEMA_VERSION = "base-harness-traffic-sqlite-1"` and `PRAGMA user_version = 1`.
- **Startup validation:** Opening an existing database verifies `PRAGMA user_version`, `traffic_meta.schema_version`, and all required `traffic_entries` columns (`seq`, `run_id`, `intent_id`, `worker_run_id`, `transaction_id`, `source`, `created_at`, `method`, `url`, `status_code`, `record_json`). Corrupted files, unversioned tables, missing columns, or version mismatches raise `TrafficSchemaError`.
- **Tables & uniqueness:**
  - `traffic_meta(key PRIMARY KEY, value)`
  - `traffic_entries(..., UNIQUE (run_id, worker_run_id, transaction_id))`
  - Composite indexes: `(run_id, seq)`, `(run_id, intent_id, seq)`, `(run_id, worker_run_id, seq)`, `(run_id, transaction_id, seq)`, and `(run_id, source, seq)`.
- **Thread safety & durability:** Protected by `threading.RLock`, `isolation_level=None` with explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`, `WAL` journal mode, `synchronous=NORMAL`, and `busy_timeout=5000`.
- **Explicit lifecycle:** Use `with TrafficStore(path) as store:` or call `store.close()` on shutdown. Calls after `close()` raise `TrafficStoreClosedError`.

### Public `TrafficStore` API

```python
from base_harness.traffic import TrafficEntry, TrafficStore

with TrafficStore(
    path,                      # Path | str (supports ":memory:" for tests)
    max_body_bytes=262_144,    # UTF-8 capture cap per stored request/response body
    max_search_limit=500,      # hard upper bound on search(limit=...)
) as store:
    entry: TrafficEntry = store.append(
        run_id="run-1",
        intent_id="intent-headers",
        worker_run_id="worker-1",
        record=raw_record,
        source="tool",         # e.g. "tool" or "proxy"
    )
    entries: tuple[TrafficEntry, ...] = store.search(
        run_id="run-1",        # required non-empty run_id
        intent_id=None,
        worker_run_id=None,
        transaction_id=None,   # or call_id=None
        source=None,
        method=None,
        url_prefix=None,
        status_code=None,
        limit=None,            # defaults to min(100, max_search_limit)
        offset=0,
    )
    single: TrafficEntry | None = store.get(
        run_id="run-1",
        worker_run_id="worker-1",
        transaction_id="tx-1",
    )
    total: int = store.count(run_id="run-1")
```

- **Atomic uniqueness:** Duplicate `(run_id, worker_run_id, transaction_id)` raises `ValueError` atomically (`sqlite3.IntegrityError` rolled back). Calling `get(run_id="run-1", transaction_id="c1")` without `worker_run_id` succeeds if unambiguous and raises `ValueError` if multiple workers share that `transaction_id`.
- **Immutable outputs:** `TrafficEntry` is a frozen slotted dataclass whose `.record` (and `.masked_record` / `.masked_transaction` aliases) is deeply frozen via `base_harness.types.freeze_mapping`.

---

## `TransactionStore` Durable Integration

`TransactionStore` remains backwards-compatible with zero-argument `TransactionStore()` construction:

```python
tx_store = TransactionStore(durable_sink=traffic_store)

with tx_store.worker_binding(worker_run_id, run_id, intent_id):
    # Worker executes tools using context.run_id == worker_run_id:
    # - tx_store.get(worker_run_id, call_id) returns raw unmasked evidence
    # - tx_store.add(worker_run_id, record) persists masked entry to traffic_store
    #   (automatically skipping duplicate sink.append if source=="proxy" already exists)
    ...
tx_store.discard(worker_run_id)  # clears worker-local memory; durable DB retained
```

---

## `HttpForwardProxy` & `ProxyConfig`

```python
from base_harness.config import Approval, PolicyConfig
from base_harness.policy import DefaultPolicyGuard
from base_harness.traffic import HttpForwardProxy, ProxyConfig, TrafficStore
from base_harness.types import ScopeSpec

proxy_cfg = ProxyConfig(
    bind_host="127.0.0.1",          # loopback required unless allow_non_loopback=True
    bind_port=0,                    # ephemeral port by default
    max_concurrent_clients=8,       # bounded BEFORE thread spawn / header read (503)
    max_request_body_bytes=262_144, # excess Content-Length rejected with 413
    max_response_body_bytes=262_144,# excess upstream response capped (truncated=True)
    max_header_count=128,           # excess headers rejected with 431
    upstream_timeout_s=10.0,        # per-read/connect upstream timeout
    client_timeout_s=10.0,          # per-read client socket timeout
    max_request_duration_s=15.0,    # cumulative deadline preventing slow trickles (408/504)
    max_total_requests=None,        # optional cap; exhaustion returns 429
)

policy = PolicyConfig(
    allowed_hosts=("127.0.0.1:18080",),
    approvals=(Approval("A-1", "http_proxy", "POST", "http://127.0.0.1:18080/submit", max_calls=1),),
)

with (
    TrafficStore(db_path) as store,
    HttpForwardProxy(
        store,
        policy=policy,
        scope=ScopeSpec(target_urls=("http://127.0.0.1:18080/submit",)),
        guard=DefaultPolicyGuard(policy),
        run_id="run-1",             # optional pinned run_id; else requires X-Harness-Run-Id
        config=proxy_cfg,
    ) as proxy,
):
    print(proxy.proxy_url)
```

### Proxy Security & Resource Guarantees

- **Mutating methods denied by default:** Read-only methods (`GET`, `HEAD`, `OPTIONS`) run with `mutating=False`; supported non-read methods (`POST`, `PUT`, `PATCH`, `DELETE`) are denied (`403`) whenever `guard is None` and otherwise checked via `guard.check(spec, {"url": url, "method": method})` with `spec.mutating=True` and actual HTTP method (`Approval(tool="http_proxy", ...)`).
- **Pre-handler connection/thread bounding:** `_ProxyHTTPServer.process_request` acquires a client slot before spawning any handler thread or reading headers; excess connections immediately receive `503` without consuming threads.
- **Cumulative request duration bounding:** `_DeadlineRawSocketIO` enforces `max_request_duration_s` across slow-trickle client headers/bodies (`408`) and slow-trickle upstream headers/bodies (`504`, recorded with `timeout=True`).
- **Clean handler settlement:** `HttpForwardProxy.close()` joins active handler threads (interrupting stalled sockets if needed) before returning so `TrafficStore.close()` can run safely afterward.
- **Protocol & scope enforcement:** HTTP and inspected HTTPS are supported; unsupported schemes return `501`. CONNECT targets must be in `allowed_hosts` (`403` otherwise), and each decrypted request must match its CONNECT authority and pass the usual policy checks. Empty `allowed_hosts` denies all (`403`); URL userinfo denied (`403`); `Host` mismatch denied (`400`); redirects never followed; hop-by-hop and internal `X-Harness-*` / `X-Base-Harness-*` headers stripped.
- **HTTPS certificate trust:** Each proxy creates an ephemeral CA and deletes its files on close. External clients can use `httpx.Client(proxy=proxy.proxy_url, verify=proxy.client_ssl_context())` or trust `proxy.ca_file`. Upstream certificates remain verified; set `ProxyConfig(upstream_ca_file="ca.pem")` for an upstream using a private CA.

---

## `Harness` Integration (`app.py`, `http.py`, `default_tools`)

```python
from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.traffic import ProxyConfig

harness = Harness(
    HarnessConfig.from_env(provider_file="providers/basalt.json"),
    use_http_proxy=True,            # opt-in proxy transport (default False)
    proxy_config=ProxyConfig(),     # optional custom proxy limits
)

# Synchronous iterative run: persists per-run run_dir / "traffic.sqlite3"
result = harness.run_iterative(spec)
traffic_db = result.reports["traffic_db"]

# Background / concurrent RunManager runs: same opt-in arguments supported on create_manager()
manager = harness.create_manager(use_http_proxy=True)
```

- **Default iterative tools (`tools=None`):** Opens run-local `TrafficStore(run_dir / "traffic.sqlite3")` (and optional `HttpForwardProxy`) via `_ResourceScopedEngine` around `ExplorationEngine.run`, binds worker correlation via `TransactionStore.worker_binding(worker_run_id, run_id, intent.id)`, deduplicates proxy-captured calls (`source == "proxy"`), closes proxy and store in `finally` (also registered with `RunManager(..., on_run_cleanup=...)`), and exposes `reports["traffic_db"]`.
- **Initial & post-run report sanitization:** `_write_engine_reports` delegates to `render_report_json` and `render_report_markdown` via `atomic_write_bytes` so initial `run-report.json` / `run-report.md` (and archived `rev-0000`) redact credentials across `ObjectiveSpec`, `Finding`, `ExplorationState`, and `EvidenceSnapshot`s. Existing `run.report.*` files remain readable as legacy inputs.
- **RunManager callbacks wired by `Harness.create_manager`:**
  - `search_traffic(run_id, run_dir, **filters)`: opens `TrafficStore(run_dir / "traffic.sqlite3")` per call for bounded run-scoped search.
  - `update_report(result, run_dir, **options)`: runs `TrafficReporter(store).verify_and_bind(...)` and persists atomic report revisions.
  - `revalidate(result, run_dir, **options)`: opens `TrafficStore`, starts an opt-in scoped `HttpForwardProxy` if enabled, executes `SafeHttpVulnerabilityRevalidator.revalidate_run` with a fresh `TransactionStore`, merges fresh revalidation snapshots alongside retained originals, and runs `TrafficReporter.verify_and_bind`.
  - `exporter`: defaults to `DefaultRunExporter()` supporting `CSV`, `EVIDENCE_ZIP`, `JSON`, and `MARKDOWN`.
- **Audit boundary:** Worker per-loop `.events.jsonl` logs remain local diagnostic logs and are never read or bundled by `DefaultRunExporter` or `RunManager` UI event/report APIs.
- **Opt-in proxy transport on HTTP tools:** `default_tools(..., proxy=...)` and `http_tools(..., proxy=...)` accept a static URL, an `HttpProxy` object, or a callable returning either. Proxy objects supply automatic CA trust for inspected HTTPS; `Harness` passes its active proxy instance. Tools send correlation headers (`X-Harness-Run-Id`, `X-Harness-Intent-Id`, `X-Harness-Worker-Run-Id`, `X-Harness-Transaction-Id`) with `trust_env=False` and strip internal headers from stored tool request records. `Harness` mirrors `http_send` approvals onto `http_proxy` for independent proxy guard enforcement without double-spending `http_send`'s budget.
- **Custom tools (`tools=...`):** Preserves prior behavior unchanged without creating `traffic.sqlite3`; passing `use_http_proxy=True` or `proxy_config` with custom tools raises `ValueError`.

### Remaining Shared Test Registry Note

In [`tests/test_architecture.py`](../../tests/test_architecture.py) (owned by the integrator), add `"redaction"` to `SHARED` and `"traffic"` to `MODULES`:

```python
SHARED = {"types", "protocols", "errors", "config", "redaction"}
MODULES = ["model", "tools", "policy", "audit", "report", "loop", "safety", "planner", "engine", "traffic"]
```

## Cross-worker reads of persisted traffic

`TransactionStore.resolve_reference` lets `http_extract` / `http_compare` read a transaction captured by an earlier worker of the **same run** from the durable store (selectors `source_worker_run_id`, `baseline_source_worker_run_id`, `test_source_worker_run_id`). The result is a read-only, masked, scope-checked reference (no request is sent); other runs' ids stay unknown. Persisted references are stored with `source='reference'` and are re-verified by the Reporter (`REFERENCE_PROVENANCE_INVALID`); see [reporter.md](reporter.md).
