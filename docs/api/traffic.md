# Durable Traffic Storage, Shared Redaction & HTTP Forward Proxy

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

> 이 문서는 HTTP 트래픽 저장·프록시·마스킹을 붙이는 개발자를 위한 안내입니다. 핵심은 어떤 값을 가리고, 어디에 저장하며, 프록시가 무엇을 거절하는지입니다.

## 이 문서에서 쓰는 말

- **마스킹**: 비밀번호·토큰·쿠키 같은 비밀값을 `[masked]` 같은 표시로 바꾸는 일입니다.
- **거래(transaction)**: HTTP 요청과 응답 한 쌍의 기록입니다.
- **실행 범위(run-scoped)**: 하나의 실행(`run_id`) 안에서만 읽고 쓰도록 범위가 정해진 것을 뜻합니다.
- **포워드 프록시**: 클라이언트 대신 대상 서버로 HTTP 요청을 전달하는 중간 서버입니다.
- **곁파일**: SQLite가 `traffic.sqlite3` 옆에 만드는 `-wal`, `-shm`, 롤백 저널 같은 보조 파일입니다.

여기 나오는 프록시와 저장소 한도는 이 하위 시스템에만 해당합니다. 실행 수준의 한도(시간 예산, 취소, 버려진 스레드, 실행 정산 뒤 원시 기록의 동작)는 [execution-limits.md](../runtime/execution-limits.md)에 정의합니다.

트래픽과 마스킹 하위 시스템은 다음을 제공합니다.

1. **공통 마스킹 (`base_harness.redaction`)** ([`src/base_harness/redaction.py`](../../src/base_harness/redaction.py)): `TrafficStore`, `TransactionStore`, `Reporter`/재검증 모듈이 함께 쓰는 자격 증명 마스킹과 UTF-8 본문 크기 제한의 단일 출처입니다.
2. **`TrafficStore` & `TrafficEntry`** ([`src/base_harness/traffic/store.py`](../../src/base_harness/traffic/store.py)): 마스킹하고 크기를 제한한 HTTP 거래를 SQLite로 영구 저장하는, 스레드 안전한 실행 범위 저장소입니다.
3. **`HttpForwardProxy` & `ProxyConfig`** ([`src/base_harness/traffic/proxy.py`](../../src/base_harness/traffic/proxy.py)): 기본 바인딩이 루프백인 HTTP/1.1 포워드 프록시입니다. 허용된 HTTP·HTTPS 요청만 전달하고, 상태 변경 메서드에는 `PolicyGuard`의 명시 승인을 요구하고, 연결 수와 누적 요청 시간을 제한하며, `close()` 때 핸들러가 정상적으로 끝나기를 기다린 뒤 교환 내용을 `TrafficStore`에 기록합니다.
4. **`TransactionStore`와 `Harness` 연동** ([`src/base_harness/tools/transactions.py`](../../src/base_harness/tools/transactions.py), [`src/base_harness/tools/builtin/common/http.py`](../../src/base_harness/tools/builtin/common/http.py), [`src/base_harness/app.py`](../../src/base_harness/app.py)): 기본 반복 실행 도구를 위해 실행별 `traffic.sqlite3`를 자동으로 영구 저장합니다. `worker_binding`으로 워커 호출을 상관시키고, `HttpForwardProxy`와 `http_tools`가 같은 호출을 중복 기록하지 않게 하며, `Harness.run_iterative`와 `Harness.create_manager` 모두에서 실행 지역 자원을 결정적으로 정리합니다.

---

## Architecture & Module Isolation

- `src/base_harness/redaction.py`는 `base_harness.types.to_jsonable`과 Python 표준 라이브러리만 가져옵니다(`SHARED`에 속함).
- `src/base_harness/traffic/`은 `SHARED`(`types`, `protocols`, `errors`, `config`, `redaction`), 자기 모듈, Python 표준 라이브러리만 가져옵니다. `os.environ`은 절대 읽지 않습니다.
- `src/base_harness/tools/transactions.py`는 `base_harness.redaction`에서 `MASK`와 `mask_record`를 가져오고, `base_harness.traffic`은 가져오지 않은 채 구조적으로 맞는 `durable_sink`를 받습니다.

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

- `redact_traffic_record(record, *, max_body_bytes=262_144) -> dict[str, Any]`는 `to_jsonable`로 깊은 사본을 만들고 호출자의 딕셔너리는 바꾸지 않습니다. 이 함수는 다음을 마스킹합니다: 헤더의 자격 증명(`Authorization`, `Proxy-Authorization`, `Cookie`, 속성을 보존하는 `Set-Cookie`, `X-API-Key`, token/session/secret 헤더), URL(사용자 정보, 행렬 `;jsessionid=`/세션 토큰, 쿼리 매개변수, `request["query"]`), JSON·폼 본문, `Bearer`/`Basic` 토큰, 헤더 행·URL 안에 들어 있는 비밀 문자열, 본문·오류에서 수집한 비밀 리터럴(`len >= 4`). 그리고 UTF-8 본문 텍스트를 `max_body_bytes`에서 자르며 `bytes`를 갱신하고 `truncated=True`로 표시합니다.
- `mask_record(record)`와 `mask_transaction_record(record, *, max_body_bytes=None)`는 같은 구현을 공유합니다. 다만 `TransactionStore`와 `Reporter` 호환을 위해 기본값은 `max_body_bytes=None`(자르지 않음)입니다.

---

## SQLite Schema & Lifecycle (`TrafficStore`)

- **스키마 버전 상수:** `TRAFFIC_DB_SCHEMA_VERSION = "base-harness-traffic-sqlite-1"`, `PRAGMA user_version = 1`.
- **시작 시 검증:** 기존 데이터베이스를 열면 `PRAGMA user_version`, `traffic_meta.schema_version`, 필요한 `traffic_entries` 열 전부(`seq`, `run_id`, `intent_id`, `worker_run_id`, `transaction_id`, `source`, `created_at`, `method`, `url`, `status_code`, `record_json`)를 확인합니다. 손상된 파일, 버전 없는 테이블, 빠진 열, 버전 불일치는 `TrafficSchemaError`를 냅니다.
- **테이블과 고유성:**
  - `traffic_meta(key PRIMARY KEY, value)`
  - `traffic_entries(..., UNIQUE (run_id, worker_run_id, transaction_id))`
  - 복합 인덱스: `(run_id, seq)`, `(run_id, intent_id, seq)`, `(run_id, worker_run_id, seq)`, `(run_id, transaction_id, seq)`, `(run_id, source, seq)`.
- **스레드 안전성과 내구성:** `threading.RLock`으로 보호하고, `isolation_level=None`에서 명시적 `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`을 씁니다. 저널 모드는 `WAL`, `synchronous=NORMAL`, `busy_timeout=5000`입니다.
- **명시적 수명주기:** `with TrafficStore(path) as store:`를 쓰거나 종료할 때 `store.close()`를 호출합니다. `close()` 뒤의 호출은 `TrafficStoreClosedError`를 냅니다.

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

- **원자적 고유성:** 중복 `(run_id, worker_run_id, transaction_id)`는 `ValueError`를 냅니다(`sqlite3.IntegrityError` 롤백, 원자적). `get(run_id="run-1", transaction_id="c1")`을 `worker_run_id` 없이 호출하면 모호하지 않을 때 성공하고, 여러 워커가 그 `transaction_id`를 공유하면 `ValueError`를 냅니다.
- **불변 출력:** `TrafficEntry`는 frozen 슬롯 데이터클래스입니다. `.record`(와 `.masked_record` / `.masked_transaction` 별칭)는 `base_harness.types.freeze_mapping`으로 깊이 동결됩니다.

---

## `TransactionStore` Durable Integration

`TransactionStore`는 인자 없는 `TransactionStore()` 생성과 계속 호환됩니다.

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

- **상태 변경 메서드는 기본 거부:** 읽기 전용 메서드(`GET`, `HEAD`, `OPTIONS`)는 `mutating=False`로 실행됩니다. 지원하는 비읽기 메서드(`POST`, `PUT`, `PATCH`, `DELETE`)는 `guard is None`이면 `403`으로 거부합니다. 가드가 있으면 `guard.check(spec, {"url": url, "method": method})`로 확인하며 `spec.mutating=True`와 실제 HTTP 메서드를 넘깁니다(`Approval(tool="http_proxy", ...)`).
- **핸들러 전 연결·스레드 제한:** `_ProxyHTTPServer.process_request`는 핸들러 스레드를 만들거나 헤더를 읽기 전에 클라이언트 슬롯을 잡습니다. 연결이 넘치면 스레드를 쓰지 않고 바로 `503`을 보냅니다.
- **누적 요청 시간 제한:** `_DeadlineRawSocketIO`는 느리게 조금씩 보내는 클라이언트 헤더/본문(`408`)과 느린 업스트림 헤더/본문(`504`, `timeout=True`로 기록)에 `max_request_duration_s`를 적용합니다.
- **핸들러 정상 정리:** `HttpForwardProxy.close()`는 활성 핸들러 스레드가 끝나기를 기다린 뒤(필요하면 막힌 소켓을 끊음) 돌아갑니다. 그래서 그 뒤에 `TrafficStore.close()`를 안전하게 실행할 수 있습니다.
- **프로토콜과 범위 강제:** HTTP와 검사한 HTTPS를 지원하며, 지원하지 않는 스킴은 `501`을 반환합니다. CONNECT 대상은 `allowed_hosts` 안에 있어야 합니다(아니면 `403`). 해독한 각 요청은 그 CONNECT authority와 맞아야 하고 일반 정책 검사를 통과해야 합니다. `allowed_hosts`가 비어 있으면 모두 거부합니다(`403`). URL userinfo는 거부합니다(`403`). `Host` 불일치는 거부합니다(`400`). 리다이렉트는 따라가지 않습니다. hop-by-hop 헤더와 내부 `X-Harness-*` / `X-Base-Harness-*` 헤더는 제거합니다.
- **HTTPS 인증서 신뢰:** 프록시마다 임시 CA를 만들고 닫을 때 그 파일을 지웁니다. 외부 클라이언트는 `httpx.Client(proxy=proxy.proxy_url, verify=proxy.client_ssl_context())`를 쓰거나 `proxy.ca_file`을 신뢰할 수 있습니다. 업스트림 인증서는 계속 검증합니다. 사설 CA를 쓰는 업스트림에는 `ProxyConfig(upstream_ca_file="ca.pem")`를 설정합니다.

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

- **기본 반복 실행 도구(`tools=None`):** `ExplorationEngine.run` 주위의 `_ResourceScopedEngine`이 실행 지역 `TrafficStore(run_dir / "traffic.sqlite3")`(및 선택적 `HttpForwardProxy`)를 엽니다. `TransactionStore.worker_binding(worker_run_id, run_id, intent.id)`로 워커 상관을 묶고, 프록시가 캡처한 호출(`source == "proxy"`)을 중복 기록하지 않게 하며, `finally`에서 프록시와 저장소를 닫습니다(`RunManager(..., on_run_cleanup=...)`에도 등록). `reports["traffic_db"]`를 노출합니다.
- **최초·실행 후 보고서 정리:** `_write_engine_reports`는 `atomic_write_bytes`를 통해 `render_report_json`과 `render_report_markdown`에 맡깁니다. 그래서 최초 `run-report.json` / `run-report.md`(와 보관된 `rev-0000`)가 `ObjectiveSpec`, `Finding`, `ExplorationState`, `EvidenceSnapshot`의 자격 증명을 마스킹합니다. 기존 `run.report.*` 파일은 레거시 입력으로 계속 읽을 수 있습니다.
- **`Harness.create_manager`가 연결하는 `RunManager` 콜백:**
  - `search_traffic(run_id, run_dir, **filters)`: 호출마다 `TrafficStore(run_dir / "traffic.sqlite3")`를 열어 실행 범위의 한정된 검색을 합니다.
  - `update_report(result, run_dir, **options)`: `TrafficReporter(store).verify_and_bind(...)`를 실행하고 보고서 리비전을 원자적으로 저장합니다.
  - `revalidate(result, run_dir, **options)`: `TrafficStore`를 열고, 선택으로 켜져 있으면 범위가 정해진 `HttpForwardProxy`를 시작합니다. 새 `TransactionStore`로 `SafeHttpVulnerabilityRevalidator.revalidate_run`을 실행하고, 새 재검증 스냅샷을 보존된 원본과 함께 합친 뒤 `TrafficReporter.verify_and_bind`를 실행합니다.
  - `exporter`: 기본값은 `DefaultRunExporter()`이며 `CSV`, `EVIDENCE_ZIP`, `JSON`, `MARKDOWN`을 지원합니다.
- **감사 경계:** 워커별 `.events.jsonl` 로그는 로컬 진단 로그로 남습니다. `DefaultRunExporter`나 `RunManager` UI 이벤트/보고서 API는 이 로그를 읽거나 묶지 않습니다.
- **HTTP 도구의 선택적 프록시 전송:** `default_tools(..., proxy=...)`와 `http_tools(..., proxy=...)`는 고정 URL, `HttpProxy` 객체, 또는 둘 중 하나를 반환하는 호출 가능 객체를 받습니다. 프록시 객체는 검사한 HTTPS에 대한 CA 신뢰를 자동으로 제공하며, `Harness`가 자신이 쓰는 프록시 인스턴스를 넘깁니다. 도구는 `trust_env=False`로 상관 헤더(`X-Harness-Run-Id`, `X-Harness-Intent-Id`, `X-Harness-Worker-Run-Id`, `X-Harness-Transaction-Id`)를 보내고, 내부 헤더는 저장하는 도구 요청 기록에서 뺍니다. `Harness`는 `http_send` 승인을 `http_proxy`에도 그대로 반영해 프록시 가드가 독립적으로 집행하게 하며, `http_send`의 예산을 두 번 쓰지 않습니다.
- **사용자 지정 도구(`tools=...`):** 이전 동작을 바꾸지 않고 유지하며 `traffic.sqlite3`를 만들지 않습니다. 사용자 지정 도구와 함께 `use_http_proxy=True`나 `proxy_config`를 넘기면 `ValueError`를 냅니다.

### Remaining Shared Test Registry Note

[`tests/test_architecture.py`](../../tests/test_architecture.py)(통합 담당자 소유)에 `"redaction"`을 `SHARED`에, `"traffic"`을 `MODULES`에 추가합니다.

```python
SHARED = {"types", "protocols", "errors", "config", "redaction"}
MODULES = ["model", "tools", "policy", "audit", "report", "loop", "safety", "planner", "engine", "traffic"]
```

## Cross-worker reads of persisted traffic

`TransactionStore.resolve_reference`를 쓰면 `http_extract` / `http_compare`가 **같은 실행**의 앞선 워커가 캡처한 거래를 영속 저장소에서 읽을 수 있습니다(선택자 `source_worker_run_id`, `baseline_source_worker_run_id`, `test_source_worker_run_id`). 결과는 읽기 전용이고 마스킹됐으며 범위를 확인한 참조입니다(요청을 보내지 않음). 다른 실행의 ID는 모르는 것으로 남습니다. 영속 저장할 때 참조는 `source='reference'`로 저장되며 리포터가 다시 확인합니다(`REFERENCE_PROVENANCE_INVALID`). [reporter.md](reporter.md) 참고.
