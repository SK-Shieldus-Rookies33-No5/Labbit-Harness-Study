# Callable Reporter & Independent Safe Vulnerability Revalidation

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

> 이 문서는 보고서 리비전과 증거 연결을 호출하거나 고치는 개발자와 운영자를 위한 안내입니다. 핵심은 원본 증거를 바꾸지 않으면서 새 증거를 검증해 붙이고, 재검증 결과를 보수적으로 남기는 방법입니다.

처음에는 [3. Per-Vulnerability Evidence Workflow Outcomes](#3-per-vulnerability-evidence-workflow-outcomes)의 상태표로 결과가 어떤 뜻인지 보고, 구현을 고칠 때는 [2. Public Contracts](#2-public-contracts)를 봅니다.

현재 반복 실행에서는 아래에 나오는 레거시 파일 예시 대신 `run.sqlite3`가 정본입니다. 리포터는 공개 JSON·Markdown 바이트와 인용 메타데이터를 같은 리비전에 게시합니다. `load_report_history`와 `RunDB.report`는 기존 실행 경로가 아닌 DB 속 실행 ID·리비전을 사용합니다. [최신 저장 계약](../engineering/portable-run-storage.md).

이 문서는 `src/base_harness/report/reporter.py`의 `TrafficReporter` 구현과 `src/base_harness/report/revalidation.py`의 `SafeHttpVulnerabilityRevalidator` 구현, 그리고 이 둘이 `RunManager`, `Harness`, 로컬 HTTP API와 어떻게 연결되는지(3절) 설명합니다.

## 이 문서에서 쓰는 말

- **증거 스냅샷(EvidenceSnapshot)**: 발견 항목이 근거로 가리키는 마스킹된 HTTP 거래 사본입니다.
- **증거 연결**: 발견 항목과 증거 스냅샷을 실행·워커·인텐트·대상·위치·인용까지 확인해 묶는 일입니다.
- **재검증**: 끝난 실행의 취약점을 새 HTTP GET으로 다시 확인하는 기능입니다. 저장된 트래픽을 재전송하지 않습니다.
- **인용(quote)**: JSON Pointer가 가리킨 응답 안의 일부분 문자열입니다.
- **합성(final synthesis)**: 작업이 멈춘 뒤 플래너 모델이 남은 결과를 요약하도록 선택적으로 한 번 더 하는 호출입니다.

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

1. **모듈 격리 (`tests/test_architecture.py`):** `reporter.py`와 `revalidation.py`는 `src/base_harness/report/` 아래에 있고, Python 표준 라이브러리와 공유 계약(`base_harness.types`, `base_harness.protocols`, `base_harness.errors`, `base_harness.redaction`)만 가져옵니다. `TrafficStore`, `TransactionStore`, `ToolExecutor`, `PolicyGuard`와는 프로토콜이나 덕 타이핑으로 통신합니다.
2. **원본 증거 보존과 새 스냅샷 표시:** `TrafficReporter`와 `SafeHttpVulnerabilityRevalidator`는 기존 `EvidenceSnapshot` 객체와 `VulnerabilityRecord.snapshot_ids`를 바꾸거나 지우지 않습니다. `TrafficReporter`는 `EngineRunResult`와 `VulnerabilityRecord`의 사본에 새 불변 `EvidenceSnapshot`을 덧붙입니다. `SafeHttpVulnerabilityRevalidator.revalidate_run`은 `EngineRunResult.evidence_snapshots`에 새 `reval-snap-*` 스냅샷(`note`에 `"revalidation"` 접두사, `worker_run_id="reval-..."`)을 덧붙입니다. 그래서 서버 결과와 증거 ZIP 내보내기에도 독립 재검증 증거가 들어갑니다. `VulnerabilityRecord.snapshot_ids`는 그대로 두고, 전체 이력은 `revalidation.history.json`에 기록합니다(유효한 RFC 6901 `/response/headers` JSON 인용 포함).
3. **스냅샷과 보고서 저장 전 공통 비밀 마스킹:** 두 모듈은 마스킹 규칙을 따로 만들지 않고 `base_harness.redaction`(`mask_record`, `redact_traffic_record`, `mask_url`, `mask_text`, `is_sensitive_name`)을 다시 씁니다. `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, URL userinfo/경로 세션/비밀 쿼리 매개변수, `Bearer`/`Basic` 토큰, JSON 비밀 필드는 `TrafficEntryView`, `EvidenceSnapshot`, `RevalidationHistoryEntry`, 보고서 JSON/Markdown 파일을 저장하기 전에 마스킹됩니다. 비밀이 담긴 `finding.target` 쿼리 문자열은 `RevalidationHistoryEntry`, `EvidenceSnapshot`, 보고서 출력에서 마스킹되며 절대 재전송하지 않습니다.
4. **임의 재전송 금지와 보수적인 `INCONCLUSIVE`:** `SafeHttpVulnerabilityRevalidator`는 저장된 `POST`/상태 변경 메서드, 본문, 쿠키, 인증 헤더, 자격 증명이 든 대상 URL을 절대 재전송하지 않습니다. 지원하지 않는 점검(예: `sqli`, `xss`), 지원하지 않는 헤더 이름(예: `permissions-policy`), 여러 헤더가 섞여 제목이 모호한 경우, CSP 강도 주장, 다른 실행과의 불일치, 잘못되거나 자격 증명이 든 URL, `PolicyGuard` 차단, 전송 오류, 본문이 불완전하거나 잘린 경우, 리다이렉트(`3xx`), 비-`2xx` 응답(`1xx`, `4xx`, `5xx`)은 모두 `RevalidationStatus.INCONCLUSIVE`로 정리하며, `reason_code`와 `detail`을 남깁니다.
5. **파일별 원자적 쓰기, 순서가 정해진 다중 파일 리비전, 프로세스 안 동시성:** 모든 개별 산출물 쓰기(`run-report-rev-NNNN.{json,md}`, `run-report.{json,md}`, `report.history.json`, `revalidation.history.json`)는 파일별 충돌 안전을 위해 임시 파일 + flush + `os.fsync` + `os.replace`를 씁니다. 다중 파일 갱신은 **순서가 정해져 있습니다**(`rev-NNNN.*` -> `run-report.*` -> `report.history.json`). 여러 파일을 한 번에 바꾸는 파일시스템 트랜잭션은 아닙니다. 순서 중간에 충돌이 나면 이미 쓴 `rev-NNNN` 산출물은 남고 `report.history.json`이 마지막에 갱신됩니다. 동시성 잠금(`_get_path_lock`과 `RunManager` 잠금)은 **프로세스 안에서만** 동작합니다. 여러 프로세스나 별도 `RunManager` 인스턴스가 같은 실행 폴더에 동시에 쓰는 것은 지원하지 않으며, 소유자는 하나여야 합니다. `load_report_history`와 `load_revalidation_history`는 모두 manifest와 항목 전체에서 `run_id` 일관성을 확인합니다.

---

## 2. Public Contracts

### `src/base_harness/report/reporter.py`
- **`TrafficReporter(traffic_store, *, clock=...)`** (별칭: `CallableReporter`, `EvidenceReporter`):
  - `search_traffic(*, run_id, intent_id=None, worker_run_id=None, transaction_id=None, target=None, status_code=None, text_query=None, limit=100, offset=0) -> tuple[TrafficEntryView, ...]`
    - 비어 있지 않은 `run_id`가 필요하고 `entry.run_id == run_id`를 강제합니다. `TransactionStore.discard()` 뒤에도 불변의 마스킹된 `TrafficEntryView` 항목을 돌려줍니다.
  - `verify_and_bind(result, *, bindings_by_vulnerability=None, auto_discover=True, revalidation=None, out_dir=None, note="", strict=False, include_persisted_revalidation=True, vulnerability_ids=None, max_auto_candidates=5) -> ReportRevisionResult`
    - `vulnerability_ids`: `None`이면 전부 선택합니다. 모르는 ID는 쓰기가 하나도 일어나기 전에 `ValueError`를 냅니다. 선택하지 않은 취약점은 바꾸지 않고 그대로 복사합니다(`skipped`, 검색도 연결도 하지 않음).
    - `max_auto_candidates` (1..50, 기본 5): 자동 탐색은 한정된 스캔 안에서 최대 `max_auto_candidates + 1`개의 쓸 수 있는 적중을 요청하고, 최대 `max_auto_candidates`개를 연결합니다. 후보를 생략했거나 범위 안 입력을 다 덮지 못했으면 `search_truncated`를 설정합니다.
    - `bindings_by_vulnerability` 항목은 `EvidenceBindingSpec`, `EvidenceRef`, 또는 `{transaction_id, worker_run_id, intent_id, field, quote, note}` 키를 가진 평범한 매핑(값은 모두 `str`)일 수 있습니다. 다른 키나 타입은 `ValueError`를 냅니다.
  - `__call__(...)`은 `verify_and_bind(...)`에 바로 위임합니다.
- **범위가 정해진 연결 규칙 (`EvidenceBindingOutcome`):**
  - `vuln.run_id == result.run_id == entry.run_id`를 확인합니다(`CROSS_RUN_OR_MISSING_TRAFFIC`).
  - `entry.worker_run_id == vuln.worker_run_id`(`WORKER_SCOPE_MISMATCH`)와 `intent_id` 범위(`INTENT_SCOPE_MISMATCH`)를 확인합니다.
  - 트랜잭션 `request.url`이 `vuln.finding.target`과 맞는지, `ObjectiveSpec.scope`를 지키는지 확인합니다(`TARGET_MISMATCH`).
  - `source='reference'` 항목(아래 교차 워커 읽기 참고)은 코드로 출처를 다시 확인합니다(`REFERENCE_PROVENANCE_INVALID`).
  - `None`이 아닌 `response`(`MISSING_RESPONSE`), RFC 6901 JSON Pointer(`INVALID_POINTER`), `verify_quote_in_value()`로 인용 일치(`QUOTE_MISMATCH`)를 확인합니다.
  - `strict=True`이면 거부된 후보가 하나라도 있을 때 `EvidenceBindingError`를 냅니다.
- **파일별 원자적 리비전과 보존 이력:**
  - 각 파일 쓰기는 `_get_path_lock(out_dir)` 아래에서 임시 파일 + flush + `os.fsync` + `os.replace`를 씁니다(쓰기 순서: `rev-NNNN.*` -> `run-report.*` -> `report.history.json`. 다중 파일 원자적 트랜잭션은 아님).
  - 리비전 1 전에 `run-report.json` / `run-report.md` 또는 레거시 `run.report.json` / `run.report.md`가 이미 있으면 JSON `run_id`를 확인하고 `revisions/run-report-rev-0000.{json,md}`로 보관한 뒤, `revisions/report.history.json`에 리비전 `0`을 기록합니다. 레거시 원본 파일은 남겨 둡니다.
  - `revisions/run-report-rev-NNNN.{json,md}`를 쓰고, `run-report.{json,md}`를 갱신하고, `revisions/report.history.json`을 갱신합니다. 기존 이력 항목은 레거시 리비전 이름을 포함해 원래 경로를 유지합니다.
  - `load_report_history(out_dir, *, expected_run_id=None) -> ReportHistory`는 저장된 리비전 메타데이터를 다시 읽고 `run_id` 일관성을 강제합니다.

### `src/base_harness/report/revalidation.py`
- **`SafeHttpVulnerabilityRevalidator(executor, *, transaction_store=None, traffic_store=None, policy_guard=None, catalog=None, out_dir=None, expected_run_id=None, required_headers=DEFAULT_REQUIRED_SECURITY_HEADERS, http_tool_name="http_request", timeout_s=10.0, clock=...)`** (별칭: `IndependentRevalidator`, `CallableRevalidator`):
  - `VulnerabilityRevalidator.revalidate(record, snapshots) -> RevalidationResult`를 구현합니다.
  - `revalidate_record(record, snapshots=(), *, expected_run_id=None, out_dir=None) -> RevalidationHistoryEntry`
  - `revalidate_run(result, *, out_dir=None) -> RunRevalidationReport`
  - `__call__(target, ...)`는 `VulnerabilityRecord`나 `EngineRunResult` 어느 쪽이든 받습니다.
- **지원하는 점검 범위와 보수적인 헤더 의미:**
  - `SUPPORTED_REVALIDATION_CHECKS`: `{"security-headers", "security_headers", "headers", "http-security-headers", "missing-security-headers"}`.
  - **2xx 응답만:** 완전한(잘리지 않고 오류가 없는) 캡처가 있는 성공적인 `2xx` HTTP 응답만 `CONFIRMED`나 `REFUTED`를 냅니다. 리다이렉트(`3xx`), `1xx`, `4xx`(`401`/`403`/`404`/`405`), `5xx`, 타임아웃, 잘린 본문은 `INCONCLUSIVE`를 냅니다.
  - **명시적으로 지원하는 헤더 (`SUPPORTED_HEADER_RULES`):**
    - `x-content-type-options`: 소문자로 바꾼 값이 정확히 `"nosniff"`일 때만 유효합니다(`"notnosniff"`, 값이 여러 개이거나 서로 충돌하는 경우는 거부).
    - `x-frame-options`: 소문자로 바꾼 값이 정확히 `"deny"` 또는 `"sameorigin"`일 때만 유효합니다.
    - `strict-transport-security`: 양의 정수 `max-age=<N>`(`N > 0`)과 유효한 HSTS 지시자(`includesubdomains`, `preload`)가 있을 때만 유효합니다.
    - `referrer-policy`: 실제 적용되는 정책 토큰이 `{"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}` 안에 있을 때만 유효합니다.
    - `cross-origin-opener-policy`: `"same-origin"` 또는 `"same-origin-allow-popups"`일 때만 유효합니다.
    - `cross-origin-resource-policy`: `"same-origin"` 또는 `"same-site"`일 때만 유효합니다.
    - `content-security-policy`: **존재 여부만** 봅니다(`detail`에 `content-security-policy (presence-only)`로 명시). CSP가 없으면 없는 것으로 표시합니다. CSP가 있지만 인식할 수 없는 지시자나 `'unsafe-inline'`/`'unsafe-eval'`/`*` 토큰이 있으면 `INCONCLUSIVE`를 냅니다. 발견 항목에 CSP 강도 주장이 있으면 `INCONCLUSIVE`를 냅니다. CSP를 언급한 `PASS` 발견 항목은 CSP가 있을 때 `INCONCLUSIVE`를 냅니다(존재 여부만으로는 강도를 확인할 수 없기 때문).
  - **문장에서 헤더를 추론하지 않음:** 대상 헤더 선택은 `finding.title`과 `finding.reason_code`만 봅니다. `rationale`/`missing_evidence`/`evidence.note`에 언급된 관계없는 헤더는 무시합니다. 지원하지 않는 헤더나 여러 헤더가 섞여 제목이 모호한 경우 `INCONCLUSIVE`를 냅니다.
  - **자격 증명이 든 대상 URL 거부:** userinfo, 세션 경로 조각, 민감한 쿼리 매개변수(`token`, `api_key`, `secret`, `password`, 등)가 들어간 URL은 HTTP 요청을 하나도 보내지 않고 `INCONCLUSIVE`(`INVALID_TARGET`)를 내며, `target`, `detail`, `fresh_snapshot`, `revalidation.history.json`에서 마스킹됩니다.
- **이력 보존:**
  - `revalidation.history.json`에 `RevalidationHistoryEntry`를 파일별 원자적 쓰기로 덧붙입니다. `_get_path_lock(out_dir)` 아래에서 직렬화하며, 재시작 뒤에도 이전 항목을 보존하고 `run_id` 일관성을 강제합니다.
  - `load_revalidation_history(history_path, *, expected_run_id=None) -> RevalidationHistory`는 manifest/항목의 `run_id` 무결성을 확인합니다.

---

## 3. Per-Vulnerability Evidence Workflow Outcomes

`ReportRevisionResult`의 모든 취약점에는 정확히 하나의 `VulnerabilityEvidenceOutcome`이 있습니다. 이 결과는 `ReportRevisionResult.vulnerability_outcomes`에, `ReportRevisionMetadata.vulnerability_outcomes` / `report.history.json`에 저장되고, 리비전 JSON에는 상태별 요약 개수와 함께 최상위 `vulnerability_outcomes`로 들어갑니다. Markdown 보고서는 취약점마다 "Evidence Workflow" 항목을 찍고, "No verified evidence found" / "All candidate evidence rejected" 문구를 명시적으로 적습니다.

| 상태 | 뜻 |
|---|---|
| `bound` | 이번 호출에서 새 스냅샷을 하나 이상 검증해 연결했습니다 |
| `already_bound` | 새 스냅샷 없음. 이 취약점에는 이미 검증된 스냅샷이 있습니다(검색을 하지 않으므로 반복 호출해도 결과가 같고 스냅샷이 중복되지 않음) |
| `no_evidence` | 검색했지만 쓸 수 있는 적중이 0건이었거나, 검색이 꺼져 있고 후보도 없었습니다 |
| `rejected` | 후보가 있었지만 모두 거부됐고 이전에 연결된 것도 없습니다 |
| `skipped` | `vulnerability_ids`로 선택하지 않았습니다. 기록을 바꾸지 않고 그대로 복사했습니다 |

새로 추가되는 항목에는 `search.storage`(available, not_configured, busy, unreadable), `coverage`(complete, scan_limited, not_searched), `scanned`, `scan_limit`(2,000), `candidate_limited`, `no_response_count`, `as_of_seq`도 기록됩니다. 개수는 실제로 검사한 기록을 센 값입니다. 반환하는 후보 상한과 스캔한 입력 범위는 서로 별개입니다. 응답이 없는 일치 요청은 `no_response_count`에 포함됩니다.

없는 저장소에 대한 명시적 연결은 `TRAFFIC_STORE_MISSING`으로 거부됩니다. 경합 때문에 명시적 연결이 거부되면 `TRAFFIC_STORE_BUSY`를 씁니다. 크기가 0바이트이거나 손상됐거나 호환되지 않는 저장소는 `TRAFFIC_STORE_UNREADABLE`을 씁니다. 둘 다 `coverage=not_searched`로 보고합니다. 사용 중 상태는 `search.reason`과 `search.next_action`도 남깁니다. 비어 있지 않은 롤백 저널이 있으면 `rollback_journal_present`와 `consult_store_owner`를 냅니다. 그 밖에 스냅샷 경합이나 타임아웃이 나면 `snapshot_unavailable`과 `retry_after_writes_settle`을 냅니다. 보고서 Markdown에도 같은 사유와 행동을 보여 줍니다. 기본으로 들어 있는 명시적 조회는 자동 검색과 같은 읽기 트랜잭션과 그 커밋 시점 뷰를 씁니다. 오래된 결과에는 검색 메타데이터가 없습니다.

결과 필드는 `vulnerability_id`, `status`, `searched`, `search_filters`(run/intent/worker/target 마스킹됨/limit), `discovered_count`, `search_truncated`, `accepted_count`, `rejected_count`, `added_snapshot_ids`, `bound_snapshot_ids`, `reason_codes`(정렬된 고유 연결 사유 코드), `detail`(마스킹됨)입니다. 새 스냅샷 ID는 기존 ID와 겹치지 않습니다(`snap-{worker[:8]}-{seq}`, 겹치지 않을 때까지 `seq` 증가). `vulnerability_outcomes`가 없는 오래된 `report.history.json` 파일도 그대로 읽힙니다. 모르는 상태 값은 fail-closed로 거부합니다. 리포터는 `finding.verdict`나 `status`를 바꾸지 않습니다.

## 4. Integrated API

### Manager (`RunManager`, `src/base_harness/engine/manager.py`)
`RunManager`는 `base_harness.report`를 가져오지 않습니다(아키텍처 시험). 콜백은 `Harness.create_manager`가 주입합니다.
- `update_report(run_id, **options) -> EngineRunResult`와 `revalidate_run(run_id, **options) -> EngineRunResult`(반환 타입은 그대로). 주입된 콜백은 `EngineRunResult` 또는 `.result`(하나의 `ReportRevisionResult`)가 있는 객체를 돌려줄 수 있습니다. 매니저는 이를 풀어서 실행 식별자와 원본 스냅샷 검사를 유지하고 최신 리비전을 기록합니다.
- `get_report_revision(run_id) -> Any | None`: 이 매니저를 통해 만든 최신 리비전 객체의 깊은 사본입니다.
- `get_report_history(run_id) -> Any`: 주입된 `report_history` 콜백으로 저장된 리비전 이력을 가져옵니다(없으면 `NotImplementedError`). Harness는 이를 `load_report_history(run_dir, expected_run_id=run_id)`에 연결하며, 이력 파일이 없으면 빈 `ReportHistory`를 돌려줍니다.
- `search_traffic(run_id, *, vulnerability_id=None, **filters)`: `vulnerability_id`를 주면 그 취약점이 실행 안에 있어야 합니다(없으면 `EngineError("unknown vulnerability_id: ...")`). `intent_id`/`worker_run_id`/`target`과 함께 쓰면 `ValueError`를 냅니다. 범위 필터는 취약점 기록에서 가져옵니다.

### Harness callbacks (`src/base_harness/app.py`)
- `Harness.update_report(...)` / `Harness.revalidate_run(...)`은 `ReportRevisionResult`를 돌려줍니다. 새 옵션은 `vulnerability_ids`, `max_auto_candidates`입니다. `traffic_db`를 설정하면 리비전 결과에 보고서가 보강됩니다.
- `Harness.search_traffic`은 한정된 스캔 위에서 페이지 나누기 전에 `text_query`를 적용합니다(이전에는 이미 제한된 페이지를 거른 뒤였습니다).

### HTTP endpoints (`LocalRunServer`; see [server.md](server.md))
- `GET /runs/{id}/traffic?vulnerability_id=...`: `intent_id`/`worker_run_id`/`target`과 함께 쓰면 `400 invalid_query_param`을, 모르는 취약점이면 `404 vulnerability_not_found`를 반환합니다.
- `POST /runs/{id}/report`: 옵션은 `auto_discover`, `note`, `strict`, `include_persisted_revalidation`, `vulnerability_ids`(1..200개의 고유하고 비어 있지 않은 값), `max_auto_candidates`(1..50, bool 아님), `bindings`(`{vuln_id: [{transaction_id, field?, quote?, note?}]}`; 취약점 ≤50개, 항목 각각 ≤20개, 문자열 ≤2000자, `field`는 비어 있거나 `/`로 시작, 모르는 키 → `400`)입니다. 서버는 `bindings`를 `bindings_by_vulnerability`로 옮겨 전달합니다. `bindings_by_vulnerability` 키 자체를 보내면 거부됩니다.
- `POST /runs/{id}/revalidate`: `note`, `strict`, `required_headers`만 받습니다. `auto_discover`와 `timeout_s`는 이제 `400`을 반환합니다(이전 계약에서 허용했던 것을 바로잡음).
- 두 POST 응답은 직렬화한 결과와 함께 `report_revision_available`을 싣습니다. `report_revision`(`revision`, `created_at`, `added_snapshot_ids`, `vulnerability_outcomes`, `binding_outcomes`, `issues`; 파일시스템 경로 없음)에는 `note`도 있고, 그 호출이 만든 바로 그 리비전입니다(`RunManager.update_report_operation` / `revalidate_run_operation`이 결과와 리비전을 원자적으로 함께 돌려줌, `RunOperationResult(result, revision)`). 그래서 동시 호출이 서로의 리비전을 받는 일은 없습니다. `report_revision_available`은 매니저에 operation 메서드가 없거나 operation이 리비전을 만들지 않았을 때만 `false`입니다. `get_report_revision()`은 UI 폴링용 최신 리비전 조회로 남으며 호출별 대응용이 아닙니다.
- `GET /runs/{id}/report/revisions` → `{"run_id", "revisions": [...]}` 정리된 메타데이터. 첫 리비전 전에 기존 최신 보고서나 레거시 보고서를 보관하면 이력에 기준 리비전 `0`(`revisions/run-report-rev-0000.*`)이 포함됩니다.

### Korean human reports and legacy runs

새 엔진과 리비전 Markdown은 제목과 필드 이름을 한국어로 렌더링합니다. 기본 워커 프롬프트는 기존 워커 모델에게 finding 문장을 한국어로 쓰라고 요청합니다. 기존의 도구 없는 플래너 마무리 단계가 한국어 합성 단계 역할을 합니다. 원시 HTTP 트래픽을 받아 번역하는 별도 호출은 없습니다. 캡처한 HTTP 텍스트, URL, ID, 상태 코드, 판정, 기계용 JSON 값은 그대로 둡니다. 사용자 지정 워커 프롬프트, 사용자 지정 플래너/마무리기, 오래된 영어 finding, 실패했거나 쓸 수 없는 마무리 때문에 Markdown에 영어 문장이 남을 수 있습니다. 렌더러는 한국어 번역을 지어내지 않으며, 합성이 실패해도 보고서를 계속 씁니다.

`runs/experiments/bank-file-download/bank-file-download-c07e7da2` 같은 기존 실행은 `run.report.json`과 `run.report.md`를 그대로 둡니다. 먼저 실행 디렉터리를 다른 위치로 복사한 뒤, 그곳에 그 파일들을 `run-report.json`과 `run-report.md`로 복사합니다. 증거 인용, 코드 블록, URL, ID, 상태 코드, 판정, JSON이 바이트 하나까지 그대로인지 확인한 다음에 복사한 Markdown의 문장만 번역합니다. `04_reporting` 예제는 두 JSON 파일 이름 중 어느 것이든 읽고 새 이름 리비전과 내보내기를 별도 출력 디렉터리에 쓸 수 있습니다. 다만 이 예제의 부분 상태 재구성은 원래 엔진 보고서의 모든 절을 재현하지 못하고, 오래된 문장의 모델 번역도 제공하지 않습니다.

### Events
`report_updated`(`EngineEventType.REPORT_UPDATED`)와 `revalidation_completed`(`REVALIDATION_COMPLETED`)는 `vulnerabilities_count`, `evidence_snapshots_count`를 싣습니다. 리비전 객체가 반환됐으면 `revision`, `added_snapshot_ids`(≤50), `vulnerability_outcomes`(`vulnerability_id`/`status`/`accepted_count`/`rejected_count` 항목 ≤100개), `issues_count`도 싣습니다. 이벤트 데이터는 모두 마스킹됩니다.

### Cross-worker transaction reads
나중 라운드의 워커는 **같은 실행**에서 앞선 워커가 만든 트랜잭션 ID를 `http_extract`(와 `http_compare`)에 넘길 수 있습니다. 그러면 `TransactionStore.resolve_reference`가 코드에 묶인 실행 ID로 영속 `TrafficStore`에서 그 기록을 읽습니다. 도구 인자는 선택자일 뿐입니다: `http_extract.source_worker_run_id`, `http_compare.baseline_source_worker_run_id` / `test_source_worker_run_id`. 선택자는 ID가 모호할 때만(여러 워커가 같은 ID를 캡처했을 때) 필요합니다.

규칙은 다음과 같습니다.
- 요청을 보내지 않습니다.
- 결과는 워커마다 캐시하는, 표시가 붙은 읽기 전용 마스킹 참조입니다.
- 워커 자신의 트랜잭션이 우선합니다.
- 다른 실행의 ID는 모르는 것으로 남습니다.
- 목표 범위 밖의 출처, 범위가 정해지지 않은 워커, 캐시한 ID를 다른 워커로 다시 가리키는 것은 거부합니다.

발견 항목이 참조한 트랜잭션을 인용하면 `report_finding`은 그것을 읽은 워커 소유의 `source='reference'` 항목으로 출처(`source_worker_run_id`, `source_intent_id`, `source_transaction_id`)와 함께 저장합니다. 리포터는 그것을 다시 확인합니다(이 실행에서 한 원래 캡처, 같은 인텐트, 범위 안, 마스킹된 요청/응답이 동일, 참조의 참조가 아님, 비-참조 기록에 위조된 출처가 없음). 확인되지 않으면 `REFERENCE_PROVENANCE_INVALID`로 거부합니다. Markdown 보고서는 참조 스냅샷에 표시를 붙입니다.

### Objective outcome fields in reports
리비전 JSON/Markdown에는 `objective_outcome`, `exit_code`, `synthesis_status`, `final_synthesis`, `incomplete_work`가 들어갑니다([iterative-engine-report.md](../reviews/iterative-engine-report.md) 참고). 수명주기 `completed`는 실행이 끝났다는 뜻일 뿐입니다.

### Limitations
- `quote` 없이 자동으로 찾은 스냅샷은 관찰 증거일 뿐이며 판정을 절대 바꾸지 않습니다. 판정에 영향을 주는 증거에는 명시적으로 검증한 `field`/`quote` 연결이 필요합니다.
- 재전송 없음: 저장된 트래픽만 검색합니다. 재검증은 지원하는 헤더 점검에 한해 기존의 새 안전 GET을 유지합니다.
- `report_revision`은 그 호출과 일치한다고 확인할 수 없을 때 응답에서 빠질 수 있습니다(`report_revision_available: false`).
- 잠금은 프로세스 안에서만 동작합니다. 실행 폴더마다 Manager/프로세스 하나만 소유해야 합니다. 리비전 쓰기는 파일별 원자적이며 순서가 정해져 있을 뿐, 다중 파일 트랜잭션이 아닙니다.
- 이 기능의 검증은 오프라인만 했습니다(결정적인 로컬 fixture, 라이브 모델이나 네트워크 없음). 과거 라이브 증거는 그대로입니다. 라이브 3라운드 탐색은 앞서 성공했고, 자격 증명 마스킹 수정은 오프라인에서만 검증했습니다.

---

## 5. Optional Standalone Post-Run Prose via Claude Code CLI (`base_harness.postprocess`)

`python -m base_harness.postprocess --mode report|evaluate`는 공식 `claude` CLI 위에 선택적으로 쓰는 독립 텍스트 처리 래퍼를 제공합니다. `AgentLoop`, `TrafficReporter`, `provider-1` 설정과 완전히 별개입니다.

- **정리한 최종 `stdin` -> 텍스트 `stdout`:** 호출자는 이미 정리된 최종 텍스트만 파이프로 넣어야 합니다(예: 마스킹된 `run-report.md` 또는 `<scan_id>.scan.md`, 워커의 원시 `.events.jsonl` 로그나 비밀값은 절대 안 됨). 최대 `131,072`바이트(`128 KiB`)입니다. `postprocess.py`는 `base_harness.redaction`을 직접 실행하지 않으며, `stdin`을 로컬 `claude` CLI와 운영자의 평소 Claude Code 설정 아래 상류 서비스로 넘깁니다.
- **인증, 격리, 검증 한계:** 설치된 Claude Code `2.1.330`의 읽기 전용 `--help` 검토에서 `--bare`가 OAuth/구독 로그인을 막는다는 것을 확인했습니다. 그래서 `postprocess.py`는 `--bare`를 빼고 `--setting-sources ""`, 제한/도구 비활성화 플래그, `/tmp` `cwd`, `claude_code_environment()`를 함께 씁니다(셸의 `ANTHROPIC_API_KEY`는 빼고 `HOME`/`CLAUDE_CONFIG_DIR`/키링 경로는 유지). 관리 훅은 여전히 적용될 수 있으며, 완전한 격리나 특정 과금 방식·구독·할당량을 보장하지 않습니다. 오프라인 가짜 `claude` 경계(`tests/test_postprocess_cli.py`), 아키텍처 검사, CLI 도움말만 검증했습니다. 실제 `claude` 실행은 시험하지 않았습니다.
- **참고용 문장과 정본 기록:** `base_harness.postprocess`는 생성한 문장을 `stdout`에만 쓰며(실패하면 `stdout`에 아무것도 쓰지 않음), `Finding`, `VulnerabilityRecord`, `EvidenceSnapshot`, `revisions/`, `revalidation.history.json`, `accuracy-1`(`base_harness.evaluation`) 출력을 만들거나 바꾸지 않습니다.
- **요청과 시도 메타데이터:** 선택 `--metadata`는 `request_id`(작업)와 `attempt_id`(실제 CLI 호출, 시작 전 입력 실패면 `null`)를 `stderr`에 씁니다. 확인하지 않은 원격 `"confirmed"` 필드는 `null`로 둡니다.

전체 CLI 계약, 한도, 종료 코드, 오프라인 예시는 [postprocess.md](../runtime/postprocess.md)를 봅니다.
