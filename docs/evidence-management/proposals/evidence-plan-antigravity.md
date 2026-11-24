# 저장된 증거의 보호·검색 완전성·과거 리비전 조회·인용/ZIP 추적성 개선 계획 (1안)

작성 일시: 2026-11-23 10:50 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

기준 커밋 및 근거 문서: `base-harness` `0969ad7`, [플래너 run의 objective와 세션 goal](../background/planner-objective-and-session-goals.md), [로컬 HTTP API 및 내보내기](../../api/server.md), [Callable Reporter 및 재검증](../../api/reporter.md), [트래픽 저장소 및 공통 마스킹](../../api/traffic.md), [하네스 테스트 평가 및 개편 기준](../../engineering/test-strategy.md).

---

## 1. 목표, 범위 및 비목표

### 핵심 목표
[planner-objective-and-session-goals.md](../background/planner-objective-and-session-goals.md)의 독립 검토가 확인한 강점(**run별 기록 격리, 기존 스냅샷 보존, 리비전별 파일 저장**)을 유지하면서, 저장된 증거를 사람이 안전하고 정확하게 추적·검증할 수 있도록 4개 영역을 순차 개선한다.

최상위 수용 기준은 다음과 같다.

> **검토자가 원본 로그(`.events.jsonl`, `.transactions.jsonl`)를 열거나 실행을 반복하지 않고도, 특정 리비전의 결론 하나에서 출발해 마스킹된 인용문을 확인하거나 확인 불가 사유(저장 미구성·전체 검색 후 일치 없음·검색 상한 도달·응답 없음·인용/범위 거절)를 판별할 수 있어야 한다.**

### 범위 내
1. **출력 및 영속 증거 보호(마스킹·호스트 경로 제거)**: 결과 API, 리비전 JSON·Markdown, 이력 파일, 내보내기 전반을 단일 규칙으로 정제한다.
2. **검색 완전성과 의미 구분**: DB 없는 run의 무부작용 조회·검토, 정확한 페이지네이션/`total`, 상한 도달과 일치 없음 구분, 응답 없는 거래 및 관찰 기록 vs 인용 검증 기록 구분.
3. **과거 리비전 조회 및 비파괴 내보내기**: 과거 리비전(`rev 0`, `rev N`) 본문 조회와 리비전 단위 내보내기(JSON·Markdown·CSV·증거 ZIP), 내보내기의 원본 보고서 덮어쓰기 방지.
4. **결론–판정–인용–ZIP 추적성**: 종료 사유·달성 판정·남은 일의 통합 표시, JSON/Markdown/ZIP 내부의 판정–스냅샷–포인터–인용 연결, 파일 무결성(SHA-256)과 논리적 근거 연결 검증의 분리.

### 범위 외 (본 계획에서 제외)
- 신규 트래픽 수집기, 능동 취약점 스캐너 자동화, 재실행/재생(replay) 기반 검증 기능 추가.
- 본 계획 문서 외의 구현 코드·테스트 파일 변경.
- 다일(multi-day) 목표 영속화, 체크포인트 기반 run 재개 정책, 다중 프로세스 동시 쓰기 복구, 원격 인증/다중 테넌트 인가(아래 §8 연기 항목 참조).

---

## 2. 현행 코드 정밀 진단 (기준: `0969ad7`)

| 영역 | 현행 구현 위치 | 확인된 결함 및 공백 |
| --- | --- | --- |
| **1. 마스킹·경로 보호** | [`server/api.py#L298-L307`](../../../src/base_harness/server/api.py#L298-L307), [`L1564-L1585`](../../../src/base_harness/server/api.py#L1564-L1585) | `_serialize_result` L304가 정제된 payload 위에 원문 `result.final_synthesis`를 그대로 덮어씀. HTTP JSON export(`_prepare_served_export` L1581–L1585)도 디스크 `raw_bytes`를 버리고 `_serialize_result(result)`를 재호출해 동일 유출 발생. CSV export(L1569)는 `redact_paths=False`로 호스트 경로 미제거. |
| **1. 마스킹·경로 보호** | [`report/reporter.py#L1493-L1508`](../../../src/base_harness/report/reporter.py#L1493-L1508), [`L570-L650`](../../../src/base_harness/report/reporter.py#L570-L650), [`L681-L918`](../../../src/base_harness/report/reporter.py#L681-L918), [`L1850-L1925`](../../../src/base_harness/report/reporter.py#L1850-L1925) | `_verify_single_binding`의 `reject()`가 거절된 `spec.quote`를 원문 그대로 `EvidenceBindingOutcome.quote`에 저장(`__post_init__` 정제 없음). `_render_revision_json`은 `_mask_report_payload_urls`(URL 키 3종만)만 적용해 `note`, `binding_outcomes[].quote`, `finding` 서술, `events_path`, `worker_artifacts` 경로, `revision_history[].json_path/markdown_path`의 비밀값·절대 호스트 경로가 디스크 JSON·Markdown·`report.history.json`에 남음. |
| **1. 마스킹 파편화** | [`redaction.py`](../../../src/base_harness/redaction.py), [`types.py#L378-L403`](../../../src/base_harness/types.py#L378-L403), [`report/exporter.py#L72-L82`](../../../src/base_harness/report/exporter.py#L72-L82), [`server/api.py#L55-L70`](../../../src/base_harness/server/api.py#L55-L70) | 4개 모듈에 마스킹 정규식이 분산·불일치(`_KV_SECRET_RE`, `_JSON_PAIR_SECRET_RE`, `_HOST_PATH_RE`가 `redaction.py`에 없음). 반대로 `_HOST_PATH_RE`를 HTTP 증거 본문·LFI 경로(`/etc/passwd` 등)에 무차별 적용하면 정당한 취약점 인용이 훼손될 위험이 존재. |
| **2. 검색 완전성** | [`app.py#L597-L638`](../../../src/base_harness/app.py#L597-L638), [`L658-L659`](../../../src/base_harness/app.py#L658-L659), [`L703-L709`](../../../src/base_harness/app.py#L703-L709), [`traffic/store.py#L96-L133`](../../../src/base_harness/traffic/store.py#L96-L133) | `Harness.update_report`·`revalidate_run`이 `db_path.exists()` 확인 없이 `open_traffic_store(db_path)`를 열어 DB 없는 run에 빈 `traffic.sqlite3`를 생성. `TrafficStore`에 읽기 전용/비생성 모드가 없음. `search_traffic`은 DB 없음(`()`)과 전체 검색 후 0건을 구분하지 못하며 `text_query` 스캔 상한(`_TEXT_QUERY_MAX_SCAN=5000`) 도달 사실을 숨김. |
| **2. 검색 완전성** | [`server/api.py#L1136-L1138`](../../../src/base_harness/server/api.py#L1136-L1138), [`traffic/store.py#L517-L544`](../../../src/base_harness/traffic/store.py#L517-L544) | `GET /runs/{run_id}/traffic`의 `total`이 전체 일치 건수가 아니라 반환 페이지 길이 `len(entries)`임. `TrafficStore.count()`는 `transaction_id`/`target`/`status_code`/`method`/`url_prefix` 필터를 지원하지 않음. |
| **2. 검색 완전성** | [`report/reporter.py#L1268-L1309`](../../../src/base_harness/report/reporter.py#L1268-L1309), [`L1383-L1416`](../../../src/base_harness/report/reporter.py#L1383-L1416) | 자동 탐색이 `_AUTO_SEARCH_MAX_SCAN=2000`에서 중단돼도 L1298이 `search_truncated = len(usable) > max_auto_candidates`만 검사해, 2,001번째에 유일 일치 기록이 있을 때 `search_truncated=False`, `status="no_evidence"`로 오표시함. L1291에서 `response is None` 거래를 조용히 버려 응답 없는 요청만 있는 경우를 숨김. 자동 관찰 스냅샷(`field=""`, `quote=""`)과 인용 검증 스냅샷(`field`+`quote` 일치)을 같은 `BOUND`/`ALREADY_BOUND`로 취급함. |
| **3. 과거 리비전 조회** | [`server/api.py#L868-L871`](../../../src/base_harness/server/api.py#L868-L871), [`L1201-L1216`](../../../src/base_harness/server/api.py#L1201-L1216), [`engine/manager.py#L435-L453`](../../../src/base_harness/engine/manager.py#L435-L453), [`L525`](../../../src/base_harness/engine/manager.py#L525) | `GET /runs/{run_id}/report/revisions`는 메타데이터만 반환하며 특정 리비전 본문(`rev 0`, `rev N`) 조회·내보내기 API가 없음. `RunManager`는 최신 `entry.result`만 메모리에 유지하므로 리비전 2 이후 리비전 1의 증거만 조회·내보내기할 경로가 없음. |
| **3. 내보내기 덮어쓰기** | [`report/exporter.py#L749-L756`](../../../src/base_harness/report/exporter.py#L749-L756), [`engine/manager.py#L535-L555`](../../../src/base_harness/engine/manager.py#L535-L555), [`server/api.py#L1514-L1586`](../../../src/base_harness/server/api.py#L1514-L1586) | `_FORMAT_META`가 `JSON`/`MARKDOWN` 파일명을 정본 이름(`run-report.json`, `run-report.md`)으로 지정해, `run_dir` 루트에 내보내기가 실행되면 리비전 메타데이터가 담긴 정본 보고서를 초기 보고서 형식으로 덮어쓸 위험이 있음. 또한 HTTP JSON export가 `raw_bytes`를 무시하고 최신 `EngineRunResult`만 직렬화해 리비전 정보(`binding_outcomes`, `vulnerability_outcomes`, `revision`)가 소실됨. |
| **4. 인용/ZIP 추적성** | [`report/exporter.py#L50-L70`](../../../src/base_harness/report/exporter.py#L50-L70), [`L193-L258`](../../../src/base_harness/report/exporter.py#L193-L258), [`L619-L688`](../../../src/base_harness/report/exporter.py#L619-L688) | ZIP `manifest.json`에 결론(`final_synthesis`, `incomplete_work`)–판정 항목–스냅샷–인용 대응과 확인 불가 사유(`vulnerability_outcomes`), 해시 검증 한계 설명이 없음. `evidence/*.json`에 인용 검증 상태(`quote_verified` vs `observation_only`)와 역참조 `vulnerability_id`가 없음. `render_http_evidence_lines`는 비문자열 포인터(`/response/headers` 등)의 인용 일치 여부를 판별하지 않음. `CSV_COLUMNS`에 `docs/api/server.md`가 명시한 `objective_outcome` 열도 실제로 누락되어 있음. |

---

## 3. 개선 순서 및 의존성

### 단계별 실행 순서와 이유

```mermaid
flowchart LR
    P1["Phase 1: 공통 마스킹 및 경로 보호\n(redaction.py, reporter.py, exporter.py, api.py)"]
    P2["Phase 2: 검색 완전성 및 검증 수준 구분\n(types.py, traffic/store.py, reporter.py, app.py, manager.py, api.py)"]
    P3["Phase 3: 과거 리비전 조회 및 비파괴 내보내기\n(reporter.py, exporter.py, manager.py, app.py, api.py)"]
    P4["Phase 4: 결론-인용-ZIP 추적성 통합\n(report/_traceability.py, reporter.py, exporter.py, api.py)"]
    P5["Phase 5: 문서 계약 동기화 및 오프라인 통합 검증\n(docs/*, tests/*)"]

    P1 --> P2
    P1 --> P3
    P2 --> P3
    P2 --> P4
    P3 --> P4
    P4 --> P5
```

1. **Phase 1(출력 보호)을 최우선으로 둔 이유**: Phase 3에서 과거 리비전 본문 조회·내보내기 경로를 열기 전에, 디스크 리비전·이력 파일과 API 직렬화의 비밀값·호스트 경로 누출을 먼저 봉쇄해야 새로운 조회 엔드포인트가 누출 표면을 넓히지 않는다.
2. **Phase 2(검색 완전성·의미 구분)를 Phase 3·4 앞에 둔 이유**: 리비전 JSON(`rev-NNNN.json`)과 증거 ZIP에 기록될 `search_status`, `truncation_reason`, `unresponsive_match_count`, `verification_level` 스키마가 먼저 확정되어야 리비전 조회와 ZIP 추적성이 일관된 필드를 소비한다. 또한 DB 없는 run에서 `POST /report`가 빈 DB를 생성하는 부작용을 먼저 차단해야 이후 모든 리비전·테스트 시나리오가 오염되지 않는다.
3. **Phase 3(과거 리비전 조회·비파괴 내보내기)과 Phase 4(추적성)의 연결**: Phase 3이 디스크 영속 리비전(`rev-0000`, `rev-NNNN`)의 안전한 로더와 격리된 `exports/` 출력을 확립하면, Phase 4가 동일 리비전 데이터와 공통 `_traceability.py`로 결론→판정→스냅샷→인용/확인불가 사유를 Markdown·JSON·CSV·ZIP에 일관 투영한다.

### 아키텍처 의존 경계 준수 ([`tests/test_architecture.py`](../../../tests/test_architecture.py))
- `SHARED = {"types", "protocols", "errors", "config", "redaction", "prompts", "deadline", "worker_profiles"}`.
- `server`는 `SHARED` + `engine`만, `engine`은 `SHARED`만, `report`는 `SHARED` + `report`만, `traffic`은 `SHARED` + `traffic`만 import 가능하다. `os.environ` 접근은 `config.py`에만 허용된다.
- 따라서 본 계획의 모듈 배치는 다음 원칙을 따른다.
  - **공통 정제 함수**는 이미 `SHARED`인 `base_harness.redaction`에 집약한다.
  - **공통 검색 페이지/검증 수준 값 객체**(`TrafficSearchStatus`, `TrafficSearchPage`, `EvidenceVerificationLevel`)는 `SHARED`인 `base_harness.types`에 둔다.
  - **포인터·인용 검증 및 추적성 인덱스 생성기**는 `base_harness.report._traceability` 리프 모듈로 분리해 `reporter.py`와 `exporter.py`가 서로 import하지 않고(`exporter.py`의 `reporter.py` 비의존 불변식 유지) 공용 사용한다.
  - **과거 리비전 로더·리비전 내보내기·상세 트래픽 검색**은 `RunManager.__init__`의 선택적 콜백으로 주입하고, 조립 루트인 `base_harness.app.Harness.create_manager`에서만 구체 구현을 연결한다.

---

## 4. 단계별 상세 설계

### Phase 1. 저장된 증거 및 출력의 마스킹·호스트 경로 보호

#### 1.1 단일 정제 계약 통합 (`src/base_harness/redaction.py`)
- 기존 4곳에 흩어진 마스킹 로직을 `base_harness.redaction`으로 통합한다.
  - `sanitize_text(text: str, *, secrets: Sequence[str] = (), redact_paths: bool = False, extra_root_paths: Sequence[str] = ()) -> str`:
    1. 기존 `mask_text(text, secrets)` 적용(`Bearer`/`Basic`, 비밀 헤더 라인, `Set-Cookie` 값, 인라인 URL userinfo/세션 경로/민감 쿼리, 수집 비밀 리터럴).
    2. `exporter.py`/`server/api.py`에 중복되어 있던 `_KV_SECRET_RE`(자유 텍스트 내 `api_key=...`, `token=...`, `password=...`, `secret=...`, `sid=...` 등)와 `_JSON_PAIR_SECRET_RE`(문자열 내 JSON 비밀 키-값) 통합 적용.
    3. `redact_paths=True`일 때만 호스트 파일시스템 경로 치환(`[path]`): `extra_root_paths`(예: `run_dir` 절대 경로) 우선 치환 후 OS 루트 패턴(`/Users/...`, `/home/...`, `/tmp/...`, `/var/...`, `/private/...`, `/etc/...`, `/opt/...`, `/srv/...`, `/root/...`, `[A-Za-z]:\...`) 적용.
  - `sanitize_payload(value: Any, *, strip_path_keys: bool = True, redact_paths: bool = True, preserve_evidence_paths: bool = True, extra_root_paths: Sequence[str] = ()) -> Any`:
    - 구조적 경로 키(`out_dir`, `events_path`, `log_path`, `transactions_path`) 제거, `reports` 맵은 파일명(basename) 또는 run-dir 상대 경로화, `exports` 항목의 `path`→`filename` 변환.
    - **핵심 구분(`preserve_evidence_paths=True`)**: HTTP 트랜잭션(`request`/`response` 내부 URL·본문·헤더), `finding.target`, 검증 완료된 `EvidenceSnapshot.quote` 및 `EvidenceRef.quote`에 대해서는 **자격증명 마스킹은 항상 수행**하되, 호스트 파일시스템 경로 정규식 치환은 적용하지 않는다. 이로써 파일 다운로드/LFI 취약점의 정당한 증거 인용(예: `/etc/passwd`, `http://127.0.0.1/download?file=/etc/passwd`)이 `[path]`로 훼손되는 오탐을 방지한다. 반면 `final_synthesis`, `note`, `detail`, `error`, `issues`, `execution.error`, `objective`, `incomplete_work[].detail`, 거절된 `binding_outcomes[].quote`에는 `redact_paths=True`를 적용한다.
- `server/api.py`의 `_mask_text_full`/`_sanitize_node`, `report/exporter.py`의 `mask_export_text`/`_mask_node`, `report/revalidation.py`의 `_mask_target_or_text`는 모두 `base_harness.redaction` 호출로 위임한다.

#### 1.2 개별 누출 지점 봉쇄
- **`src/base_harness/server/api.py`**:
  - `_serialize_result` (L304): `payload["final_synthesis"] = sanitize_text(result.final_synthesis, redact_paths=True)`로 수정(원문 덮어쓰기 제거).
  - `_prepare_served_export` (L1567–L1586):
    - `CSV`: `redact_paths=True` 적용(단, 셀 단위 `sanitize_csv_cell` 단계에서 `target`/`evidence_quotes`의 정당한 웹 경로는 유지하고 서술·오류·메모의 호스트 경로만 제거).
    - `JSON`: `raw_bytes`를 폐기하던 코드 제거. `raw_bytes`를 JSON 파싱 후 `sanitize_payload(..., strip_path_keys=True, redact_paths=True)`로 정제해 반환(리비전 JSON의 `revision`, `binding_outcomes`, `vulnerability_outcomes` 보존 + `final_synthesis` 정제 동시 달성).
- **`src/base_harness/report/reporter.py`**:
  - `EvidenceBindingOutcome.__post_init__` 추가: `detail`은 `sanitize_text(..., redact_paths=True)`로 정제; `accepted=False`인 경우 `quote`도 `sanitize_text(..., redact_paths=True)`로 정제(거절 인용문 평문·호스트 경로 잔존 차단), `accepted=True`인 경우 `quote`는 `sanitize_text(..., redact_paths=False)`(자격증명만 마스킹, 검증된 HTTP 경로 보존).
  - `VulnerabilityEvidenceOutcome.__post_init__`: `detail`을 `sanitize_text(..., redact_paths=True)`로, `search_filters`를 `sanitize_payload`로 정제.
  - `ReportRevisionMetadata.__post_init__`: `note`를 `sanitize_text(..., redact_paths=True)`로 정제.
  - `_deserialize_report_history`: 과거 파일 로드 시에도 `note`, `binding_outcomes[].quote`, `binding_outcomes[].detail`, `vulnerability_outcomes[].detail`에 동일 정제 적용.
  - `_render_revision_json`:
    - `_mask_report_payload_urls` 대신 `sanitize_payload(..., strip_path_keys=True, redact_paths=True, preserve_evidence_paths=True, extra_root_paths=(str(out_dir),))` 사용.
    - `worker_artifacts`의 절대 `log_path`/`transactions_path`와 최상위 `events_path`를 제거(초기 보고서 `exporter.render_report_json`과 동일한 안전 기준).
    - `note`, `final_synthesis`, `incomplete_work`, `binding_outcomes`, `vulnerability_outcomes`, `revalidation_history`, `issues` 전체 정제.
    - `revision_history` 직렬화 시 각 항목의 `json_path`/`markdown_path`는 호스트 접두사 없는 run-dir 상대 POSIX 경로(`revisions/run-report-rev-NNNN.json`)만 기록.
  - `_render_revision_markdown`: `objective`, `note`, `error`, `final_synthesis`, `issues`, `finding.{title, rationale, remediation, missing_evidence}`, `summary.final_text`, `binding_outcomes[].detail`, `history[].note` 전체에 `sanitize_text(..., redact_paths=True)` 적용(기존 `redact_event_data` 단독 사용 제거).
  - `_persist_atomic_revision`: 새로 생성되는 `ReportRevisionMetadata`(`rev 0`, `rev N`)의 `json_path`/`markdown_path`를 run-dir 상대 POSIX 경로(`"revisions/run-report-rev-0001.json"`)로 기록해 `revisions/report.history.json`에 호스트 절대 경로가 남지 않게 한다(기존에 저장된 레거시 항목의 경로 호환 처리는 §5 참조).
- **`src/base_harness/report/revalidation.py`**:
  - `RevalidationHistoryEntry.__post_init__` 및 `_deserialize_entry`: `detail`, `result.detail`, `fresh_snapshot.note`, `observed_headers` 값을 `base_harness.redaction.sanitize_text`로 통일해 `revalidation.history.json` 내 비밀값·호스트 경로 잔존을 차단한다.

---

### Phase 2. 검색 완전성, 무부작용 조회 및 검증 수준 구분

#### 2.1 읽기 전용·비생성 `TrafficStore` 및 필터 확장 (`src/base_harness/traffic/store.py`, `src/base_harness/app.py`)
- `TrafficStore.__init__(..., *, read_only: bool = False, create_if_missing: bool = True)`:
  - `create_if_missing=False` 또는 `read_only=True`일 때 대상 파일이 없으면 `FileNotFoundError`를 발생시키고 **절대 빈 DB 파일이나 `-wal`/`-shm` 파일을 생성하지 않는다**.
  - `read_only=True`일 때는 `sqlite3.connect(f"file:{path_uri}?mode=ro", uri=True, ...)`로 열어 쓰기 PRAGMA/DDL(`CREATE TABLE`, `journal_mode=WAL`) 없이 스키마·버전 검증(`PRAGMA user_version`, `traffic_meta`, 컬럼 검증)만 수행한다.
- `TrafficStore.count(...)` 필터 확장: `search(...)`와 동일한 WHERE 절 빌더(`_build_where_clause`)를 공유해 `intent_id`, `worker_run_id`, `transaction_id`, `call_id`, `source`, `method`, `url_prefix`, `target`, `status_code`를 모두 지원한다. SQLite 스키마 버전(`base-harness-traffic-sqlite-1`, `user_version=1`)은 변경하지 않는다.
- `Harness` (`src/base_harness/app.py`):
  - `open_traffic_store(path, *, read_only: bool = False, create_if_missing: bool = True)` 파라미터 추가.
  - `update_report`: `db_path.exists()`가 거짓이면 `TrafficStore`를 열지 않고 `TrafficReporter(traffic_store=None)`로 호출한다(**빈 `traffic.sqlite3` 생성 금지**). 존재하면 `read_only=True, create_if_missing=False`로 연다.
  - `search_traffic` / `search_traffic_page`: `db_path.exists()`가 거짓이면 `storage_unconfigured` 상태를 반환한다(DB 비생성). 존재하면 `read_only=True`로 연다.
  - `revalidate_run`: 사전 판단으로 실행 가능한 재검증 대상이 있거나 실제 프로브 기록을 저장할 때만 쓰기용 `TrafficStore`를 지연(lazy) 오픈하고, 기존 DB가 없으며 프로브가 0건(예: 미지원 체크 `sqli`만 존재)이면 빈 `traffic.sqlite3`를 만들지 않는다.

#### 2.2 트래픽 검색 API의 정확한 `total` 및 페이지네이션 (`types.py`, `app.py`, `manager.py`, `server/api.py`)
- `src/base_harness/types.py`에 추가할 불변 계약:
  - `TrafficSearchStatus(StrEnum)`: `COMPLETE = "complete"`, `TRUNCATED = "truncated"`, `STORAGE_UNCONFIGURED = "storage_unconfigured"`.
  - `TrafficSearchPage` (`@dataclass(frozen=True, slots=True)`): `run_id`, `entries: tuple[Any, ...]`, `returned: int`, `total: int | None`, `total_exact: bool`, `has_more: bool`, `scanned: int`, `scan_limit: int | None`, `scan_truncated: bool`, `search_status: TrafficSearchStatus`, `offset: int = 0`, `limit: int = 100`.
- `Harness.search_traffic_page(run_id, run_dir, **filters) -> TrafficSearchPage`:
  - **DB 없음**: `entries=()`, `returned=0`, `total=0`, `total_exact=True`, `has_more=False`, `scanned=0`, `scan_truncated=False`, `search_status=STORAGE_UNCONFIGURED`.
  - **`text_query` 없음(SQL 직접 필터)**: `traffic_store.count(run_id=run_id, **scope)`로 정확한 `total`을 계산하고 `traffic_store.search(..., limit=limit, offset=offset)`로 페이지를 반환. `total_exact=True`, `has_more=(offset + len(entries)) < total`, `scan_truncated=False`, `search_status=COMPLETE`.
  - **`text_query` 있음(제한 스캔)**: 최대 `_TEXT_QUERY_MAX_SCAN`(기본 5,000)건까지 스캔하되, **경계 판별을 위해 `max_scan + 1`번째 행 존재 여부를 1건 peek**한다(또는 `store.count(...) > scanned` 확인).
    - 전체 범위 스캔 완료(`scanned` 이후 남은 행 없음): 모든 일치 건수를 집계해 `total=len(matched)`, `total_exact=True`, `has_more=(offset + len(page)) < len(matched)`, `scan_truncated=False`, `search_status=COMPLETE`.
    - 상한 도달 + 미탐색 행 잔존: `total=None`(부분 일치를 전체로 오인 방지), `total_exact=False`, `scan_truncated=True`, `has_more=True`, `search_status=TRUNCATED`, `matched_in_scan=len(matched)`(또는 `scanned`·`scan_limit` 병기).
- `RunManager.search_traffic_page(run_id, *, vulnerability_id=None, **filters)` 추가(기존 `RunManager.search_traffic`의 시퀀스 반환 계약은 유지).
- `LocalRunServer._handle_search_traffic`: `manager.search_traffic_page`가 있으면 이를 호출해 다음 JSON을 반환하고, 미구현 커스텀 매니저에서는 기존 `search_traffic` 폴백을 유지한다.
  ```json
  {
    "run_id": "run-1",
    "entries": ["..."],
    "returned": 10,
    "total": 42,
    "total_exact": true,
    "has_more": true,
    "scanned": 42,
    "scan_limit": null,
    "scan_truncated": false,
    "search_status": "complete"
  }
  ```

#### 2.3 Reporter 증거 검색 의미 구분 및 관찰 기록 vs 인용 검증 기록 분리 (`types.py`, `report/reporter.py`)
- `EvidenceVerificationLevel(StrEnum)` (`types.py`):
  - `QUOTE_VERIFIED = "quote_verified"`: `masked_transaction` 존재 + RFC 6901 `field` 해석 성공 + 비어 있지 않은 `quote`가 실제 값과 일치.
  - `OBSERVATION_ONLY = "observation_only"`: `masked_transaction` 존재하나 `quote` 없음(자동 탐색 또는 헤더 부재 메모 등).
  - `REVALIDATION_PROBE = "revalidation_probe"`: 독립 재검증 신규 GET 스냅샷(`reval-snap-*`).
  - `UNPOPULATED = "unpopulated"`: `masked_transaction` 비어 있음(초기 실행 시 거래 미조회).
- `EvidenceSearchStatus(StrEnum)` (`report/reporter.py`):
  - `NOT_SEARCHED = "not_searched"`
  - `STORAGE_UNCONFIGURED = "storage_unconfigured"`
  - `COMPLETE_NO_MATCH = "complete_no_match"`
  - `COMPLETE_WITH_MATCHES = "complete_with_matches"`
  - `NO_RESPONSE_ONLY = "no_response_only"`
  - `SCAN_LIMIT_REACHED = "scan_limit_reached"`
  - `CANDIDATE_LIMIT_REACHED = "candidate_limit_reached"`
- `VulnerabilityEvidenceStatus` 확장: 기존 5종(`bound`, `already_bound`, `no_evidence`, `rejected`, `skipped`)에 **`UNVERIFIED = "unverified"`** 1종을 추가해 확인 불가 상태를 `no_evidence`와 명확히 분리한다.
- `VulnerabilityEvidenceOutcome` 추가 필드(모두 기본값 보유로 하위 호환):
  - `search_status: EvidenceSearchStatus = EvidenceSearchStatus.NOT_SEARCHED`
  - `truncation_reason: str = ""` (`""` | `"scan_limit"` | `"candidate_limit"` | `"both"`)
  - `scanned_count: int = 0`
  - `unresponsive_match_count: int = 0`
  - `quote_verified_count: int = 0`
  - `observation_only_count: int = 0`
  - `verification_level: EvidenceVerificationLevel = EvidenceVerificationLevel.UNPOPULATED` (해당 취약점에 결합된 스냅샷 중 최고 검증 수준)
- **자동 탐색 경계 판정 수정 (`verify_and_bind`, L1255–L1309)**:
  1. `self._store is None`일 때: 검색 불가이므로 `searched=False`, `status=UNVERIFIED`, `search_status=STORAGE_UNCONFIGURED`, `detail="트래픽 저장소가 구성되지 않아 근거를 확인할 수 없음"`(명시 바인딩이 같이 들어온 경우 각 바인딩은 `STORAGE_UNCONFIGURED`로 거절).
  2. 스캔 루프(`_AUTO_SEARCH_MAX_SCAN=2000`):
     - 대상 URL 일치 항목 중 `response`가 `Mapping`이면 `usable`에 추가, `response is None`이면 `unresponsive_match_count += 1`로 집계(조용히 버리지 않음).
     - `scanned >= _AUTO_SEARCH_MAX_SCAN`으로 종료 시, 스토어에 미탐색 행이 실제로 남아 있는지 확인(`len(raw_batch) == batch_size`일 때 `offset=scanned, limit=1` 1건 peek 또는 `store.count(...) > scanned`).
     - 정확히 2,000건으로 소진된 경우 `scan_limit_hit = False`, 2,001건 이상 남아 있으면 `scan_limit_hit = True`.
     - `candidate_limit_hit = len(usable) > max_auto_candidates`.
     - `search_truncated = scan_limit_hit or candidate_limit_hit`, `truncation_reason` 설정.
  3. **상태 판정 매트릭스** (취약점별로 독립 판정, 다른 취약점의 스냅샷 수에 영향받지 않음):

| 조건 | `status` | `search_status` | `search_truncated` | 한국어 표시 요약 |
| --- | --- | --- | --- | --- |
| 신규 스냅샷 결합 성공 (인용 검증 포함) | `bound` | `complete_with_matches` / `candidate_limit_reached` / `scan_limit_reached` | 해당 시 `true` | `근거 확인 (인용 검증 N건)` |
| 신규 스냅샷 결합 성공 (자동 탐색 관찰만) | `bound` | 위와 동일 | 해당 시 `true` | `관찰 기록 연결 (인용문 미검증, N건)` |
| 기존 유효 스냅샷 유지 (인용 검증 있음) | `already_bound` | `not_searched` | `false` | `기존 근거 유지 (인용 검증 N건)` |
| 기존 유효 스냅샷 유지 (관찰 기록만 있음) | `already_bound` | `not_searched` | `false` | `기존 관찰 기록 유지 (인용문 미검증)` |
| DB 미구성(`store is None`) | `unverified` | `storage_unconfigured` | `false` | `판단 보류 (트래픽 저장 미구성)` |
| 0건 일치 + 스캔 상한 도달(미탐색 행 존재) | `unverified` | `scan_limit_reached` | `true` (`scan_limit`) | `판단 보류 (검색 범위 제한: 2,000건 상한)` |
| 일치 요청 존재하나 모두 `response=None` | `unverified` | `no_response_only` | 해당 시 `true` | `판단 보류 (응답 없는 거래 N건만 존재)` |
| DB 존재 + 전체 스캔 완료 + 0건 일치 | `no_evidence` | `complete_no_match` | `false` | `일치 기록 없음 (전체 범위 검색 완료)` |
| `auto_discover=False` + 후보 없음 | `no_evidence` | `not_searched` | `false` | `후보 없음 (자동 탐색 비활성)` |
| 후보 존재하나 전부 거절 | `rejected` | 해당 검색 상태 | 해당 시 `true` | `모든 후보 증거 거절 (사유 코드 명시)` |
| `vulnerability_ids` 미선택 | `skipped` | `not_searched` | `false` | `선택 제외 (기존 상태 유지)` |

  - `TrafficReporter.search_traffic`에도 `search_traffic_page(...)`를 추가해 `TrafficReporter` 직접 호출자도 `total`, `scan_truncated`, `search_status`를 받을 수 있게 한다(기존 `search_traffic(...) -> tuple[TrafficEntryView, ...]`는 유지).

---

### Phase 3. 과거 리비전 조회 및 비파괴 내보내기

#### 3.1 영속 리비전 로더 (`src/base_harness/report/reporter.py`)
- 신규 공개 함수:
  - `load_report_revision(out_dir: Path, revision: int, *, expected_run_id: str | None = None) -> LoadedReportRevision`
    - `revisions/report.history.json`을 `load_report_history`로 로드해 `revision` 메타데이터 검색(없으면 `LookupError` 계열 `RevisionNotFoundError` 발생).
    - 아티팩트 경로 해석 규칙:
      1. 상대 경로(`revisions/run-report-rev-NNNN.json`)는 `out_dir / rel_path`로, 레거시 절대 경로는 그대로 `Path`로 해석.
      2. `out_dir`, `revisions/`, 대상 파일 중 어느 하나라도 심볼릭 링크이면 거부.
      3. `resolved_file.is_relative_to(out_dir.resolve())` 및 금지 확장자(`.events.jsonl`, `.transactions.jsonl`, `.log`) 검사.
      4. JSON 파싱 후 내부 `run_id == expected_run_id` 검증; `revision` 필드가 존재하면(`rev >= 1`) `doc["revision"] == revision` 일치 검증(`rev 0`은 `base-harness-export-1` 또는 레거시 스키마 허용).
      5. 반환 객체(`LoadedReportRevision`)에 정제된 JSON payload, 정제된 Markdown 텍스트(존재 시), `ReportRevisionMetadata`, 그리고 내보내기용으로 복원된 불변 `EngineRunResult`(+ 리비전 `vulnerability_outcomes`, `binding_outcomes`, `revalidation_history`)를 담는다.
  - **스키마 통합 복원 (`rev 0` vs `rev >= 1` vs 레거시)**:
    - `rev 0`(`base-harness-export-1`)에는 `revision`, `binding_outcomes`, `vulnerability_outcomes`가 없으므로 `revision=0`, 빈 outcomes 튜플로 정규화한다.
    - 레거시 `run.report.json`에서 `objective_outcome`·`incomplete_work`가 비어 있으면 `derive_objective_outcome(...)` 및 빈 튜플로 안전 기본값을 채운다.
    - 로드 시에도 Phase 1의 `sanitize_payload`/`sanitize_text`를 재적용해, 패치 이전에 디스크에 작성된 오래된 리비전 파일도 조회·내보내기 시 비밀값·호스트 경로가 노출되지 않게 한다.

#### 3.2 `RunManager` 및 `Harness` 연결 (`engine/manager.py`, `app.py`)
- `RunManager.__init__`에 선택적 콜백 추가(모두 기본값 `None`으로 하위 호환):
  - `search_traffic_page: Callable[..., Any] | None = None`
  - `report_revision: Callable[[str, Path, int], Any] | None = None`
  - `export_revision: Callable[[str, Path, int, ExportFormat], ExportArtifact] | None = None`
- `RunManager` 메서드 추가/확장:
  - `get_report_revision_detail(run_id: str, revision: int) -> Any` (`operation_lock` 하에서 `report_revision` 콜백 호출, 미설정 시 `NotImplementedError`, 미존재 리비전은 `EngineError("unknown revision: ...")`).
  - `export_run(run_id: str, fmt: ExportFormat, *, revision: int | None = None) -> ExportArtifact`:
    - `revision is None`(최신):
      - `JSON`/`MARKDOWN`이 `result.reports`에 있으면 **정본 파일 경로를 읽기 전용으로 그대로 반환**(절대 덮어쓰지 않음).
      - `CSV`/`EVIDENCE_ZIP` 또는 정본이 없는 형식의 생성은 `entry.run_dir / "exports" / "latest"`(또는 정본 충돌 없는 전용 경로)에 작성한다.
    - `revision is not None`(과거 리비전 `k`):
      - `export_revision` 콜백으로 `revisions/run-report-rev-KKKK.json`에서 복원한 데이터만으로 `entry.run_dir / "exports" / f"rev-{k:04d}"` 하위에 생성한다.
      - **`entry.result`, `entry.vulnerabilities`, `entry.evidence_snapshots`, `run-report.{json,md}`, `revisions/*`를 일절 변경·덮어쓰지 않는다.**
- `DefaultRunExporter.export_detailed` 보호 가드 (`report/exporter.py`):
  - `out_dir` 루트에 `revisions/report.history.json`이 이미 존재하고 `fmt in {JSON, MARKDOWN}`일 때 정본 `run-report.{json,md}`를 덮어쓰려 하면 `ExportError`로 차단(또는 `allow_overwrite_canonical=False` 기본값). 명시적 별도 디렉터리(예: `tmp_path / "exports"`, `exports/rev-0001/`)에 쓰는 기존 호출은 그대로 동작한다.

#### 3.3 HTTP API 라우트 (`src/base_harness/server/api.py`)
- 기존 라우트 유지:
  - `GET /runs/{run_id}/report/revisions` → `{"run_id", "revisions": [...]}` (리비전 1 이전에는 `[]` 유지, 호스트 경로 키 없음; 각 항목에 `objective_outcome`, `stop_reason`, `available_formats` 등 부가 메타데이터 추가).
- 신규 라우트 및 파라미터:
  - `GET /runs/{run_id}/report/revisions/{revision}`:
    - `?format=json`(기본) → 해당 리비전의 정제된 JSON 보고서(`Content-Type: application/json; charset=utf-8`).
    - `?format=markdown` → 해당 리비전의 정제된 Markdown 보고서(`Content-Type: text/markdown; charset=utf-8`).
  - `GET /runs/{run_id}/report/revisions/{revision}/exports/{format}` (`json`, `markdown`, `csv`, `evidence_zip`):
    - 해당 리비전(`rev 0` 또는 `rev N`) 시점의 취약점·스냅샷·결과만으로 생성된 내보내기 파일 다운로드(`Content-Disposition: attachment; filename="<safe_run_id>.rev-<NNNN>.<suffix>"`).
  - 기존 내보내기 엔드포인트에도 선택적 리비전 지정 지원:
    - `GET /runs/{run_id}/exports/{format}?revision={N}`
    - `GET /runs/{run_id}/export?format={format}&revision={N}`
    - `POST /runs/{run_id}/exports` 요청 본문 `{"format": "...", "revision": N}` (선택 키 `revision`: `int >= 0`, bool 금지).
- 오류 코드 매핑:
  - 음수/비정수 `revision` → `400 invalid_revision`
  - 없는 리비전(또는 리비전 1 전 `revision=0`) → `404 revision_not_found`
  - 미종료 run → `409 run_not_finished`
  - 콜백 미구성 → `501 not_implemented`
  - 심볼릭 링크/경로 탈출/run_id 불일치 → `403 unsafe_export_path` 또는 `500` fail-closed.

---

### Phase 4. 결론–판정–인용–ZIP 추적성 개선

#### 4.1 공용 리프 모듈 `src/base_harness/report/_traceability.py` 신설
- `reporter.py`와 `exporter.py` 모두에서 import 가능한 순수 모듈(외부 모듈 import 없음, `SHARED` + stdlib만 의존)로 다음 기능을 단일화한다.
  1. `resolve_pointer(document, pointer)` + `verify_quote_in_value(value, quote)` (기존 `reporter.py` 구현 승격, `exporter.py`의 중복 `_evidence_field` 제거).
  2. `verify_snapshot_citation(snapshot: EvidenceSnapshot) -> SnapshotCitationCheck`:
     - `verification_level`: `quote_verified` | `observation_only` | `revalidation_probe` | `unpopulated`
     - `pointer_resolved: bool`, `quote_matched: bool`, `status` (`verified` | `observation_only` | `quote_mismatch` | `invalid_pointer` | `unpopulated`)
     - `excerpt`: 포인터 위치에서 추출·마스킹된 발췌(문자열은 인용문 전후 컨텍스트, 리스트/맵인 `/response/headers` 등은 JSON 직렬화 후 마스킹).
     - `is_cross_worker_reference: bool` + `reference_provenance` (`source_worker_run_id`, `source_intent_id`, `source_transaction_id`).
  3. `build_traceability_summary(result, *, revision=None, vulnerability_outcomes=(), binding_outcomes=(), evidence_arcnames=None, vulnerability_arcnames=None) -> dict[str, Any]`:
     - **결론 계층**: `run_id`, `revision`, `lifecycle_status`, `stop_reason`, `objective_outcome`, `synthesis_status`, `final_synthesis`(마스킹), `incomplete_work`(마스킹), `unverified_vulnerability_ids`.
     - **항목 계층(`items`)**: 취약점마다 `vulnerability_id`, `check`, `verdict`, `target`(마스킹), `reason_code`, `evidence_status`(Phase 2 상태), `search_status`, `unverified_reason`, `quote_verified_count`, `observation_only_count`, `vulnerability_arcname`, `evidence_links: [{snapshot_id, evidence_arcname, transaction_id, worker_run_id, field, quote, verification_level, quote_matched, excerpt}]`, `rejected_bindings: [{transaction_id, reason_code, detail}]`.

#### 4.2 보고서(JSON·Markdown) 동선 개선
- **결론 요약 헤더 통합** (`exporter.render_report_json/markdown`, `reporter._render_revision_json/markdown`):
  - `planner-objective-and-session-goals.md` 제안 1을 반영해, 최상단에 **`종료 사유 / 목표 달성 판정 / 남은 일(미완료 작업 + 근거 미검증 항목 수)`**을 한눈에 보여 준다(예: `max_rounds / incomplete / 미완료 작업 1건, 근거 미검증 1건`).
- **항목별 단선 추적 구조**:
  - 각 취약점 블록에서 `판정(verdict, reason_code)` → `근거 상태(인용 검증 N건 / 관찰 기록 M건 / 확인 불가 사유)` → `채택 스냅샷(snapshot_id, transaction_id, 검증 수준 배지, JSON Pointer, 마스킹된 인용 발췌)` 순으로 중복 없이 한 번에 따라갈 수 있게 정리한다.
  - 기존 테스트가 확인하는 한국어 섹션·문구(`저장된 HTTP 증거`, `증거 처리`, `검증된 증거 없음`, `모든 후보 증거가 거부됨`, `독립 재검증 이력`, `개정 이력`)는 보존한다.
  - 항목 A에 스냅샷이 여러 건 있어도 항목 B의 `판단 보류(검색 범위 제한)`나 `일치 기록 없음`이 감춰지지 않도록 취약점별 독립 상태를 유지한다.

#### 4.3 증거 ZIP의 자체 완결 추적성과 해시·논리 검증 분리 (`src/base_harness/report/exporter.py`)
- **결정적 멤버 구조 유지**: 기존 5종 패턴(`vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/NNNN_<id>.json`, `evidence/NNNN_<id>.json`, `manifest.json`)과 고정 타임스탬프(`2026-01-01 00:00:00`), POSIX `0o644` 모드를 유지한다.
- **멤버별 부가 필드(하위 호환 가산 설계)**:
  - `manifest.json` (`EvidenceZipManifest`):
    - 기존 필드 유지 + `revision: int | None = None`, `synthesis_status: str = ""`, `final_synthesis: str = ""`, `incomplete_work: tuple[dict[str, Any], ...] = ()`, `integrity_scope: str` (`"members[].sha256 verifies ZIP member byte integrity only; logical support of conclusions is audited separately via traceability and quote_verification"`), `traceability: dict[str, Any]` (결론→판정 항목→`vulnerability_arcname`→`evidence_arcname`→포인터/인용/확인불가 사유 매핑).
  - `vulnerabilities/NNNN_<id>.json` 및 `vulnerabilities.json` (양자 동일성 불변식 유지):
    - `evidence_links`: 각 `snapshot_id`의 `evidence_arcname`, `transaction_id`, `field`, `quote`, `verification_level`, `quote_matched`.
    - `evidence_workflow`: 해당 리비전의 `VulnerabilityEvidenceOutcome` 요약(`status`, `search_status`, `search_truncated`, `truncation_reason`, `unresponsive_match_count`, `reason_codes`, `detail`) 및 `rejected_bindings`.
  - `evidence/NNNN_<id>.json`:
    - `verification_level`, `quote_verification` (`field`, `quote`, `pointer_resolved`, `quote_matched`, `status`, `excerpt`), `referenced_by_vulnerability_ids`, `reference_provenance`(교차 워커 참조 시).
  - `vulnerabilities.csv`:
    - 기존 19개 열 순서 그대로 유지하고, 끝부분에 4개 열을 가산한다: `objective_outcome` (`docs/api/server.md` L165와의 기존 불일치 해소), `evidence_status`, `verification_level`, `revision` (모두 `sanitize_csv_cell` 통과).
- **ZIP 무결성 검증 vs 추적성 검증의 분리 헬퍼 제공**:
  - `verify_evidence_zip_integrity(zip_bytes) -> ZipIntegrityReport`: 모든 멤버의 안전 경로, 심볼릭 링크 부재, 크기 및 SHA-256 일치만 검사.
  - `verify_evidence_zip_traceability(zip_bytes) -> ZipTraceabilityReport`: `manifest.json` → `vulnerabilities/*.json` → `evidence/*.json` 간 ID 대응, `run_id`/`revision` 일치, 각 인용 스냅샷의 `masked_transaction` 내 RFC 6901 포인터+인용 재대조, 미검증 항목의 명시적 사유 존재 여부를 독립 검증. (해시가 모두 정상이어도 인용 불일치나 결론–근거 단절이 있으면 추적성 검증이 실패함을 명시적으로 구별.)

---

## 5. 하위 호환성 및 마이그레이션 계약

| 계약 / 소비자 | 기존 동작 | 본 계획의 호환성 보장 방식 |
| --- | --- | --- |
| **아키텍처 규칙** (`tests/test_architecture.py`) | 모듈 간 교차 import 금지, `server -> {server, engine}`, `os.environ`은 `config.py`만 | `redaction.py`/`types.py`(`SHARED`)와 `report/_traceability.py`(리프), `RunManager` 콜백 주입으로 규칙 100% 유지. |
| **SQLite 스키마** (`traffic/store.py`) | `base-harness-traffic-sqlite-1`, `PRAGMA user_version = 1` | 스키마·버전 무변경. 기존 `traffic.sqlite3` 그대로 읽기 전용·쓰기 양쪽 호환. |
| **과거 `report.history.json`** (`test_reporter.py:1156`, `1195`) | `vulnerability_outcomes` 없는 구파일 로드, 기존 항목의 레거시 절대 경로 보존 | 신규 필드는 모두 기본값으로 역직렬화. 기존 레거시 항목의 `json_path`/`markdown_path`는 `report.history.json` 보존 및 로더에서 `run_dir` 하위 검증 후 읽기 지원. **신규 생성 항목만** run-dir 상대 POSIX 경로로 기록. HTTP 응답에서는 경로 키 완전 제거 유지. |
| **`rev 0` 및 레거시 `run.report.json`** | `rev-0000.json`은 `base-harness-export-1` 형식, `rev >= 1`은 `base-harness-report-rev-1` 형식 | `load_report_revision`이 두 스키마와 레거시 보고서 모두 허용·정규화. 리비전 1 실행 전 `GET /report/revisions`가 `[]`를 반환하는 기존 계약(`test_reporter_workflow.py:350`) 유지. |
| **`RunManager.search_traffic` / 커스텀 매니저** (`test_reporter_workflow.py:170`, `test_server.py`) | 시퀀스(`tuple`/`list`) 직접 반환, 신규 콜백 미주입 가능 | `search_traffic` 반환형 불변. `search_traffic_page`, `get_report_revision_detail`, `export_run(..., revision=...)`를 가산 메서드로 제공. 콜백 미주입 시 `LocalRunServer`가 기존 폴백 또는 `501` 처리. |
| **`DefaultRunExporter` 직접 호출 & ZIP 구조** (`test_exports.py:253`, `293`, `330`, `357`) | 명시적 `out_dir`에 `run-report.{json,md}` 기록, ZIP 5종 멤버 패턴, `vulnerabilities.json == [member]` | 별도 `out_dir` 직접 호출 및 ZIP 5종 멤버 목록 그대로 유지(`manifest.json` 및 기존 멤버에 가산 필드만 추가). `CSV_COLUMNS` 앞 19열 순서 유지. `RunManager`/HTTP 내보내기만 `exports/` 하위 디렉터리로 격리해 정본 보호. |
| **예제 스크립트** (`examples/02_proxy_evidence`, `examples/04_reporting`) | `TrafficReporter(store)` 및 `DefaultRunExporter()` 직접 호출 | 생성자·메서드 시그니처 완전 하위 호환(`traffic_store=None`은 추가 허용). |

---

## 6. 단계별 인수 기준 (Acceptance Criteria)

### Phase 1 — 출력 및 영속 증거 보호
- **AC-1.1**: 각기 다른 고유 카나리 비밀값(Bearer 토큰, Basic 토큰, Cookie, Set-Cookie, URL 쿼리 `api_key`, JSON 본문 `password`, 거절 인용문 비밀값, 리비전 `note` 비밀값, `final_synthesis` 비밀값)과 호스트 경로(`/home/alice/secret_ws/...`, `C:\Users\alice\...`)를 주입한 합성 fixture에서, `GET /runs/{id}/result`, `GET /runs/{id}/state`, `GET /runs/{id}/artifacts`, `GET /runs/{id}/report/revisions`, `revisions/run-report-rev-NNNN.{json,md}`, `run-report.{json,md}`, `revisions/report.history.json`, `revalidation.history.json`, CSV/JSON/Markdown/ZIP 내보내기 어디에도 카나리 비밀값과 호스트 경로 원문이 **0건**이어야 한다.
- **AC-1.2**: LFI/파일 다운로드 대조군 fixture(대상 URL 및 검증된 인용문에 `/etc/passwd` 포함)에서 자격증명은 마스킹되되 정당한 HTTP 증거 경로(`/etc/passwd`)는 `[path]`로 훼손되지 않고 인용 검증이 유지되어야 한다.

### Phase 2 — 검색 완전성과 의미 구분
- **AC-2.1**: `traffic.sqlite3`가 없는 run에 `GET /runs/{id}/traffic`, `POST /runs/{id}/report`, `POST /runs/{id}/revalidate`(미지원 체크)를 호출한 뒤에도 디스크에 `traffic.sqlite3`(및 `-wal`/`-shm`)가 **생성되지 않아야 하며**, 응답/결과에 `storage_unconfigured` 및 `status="unverified"`가 명시되어야 한다.
- **AC-2.2**: 트래픽 2,001건 중 1~2,000번째는 불일치하고 **2,001번째**가 유일 일치 기록일 때, 2,000건 상한에서 멈춘 자동 탐색은 `status="unverified"`, `search_status="scan_limit_reached"`, `search_truncated=True`, `truncation_reason="scan_limit"`을 반환해야 하며 절대 `no_evidence`로 표시하지 않아야 한다. 정확히 2,000건(불일치)일 때는 `status="no_evidence"`, `search_status="complete_no_match"`, `search_truncated=False`여야 한다.
- **AC-2.3**: 일치 요청이 존재하나 모두 `response is None`일 때 `status="unverified"`, `search_status="no_response_only"`, `unresponsive_match_count >= 1`로 보고되어야 한다.
- **AC-2.4**: `GET /runs/{id}/traffic?limit=10&offset=0`을 전체 일치 35건에 대해 호출하면 `returned == 10`, `total == 35`, `total_exact == true`, `has_more == true`, `search_status == "complete"`를 반환해야 한다. `text_query`가 5,000건 상한에서 잘릴 때는 `total is None`, `total_exact == false`, `scan_truncated == true`, `search_status == "truncated"`여야 한다.
- **AC-2.5**: 자동 탐색으로 결합된 스냅샷은 `verification_level="observation_only"`, 명시 포인터·인용 검증을 통과한 스냅샷은 `verification_level="quote_verified"`로 구분되고, 동일 취약점에 관찰 기록만 있을 때 명시 인용 바인딩을 추가하면 `quote_verified`로 승격되어야 한다.

### Phase 3 — 과거 리비전 조회 및 비파괴 내보내기
- **AC-3.1**: `rev 0`(초기 보고서) → `rev 1`(취약점 A에 스냅샷 1건 결합) → `rev 2`(취약점 B에 스냅샷 추가 및 재검증) 수행 후, `GET /runs/{id}/report/revisions/1` 및 `GET /runs/{id}/report/revisions/1/exports/{json,markdown,csv,evidence_zip}`은 **오직 리비전 1 시점의 근거만** 포함하고 리비전 2의 추가 스냅샷·재검증 상태를 포함하지 않아야 한다. `rev 0` 조회·내보내기도 초기 스냅샷만 포함해야 한다.
- **AC-3.2**: 모든 형식의 최신·과거 리비전 내보내기 실행 전후로 `run-report.json`, `run-report.md`, `revisions/run-report-rev-0000.*`, `revisions/run-report-rev-0001.*`, `revisions/run-report-rev-0002.*`, `revisions/report.history.json`의 바이트 내용(SHA-256)이 **단 1바이트도 변경되지 않아야 한다**.
- **AC-3.3**: 존재하지 않는 리비전 번호(`999`, 리비전 생성 전 `0`)는 `404`, 잘못된 형식(`-1`, `abc`)은 `400`, 심볼릭 링크·경로 탈출·타 run의 리비전 파일 변조는 fail-closed(`403`/`500`)로 거부되어야 한다.

### Phase 4 — 결론–인용–ZIP 추적성
- **AC-4.1**: 단일 run의 서로 다른 3개 취약점(A: 인용 검증 완료 스냅샷 2건, B: 검색 상한 도달로 미확인, C: 거절된 인용 후보)에서, JSON 보고서와 증거 ZIP만으로 원본 로그 없이 각 항목의 결론→근거 상태→스냅샷/인용문 또는 확인 불가 사유를 독립적으로 복원할 수 있어야 하며, A의 다수 스냅샷이 B·C의 미검증 상태를 감추지 않아야 한다.
- **AC-4.2**: 증거 ZIP에 대해 (a) 멤버 1바이트 변조 시 `verify_evidence_zip_integrity`가 실패하고, (b) `evidence/0001_*.json`의 `quote`를 불일치 문자열로 바꾼 뒤 `manifest.json`의 SHA-256을 재계산한 변조 ZIP에서는 `verify_evidence_zip_integrity`는 통과하되 `verify_evidence_zip_traceability`가 실패해 두 검증의 독립성이 증명되어야 한다.
- **AC-4.3**: `tests/test_architecture.py` 및 기존 증거·서버·내보내기 회귀 스위트가 모두 통과해야 한다.

---

## 7. 합성 오프라인 테스트 설계

[docs/engineering/test-strategy.md](../../engineering/test-strategy.md)의 원칙(ISO/IEC/IEEE 29119-4 경계값·동치 분할·상태 전이, OWASP WSTG/ASVS 허용·거부 쌍, 구현 재호출 없는 독립 입력 대조, 부작용 검사, 음성 대조군/결함 주입)에 따라 외부 네트워크·실제 모델 호출 없는 100% 결정적 오프라인 테스트를 설계한다.

### 테스트 매트릭스

| 테스트 그룹 (제안 파일) | 기법 및 합성 픽스처 | 핵심 단언 (독립 입력 대조 + 부작용 검증) | 음성 대조군 / 결함 검출 확인 |
| --- | --- | --- | --- |
| **T1. 전 계층 마스킹·호스트 경로 매트릭스** (`tests/test_evidence_redaction.py`) | 필드별 고유 카나리 9종(`CANARY_BEARER`, `CANARY_COOKIE`, `CANARY_SETCOOKIE`, `CANARY_QUERY`, `CANARY_BODY_PW`, `CANARY_REJECTED_QUOTE`, `CANARY_NOTE`, `CANARY_SYNTHESIS`, `CANARY_HOST_PATH=/home/alice/proj/run1`) + LFI 대조군(`target=http://127.0.0.1/dl?file=/etc/passwd`, `quote=root:x:0:0:/root:/bin/bash`) | API(`/result`, `/state`, `/artifacts`, `/report`, `/report/revisions`, `/report/revisions/1`, `/exports/*`)와 디스크(`run-report.*`, `revisions/*`, `revalidation.history.json`) 전체에서 9종 카나리 0건 확인. 동시에 LFI 대조군에서 `file=/etc/passwd`와 인용 검증 통과 유지 확인. | `_serialize_result`의 `final_synthesis` 정제 또는 `EvidenceBindingOutcome` 거절 인용문 마스킹을 1줄 우회 시 테스트 실패 확인. |
| **T2. 무부작용 DB 비생성 및 검색 상태 전이** (`tests/test_evidence_search_completeness.py`) | DB 없는 custom-tools run 디렉터리 + DB 있는 run(0건 / 응답 없는 거래 2건 / 정상 응답 거래 3건) | DB 없는 run에 `/traffic`, `POST /report`, `POST /revalidate`(미지원 체크) 호출 후 `not (run_dir / "traffic.sqlite3").exists()` 및 `search_status == "storage_unconfigured"`, `status == "unverified"` 확인. 응답 없는 거래만 있을 때 `no_response_only` + `unresponsive_match_count == 2` 확인. | `update_report`에서 `open_traffic_store` 무조건 호출 시 빈 DB 파일 생성으로 즉시 실패. |
| **T3. 검색 상한 경계값 (1,999 / 2,000 / 2,001 & 4,999 / 5,000 / 5,001)** (`tests/test_evidence_search_completeness.py`) | SQLite `TrafficStore`에 합성 거래 생성: (a) 1,999건 불일치, (b) 2,000건 불일치, (c) 2,000건 불일치 + 2,001번째 유일 일치; (d) `text_query` 5,000건 정확 소진 vs 5,001번째 일치; (e) 35건 일치에 `limit=10, offset=0/10/30` 페이지네이션 | (a)(b): `status="no_evidence"`, `search_truncated=False`. (c): `status="unverified"`, `search_status="scan_limit_reached"`, `search_truncated=True`, `truncation_reason="scan_limit"`. (d): 5,000건 exact → `total_exact=True`, 5,001건 → `total is None`, `scan_truncated=True`. (e): 모든 페이지에서 `total == 35`, `returned == 10/10/5`, `has_more == True/True/False`. | 기존 `len(usable) > max_auto_candidates` 조건 또는 `total = len(entries)` 유지 시 (c)와 (e)가 즉시 실패. |
| **T4. 관찰 기록 vs 인용 검증 구분 및 순열 격리** (`tests/test_evidence_search_completeness.py`) | 취약점 A(인용 검증 스냅샷 2건), B(자동 탐색 관찰 스냅샷 1건), C(2,001번째 잘림), D(거절 후보)를 한 run에 배치 | 각 취약점의 `verification_level`, `quote_verified_count`, `observation_only_count`, `status`를 독립 입력표와 대조(다건 교차·순열 오류 검출). B에 명시 인용 바인딩 추가 시 `quote_verified`로 승격되고 기존 관찰 스냅샷은 불변 보존됨을 확인. | A의 스냅샷을 B에 매핑하거나 관찰 기록을 `quote_verified`로 표기하면 실패. |
| **T5. 과거 리비전 조회·내보내기 격리 및 비파괴성** (`tests/test_revision_retrieval_and_export.py`) | `rev 0`(초기 스냅샷 `s0`) → `rev 1`(`v1`에 `s1` 바인딩) → `rev 2`(`v2`에 `s2` 바인딩 + 재검증) + 레거시 절대 경로 이력 픽스처 + 심볼릭 링크/타 run 위조 픽스처 | `rev 0`/`rev 1`/`rev 2` 각각의 JSON·Markdown·CSV·ZIP 조회/내보내기에서 해당 시점 스냅샷 집합(`{s0}`, `{s0,s1}`, `{s0,s1,s2}`)이 정확히 일치함을 검증. 내보내기 전후 `run-report.{json,md}`와 `revisions/*` SHA-256 동일성 확인. `rev 999` → `404`, `-1` → `400`, 심볼릭 링크·`run_id` 불일치 거부 확인. | HTTP JSON export가 `raw_bytes`를 무시하고 최신 `result`를 직렬화하면 `rev 1`에 `s2`가 섞여 즉시 실패. |
| **T6. 증거 ZIP 추적성·해시 분리 및 다건 순열 검증** (`tests/test_evidence_zip_traceability.py`) | 3개 취약점(A: 인용 검증, B: 관찰만, C: 범위 제한 미확인) + 교차 워커 참조 스냅샷 1건이 포함된 리비전 1 ZIP | (1) `verify_evidence_zip_integrity` 통과 + 5종 멤버 패턴 유지 확인. (2) `verify_evidence_zip_traceability`로 `manifest.json` → `vulnerabilities/*.json` → `evidence/*.json` → `masked_transaction` 포인터+인용 대조 및 C의 미확인 사유 확인. (3) CSV trailing 열(`objective_outcome`, `evidence_status`, `verification_level`, `revision`) 검증. (4) 멤버 바이트 1B 변조 → 무결성 실패; 인용문 변조 후 SHA-256 재계산 → 무결성 통과·추적성 실패 확인. | SHA-256만 검증하고 포인터/인용 재검증을 생략하면 (4)의 변조 ZIP 테스트가 실패. |
| **T7. 회귀 및 아키텍처 경계 검증** | 기존 테스트 스위트 | `.venv/bin/python -m pytest -q tests/test_architecture.py tests/test_traffic.py tests/test_reporter.py tests/test_reporter_workflow.py tests/test_revalidation.py tests/test_exports.py tests/test_server.py` + 신규 T1~T6 전부 통과. | 불법 모듈 간 import 또는 `os.environ` 추가 시 `test_architecture.py` 실패. |

### 미검증 범위 명시 (정직성 계약)
- 위 오프라인 테스트는 합성 픽스처와 로컬 loopback HTTP(`LocalRunServer`)만 검증한다.
- 실제 운영 환경의 과거 산출물 노출 여부, 실제 외부 대상 네트워크 트래픽, 라이브 LLM 출력 품질, 다중 프로세스 동시 접근·OS 비정상 종료 중 파일시스템 크래시 복구는 본 테스트로 증명되지 않는다.

---

## 8. 검토한 대안과 트레이드오프

| 결정 지점 | 채택안 | 검토한 대안 | 채택 이유 |
| --- | --- | --- | --- |
| **1. 호스트 경로 마스킹 범위** | `base_harness.redaction` 단일화 + `preserve_evidence_paths=True`로 host/서술/오류/거절 인용문만 경로 치환하고 검증된 HTTP 증거 URL·인용의 웹 경로는 보존 | (a) 모든 문자열에 전역 `_HOST_PATH_RE` 적용<br>(b) 현행처럼 모듈별 정규식 유지 | (a)는 LFI/파일 다운로드 취약점의 `/etc/passwd` 인용을 `[path]`로 파괴하고, (b)는 4중 드리프트로 누출 재발 위험이 크다. |
| **2. 검색 미확인 상태 표현** | `VulnerabilityEvidenceStatus.UNVERIFIED` 1종 추가 + 직교 필드 `search_status`·`truncation_reason`·`unresponsive_match_count` 조합 | `STORAGE_UNCONFIGURED`, `SEARCH_TRUNCATED`, `NO_RESPONSE`를 상태 enum에 모두 별도 추가 | `bound`와 `scan_limit_reached`가 동시에 발생(1건 발견 후 2,000건 상한 도달)하는 경우를 직교 필드로 손실 없이 표현하며, 상태 요약 집계 복잡도를 최소화한다. |
| **3. 트래픽 검색과 `text_query` 확장** | SQLite 스키마 v1(`user_version=1`) 유지, `count()` 필터 확장 + 경계 1건 peek으로 정확한 `total`/`scan_truncated` 제공 | SQLite FTS5 가상 테이블 도입 및 스키마 v2 마이그레이션 | 기존 `traffic.sqlite3`와의 무마이그레이션 호환성을 유지하면서 2,000/5,000 상한의 정직한 보고와 정확한 `total`을 즉시 달성한다. 대규모 FTS5는 연기 항목으로 분리한다. |
| **4. 증거 ZIP 추적성 구조** | 기존 5종 멤버 레이아웃을 유지하고 `manifest.json`, `vulnerabilities/*.json`, `evidence/*.json`에 가산 필드로 추적성·워크플로 사유 내장 (`base-harness-export-1` 호환) | 별도 `traceability.json` / `report.json` 멤버 추가 및 `base-harness-export-2` 버전 상향 | 기존 테스트(`test_exports.py:330`)와 외부 ZIP 소비자의 멤버 레이아웃 계약을 깨지 않고도 ZIP 단독 결론–인용–확인불가 사유 대조를 완결한다. |
| **5. 과거 리비전 보관·조회 방식** | 디스크 영속 `revisions/run-report-rev-NNNN.{json,md}` 로드 + 격리된 `exports/rev-NNNN/`에 비파괴 생성 | `RunManager` 메모리에 모든 리비전 `EngineRunResult` 사본 보관, 또는 별도 SQLite 리비전 DB 신설 | 프로세스 메모리 비대화와 새 저장소 엔진 도입을 피하고, 이미 검증된 리비전 파일 영속 구조를 단일 진실 원천(SSOT)으로 활용한다. |

---

## 9. 연기 항목 (Deferred Items)

1. **다일 목표 영속화 및 run 체크포인트/재개 정책**: `planner-objective-and-session-goals.md` 제안 2·3(동일 run 중단점 복원 vs 동일 목표의 후속 run 연결, 누적 예산 vs 재개 예산)은 단일 run 보고·증거 추적성 개선이 완료된 뒤 실제 장기 실행 요구 시 별도 설계한다.
2. **다중 프로세스 잠금 및 다중 파일 원자적 트랜잭션 복구**: 현재 `_get_path_lock`과 `RunManager` 락은 단일 프로세스 소유 전제이며, 파일별 `fsync+os.replace` 순서 쓰기(`rev-NNNN.*` → `run-report.*` → `report.history.json`)를 유지한다. 프로세스 간 파일 락(`flock`)이나 저널 기반 다중 파일 복구는 다중 워커 서버 운영 요구 시 착수한다.
3. **대용량 트래픽 저장소용 SQLite 스키마 v2 / FTS5 전문 인덱싱**: 수만~수십만 건 이상의 거래에서 `text_query` 전수 검색이 필요해질 때 스키마 마이그레이션과 함께 도입한다.
4. **워커 원시 진단 로그(`.events.jsonl`, `.transactions.jsonl`) 마스킹 정책 변경**: `docs/engineering/test-strategy.md`와 `docs/api/server.md`가 정의한 로컬 진단 로그 경계에 따라 API·내보내기 노출 차단에 집중하고, 워커 원시 로그 저장 정책은 별도 보안 결정으로 분리한다.
5. **증거 ZIP의 암호학적 서명(부인 방지)**: SHA-256은 우발적 손상 및 멤버 일치성 대조용이며, 키 관리·전자서명(Sigstore/GPG 등)은 외부 감사 제출 요구 시 도입한다.
6. **`LocalRunServer` 인증·인가 및 비루프백 서비스화**: 현행 단일 로컬 사용자 루프백 신뢰 범위를 유지한다.
7. **신규 수집기·능동 스캐너 자동화·재실행 기반 자동 검증**: 본 계획의 목적은 이미 저장된 증거의 보호·검색·조회·추적성 완결이므로 범위 밖으로 둔다.
