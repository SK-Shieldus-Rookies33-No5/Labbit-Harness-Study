# Local HTTP API, SSE Streaming & Run Exports

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

> 이 문서는 로컬 HTTP API를 호출하는 클라이언트, 운영자, 서버 구현자를 위한 안내입니다. 핵심은 어떤 요청이 허용되고, 무엇을 저장하며, 실패하면 어떤 상태 코드가 오는지입니다.

처음에는 [Trust Scope & Security Model](#trust-scope--security-model)에서 인증이 없다는 경고와 기본 한도를 확인하고, [HTTP API Reference](#http-api-reference)에서 경로별 요청과 응답을 봅니다.

## 이 문서에서 쓰는 말

- **제어면**: 실행을 시작·취소·일시정지하고 상태를 조회하는 로컬 HTTP API 묶음을 뜻합니다.
- **SSE**: 서버가 `text/event-stream` HTTP 응답 하나로 이벤트를 계속 보내는 방식입니다. 커서는 마지막으로 받은 `seq`입니다.
- **정지 완료(quiescent)**: 실행 중인 모든 워커가 안전 지점에서 멈추거나 끝나, 진행 중인 모델·도구 호출이 없는 상태입니다.
- **게시 head**: `run.sqlite3`에 마지막으로 게시된 리비전을 가리키는 위치 값입니다.
- **공개 투영(public projection)**: 로컬 경로와 비공개 필드를 빼고 공개용 필드만 남긴 응답·기록입니다.

현재 반복 실행의 공개 JSON/Markdown은 `run.sqlite3`에 게시됩니다. 최신 바이트는 `GET /runs/{id}/exports/{json|markdown}`, 특정 리비전의 바이트는 `GET /runs/{id}/report/revisions/{n}/published/{json|markdown}`으로 조회합니다. 기존 `revisions/{n}/exports/json`은 인용 추적용 JSON이며 게시된 문서 자체와 다릅니다. [DB 전달 및 복구](../engineering/portable-run-storage.md).

`base_harness.server`는 `RunManager` 위에 한도가 있는 루프백 전용 표준 라이브러리 HTTP 제어면과 Server-Sent Events(SSE) 스트림을 제공합니다. 함께 `base_harness.report.exporter.DefaultRunExporter`로 수식 안전한 CSV와 결정적인 증거 ZIP 내보내기를 제공합니다.

다운로드 경계는 사용자 지정 exporter에도 똑같이 적용됩니다. CSV는 기본 열과 맞는 실행 ID가 있어야 합니다. JSON과 ZIP은 지원하는 스키마여야 하고, Markdown은 해당 실행이 등록한 보고서로 보고서 헤더와 실행 ID가 맞아야 합니다. 알아보지 못한 형식은 일반 `500 invalid_export`를 반환하고 응답에서 산출물 바이트를 뺍니다. 경로와 심볼릭 링크 위반은 별도의 `403 unsafe_export_path` 응답을 유지합니다.

공개 구조화 출력은 음수가 아닌 정수 `token_budget` 값을 보존합니다. `auth_context_id`의 공개 감사 표기는 `ctx-` 뒤에 최대 여섯 자리 양의 십진수 인덱스가 붙습니다(앞에 0을 붙이지 않음). 다른 값은 마스킹합니다. 비공개 스캔 JSON 보고서는 오프라인 이동을 위해 로컬 `run.log_path`를 남기지만, 공개 투영은 이 필드를 제거합니다.

## Architecture & Module Boundaries

두 구성요소 모두 공유 계약(`base_harness.types`, `base_harness.protocols`, `base_harness.errors`, `base_harness.config`, `base_harness.redaction`)과 Python 표준 라이브러리를 다시 씁니다.

- `src/base_harness/server/` (`LocalRunServer`, `ServerConfig`, `ServerError`, `RunManagerProtocol`)는 `base_harness.engine.RunManager`를 감쌉니다(`tests/test_architecture.py`에서 명시적으로 허용된 `server -> engine` 경계). `base_harness.report`는 가져오지 않습니다.
- `src/base_harness/report/exporter.py` (`DefaultRunExporter`, `ExportOperationResult`, `CsvVulnerabilityRow`, `EvidenceZipManifest`)는 불변 `EngineRunResult`, `VulnerabilityRecord`, `EvidenceSnapshot` 데이터클래스와 공유 `base_harness.redaction` 마스킹만 써서 `base_harness.protocols.RunExporter`를 구현합니다. `base_harness.report.reporter`는 가져오지 않고 원시 디스크 로그도 읽지 않습니다.

## Trust Scope & Security Model

> [!WARNING]
> **로컬호스트 단일 사용자 신뢰 범위(인증 없음):** `LocalRunServer`는 **인증, 베어러 토큰, 다중 테넌트 권한 부여를 구현하지 않습니다**. 루프백 인터페이스에서 신뢰하는 로컬 사용자 한 명을 가정합니다.

- **기본 루프백 바인딩:** `ServerConfig.host`의 기본값은 `"127.0.0.1"`입니다. 비-루프백 바인딩 주소(`0.0.0.0`, `::`, LAN/공인 IP, 외부 호스트 이름)는 `allow_non_loopback=True`를 명시하지 않으면 `ValueError`로 거부합니다.
- **임의 경로 읽기 불가:** 요청 본문으로 `out_dir`, `path`, `file`, `log_dir`을 지정할 수 없습니다. `/artifacts`나 `/exports/*`에 경로 덮어쓰기 쿼리 매개변수를 넣으면 `400 Bad Request`로 거부하고, `..` 경로 조각은 `403 Forbidden`으로 거부합니다.
- **안전한 산출물·내보내기 제공:** `GET /runs/{run_id}/artifacts`는 `out_dir`, `events_path`, `log_path`, `transactions_path`를 빼고 파일 이름과 API 다운로드 경로만 반환합니다. 내보내기 제공은 산출물이 실행의 `out_dir` 안에 있는 심볼릭 링크가 아닌 일반 파일인지 확인합니다. 원시 `.events.jsonl` / `.transactions.jsonl` / `.log` 파일이면 제공하지 않습니다. ZIP 보관본은 심볼릭 링크 속성이 없는 안전한 상대 POSIX 구성원만 허용합니다.
- **비밀 마스킹:** 제공하는 스냅샷, 결과, 상태, 이벤트, 내보내기, 오류 메시지는 `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key` / `X-*-Token` 헤더, `Bearer`/`Basic` 토큰, URL userinfo, 민감한 쿼리 매개변수, 민감한 JSON 필드를 마스킹(`[masked]`)합니다. 오류와 JSON 내보내기에서는 호스트 파일시스템 경로도 뺍니다.

## Ownership, Shutdown & Resource Bounds

- **호출자가 `RunManager`를 기본 소유:** `ServerConfig.owns_manager`의 기본값은 `False`입니다. `server.close(wait_s=5.0)`나 `server.shutdown()`을 호출하면 서버는 새 연결을 받지 않습니다. 이어서 `stop_event`를 신호해 새 변경 요청을 `503`으로 막고 실행 중인 SSE 스트림을 깨웁니다. 추적 중인 모든 활성 소켓에 `sock.shutdown(SHUT_RDWR)` + `sock.close()`를 실행해 대기 중인 I/O를 중단합니다. 그리고 `wait_s` 안에서 활성 핸들러 스레드가 끝나기를 기다리며, 호출자의 `RunManager`는 계속 실행합니다.
- **진행 중인 동기 `RunManager` 콜백의 종료 한계:** 요청 핸들러 안에서 이미 실행 중인 동기 `RunManager` 호출(`update_report`, `revalidate_run`, `export_run`, `search_traffic`)은 Python 스레드에서 돌기 때문에 실행 중간에 강제로 중단할 수 없습니다. 핸들러 스레드는 그 호출이 돌아오거나 기반 소켓 I/O가 풀린 뒤 끝납니다.
- **선택적 매니저 소유:** 서버가 닫힐 때 `RunManager`도 종료하려면 `ServerConfig`에 `owns_manager=True`를 넘기거나 `LocalRunServer(..., owns_manager=True)`(또는 `server.close(shutdown_manager=True)`)를 씁니다.

`ServerConfig`의 기본 한도:

| 설정 | 기본값 | 뜻 |
|---|---|---|
| `host` | `"127.0.0.1"` | `allow_non_loopback=True`가 아니면 루프백에만 바인딩 |
| `port` | `0` | 빈 포트(`start()` 뒤 `server.port` / `server.url`) |
| `max_request_body_bytes` | `65_536` | 요청 본문이 크면 `413 Payload Too Large`로 거부 |
| `max_concurrent_connections` | `16` | 비차단 세마포어 상한. 꽉 차면 `503 Service Unavailable` |
| `max_concurrent_streams` | `8` | 비차단 SSE 스트림 상한. 꽉 차면 `429 Too Many Requests` |
| `max_stream_duration_s` | `30.0` | SSE 스트림 하나의 상한. 넘으면 `stream_timeout`으로 닫음 |
| `stream_poll_interval_s` | `0.05` | 실행 중인 실행을 스트리밍할 때 이벤트를 확인하는 간격 |
| `stream_heartbeat_interval_s` | `5.0` | `: keep-alive` SSE 주석 간격 |
| `request_timeout_s` | `10.0` | 소켓 I/O당 타임아웃 |
| `max_events_limit` | `500` | 페이지형 이벤트 조회가 받는 최대 `limit` |
| `default_events_limit` | `100` | 생략했을 때 기본 `limit` |
| `max_export_bytes` | `10_485_760` | HTTP로 제공하는 내보내기 페이로드 최대 크기 |

## HTTP API Reference

### `POST /runs`
`RunManager.start_run`으로 반복 실행을 시작합니다. `Content-Type: application/json`이 필요하고, 본문 크기는 제한되며, 중복 JSON 키는 허용하지 않습니다.

요청 본문(엄격 검증, 모르는 키는 `400`으로 거부):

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

`constraints` 키, 기본값, 시간 예산 규칙은 [execution-limits.md](../runtime/execution-limits.md)(§1, §3, §4)에 정의합니다. 모르는 키는 `400`으로 거부합니다.

또는 `objective`/`scope`/`constraints`/`metadata`를 `"spec": {...}` 아래에 중첩할 수 있습니다(최상위 spec 필드와 함께 쓸 수 없음). `background`의 기본값은 `true`입니다. `"background": false`는 `400`(`sync_run_not_supported`)으로 거부합니다. HTTP 요청 핸들러가 실행 완료를 무한정 기다리지 않게 하기 위해서입니다. 성공하면 정리된 `RunSnapshot`과 함께 `201 Created`를 반환합니다(`run_id` 중복은 `409`, 본문 초과는 `413`, JSON이 아닌 `Content-Type`은 `415`).

### `GET /runs`
실행 목록을 보여 줍니다(`?status=queued|running|pause_requested|paused|cancel_requested|completed|cancelled|failed` 선택). `200 OK` 반환:

```json
{"runs": ["<RunSnapshot>"], "total": 1}
```

### `GET /runs/{run_id}`
정리된 `RunSnapshot`과 함께 `200 OK`를 반환합니다. `"is_terminal": bool`, `objective_outcome`(터미널 전에는 `null`), `paused_seconds`(일시정지로 멈춰 있던 누적 시간)를 포함하고 `out_dir`은 뺍니다. `pause_requested`와 `paused`는 절대 터미널 상태가 아닙니다. 터미널 평가는 한도 때문에 멈춘 실행을 `achieved`로 표시할 수 있으며, 원래 `stop_reason`은 그대로 둡니다. 결과 엔드포인트는 달성한 목표에 대해 `completed: true`와 `exit_code: 0`을 보고합니다. 모르는 `run_id`는 `404`를 반환합니다.

### `POST /runs/{run_id}/cancel`
협조적 취소를 요청합니다. 빈 본문이나 `{"reason": "..."}`를 받습니다. 갱신된 `RunSnapshot`과 함께 `200 OK`를 반환합니다(이미 터미널 상태면 그 상태를 유지). 일시정지된 실행을 취소하면 즉시 깨어납니다.

### `POST /runs/{run_id}/pause` and `POST /runs/{run_id}/resume`
운영자(UI나 API 클라이언트를 통해)가 `RunManager`에 실행의 일시정지 게이트를 바꾸라고 요청합니다. 둘 다 빈 본문이나 `{}`를 받습니다(필드가 있으면 `400 unknown_field`, JSON이 아닌 본문은 `415`). 갱신된 `RunSnapshot`과 함께 `200 OK`를 반환합니다.

- `pause`는 대기열에 있거나 실행 중인(`queued` 또는 `running`) 실행에만 허용됩니다. 아직 최종 정리가 시작되지 않았고, 대기 중인 일시정지나 취소 요청도 없어야 합니다. 요청이 받아들여지면 상태는 `pause_requested`가 됩니다. 엔진은 진행 중인 모델 호출, 도구 호출, 게시를 끊지 않습니다. 각 스레드는 다음 안전 지점에 도착했을 때만 멈추고, 그때 그 `checkpoint`와 함께 `run_paused`를 기록합니다. 엔진 스레드는 `before_planner_round` 또는 `before_intent_dispatch`, 실행 중인 각 워커는 두 단계 사이에서 다음 모델 호출 직전(`before_worker_step`, `intent_id`와 `step` 포함)이 안전 지점입니다.
- 상태가 `paused`로 읽히는 것은 실행이 정지 완료(quiescent)일 때뿐입니다. 모든 활성 워커가 멈추거나 끝나야 합니다(실행 중인 워커가 없으면 엔진 스레드가 멈추는 즉시). 어떤 워커라도 아직 모델·도구 호출 안에 있으면 상태는 `pause_requested`로 남고, 정지 완료 시간만 `paused_seconds`에 들어갑니다. 권한 수정 호출에는 안전 지점이 없어 일시정지 중에도 계속 실행됩니다.
- `resume`은 `pause_requested` 또는 `paused` 실행에만 허용됩니다. 상태를 `running`으로 바꾸고 엔진을 즉시 깨웁니다. 멈춰 있던 각 스레드는 `run_resumed`(`paused_seconds`, `credited_seconds`, `cancelled`, `pause_limit_reached`)를 기록하고, 정지 완료 시간은 실행 마감에 한 번만 더해집니다. 스레드가 하나도 멈추기 전에 도착한 재개는 이벤트도 시간 보전도 남기지 않습니다. 일시정지 허용량과 마감 규칙은 [execution-limits.md §7](../runtime/execution-limits.md#7-취소와-버려진-작업)에 있습니다.
- 그 밖의 상태는 `409 Conflict`와 `invalid_run_state`, 모르는 실행은 `404 run_not_found`, 서버 종료 중에는 `503 server_shutting_down`입니다.

수명주기 제어(`cancel`, `pause`, `resume`)는 `Content-Type` 없이 빈 본문을 받을 수 있어서, 웹 페이지가 CORS "simple" 요청으로 보낼 수 있습니다. 그래서 브라우저의 교차 사이트 요청을 `403 cross_origin_forbidden`으로 거부합니다. 요청 `Host`와 `scheme://host:port` 권한이 다른 `Origin` 헤더(예: `Origin: null`)나 `Sec-Fetch-Site: cross-site|same-site`가 해당합니다. 이런 헤더가 없는 요청(curl, SDK, 로컬 UI 프록시)은 영향을 받지 않습니다.

### `GET /runs/{run_id}/result` (alias `GET /runs/{run_id}/results`)
마스킹되고 호스트 경로가 없는 `EngineRunResult` JSON과 함께 `200 OK`를 반환합니다. `completed`, `objective_outcome`(`achieved`/`incomplete`/`failed`/`cancelled`), `exit_code` (0/2/1/130), `synthesis_status`, `final_synthesis`, `incomplete_work`가 들어갑니다. 수명주기 `completed`는 실행이 끝났다는 뜻일 뿐이므로 성공 여부는 `objective_outcome`으로 봅니다. 아직 실행 중이면 `409 Conflict`와 `run_not_finished`, 모르는 실행이면 `404`입니다.

### `GET /runs/{run_id}/state`
마스킹된 `ExplorationState` JSON과 함께 `200 OK`를 반환합니다.

### `GET /runs/{run_id}/artifacts`
정리된 산출물 메타데이터와 함께 `200 OK`를 반환합니다. `reports` 파일 이름, `exports` 다운로드 설명, `available_export_formats`, 마스킹된 `vulnerabilities`, 마스킹된 `evidence_snapshots`, 원시 로그 경로가 없는 워커 `worker_run_id`/보고서 키가 들어갑니다.

### `GET /runs/{run_id}/events`
페이지형 커서 조회입니다.
- 쿼리 매개변수: `after_seq`(`int >= 0`, 기본 `0`), `limit`(`1..max_events_limit`, 기본 `default_events_limit`), `intent_id`(선택 필터).
- `?stream=true` 또는 `Accept: text/event-stream`을 설정하면 SSE 스트림 핸들러로 넘깁니다.
- `200 OK` 반환: `{"run_id": "...", "events": [...], "next_cursor": 10, "has_more": false}`.

### `GET /runs/{run_id}/events/stream`
Server-Sent Events(`text/event-stream`) 엔드포인트입니다.
- **커서로 이어 받기:** 클라이언트는 마지막으로 받은 이벤트 번호를 `after_seq=<int>`, `cursor=<int>`, 또는 HTTP 헤더 `Last-Event-ID: <int>`로 보냅니다. 서버는 `seq > cursor`인 이벤트만 보냅니다.
- **이벤트 프레임:** `id: <seq>`, `event: <EngineEvent.event>`, `data: <JSON EngineEvent>`.
- **터미널 완료:** 터미널 정산까지 모든 이벤트를 비운 뒤 `event: stream_end`(`{"run_id", "status", "stop_reason", "objective_outcome", "last_seq", "reason": "terminal"}`)를 보내고 스트림을 닫습니다.
- **제한 시간:** `max_stream_duration_s`는 매 반복마다 적용합니다. `has_more=true`인 이벤트가 계속 이어질 때, 터미널 잔여 이벤트를 비울 때, 소켓 쓰기 타임아웃일 때 모두 그렇습니다. 시간이 다 되면 `event: stream_timeout`(`{"run_id", "next_cursor", "reason": "max_stream_duration_reached"}`)을 보내고 깔끔하게 닫습니다.
- **연결 끊김 정리:** 클라이언트 소켓 닫힘이나 끊긴 파이프를 감지하고 `finally`에서 연결·스트림 세마포어를 즉시 놓습니다.

### `GET /runs/{run_id}/traffic`
`RunManager.search_traffic(run_id, **filters)`로 `run_id`에만 한정된 마스킹 영속 트래픽을 검색합니다.
- 허용 목록 쿼리 매개변수: `intent_id`, `worker_run_id`, `transaction_id`, `target`, `status_code` (`100..599`), `text_query`, `limit` (`1..max_events_limit`), `offset` (`>= 0`), `as_of_seq` (`>= 0`), `vulnerability_id`. 모르는 쿼리 매개변수(`run_id`나 `path` 포함)는 `400 Bad Request`를 반환합니다.
- `vulnerability_id`는 그 취약점 기록에서 intent/worker/target 범위를 가져옵니다. `intent_id`, `worker_run_id`, `target`과 함께 쓸 수 없고(`400 invalid_query_param`), 모르는 ID는 `404 vulnerability_not_found`를 반환합니다.
- `text_query`는 `limit`/`offset` 페이지 나누기 전에 적용합니다.
- 기본 리더는 `entries`, `total`과 `returned_count`(둘 다 페이지 길이), `matched_total`, `has_more`, `search`를 반환합니다. 뒷 페이지에는 `search.as_of_seq`를 다시 써서 나중에 들어온 항목을 뺍니다. SQL 필터는 개수 쿼리와 같은 범위를 씁니다. 텍스트 일치는 페이지 나누기 전에 범위 안 기록을 최대 5,000개까지 봅니다. 부분 검색에서는 `matched_total`이 null이고, 나중에 일치한 항목이 관측되지 않았으면 `has_more`도 null입니다.
- `search`는 `storage`, `coverage`, `scanned`, `scan_limit`, 고정한 시퀀스를 보고합니다. 직접 SQL 페이지에서는 `scanned`가 페이지에 만들어 낸 기록 수입니다. DB가 없으면 총계 모름과 다음 페이지 없음으로 `not_configured`를 반환합니다. 정상적인 빈 DB는 `available`과 정확한 0건을 반환합니다. 크기가 0인 파일은 유효한 스키마가 없습니다. `503 traffic_store_busy` 응답에는 `error.reason`과 `error.next_action`이 들어갑니다. 비어 있지 않은 롤백 저널이 있으면 `rollback_journal_present`와 `consult_store_owner`를 냅니다. 리더는 복구가 필요한지 판단할 수 없으므로 저널을 건드리지 않습니다. 스냅샷이 불안정하거나 사본 예산 시간이 지나면 `snapshot_unavailable`과 `retry_after_writes_settle`을 냅니다. 읽을 수 없는 DB는 `500 traffic_store_unreadable`을 반환합니다. 모르는 실행, 설정되지 않은 검색, 다른 실행의 행은 각각 404, 501, 500 응답을 유지합니다. 레거시 사용자 지정 검색 콜백은 이전 응답 모양을 유지합니다.

### 조회 전용 보관 서버의 활동·상태 계약

`python -m base_harness.read_runs`와 Next 조회 게이트는 실행별 `/events`, `/events/stream`, `/state`, `/traffic`의 GET을 허용합니다. 실행 ID를 찾을 수 없으면 `404 run_not_found`입니다. 독립 보관 파일에 WAL·SHM·저널이 있으면 네 경로 모두에서 `503 traffic_store_busy`를 반환하며 곁파일 링크도 열지 않습니다. `--out-dir` 아래 게시 전 닫힌 DB의 이벤트 페이지와 트래픽은 읽을 수 있습니다. 상세·상태·SSE는 같은 트랜잭션에서 게시 head가 비어 있으면 `409 run_not_finished`, 게시 행·판정·식별자 등이 손상됐으면 500 조회 오류입니다. 입력과 HTTP 경계의 규칙은 [4단계 인수 조건](../engineering/artex-ui-stage4.md#설계와-인수-조건)에 정리했습니다.

- `/events`는 `after_seq`, `limit`만 받습니다. `Accept: text/event-stream`을 보내거나 이벤트 경로에 `Last-Event-ID`를 보내면 `400 invalid_query_param`입니다. 페이지의 `events[]`와 SSE 기록 프레임의 JSON은 `seq`, `ts`, `run_id`, `event`, `round_index`, `intent_id`, `worker_run_id`만 담습니다. 읽기 전용 상태·활동 응답은 자유 텍스트 내용을 제공하지 않습니다.
- `/events/stream`은 `after_seq`만 사용합니다. 보관 사본의 마지막 이벤트 번호를 넘으면 `400 invalid_query_param`입니다. 이벤트는 같은 `id`와 `seq`를 씁니다. `stream_end`의 JSON은 `run_id`, `status`, `last_seq`, `reason`이고, `stream_timeout`의 JSON은 `run_id`, `next_cursor`, `reason`입니다. `status`는 당시의 수명주기입니다. 이벤트를 다 내보낸 뒤 끝나며, 독립 조회 프로세스는 CLI 생산자의 메모리 상태를 구독하지 않습니다. 헤더를 보낸 뒤 사본 조회가 실패하면 종료 프레임 없이 연결을 닫습니다. 읽기 전용 스트림의 연결 한도는 `429 too_many_streams`로 알립니다.
- `/state`는 `run_id`, `nodes[{node_id,kind}]`, `edges[{source_id,target_id,relation}]`, `summaries[{intent_id,worker_run_id,round_index,stop_reason}]`만 담습니다. 목표와 인텐트 사이에 보존된 `scheduled` 간선을 제공합니다. 상태가 남지 않은 옛 기록의 배열은 비어 있을 수 있습니다.
- `/traffic`은 `limit`, `offset`, `as_of_seq`, `text_query`만 받습니다. 숫자형 인자는 정규 십진수이고, `limit`은 1–500, 그 밖의 숫자형 인자는 0–9,007,199,254,740,991입니다. `text_query`는 UTF-8 폼 디코딩 뒤 유니코드 코드 포인트 1–200개입니다. 유니코드 공백만 있는 값, C0·DEL·C1, 잘못된 UTF-8을 거부합니다. `search.as_of_seq`를 후속 페이지에 씁니다.

### UI job server: read-only CLI runs (`--cli-runs-dir`)

이 절은 Web UI 뒤의 서버인 `run-jobs-server`(`base_harness.ui_jobs`)를 설명합니다. `LocalRunServer`가 아닙니다. 수명주기 경로는 위의 일시정지 의미를 그대로 씁니다.

운영자는 `run-jobs-server --cli-runs-dir <dir>`로 이 기능을 켭니다. CLI만 그 폴더에 쓰고, 서버는 `<dir>/<run_id>/run.sqlite3`와 `<dir>/experiments/<exp>/<run_id>/run.sqlite3`를 찾아 읽기만 합니다. 그래서 UI 사용자가 CLI 결과를 열 수 있습니다.

- **보이기 범위:** `local` 주체만 CLI 실행을 나열하고 엽니다. 다른 주체는 `404 run_not_found`를 받습니다. 같은 ID로 UI에 등록된 실행이 항상 우선하며, 중복된 CLI ID는 첫 일치를 씁니다(이름순 최상위, 다음으로 이름순 experiments).
- **탐색 위생:** 심볼릭 링크인 루트·실행 폴더·보관본, 일반 파일이 아닌 보관본, 잘못된 실행 ID, UI `--out-dir`의 직계 자식은 건너뜁니다. 한 번 스캔할 때 최대 2,048개 디렉터리 항목을 처리하고 최대 1,000개 실행을 반환합니다.
- **스냅샷 모양:** `GET /runs`와 `GET /runs/{run_id}`는 CLI 스냅샷에 `"source": "cli"`를 더합니다. UI 스냅샷에는 `source` 필드가 없습니다. `job_id`는 보관본에서 읽지 않고 만들어 냅니다. 최상위 실행은 `cli`입니다. 실험 실행은 정규화 뒤 `cli-<exp>`입니다. `A-Z a-z 0-9 . _ -` 밖의 문자는 연속된 것을 하나의 `-`로 바꾸고, 결과를 64자로 자른 뒤 끝의 `.`, `-`, `_`를 떼어 냅니다. 남은 값에 `..`이 있거나 유효한 ID가 아니면 `cli`로 돌아갑니다. 그래서 서로 다른 실험 폴더가 같은 `job_id`를 가질 수 있고, 이 값은 작업 정의의 키가 아닙니다.
- **`409 cli_run_read_only`:** CLI 실행은 이 프로세스 안의 관리자가 소유하지 않습니다. 그래서 `POST /runs/{run_id}/cancel|pause|resume`, `POST /runs/{run_id}/documents/{dNN}/analyze`, XSS 경로(`GET /runs/{run_id}/xss/probes`, `/xss/fires`, `/xss/fires/{fire_id}` 및 그 `artifact/{dom|cookies|screenshot}`)는 CLI 아카이브, XSS fire 저장소, 실행 관리자를 열기 전에 거절됩니다. 다만 권한 확인이 먼저입니다. 서버는 UI 작업 등록부의 평소 읽기·쓰기 SQLite 연결로 실행 ID를 찾은 뒤 CLI 폴더를 다시 스캔합니다(디렉터리 메타데이터만). CLI 실행에 대한 이 조회는 `SELECT`이며 행을 쓰지 않습니다. 다른 주체가 같은 ID를 UI에 이미 등록해 두었다면 이 코드가 아니라 그 UI 실행의 `403 forbidden`과 `read_denied` 감사 행이 남습니다. 이 코드는 `409 invalid_run_state`와 달라서, 클라이언트가 "이미 끝남"이 아니라 "읽기 전용"이라고 설명할 수 있습니다.
- **`422 run_unreadable`:** CLI 아카이브는 외부 입력이므로 손상됐거나 빈 `run.sqlite3`는 `500`이 아니라 `422`입니다. 대상은 `GET /runs/{run_id}`, `/events`, `/permissions`, `/report/revisions`, `/report/revisions/{n}/published/{json|markdown}`입니다(`/state`는 `422 state_unreadable`). `GET /runs`는 그 실행을 `"status": "read_error"`, `"read_error": true` 행으로 계속 보여 줍니다. 그런 실행에 대한 수명주기 제어는 여전히 `409 cli_run_read_only`입니다.
- **권한 검토 곁파일:** `GET /runs/{run_id}/permissions`는 마지막 심볼릭 링크를 따라가지 않고 `.permission-review.jsonl`을 최대 2 MiB까지 읽습니다. 어느 실행이든 곁파일이 심볼릭 링크, FIFO, 디렉터리이거나 크기가 넘치거나 실행 폴더 밖을 가리키면 `422 run_unreadable`입니다. 곁파일이 없으면 빈 목록입니다. CLI 곁파일은 닫힌 입력이므로 잘못된 UTF-8이나 JSON 객체가 아닌 줄도 `422`입니다. UI 실행의 곁파일은 실행 중인 엔진이 계속 덧붙이므로 그런 줄은 대신 건너뜁니다.

### UI job server: run options, start flags and profile catalog (Iter81)

`run-jobs-server`는 실험 파일과 프로필 JSON(정본)을 읽어 Web UI용으로 투영합니다. UI는 이 값을 읽기 전용으로 보여 주며, 관련 없는 시트 저장은 저장된 선언을 바이트 하나까지 그대로 유지합니다.

- **`GET /jobs`와 `GET /jobs/{id}` 요약**은 `run_options`(`ledger_projection`, `ledger_fold_threshold_bytes`, `core_compat`, `planner_prompt_mode`, `run_notes`, 선언값으로서 `pi_compaction`, 개수로서 `requirements`; 항상 실제 유효값), `coverage_unlock`(`passive_http_verify`, `auth_token_tamper_verify`, 그리고 계정·경로·거부 규칙이 없는 모드·랩 확인·개수 모양의 `write_policy`), `start_refusals`, `start_notices`를 더합니다. `verification_options`는 이전 키를 유지하므로 오래된 클라이언트도 계속 정확히 비교할 수 있습니다.
- **`start_refusals`**는 설정만으로 시작 응답이 낼 정확한 `error.code`를 나열합니다: `contract_checks_unsupported`, `checklist_pdf_unsupported`, `write_policy_unsupported`. 이런 작업은 `run-plan`에서 시작하며 UI는 시작 버튼을 끕니다. **`start_notices`**는 선택에 샌드박스 우선 프로필(`sandbox_only`, `sandbox_recon`)이 들어갈 때 `sandbox_proxy_unavailable`을 담습니다. 이 서버는 기록 프록시를 시작하지 않으므로 `code_sandbox(allow_network=true)`는 `proxy_required`를 답하고, `run-plan --auto-approve-in-scope`의 범위 안 샌드박스 `POST` 허용(Iter80c)은 적용되지 않습니다.
- **`GET /jobs`**는 `server_options`도 반환합니다: `permission_approval`(각 실행의 실제 기록에 적히는 `auto_in_scope`, `interactive`, `none` 중 하나), `judge_on_cancel`, `recording_proxy`(항상 `false`). `run-jobs-server --judge-on-cancel`은 `run-plan --judge-on-cancel`과 같은 뜻입니다. 증거가 있는 취소 실행을 선택한 judge 제공자로 판단합니다. `start-server.sh`는 `HARNESS_JUDGE_ON_CANCEL=1`일 때 이를 넘깁니다.
- **`GET /worker-profiles`**는 각 프로필에 `comparison_arm`(`STANDALONE_PROFILE_IDS`: `worker_profiles`를 생략한 실행에서 빠지며, 단독으로 유효)과 `requires_recording_proxy`(`SANDBOX_PROXY_PROFILE_IDS`)를 표시합니다. 두 집합은 런타임이 이름으로 정하므로 해당 프로필은 UI에서 지울 수 없습니다.

### `POST /runs/{run_id}/report`
`RunManager.update_report(run_id, **options)`로 실행 후 보고서 리비전과 증거 연결을 시작합니다.
- 빈 본문이나 허용 목록 옵션이 있는 JSON 객체를 받습니다: `auto_discover`(`bool`), `note`(`str <= 1000`), `strict`(`bool`), `include_persisted_revalidation`(`bool`), `vulnerability_ids`(1..200개의 고유하고 비어 있지 않은 문자열; 모르는 ID는 `400`), `max_auto_candidates`(`int` 1..50, bool 아님), `bindings`(`{vulnerability_id: [{"transaction_id": "...", "field"?: "/pointer", "quote"?: "...", "quote_start"?: 4, "note"?: "..."}]}`; 취약점 최대 50개, 항목 각각 최대 20개, 문자열 `<= 2000`자, `transaction_id`는 필수이고 비어 있지 않아야 함, `field`는 비어 있거나 `/`로 시작, 모르는 항목 키는 `400`). 서버는 `bindings`를 리포터에 `bindings_by_vulnerability`로 넘깁니다. 그 키를 직접 보내면 `400`입니다. 거부된 연결(다른 실행의 트랜잭션, 인용 불일치, `REFERENCE_PROVENANCE_INVALID`, ...)은 `binding_outcomes`에 사유 코드와 함께 나타나며 스냅샷을 더하지 않습니다.
- 정리된 `EngineRunResult`와 `"report_revision_available"`을 함께 `200 OK`로 반환합니다. `"report_revision"`(`{revision, created_at, added_snapshot_ids, vulnerability_outcomes, binding_outcomes, issues}`, 파일시스템 경로 없음)에는 `note`도 있고, 그 호출이 만든 바로 그 리비전입니다(`RunManager.update_report_operation` / `revalidate_run_operation`이 결과와 리비전을 원자적으로 함께 반환). 그래서 동시 호출이 서로의 리비전을 받지 않습니다. `report_revision_available`은 매니저에 operation 메서드가 없거나 operation이 리비전을 만들지 않았을 때만 `false`입니다. 실행이 정산되지 않았으면 `409`, 모르는 실행이면 `404`, 설정되지 않았으면 `501`입니다. 취약점별 결과 상태는 `bound`, `already_bound`, `no_evidence`, `rejected`, `skipped`입니다([reporter.md](reporter.md) 참고).

- 기존 게시 보관본이 0바이트이거나 손상됐거나 읽을 수 없으면, 정상 요청은 `500 run_store_unreadable`을 반환하며 새 리비전을 만들지 않고 데이터베이스와 곁파일도 바꾸지 않습니다. 오류에는 경로나 SQLite 상세가 없습니다. 비어 있지 않은 롤백 저널을 포함한 경합은 `503 traffic_store_busy`를 반환합니다.

#### Original evidence receipts

보고서 POST는 서로 다른 불투명 ID `original_evidence_ids`를 최대 64개까지 받습니다. 서비스는 각 Ed25519 영수증을 요청한 실행 ID와 고정된 공개키로 검증합니다. 잘못됐거나 다른 실행의 것이거나 공개키가 설정되지 않은 참조는 리비전을 게시하지 않고 400을 반환합니다. ID를 보내지 않았다면 `original_unavailable_reason`은 `already_masked`, `not_collected`, `stored_copy`, `empty_submission`, `storage_failed`, `submission_too_large` 중 하나일 수 있습니다.

새 JSON 리비전의 `original_evidence`에는 `status`와 `ids`가 들어갑니다. `receipt_verified`는 검증된 보존 영수증을 뜻합니다. `not_submitted`는 이 리비전이 영수증을 받지 않았다는 뜻입니다. 선언된 부재는 `unavailable`과 `reason`으로 나타냅니다. 이력 조회는 빠진 메타데이터를 `legacy_unknown`으로 보여 줍니다. 영수증이 있는 저장 리비전을 읽으려면 재시작 뒤 신뢰하는 공개키가 필요합니다. 확인할 수 없는 참조는 리비전이나 추적을 제공하기 전에 422를 반환합니다. 원본 제출과 복구는 별도의 로컬 검토자 CLI를 씁니다. 보고서 API는 원본 바이트, 보관소 경로, 검토자 비밀을 받지 않습니다. [사용법과 검증](../evidence-management/verification/original-preservation-results.md) · [유스케이스](../evidence-management/diagrams/original-preservation-usecases.svg)

### `GET /runs/{run_id}/report/revisions`
`200 OK`와 `{"run_id": "...", "revisions": [...]}`를 반환합니다. 파일시스템 경로가 없는 정리된 저장 리비전 메타데이터(리비전, 메모, 개수, 추가한 스냅샷 ID, 연결·취약점 결과, 재검증 상태)이며, 기존 보고서를 보관했으면 기준 리비전 `0`도 들어갑니다. 모르는 실행이면 `404`, 보고서 이력이 설정되지 않았으면 `501`입니다.

목록은 등록 manifest를 읽고 등록 항목을 리비전 숫자 순으로 반환합니다. 각 행에는 `registered: true`, `readable: null`, `unreadable_reason: null`이 있습니다. 이 두 nullable 필드는 아직 확인하지 않은 보관본을 뜻합니다. 클라이언트는 리비전 GET으로 등록된 보관본을 확인할 수 있습니다. 없는 보관본, 바꿔치기된 보관본, 손상된 보관본도 등록이 바뀔 때까지 목록에 남습니다. 기본 매니저는 `run_loaded`도 반환합니다. 재시작 뒤에는 실행 상태 엔드포인트가 404를 내도 저장된 보고서는 쓸 수 있습니다.

독립 `read_runs` 서버는 시작할 때 디렉터리 읽기 지원을 확인합니다. 디렉터리 기본 연산을 쓸 수 없는 환경에서는 목록에 `"latest_only": true`가 들어갑니다. 서버는 게시자가 `run.sqlite3`에 기록한 게시 head를 읽고, `run_id`, `revision`, `registered: true`, `readable: null`, `unreadable_reason: null`이 든 한 행을 반환합니다. 일관된 미게시 보관본은 빈 목록을 반환합니다. 뷰어는 목록의 리비전을 바로 열고 리비전 선택기를 숨깁니다.

이 모드에서 리더는 SQLite 등록을 쓰기 전에 보관본 식별자, 지원하는 규칙 집합, head를 검증합니다. 실행 ID가 다르면 `409 revision_identity_mismatch`, 지원하지 않는 버전이면 `422 revision_schema_unsupported`, head가 서로 맞지 않으면 `422 revision_unreadable`입니다. 안전하지 않은 경로는 `403 unsafe_revision_path`입니다. 읽을 수 없는 SQLite 데이터베이스는 `500 internal_error`, 일시적 경합이나 곁파일이 있는 단독 보관본은 `503 traffic_store_busy`입니다. 모르는 실행은 `404 run_not_found`, 파일만 있고 이력이 인식된 경우는 `501 revision_unavailable`, SQLite 보관본 조회가 없는 사용자 지정 매니저는 `501 not_implemented`입니다.

독립 서버는 명시적으로 요청한 등록 SQLite 게시본을 `published/json`과 `published/markdown`으로 계속 제공합니다. 같은 스냅샷에서 선택한 보고서와 결정을 확인합니다. v2 게시본은 두 형식 모두 선택한 JSON으로 설정된 Ed25519 공개키를 써서 원본 참조를 검증하거나 선언된 부재 사유를 검증합니다. Markdown 형식은 선택한 JSON이 정합니다. 상세 보고서는 메타데이터 표에 실행과 리비전을 정확히 한 번 밝혀야 합니다. 정정은 원래 형식을 유지하고 게시자의 정정 블록으로 끝납니다. 리더는 선택한 게시본과 리비전, 부모·정정 결정 ID, 결과, 종료 코드, 사유를 대조합니다. 게시자의 공개 투영을 적용하기 전에 저장된 결정을 검증해 JSON 정산, 정정 메타데이터, Markdown 하단을 비교합니다. 일반 보고서도 본문에 비슷한 제목을 담을 수 있습니다. 승인 첨부물은 게시·결정 검사를 유지합니다. 구조화 리비전 URL은 이 모드에서 `501 revision_unavailable`을 반환합니다. 독립 서버의 경로 허용 목록은 항목·추적 내보내기 URL에 `404`를 반환합니다.

### Stored revision and item GETs

- `GET /runs/{run_id}/report/revisions/{revision}`은 정리된 보관 보고서, 기록된 결론, 항목별 증거 상태를 반환합니다.
- `GET /runs/{run_id}/report/revisions/{revision}/items/{vulnerability_id}`는 기록된 finding과 검색 범위, 연결된 인용 구간, 발췌, 거부 사유를 반환합니다. 각 발췌에는 기록된 인용 양옆으로 유니코드 코드 포인트를 최대 120개까지 넣습니다.
- 두 리소스 모두 0부터 9999까지의 십진수 리비전과 빈 쿼리 매개변수 집합을 받습니다. 매니저는 디렉터리 파일 디스크립터로 실행의 manifest와 등록 JSON을 읽습니다. 보관본이 온전하면 DB를 지우거나 프로세스를 재시작해도 이 리소스를 읽을 수 있습니다.
- 등록이나 항목이 없으면 404입니다. 등록됐지만 파일이 없으면 410, 안전하지 않은 경로는 403, 식별자 불일치는 409, 잘못된 내용이나 지원하지 않는 스키마는 422입니다. 다른 실행의 증거가 섞여 있으면 500입니다. 오류 본문에는 공개 코드가 들어갑니다. 빠진 이력 데이터는 `legacy_unknown`으로 보고합니다.

연결은 저장된 마스킹 문자열에서 음수가 아닌 유니코드 코드 포인트 오프셋인 `quote_start`를 지정할 수 있습니다. 오프셋이 맞지 않으면 `QUOTE_POSITION_MISMATCH`로 연결이 거부됩니다. 오프셋이 없으면 고유한 리터럴 일치에만 구간을 붙일 수 있습니다. 명시적 선택이 증명되지 않은 반복 일치는 `quote_check: "ambiguous"`, `quote_span: null`, 빈 발췌가 됩니다. 명시적 선택을 기록하지 않고 첫 번째 일치를 고른 옛 구간에도 똑같이 적용합니다. 구간 필드가 없는 오래된 연결은 `legacy_unknown`을 유지합니다. 발췌에는 마스킹된 응답 본문에 있는 HTTP 증거 경로가 들어갈 수 있습니다. [후속 검증](../evidence-management/verification/evidence-stage2b-followup-results.md)

인수 기록에는 오류 행렬과 인용 규칙이 있습니다. [리비전 조회 결과](../evidence-management/verification/evidence-stage2b-revision-read-results.md)

### `GET /runs/{run_id}/report/revisions/{revision}/exports/{format}`

쿼리 매개변수 없이 `json` 또는 `evidence_zip`을 선택합니다. 기본 매니저는 등록된 리비전을 한 번 읽고 `exports/rev-NNNN/<run_id>.rev-NNNN.{json,evidence.zip}`을 원자적으로 게시합니다. 응답은 게시한 바이트와 같은 첨부 파일 이름을 싣습니다. 보관된 실행은 재시작하고 트래픽 DB를 지운 뒤에도 내보낼 수 있습니다.

v2 보관본의 JSON 스키마는 `base-harness-revision-trace-1`입니다. 각 항목에는 저장된 finding, 검색 범위, 수용한 인용, 거부 사유가 들어갑니다. 런타임 전용 필드 `run_loaded`는 영속 내보내기에서 null이므로 재시작해도 첨부 바이트가 그대로입니다. ZIP은 `trace.json`의 각 인용에 `evidence_member`를 더합니다. `base-harness-revision-export-1` manifest는 구성원 이름, 비압축 크기, SHA-256 해시를 기록합니다. 검증된 인용을 오프라인에서 확인하려면 이름이 가리키는 증거 구성원을 열고, 마스킹된 트랜잭션 안에서 JSON pointer를 풀어 지정된 유니코드 코드 포인트 구간을 인용과 비교합니다.

승인 보관본은 선택한 리비전을 `base-harness-revision-trace-2`로 내보내며, 결정, 작업 항목, 작업 기록, 참조 기록, 검토한 증거 공급 상태가 들어갑니다. 증거 ZIP에는 `trace.json`과 같은 JSON, 이어서 `evidence/0000.json`부터 시작하는 정규 공개 작업 증거 사본이 항목 ID와 증거 키 순으로 들어갑니다. 마운트한 보관본은 첨부 파일을 메모리에서 만듭니다.

승인 추적에서 선택한 JSON은 저장 보고서 한도(32 MiB)와 `max_export_bytes` 중 작은 값으로 확인합니다. 짝을 이루는 Markdown과 필요한 조상들도 저장 보고서 한도로 검증합니다. 첨부 파일과 비압축 ZIP 구성원의 합계 둘 다 `max_export_bytes` 안에 들어야 합니다.

v2에서 추적 `items[]` 항목에는 `vulnerability_id`, `verdict`, `snapshot_ids`, `evidence_state`, `finding`, `search`, `snapshots`, `rejected`가 들어갑니다. 읽기 모델이 기록한 경우 `unverified_reason`도 붙습니다. `verdict`와 `snapshot_ids`는 리비전 요약에서 가져옵니다. 항목별 GET은 봉투 필드 `run_id`, `revision`, `run_loaded`도 반환합니다. 내보내기에서는 이 필드가 최상위에만 나타납니다.

지원하지 않는 형식은 400, 로드된, 아직 끝나지 않은 실행은 409, 설정되지 않은 매니저는 501을 반환합니다. v2에서 `max_export_bytes`는 열어 본 입력 파일 각각(등록 이력과 리비전), 첨부 파일, manifest를 포함한 모든 비압축 ZIP 항목의 합계에 따로 적용합니다. 너무 큰 입력은 파싱 전에 413을 반환합니다. 한정된 읽기는 한도를 넘는 커짐을 감지하면 413을, 한도 안에서 크기 변화가 보이면 422를 반환합니다. 이력 확인이 리비전 조회 오류보다 먼저 일어날 수 있습니다. 입력과 출력 예산은 같은 설정에 대해 따로 비교합니다. 허용된 파일이 바이트 크기보다 훨씬 큰 Python 힙을 쓸 수 있으며, 처리는 하드 마감 시간이나 RSS 상한이 없습니다.

로컬 POSIX 파일시스템에서 게시자는 연 리비전 내보내기 디렉터리에 배타적 잠금을 겁니다. 나중 게시자는 그 잠금을 얻은 뒤 종료된 프로세스가 남긴 예약 staging 파일을 회수할 수 있습니다. 레거시 UUID 임시 파일은 쓰기를 멈춘 뒤 유지보수로 남겨 둡니다. 서버는 새로 연결한 디렉터리, staging 파일 내용, 원자 교체 뒤의 디렉터리를 동기화합니다. 게시 I/O 오류는 일반 500을 반환합니다. 교체 뒤 디렉터리 동기화가 실패하면 새 파일이 완전한 모습으로 보이지만 내구성은 확실하지 않을 수 있습니다. 안전하지 않은 출력 경로는 403을 반환합니다. [후속 검증](../evidence-management/verification/evidence-stage3-export-limits-results.md)

### `POST /runs/{run_id}/revalidate`
`RunManager.revalidate_run(run_id, **options)`로 실행 후 독립 안전 HTTP 재검증을 시작합니다.
- 빈 본문이나 허용 목록 옵션만 있는 JSON 객체를 받습니다: `note`(`str <= 1000`), `strict`(`bool`), `required_headers`(헤더 이름 최대 32개 목록). `auto_discover`와 `timeout_s`는 더 이상 받지 않으며 `400`을 반환합니다.
- 정리된 `EngineRunResult`와 `report_revision_available`, 그리고 일치함을 증명할 수 있으면 `report_revision`을 함께 `200 OK`로 반환합니다(실행이 정산되지 않았으면 `409`, 모르는 실행이면 `404`, 설정되지 않았으면 `501`).

### Export Endpoints
- `GET /runs/{run_id}/exports/{format}` (`csv`, `evidence_zip`, `json`, `markdown`)
- `GET /runs/{run_id}/export?format={format}`
- `POST /runs/{run_id}/exports` with body `{"format": "..."}`

실행이 끝나지 않았으면 `409`, 형식을 지원하는 `RunExporter`가 없으면 `501`, 안전하지 않거나 심볼릭 링크이거나 원시 로그인 경로는 `403`, 그 밖에는 안전하게 마스킹된 내용과 `Content-Disposition: attachment`로 `200 OK`를 반환합니다.

## `DefaultRunExporter` (`src/base_harness/report/exporter.py`)

`DefaultRunExporter`는 `ExportFormat.CSV`, `ExportFormat.EVIDENCE_ZIP`, `ExportFormat.JSON`, `ExportFormat.MARKDOWN`에 대해 `RunExporter`를 구현합니다.

```python
from base_harness.report.exporter import DefaultRunExporter
from base_harness.server import LocalRunServer, ServerConfig

exporter = DefaultRunExporter()
# manager = harness.create_manager(exporter=exporter)
with LocalRunServer(manager, ServerConfig(host="127.0.0.1", port=0), exporter=exporter) as srv:
    print(srv.url)
```

주요 보장:
- **구조화 데이터클래스:** `export()`는 `ExportArtifact`를, `export_detailed()`는 `ExportOperationResult`(SHA-256, 바이트 크기, 개수, ZIP 구성원 포함)를 반환합니다.
- **내보내기의 목표 결과:** JSON과 Markdown 내보내기에는 `objective_outcome`, `exit_code`, `synthesis_status`, `final_synthesis`(마스킹됨), `incomplete_work`가 들어갑니다. 기본 CSV에는 `objective_outcome` 열이 없습니다. 수명주기 `completed`만으로는 목표를 달성했다는 뜻이 아닙니다.
- **수식 안전한 CSV:** `sanitize_csv_cell`은 맨 앞의 `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`을 중화합니다. 맨 앞에 공백이 있고 그 뒤에 `=`, `+`, `-`, `@`가 오는 경우도 맨 앞에 `'`를 붙여 중화합니다.
- **결정적인 안전 증거 ZIP:** 고정 `ZipInfo` 시각(`2026-01-01 00:00:00`), POSIX `0o644` 모드, 정리된 구성원 파일 이름(`vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/<idx>_<safe_id>.json`, `evidence/<idx>_<safe_id>.json`, 구성원별 SHA-256 다이제스트가 든 `manifest.json`)을 씁니다.
- **마스킹된 불변 증거만:** `EngineRunResult`, `VulnerabilityRecord`, `EvidenceSnapshot`만 읽고 모든 기록에서 `run_id` 격리를 확인합니다. 원시 이벤트나 트랜잭션 `.jsonl` 파일은 절대 건드리지 않습니다.
- **원자적 쓰기:** 검증한 비-심볼릭 링크 출력 디렉터리 안 임시 파일에 쓰고, flush + `os.fsync` 뒤 `os.replace`로 원자적으로 바꿉니다.
- **리비전 연동 지점:** `resolve_export_result`는 `result_resolver` 후크, 명시적 `revised_result=`, 또는 `.revised_result` / `.result`를 노출하는 동시 리포터 리비전 래퍼를 지원합니다. `exporter.py`가 `reporter.py`와 결합되지 않습니다.
