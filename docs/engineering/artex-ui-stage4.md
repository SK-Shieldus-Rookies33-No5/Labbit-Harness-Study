# Artex 활동·마스킹 트래픽과 인텐트 그래프 설계

작성 일시: 2026-11-26 16:35 KST (UTC+09:00)
수정 일시: 2026-11-26 16:48 KST (UTC+09:00)

변경 기준은 `research/artex-ui-integration`의 `112ccda`다. Artex 표시는 `556495c52ce724f02858b02d0efd61af93dcac1b`의 `SessionsTab`, `TrafficPage`, `GraphTab`, `ExplorationGraph`에서 읽기 부분을 가져온다. 원본 경로·blob·실제 변경·고지는 [NOTICE](../../web/NOTICE.md)에 기록한다. 생산자는 실행 관리자와 마스킹 트래픽 저장소다. 조회 전용 Python이 실행별 DB를 열고 Next는 같은 출처 화면에 정해진 조회만 전달한다.

## 기준에서 관찰한 계약

2026-11-26에 합성 상태, 정산과 이벤트를 쓴 SQLite를 원래 폴더에서 분리한 뒤 실제 두 서버를 열었다. `base_harness.read_runs`에서는 `/state`, `/events`, `/events/stream`, `/traffic`이 모두 게이트 404였다. 같은 사본을 `read_only=True`인 관리자로 실제 `LocalRunServer`에 붙인 대조 결과는 다음과 같다.

| 분리한 입력 | 관찰 |
| --- | --- |
| 게시 상태에 목표·인텐트 2개, `scheduled` 간선 1개, 워커 요약 1개 | `/state` 200에 2/1/1. `/events` 200의 `worker_event`에 외부 인텐트·워커 ID가 함께 기록됐고 내부 시험 명령은 제거됐다. `/events/stream` 200의 명명 프레임은 `worker_event`, `stream_end`였다. |
| 게시 전 닫힌 DB와 같은 이벤트 | 곁파일이 없는 사본에서 `/events` 200, `/state`와 `/events/stream`은 500 `internal_error`였다. |
| 게시 상태가 실행 ID만 담은 옛 DB | `/state` 200에 `nodes`, `edges`, `summaries` 모두 빈 배열이다. `/events`의 공개 ID 쌍과 종료 스트림은 읽혔다. |
| 대조 서버에 트래픽 콜백 없음 | `/traffic` 501 `not_implemented`. |
| 검토자가 실제 WAL 작성자를 유지하고 기존 트래픽 콜백 연결 | `/events` 503 `traffic_store_busy`, `/traffic` 200. 기존 트래픽 콜백은 WAL을 사설 복사해 조회할 수 있었다. |
| 검토자가 기존 제어 서버에 헤더·커서를 직접 전달 | `/events`와 `Accept: text/event-stream`의 조합은 SSE 200이었다. 마지막 이벤트보다 큰 `Last-Event-ID`는 `stream_end.last_seq`에 그대로 반향됐다. |

`RunManager.get_state`는 별도 프로세스에서 `RunDB.result().state`를 사용한다. 스냅샷을 먼저 읽는 SSE는 게시 전 CLI 실행을 실시간 구독할 수 없다. 독립 조회 프로세스의 `RunDB(..., standalone=True)`는 닫힌 DB 또는 일관된 백업을 다룬다. 실제 별도 CLI의 메모리 상태와 보존 파일의 갱신 시점은 공개 API에서 같다고 가정하지 않는다. [관리자](../../src/base_harness/engine/manager.py) · [SQLite 읽기](../../src/base_harness/run_db.py) · [HTTP 계약](../../src/base_harness/server/api.py)

## 설계와 인수 조건

| 계약과 소유자 | 구현과 인수 근거 |
| --- | --- |
| Python·Next 공개 경계 | `GET /runs/{id}/state`, `/events`, `/events/stream`, `/traffic`을 정확한 경로로 추가한다. 두 게이트에서 중복 키, 범위, Host, 메서드, 본문, 인코딩을 검증한다. 이벤트 페이지는 `after_seq`, `limit`, 스트림은 `after_seq`, 트래픽은 `limit`, `offset`, `as_of_seq`, `text_query`만 받는다. 숫자는 정규 십진수이며 `limit`은 1–500, 나머지는 0–9,007,199,254,740,991이다. `text_query`는 제어 문자가 없는 유효 UTF-8 폼 문자열 최대 200자로 제한한다. 두 이벤트 경로는 `Last-Event-ID`를 거부하고 페이지에서는 SSE `Accept`도 거부한다. 위반은 JSON 400이다. 브라우저 자격 증명·리다이렉트를 전달하지 않는다. 제어·결과·아티팩트·임의 파일 거부와 DB·곁파일 바이트 및 목록을 검사한다. |
| 이벤트 페이지와 SSE | 페이지와 기록 프레임은 같은 양의 허용 목록 `seq/ts/run_id/event/round_index/intent_id/worker_run_id`를 쓴다. 임의 `data`는 생략한다. 이름은 안전한 영숫자·밑줄 패턴이며 부적합하면 `unrecognized_event`로 치환한다. `stream_end`은 `run_id/status/last_seq/reason`, `stream_timeout`은 `run_id/next_cursor/reason`만 제공하고 두 프레임의 ID는 해당 커서다. 마운트된 DB의 최종 번호를 초과한 SSE 커서를 400 `invalid_query_param`으로 거부한다. 브라우저는 서버 제어 프레임에서 임의로 커서를 전진시키지 않으며 경로·이름·`id/seq/run_id` 일치 후 수락한 이벤트로만 전진한다. |
| SSE 수명과 화면 범위 | SSE 전용 중계는 버퍼 없이 전송하고 8개 동시 연결, 35초, 16 MiB, 응답 형식을 제한한다. Python의 30초 시간 제한 프레임을 받을 여유를 둔다. 429 `too_many_streams`와 502·503을 화면에 구별하고 중복·늦은 응답을 버린다. 종료에서는 닫고 시간 제한·연결 오류 뒤 마지막 수락 커서부터 제한적으로 복구한다. 탭·실행 이동에서 브라우저 및 업스트림 연결이 닫히는지 확인한다. 분리 게시 DB에서 실제 종료 SSE를 관찰하며 고정 응답으로 유도한 시간 제한·복구·늦은 응답은 별도로 적는다. 생산자와 관리자를 공유하지 않는 이 구성의 SSE는 보관 이벤트 배수다. |
| 보관본 오류와 활동 | `/state`와 SSE는 게시 스냅샷이 아직 없는 닫힌 DB에서 409 `run_not_finished`다. 이 사본의 이벤트 페이지는 읽을 수 있다. 곁파일이 있는 독립 보관 조회는 네 경로 모두 503 `traffic_store_busy`이며 다른 내부 오류는 별도의 조회 실패로 표시한다. 화면은 날짜·종류·순서·공개 ID와 범위 상태를 일반 텍스트로 표시한다. 실제 작성자의 WAL·SHM 및 DB를 보존 전후에 대조하고 실제 닫힌 게시 전 사본의 페이지·409도 확인한다. |
| 마스킹 트래픽 | `Harness.search_traffic_page`의 모델 없는 SQLite 검색을 독립 모듈로 추출하고 기존 제어 조립과 조회 서버가 함께 쓴다. `base_harness.app`/`base_harness.model` 미로딩 및 외부 연결 회귀를 유지한다. 조회 서버 콜백은 `RunDB(standalone=True)`의 실행 ID·곁파일 전제를 검색 전후에 적용한다. 같은 실행 DB만 읽고 실제 저장기의 마스킹 및 페이지를 대조한다. 페이지는 최초 `search.as_of_seq`를 유지한다. 정상 0건, `not_configured`, `scan_limited`와 `matched_total: null`·`has_more: null`, 저장소 읽기 오류·503을 다르게 표시한다. |
| 상태 그래프 | `run_id`, `nodes[{node_id,kind}]`, `edges[{source_id,target_id,relation}]`, `summaries[{intent_id,worker_run_id,round_index,stop_reason}]`만 제공한다. `objective`의 ID는 정확히 `objective:{run_id}`이며 `intent`는 정확히 `intent:{intent_id}`다. 인텐트·워커 ID는 `[A-Za-z0-9_-]{1,64}`로 제한하고 부적합한 ID는 미확인으로 처리한다. 양 끝이 해당 상태의 공개 노드이며 목표→인텐트 방향인 `scheduled`만 공개한다. URL 원문을 담을 수 있는 `asset` 등 다른 종류는 ID째 제외한다. |
| 그래프 관계의 근거와 자료 부족 | 인텐트→워커는 요약 또는 같은 공개 이벤트 한 행의 검증된 두 ID로만 표시한다. 공개 상태 노드에 없는 쌍은 이벤트 기록에서 얻은 인텐트·워커로 표시하고, 목표 연결은 만들지 않는다. 한쪽 ID는 미연결로 남긴다. 트래픽 ID, 서로 다른 행, 접두사 유사도, 시간으로 관계를 추정하지 않는다. 상태·이벤트 어느 쪽도 전체를 보장하지 않으므로 화면에 각 자료의 범위를 표시한다. 브라우저에서 빈 그래프, 옛 기록의 관계 누락, 교차 응답·전환 뒤 늦은 응답을 확인한다. |

기준 관찰, 실제 분리 SQLite·루프백 관찰, 고정 응답 시험을 구별한다. 기존 1–3단계 검증을 재실행한다. 외부 대상이나 실제 서비스 모델은 실행하지 않는다. 공개 경계와 그래프 의미를 먼저 Claude Code 설계 검토에 보내고, 통합된 제품 커밋을 별도로 검토받는다.

### 경계값과 오류 판별

- 알려진 실행 ID는 상세 입력에서 직접 연다. 아직 게시되지 않은 닫힌 DB는 `--out-dir/{id}/run.sqlite3`로 시험한다. 해당 DB는 마운트 목록의 인수 대상이 아니며 `GET /runs/{id}`는 409에서도 활동·그래프 탭을 열 수 있게 안내한다. 이벤트 페이지와 저장된 트래픽은 공개 기록이 있는 만큼 표시한다.
- 요청 검증 이후 실행 DB가 없으면 404다. 같은 이름의 WAL·SHM·저널이 있으면 링크도 열지 않고 503으로 거부한다. 상태·상세·SSE를 읽는 트랜잭션에서 `archive.head IS NULL`이면 게시 전 409다. 가리키는 리비전이 없거나 판정·실행 식별자가 일치하지 않거나 저장 크기·내용이 읽기 계약에 어긋나면 500 조회 오류다. `head`가 유효한 상태 읽기와 무관한 이벤트·트래픽의 성공 여부는 각 보존 데이터에 따라 판단한다. 실제 사본에서 누락·곁파일·게시 전·게시 행 및 판정 결함으로 분리한다.
- SSE 프레임 전송 이후 사본 교체·곁파일·읽기 오류가 생기면 종료 프레임과 새 HTTP 오류 본문을 쓰지 않고 연결을 닫는다. 전송 전 HTTP 오류는 정해진 상태의 JSON으로 보낸다. 루프백 시험에서 SSE 200 헤더와 첫 명명 프레임을 읽은 뒤 곁파일을 만들어 HTTP 응답 바이트나 정상 종료 프레임이 붙지 않는지 검증한다. 브라우저는 `fetch`와 수락한 커서로 연결을 열고 제한적으로 복구한다.
- 숫자형 인자는 원시 쿼리에서 `0|[1-9][0-9]*`와 앞서 정한 범위를 적용한다. `text_query`는 퍼센트와 `+`를 폼 방식으로 디코딩한 뒤 유니코드 코드 포인트 1–200개다. 유니코드 `White_Space`만 있는 값, 디코딩 불가 UTF-8, C0(U+0000–001F)·DEL/C1(U+007F–009F)을 거부한다. 두 게이트에서 이모지 200/201자, 잘못된 UTF-8, 선행 0을 대조한다.
- 이벤트 이름은 64자 이하로 제한한다. 상태는 중복 노드·간선을 제거하고 요약 종료 사유는 공개 `StopReason` 값만 쓴다. 종료 프레임의 `status`는 조회할 당시의 수명주기이며 보고서 판정은 고정 리비전 JSON이 제공한다.

## 설계 독립 검토

- Claude Code가 `cc36888`에 변경을 요청했다. 작업 `task_3b78c6e53fcd`, 회신 `msg_8d7e3848e70b`, 필수 6건이다. 헤더·커서 제한, 게시 전·곁파일·내부 오류 분류, 모델 미로딩, 네 경로의 동일 보관 사본 원칙, ID 대응, 응답 허용 목록과 API 계약에 반영했다. 제어 서버의 공유 타입·상태 문자열은 유지한다. 읽기 서버의 공개 차이는 [HTTP API 문서](../api/server.md) 및 [계약 변경 절차](../../README.md#계약-변경-절차)와 연결해 버전 관리한다.
- Claude Code가 `4f253eb`에 변경을 요청했다. 작업 `task_22cebade88b3`, 회신 `msg_e59d0b44b5eb`, 필수 4건이다. 게시 전 판별과 고장 분류 순서, 아카이브 활동 화면 도달 방법, SSE 전송 중 사본 변경, 텍스트 인자의 정확한 범위와 인수 조건을 구체화했다.
