# Artex 활동·마스킹 트래픽과 인텐트 그래프 설계

작성 일시: 2026-11-26 16:35 KST (UTC+09:00)

변경 기준은 `research/artex-ui-integration`의 `112ccda`다. Artex 표시는 `556495c52ce724f02858b02d0efd61af93dcac1b`의 `SessionsTab`, `TrafficPage`, `GraphTab`, `ExplorationGraph`에서 읽기 부분을 가져온다. 원본 경로·blob·실제 변경·고지는 [NOTICE](../../web/NOTICE.md)에 기록한다. 생산자는 실행 관리자와 마스킹 트래픽 저장소다. 조회 전용 Python이 실행별 DB를 열고 Next는 같은 출처 화면에 정해진 조회만 전달한다.

## 기준에서 관찰한 계약

2026-11-26에 합성 상태, 정산과 이벤트를 쓴 SQLite를 원래 폴더에서 분리한 뒤 실제 두 서버를 열었다. `base_harness.read_runs`에서는 `/state`, `/events`, `/events/stream`, `/traffic`이 모두 게이트 404였다. 같은 사본을 `read_only=True`인 관리자로 실제 `LocalRunServer`에 붙인 대조 결과는 다음과 같다.

| 분리한 입력 | 관찰 |
| --- | --- |
| 게시 상태에 목표·인텐트 2개, `scheduled` 간선 1개, 워커 요약 1개 | `/state` 200에 2/1/1. `/events` 200의 `worker_event`에 외부 인텐트·워커 ID가 함께 기록됐고 내부 시험 명령은 제거됐다. `/events/stream` 200의 명명 프레임은 `worker_event`, `stream_end`였다. |
| 게시 전 DB와 같은 이벤트 | `/events` 200, `/state`와 `/events/stream`은 500 `internal_error`였다. |
| 게시 상태가 실행 ID만 담은 옛 DB | `/state` 200에 `nodes`, `edges`, `summaries` 모두 빈 배열이다. `/events`의 공개 ID 쌍과 종료 스트림은 읽혔다. |
| 대조 서버에 트래픽 콜백 없음 | `/traffic` 501 `not_implemented`. |

`RunManager.get_state`는 별도 프로세스에서 `RunDB.result().state`를 사용한다. 스냅샷을 먼저 읽는 SSE는 게시 전 CLI 실행을 실시간 구독할 수 없다. 독립 조회 프로세스의 `RunDB(..., standalone=True)`는 닫힌 DB 또는 일관된 백업을 다룬다. 실제 별도 CLI의 메모리 상태와 보존 파일의 갱신 시점은 공개 API에서 같다고 가정하지 않는다. [관리자](../../src/base_harness/engine/manager.py) · [SQLite 읽기](../../src/base_harness/run_db.py) · [HTTP 계약](../../src/base_harness/server/api.py)

## 설계와 인수 조건

| 계약과 소유자 | 구현과 인수 근거 |
| --- | --- |
| Python·Next 공개 경계 | `GET /runs/{id}/state`, `/events`, `/events/stream`, `/traffic`을 정확한 경로만 추가한다. 두 게이트에서 경로별 쿼리, 중복 키, 범위, Host, 메서드, 본문, 인코딩을 검증한다. 이벤트 페이지는 `after_seq`, `limit`, 스트림은 `after_seq`, 트래픽은 `limit`, `offset`, `as_of_seq`, `text_query`만 허용한다. 제어·결과·아티팩트·임의 파일 경로는 감사 거부를 확인한다. 브라우저 자격 증명과 업스트림 리다이렉트는 전달하지 않는다. DB·곁파일에 변경이 없는지 바이트와 목록으로 비교한다. |
| 이벤트 페이지와 SSE | SQLite에 기록한 순서와 `next_cursor`를 대조한다. SSE는 전용 경로에서만 버퍼 없이 중계하고 바이트·수명·응답 형식을 제한한다. 프레임 이름과 `id/seq/run_id` 일치를 확인한 뒤 마지막 수락 커서까지 전진한다. 알려지지 않은 프레임은 안전한 형식으로 소비하거나 페이지로 복구한다. 중복과 지연을 무시하고 종료 프레임은 닫는다. 시간 제한과 연결 오류에는 커서부터 제한적으로 복구한다. 탭·실행 이동 시 브라우저와 업스트림 연결을 닫는다. 분리된 게시 DB에서 종료 SSE를 실제로 확인하고, 시간 제한·재시도·늦은 응답은 루프백 고정 응답과 구분해 기록한다. |
| 활동 화면 | 이벤트의 시각·종류·순서와 공개 ID를 표시한다. Python 읽기 경계는 편집기·모델 대화·명령 인자를 포함할 수 있는 임의 `data`를 브라우저에 보내지 않는다. 게시 전에 이벤트 페이지로 읽을 수 있는 기록을 표시하고, SSE에 필요한 게시 스냅샷이 없음을 구별한다. 화면에서는 보관 기록, 빈 페이지, 연결/검증 실패의 상태가 구별된다. |
| 마스킹 트래픽 | 기존 `Harness.search_traffic_page`의 SQLite 검색을 모델 없이 재사용한다. 읽기 서버는 실행에 귀속된 DB만 여는 콜백을 구성한다. 실제 마스킹 저장기의 바이트와 공개 페이지를 대조하고 인증값과 본문 마스킹, 교차 실행 거부를 확인한다. 다음 페이지는 최초 `search.as_of_seq`를 유지한다. 정상 0건, `not_configured`, `scan_limited`와 `matched_total: null`·`has_more: null`, 저장소 읽기 오류·503을 다르게 표시한다. 보고서·증거 연결·삭제·실행 제어는 제공하지 않는다. |
| 상태 그래프 | 상태 응답은 `run_id`와 목표·인텐트 노드 ID, 그 사이에 보존된 간선, 요약의 `intent_id/worker_run_id/round_index/stop_reason`만 사용한다. 공개 응답 경계에서 자유 텍스트, 메타데이터, 모델·도구 내용을 제외한다. 목표 노드의 ID는 같은 실행이어야 하고, 간선은 양 끝의 공개 노드에 정확히 연결돼야 한다. 인텐트→워커는 요약 또는 같은 공개 이벤트 한 행의 두 ID가 모두 있는 경우에만 표시한다. 서로 다른 행이나 접두사·시간만으로 연결하지 않는다. 동일한 ID라도 다른 실행의 응답이면 폐기한다. |
| 상태 부족과 화면 경쟁 | 게시 전·빈 상태·옛 기록에서 공개 이벤트의 확인된 ID를 표시한다. 한쪽 ID만 있으면 기록을 미연결로 남긴다. 상태와 이벤트 양쪽에서 충분한 관계를 찾지 못했으면 부족 상태를 표시한다. 이벤트가 페이지 일부만 읽힌 경우 전체 현황으로 표시하지 않는다. 브라우저에서 빈 그래프, 간선이 없는 옛 기록, 다른 실행 ID와 전환 후 늦은 응답을 검사한다. |

기준 관찰, 실제 분리 SQLite·루프백 관찰, 고정 응답 시험을 구별한다. 기존 1–3단계 검증을 재실행한다. 외부 대상이나 실제 서비스 모델은 실행하지 않는다. 공개 경계와 그래프 의미를 먼저 Claude Code 설계 검토에 보내고, 통합된 제품 커밋을 별도로 검토받는다.
