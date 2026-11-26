# Artex 활동·마스킹 트래픽과 인텐트 그래프 설계

작성 일시: 2026-11-26 16:35 KST (UTC+09:00)
수정 일시: 2026-11-26 17:20 KST (UTC+09:00)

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
- Claude Code가 `318c945` 설계를 승인했다. 작업 `task_08cc5d7702a1`, 회신 `msg_deccb27e9192`, 필수 0건이다. 검토에서 재현한 기준의 게시 전 상세 500, 실패 유형 구분, 중간 사본 교체, 쿼리 유니코드 경계, 그래프의 409 상태를 구현 인수 시험에 반영했다.

## 구현과 표시 범위

- [Python 읽기 게이트](../../src/base_harness/server/readonly.py)의 `_ReadOnlyRunHandler`는 허용된 상태와 이벤트만 보낸다. `RunDB.result`가 같은 읽기 트랜잭션의 게시 head를 판별한다. `read_runs._read_traffic`은 모델을 로딩하지 않는 [공통 페이지 검색](../../src/base_harness/traffic/search.py)을 호출하며 실행 ID와 파일 상태를 검사한다. [Next 게이트](../../web/server.mjs)는 이벤트 스트림을 별도 경로로 중계하며 브라우저 연결 종료를 업스트림에 전달한다.
- [상세 화면](../../web/app/runs/detail/page.js)은 이전 기본 화면인 보고서에 활동·트래픽·인텐트 그래프 탭을 추가한다. 알려진 게시 전 실행도 ID로 연다. 활동 탭을 벗어날 때 스트림을 닫는다. 그래프 탭은 상태와 이벤트 페이지를 읽고, 같은 실행의 연결 근거와 조회 범위를 표시한다. 카드의 인텐트 상태는 수락한 공개 이벤트 중 마지막의 기록 종류다. 워커는 게시 요약에 기록된 종료 사유나 공개 이벤트 쌍으로 표시한다. 상태 간선·요약·이벤트는 관계 목록에서 근거를 확인할 수 있다.
- 활동·트래픽 담당은 Orca `task_d5ce5c9d7e6e`, 그래프 담당은 `task_c3cef0507c11`과 `task_5cb6a2ab955d`다. 각 담당은 컴포넌트·변환·단위 시험을 작업했고 코디네이터가 두 게이트, 상세 연결, 파일 고지와 통합을 맡았다. 원본 파일, 수정 파일, blob, AGPL-3.0 적용 범위는 [NOTICE](../../web/NOTICE.md)에 기록했다.

## 구현 검증

로컬 Python 3.12, Node 26.13.1, Next 16.2.9, Orca 내장 브라우저에서 실행했다. 생산자 데이터는 합성 객체를 쓰는 SQLite와 로컬 마스킹 저장기로 만들고, 읽기는 분리한 사본과 루프백에서 수행했다.

| 실행 | 관찰 |
| --- | --- |
| `NEXT_TELEMETRY_DISABLED=1 npm --prefix web run build`, `node --test web/test/*.test.mjs` | 정적 빌드 성공과 Node 21건 통과. 고정 입력으로 교차 실행, 혼합·유실 관계, 스트림 타임아웃·중복 가드·지연, 트래픽의 고정 커서 및 오류 매핑을 대조했다. |
| `uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider`에 `test_artex_activity.py`, `test_artex_published_report.py`, `test_artex_run_navigation.py`, `test_read_runs.py`, `test_architecture.py`, `test_server.py`, `test_reporter_workflow.py`, `test_revision_views.py`, `test_revision_exports.py`, `test_original_preservation.py`, `test_run_db_cli.py`, `test_portable_run.py`, `test_traffic.py`와 `-k 'not test_server_full_lifecycle_events_artifacts_and_exports'` 적용 | 의존 경계 보강 뒤 183건 통과, 기존 실패 1건 제외. 이전 검토에서 `_CallableModel`의 모델 교환 캡처 실패를 변경 전에도 재현했다. 트래픽 계층 의존성, 모델 모듈 미로딩 및 외부 소켓 연결 거부 시험을 포함한다. |
| [4단계 HTTP 시험](../../tests/test_artex_activity.py)의 실제 Python·Next | 게시 전 상태의 409와 게시 행·정산·식별자·크기 결함의 500, 실제 WAL 및 곁파일 링크의 503, 경로·헤더·UTF-8 경계 거부를 확인했다. 분리 DB의 정상 프레임을 수신하고, 32번째 이벤트 뒤 WAL과 파일 교체를 각각 유도해 종료·HTTP 오류 바이트가 섞이지 않음을 확인했다. 마스킹된 헤더와 JSON 본문, 트래픽 0건·미수집·부분 검색·저장소 오류를 확인했다. 5,002건 보관본으로 교체한 뒤 기존 스냅샷으로 이어 읽으면 5,001건 범위가 유지됐다. 읽기 전후 DB·곁파일을 대조했다. |
| [루프백 고정 응답 시험](../../tests/test_artex_activity.py)의 Next 중계 | upstream 연결이 끝나기 전에 프레임을 받았다. 브라우저 자격 증명 헤더는 중계되지 않았고 하류가 끊기면 upstream 연결도 닫혔다. SSE 경로에서 다른 MIME은 502였다. |
| `PYTHONPATH="$PWD/src:$PWD/tests" uv run --offline python tests/support/artex_stage4_browser.py --orca /home/ctype/.orca/cli/bin/orca` | 분리 사본의 활동·마스킹 트래픽·인텐트 그래프와 옛 기록·빈 그래프·미게시 409, 두 번째 트래픽 페이지의 스냅샷 및 부분 검색을 확인했다. 고정 응답으로 스트림 시간 제한 뒤 재접속·중복 제거·탭 전환 취소, 잘못된 실행의 상태 응답과 이전 실행의 늦은 응답 폐기를 검사했다. |
| 같은 실행 인자로 `tests/support/artex_stage2_browser.py`, `tests/support/artex_stage3_browser.py` 순서로 실행 | 최종 빌드로 기존 실행 이동·상세 판정 및 게시 리비전·Markdown·부분 실패를 재검증했다. |
| 변경 Python 파일의 `.venv/bin/ruff check`와 `git diff --check` | 위반 0건. |

독립 조회 프로세스는 이미 보존된 데이터를 읽는다. 브라우저 재연결 시험의 `stream_timeout`은 고정 루프백 프레임으로 유도했다. 별도 CLI의 기록 중 메모리 상태·라이브 스트림이나 실제 외부 대상·서비스 모델은 시험하지 않았다. Next의 일반 응답과 SSE의 상한은 16 MiB이며 트래픽의 마스킹 본문이 큰 페이지는 게이트웨이 한도에 걸릴 수 있다.

## 구현 독립 검토

- Claude Code가 `9f933e3` 구현에 변경을 요청했다. 작업 `task_9f39b7cf3c4b`, 회신 `msg_568f1a47b9ca`, 필수 1건이다. `traffic/search.py`의 `run_db` 의존으로 `test_traffic_and_redaction_respect_architecture_boundaries`가 실패했다. 호출자가 DB 파일 경로를 확정하도록 옮긴 뒤 같은 시험을 통과했고, 회귀 묶음에 `test_traffic.py`를 추가했다. 전체 시험의 기존 실패 두 건인 `test_server_full_lifecycle_events_artifacts_and_exports`와 `test_report_busy_raised_mid_read_keeps_reason[journal]`은 검토자가 기준 `112ccda`에서도 재현했다.
- 첫 구현 검토는 합성 SQLite 및 루프백에서 스트림 중 손상 행, 35초 제한, 16 MiB 상한, 9번째 연결의 429와 `Retry-After: 1`을 관찰했다. 코디네이터는 8개 연결 중 하나가 닫힌 뒤 슬롯이 재사용되는 것과, 모델 모듈 및 외부 연결을 감시하면서 실제 분리 보관본의 활동·SSE·상태·트래픽 응답 200을 별도로 확인했다.
- Claude Code가 보강 커밋 `a2a44047729c6c3b0eb4966f5329a3e731bfc04e`의 통합 구현을 **승인, 필수 지적 0건**으로 판정했다. Orca 작업 `task_9443e2f00391`, 실행 `ctx_fb22f0668c3a`, 회신 `msg_31e48ab798d3`이다. 동일 커밋 사본에서 정적 빌드, Node 21건, 의존 경계, Orca 브라우저 2·3·4단계와 `ruff`·공백 검사를 재검증했다. 코디네이터의 비루프백 소켓 및 DNS 차단 환경과 검토자의 별도 사본에서 전체 Python 시험은 각각 2,440건 통과, 기존 실패 2건이었다. 롤백 저널 사례는 보고서 POST에서 기대 200 대신 `503 rollback_journal_present`를 낸다. 두 실패는 `112ccda` 사본에서도 재현했다.
- 비필수 관찰 두 건을 남긴다. 헤더 뒤 제어 서버의 SSE 예외는 스트림을 닫으며 원인 로그를 남기지 않는다. 브라우저 연결 해제 직후 Python 슬롯 정리가 Next보다 늦으면 새 요청이 잠시 429를 받을 수 있다. 독립 실행 중인 CLI의 메모리와 라이브 데이터는 이 보관 조회 구성의 지원 범위 밖이다.
