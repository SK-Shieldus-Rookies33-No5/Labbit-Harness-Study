# Artex 실행 목록·상세 설계와 인수 기록

작성 일시: 2026-11-26 15:41 KST (UTC+09:00)
수정 일시: 2026-11-26 15:57 KST (UTC+09:00)

기준은 `research/artex-ui-integration`의 `832dc03`이다. [보강 계획의 2단계](artex-ui-integration-plan.md#구현-순서와-완료-기준), [조회 조사](artex-ui-integration-survey.md), [1단계 구현 검토](artex-readonly-stage1.md#독립-구현-검토)를 적용한다. [테스트 전략](test-strategy.md)과 [기존 계약 조사](test-contract-audit.md)의 공개 스냅샷·분리 SQLite 대조 기준을 적용한다.

## 설계

- 목록은 기존 `GET /api/runs`의 `runs[]`에서 ID·목표·현재 수명주기를 표시한다. 저장소 작성자는 실행 기록과 공개 정산을 게시하고, Python 조회 서비스가 스냅샷을 제공한다. 목록에는 명시적으로 마운트된 보관 기록이 나타난다. 운영자는 목록에 없어도 출력 루트에 있는 과거 실행 ID를 직접 입력해 연다.
- Node는 기존 Host·메서드·본문 검사 뒤 쿼리 없는 `/`를 `out/index.html`로 제공한다. 상세는 `/runs/detail?id=RUN_ID`에서 `out/runs/detail.html`로 매핑한다. HTML 상세의 원래 쿼리는 정확히 `id=<기존 ASCII ID>` 하나다. 최대 64자, `..` 금지이며 빈 값, 누락, 반복, 다른 키, `%`·`+` 가공 표기를 400 JSON으로 거부한다. 뒤 슬래시, 직접 .html 주소, .txt RSC 및 그 하위는 404 JSON이며 `_rsc` 쿼리는 400이다. 쿼리는 Python으로 보내지 않는다.
- 브라우저도 직접 입력과 현재 주소를 같은 문법으로 확인한 뒤 검증된 ID로만 `GET /api/runs/{id}`를 만든다. 안전한 ID의 표기는 그대로 유지한다. 목록 링크는 기본 HTML 이동을 사용하고, 상세 안 ID 변경은 `history.pushState`와 `popstate`를 사용한다. Next Link와 라우터 전환을 사용하지 않는다. 상세 안에서 다른 ID를 선택하면 이전 콘텐츠를 지우고 요청을 취소한다. ID별 상태와 취소 후 응답 가드가 늦은 성공·오류, 그리고 요청 ID와 다른 스냅샷을 차단한다.
- 화면은 수명주기와 종료 사유를 표시한다. 최종 상태로 알려진 값이고 `is_terminal`이 참일 때만 해당 실행 스냅샷의 `objective_outcome`을 **현재 목표 판정**으로 표시한다. 정상 종료와 목표 미달을 함께 표시할 수 있다. 알 수 없는 상태나 판정에는 성공 표시를 붙이지 않는다. 리비전을 고정한 보고서 정산은 3단계에서 표시한다.
- Artex `556495c`의 `TasksPage/TaskRow`와 `TaskDetailInner`에서 읽기 표시 부분을 복사해 수정하고 [원본·수정·고지](../../web/NOTICE.md)를 남긴다. 기존 카드와 테마를 사용하며 UI의 언어와 상태 문구를 하네스 공개 계약에 맞춘다.

## 인수 조건

| 계약과 소유자 | 확인할 결과 |
| --- | --- |
| Node·Python의 조회 경계 | 고정 상세 HTML을 직접 열고 새로고침하면 같은 페이지를 받는다. 임의 파일, 반복 또는 잘못 인코딩된 ID, 다른 메서드·Host, 기존 API의 금지 경로는 업스트림 호출과 DB 변경 없이 거부된다. 잘못된 직접 입력은 API 요청 0건이고 유효한 입력은 해당 ID 한 경로만 요청한다. 브라우저 기록으로 RSC 요청이 발생하지 않음을 확인한다. |
| 목록과 스냅샷 | `RunDB.publish` 입력에서 ID·목표·상태·종료 사유·판정의 기대값을 고정한다. `007`, `1e3` 등 숫자로 오인할 수 있는 문자열을 포함한다. 분리 SQLite 마운트는 목록에, 미마운트 DB는 직접 ID 주소에 나타난다. 실제 브라우저에서 목록 행 이동·새로고침·정상 빈 목록·상세 404·마운트 유실 시 목록 조립 실패를 확인한다. 조회 전후 파일 목록과 DB SHA-256·수정 시각·곁파일을 대조한다. |
| 상태와 판정 | 분리한 합성 DB에서 정상 종료·목표 미달 및 목표 달성, 실패, 취소를 확인한다. `_serialize_snapshot` 형식의 고정 HTTP 응답에서 대기·진행 중·취소 요청, 모르는 상태, 종결 플래그 모순, null·모르는 판정, 손상 JSON과 비문자열·다른 ID를 구분한다. 이 고정 응답은 실제 Node 게이트와 브라우저로 읽지만 진행 중 작업 생산자를 의미하지 않는다. |
| 전환 | 실제 Node와 Python 사이 루프백 릴레이가 상세 A 응답을 지연시킨다. 기본 요청에서는 전환 후 A가 취소되는지 확인한다. 별도 브라우저 검증에서 테스트 어댑터가 네트워크 요청에 AbortSignal을 전달하지 않을 때도 A의 늦은 성공·404가 B를 덮지 않는지 확인한다. 같은 document임을 식별하고 A→B→뒤로 및 앞으로에서 URL과 화면이 함께 바뀌는지 기록한다. |

## 설계 검토 기록

- Claude Code는 `ccc0192`에 대해 조건부 승인, 필수 5건을 보고했다. Orca 작업 `task_e47a30c9a54d`, 메시지 `msg_de04fc9b540f`, 문서 SHA-256 `68ccf599b1c504536f821d8cce5161096c4fae2e28833a92f63542f0658b77ed`다. 상세 HTML과 ID 문법, 클라이언트 요청 검증과 RSC 부재, 요청 취소·지연 전달, 판정 양성·음성 사례, DB 게시 입력의 기대값과 무변경 대조를 위에 반영했다.
- Claude Code는 `f18cbbb`의 보강 설계를 **통과, 미해결 필수 0건**으로 판정했다. Orca 작업 `task_7ae162b2c125`, 메시지 `msg_90f229e317ac`다. 고정 응답 생성에는 실제 `_serialize_snapshot`을 쓰고, AbortSignal 전달을 끄는 검증 코드는 테스트용 브라우저에만 주입했다. 취소 뒤 도착하는 일반 오류는 릴레이의 고정 502로도 대조했다. 구현은 별도로 검토한다.

## 사용 방법

[1단계와 같은 명령](artex-readonly-stage1.md#실행-방법)으로 Python 조회 서버와 Next 게이트웨이를 각각 시작한다. 브라우저에서 `http://127.0.0.1:4173/`을 열고 목록의 목표 링크를 선택한다. 목록에 없는 실행은 **실행 ID로 직접 열기**에 ID를 입력한다. 예를 들어 ID가 `007`이면 주소는 `http://127.0.0.1:4173/runs/detail?id=007`이다. 다른 실행을 연 다음 브라우저 뒤로·앞으로 이동하거나 새로고침해도 주소에 있는 실행을 읽는다. 이미 보고 있는 ID를 다시 읽으려면 브라우저에서 새로고침한다. 첫 게시 전인 별도 CLI 작업은 정상적인 진행 중 스냅샷으로 복원되지 않을 수 있다.

## 구현 검증

Arch Linux, Python 3.12.14, SQLite 3.53.1, Node 26.13.1, Next 16.2.9의 로컬 환경에서 실행했다. 합성 SQLite 작성자와 고정 HTTP 입력, 실제 읽기 서버·Next 운영 빌드·Orca 브라우저를 사용했다.

```sh
NEXT_TELEMETRY_DISABLED=1 npm --prefix web run build
uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_artex_run_navigation.py tests/test_read_runs.py tests/test_architecture.py \
  tests/test_server.py tests/test_revision_views.py tests/test_revision_exports.py \
  tests/test_original_preservation.py tests/test_run_db_cli.py tests/test_portable_run.py \
  -k 'not test_server_full_lifecycle_events_artifacts_and_exports'
PYTHONPATH="$PWD/src:$PWD/tests" uv run --offline python tests/support/artex_stage2_browser.py \
  --orca "$ORCA_CLI_COMMAND"
```

운영 빌드가 성공했고 pytest는 102개 통과, 1개 제외였다. 두 내비게이션 pytest는 생성된 상세 HTML을 필요로 하므로 위 순서대로 먼저 빌드한다. 브라우저 검증 스크립트도 통과했다. `--orca`에는 현재 워크스페이스의 Orca CLI 경로를 지정한다. 검증 중 만든 테스트 탭은 자동으로 닫힌다.

| 출처 | 정상·오류 대조 |
| --- | --- |
| 기존 API와 합성 SQLite | 작성자가 저장한 목표·상태·종료 사유·목표 판정을 분리한 DB 사본에서 읽었다. 목록은 `007`을 보존했고, 미마운트 `1e3`은 직접 주소로 조회됐다. HTTP와 브라우저에서 두 ID를 문자열로 보존하면서 종료·목표 미달과 달성, 실패, 취소를 각각 대조했다. 조회 뒤 파일 목록·해시·수정 시각이 같았고 새 SQLite 곁파일은 나타나지 않았다. |
| 주소와 권한 경계 | 실제 HTTP에서 허용 상세 HTML은 정해진 파일만 읽었고, 정상·거부된 HTML 요청 모두 Python 업스트림을 호출하지 않았다. 실제 브라우저의 잘못된 직접 입력도 API 요청이 0건이었다. 같은 문서에서 다른 ID를 고르면 해당 API 한 건만 발생했고 RSC 요청은 없었다. |
| 고정 HTTP 응답 | 조회 프로세스의 진행 상태를 생산하는 대신 실제 직렬화 응답을 Node 게이트웨이에 제공했다. 진행 중·대기·취소 요청, 모르는 상태나 모순된 종결 플래그에서는 판정이 나타나지 않았다. 누락·모르는·수명주기와 맞지 않는 판정은 확인 불가였으며 손상 JSON·비문자열 ID·다른 ID는 상세 조회 오류였다. |
| 전환과 재읽기 | 목록 링크, 새로고침, 직접 열기, 없는 ID와 빈 목록을 브라우저에서 확인했다. 마운트 파일 일시 유실은 목록 오류로 나타났다. 루프백 릴레이가 지연시킨 A는 정상 전환에서 연결이 끊겼다. 테스트 탭에서만 AbortSignal 전달을 생략했을 때 A의 늦은 200·404·502가 실제 도착해도 같은 문서의 B가 유지됐고 뒤로·앞으로 이동이 주소와 일치했다. |

1단계에서 기준에도 실패가 확인된 제어 서버 수명주기 시험 1개는 위 회귀 명령에서 제외했다. 3단계 리비전 보고서 화면, 실제 진행 중 별도 CLI 작업의 조회, 전체 저장소 테스트는 이 검증 범위 밖이다.

## 독립 구현 검토

Claude Code는 기준 `832dc03`과 보강 설계 `f18cbbb`에 대해 실제 구현 커밋 `679797a0b7ad553b62cbfae4acfa9b0d27f5bfc8`을 **통과, 미해결 필수 0건**으로 판정했다. Orca 작업 `task_672b31e8c058`, 메시지 `msg_188c0b6c6b0f`다. 이 기록 이후 제품 소스는 승인된 커밋과 같다.

- 운영 Next 빌드, pytest 102개 통과·1개 제외, 독립 Orca 브라우저 검증을 재현했다. 추가로 원래 요청 대상 34건을 검사했다. 상세 HTML 요청은 업스트림을 호출하지 않았고, 합법적인 API 요청 경로 한 건만 업스트림에 전달됐다.
- Artex `556495c`의 목록과 상세 원본 blob을 고지와 대조했다. ID별 컴포넌트 수명과 취소 후 가드, 요청·응답 ID 일치 검사, `SettlementStore.settle`에 맞는 상태·판정 조합을 확인했다. [원본 경로와 고지](../../web/NOTICE.md)
- 선택 지적은 테스트 전 빌드 순서, 같은 ID 재조회 방법, 곁파일 검사 범위였으며 위 사용·검증 기록에 반영했다.
