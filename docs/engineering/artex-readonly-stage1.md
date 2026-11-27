# Artex 조회 UI 1단계 설계와 인수 기록

작성 일시: 2026-11-26 15:00 KST (UTC+09:00)
수정 일시: 2026-11-26 15:27 KST (UTC+09:00)

구현 전 기준은 `b3ab2f3`다. [연동 계획](artex-ui-integration-plan.md)의 1단계와 [연동 조사](artex-ui-integration-survey.md)의 별도 프로세스 관찰을 적용한다.

## 구현 전 설계

- 운영자는 Python 조회 명령에 기존 출력 루트, 등록할 닫힌 SQLite 백업, 필요 시 32바이트 Ed25519 신뢰 공개키의 64자리 16진수와 포트를 지정한다. 조회 명령은 `Harness`나 모델·도구를 구성하지 않고 실제 `RunManager` 인스턴스에 이력과 리비전 리더를 연결한다. 기존 서버의 핸들러 선택을 내부 훅으로 분리해 전용 서버만 `parse_request`부터 허용 목록을 적용한다. 공유 타입·프로토콜은 유지한다. 별도 읽기 모드에서 등록에 앞서 실행 시작을 막고 파일 내보내기를 차단하며 변경·재검증 콜백을 연결하지 않는다. 기존 제어 서버의 기본 핸들러와 모드는 유지한다.
- Python 조회 서버와 Next의 Node 게이트웨이는 IPv4 `127.0.0.1`에 바인딩한다. 양쪽 각각 한 개의 정확한 Host 권한 문자열을 허용한다. 포트 80에서는 포트 없는 IP를 사용한다. Python `headers.get_all`과 Node `rawHeaders`로 중복을 거부한다. 원래 요청 대상과 메서드를 정규화 전에 확인한다. 게이트의 거부 응답은 HTTP 403 Host, 405 메서드, 400 요청 형식, 404 미등록 경로이며 로컬 진단에는 공개 코드만 남긴다. HTTP 파서 자체가 수락하지 않는 메시지는 파서 수준에서 거부할 수 있다.
- Next의 production export를 Node 게이트웨이가 직접 제공한다. 같은 출처의 `/api/runs`로 등록·마운트된 개수를 읽어 정상 0건, 목록 API 오류, 연결 실패를 각각 표시한다. 루트 GET과 생성된 `/_next/static/`의 JS·CSS만 제공한다. 이미지 최적화, 데이터 라우트, RSC 쿼리, Server Actions, upgrade 및 CONNECT는 허용하지 않는다. 런타임 rewrite는 없다.
- Node는 운영자가 지정한 포트의 `127.0.0.1`에 직접 연결한다. 요청 원문 헤더에서 Cookie, Authorization, X-Forwarded-* 등을 넘기지 않고 필요한 Host만 구성한다. 업스트림 응답을 16 MiB 한도와 전체 시간 제한 안에서 수신하고, 완전 수신한 뒤 Content-Type·Content-Disposition과 원래 바이트 및 상태를 제공한다. Content-Length는 수신 바이트에서 만들고 nosniff와 no-store를 설정한다. 리다이렉트·압축 응답·시간 초과·중단·길이 불일치·한도 초과에는 이유별 502를 사용한다. 업스트림의 500·503은 상태와 공개 오류 바이트를 보존한다.
- 엔진과 보고서 작성자가 게시한 JSON·Markdown 및 판정은 실행 SQLite에 있다. 조회 Python 프로세스는 신뢰하는 출력 루트에서 알려진 ID를 열거나 이름이 다른 운영자 지정 사본을 마운트한다. 브라우저에는 공개 HTTP 결과만 도달한다. 프록시와 공개 API 연결은 하네스 쪽에서 작성한다. 화면은 추가 인계 지시 `msg_e9412231f7b6`에 따라 재사용 조건을 확인한 Artex 대시보드·카드·기본 스타일을 복사해 수정했다. [경로별 출처와 고지](../../web/NOTICE.md)
- 이 모드의 아카이브는 쓰기 연결을 금지한다. 곁파일이 없는 스냅샷만 읽기 전용 immutable로 열고 전후 파일과 곁파일 상태를 확인한다. 곁파일이나 변경을 감지하면 조회를 실패 처리한다. 기동 중에 마운트 ID의 HTTP 범위와 중복·출력 루트의 같은 ID, 곁파일, 공개 요약·결과 복원을 확인하고 실패하면 리스너를 열지 않는다. 64자 초과의 기존 실험 ID는 이번 HTTP 진입점에서 지원하지 않는다. 출력 루트와 백업 경로는 운영자가 관리하고, 서비스에서 조회하는 DB에는 동시 게시 프로세스를 붙이지 않는다.

| 정규 요청 | 거부할 대조 입력 |
| --- | --- |
| `GET /runs`, `GET /runs?status=completed` | 빈 쿼리, 빈 status, 중복 status, 알 수 없는 상태, 인코딩, 본문 |
| `GET /runs/{id}`, `GET /runs/{id}/report/revisions` | ID는 ASCII 영숫자로 시작하는 최대 64자의 영숫자와 `._-`다. `..`, absolute-form, 앞·중간 중복 슬래시, 뒤 슬래시, 인코딩, 조각, 쿼리를 거부한다. |
| `GET /runs/{id}/report/revisions/{n}/published/{json\|markdown}` | 리비전 0–9999에 선행 0을 허용하지 않는다. 쿼리, 뒤 슬래시, 조각, POST, HEAD, OPTIONS, 행동·내보내기·이벤트·사설 파일 경로를 거부한다. 인용 대조는 허용된 게시 JSON의 `vulnerabilities[].snapshot_ids` 및 `evidence_snapshots[]`의 공개 거래·`quote_span` 코드포인트 참조에서 한다. |
| Next의 `/api` 접두 경로, `/`, `/_next/static/…`의 생성 CSS·JS | API의 별칭과 같은 거부 조건을 적용하고, 정적 경로는 안전한 세그먼트 및 정확한 확장자와 쿼리 없는 GET만 허용한다. |

## 합격 조건

| 계약과 소유자 | 실제 동작을 구별하는 확인 |
| --- | --- |
| Python 진입점과 조립 | 모델 자격 증명 없이 별도 프로세스가 시작한다. Harness·모델 생성과 루프백 밖 연결 부재를 검사한다. 빈 목록은 200이며 알려진 ID와 마운트한 DB를 읽는다. 있는 키 200·바이트 일치, 없거나 다른 키 422, 잘못된 키 형식과 잘못된 마운트·출력 루트·포트 충돌은 비0 종료와 무변경을 확인한다. 양쪽 서버에서 SIGINT·SIGTERM, 진행 중·부분 요청, 포트 재바인드를 확인한다. |
| Python 조회 경계 | 요청 표의 양·음성 대조에 실행을 등록할 유효한 POST와 보고서·재검증·내보내기 POST, 파일을 생성하는 최신·과거 내보내기 GET을 넣는다. 거부 기록과 HTTP 응답을 확인하고, 거부 전후 목록, 디렉터리와 파일 해시·수정 시각, SQLite 곁파일을 비교한다. |
| Next 공개 경계 | 같은 거부 입력과 Node 특수 이벤트가 업스트림에 도달하지 않음을 확인한다. 합성 루프백 업스트림으로 요청 헤더 전달, 리다이렉트 추종, 중단·오버사이즈·시간 초과와 부분 성공 부재를 확인한다. 운영 빌드의 빈 목록·목록 오류·연결 오류는 각각 구분한다. |
| 게시자와 조회자 사이의 보존 계약 | 실제 합성 SQLite를 닫고 원래 폴더와 분리한다. 복사 전에 고정한 과거 리비전 JSON·Markdown과 게시 JSON의 인용 참조를 알려진 ID 조회와 이름 변경 마운트 조회에서 대조한다. Python 직접 및 Next 경유 응답과 소스 파일의 보존을 확인한다. |
| 기존 제어 서버와 단계 범위 | 관련 제어 API 회귀 테스트가 통과한다. 화면은 조회 연결 확인용 진입점까지이며 실행 상세, 활동, 제어 기능을 추가하지 않는다. |

## 설계 검토 기록

- Claude Code의 첫 설계 검토는 `3fba6f1`에 대해 조건부 승인이다. Orca 작업 `task_d9b1062e148a`, 판정 메시지 `msg_c9e26ea7342e`, 설계 문서 SHA-256 `ef1465592ee2d843eea8f46c599f0d00966ac14c2abd197b5f8a39b1a16327c8`이다. 두 게이트 배치, 실제 RunManager 형식, 유효한 변경 요청 대조, 원래 요청 대상, Node의 우회 진입점, 완전 수신된 응답만 전달, 마운트 기동 검증, 부분 목록 표현, 게시 JSON 인용 근거, 신뢰 키와 종료·모델 초기화 증거를 위 설계에 반영했다.
- Claude Code의 보강 설계 검토는 `3f9a6c8`에 대해 **통과, 미해결 필수 0건**이다. Orca 작업 `task_6dc6a559d413`, 판정 메시지 `msg_9e838372dba2`다. 선택 지적은 게시본 경로와 인용 계약을 명시하고 실행 방법에 반영했다. 정적 빌드는 시스템 글꼴을 사용한다. 503 재시도 정보는 공개 오류 JSON으로 전달한다. 구현 검토는 별도다.

## 실행 방법

1. 저장소 루트에서 `uv sync`로 CLI를 설치한다. 실제 실험 출력 루트 또는 비어 있는 기존 디렉터리를 지정한다. CLI는 루프백 URL을 출력한다.

   ```sh
   uv run run-read-server --out-dir runs/experiments/local-baseline
   ```

   다른 이름의 독립 SQLite 사본은 `--mount /absolute/path/case.db`를 반복해 추가한다. 출력 루트에서 이미 알려진 ID는 그대로 ID로 조회하며 별도로 마운트하면 충돌로 종료한다. 등록하는 DB와 읽는 DB는 게시가 끝난 파일이나 일관된 백업을 사용한다. 영수증이 포함된 보고서를 제공하려면 `--receipt-public-key`에 운영자가 신뢰하는 Ed25519 공개키를 64자리 16진수로 넣는다. 대소문자를 허용한다.
2. 별도 터미널에서 Node 22 이상과 저장소의 잠금 파일로 Next 정적 빌드를 만든다.

   ```sh
   cd web
   npm ci --no-audit --no-fund
   NEXT_TELEMETRY_DISABLED=1 npm run build
   npm start
   ```

   브라우저에서 `http://127.0.0.1:4173/`을 연다. 호스트는 두 서비스 모두 숫자 IP를 사용한다. 다른 포트는 Python `--port`, Node의 `HARNESS_READ_PORT`와 `HARNESS_UI_PORT`로 지정한다. 각각 SIGINT 또는 SIGTERM으로 종료하며 정상 신호 처리의 종료 코드는 0이다.
3. 초기 화면은 등록·마운트된 개수를 표시한다. 출력 루트의 다른 실행은 알려진 문자열 ID와 리비전 번호로 직접 읽는다. 예를 들어 Next와 Python의 공개 목록과 고정 JSON은 다음처럼 확인할 수 있다.

   ```sh
   curl --fail-with-body http://127.0.0.1:4173/api/runs
   curl --fail-with-body http://127.0.0.1:8765/runs/EXAMPLE/report/revisions/0/published/json
   ```

이 단계에서는 브라우저에서 읽기 연결 상태를 확인한다. 목록 행·상세·보고서 화면, 실시간 활동, 동시 생산 중인 SQLite 독해는 이후 단계 범위다.

## 구현 검증

Arch Linux, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0, Node 26.13.1, npm 12.2.3, Next 16.2.9에서 확인했다. 의존성 설치 후 외부 대상과 실제 모델 제공자는 실행하지 않았다. 제어 서버의 회귀 케이스는 기존 합성 대역을 사용했다.

```sh
npm --prefix web ci --offline --no-audit --no-fund
NEXT_TELEMETRY_DISABLED=1 npm --prefix web run build
uv lock --check --offline
uv run --offline --isolated --frozen run-read-server --help
uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_read_runs.py tests/test_architecture.py tests/test_server.py \
  tests/test_revision_views.py tests/test_revision_exports.py \
  tests/test_original_preservation.py tests/test_run_db_cli.py tests/test_portable_run.py \
  -k 'not test_server_full_lifecycle_events_artifacts_and_exports'
```

- 테스트는 100개 통과, 1개 제외였다. 현재 작업 트리에서 위 명령과 인접 가상환경에 현재 `PYTHONPATH=src`를 지정한 동등 명령의 결과가 같았다. 설치된 콘솔 명령은 `--help`와 빈 루트 실제 기동·종료를 검증했다. `npm start`에서도 200 응답과 SIGTERM 종료 코드 0, 포트 재바인드를 확인했다.
- 두 게이트에서 허용되지 않은 Host·메서드·라우트의 거부를 확인했다. 거부 전후 등록 목록과 디렉터리·DB·곁파일이 일치했다. Node의 거부 요청은 Python에 도달하지 않았다. 잘못된 응답 길이, 중단, 초과, 업그레이드, 시간 초과 및 리다이렉트에서 프록시는 성공 바이트를 전달하지 않았다. 신뢰 공개키가 맞으면 게시 바이트가 일치했고 없거나 다르면 422였다.
- 합성 게시자의 `RunDB.publish` 입력 JSON·Markdown을 고정한 뒤 두 백업을 새 조회 프로세스에서 읽었다. Python 직접·Node 경유로 선택한 1번의 바이트, 실행과 거래 ID, 인용 및 코드포인트 범위가 일치했다. 곁파일이 있는 알려진 DB는 503으로 응답했고 SHM을 생성하지 않았다.
- Orca 브라우저에서 운영 빌드의 정상 빈 목록, 백엔드 종료 후 연결 실패, 합성 500의 목록 조회 실패를 각각 화면에서 확인했다. 마지막 두 상태는 Artex에서 가져온 새로 고침 버튼으로 전환했다.
- `test_server_full_lifecycle_events_artifacts_and_exports` 단독 실행은 기준 `b3ab2f3`의 분리 스냅샷과 변경본에서 모두 같은 `failed` 수명주기 단언으로 실패했다. 위 명령에서 제외했고 이 변경의 검증 통과로 세지 않는다. 전체 저장소 테스트 및 동시 게시 프로세스는 미검증이다. [결함 원장](../reviews/defect-register.md#6-테스트-자체의-결함과-재현-조건)

## 독립 구현 검토

Claude Code는 기준 `b3ab2f3`과 보강 설계 `3f9a6c8`에 대해 실제 구현 커밋 `f81cc27bf43fb5f49f7777cb05a3209a21013b9a`를 검토했다. 판정은 **구현 통과, 미해결 필수 0건**이다. Orca 작업은 `task_05f77b8757cb`, 판정 메시지는 `msg_fcd52e7e0f68`이다. 이 기록 이후 제품 소스는 해당 승인 커밋과 같다.

- 독립 검토에서 오프라인 npm 설치, 운영 Next 빌드, uv 잠금 파일 일치, Node 게이트웨이 포함 pytest 100개 통과·1개 제외를 재현했다. 제외된 기존 제어 서버 실패는 분리한 기준과 구현 커밋 양쪽에서 재현했다.
- 두 게이트에서 Host, 메서드·전송 헤더, 경로와 쿼리 검사에 대한 추가 루프백 탐침을 실행했다. 프록시는 HTML·중복 길이 헤더를 502로 거부하고 정상 upstream 503은 전달했다. upstream 응답이 진행 중일 때 Node에 SIGINT·SIGTERM을 보내 각각 종료 코드 0 및 성공 응답 미전달을 확인했다.
- Artex `556495c`의 대시보드·카드·스타일 원본 blob과 `web/NOTICE.md` 기록이 일치했다. Artex 루트 AGPL 전문과 템플릿 MIT 고지는 보존 파일과 각각 바이트가 같았다. 검토자는 외부 저장소의 템플릿을 재조회하지 않았다. 작성자가 확인한 고정 상류 소스는 고지 문서에 링크했다. [원본과 변경 내역](../../web/NOTICE.md)
- 선택 사항 네 건은 이 구현 커밋의 승인 범위에서 남겼다. 화면은 프록시의 모든 502를 같은 연결 오류로 표시하며 API는 실패별 코드를 제공한다. Python은 유효한 GET 경로 뒤의 요청 줄 탭을 허용한다. 카드와 CSS 파일 머리에는 MIT 고지가 있고 Artex AGPL 고지는 UI 패키지와 NOTICE에서 유지한다. 화면 세 상태는 수동 Orca 검증이고, 진행 중 요청 종료의 추가 Node 관찰은 독립 검토의 합성 탐침이다.
