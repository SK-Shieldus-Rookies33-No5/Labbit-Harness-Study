# Artex KO Plus 조회 UI와 base harness 공개 결과 API 연동 조사

작성 일시: 2026-11-26 14:52 KST (UTC+09:00)

이 체크아웃에는 **게시된 실행을 조회할 HTTP API가 있다. Artex 화면에서 이 API를 호출하는 연결과 모델 없이 기동하는 조회 전용 서비스는 아직 구현되지 않았다.** 별도 Python 프로세스에서 합성 DB의 알려진 ID로 상세와 과거 게시본을 읽었고, 같은 DB를 명시적으로 마운트해야 목록에 나타나는 것을 확인했다.

## 조사 기준

- 하네스는 `research/artex-ui-integration`의 `1da9d47`이다. 시작 시 작업 트리는 깨끗했고 upstream 설정은 없었다. 로컬의 `origin/dev/integration` 추적 참조 `b2373cb`보다 1커밋 앞서 있으며 그 차이는 연동 계획 문서 한 파일이다.
- Artex 원본은 `/home/ctype/workspace/LLM-Scanner/artex-ko-plus`의 `main` `556495c`다. 로컬 `origin/main`과 같고 추적되지 않은 기존 `.codegraph/`가 있었다. Artex는 CodeGraph를 먼저 탐색한 뒤 체크아웃의 소스와 Git 이력을 확인했다. 인덱스 추출기 버전 차이 경고가 있었으며, 하네스 루트에는 인덱스가 없었다. 두 저장소에 인덱싱 작업을 수행하지 않았다.
- 보강 계획의 검토 기록에는 초안 SHA-256 `7121ebf1b383099d6b26be5718f307fb94b61deab80a8b9c2774960abd14182b`에 대한 Claude Code 조건부 승인과 Orca 작업 `task_0dda1e1768d3`가 있다. 조사에서는 조회 서버 조립, 업스트림 직접 접근 제한, 파일별 출처·고지라는 세 지적을 각자의 실제 코드에 대조했다. 검토 기록의 승인 범위는 초안 설계다. [보강 계획과 검토 기록](artex-ui-integration-plan.md#독립-검토-기록)

## 화면별 데이터 의존성 — 정적 확인

아래 Artex 경로는 해당 저장소의 루트 기준이다. 표에서 `_tabs/`는 `web/src/app/(main)/function/tasks/detail/_tabs/`를 가리킨다. 화면은 `web/src/lib/api.ts:http` 등을 통해 같은 출처의 `/api`를 호출한다. `web/next.config.mjs`의 일반 Next 개발 구성은 `AUTOPENTEST_API` 또는 기본 `http://localhost:8787`의 Go 서버로 `/api/:path*` 전체를 전달한다. `NEXT_EXPORT=1`은 정적 출력이고, `NEXT_PUBLIC_MOCK=1`은 여기서 다루는 요청을 모의 응답으로 돌린다. `web/src/proxy.ts:proxy`는 페이지의 `artex_token` 쿠키를 확인하고 `(main)/layout.tsx:Layout`도 클라이언트 인증을 확인한다. `http`는 저장된 bearer를 보내고 401에서 로그인으로 이동한다. 새 서비스에 주소만 바꿔 연결하려면 경로, 데이터 형식, 인증 흐름이 모두 걸린다.

| 화면 | Artex에서 읽는 자료와 생산자 | 하네스에서 대응하는 공개 자료 |
| --- | --- | --- |
| 대시보드 | `web/src/app/(main)/dashboard/page.tsx:DashboardPage`는 `lib/defensive-api.ts:aegisApi.overview`의 `/api/aegis/overview`와 `lib/hunting-api.ts:huntingApi.list`의 `/api/defensive/hunts`를 읽는다. Aegis 요약과 헌팅 이력이다. | 첫 화면에 필요한 실행은 `GET /runs`의 `runs[]`로 구성할 수 있다. Aegis 집계와 헌팅 데이터는 이번 공개 API에 대응하지 않는다. |
| 작업 목록 | `web/src/app/(main)/function/tasks/page.tsx:TasksPage`는 `api.tasks()`, `api.taskCategories()`와 보관 목록을 읽는다. `server/server.go:listTasks`가 작업 관리자 및 PostgreSQL 통계를 합쳐 `{tasks, active}`를 만든다. 행은 인코딩된 `/function/tasks/detail?id=…`로 연결되고 화면에는 작업 제어·편집도 있다. | `GET /runs`는 `{runs, total}`이고 상태 필터만 있다. Artex의 `TaskStatus`(`done`, `paused` 등)와 하네스 수명주기를 직접 대응시키기 어렵다. 실행 ID는 선행 0을 포함해 문자열로 보존한다. 알려지지 않은 상태는 판정으로 해석하지 않고 별도 표시한다. |
| 작업 상세·개요 | `web/src/app/(main)/function/tasks/detail/page.tsx:TaskDetailPage`의 내부 컴포넌트 `TaskDetailInner`가 URL의 `id`를 읽어 `api.task(id)`, `api.stats(id)`를 폴링한다. `_tabs/overview-tab.tsx`는 의도, 발견, 토큰, 범위, 목표, 제약도 읽고 일부를 편집한다. | `GET /runs/{id}`에서 `is_terminal`, `status`, `stop_reason`, 진행 카운터 및 정산을 읽는다. 현재 결과는 `/result`, 탐색 상태는 `/state`에 있다. 첫 상세 화면에는 실행 수명주기와 종료 사유를 사용하고, 선택한 보고서의 목표 달성 판정은 그 리비전 JSON에서 읽는다. |
| 보고서·발견 | `_tabs/report-tab.tsx:ReportTab`이 `api.report(taskId)`의 `/api/report?task=…` 텍스트를 `Markdown`에 넘긴다. `server/server.go:getReport`는 요청 시점의 발견과 자산 수, `time.Now()`로 Markdown을 렌더링한다. `web/src/app/(main)/function/findings/page.tsx:FindingsPage`는 별도의 페이징·그룹·자산·재검증 상태 API를 읽는다. | `/report/revisions`에서 번호를 고르고 `/{n}/published/json`과 `/{n}/published/markdown`을 같은 번호로 읽는다. 선택 리비전의 구조화된 발견·증거 상태와 개별 인용은 `/{n}`, `/{n}/items/{vulnerability_id}`에서 확인할 수 있다. |
| 활동·세션 | `_tabs/broadcast-tab.tsx:BroadcastTab`은 `api.explorationNodes`로 노드를 페이지 조회한다. `_tabs/sessions-tab.tsx:SessionsTab`은 `activityHistory`, `mainSessions`, `intentsPage`와 `/api/exploration/activity/stream?task=…&since=…`로 세션 이력·SSE를 합친다. `api.ts:sseUrl`은 SSE 주소에 Artex 토큰을 쿼리로 붙일 수 있다. | `/events`의 `next_cursor`를 `after_seq`로 넘기는 공개 이벤트다. `/events/stream`은 이벤트 이름과 `id: <seq>`를 내보내고 `stream_end` 또는 `stream_timeout`으로 끝난다. 공개 `worker_event`에는 종류와 식별 정보가 남으므로 Artex 대화 세션을 채울 자료는 없다. |
| HTTP 트래픽 | `web/src/app/(main)/function/traffic/page.tsx:TrafficPage`는 `api.traffic`, `trafficHosts`, `trafficExchange`로 호스트, 페이지 및 요청·응답을 읽고 삭제·증거 연결 UI도 제공한다. | 이후 단계의 `/runs/{id}/traffic`는 실행 단위 마스킹 자료다. `search.as_of_seq`를 다음 `offset` 요청에 넘긴다. 정상 0건, `storage: not_configured`, `coverage: scan_limited`와 `matched_total: null`, 저장소 읽기 오류, 503 경합을 각각 처리해야 한다. |

Artex의 `/api/offensive/.../runs` 문자열도 확인했다. `web/src/lib/diagnostic-api.ts`의 클라이언트와 `server/offensive_diagnostics.go:registerOffensiveDiagnostics`는 별도 진단 실행기 계약이다. 현재 `server/server.go`의 등록은 `/api/offensive`와 하위 경로를 `retiredOffensiveAssessment`로 넘긴다. 이 이름 충돌에서 하네스 연동 근거는 찾지 못했다. 하네스에는 추적된 `web/` 앱이나 프런트엔드 프록시가 없다.

## 목록, 과거 리비전, 별도 CLI 프로세스

| 범위 | 정적 확인 및 화면에 미치는 영향 |
| --- | --- |
| 목록과 상세 | `RunManager.list_runs`는 같은 관리자의 `_runs`와 명시적으로 등록한 `_archives`만 모아 반환한다. 설정한 출력 루트는 순회하지 않는다. 반면 `get_snapshot`은 메모리에 없을 때 `archive`를 통해 `<out_dir>/<run_id>/run.sqlite3`를 열며, `mount_archive`는 파일명이 바뀐 사본도 내부 ID로 등록한다. `_handle_list_runs`는 `status`만 받는다. 빈 배열은 정상 응답이다. 등록 DB 하나의 복원이 실패하면 목록 조립에도 예외가 전파되므로 부분 목록을 보장하지 않는다. |
| CLI 생산자 | `run_plan.py:run_experiment`는 실험의 `output.dir` 또는 `--out-dir`로 관리자를 만들고 실행한 뒤 `finally`에서 종료한다. 다른 프로세스의 조회 서버는 메모리 등록·대기열·취소 상태를 공유하지 않는다. 운영자는 CLI가 출력한 ID와 신뢰하는 출력 루트를 사용해 게시 완료 DB를 직접 찾거나 시작 시 백업 DB를 등록해야 한다. `run-worker`의 단일 워커·스캔 실행은 이 반복 실행 DB 계약에 포함되지 않는다. |
| 존재하는 DB와 진행 상태 | 별도 프로세스의 `get_snapshot`은 `RunDB.result`로 게시 결과를 복원한다. 초기화됐으나 첫 게시 전인 DB에는 이벤트가 있더라도 정상 상세를 구성할 공개 보고서가 없다. `get_events`는 알려진 ID의 DB에서 페이지를 읽을 수 있지만, SSE 핸들러는 스트림을 열기 전에 `get_snapshot`을 호출한다. 따라서 파일 존재나 페이지 조회 가능성만으로 별도 CLI의 라이브 상태와 SSE 지원을 약속할 수 없다. 실행 중 사본은 SQLite backup으로 만든다. |
| ID 경계 | HTTP는 최대 64자의 ASCII 영숫자 시작 ID 및 `._-`를 허용하고 `..`와 인코딩된 슬래시·역슬래시·NUL을 거부한다. 반면 관리자 등록·아카이브 탐색 정규식은 최대 128자다. `run-plan`은 최대 64자의 실험 이름에 하이픈과 8자리 접미사를 붙이므로 56–64자 이름에서 HTTP 범위를 넘는 ID를 만들 수 있다. 단계 1에서 생성·조회 ID의 호환 범위와 기존 DB를 여는 방법을 정해야 한다. |
| 게시본과 구조화된 과거 기록 | `RunManager.read_report_revision`과 `load_revision_view`는 DB 이력을 우선 읽고 DB가 없으면 `revisions/report.history.json`과 등록된 옛 JSON을 읽는다. 목록의 `registered: true`, `readable: null`은 등록 확인만 뜻한다. 옛 형식만 있으면 상세가 404여도 구조화된 리비전은 읽힐 수 있다. `/published/{format}`은 SQLite 게시본을 요구하며, 등록된 옛 JSON을 Markdown으로 재생성하지 않는다. |
| 정산과 바이트 | 게시자가 `public_reports`에 메타데이터와 JSON·Markdown BLOB을 함께 넣는다. `RunDB.result`는 과거 리비전에서 그 보고서가 가리키는 정산 ID로 복원한다. `_send_published`는 같은 번호의 결과로 공개 출력 검사를 하고 통과한 원래 바이트를 반환한다. `/exports/{json\|markdown}`는 최신 head를 따라가므로 두 요청 사이에 head가 변할 수 있다. `/report/revisions/{n}/exports/json`은 인용 추적 JSON이다. 리비전 0의 초기 JSON은 경로와 이력으로 번호를 식별하며 본문에 숫자 `revision`이 항상 있는 계약이 아니다. |

정적 근거는 `RunManager.list_runs/get_snapshot/archive/mount_archive/get_events/read_report_revision`, `run_experiment/_run_lifecycle`, `RunDB.report/result`, `load_revision_view`, `_RunHttpHandler._dispatch/_send_published`다. [관리자](../../src/base_harness/engine/manager.py) · [실험 CLI](../../src/base_harness/run_plan.py) · [SQLite 보존](../../src/base_harness/run_db.py) · [리비전 읽기](../../src/base_harness/report/revision_view.py) · [HTTP 라우팅](../../src/base_harness/server/api.py)

정산 작성자인 엔진과 `SettlementStore`가 판정을 보존하고, 초기 보고서 작성기와 `TrafficReporter` 또는 정정 경로가 그 판정과 인용을 게시본에 기록한다. 조회 서버는 공개 사본을 검증해 제공하며 운영자는 선택한 리비전의 `settlement`와 `objective_outcome`을 읽는다. 실행 상세의 `completed`는 수명주기이며 보고서의 `achieved`와 별개다. 둘 중 한 게시 형식의 조회가 실패하면 UI는 성공 배지를 유보한다. 공개 구조화 뷰는 등록 파일 유실 410, 경로 위반 403, 식별자 불일치 409, 검증 실패 422를 구분한다. 게시 바이트 경로는 번호 부재 404 `revision_not_found`, 초기 게시 전 최신 요청 409 `run_not_finished`, 기본 10 MiB 한도 초과 400 `validation_error`, 공개 출력 재검증 실패 500 `invalid_export`를 낼 수 있다. 일반 500 `internal_error`나 읽기 구성 미비 501도 별도로 표시할 필요가 있다. [HTTP 계약](../api/server.md) · [게시 데이터 복원 계약](portable-run-storage.md)

## 조회 전용 진입점의 공백 — 정적 확인

- `pyproject.toml`의 명령은 `run-worker`와 `run-plan`이다. `python -m base_harness.run_db_cli`의 `summary`, `events`, `revisions`, `export`는 지정한 단일 SQLite 사본을 읽는 기존 콘솔 경로다. WAL·SHM·저널이 곁에 있는 사본은 거부한다. HTTP 기동·종료, 목록 조립 또는 두 프로세스 간 공유 기능은 없다. [패키지 진입점](../../pyproject.toml) · [DB CLI](../../src/base_harness/run_db_cli.py)
- `LocalRunServer.start/close`에 서버 수명주기 도구는 있다. `Harness.create_manager`는 `_load_history`, `load_revision_view`, 트래픽 조회와 함께 엔진 factory 및 보고서 변경·재검증·내보내기 콜백도 연결한다. `Harness.__init__`의 기본 모델은 `OpenAICompatClient`다. 운영 진입점에는 모델과 도구 초기화를 피해 읽기 콜백만 연결하는 조립, 실제 출력 루트·시작 시 마운트 지정, 종료 시 소유권 정리가 필요하다. `RunManager.start_run`은 factory 호출 전에 실행을 등록하므로 예외를 던지는 factory만으로 변경 차단을 증명할 수 없다. [조립 코드](../../src/base_harness/app.py) · [실행 등록](../../src/base_harness/engine/manager.py)
- `ServerConfig`의 기본 bind는 `127.0.0.1`이다. 기본값을 그대로 써도 `_dispatch`는 요청 `Host`를 검사하지 않으며 실행 시작, 취소, 보고서 갱신 및 재검증 POST를 라우팅한다. 일부 내보내기 GET도 CSV·ZIP 또는 리비전 인용 추적 파일을 생성한다. 서버 직접 접근과 Next 양쪽에서 허용 Host·경로·메서드를 분배 전에 검증해야 한다. 단계 1 인수에서는 각 경계의 거부 응답과 실행 등록·DB·파일 부작용을 함께 확인해야 한다. Next 쪽의 고정 루프백 업스트림, 경로별 쿼리 전달, 리다이렉트 정책과 오류 분리도 구현 대상이다. [서버 설정과 라우트](../../src/base_harness/server/api.py) · [인용 추적 파일 게시](../../src/base_harness/report/revision_export.py)
- 보존 영수증이 포함된 리비전을 조회하려면 운영자가 신뢰하는 32바이트 Ed25519 공개키를 `load_revision_view`에 고정해야 한다. 기존 조립의 입력은 `Harness(original_receipt_public_key=…)`다. `revision_view._view`는 검증 실패를 422 `original_reference_unverifiable`로 반환한다. `_send_published`도 영수증을 포함한 게시본의 공개 출력 검사에서 이 구조화 조회를 호출한다. 신뢰 키가 빠진 경우 이 422가 게시 JSON·Markdown에도 전달된다. 보고서가 공개 출력 검사 자체를 통과하지 못하면 500 `invalid_export`가 반환될 수 있다. 원본 보관소와 비공개 키는 원본 관리자 소유이며 조회 서버에는 신뢰 공개키만 필요하다. [리비전 검사](../../src/base_harness/report/revision_view.py) · [게시본 검사](../../src/base_harness/server/api.py)

## 재사용 후보 파일과 출처 — 정적 확인

후보는 모두 Artex `556495c`의 파일이다. 괄호 안은 해당 경로의 마지막 변경 커밋이다. 루트 `README.md`는 ARTEX → artex-ko → AegisLoop 계보와 AGPL-3.0 배포를 명시한다. 루트 `LICENSE`는 AGPL-3.0 전문이고 `web/LICENSE`(`558e60e`)는 Mohammed Arham Khan의 2024년 MIT 고지다. `web/components.json`의 shadcn 설정과 단일 초기 커밋에 포함됐다는 사실로는 개별 파일의 원본과 수정분 범위를 확정하기 어렵다. MIT 출처가 확인된 사본에는 저작권·허가문을 보존하고, Artex 계보에서 가져오는 파일에는 해당 저작권·AGPL 배포 조건과 하네스 배치 시의 적용 범위를 별도로 확인해야 한다. 아래 후보의 파일별 라이선스 귀속은 미확정이다.

| Artex 후보 파일 | 가져올 수 있는 표현과 확인할 출처·의존성 |
| --- | --- |
| `web/src/components/ui/table.tsx` (`558e60e`) | `Table`, `TableRow` 등의 표 표현. `cn`과 테마 토큰이 필요하다. shadcn 원형과 포크 변경을 대조해야 한다. |
| `web/src/components/ui/card.tsx` (`558e60e`) | `Card`, `CardHeader`, `CardContent`. `cn`과 카드 토큰이 필요하다. 동일한 출처 대조가 필요하다. |
| `web/src/components/ui/badge.tsx` (`558e60e`) | `Badge/badgeVariants`는 범용 배지 표현이다. `radix-ui`, `class-variance-authority`, `cn`이 필요하고 파일 귀속을 확인해야 한다. |
| `web/src/components/ui/skeleton.tsx` (`558e60e`) | `Skeleton`의 로딩 표현. 테마 토큰과 템플릿 원형을 확인해야 한다. |
| `web/src/lib/utils.ts` (`558e60e`) | `cn`은 `clsx`와 `tailwind-merge`를 사용한다. 보고서 탭은 `copyText`도 쓴다. 필요한 함수의 출처를 확인해야 한다. |
| `web/src/components/markdown.tsx` (`558e60e`) | `Markdown`의 표·코드 서식과 `react-markdown`·`remark-gfm` 조합. 원시 HTML 활성화 플러그인은 보이지 않으며, 이미지 자동 로딩과 링크 대상의 별도 제한은 없다. 렌더러 코드의 출처와 안전 설정을 먼저 확인한다. |
| `web/src/components/status-badge.tsx` (`558e60e`) | `StatusBadge`의 색상 표현. `next-intl` 번역과 `statusMeta`에 의존한다. 파일 출처와 표현 재사용 범위를 확인한다. |
| `web/src/lib/status.ts` (`558e60e`) | `statusMeta`와 `toneClasses`. Artex 작업 상태와 번역 키를 포함한다. 하네스 수명주기와 목표 판정 매핑은 공개 계약으로 작성한다. |
| `web/src/components/table-pagination.tsx` (`558e60e`) | `TablePagination`은 번역과 `Button`, `Pagination`, `Select`를 함께 사용한다. 첫 실행 목록은 페이지 계약이 없으므로 이 구성의 필요성과 하위 파일 출처는 후속 범위로 남는다. |
| `web/src/app/globals.css` (`558e60e`) | 색상 변수와 테마 표현 참고. 전역 규칙·테마 프리셋의 출처와 필요한 범위를 확인한다. |
| `web/src/app/layout.tsx` (`558e60e`) | `RootLayout`의 문서 언어와 테마 초기화 참고. 환경 설정, 폰트, 저장소 제공자 의존성까지 복사할지는 미정이다. |
| `web/src/i18n/config.ts` (`558e60e`) | `DEFAULT_LOCALE = "ko"`, `resolveLocale` 참고. 한국어 단일 앱에서 이 구성의 필요성과 출처는 미정이다. |
| `web/src/i18n/request.ts` (`558e60e`) | `getRequestConfig`의 메시지 로딩 방식 참고. `next-intl` 도입 시 파일 및 메시지 출처를 확인한다. |
| `web/messages/ko.json` (`67d8af9`) | `tasksPage`, `taskDetail.report`, `status`, `traffic`의 한국어 용어 참고. 원본·한국어판·후속 번역 기여를 파일에서 구분할 수 없어 첫 화면 문구는 독립 작성이 가능한 범위다. |
| `web/src/app/(main)/function/tasks/page.tsx` (`558e60e`) | `TasksPage` 목록 배치 참고. 생성·일괄 제어·보관 동작과 Go DTO가 섞여 있으며 목록 UI를 독립적으로 작성할 수 있다. |
| `web/src/app/(main)/function/tasks/detail/page.tsx` (`558e60e`) | `TaskDetailPage`의 URL 진입 및 탭 배치 참고. Go 조회·제어 및 세션 UI에 의존한다. |
| `web/src/app/(main)/function/tasks/detail/_tabs/report-tab.tsx` (`558e60e`) | `ReportTab`의 로딩·오류·복사 표현 참고. Go Markdown 단일 조회에 의존하며 리비전 선택과 정산은 새로 필요하다. |

Artex `web/package.json`·`web/package-lock.json`과 `Dockerfile.local`에는 Next 16 계열, 의존성 잠금 파일, Node 22 빌드 사례가 있다. 계획한 새 앱의 Node 지원 범위, 최소 의존성, 잠금 파일은 아직 없다. 이 조사에서 원본 파일이나 자산을 가져오지 않았다.

## 관찰 결과와 기존 검증 범위

실행 환경은 이 워크트리의 `src`, 인접 하네스 가상환경의 Python 3.12.14·SQLite 3.53.1·pytest 9.2.0이다. `base_harness.__file__`로 현재 워크트리 소스가 로드되는 것을 확인했다. 테스트의 합성 엔진·관리자는 외부 대상이나 모델을 호출하지 않는다. 실제 HTTP는 조회 서버의 루프백 소켓만 사용했다.

| 실행한 근거 | 관찰 결과 |
| --- | --- |
| `tests/test_reporter_workflow.py:stack/ScriptedEngine` 기반 보고서·트래픽 선택 사례 | 합성 트래픽을 SQLite에 직접 넣은 뒤 로컬 HTTP에서 첫 개정과 이력 증가, `as_of_seq` 고정 페이지, 검색 한도·저장소 상태 분리, JSON·Markdown 오염 시 500 `invalid_export`와 오염 표시 미노출을 확인했다. |
| `tests/test_revision_views.py:disk/restarted` 및 같은 합성 엔진 | 옛 등록 파일만으로 리비전과 인용을 읽었다. 등록 목록의 미검사 표시, 파일 유실·손상·식별자 불일치의 오류 응답과 파일 내용·수정 시각 보존을 확인했다. 새 관리자에서 과거 리비전의 인용에 다음 리비전의 자료가 섞이지 않았다. |
| `tests/test_run_db_cli.py:archive` | 새 CLI 프로세스가 임의 이름 DB를 읽고 고정된 JSON·Markdown 기대값과 같은 바이트를 출력했다. 청크 이벤트, 파일 불변성, 잘못된 요청과 SQLite 곁파일 거부도 확인했다. |
| `test_original_to_public_revision_restart_and_separate_recovery`, `test_written_revision_and_restart_no_latest_or_db`, `test_sse_continuous_backlog_respects_absolute_stream_deadline` | 신뢰 공개키가 없는 재기동에서 구조화 뷰가 422를 반환했다. 인용 추적 출력과 게시본은 별도 경로이며, 합성 이벤트가 계속 쌓여도 서버는 시간 제한 시 `stream_timeout`과 커서를 보냈다. |
| 임시 별도 프로세스에서 공개 HTTP 조회 | `ScriptedEngine`으로 `001-fixture`를 게시하고 `v-a`를 결합한 후 `SettlementStore.correct`로 두 판정을 게시했다. 원본의 1–3번 JSON·Markdown 바이트를 기대값으로 먼저 저장하고, 백업 둘을 만든 뒤 원본 디렉터리를 다른 위치로 옮겼다. 다른 작업 디렉터리의 새 Python 프로세스에서 `GET /runs`는 200·0건, 알려진 ID의 상세는 200·`completed/incomplete`, 리비전은 0–3·`run_loaded: false`였다. 1–3번의 두 형식이 원래 바이트와 일치했다. 2번은 `achieved`, 3번과 현재 상세는 `incomplete`였다. 1번 인용은 `tx-a`의 코드포인트 0–7이었고 이벤트 페이지는 커서 이후로 진행했다. 임의 이름 사본을 마운트하자 목록이 1건이 됐다. 두 백업과 읽기 루트의 파일 명단, SHA-256, 수정 시각이 조회 전후 일치했다. |
| 기존 영수증·옛 등록 픽스처를 재사용한 루프백 조회 | 영수증이 있는 1번은 신뢰 키가 있으면 구조화 뷰와 게시 JSON·Markdown 모두 200이었다. 키를 빼고 서버를 다시 조립하니 세 응답 모두 422 `original_reference_unverifiable`였다. 옛 파일만 있는 `disk`는 실행 상세 404, 리비전 목록 200, 구조화 뷰 200, 고정 Markdown 404였다. |
| 같은 별도 프로세스의 경계 응답 | 초기화만 한 `pending` DB는 상세 500 `internal_error`, 최신 JSON 409 `run_not_finished`, 0번 게시 JSON 404 `revision_not_found`였다. 외부 이름을 담은 `Host: foreign.invalid` 헤더로 루프백의 `GET /runs`에 접속했을 때 200이었고, 빈 객체를 보낸 `POST /runs`는 메서드 거부 대신 본문 검증 400 `invalid_request`였다. 유효한 실행 시작은 요청하지 않았다. |

저장소 루트에서 다음 명령을 실행했다. 첫 명령은 31개 통과·46개 제외, 두 번째 명령은 3개 통과였다.

```sh
SURVEY_PYTHON=/home/ctype/workspace/LLM-Scanner/base-harness/.venv/bin/python
PYTHONPATH="$PWD/src" "$SURVEY_PYTHON" -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_run_db_cli.py tests/test_revision_views.py tests/test_reporter_workflow.py \
  -k 'test_run_db_cli or test_revision_views or test_report_workflow_end_to_end_over_http or test_served_publication_rechecks_redaction or test_audit_sql_pages_and_report_candidate_metadata or test_missing_empty_corrupt_and_response_only_audit_states or test_audit_search_boundaries_and_readonly_snapshot'
PYTHONPATH="$PWD/src" "$SURVEY_PYTHON" -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_original_preservation.py::test_original_to_public_revision_restart_and_separate_recovery \
  tests/test_revision_exports.py::test_written_revision_and_restart_no_latest_or_db \
  tests/test_server.py::test_sse_continuous_backlog_respects_absolute_stream_deadline
```

`tests/test_portable_run.py:test_portable_standalone_and_live_backup/test_correct_copied_archive_after_restart`는 스크립트 모델로 생산한 기록에 대해 옮긴 DB의 과거 바이트, 인용 참조, 정정 후 이전 head를 검사하는 기존 인수 사례다. 이번에는 소스만 확인하고 모델 경로 대신 위 합성 엔진과 별도 HTTP 프로세스를 사용했다. Artex `web/src/lib/mock/{enabled,handler,data}.ts`와 `api.ts:mockReport`의 데모 데이터, `web/src/lib/activity-merge.test.mjs`의 활동 병합 테스트도 소스만 확인했다. 이 픽스처의 대상은 Artex 계약이다.

이번 검증 범위는 합성·분리된 DB와 하네스 로컬 HTTP 조회까지다. 실제 CLI 생산자와 조회 서버의 동시 실행, 브라우저 요청·화면·새로고침·늦게 도착한 응답 처리, Next 프록시를 통한 요청 및 업스트림 직접 접근 거부, SSE 재연결·탭 종료와 전체 테스트 모음은 미검증이다. 단계 0에서 후보 파일의 고지·의존성을 확정하고, 단계 1에서 두 HTTP 경계와 모델 없는 기동을 구현·검증해야 단계 2–3의 화면 인수를 진행할 수 있다.
