# Artex 게시 리비전 보고서 설계와 인수 기록

작성 일시: 2026-11-26 16:04 KST (UTC+09:00)
수정 일시: 2026-11-26 16:30 KST (UTC+09:00)

기준은 `research/artex-ui-integration`의 `6d55faf`다. [연동 계획의 3단계](artex-ui-integration-plan.md#구현-순서와-완료-기준), [조회 조사](artex-ui-integration-survey.md), [1단계](artex-readonly-stage1.md)와 [2단계](artex-ui-stage2.md) 검토 기록을 적용한다.

## 설계

- 게시자는 `app._write_engine_reports` 초기 보고서, `RunDB.publish_summary` 대체 요약, `TrafficReporter` 후속 보고서, `SettlementStore.correct → publish_correction` 정정이다. SQLite가 불변 리비전의 두 형식을 보관하고 Python이 해당 바이트를 제공한다. Next는 고정 경로를 중계한다. 운영자는 상세에서 리비전의 정산과 보고서를 읽고 별도 영역에서 현재 스냅샷을 본다.
- 실행 ID가 바뀌면 목록·선택·콘텐츠를 새로 구성한다. 목록은 `GET /api/runs/{id}/report/revisions`의 실행 ID와 고유한 정수 0–9999를 검증한다. 유효한 목록에서 가장 큰 번호를 먼저 보여 주며 0도 정상 선택이다. 빈 배열은 아직 게시된 보고서가 없다는 상태이고, 목록의 `readable: null`은 미검사 상태다.
- 선택한 `{n}`으로 `.../report/revisions/{n}/published/json`과 `.../published/markdown`을 병렬로 읽는다. 양쪽의 MIME과 `Content-Disposition`의 고정 실행·리비전 파일명을 대조한다. JSON의 실행 ID·리비전·스키마·정산이 유효할 때만 판정, 정산, Markdown을 같이 표시한다. 선택이 바뀌면 콘텐츠를 숨기고 기존 요청을 취소한다. 실행 ID·선택 번호 및 요청 수명에 묶어 늦은 성공과 오류를 무시한다. 최대 번호에는 조회 시점의 최신임을 명시한다.
- `revision_view._view`의 스키마 규칙을 적용한다. 0은 `base-harness-export-1`이고 내부 번호 생략은 0에서만 허용한다. 후속 보고서는 `base-harness-report-rev-1`이다. 이전 스키마를 유지하는 정정 리비전은 `base-harness-export-1`과 유효한 `settlement.parent`가 있어야 한다. JSON 정산의 ID·실행 ID 및 상태·종료 사유·목표 판정이 JSON 최상위와 일치해야 한다. `completed`는 `achieved` 또는 `incomplete`, `cancelled`·`failed`는 같은 판정만 허용한다. 달성은 충족된 정산이며 라운드 예산 소진을 허용하지 않는다. 선택한 JSON의 판정을 현재 실행 스냅샷과 독립적으로 표시한다.
- 보고서 영역은 스냅샷 응답과 독립적으로 조회한다. 상세 404에서는 현재 실행 상태를 찾을 수 없다고 안내한다. 목록이 있고 두 게시 요청이 모두 404 `run_not_found`이면 `GET /api/runs/{id}/report/revisions/{n}`의 등록된 구조화 기록을 확인한다. 구조화 기록을 찾으면 Markdown 게시본 부재와 기록 요약·발견 식별자·증거 상태를 보여 주며 성공 판정을 띄우지 않는다. 구조화 조회도 404이면 등록 기록을 찾을 수 없다고 표시한다.
- 두 게이트에 구조화 리비전의 정확한 GET 경로만 추가한다. 조회 전용 조립의 구조화 입력 한도는 기존 게시 한도와 같은 10 MiB다. 기존 루프백·Host·쿼리·메서드 검사를 유지한다. 게시 쌍의 한쪽이 실패하면 양쪽 콘텐츠를 숨긴다.
- 게시 경로의 `_prepare_served_export`는 JSON에 원본 참조 ID가 있거나 Markdown에 원본 참조 행이 있으면 `_saved_original_reference`를 통해 구조화 리더의 서명 검증을 호출한다. 정상 키와 없거나 다른 키의 422가 게시 쌍 모두에서 관찰됐다. 이는 공개 보존 영수증 검사이며 원본 내용 검증을 뜻하지 않는다. 영수증 오류 시 UI는 판정을 띄우지 않는다. [1단계 영수증 검증](artex-readonly-stage1.md#구현-검증)
- Artex `556495c`의 `ReportTab` 카드·로딩·본문 표현과 `Markdown`의 정적 요소 표현을 복사해 수정한다. `react-markdown`과 `remark-gfm`을 사용하고 원시 HTML을 건너뛴다. 링크는 텍스트로, 이미지는 대체 텍스트로 표현한다. 각주 컨테이너와 입력 컨트롤은 허용 요소에 없으며 코드 언어 class도 전달하지 않는다. DOM에 보고서의 URL 속성, 임의 스타일, Embed를 생성하지 않는다. [원본·변경·고지](../../web/NOTICE.md)에 근거를 기록한다.

| 공개 응답 | 화면 상태 |
| --- | --- |
| 200 빈 이력, 409 `run_not_finished` | 아직 게시 전. 현재 고정 게시 경로는 번호가 없을 때 404다. |
| 404 `revision_not_found`, 404 `run_not_found`, 게이트 404 `not_found` | 선택 번호 없음, 해당 실행의 보고서 기록 없음, 혹은 허용된 조회 경로 없음. 게시 쌍의 `run_not_found`만 구조화 대체 조회 조건이다. |
| 400 `validation_error`, 게이트 400 `invalid_query_param`·`invalid_request` | 요청 또는 읽기 검증 실패·한도 초과. 게시 경로에서 구체 원인을 나눌 수 없다. |
| 403, 410, 구조화 413 `export_too_large` | 접근 제한, 등록 파일 유실, 구조화 입력 한도 초과. |
| 409 `revision_identity_mismatch`, 422, 500 `invalid_export` | 검증 오류. 422 `original_reference_unverifiable`는 신뢰 공개키나 영수증 확인을 안내한다. |
| 500 `internal_error`, 501, 502, 503 | 조회 실패, 미구성, 게이트웨이 응답 실패, 저장소 일시 오류. |

## 인수 조건

| 계약과 소유자 | 확인할 결과 |
| --- | --- |
| 게시자와 조회 서버 | 분리한 합성 SQLite에서 초기·대체·후속·정정 형식을 대조한다. 정정 전후의 서로 다른 판정 및 두 형식의 게시 바이트를 원본·게이트웨이 응답에 대조하고, 읽기 전후 DB·파일 및 곁파일 목록을 비교한다. 맞는 키의 200과 키가 없거나 다른 경우의 게시 쌍 422를 대조한다. |
| UI 리비전과 판정 | 브라우저에서 최신 선택, 과거와 0, 빈 이력, 없는 번호, 조회·검증 오류와 현재·게시 판정 분리를 확인한다. SQLite 없이 매니페스트와 등록 JSON만 있는 옛 폴더에서 상세 404와 보고서 대체 읽기를 확인한다. HTTP 요청 기록에서 동일 실행·번호 두 개를 확인한다. |
| 전환과 실패 | 실제 루프백 중계에서 응답을 지연하고 형식 하나만 실패시킨다. 빠른 선택 뒤 오래된 콘텐츠나 성공 판정이 없으며, 늦게 도착한 응답을 무시한다. ID 전환도 같은 조건을 확인한다. |
| HTTP 및 렌더러 경계 | Host·GET과 리비전 정규 표기 검사를 유지하며 이벤트·트래픽·내보내기·변경 거부의 감사 기록과 DB 무변경을 확인한다. 정확히 10 MiB인 구조화 파일은 읽고 1바이트 초과는 413으로 거부한다. 한도를 빼는 음성 대조군에서 같은 시험이 실패해야 한다. Markdown 정상 표·목록·코드와 HTML·이미지·URL 억제를 실제 브라우저 DOM 및 다른 루프백 원점의 요청 기록으로 확인한다. |

## 설계 검토 기록

- Claude Code의 `039ff0a` 판정은 변경 요청, 필수 5건이다. Orca 작업 `task_266bb8df2aeb`, 메시지 `msg_735e4bb9bda1`이다. 옛 기록 404 문구·픽스처, 공개 오류 분류, 실제 게시 영수증 검증 호출 경로, 정정 스키마·정산 조건, 입력 상한 및 감사·게시자 대조를 보강했다.
- Claude Code의 `e2bd6d2` 설계 재검토는 승인, 필수 0건이다. Orca 작업 `task_9749369c7cec`, 메시지 `msg_cd82da6c6e9e`다. 기존 게시 경로가 구조화 조회의 영수증 검증을 사용함을 재확인하고 해당 지적을 철회했다. `test_reader_checks_original_receipt_with_pinned_public_key`에서 맞는 키의 200과 누락·불일치 키의 두 형식 422를 직접 확인했다.

## 구현 근거

- 상세의 [`ReportTab`](../../web/components/report-tab.js)은 고정 리비전 쌍을 함께 조회하며 [`report-view.mjs`](../../web/lib/report-view.mjs)가 형식·파일명·게시 정산을 검증한다. 스냅샷과 보고서를 독립적으로 요청한다. 보고서는 [`Markdown`](../../web/components/markdown.js)에서 표·목록·코드와 평문 링크·이미지 설명을 표시한다. Artex KO Plus 원본 경로, 커밋, blob과 라이선스를 [NOTICE](../../web/NOTICE.md)에 기록했다.
- Python의 [`LocalReadOnlyRunServer`](../../src/base_harness/server/readonly.py)와 [Next 게이트](../../web/server.mjs)에 구조화 리비전 GET 허용 경로를 추가했다. [`read_runs.main`](../../src/base_harness/read_runs.py)이 독립 구조화 로더의 입력 상한을 기존 서버 게시 상한과 맞춘다. [1단계의 로컬 서버 시작 절차](artex-readonly-stage1.md)를 사용해 `/runs`에서 실행을 열면 상세 스냅샷 아래에 게시 보고서가 표시된다.

## 검증 기록

실행 환경은 로컬 Python 3.12, Node 26.13.1, Next 16.2.9, Orca 내장 브라우저다. 게시에는 합성 입력과 `ScriptedEngine`을 사용했다. HTTP는 임시 디렉터리의 분리 SQLite와 루프백 서버만 읽었다. 실제 외부 대상·모델 검증은 범위 밖이다.

| 실행 | 관찰 |
| --- | --- |
| `NEXT_TELEMETRY_DISABLED=1 npm --prefix web run build` | 정적 빌드 성공. |
| `node --test web/test/report-view.test.mjs` | 2건 통과. 목록·정산의 정체성, 정정 스키마, 리비전 0, 잘못된 판정·정산 조합을 검사했다. |
| `uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider`에 `tests/test_artex_published_report.py`, `tests/test_artex_run_navigation.py`, `tests/test_read_runs.py`, `tests/test_architecture.py`, `tests/test_server.py`, `tests/test_revision_views.py`, `tests/test_revision_exports.py`, `tests/test_original_preservation.py`, `tests/test_run_db_cli.py`, `tests/test_portable_run.py`와 `-k 'not test_server_full_lifecycle_events_artifacts_and_exports'` 적용 | 103건 통과, 기존 실패 1건 제외. 제외한 테스트는 `_CallableModel`에 기본 모델 교환 캡처가 적용돼 첫 플래너 라운드 전에 `model_exchange_capture_failed`를 게시한다. 이번 변경에서 해당 픽스처를 수정하지 않았다. |
| `tests/test_artex_published_report.py`의 분리 SQLite 및 구조화 파일 | 초기·대체·후속·정정의 저장된 JSON·Markdown을 Python과 Next에서 읽어 DB를 분리하기 전에 확보한 게시 바이트에 대조했다. 옛 파일, 없는 파일, 없는 번호, 빈 이력을 대조했다. 거부된 경로의 감사 행과 DB·파일 무변경을 확인했다. 10 MiB는 200, 1바이트 초과는 413이었다. 임시 소스 사본에서 구조화 입력 상한을 제거하면 같은 시험이 200을 받아 실패했다. |
| `PYTHONPATH="$PWD/src:$PWD/tests" uv run --offline python tests/support/artex_stage3_browser.py --orca /home/ctype/.orca/cli/bin/orca` | 실제 상세에서 현재 달성·리비전 0 미달·정정 리비전 달성을 확인했다. 옛 기록의 현재 상태 404 및 구조화 표시와 두 형식 중 하나가 실패할 때의 숨김을 확인했다. 리비전 전환 취소, 취소가 무시된 경우의 늦은 200·503, 실행 ID 전환 뒤 지연 응답을 확인했다. Markdown에서 표·목록·코드가 표시됐고 원격 리소스를 싣는 DOM 속성과 별도 시험용 루프백 원점 수신 요청은 0건이었다. |
| `PYTHONPATH="$PWD/src:$PWD/tests" uv run --offline python tests/support/artex_stage2_browser.py --orca /home/ctype/.orca/cli/bin/orca` | 기존 목록·스냅샷, 상세 이동·응답 순서, 조회 중 파일 무변경 재검증 통과. |
| `.venv/bin/ruff check`에 변경한 Python 제품·검증 파일 지정, `git diff --check` | 위반 0건. |

## 구현 독립 검토

Claude Code가 `492de00b085f4c482f80c605c3fb985382d97531`의 구현을 변경 전 `6d55faf`와 승인 설계 `e2bd6d2`에 대조해 **승인, 필수 지적 0건**으로 판정했다. Orca 작업은 `task_3061d2743a9b`, 실행은 `ctx_40c81df47340`, 회신은 `msg_624c7f8e49f0`이다. 검토자는 커밋에서 별도 사본을 빌드해 HTTP 12건과 2·3단계 브라우저 검사를 통과했다. Python 회귀 103건, Node 2건, 상한 제거 대조 결과도 재현했다. 제외한 한 테스트는 변경 전 `6d55faf` 사본에서도 같은 실패를 재현했다. Artex 원본의 두 blob, 기존 게시 영수증 검증 경로, 정산 필드와 스키마 호환을 확인했다.

비필수 관찰은 검증 범위로 기록했다. 승인된 제품 커밋에는 그에 따른 변경을 추가하지 않았다.

- 두 게이트의 감사 코드는 집합으로 대조했다. 이벤트·트래픽·내보내기 등 개별 거부의 감사 행은 요청별로 짝짓지 않았다.
- 렌더러가 Markdown 코드의 언어 클래스를 제거함을 소스로 확인했다. 브라우저 DOM 검사에는 `class`를 포함하지 않았다.
- 10 MiB 입력 경계는 공백으로 채운 유효 JSON으로 확인했다. 본문이 10 MiB인 구조화 파일을 풀었을 때의 응답 크기와 Next의 16 MiB 상한은 함께 시험하지 않았다. 응답이 해당 상한을 넘으면 게이트에서 502가 반환된다.
- 브라우저 부분 실패는 Markdown 단독 실패를 사용했다. JSON 단독 실패가 같은 분기를 거치는지는 소스로 확인했다.
