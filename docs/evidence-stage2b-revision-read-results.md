# 2B 저장 리비전 직접 조회 검증

작성 일시: 2026-11-23 14:22 KST (UTC+09:00)
수정 일시: 2026-11-23 14:23 KST (UTC+09:00)

두 GET은 실행 디렉터리의 `revisions/report.history.json`에서 번호를 찾고 같은 디렉터리의 등록된 `run-report-rev-NNNN.json`을 연다. 매니저는 메모리에 등록된 실행의 디렉터리 또는 재시작 시 기준 디렉터리 바로 아래의 실행 ID로 위치를 결정한다. 실행 상태를 다시 등록하지 않는다. 파일을 옮긴 과거 절대 경로는 로컬의 정규 이름으로 해석한다. 디렉터리와 파일을 구성요소별로 열 때 심볼릭 링크를 거부한다.

| 인수 기준 | 합성 입력과 관찰 결과 |
|---|---|
| AC2B-1 | 실보고서 작성 경로에서 A를 등록하고 다음 리비전에 B의 인용을 추가했다. 첫 JSON의 바이트와 첫 GET 응답이 동일했다. B는 첫 항목에서 스냅샷 0개, 다음 항목에서 `tx-b`의 검증된 인용 1개였다. A의 저장된 구간은 다음 리비전에도 보존됐다. |
| AC2B-2 | 합성 DB와 sidecar를 제거하고 같은 기준 디렉터리에 새 매니저를 만들었다. 실행 상태 GET은 404, 리비전 목록·본문·항목은 200과 `run_loaded=false`였다. 조회 중 TrafficStore 생성, SQLite 연결, WAL 사본 준비·파일 복사, 최신 결과·상태 접근을 각각 계측해 모두 0회임을 단언했다. 전체 fixture의 파일 목록·내용·mtime도 같았다. |
| AC2B-3 | 숫자·쿼리 오류 400, 미등록 번호·항목 404, 등록 파일 소실 410, 파싱·구조·스키마 오류 422, 본문 ID 불일치 409, 타 실행 증거 500을 확인했다. run·revisions 디렉터리 및 이력·본문 파일 위치의 링크, 상위 경로·다른 디렉터리·원시 로그 등록은 403이었다. 목록에서 손상 항목의 상세 오류도 확인했다. |
| AC2B-4 | 같은 한글·이모지 인용이 두 번 있는 저장 문자열에서 두 번째 구간과 앞뒤 120자 경계를 확인했다. 한 글자 어긋난 구간은 mismatch, 표지만 일치하면 placeholder_only, 배열을 가리키면 not_string_field였다. 구간 없는 과거 자료에는 null과 포함 여부만 반환했다. |
| AC2B-5 | A에 유효 인용 2개가 있어도 스캔 범위가 제한된 B는 unverified였다. 저장소 미구성·경합·손상, 응답 부재, 후보 상한, 완전 검색 0건, 미검색, 거절만 있는 경우를 따로 관찰했다. 거절 인용·해시·자격증명·호스트 경로가 응답에 없고 HTTP 대상과 거절 사유는 보존됐다. |
| AC2B-6 | 초기 내보내기 스키마의 항목을 legacy_unknown으로 표시했다. 저장되지 않은 objective_outcome, binding_outcomes, search가 후속 기록으로 보충되지 않았다. |

새 명시 인용은 정제된 문자열에서 처음 일치한 Unicode 코드포인트의 반열린 구간을 기록한다. 기존 바인딩 입력에는 중복 문장의 어느 출현을 선택했는지 지정하는 값이 없다. 문자열 이외의 필드와 직접 일치하지 않는 인용은 검증 성공으로 세지 않는다. 과거 보고서의 판정과 현재 조회의 인용 검사는 별도 필드다. 2A에서 기록한 일시 경합은 `store_busy`로 전달하며 그때 저장한 search의 후속 조치도 함께 읽을 수 있다.

### 실행 기록

2026-11-23 14:20 KST, Linux, Python 3.12.14, base-harness HEAD `0969ad7` 위의 기존 변경 포함 작업 트리에서 다음 명령을 실행했다.

```sh
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py
.venv/bin/ruff check src/base_harness/{app,errors,engine/manager,report/reporter,report/revision_view,server/api}.py tests/test_revision_views.py
git diff --check
```

관련 회귀 174건 통과, 실패 0건(8.45초). Ruff와 diff 검사 통과. 14:21 KST에 임시 pytest 플러그인으로 어긋난 저장 구간을 verified로 반환시키자 `test_disk_citations_are_item_scoped_and_redacted`가 예상값 mismatch에서 실패했다(1 실패, 7 제외). 해당 변형은 시험 프로세스에만 적용했다.

14:22 KST에 보관된 worker 결과의 소유자 불일치를 거부하는 단언을 추가한 뒤 같은 명령을 실행했다. 173건 통과, 기존 연결 상한 시험 1건 실패(8.32초). 동시 연결 1개로 설정한 시험의 CSV 요청이 예상 403 대신 503을 받았다. 동일 트리에서 아래 단독 명령은 1건 통과(0.34초), 위 12개 파일 명령을 그대로 다시 실행한 결과는 14:23 KST **174건 통과, 실패 0건**(8.36초)이었다. 기존 시험과 연결 한도 설정은 그대로 두었다.

```sh
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds
```

대상은 로컬 POSIX 파일시스템에 저장한 두 지원 스키마다. 목록에서 판독 가능 여부를 제공하기 위해 등록된 각 JSON을 파싱하므로 큰 이력의 처리 비용은 별도 측정 대상이다. 커스텀 매니저의 기존 메타데이터 목록은 유지되며 직접 조회에는 새 읽기 콜백이 필요하다. 전체 스위트, 독립 코드 검토와 배포 검증은 이번 결과에 포함되지 않는다.
