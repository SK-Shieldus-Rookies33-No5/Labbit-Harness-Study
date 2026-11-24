# 저장 리비전 조회 후속 검증

작성 일시: 2026-11-23 14:34 KST (UTC+09:00)

등록 목록은 `report.history.json` 하나에서 실행 ID와 등록 행을 검증하고, 공개 필드를 마스킹해 번호순으로 반환한다. `registered=true`는 이력에 번호가 있다는 뜻이다. `readable=null`과 `unreadable_reason=null`은 본문 미검사를 뜻한다. 기존에 `readable`을 참/거짓으로 사용한 클라이언트는 목록 표시에는 `registered`를 사용하고, 본문을 사용할 때 해당 GET의 응답을 처리해야 한다. 목록의 본문 접근 및 판독 결과 캐시는 0개다. [독립 검토](evidence-implementation-review-stage2b.md)

### 200개 합성 리비전의 조회 비용

독립 검토와 동일하게 200개 파일마다 스냅샷 100개와 2,000자의 합성 응답 문자열을 넣었다. 전체 파일 합계는 46,154,841바이트다. 같은 Linux 호스트와 Python 3.12 환경에서 프로세스 내 읽기 함수의 경과 시간, 실제 파일에서 읽은 바이트와 JSON 파싱을 계측했다. 첫 호출은 새 프로세스의 첫 조회다. OS 페이지 캐시를 비우지 않았다. 기준은 반복 목록 300 ms 미만이었다.

| 조회 | 수정 전 시간(ms) | 수정 후 시간(ms) | 호출당 읽은 바이트 전 → 후 | JSON 파싱 전 → 후 |
|---|---:|---:|---:|---:|
| 목록 첫 호출 | 2408.1 | 2.9 | 46,154,841 → 18,149 | 201 → 1 |
| 목록 반복 3회 | 2415.2 / 2414.7 / 2398.7 | 2.8 / 2.8 / 2.8 | 46,154,841 → 18,149 | 201 → 1 |
| 리비전 200 본문 | 12.3 | 12.4 | 248,833 → 248,833 | 2 → 2 |

목록에서 파싱한 바이트도 46,154,841에서 18,149로 줄었다. 목록의 기존 공통 필드와 200개 등록 순서를 비교했다. 모든 합성 파일이 유효하다는 대조 조건에서 새 상태 필드만 과거 응답 형태로 맞추면 이전 응답의 SHA-256 접두어 `99d1aea05e937a1e`가 재현된다. 단건 본문의 응답은 반복 인용의 불확실성을 반영해 의도적으로 달라진다. 목록의 작업량은 등록 이력 JSON의 크기와 행 수에 따른다. 지원 리비전 번호는 0~9999다. 운영 환경, HTTP 왕복 지연, 이력 파일 자체의 최대 바이트는 측정하지 않았다.

### 경계와 호환성 검증

| 변경 | 허용 대조군과 거부·변경 관찰 |
|---|---|
| 설정 루트 고정 | 매니저 생성 시 설정 경로를 정규화하고 실행별 별도 기준 디렉터리는 등록 시 정규화한다. 설정 루트의 상위 링크를 통해 200을 받고 링크를 다른 루트로 다시 연결한 뒤에도 원래 실행을 조회했다. run·revisions·이력·본문 링크는 403이었다. |
| 등록과 판독 분리 | OS의 open/stat/lstat을 계측하고 본문 읽기 함수를 호출하면 실패하도록 설정했다. 목록은 이력 1개만 열고 파싱했다. 손상·교체·누락·링크를 만들어도 정제된 등록 목록은 같았다. 본문·항목은 손상 422, 소유자 불일치 409, 누락 410을 반환하고, 링크 본문은 403이었다. 등록 이력 자체의 다른 run ID는 409였다. |
| 인용 위치 | 선택적 `quote_start`는 정제된 문자열 기준 0부터 세는 Unicode 코드포인트다. 빈 인용·음수·bool은 400이다. 구간 불일치는 `QUOTE_POSITION_MISMATCH`로 바인딩을 거절한다. 합성 문자열 `한🙂한🙂`의 두 번째 인용은 [2,4)로 확인했고 같은 위치의 재등록은 스냅샷을 늘리지 않았다. 첫 번째 위치는 별도로 등록했다. |
| 기존 자료 | 위치 미지정·유일 일치는 이전처럼 확인 가능하다. 반복 일치에 선택 근거가 없으면 `ambiguous`와 null 구간, 빈 발췌를 반환한다. 명시 선택 근거가 없는 과거 자동 구간도 같은 규칙을 적용하며 파일 바이트는 보존한다. 과거 스냅샷에 구간 필드 자체가 없으면 `legacy_unknown`과 단순 포함 여부만 유지한다. 발췌는 마스킹된 HTTP 본문의 증거 경로를 포함할 수 있다. |

### 실행 명령과 결과

저장소의 기존 변경을 포함한 base-harness 작업 트리에서 2026-11-23 14:34~14:35 KST에 최종 등록 전용 후보를 검증했다.

```sh
.venv/bin/python tests/support/bench_revision_list.py
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds
.venv/bin/ruff check src/base_harness/{engine/manager,report/reporter,report/revision_view,server/api}.py tests/test_revision_views.py tests/support/bench_revision_list.py
git diff --check
```

관련 회귀 첫 실행은 177 통과, 1 실패(8.67초)였다. 기존 동시 연결 1개 제한 CSV 시험이 403을 기대한 요청에서 503을 받았다. 같은 트리에서 해당 시험을 단독으로 실행해 통과했고 12개 파일 재실행은 **178 통과, 0 실패(8.60초)**였다. 설정 경로의 부모 구성요소가 링크인 사례로 대조군을 강화한 최종 시험에서도 14:36 KST **178 통과, 0 실패(8.68초)**였다. Ruff와 diff 검사도 통과했다. 새 시험은 로컬 POSIX 파일과 루프백 HTTP만 사용했다. 전체 제품 스위트와 후속 독립 검토는 미실시다.
