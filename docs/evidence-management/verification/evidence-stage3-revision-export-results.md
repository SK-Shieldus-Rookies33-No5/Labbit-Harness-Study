# 단계 3 저장 리비전 내보내기 검증

작성 일시: 2026-11-23 14:49 KST (UTC+09:00)

`GET /runs/{run_id}/report/revisions/{revision}/exports/{format}`에서 `json`과 `evidence_zip`을 제공한다. 이력 파일과 등록된 리비전 JSON을 각각 한 번 읽고 2B의 마스킹, 항목 연결, 인용 판독 결과를 사용한다. 실행 디렉터리 핸들을 고정한 채 `exports/rev-NNNN/` 아래 임시 파일을 쓴 뒤 원자적으로 교체한다. 응답에는 이번 호출에서 생성해 게시한 바이트를 사용한다. [API 계약](../../api/server.md) · [인수 기준](../evidence-improvement-roadmap.md)

| 인수 기준 | 합성 입력과 관찰 결과 |
|---|---|
| AC3-1 | 실행 상태·결론·정제 본문을 2B 본문 응답과 대조했다. A·B의 finding, search, snapshots, rejected, evidence_state가 항목 GET과 일치했다. ZIP 전용 evidence_member를 제외하면 trace.json과 JSON 다운로드가 같았다. RFC 6901 이스케이프, 배열 인덱스, 한글·이모지가 있는 두 번째 인용의 코드포인트 구간을 대조했다. |
| AC3-2 | 기존 CSV/ZIP을 만든 뒤 리비전 지정 내보내기 전후 파일의 바이트·mtime을 비교했다. 리비전 2에서 B에 인용을 추가해도 리비전 1에는 B의 인용이 없었다. 재시작 후 DB가 없는 상태에서 두 형식 모두 이전 바이트를 반환했다. 최신 result/state·traffic 검색, TrafficStore 생성, SQLite 연결, WAL 사본 준비·파일 복사 호출이 각각 0회였다. |
| AC3-3 | 인메모리 ZIP 멤버 사본에서 CSV 1바이트 변경 시 독립 해시 검사가 실패했다. 별도 사본에서 trace의 field만 변경하고 그 멤버의 크기·해시를 다시 계산하자 무결성 검사는 통과하고 인용 검사는 실패했다. |
| AC3-4 | 두 HTTP 호출 및 새 매니저에서 첨부 파일 바이트가 같았다. manifest 목록이 자신의 이름을 제외한 실제 ZIP 멤버 이름 집합과 일치했다. 응답 본문과 파일 바이트, 첨부 파일명도 비교했다. 두 요청이 동시에 같은 파일을 내보내도 정합성이 유지됐다. 교체 직전에 오류를 주입했을 때 기존 파일 바이트가 유지되고 임시 파일이 정리됐다. |
| AC3-5 | 기존 내보내기의 무해한 고정 fixture(항목 1개, 스냅샷 1개)에서 기본 ZIP SHA-256은 `6a44481c295f0de19a13484c3aa552ae6a3bd8bd25760134162a8dabbfd87eb2`, CSV는 `0e6c26c9176f0c90fa4c2a2ca35ce89bcb93babec7475af6cb923d01d979edbb`였다. 이 fixture의 초기 보관본을 리비전 0으로 내보내 manifest 외 공통 멤버 바이트와 순서도 비교했다. 기본 내보내기의 revision 쿼리 거부와 기존 test_exports.py를 검증했다. |
| AC3-6 | 서버를 종료한 뒤 ZIP만으로 A의 snapshot_id에서 evidence_member로 이동해 masked_transaction의 field와 구간을 대조했다. B의 unverified_reason은 scan_limited였다. CSV 수식 시작 문자는 무력화됐고, 거절 인용·보조 해시·자격증명·로컬 경로 canary는 내려받은 파일에 없었다. |

### 오류 경계와 보관 정책

등록만 존재하고 본문을 지운 경우 목록은 `registered=true, readable=null`을 유지하며 내보내기는 410이다. 미등록 번호 404, 본문 손상 422, 등록 실행과 다른 본문 409, 다른 실행의 스냅샷 500을 확인했다. 출력 디렉터리·하위 디렉터리·파일에 다른 실행을 향하는 링크를 둔 세 경우는 모두 403이었다. 다른 실행의 sentinel 바이트와 디렉터리 목록도 보존됐다. 실행 중인 run은 409였고, 사용자 정의 매니저가 임의 바이트를 반환하는 메서드를 제공해도 501이며 메서드 호출은 0회였다.

JSON 첨부의 정확한 바이트 한도는 허용하고 한 바이트 작은 한도는 413으로 거부했다. ZIP에는 압축 후 첨부 크기와 manifest를 포함한 압축 전 멤버 합계에도 같은 한도를 적용한다. 413 발생 시 새 파일을 게시하지 않는다. `run_loaded`는 프로세스의 상태이므로 파일에서는 null로 고정한다.

### 실행 및 측정

2026-11-23 14:49 KST, 로컬 Linux, Python 3.12, 기존 변경을 포함한 base-harness 작업 트리에서 다음 명령을 실행했다.

```sh
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_exports.py tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py
.venv/bin/ruff check src/base_harness/{app,engine/manager,report/revision_view,report/revision_export,server/api}.py tests/test_revision_exports.py
git diff --check
```

관련 회귀 **188건 통과, 실패 0건(9.98초)**. 새 파일만 실행했을 때 10건 통과(1.33초). Ruff와 diff 검사 통과. 전체 제품 스위트와 독립 코드 검토는 별도다.

14:47 KST에 `test_revision_views.disk` 합성 fixture(이력 153 B, 본문 2,155 B)에서 DB가 없는 새 매니저로 loopback HTTP GET을 형식별 7번 반복했다. JSON 5,620 B, 요청 중앙값 1.12 ms(1.06–2.50 ms), ZIP 3,601 B, 중앙값 1.56 ms(1.48–1.68 ms)였다. 이 수치는 작은 fixture에서 파일 교체까지 포함한 관찰값이다. 대용량 보관본의 최대 메모리, 네트워크 파일시스템의 교체 동작, 정전 복구는 검증하지 않았다. ZIP 내부 해시는 보관본의 제작자 인증이나 인용이 결론을 뒷받침하는지에 대한 판단을 제공하지 않는다.
