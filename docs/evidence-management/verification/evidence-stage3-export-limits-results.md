# 단계 3 입력 상한과 중단된 내보내기 복구 검증

작성 일시: 2026-11-23 15:00 KST (UTC+09:00)

리비전 내보내기는 이력과 본문을 각각 열어 일반 파일인지 확인하고 같은 파일 디스크립터의 크기를 검사한다. 파일 하나가 `max_export_bytes`를 넘으면 그 파일을 읽거나 파싱하기 전에 413을 반환한다. 한도 이내면 관찰한 크기보다 한 바이트만 더 요청하고 읽은 길이와 마지막 파일 크기를 확인한다. 성장으로 한도를 넘으면 413, 한도 이내에서 크기가 달라지면 422다. 초기 검사 이후 같은 경로가 작은 새 파일로 교체되어도 열린 큰 파일의 읽기를 거부하는 시험이 통과했다. 2B 조회·등록 목록의 입력 계약은 기존대로다. [독립 검토 §5](evidence-implementation-review-stage3.md)

### 동일 합성 파일의 비용

Linux, Python 3.12.14에서 독립 검토와 같은 구조로 만든 **이력 142 B, 본문 9,308,978 B, 스냅샷 4,000개**를 사용했다. 아래는 저장소 읽기부터 반환까지의 직접 호출이며, 계측 시작 전에 fixture를 생성했다. 읽기와 JSON 디코더에 전달한 입력 길이를 각각 관찰했다. peak는 `tracemalloc`이 추적한 프로세스 내 Python 할당량이다.

| 요청과 결과 | 수정 전 입력 read / parse | 수정 후 입력 read / parse | Python peak 전 → 후 | 경과 시간 전 → 후 |
|---|---|---|---:|---:|
| JSON, 1 KiB 한도, 413 | 각각 이력 142 B + 본문 9,308,978 B | 각각 이력 142 B, 본문 0 B | 56,458,272 → 11,810 B | 1.728 → 0.001초 |
| ZIP, 64 MiB 한도, 200, 첨부 1,706,730 B | 각각 이력 142 B + 본문 9,308,978 B | 동일 | 60,889,625 → 60,897,236 B | 2.244 → 2.256초 |

재실행 가능한 벤치마크는 이 fixture에서 거부 요청 peak < 512 KiB, 허용 ZIP peak < 본문 크기의 8배를 검사한다. 허용 ZIP 실측은 6.54배였다. 구조·중복·이스케이프·동시 요청에 따라 파싱 및 렌더링 메모리는 달라진다. 입력, 첨부, 비압축 멤버 합계 한도는 각각의 바이트 수에 적용된다. RSS나 처리 시간에 대한 하드 상한은 없다. OS 파일 I/O, 파일 잠금, fsync 대기까지 중단할 별도 실행 격리 없이 요청 타이머만으로 이를 보장할 수 없어 이번 변경에 시간 제한을 도입하지 않았다. 이미 열린 파일의 같은 크기 제자리 편집에 대한 스냅샷 격리도 제공하지 않는다.

### 정지·중단 시 게시

게시자는 해당 리비전 출력 디렉터리 FD의 배타적 flock을 획득한 뒤 예약 이름 `.revision-export.pending`을 사용한다. 프로세스를 replace 직전에 SIGKILL한 시험에서 기존 산출물은 그대로였고 예약 파일 하나가 남았다. 같은 디렉터리의 다음 게시자는 잠금을 획득한 후 해당 예약 이름의 자기 소유 단일 링크 일반 파일만 회수했다. 별도 FD로 잠금을 보유한 시험에서는 후발 게시자가 실제 잠금 경합을 관찰했고, 잠금을 풀 때까지 선행 writer의 파일 내용이 보존됐다. 예약 이름이 symlink나 hard link이면 403이었고 다른 실행의 sentinel은 그대로였다.

기존 버전의 UUID 임시파일은 잠금에 참여하지 않은 writer가 사용 중일 수 있다. 자동 검색이나 시간 기준 삭제는 보류한다. 기존 잔여물을 정리하려면 별도 유지보수 시간에 해당 저장소의 모든 writer 종료를 확인해야 한다. 새 방식의 잔여 파일은 다음 게시까지 남을 수 있고 한 리비전 폴더당 예약 이름은 하나다.

출력 디렉터리 연결의 부모를 fsync한 뒤 임시 파일을 fsync하고 replace 후 리비전 출력 디렉터리를 fsync한다. 마지막 동기화 오류 주입 시 500을 반환했고 완성된 새 바이트는 이미 보였다. 같은 요청 재시도는 성공했다. 전원 장애 후 실제 영속성 및 네트워크 파일시스템의 잠금·디렉터리 동기화는 검증하지 않았다.

### 독립적인 출력 한도와 응답 계약

압축이 잘 되는 합성 본문 35,019 B에서 ZIP 첨부는 3,940 B, manifest를 포함한 비압축 합계는 75,783 B였다. 75,783 B는 허용하고 75,782 B에서는 413과 기존 출력 mtime·내용 불변을 확인했다. 이때 두 입력과 최종 첨부는 모두 한도 안에 있다. 임시 소스 사본에서 `_check_limit(expanded, limit)` 한 줄만 제거하자 동일 시험이 예상한 413 없이 성공 응답을 받아 실패했다. 첫 임시 사본에는 저장소의 prompts 디렉터리가 없어 수집 오류가 발생했다. 해당 디렉터리를 연결해 재실행한 사본에서만 결함 검출을 확인했다.

JSON의 항목 필수 키는 `vulnerability_id`, `evidence_state`, `verdict`, `snapshot_ids`, `finding`, `search`, `snapshots`, `rejected`다. 저장된 사유가 있으면 `unverified_reason`을 포함한다. 실행 ID, 리비전 번호, `run_loaded`는 내보내기 최상위에 있다. 인용을 확인한 항목과 보류 사유가 있는 항목에서 실제 키 집합을 각각 비교했다. [API 계약](../../api/server.md)

### 검증 명령

```sh
.venv/bin/python tests/support/bench_revision_export_limits.py
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_export_limits.py tests/test_revision_exports.py tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py
.venv/bin/ruff check src/base_harness/report/{revision_view,revision_export}.py tests/{test_revision_export_limits,test_revision_exports,support/bench_revision_export_limits}.py
git diff --check
```

2026-11-23 15:00 KST에 AC3-1~6을 포함한 14개 파일에서 **196 통과, 실패 0건(10.10초)**. 신규 파일 단독 8 통과(0.37초). Ruff 및 diff 검사 통과. 전체 제품 스위트, 실운영 자료 및 배포 검증은 이 결과에 포함되지 않는다.
