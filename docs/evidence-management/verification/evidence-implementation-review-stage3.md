# 단계 3 리비전 지정 내보내기 — 독립 구현 검토

작성 일시: 2026-11-23 14:54 KST (UTC+09:00)
수정 일시: 2026-11-23 15:04 KST (UTC+09:00) — §8 후속 후보 최종 부록 추가. §1~§7은 이전 후보 기록이므로 그대로 둔다.

대상은 단계 3 실제 후보(`src/base_harness/report/revision_export.py`, 매니저·API 연결, `tests/test_revision_exports.py`)다. [결과 문서](evidence-stage3-revision-export-results.md)와 함께 [로드맵](../evidence-improvement-roadmap.md) AC3-1~6 및 [test-strategy.md](../../engineering/test-strategy.md)에 대조했다. 구현·배포·다른 에이전트의 파일은 바꾸지 않았다. 실험은 세션 스크래치의 합성 fixture와 사본에서 오프라인으로만 했다.

## 1. 판정

**승인(조건부, 비차단).** AC3-1~6은 독립 검증기와 프로브로 모두 확인했고, 계약 위반이나 보안 차단 결함은 찾지 못했다. 수정 요청 4건(§5)은 운영 크기의 보관본을 다루기 전에 처리할 것을 권고한다. 작업 트리 전체의 병합 판단(1단계 원인의 차단)과 배포 금지는 이 검토로 바뀌지 않는다.

## 2. 후보 식별

| 항목 | 값 |
| --- | --- |
| 추적 diff (`git diff --binary \| sha256sum`) | `9291cdef…cee97b`. 14:51·14:54 KST에 같다. |
| `revision_export.py` | `99464246…b5ff5a7a`, 212줄 |
| `tests/test_revision_exports.py` | `dd5e4388…6553`, 시험 함수 8개(매개변수화 포함 10건) |
| `revision_view.py` | `81274e5c…48ace`. `open_directory`와 `expand_items` 경로를 단계 3과 공유한다. |
| 연결 | `app.py:71`, `:588`(`_revision_export`), `engine/manager.py:485-498`, `server/api.py`(약 916–923행) |

## 3. AC 대조와 독립 확인

본 검토의 ZIP 검증기는 구현 코드를 쓰지 않는다. 직접 작성한 RFC 6901 해석기로 다음 두 단계를 각각 판정한다. (1) manifest의 크기·SHA-256과 실제 멤버를 대조한다. (2) `trace.json`의 `quote_span`을 해당 `evidence_member`의 `masked_transaction`에 적용해 인용을 대조한다.

| AC | 독립 확인 (합성, 오프라인) | 판정 |
| --- | --- | --- |
| AC3-1 API·JSON·ZIP 일치 | 리비전 1과 2(2는 `quote_start`로 지정한 중복 문장 "한🙂"의 두 번째 출현과 `/etc/passwd` 본문 포함)를 대조했다. 항목 GET과 JSON 내보내기의 `items`는 공통 키에서 차이가 0이었다. 남는 차이는 envelope 키뿐이다(API에만 `run_id`·`revision`·`run_loaded`, JSON에만 요약용 `verdict`·`snapshot_ids`). ZIP `trace.json`에서 `evidence_member`를 빼면 JSON 다운로드와 같았다. 리비전 1의 B에는 인용이 없었다. | 충족 |
| AC3-2 원본 불변 | `exports/`를 제외한 run 트리 전체(`run-report.*`, `revisions/*`, 기존 `run.evidence.zip` 등)의 해시·mtime이 내보내기 전후 같았다. 기본 `/exports/evidence_zip`과 `/exports/csv` 응답 바이트도 전후 같았다. | 충족 |
| AC3-3 무결성과 인용을 각각 검출 | CSV 멤버 1바이트 변경: 해시 실패, 인용 통과. trace의 `field`만 바꾸고 manifest 해시를 다시 계산: 해시 통과, 인용 실패(포인터 해석 실패). | 충족 |
| AC3-4 결정성과 manifest | 같은 리비전을 두 번 받으면 ZIP과 JSON 바이트가 같다. 게시 파일의 바이트도 응답과 같다. manifest에는 자신이 없고, 멤버 이름 집합은 ZIP과 일치한다. 파일명은 `run_one.rev-NNNN.evidence.zip`이다. 결정성의 근거는 고정 ZIP 시각과, 파싱 순서를 보존하는 `json.dumps`(정렬 없음)다. | 충족 |
| AC3-5 기본 ZIP 호환 | 기본 ZIP·CSV 바이트가 불변이다. `test_exports.py`와 골든 시험(`test_default_zip_and_csv_golden_bytes`)이 188건 실행에서 통과했다. | 충족 |
| AC3-6 ZIP만으로 추적 | 서버 없이 ZIP만으로 인용 2건(리비전 2)을 대조해 통과했다. 해시 실패와 인용 실패를 구분해 보고할 수 있다. | 충족 |

### 추가 관점

| 관점 | 관찰 | 판정 |
| --- | --- | --- |
| DB 없는 재시작과 최신·SQLite 접근 | traffic DB와 부속 파일을 지우고 새 매니저에서 다시 받았다. 두 리비전 ZIP 바이트가 재시작 전과 같았다. `TrafficStore.__init__`, `sqlite3.connect`, `get_result`, `get_snapshot`, `search_traffic`, `search_traffic_page`는 모두 0회였다. JSON의 `run_loaded`는 null이다. | 충족 |
| 마스킹 | 등록 리비전 파일에 평문 `token=…`, `Bearer …`, 호스트 경로 canary, 수식으로 시작하는 rationale을 넣었다. ZIP 전 멤버와 JSON 어디에도 canary가 0건이었다. CSV 셀은 `'=`로 무력화되었고, 리비전 파일 해시는 불변이었다. | 충족 |
| run·경로 격리 | 내보내기 전후 다른 run(`run_two`) 트리의 해시가 같았다. 출력 경로의 링크(`exports`, 하위 폴더, 파일)는 저장소 시험에서 403이다. `O_NOFOLLOW`를 제거한 변형은 시험 2건이 검출했다. | 충족 |
| 원자 게시 실패 | `os.replace`가 ENOSPC로 실패하면 500 `export_failed`를 반환한다. 기존 게시 파일 바이트가 유지되고 `.tmp`는 0개였다. tmp 정리를 제거한 변형은 검출되었다. | 충족 |
| **강제 종료 잔여물** | tmp를 쓴 뒤 `os.replace` 직전에 SIGKILL하자 `exports/rev-0001/.<uuid>.tmp`가 **남았다.** 다음 내보내기는 새 uuid를 쓰므로 이 파일을 정리하지 않는다. 디렉터리 fsync가 없어 정전 시 교체가 영속되는지도 보장되지 않는다(결과 문서도 미검증). | 수정 요청 §5-2 |
| **메모리·기한 한계** | 리비전 파일 9.3 MB(스냅샷 4,000개)를 처리했다. ZIP 성공 시 tracemalloc 최고치는 약 **58 MB**였다. 같은 파일을 한도 1 KB인 JSON으로 요청해 413이 나도 최고치는 약 **54 MB**였다. 한도는 산출물 크기에만 적용되고, 등록 본문 읽기(`revision_view._read_bytes`, 크기 제한 없음), 파싱, trace 구성에는 적용되지 않는다. 처리 시간 상한도 없다. | 수정 요청 §5-1 |

## 4. 188건 시험 범위와 결함 주입

- 결과 문서의 13개 파일 명령을 4회 실행해 **4회 모두 188 통과**(9.93–9.99초)였다. 새 파일은 10건이다. 이번에는 CSV 연결 상한의 간헐 503이 재현되지 않았다(이전 검토들에서 관찰, 원인 미확인). 188건은 13개 파일 범위이며 전체 스위트가 아니다.
- 결함 주입(스크래치 사본, `tests/test_revision_exports.py`만 실행):

| 변형 | 결과 |
| --- | --- |
| tmp 정리 제거 | `test_atomic_publish_cleanup_and_retries` 실패(검출) |
| 파일에 `run_loaded` 기록 | 2건 실패(검출) |
| manifest에 자기 항목 포함 | 1건 실패(검출) |
| 출력 경로 링크 추종 | 2건 실패(검출) |
| **ZIP 압축 전 멤버 합계 한도 제거** | **10건 모두 통과(미검출)** |

결과 문서는 "압축 전 멤버 합계에도 같은 한도"라고 적었다. 그러나 이를 단독으로 제거해도 시험이 실패하지 않는다. 압축이 잘 되는 큰 본문은 압축 후 크기만 보는 최종 검사(`revision_export.py:198`)를 통과할 수 있다.

## 5. 수정 요청 (비차단, 운영 크기 전 권고)

1. **입력 측 상한.** 등록 리비전 본문을 읽기 전에 `fstat` 크기를 `max_export_bytes`(또는 별도 입력 상한)와 비교하라. 413을 반환할 요청이 본문 전체를 파싱하지 않게 하라. 큰 보관본에 대한 최대 메모리 목표를 정하고(예: 입력의 N배 이하) 시험하라. 처리 시간 상한의 필요 여부도 결정하라.
2. **잔여 tmp 정리와 영속성.** 게시 전에 같은 폴더에서 오래된 `.*.tmp`를 정리하라(다른 동시 요청의 tmp는 제외하는 규칙 필요). 교체 후 디렉터리 fsync를 할지 결정하고 문서화하라.
3. **압축 전 한도 시험.** 압축이 잘 되는 본문으로 압축 후 크기는 한도 안, 압축 전 합계는 한도 초과인 fixture를 만들고 413을 단언하라. 그래야 `_zip_bytes`의 `_check_limit(expanded, limit)` 제거를 검출할 수 있다.
4. **문서 정합.** 결과 문서의 AC3-1 서술("finding, search, snapshots, rejected, evidence_state가 항목 GET과 일치")은 맞다. 다만 JSON `items`에는 항목 GET에 없는 `verdict`·`snapshot_ids`가 있고 envelope 키는 없다. 이를 API 문서에 명시하라.

## 6. 미검증

- 전체 제품 스위트
- 네트워크·비POSIX 파일시스템의 교체 의미와 정전 복구
- HTTP 경유 대용량 응답의 지연과 메모리
- 동시 내보내기와 강제 종료가 겹치는 경우의 잔여물 수
- CSV 연결 상한 시험의 간헐 실패 원인

## 7. 명령

```sh
cd base-harness
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_exports.py tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py   # 188
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_exports.py   # 10
```

다음 실험 자료는 세션 스크래치에 있으며 저장소에 커밋하지 않았다.

- 독립 프로브 `s3/test_probe_s3.py` 3건(일치·변조·재시작·결정성·원본 보존 / 마스킹·격리·원자 실패 / 메모리·SIGKILL 잔여)
- 결함 주입 스크립트 `s3m.py`

## 8. 최종 부록 — 입력 상한·중단 복구 후속 후보 (2026-11-23 15:04 KST)

대조 대상은 [후속 결과](evidence-stage3-export-limits-results.md), 위 §5의 수정 요청 4건, [test-strategy.md](../../engineering/test-strategy.md)다. 구현과 배포는 바꾸지 않았다. 실험은 세션 스크래치의 합성 fixture로 오프라인에서만 했다.

### 8.1 후보 식별

| 항목 | 값 |
| --- | --- |
| 추적 diff | `8b331908…f88f65a` (15:01·15:03 KST 동일) |
| `revision_export.py` / `revision_view.py` | `3e01b2d3…942f366` / `34567964…bf75f` |
| 신규 시험·계측 | `tests/test_revision_export_limits.py` `fb14eb88…528b`(8건), `tests/support/bench_revision_export_limits.py` `1af14ced…eb08` |
| 변경 요지 | `_read_bytes(limit)`: 열린 FD의 `fstat` 크기를 한도와 비교하고, 크기+1바이트만 읽은 뒤 최종 크기를 재확인한다. `_publish`: 폴더 FD에 `flock(LOCK_EX)`, 예약 이름 `.revision-export.pending`(일반 파일·자기 uid·nlink 1일 때만 회수), 부모 디렉터리·파일·폴더 fsync |

### 8.2 수정 요청 대비 독립 확인

| §5 요청 | 독립 확인 | 판정 |
| --- | --- | --- |
| 1. 입력 측 상한 | 9.3 MB 본문, 한도 1 KB인 JSON 요청은 413이었다. `os.fdopen` 스트림의 실제 read는 이력 142 B **1회뿐**이었고 본문 read는 0회였다. tracemalloc 최고치는 **7.9 KB**(이전 54 MB)였고 `exports/`는 생성되지 않았다. 계측기 재실행 값도 같았다: JSON 413 read `[142]`, 최고치 11,810 B. 허용 ZIP의 최고치는 60.9 MB(본문의 약 6.5배)로 이전과 같다. | 충족. 허용 경로의 메모리는 여전히 입력의 수 배다(설계 한계, §8.4). |
| 1-보조. 성장 경합 | 읽기 직전에 같은 파일에 append하도록 주입했다. 한도 안의 성장은 **422 `revision_unreadable`**, 한도를 넘는 성장은 **413**이었고, 둘 다 게시물이 0개였다. 크기 재확인 제거 변형은 `[changed]`가, 입력 한도 전달 제거 변형은 4건이 검출했다. 경로 교체(열린 inode 기준)는 저장소 시험 `test_input_limit_checks_the_open_inode_after_path_replacement`가 다룬다. | 충족 |
| 2. 잔여물과 영속성 | `os.replace` 직전에 SIGKILL하면 기존 JSON 산출물은 불변이고 `.revision-export.pending` 1개가 남는다. 같은 폴더의 다음 게시가 이를 회수해 잔여물 0으로 성공했다. 예약 이름을 기존 산출물의 하드링크로 두면 403이었고 산출물은 불변이었다. 다른 프로세스가 폴더 FD에 `flock`을 잡고 있으면 게시자는 해제까지 **대기**했다(0.5초 보유 → 해제 직후 완료). 4개 프로세스 × 20회 병렬 게시는 모두 rc 0이었고, 최종 바이트가 정상이며 잔여 pending은 0이었다. 잠금·회수·소유자 검사·디렉터리 fsync 제거 변형은 모두 저장소 시험이 검출했다. | 충족 |
| 3. 비압축 합계 시험 | `_check_limit(expanded, limit)` 제거 변형은 이제 `test_expanded_member_sum_is_an_independent_boundary`가 검출한다(이전 검토에서는 미검출이었다). | 충족 |
| 4. JSON 키 계약 | 최상위 키는 `conclusion, created_at, items, note, report, revision, run_id, run_loaded, schema_version`이다. 항목 키는 문서에 적힌 8개 필수 키와 같고, 보류 사유가 있는 항목에만 `unverified_reason`이 추가되었다. | 충족 |

### 8.3 AC3-1~6 유지

이전 독립 프로브(§3)를 새 트리에서 다시 실행했다. API 항목·JSON·ZIP trace의 공통 키 차이는 0이었다. 해시 검사와 인용 검사는 각각 따로 검출했고(CSV 1바이트 변경: 해시 실패·인용 통과, field 변경 후 manifest 재해시: 해시 통과·인용 실패), 결정성, manifest 자기 제외, 원본·기본 ZIP·CSV 불변을 확인했다. DB 없는 재시작에서는 바이트가 같고 접근 spy 6종이 모두 0회였다. 마스킹·CSV 수식 무력화·다른 run 불변·replace 실패 시 500과 기존 파일 보존·tmp 0도 모두 유지되었다. **AC3-1~6 유지.**

### 8.4 설계 한계 (비차단으로 분리)

- **구형 UUID 임시파일:** 이전 버전이 남긴 `.<uuid>.tmp`는 자동으로 정리하지 않는다(재현: 다음 게시 뒤에도 남음). 잠금에 참여하지 않는 구버전 writer를 구별할 수 없으므로 보수적인 선택이며, 결과 문서도 수동 유지보수를 요구한다. 정리 절차는 운영 문서에 넣어야 한다.
- **잠금 대기 상한 없음:** `flock`이 블로킹이라, 멈춘 게시자나 오래 걸리는 fsync는 같은 리비전의 다른 내보내기 요청 스레드를 무기한 붙잡을 수 있다. 연결 상한과 결합하면 서비스 지연으로 이어질 수 있다. `LOCK_NB` + 재시도/503 여부를 결정해 둘 것을 권고한다.
- **허용 경로의 메모리·시간:** 허용된 큰 입력은 입력의 약 6.5배 메모리를 쓰고 처리 시간 상한이 없다. 결과 문서가 명시한 한계다.
- **제자리 편집:** 같은 크기의 제자리 편집, NFS의 `flock`·디렉터리 fsync 의미, 전원 장애 후의 실제 영속성은 미검증이다.
- **짧은 read:** `read(size+1)`이 짧게 반환하면 422가 된다(실패 시 닫히는 방향). 로컬 일반 파일에서는 관찰되지 않았다.

### 8.5 시험 범위

결과 문서의 14개 파일 명령을 3회 실행해 **3회 모두 196 통과**(9.92–10.09초)였다. **196건은 이 14개 파일의 관련 회귀이며 전체 제품 시험 스위트가 아니다.** 전체 스위트에는 1단계 원인의 XSS·실험 설정 실패가 별도로 남아 있다(2A 검토 §12). 신규 파일 8건과 기존 `test_revision_exports.py` 10건이 결함 주입 7종을 모두 검출했다.

### 8.6 최종 판정

**승인(비차단).** §5의 수정 요청 4건이 모두 해소되었고 AC3-1~6은 유지된다. §8.4는 설계 한계로 분리하며 차단 사유가 아니다. 다만 구형 tmp 정리 절차와 잠금 대기 정책은 운영 문서·후속 과제로 기록해야 한다. 작업 트리 병합 차단(1단계 원인)과 배포 금지는 바뀌지 않는다.

```sh
cd base-harness
.venv/bin/python tests/support/bench_revision_export_limits.py
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_export_limits.py tests/test_revision_exports.py tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py   # 196 (전체 스위트 아님)
```

독립 프로브 `s3f/test_probe_s3f.py`(413 read·메모리, 성장 경합, 잠금·강제 종료·하드링크·병렬, JSON 키)와 §3 프로브의 재실행 결과, 결함 주입 7종은 세션 스크래치에 있으며 저장소에는 커밋하지 않았다.
