# 2A 저장 증거 검색 완전성 — 독립 구현 검토

작성 일시: 2026-11-23 11:37 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)
수정 일시: 2026-11-23 13:29 KST (UTC+09:00) — 부록 R3(`tests/test_traffic_snapshot_copy.py` 검토) 추가
수정 일시: 2026-11-23 13:50 KST (UTC+09:00) — 부록 R2·R1(후속 수정 재검토) 추가

검토 대상은 [개선 로드맵](../evidence-improvement-roadmap.md) 단계 2A(A.3, AC2A-1~7)의 구현이다. 1단계 출력 보호 검토와 분리했다. 1단계 변경은 "2A가 1단계 정제를 깨뜨렸는가"와 "현재 작업 트리의 전체 회귀"만 본다. 저장소 코드는 수정하지 않았다. 결함 주입과 HEAD 대조는 스크래치 디렉터리 사본에서만 수행했다. 모든 실행은 합성 fixture를 사용한 오프라인 실행이며, 외부 대상과 네트워크는 사용하지 않았다.

기준 상태: base-harness HEAD `0969ad7` + 미커밋 작업 트리(2026-11-23 11:23 KST 기준 mtime). 검토 시 `app.py`·`traffic/store.py`는 11:23, `report/reporter.py`·`server/api.py`는 11:22, `docs/api/server.md`·`docs/api/reporter.md`는 11:21에 마지막으로 수정된 상태였다.

## 1. 결론

| 판정 | 내용 |
| --- | --- |
| **2A 기능 자체** | **비차단(조건부 승인).** AC2A-1~7 중 2A 범위의 관찰값은 모두 구현되었고 테스트로 단언된다. 2B 소관인 `evidence_state`는 제외했다. 결함 주입 9종 중 9종이 테스트 실패로 검출되었다. 확인된 2A 결함 D1~D4는 계약 위반이 아니라 오분류 또는 문서 누락이다. |
| **현재 작업 트리 병합/배포** | **차단.** 보고된 "178건 통과"는 재현되지 않았다(현재 177 통과·1 실패). 전체 스위트는 1,503 통과·11 실패이며, 같은 11건은 HEAD에서 모두 통과한다. 원인은 1단계 정제 변경 10건(XSS 판정 9건, 로그 경로 1건)과 2A·증거 작업과 무관한 실험 설정 변경 1건이다. |

## 2. 실행 기록

| 명령 (`base-harness/`에서 실행) | 결과 |
| --- | --- |
| `.venv/bin/python -m pytest -o addopts="" -q tests/test_engine.py tests/test_policy.py tests/test_app.py tests/test_bola_http_auth.py tests/test_exports.py tests/test_reporter_workflow.py tests/test_prompts.py tests/test_server.py tests/test_traffic.py` | **177 통과, 1 실패.** 파일별 수집 수(41+43+5+5+7+28+26+10+13)의 합이 178이라, 보고된 178건 명령으로 추정했다. 실패는 `test_app.py::test_scan_flow_links_finding_log_and_http_record`(`tests/test_app.py:101`)다. |
| `.venv/bin/python -m pytest -o addopts="" -q tests/test_reporter_workflow.py tests/test_server.py tests/test_exports.py tests/test_traffic.py tests/test_traffic_integration.py tests/test_reporter.py` | 86 통과 |
| `.venv/bin/python -m pytest -o addopts="" -q` (전체) | **1,503 통과, 11 실패** (아래 §6) |
| HEAD `git archive` 사본에서 위 11건이 속한 5개 파일 실행 | 125 통과, 0 실패 → 11건 모두 작업 트리 변경으로 생긴 회귀다 |
| `.venv/bin/ruff check` (2A 변경 파일 6개) | 통과. `ruff format --check`에서는 4개 파일이 재포맷 대상으로 나왔다(차단 아님). |

시스템 `python`이 아니라 저장소 `.venv`를 사용했다. `pyproject.toml`의 `addopts = "-q"`는 요약 줄을 숨기므로 `-o addopts=""`로 덮어썼다.

## 3. 기존 통과와 새 동작 커버리지의 구분

`tests/test_traffic.py`, `tests/test_server.py`, `tests/test_traffic_integration.py`는 이번 변경에서 수정되지 않았다(`git status` 기준). 따라서 178건 중 **2A의 새 동작을 단언하는 테스트는 `tests/test_reporter_workflow.py`의 5건뿐**이다. 나머지는 기존 계약의 회귀 검사다. 이 회귀 검사는 run 격리, 정렬, 불변성, 501 경로를 보존하는지 확인할 뿐 새 필드를 검사하지 않는다.

| 새 2A 테스트 | 위치 |
| --- | --- |
| `test_audit_search_boundaries_and_readonly_snapshot` | `tests/test_reporter_workflow.py:773` |
| `test_audit_sql_pages_and_report_candidate_metadata` | `tests/test_reporter_workflow.py:818` |
| `test_missing_empty_corrupt_and_response_only_audit_states` | `tests/test_reporter_workflow.py:844` |
| `test_audit_active_wal_reads_committed_rows_without_mutating_sources` | `tests/test_reporter_workflow.py:894` |
| `test_report_last_allowed_row_is_inspected` | `tests/test_reporter_workflow.py:913` |

같은 파일의 `test_public_outputs_preserve_evidence_and_omit_rejected_quotes`와 `test_legacy_zip_download_checks_disk_members_and_preserves_source` 외 export 관련 테스트(`:933` 이후)는 1단계 소관이다. 2A 검토에서는 "정제 회귀 없음"의 근거로만 사용했다.

새 저장소 API(`read_only`, `open_on_append`, `last_seq`, `has_after`, 확장된 `count`, `verify_snapshot`, WAL 사설 사본)에는 **저장소 단위 테스트가 없다.** 모두 HTTP 통합 테스트로만 간접 관찰된다.

## 4. AC2A-1~7 추적

| AC | 구현 (파일:줄) | 테스트 단언 (파일:줄) | 판정 |
| --- | --- | --- | --- |
| AC2A-1 DB 없음 → 파일 미생성, `not_configured` | 조회는 `TrafficStore(..., read_only=True)`(`app.py:629`)로 열고, 파일이 없으면 `FileNotFoundError`(`traffic/store.py:146-149`)가 기본 응답(`app.py:630`)으로 이어진다. 보고서는 `render(None, "not_configured")`(`app.py:721`)를 거쳐 `TRAFFIC_STORE_MISSING`(`report/reporter.py:1587-1593`)으로 거절한다. 재검증은 `open_on_append=True`(`app.py:768`)이며, 첫 쓰기 전에는 메모리 뷰(`store.py:149`)를 쓰다가 append 시 재연결한다(`store.py:436-441`). | `:865-866` `/traffic` `storage=not_configured`, `as_of_seq=None`, `matched_total=None`, `has_more=False`. `:870-873`은 `TRAFFIC_STORE_MISSING`과 `coverage=not_searched`, `:874-875`는 `/revalidate`(미지원 체크) 200 뒤 `traffic.sqlite3*` 0건을 단언한다. | 충족. 단, `POST /report`의 `search.storage == "not_configured"`는 직접 단언하지 않는다(G4). |
| AC2A-2 자동 검색 2,000/2,001 | 스캔 루프는 `reporter.py:1302-1324`, 경계 판정은 `:1325-1334`(`has_after`), 정정된 `search_truncated` 계산은 `:1335`에 있다. | `:792-793` 2,000행 불일치 → `scanned=2000`, `complete`, `search_truncated=False`. `:796-798` 2,001번째에만 일치 → `no_evidence`, `search_truncated`, `scan_limited`, `candidate_limited=False`. `:920-921`은 마지막 허용 행(2,000번째)이 일치하면 `bound`·`complete`임을 단언한다. | 충족. `:792`에서 `status == "no_evidence"`는 단언하지 않는다(G5). `evidence_state=unverified(scan_limited)`는 2B 소관이다. |
| AC2A-3 텍스트 5,000/5,001 | `app.py:650-675`, 정확히 5,000행에 닿았는지 확인하는 판정은 `app.py:665` | `:801-803` 정확히 5,000행, 마지막 행 일치 → `matched_total=1`, `has_more=False`, `complete`. `:808-810` 5,001번째에만 일치 → `matched_total=None`, `has_more=None`, `scanned=scan_limit=5000`, `scan_limited`. | 충족 |
| AC2A-4 SQL 35건 페이지 | `count`(`store.py:690`)는 `search`와 같은 `_where`(`store.py:500-559`)를 쓴다. 페이지 계산은 `app.py:641-648`에 있다. | `:826`(0: 10/35/true), `:832-836`(10: 10/true, 30: 5/false, 첫 ID까지 확인) | 충족 |
| AC2A-5 `as_of_seq` 고정 | `seq <= ?` 조건(`store.py:557`), `min(last_seq, 요청값)`(`app.py:636-638`), API 허용 목록과 파싱(`api.py:1085`, `:1122`) | SQL 경로는 `:827-832`(5건 추가 후 `matched_total=35` 유지), 텍스트 경로는 `:811-814`(`resumed == page`), 음수 거부는 `:841`(400)에서 단언한다. | 충족 |
| AC2A-6 응답 없는 일치 3건 | `reporter.py:1315-1316`, `detail` 분기 `:1430-1432` | `:883-884` `no_evidence`, `no_response_count=3`, `complete` | 충족(2A 범위). `evidence_state`는 2B 소관이다. |
| AC2A-7 손상 500 / 빈 DB 200·0 | `TrafficStoreUnreadable`(`app.py:633`, `:685`) → `api.py:1128-1133`. 보고서는 `render(None, "unreadable")`(`app.py:723`, `:729`)로 처리한다. | `:879-880` 스키마만 있는 빈 DB → `matched_total=0`, `available`, `as_of_seq=0`. `:887` 손상 → 500 `traffic_store_unreadable`, `:888-890` 보고서 `storage=unreadable`, `:891` 손상 파일 바이트 불변. | 충족. 0바이트 파일은 D2에서 다룬다. |

### 요청된 추가 관점

| 관점 | 근거 | 판정 |
| --- | --- | --- |
| 활성 WAL 사본 일관성·원본 비변경 | `store.py:153-172`: WAL이 비어 있으면 `immutable=1`로 열고 `verify_snapshot`(`:251`)으로 stat을 재확인한다. WAL이 비어 있지 않으면 사설 사본(`:202-221`)을 쓰며, 이는 원본 DB에 read mark를 남기지 않기 위한 선택이다. 테스트 `:894-910`은 열린 writer가 있는 WAL에서 커밋된 행이 보이고 `traffic.sqlite3*` 바이트가 불변임을 단언한다. 프로브 결과도 같았다: 원본 불변, `traffic-audit-*` 임시 디렉터리 누수 0. | 순차 상황에서는 충족 |
| 동시 쓰기 | 테스트 없음. 프로브 결과는 D1 참조. | **확인 결함 D1** |
| run 격리 | `_where`가 항상 `run_id = ?`를 넣는다(`store.py:521-522`). `last_seq`도 run 범위다(`:670-675`). API는 행 단위 cross-run 검사를 추가했다(`api.py:1141`). 프로브: 같은 DB에 r1 5,000행과 r2 3행이 있을 때 r1의 텍스트 검색은 `complete`·1건이고(r2 행이 뒤에 있어도 `has_after`에서 제외), r2는 3건·`as_of_seq=5003`이었다. 결함 주입으로 `run_id` 조건을 제거하자 기존 테스트 10건이 실패했다. | 충족. 새 경로(`count`, `has_after`, `last_seq`)에 대한 2A 전용 2-run 테스트는 없다(G1). |
| seq 고정·페이지 일관성 | AC2A-5 행 참조. 프로브: `as_of_seq=10` → `matched_total=10`, `as_of_seq=2**70` → 마지막 seq로 고정, offset이 끝을 넘으면 `returned_count=0`·`has_more=False`. | 충족 |
| 2,000/5,000 경계 | AC2A-2·3 행 참조. 결함 주입: 경계 탐침을 제거하거나 항상 제한으로 판정하도록 바꾸면 모두 실패했다. | 충족 |
| exact count·부분 검색의 의미 | `matched_total`은 텍스트 검색을 끝까지 했을 때만 수치이고(`app.py:672`), `has_more`는 `limited and not more`일 때만 `null`이다(`:673-675`). 다음 일치를 이미 관찰했다면 `true`가 되는데, 이는 A.3 표보다 정밀한 동작이며 `server.md:133`에 문서화되어 있다. SQL 경로의 `search.scanned`는 페이지에 실린 행 수(`app.py:647`)로, A.3의 "실제로 읽은 행 수"와 다르다. | 의미는 일관된다. 로드맵과 다른 부분은 D4에서 다룬다. |
| HTTP 오류 계약 | 500 `traffic_store_unreadable`(`api.py:1128-1133`, 고정 메시지), `as_of_seq` 비정수는 400 `invalid_query_param`(`api.py:581-586`), 미구성 매니저에 `as_of_seq`를 주면 501(`api.py:1125-1126`, `engine/manager.py:418-424`), 404·501·cross-run 500은 기존 경로를 유지한다. | 충족. `as_of_seq`→501 경로는 테스트가 없다(G3). |
| 1단계 정제 회귀(2A가 원인인 것) | `/traffic` 응답은 여전히 `_sanitize_json`(`api.py:1135`)을 통과하고, WAL 테스트는 `BEARER` 부재를 단언한다(`:909`). 보고서 `search` 메타데이터는 `sanitize_output`을 거쳐 기록된다(`reporter.py:654`). 2A 변경으로 생긴 정제 회귀는 발견되지 않았다. | 2A 원인 회귀 없음. 1단계 자체의 회귀는 §6에서 다룬다. |

## 5. 확인된 2A 결함

| ID | 심각도 | 내용과 재현 | 영향 |
| --- | --- | --- | --- |
| **D1** | 중 | 쉬지 않고 append하는 writer 프로세스가 있으면 `/traffic` 읽기가 **370회 중 370회** `TrafficStoreUnreadable("traffic WAL changed during snapshot creation")`로 실패했다(4초 측정). 사본을 2회 시도한 뒤 바로 포기하기 때문이다(`store.py:212-221`). 같은 예외는 `/traffic`에서 500 `traffic_store_unreadable`(손상과 같은 코드)이 되고, `POST /report`에서는 200 + `storage=unreadable`(`app.py:722-729`)이 된다. 초당 2·10·50건으로 쓰는 writer에서는 6개 조합 모두 0건 실패였다(시드 100·3,000행). | 실행 중인 run을 조회하다 쓰기가 몰리면 "손상"으로 오보한다. 일시적 경합과 영구 손상을 구분할 수 없어 감사자가 오판할 수 있다. |
| **D2** | 낮음 | 0바이트 `traffic.sqlite3`는 `no such table: traffic_meta` → 500 `traffic_store_unreadable`이다. 파일은 변경되지 않는다. AC2A-7의 "빈 DB"는 스키마를 초기화한 DB로만 시험했다. | 스키마 이전에 중단된 생성(0바이트)을 손상으로 볼지 빈 저장소로 볼지 명세에 없다. |
| **D3** | 낮음 | 새 사유 코드 `TRAFFIC_STORE_UNREADABLE`(`reporter.py:1591`)이 `docs/api/reporter.md`와 로드맵 A.3·A.6에 없다. `reporter.md:106`에는 `TRAFFIC_STORE_MISSING`만 적혀 있다. | 소비자가 모르는 사유 코드를 받게 된다. |
| **D4** | 낮음 | SQL 경로의 `search.scanned`가 페이지 길이다(`app.py:647`). `server.md:134`에는 적혀 있지만, 로드맵 A.3은 "실제로 읽은 행 수"로 정의한다. 명세 원칙상 바꿔야 하면 "이 부록을 먼저 고친다"(로드맵 `:43`)고 했는데, 고쳐지지 않았다. | 명세와 구현 문서가 불일치한다. |

## 6. 1단계 정제 회귀 (2A 범위 밖, 통합 차단 사유)

HEAD 사본에 작업 트리 파일 일부만 덮어써 원인을 분리했다.

| 실패 | 원인 파일 (분리 결과) | 성격 |
| --- | --- | --- |
| `tests/test_app.py:101` `report["run"]["log_path"] == str(output.log_path)` (basename 반환) | `report/json_reporter.py`의 `public_log_path`. 이 파일 하나만 덮어써도 1건이 재현된다. | 1단계 의도 변경이지만 테스트를 갱신하지 않았다. "178 통과"와 모순된다. |
| `test_xss_verify_reflected.py` 2건, `test_xss_verify_dom.py` 5건, `test_xss_browser_probe_report.py` 2건: 판정 `PASS/FAIL` 대신 `REVIEW` | `audit/jsonl.py` + `audit/reader.py`(`sanitize_output`을 원시 워커 이벤트 쓰기·읽기에 적용). 이 둘만 덮어써도 9건이 재현된다. | **기능 회귀.** 증거 연결이 끊겨 XSS 스캔 판정이 보류로 떨어진다. |
| `tests/test_experiment.py::test_bank_download_experiment_is_valid_and_time_limited` (`max_run_seconds` 2400 ≠ 600) | `experiments/bank-file-download.json` 변경 | 증거 작업과 무관한 설정 변경 |

## 7. 테스트 공백 (미검증)

| ID | 공백 |
| --- | --- |
| G1 | 2개 run이 같은 DB에 있을 때 `matched_total`·`as_of_seq`·`has_after`의 run 격리를 2A 테스트로 단언하지 않는다. 본 검토의 프로브로만 확인했다. |
| G2 | 동시 쓰기 중 읽기, `immutable=1` 경로에서의 체크포인트 경합(`verify_snapshot`), 임시 사본 정리를 단언하는 테스트가 없다. |
| G3 | `search_traffic_page`가 없는 커스텀 매니저에 `as_of_seq`를 보내면 501이 되는지 테스트가 없다. |
| G4 | AC2A-1의 `POST /report` 응답에서 `search.storage == "not_configured"`를 단언하지 않는다. |
| G5 | AC2A-2의 2,000행 불일치 사례에서 `status == "no_evidence"`를 단언하지 않는다. |
| G6 | rollback journal 모드 구형 DB에 hot `-journal`이 있을 때 `immutable=1`이 이를 무시하고 읽는 위험은 실험하지 않았다. 현행 스키마는 WAL을 강제한다(`store.py:274`). |
| G7 | 명시 바인딩의 `store.get`은 `as_of_seq`로 고정되지 않는다. 자동 검색만 고정된다. 의도인지 명세에 없다. |

## 8. 결함 주입 결과 (스크래치 사본, 저장소 코드 불변)

명령: `pytest tests/test_reporter_workflow.py tests/test_traffic.py tests/test_server.py`. 변형하지 않은 사본은 57건 모두 통과했다.

| 주입한 결함 | 실패한 테스트 |
| --- | --- |
| 텍스트 5,000 경계 탐침 제거 | `:773` |
| 보고서 2,000 경계를 항상 제한으로 판정 | `:773`, `:913` |
| `seq <= as_of_seq` 조건 제거 | `:773`, `:818` |
| `count`가 run 외 필터를 무시 | `:818`, `:894`, `test_traffic.py` 1건 |
| 조회가 쓰기 모드로 DB를 생성 | `:773`, `:844`, `:894` |
| `no_response_count` 미집계 | `:844` |
| WAL 무시(항상 `immutable`) | `:894` |
| 손상을 미구성으로 처리 | `:844`, `test_server.py` 1건 |
| `_where`의 `run_id` 조건 제거 | 기존 테스트 10건 |

## 9. 문서 시각 규칙 점검 ([docs/AGENTS.md](../../AGENTS.md))

- `docs/api/server.md:3`, `docs/api/reporter.md:3`: 둘 다 `수정 일시: 2026-11-23 11:21 KST (UTC+09:00)`이다. 파일 mtime(11:21:41 KST)과 일치하고 형식도 맞다. 두 문서에는 `작성 일시`가 없지만, 최초 작성 시각을 확인할 수 없으면 추정하지 않는다는 규칙에 부합한다. **준수.**
- 참고: 이후 11:22~11:23에 `api.py`·`reporter.py`·`app.py`·`store.py`가 수정되었다. 문서 본문이 그 변경을 반영해야 하는지는 확인하지 않았다. 다만 D3·D4의 누락은 그 시점 이전부터 있었다.

## 10. 구현자용 수정 지시

1. **D1:** `_private_wal_snapshot`의 실패를 "손상"과 분리한다. 경합 실패는 짧은 백오프 재시도(예: 최대 5회, 총 대기 1초 이하) 후 별도 코드로 보고한다. 예를 들어 `/traffic`은 `503 traffic_store_busy`, 보고서는 `storage=busy` 또는 기존 `unreadable` + `unverified_reason`으로 구분한다. 코드 이름을 정하기 전에 로드맵 A.3·A.6을 먼저 고친다. 동시 writer 프로세스를 띄운 회귀 테스트를 추가한다.
2. **D2:** 0바이트 DB의 판정(손상 500 또는 빈 저장소 200·0)을 로드맵 A.3 상태표에 명시하고 테스트를 추가한다.
3. **D3:** `TRAFFIC_STORE_UNREADABLE`을 `docs/api/reporter.md`와 로드맵 A.3에 등록한다.
4. **D4:** 로드맵 A.3의 `search.scanned` 정의를 구현(SQL 경로 = 페이지에 실린 행)에 맞추거나, 구현을 명세에 맞춘다.
5. **G1·G3·G4·G5**에 해당하는 단언을 `tests/test_reporter_workflow.py`에 추가한다. 2-run 격리, `as_of_seq`→501, 보고서 `storage` 라벨, 2,000행 `no_evidence`가 대상이다.
6. **통합 차단 해소(1단계 담당):** 원시 워커 감사 로그(`audit/jsonl.py`, `audit/reader.py`)에서 `sanitize_output`을 걷어내거나, XSS 증거 연결에 필요한 필드를 보존하도록 범위를 좁힌다. `tests/test_app.py:101`은 의도한 동작(basename)에 맞게 갱신하거나 구현을 되돌린다. `experiments/bank-file-download.json` 변경은 해당 작업자에게 확인한다.

## 11. 재검증 명령

```sh
cd base-harness
# 2A 대상 + 보고된 178건 집합
.venv/bin/python -m pytest -o addopts="" -q tests/test_engine.py tests/test_policy.py tests/test_app.py tests/test_bola_http_auth.py tests/test_exports.py tests/test_reporter_workflow.py tests/test_prompts.py tests/test_server.py tests/test_traffic.py
# 2A 신규 테스트만
.venv/bin/python -m pytest -o addopts="" -q tests/test_reporter_workflow.py -k "audit or last_allowed"
# 1단계 회귀 확인
.venv/bin/python -m pytest -o addopts="" -q tests/test_app.py tests/test_xss_verify_reflected.py tests/test_xss_verify_dom.py tests/test_xss_browser_probe_report.py tests/test_experiment.py
# 전체 (기대: 0 실패)
.venv/bin/python -m pytest -o addopts="" -q
```

D1을 수정한 뒤에는 쉬지 않고 append하는 writer 프로세스를 띄운 채 `Harness.search_traffic_page`를 반복 호출한다. 실패가 0건이거나 별도의 busy 코드로만 나와야 한다. 본 검토의 프로브 스크립트는 세션 스크래치에만 있으며 저장소에 커밋하지 않았다.

## 12. 수정 결과 재검토 (2026-11-23 11:49 KST)

대조한 문서는 [수정 결과](evidence-stage2a-review-fix-results.md), 이 문서의 §1~§11, [test-strategy.md](../../engineering/test-strategy.md)다. 구현과 테스트 코드는 수정하지 않았다. 2B도 시작하지 않았다. 결함 주입은 스크래치 사본에서만 수행했다.

### 12.1 기준 상태 확인

| 항목 | 관찰 |
| --- | --- |
| 작업 트리 `git diff --binary \| sha256sum` | `6189fecf…fda078`이다. 수정 결과 문서가 기록한 최종 실행 직전 값과 같다. 재검토 실행 전후에 바뀌지 않았다. |
| `docs/evidence-management/patches/evidence-stage2a-review-fix.patch` | SHA-256 `b7c5139c…968d49`로 문서 기록과 같다. `git apply -R --check` 통과. 대상 파일은 9개(문서 3, 소스 5, 테스트 1)다. |
| 118건 명령 (7개 파일) | **118 통과, 0 실패** (6.36초) |
| `-k 'audit or last_allowed'` | **11 통과**, 29 deselected. 118건 집합의 일부다. 수정 전부터 있던 2A 테스트 5건과 새 테스트 6건으로 구성된다. |
| ruff (변경 소스 5개 + 테스트) | 통과 |

**11건의 구성.** 기존 5건은 `:773`, `:818`, `:844`, `:894`, `:913`이다. 이 중 `:792`, `:827`, `:875`에는 단언이 추가되었다. 새 6건은 `test_audit_two_run_shared_database_scope`(`:983`), `test_audit_zero_bytes_and_rollback_journal`(`:1018`), `test_audit_checkpoint_during_immutable_read`(`:1083`), `test_audit_saturated_writer_and_private_copy_cleanup`(`:1115`), `test_audit_explicit_binding_shares_automatic_snapshot`(`:1178`), `test_audit_expired_private_copy_budget`(`:1216`)다. 나머지 107건은 회귀 확인용이며 새 동작을 단언하지 않는다. `test_traffic.py` 13, `test_reporter.py` 21, `test_manager_operations.py` 7, `test_exports.py` 7, `test_server.py` 10, `test_architecture.py` 21, `test_reporter_workflow.py`의 2A 외 28건이 여기에 해당한다. 118건은 이전 178건 집합과 파일 구성이 달라 수치를 직접 비교할 수 없다.

**1단계·전체 스위트와의 구분.** 같은 트리에서 전체 스위트는 **1,548 통과, 10 실패**다. 실패는 XSS 판정 9건(1단계 `audit/jsonl.py`·`audit/reader.py` 원인, §6)과 `test_experiment.py` 1건(실험 설정)이다. `tests/test_app.py:101`은 이제 통과한다. 위 10건은 2A 실행 집합에 들어 있지 않다. 따라서 **2A 합격은 1단계 합격이나 전체 스위트 합격을 뜻하지 않는다.** 작업 트리 병합 차단 판정(§1)은 1단계 원인으로 유지된다.

### 12.2 독립 오프라인 프로브 (합성 DB, 스크래치 디렉터리)

`Harness.search_traffic_page`를 직접 호출했다. 오류 클래스는 API의 HTTP 매핑(`server/api.py:1136` 503, 기존 500)에 대응한다.

| 사례 | 관찰 | 계약 |
| --- | --- | --- |
| DB 없음 | 200 형태, `not_configured`, `matched_total=null`, `has_more=false`. 파일 생성 0건 | 일치 |
| 스키마가 유효한 빈 DB | `available`, `matched_total=0`, `as_of_seq=0`. 파일 해시 불변 | 일치 |
| 0바이트 / 비 SQLite 8KiB / 다른 스키마 | 셋 다 `TrafficStoreUnreadable`(500). 각각 `empty traffic store file`, `file is not a database`, `no such table` 때문이다. 0바이트 파일은 그대로 남는다. | 일치 |
| 열린 writer의 비어 있지 않은 WAL | 21건 모두 보인다. DB·WAL·SHM 해시 불변 | 일치 |
| run 격리·시점 고정 | 한 DB에 r1 5,001행과 r2 4행이 섞여 있다. r1 텍스트 검색(5,000번째 일치 후 r1 행 1개 더 있음)은 `scan_limited`, `matched_total=null`, `has_more=null`, pin=5003(r1 마지막 seq)이다. r2는 4건, pin=5005다. `as_of_seq=5`는 5건이다. | 일치 |
| 포화 writer(대기 없는 연속 append) | 3초 동안 15회 모두 `TrafficStoreBusy`(503)다. 500은 0건, 최장 지연 0.21초 | D1의 오분류 해소 |
| 초당 50건 writer | 135회 모두 성공, 최장 지연 0.013초 | 일치 |
| `traffic-audit-*` 임시 디렉터리 | 모든 사례 뒤 0개 | 일치 |

참고로, DB 첫 16바이트를 손상시켜도 같은 내용의 page 1 프레임이 WAL에 있으면 사본에서 정상으로 읽힌다(4건). 이는 SQLite의 WAL 우선 읽기 동작이며 결함으로 보지 않는다.

### 12.3 결함 주입 (스크래치 사본, `-k 'audit or last_allowed'`)

| 주입한 결함 | 실패한 테스트 |
| --- | --- |
| API에서 busy를 500 `traffic_store_unreadable`로 매핑 | `:1018`, `:1083`, `:1115`, `:1216` |
| rollback journal 검사 제거 | `:1018` |
| 체크포인트 감지를 `TrafficSchemaError`로 되돌림 | `:1083` |
| 보고서에서 busy를 unreadable로 기록 | `:1018` |
| **청크 단위 복사 기한 검사 제거** | **없음(11 통과)**. 시도 끝의 `time.monotonic() < deadline` 검사(`store.py` `_private_wal_snapshot`)가 같은 503을 만들어 구별되지 않는다. |
| **최초 크기까지만 복사하는 제한 제거** | **없음(11 통과)**. 크기가 늘면 stat 비교에서 어차피 busy가 된다. 차이는 복사 시간뿐이다. |

### 12.4 항목별 판정 (수정된 작업 트리 기준)

| 항목 | 판정 | 근거 |
| --- | --- | --- |
| AC2A-1 | **작동** | `:868`, `:875`(보고서 `storage=not_configured` 추가), `:877-878`. 프로브에서 파일 생성 0건 |
| AC2A-2 | **작동** | `:792`(2,000행 `no_evidence` 추가)·`:793-799`, 대조군 `:913` |
| AC2A-3 | **작동** | `:802-814`. 2-run 경계는 `:983`, 프로브 결과도 같다. |
| AC2A-4 | **작동** | `:827-836`. `scanned=10`(`:827`) 추가 |
| AC2A-5 | **작동** | `:830-836`, `:812-815`, 프로브 `as_of_seq=5` |
| AC2A-6 | **작동(2A 범위)** | `:886-887`. `evidence_state`는 2B로 미확인 |
| AC2A-7 | **작동** | 손상 500·빈 DB 200 0건(`:882-894`), 0바이트 500(`:1018` 후반), 프로브 결과도 같다. |
| D1 동시 쓰기 오분류 | **작동 + 잔여 위험** | 503 `traffic_store_busy`(`api.py:1136`), 보고서 `storage=busy`(`app.py:728`, `:736`), `TRAFFIC_STORE_BUSY`(`reporter.py:1590`). 5회 시도와 1초 예산(`store.py:31-32`)이 적용된다. 잔여: 포화 writer 아래에서는 성공하는 읽기가 0건이다. 계속 재시도해도 실행 중에는 감사할 수 없다(liveness). 청크 단위 기한은 §12.3처럼 테스트가 구별하지 못한다. |
| D2 0바이트 | **작동** | `store.py:164`에서 500으로 처리하고, 로드맵 A.3 상태표에 명시했다. |
| D3 사유 코드 문서화 | **작동** | `reporter.md:106`, 로드맵 A.3·A.6에 `TRAFFIC_STORE_BUSY`/`UNREADABLE`이 등록되었다. |
| D4 `scanned` 정의 | **작동** | 로드맵 A.3을 구현에 맞췄고 `:827`에서 단언한다. |
| G1 2-run 격리 | **작동** | `:983`. 다른 run 행을 pin 안에 넣은 상태에서 SQL 전체 수와 텍스트 범위를 확인한다. |
| G2 동시성·사본 정리 | **작동 + 잔여 위험** | `:1083`, `:1115`, `:1216`, 임시 디렉터리 0개. 단일 파일 I/O 호출이 장시간 멈추는 경우는 미검증이다(수정 문서에 명시). |
| G3 `as_of_seq`→501 | **작동** | `:983` 끝부분 |
| G4 보고서 storage 라벨 | **작동** | `:875`, `:1018`(busy·unreadable) |
| G5 2,000행 상태 | **작동** | `:792` |
| G6 rollback journal | **작동 + 잔여 위험** | `:1018`: 실제 crash journal에서 503이 나고 원본 바이트가 불변이며, 다른 클라이언트가 복구한 뒤 200이 된다. 잔여: 내용이 남은 비활성 저널(PERSIST 모드, 또는 writer가 다시 열지 않는 crash)은 **영구 503**이 된다. 운영자가 복구할 때까지 "재시도 가능"이라는 의미와 맞지 않는다. |
| G7 명시 바인딩 시점 | **작동** | `:1178`: pin 이후 커밋은 거절되고 이전 거래는 승인된다. 근거는 읽기 전용 연결의 단일 `BEGIN` 트랜잭션이다. |

test-strategy.md 기준 대조: 거부 경로에 대해 반환값과 원본 비변경을 함께 단언하고, 복구 후 200인 허용 대조군을 둔다(기준 3). 수정 문서에는 수정 전 실패 기록(11:42:21, 2건 실패)이 남아 있다(기준 1·5). 기대값은 독립 입력, 즉 writer의 커밋 수와 고정 fixture에서 얻는다(기준 2). §12.3의 두 비검출 항목은 기준 4·5에 따라 "미검증"으로 기록한다.

### 12.5 결론과 남은 일

- **2A: 차단 해소, 승인.** AC2A-1~7(2A 범위), D1~D4, G1~G7 모두 작동한다. 미확인은 AC2A-6의 `evidence_state`(2B)뿐이다.
- **잔여 위험(비차단):** (R1) 포화 쓰기에서 감사 읽기가 계속 503이다. (R2) 남은 rollback journal은 운영자가 복구하기 전까지 503이다. (R3) 청크 단위 복사 기한과 최초 크기 제한을 구별하는 테스트가 없다. 필요하면 R3는 거대 파일 + 합성 시계 사례로 보강한다.
- **차단 유지(2A 밖):** 1단계 XSS 판정 회귀 9건, 실험 설정 1건

재검증 명령:

```sh
cd base-harness
.venv/bin/python -m pytest -o addopts='' -q tests/{test_reporter_workflow,test_traffic,test_reporter,test_manager_operations,test_exports,test_server,test_architecture}.py   # 118
.venv/bin/python -m pytest -o addopts='' -q tests/test_reporter_workflow.py -k 'audit or last_allowed'   # 11
.venv/bin/python -m pytest -o addopts='' -q   # 전체: 현재 10 실패(2A 밖)
```

## 부록 R3. 사본 복사기 단위 시험 검토 (2026-11-23 13:29 KST)

대상: `tests/test_traffic_snapshot_copy.py`(SHA-256 `601f8177…1115fe`, mtime 13:27 KST)의 4건. 검증 대상 구현은 `TrafficStore._copy_snapshot_file`(`src/base_harness/traffic/store.py`)이다. 추적 diff는 `6189fecf…fda078`로 §12와 같다. 이번 검토에서 구현과 테스트를 바꾸지 않았고 스캐너도 실행하지 않았다.

| 시험 | 구성 | 판정 |
| --- | --- | --- |
| `test_copy_starts_no_read_at_or_after_deadline[before]` (`:41-65`) | 첫 읽기 뒤 모의 시계가 9가 된다(기한 10). | **허용 대조군.** 전체 복사, busy 아님, 대상 바이트와 원본이 같다. 항상 busy인 구현과 끝까지 읽는 구현을 구별한다. |
| `[at]`, `[past]` | 첫 읽기 뒤 시계가 10, 11이 된다. | 기한 이후 시작한 읽기가 0건이다(`:60`). 대상은 첫 청크만 있고(`:61-63`), `TrafficStoreBusy`가 발생하며(`:65`), 원본은 불변이다(`:64`). `at`이 `>=` 경계를 고정한다. |
| `test_copy_reads_only_initial_extent_while_source_grows` (`:68-85`) | 첫 읽기 직후 실제 파일에 접미사를 append한다. | 모든 읽기가 최초 크기 안에 있다(`:83`). 합계가 최초 크기와 같고(`:84`), 대상이 원래 바이트와 같으며(`:85`), 원본에는 접미사가 실제로 붙었다(`:81`). 마지막 항목이 경합이 실제로 일어났다는 대조 근거다. |

**관찰 방식:** `os.fdopen`을 감싸 실제 파일 스트림의 `read` 시작 시각·offset·길이를 기록한다(`:16-38`). 기대값은 독립 입력인 `PAYLOAD`와 최초 크기에서 얻는다(test-strategy 기준 2). 거부 경로에서는 반환(busy)과 부작용(대상 바이트, 원본 불변)을 함께 단언한다(기준 3). 1MiB 경계를 넘는 서로 다른 영역(A·B·tail)을 두어 잘림·중복·접미사 읽기를 구별한다.

**단독 가드 제거 검출 (스크래치 사본, 이 파일만 실행):**

| 변형 | 실패 |
| --- | --- |
| 청크 단위 기한 검사 제거 | `[at]`, `[past]` |
| 최초 크기 제한 제거(`read(1 MiB)`) | `initial_extent` |
| 기한 경계 `>=` → `>` | `[at]` |
| 첫 청크 뒤 항상 busy | `[before]`, `initial_extent` |
| 크기 무시하고 EOF까지 읽기 | 4건 모두 |

§12.3에서 통합 시험이 놓친 두 가드(청크 기한, 최초 크기)는 이제 각각 단독으로 검출된다. **R3 해소.**

**실행 결과:** 4건 통과, 20회 반복에서도 모두 통과했다. 2A 집중 집합과 함께 실행하면(`-k 'audit or last_allowed or copy'`) 15 통과다. 118건 집합에 이 파일을 더하면 122 통과다. ruff는 통과했다.

**보장 한계:**
- 모의 시계는 청크 사이에서 기한을 확인하는 논리만 검증한다. 벽시계 지연, 즉 한 번의 `read`가 오래 멈추는 경우는 검증하지 않는다(§12 잔여 위험과 같다).
- private static 메서드를 직접 호출한다. 재시도·백오프·stat 비교를 포함한 `_private_wal_snapshot` 경로는 기존 통합 시험(§12)이 담당한다.
- `os.fdopen`을 모듈 전역에서 monkeypatch하므로, 시험 중 다른 코드가 `os.fdopen`을 쓰면 관찰 대상이 섞일 수 있다. 현재 4건 실행에서는 영향이 없었다.
- 원본 축소(`snapshot source truncated`) 분기와 비정규 파일 거부는 R3 범위 밖이라 단언하지 않는다.

**차단 여부:** 비차단. 2A 판정(§12.5)은 바뀌지 않는다. 작업 트리 병합 차단은 2A 밖의 사유로 유지된다.

```sh
cd base-harness
.venv/bin/python -m pytest -o addopts='' -q tests/test_traffic_snapshot_copy.py   # 4
.venv/bin/python -m pytest -o addopts='' -q tests/{test_reporter_workflow,test_traffic,test_reporter,test_manager_operations,test_exports,test_server,test_architecture}.py tests/test_traffic_snapshot_copy.py   # 122
```

## 부록 R2·R1. 저널 대기 사유와 포화 쓰기 후속 수정 재검토 (2026-11-23 13:50 KST)

대조 대상: [결과 문서](evidence-stage2a-r2-r1-results.md), [test-strategy.md](../../engineering/test-strategy.md), 로드맵 A.0·A.3·A.6. 코드·테스트를 바꾸지 않았고 스캐너도 실행하지 않았다. 2B는 시작하지 않았다.

### 후보 식별

| 항목 | 값 |
| --- | --- |
| 추적 diff `git diff --binary \| sha256sum` | `2a63d9f3…b48b85`. 결과 문서의 최종 확인 값과 같고, 검토 중 바뀌지 않았다. |
| 결과 문서의 파일 묶음 해시 | `8353ba26…6705c`로 같다. |
| 후속 diff 확인 방법 | 이번 수정에는 패치 파일이 없다. §12 시점(`6189fecf…`) 트리의 스크래치 사본과 현재 파일을 `diff -u`로 비교했다. 변경된 소스는 `errors.py`(`TrafficReadWait`, `TrafficStoreBusy.reason`), `traffic/store.py`(저널 사유, WAL 복사 생략, `verify_snapshot`의 저널 검사 선행), `app.py`·`report/reporter.py`(보고서 `search.reason`/`next_action`), `server/api.py`(503 본문에 사유와 후속 조치 추가)다. 문서는 `server.md`, `reporter.md`, 로드맵 A.0·A.3이 바뀌었다. |

### 실행 명령과 결과

```sh
cd base-harness
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/{test_reporter_workflow,test_traffic_snapshot_copy,test_traffic,test_reporter,test_manager_operations,test_exports,test_server,test_architecture}.py   # 126 통과
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_reporter_workflow.py tests/test_traffic_snapshot_copy.py -k 'audit or last_allowed or test_copy_'   # 19 통과, 29 deselected
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider   # 전체: 1회 1,556/10, 1회 1,555/11
```

- 126건은 8개 파일의 범위이고 제품 전체가 아니다. 전체 스위트의 고정 실패 10건은 XSS 9건과 실험 설정 1건으로, 2A 밖이다(§12.1).
- 전체 실행 2회 중 1회는 `test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds`도 실패했다. 이 시험만 단독으로 5회 돌리면 모두 통과하고, 126건 집합에서도 통과한다. 원인은 확인하지 않았다(**미확인 간헐 실패**). 2A 판정에는 넣지 않았다.

### 독립 오프라인 검증 (스크래치 pytest 파일, 저장소의 `stack` fixture로 만든 일반 traffic DB, 3회 반복)

| 검증 | 관찰 | 판정 |
| --- | --- | --- |
| R2 PERSIST 저널(정상 종료 후 남은 비활성 저널) | `/traffic` 503 `reason=rollback_journal_present`, `next_action=consult_store_owner`. 보고서는 `storage=busy`, 같은 사유·조치, `coverage=not_searched`. DB·저널 해시 불변. 소유자 역할로 저널을 제거한 뒤 200 | **원인·조치 정확, 원본 비변경** |
| R2 hot journal(트랜잭션 중 프로세스 강제 종료) | 503, 같은 사유. 해시 불변. 독립 SQLite 클라이언트가 롤백하자 미커밋 행 0건, 저널 소멸, 이후 200 | **정확** |
| R1 포화 writer(대기 없는 연속 커밋, autocheckpoint 끔) | 10회 × 3번 반복 = **30/30회 503** `snapshot_unavailable`. 회당 약 152ms, 복사 시도 5회, **WAL 복사 0회**. 매 요청 뒤 임시 파일 0개 | 계약대로 대기 사유를 반환한다. **포화가 계속되는 동안 성공은 0건**이다. |
| R1 쓰기 종료 후 | 첫 조회 200, `matched_total`이 실제 커밋 수(약 12만 건, 회차마다 다름)와 같다. 같은 `as_of_seq`로 다시 조회하면 응답이 같다. 두 조회 전후 원본 해시 불변, 임시 파일 0개 | **사후 조회 계약 충족** |
| WAL 사본 경로의 run 격리·시점 고정 | 비어 있지 않은 WAL이 있는 상태에서 run_one 3건과 다른 run 1건을 조회하면 3건만 나온다. 이후 같은 run에 1건을 추가해도 pin 조회는 3건이다. | 유지 |

**WAL 복사 생략의 안전성:** DB 복사 직후 inode·크기·ctime 중 하나가 바뀌었다면 그 시도는 원래도 성공할 수 없었다. 세 값은 원래대로 되돌아가지 않기 때문이다. 따라서 생략해도 결과는 같고 비용만 줄어든다. WAL 복사 뒤의 재검사, 기한, R3 가드는 그대로 남아 있다. 126건(2-run 격리, pin, R3 4건 포함) 통과와 위 격리 프로브가 이를 뒷받침한다.

### 결함 주입 (스크래치 사본, 19건 선택)

| 변형 | 실패 |
| --- | --- |
| WAL 복사를 항상 수행 | `test_audit_saturated_writer_and_private_copy_cleanup` |
| WAL 복사 후 재검사 생략 | `test_audit_rechecks_source_after_private_wal_copy` |
| 저널 사유를 일반 경합으로 바꿈 | 4건 (`journal_presence…[clean_persist]`, `[unknown_contents]`, `zero_bytes_and_rollback_journal`, `checkpoint_during_immutable_read[True]`) |
| `verify_snapshot`에서 저널 검사를 stat 비교 뒤로 옮김 | `checkpoint_during_immutable_read[True]` |
| **WAL 사본 루프 안의 저널 검사 제거** | **없음** |
| **보고서에서 읽기 도중 발생한 busy의 사유 누락**(`with store` 안쪽 경로) | **없음** |

검출되지 않은 두 항목은 비차단 시험 공백이다. (1) WAL 사본을 만드는 동안 rollback journal이 나타나는 경우를 시험이 다루지 않는다. 열 때의 검사와 immutable 경로의 검사만 단언된다. (2) 보고서의 busy 사유는 열기 단계 실패 경로만 단언된다. 읽기 도중 체크포인트가 일어나면 Markdown과 JSON에서 사유가 빠져도 검출되지 않는다.

### 시간 보장 표현 점검

- `server.md`, `reporter.md`, 로드맵은 요청 시간 상한을 약속하지 않는다. "elapsed copy budget"과 "복사 기한 초과"는 사유로만 쓰인다. **오인 없음.**
- 결과 문서의 "1초 복사 예산"은 **복사 단계의 단조 시계 예산**이며 요청 전체의 상한이 아니다. 수정 전 측정값 1,055·1,077ms가 그 증거다. 연결 `timeout=0` 이후의 질의와 직렬화 시간은 예산 밖이다. 결과 문서는 "OS I/O 호출 하나를 중단하는 절대 기한은 보장하지 않는다"고 적어 두었지만, "요청 전체 상한 아님"을 한 줄 덧붙이면 오인 여지가 줄어든다(문서 권고, 비차단). 회귀 시험의 `< 2` 초 단언은 합성 조건에서의 관찰이며 보장으로 읽으면 안 된다.

### 판정

- **R2: 해소.** 원인 구분, 후속 조치, 원본 비변경, 복구 후 200이 독립 fixture로 확인되었다.
- **R1: 사후 조회 계약은 충족한다.** 포화 중에는 일관된 사본만 거부하고(503, 사유 포함), 쓰기 종료 후 같은 조회는 200이며 커밋 수가 일치하고 임시 파일은 0개다. **지속적인 포화 중 실시간 가용성은 미해결**이다(성공 0/30). 결과 문서의 "3/3 503"을 운영 성공률로 일반화하지 않는다.
- **차단 여부: 2A 비차단.** 시험 공백 2건과 문서 권고 1건은 후속 과제다. 작업 트리 병합 차단(2A 밖)과 2B 보류는 로드맵 기준대로 유지한다.
