# 2B 저장 리비전 직접 조회 — 독립 구현 검토

작성 일시: 2026-11-23 14:27 KST (UTC+09:00)
수정 일시: 2026-11-23 14:39 KST (UTC+09:00) — §8 후속 후보 검토 추가. §1~§7은 이전 후보 기록이므로 그대로 둔다.

대상은 Codex가 구현한 2B다(`src/base_harness/report/revision_view.py`, 매니저·API 연결, `tests/test_revision_views.py`). 함께 [결과 문서](evidence-stage2b-revision-read-results.md)를 [test-strategy.md](../../engineering/test-strategy.md)와 [로드맵](../evidence-improvement-roadmap.md) AC2B-1~6에 대조했다. 구현과 다른 에이전트의 파일은 바꾸지 않았다. 실험은 세션 스크래치의 합성 fixture로 오프라인에서만 했다. 단계 3과 배포는 진행하지 않았다.

## 1. 판정

**2B 기능은 승인한다(조건부, 비차단).** AC2B-1~6을 독립 프로브와 결함 주입으로 확인했고 차단 결함은 없다. 수정 지시 3건(§5)은 단계 3 착수 전에 처리하는 것을 권고한다. 작업 트리 전체의 병합 판단은 기존 결정(1단계 원인의 차단)을 따르며, 이 검토로 바뀌지 않는다.

## 2. 후보 식별

| 항목 | 값 |
| --- | --- |
| 추적 diff `git diff --binary \| sha256sum` | `fa918d8e…cc8776f4857` (14:24·14:27 KST 동일) |
| `revision_view.py` | `ce3a2afa…a29008`, 451줄, mtime 14:22:37 |
| `tests/test_revision_views.py` | `fc1d34b3…02821`, 8개 시험 |
| 관련 수정 파일 mtime | `server/api.py`·`report/reporter.py` 14:20, `engine/manager.py`·`app.py` 14:14, `errors.py` 14:17 |

## 3. AC 대조

| AC | 구현 근거 | 저장소 시험 | 독립 확인 | 판정 |
| --- | --- | --- | --- | --- |
| AC2B-1 리비전별 근거 분리 | 등록된 리비전 JSON만 읽는다(`revision_view.py:277-391`). | `test_archive_survives_revision_and_restart_without_traffic`: 리비전 1의 바이트가 불변이고, B의 스냅샷은 1에서 0개, 2에서 `quote_verified` | 재시작 프로브에서 리비전 2의 B 항목이 재시작 전후 같았다. | 충족 |
| AC2B-2 DB 없이 재시작 | 매니저는 메모리 run 또는 `out_dir/<run_id>`로 위치만 정한다(`engine/manager.py:469-480`, 등록·재개 없음). | `TrafficStore.__init__`, `_private_wal_snapshot`, `_copy_snapshot_file`, `sqlite3.connect`, `get_result`, `get_snapshot`를 spy로 감싸 0회. 전체 트리의 바이트·mtime 불변 | **DB를 남긴 상태**로 재시작해도 위 spy와 `search_traffic`, `search_traffic_page`가 모두 0회였다. 재시작 전 응답과 `run_loaded`만 다르다. | 충족. 계측 타당성은 §4.1 |
| AC2B-3 오류 경로 | `_filename`(`:109-126`), 경로 구성요소별 `O_NOFOLLOW` 열기(`:46-59`, `:62-78`), 식별 불일치 409(`:289-292`, `:407-417`), 타 실행 500(`:222-265`) | `test_registered_errors_and_legacy`, `test_link_at_any_level_denied` | 다른 run의 리비전 파일을 같은 번호로 넣으면 본문 409 `revision_identity_mismatch`, 목록 `readable=false`. 다른 run의 행을 허용하는 변형은 저장소 시험이 검출했다. | 충족 |
| AC2B-4 인용 위치 | 코드포인트 `[start,end)`가 일치하고 표지만 남지 않을 때만 `verified`(`:163-173`) | `test_disk_citations_are_item_scoped_and_redacted`(두 번째 출현, 앞뒤 120자, mismatch, placeholder, 배열 필드) | 응답 본문의 `/etc/passwd` 인용은 `quote="/etc/passwd"`, span 15–26, `verified`였다. 경로 인용이 보존된다(AC1-2와 정합). 표지만으로 verified가 되는 변형은 저장소 시험이 검출했다. | 충족. 한계는 §5-3 |
| AC2B-5 항목별 독립 상태 | `_state`(`:178-219`)가 항목별 스냅샷·거절·search로만 판정한다. | `test_missing_partial_and_rejected_evidence_remain_distinct` | — (저장소 시험으로 충분) | 충족 |
| AC2B-6 리비전 0 | `revision == 0`이면 `legacy_unknown`(`:181-182`). 누락 키를 유도하지 않는다(`:370-388`). | `test_registered_errors_and_legacy`, 재시작 시험의 `/0/items/v-a` | 리비전 0을 legacy로 두지 않는 변형은 검출되었다. | 충족 |

### 마스킹·역사 파일 불변 (AC1-4 연계)

이전 버전이 쓴 파일을 흉내 내, 기록된 리비전 JSON에 평문 `token=…`, `Bearer …`, 호스트 경로, 거절 인용 canary를 직접 넣었다. 본문·항목·목록 응답 어디에도 4종이 나타나지 않았다. 리비전 파일과 `report.history.json`의 SHA-256은 조회 전후 같았다. 거절 인용 제거 코드(`:269-274`)를 없앤 변형에서도 노출은 0이었다. `sanitize_output`이 같은 일을 하므로 이중 방어이며, 결과가 같은 변형이라 시험 공백으로 보지 않는다.

항목 `excerpt`에는 저장된 응답 본문의 호스트형 경로(예: `/home/...`)가 남는다. 로드맵 A.0이 검증 대상 HTTP 기록의 경로 보존을 요구하므로 계약에 부합한다. 다만 공개 범위를 문서에 명시할 필요가 있다.

## 4. 결과 문서 주장의 타당성

### 4.1 "fallback 0회" 계측

- `sqlite3.connect`를 모듈 속성으로 바꾸므로 `store.py`의 `sqlite3.connect` 호출이 모두 잡힌다. `TrafficStore.__init__`를 클래스에서 바꾸므로 하위 클래스(`_PrivateTrafficReader`)도 덮인다. 재시작 뒤 서버가 응답하는 구간 전체에 spy가 걸려 있다.
- 한계: spy는 매니저를 만든 **뒤에** 설치된다. 매니저 초기화 시점의 접근은 범위 밖이다(요청 경로와 무관). 원본 파일은 SQLite를 거치지 않는 `open`까지 잡지 않으며, 전체 트리 바이트·mtime 비교가 이를 보완한다. atime은 비교하지 않는다.
- 결과 문서는 DB를 **지운 경우**만 다룬다. 본 검토는 **DB가 남은 경우**에도 0회임을 추가로 확인했다.

### 4.2 174건 선택 시험

결과 문서의 12개 파일 명령을 5회 실행했다. **4회 174 통과, 1회 173 통과·1 실패**였다. 실패는 `test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds`(연결 상한 1개에서 CSV가 403 대신 503)다. 이 간헐 실패는 2B 도입 전 후보(13:48, `2a63d9f3` 전체 실행)와 page-I/O 검토 때도 관찰되었으므로 2B 원인으로 보지 않는다. 원인은 여전히 미확인이며, 연결 상한 시험이 동시성 타이밍에 의존하는 것으로 추정한다. 174건은 12개 파일 범위이고 전체 스위트가 아니다.

### 4.3 큰 이력 비용

목록 조회는 등록된 모든 리비전 JSON을 열고 전체를 검증한다(`revision_view.py:427-442`가 매번 `_load` 호출). 합성 측정 결과는 다음과 같다(`load_revision_view` 직접 호출, HTTP 제외). 리비전 200개, 각 약 230 KB(스냅샷 100개), 합계 46 MB에서 **목록 2,367 ms**, 단일 리비전 12 ms였다. 비용은 리비전 수와 크기에 선형이고 상한이 없다. 결과 문서는 "별도 측정 대상"으로 남겼고, 이 수치가 그 첫 측정이다. 운영 규모는 미검증이다.

## 5. 수정 지시 (비차단, 단계 3 전 권고)

1. **기준 디렉터리 상위의 심볼릭 링크.** `_revision_directory`(`revision_view.py:46-59`)는 루트부터 모든 구성요소를 `O_NOFOLLOW`로 연다. 재현해 보니 `out_dir`이 심볼릭 링크를 거치는 경로(예: `alias -> real`)면 정상 리비전도 **403 `unsafe_revision_path`**가 된다. 안전한 방향의 실패이지만, `/home`이나 `/tmp`가 링크인 호스트에서는 기능이 쓸 수 없게 된다. **지시:** 매니저 생성 시 신뢰된 `out_dir`을 한 번 `resolve()`하고, run 디렉터리 아래에서만 `O_NOFOLLOW` 검사를 하라. 링크된 상위 경로에서는 200을, run·revisions 디렉터리와 파일 링크에서는 403을 단언하는 시험을 추가하라.
2. **목록 비용 상한.** `readable` 판정 때문에 목록마다 전체 파싱을 한다. **지시:** 파일 식별값(ino·size·mtime_ns) 기준의 판정 캐시, 또는 목록에서는 크기·스키마 헤더만 보는 경량 검사로 바꾸고, 리비전 수나 바이트 상한을 문서화하라. 200개 × 230 KB 기준의 목표 지연을 정하고 시험하라.
3. **중복 문장의 출현 위치.** 새 명시 바인딩은 첫 출현 위치를 기록한다(결과 문서). 저장된 구간 대조(AC2B-4)는 충족하지만, 검토자가 두 번째 출현을 근거로 지정할 수 없다. **지시:** 바인딩 입력에 선택적 `quote_start`(코드포인트)를 받는 방안을 단계 3 계약 확정 전에 결정하라. 결정하지 않으면 "첫 출현 고정"을 API 문서에 명시하라.

## 6. 미검증

- 전체 제품 스위트, 운영 규모의 이력, 네트워크·비POSIX 파일시스템
- 매니저 생성 중의 저장소 접근(요청 경로 밖)
- 연결 상한 시험의 간헐 503 원인

## 7. 재현

```sh
cd base-harness
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py   # 174 (간헐 1 실패 가능)
```

독립 프로브는 세션 스크래치에 두었고 저장소에는 커밋하지 않았다.

- `s2b/test_probe_2b.py` 5건: 경로 인용, 구형 평문 마스킹·파일 불변, DB가 남은 재시작의 접근 0회, 다른 run 파일 409, 큰 이력 비용
- 결함 주입 4종(스크래치 사본): 다른 run 행 허용, 표지만 verified, 리비전 0 비legacy, 거절 인용 제거 생략
- 심볼릭 링크 상위 경로 재현

## 8. 후속 후보 검토 (2026-11-23 14:39 KST)

대조한 문서는 [후속 결과](evidence-stage2b-followup-results.md), [test-strategy.md](../../engineering/test-strategy.md), 로드맵 A.1·A.4다. 코드는 바꾸지 않았고 배포도 하지 않았다. 실험은 세션 스크래치의 합성 fixture로 오프라인에서만 했다.

### 8.1 후보 식별

| 항목 | 값 |
| --- | --- |
| 추적 diff | `a4021530…ac82d9b0` (14:37·14:39 KST 동일) |
| `revision_view.py` | `0e6224b0…a463cb`, 482줄. 목록 변경(`load_revision_view` 끝부분), `_read_bytes`/`_decode_json` 분리, `ambiguous` 규칙(`_citation`) |
| `tests/test_revision_views.py` | `ae393c4d…cdc8`, 12개 시험(이전 8개) |
| 그 밖 | `engine/manager.py`가 생성 시 `out_dir.resolve()`, run별 `out_dir`도 정규화한다. `report/reporter.py`에 `quote_start`, `explicit` 구간 출처, `QUOTE_POSITION_MISMATCH`가 추가되었다. 계측기 `tests/support/bench_revision_list.py` `83aebdf9…f797` |

### 8.2 항목별 판정

| 검토 항목 | 독립 확인 | 판정 |
| --- | --- | --- |
| 목록이 history만 여는가 | `os.open`·`os.stat`·`os.lstat`을 감싼 상태에서 200개 리비전을 목록 조회했다. `run-report-rev-*`의 open과 stat이 **모두 0회**였다(디렉터리 구성요소와 이력 파일만 열림). 목록에서 본문을 읽도록 한 변형은 `test_list_reads_only_registration_and_never_probes_archives`가 검출했다. | 충족 |
| `registered`와 `readable=null`의 의미 | 모든 행이 `registered=true, readable=null, unreadable_reason=null`이다. 로드맵 A.1(71행)과 `server.md`(145–146행)에 "본문 미검사"로 반영되어 있다. **호환성 변경**이다: 이전 후보의 boolean `readable`(UC4)을 소비하던 클라이언트는 null을 받는다. | 계약 문서와 일치. 릴리스 노트에 명시가 필요하다(§8.4-1). |
| 누락·손상·교차 run·링크의 목록/본문 구분 | 리비전 1은 파일 삭제, 2는 JSON 손상, 3은 본문의 `run_id`를 다른 run으로, 4는 파일을 심볼릭 링크로 바꿨다. 목록 4행은 모두 같은 형태였고, 본문은 각각 **410 / 422 / 409 / 403**이었다. 이력 자체의 run ID 불일치는 409다(결과 문서, 저장소 시험). | 충족. 목록은 본문 결함을 알리지 않으며, 이는 의도된 계약이다. |
| 설정 기준 경로와 하위 링크 | `alias -> real`로 매니저를 만들면 조회가 200이다. 이어서 `alias`를 다른 디렉터리로 다시 연결해도 원래 run을 계속 조회했다(생성 시 고정). run 디렉터리 자체를 링크로 바꾸면 403 `unsafe revision path`였다. 이전 검토의 수정 지시 1(상위 링크 403)이 **해소되었다.** | 충족 |
| `quote_start` | `"start 한🙂 mid 한🙂 end"`의 두 번째 출현을 `quote_start`로 지정하면 구간 [13,15)에서 `verified`, `evidence_state=quote_verified`다. 한 칸 어긋나면 `QUOTE_POSITION_MISMATCH`로 거절된다. 같은 위치로 다시 바인딩해도 스냅샷이 늘지 않는다. 음수나 빈 인용은 400이다. | 충족. 이전 수정 지시 3 해소 |
| 중복 문장의 기존 자료 보존 | 출처가 `explicit`가 아닌 기존 구간을 중복 문장 위치에 기록한 파일은 `ambiguous`, `quote_span=null`, 빈 발췌가 되었다. 유일 일치는 `verified`를 유지했다. 파일 SHA-256은 조회 전후 같았다. ambiguous 규칙 제거와 explicit 출처 무시는 각각 저장소 시험 2건, 3건이 검출했다. | 충족(보수적 변경). §8.4-2 참조 |

### 8.3 200건 지표와 178건 범위

- 계측기(`tests/support/bench_revision_list.py`)를 다시 실행했다. 목록 2.9/2.8/2.8/2.8 ms, 호출당 읽은 바이트 18,149, JSON 파싱 1회, 단일 리비전 200은 12.2 ms·248,833바이트였다. 결과 문서 표와 일치한다. 수정 전 값은 이전 검토의 독립 측정(목록 2,367 ms, 단건 12.0 ms)과 결과 문서 값(2,408 ms)이 같은 규모다. 본 검토가 별도로 감싼 os 함수 환경의 목록도 2.9–3.2 ms였다. 같은 실행의 단건 28 ms는 계측 오버헤드가 섞인 값이라 지표로 쓰지 않는다.
- 결과 문서의 12개 파일 명령을 4회 실행해 **4회 모두 178 통과**했다(`test_revision_views.py` 12건 포함). 이번 실행에서는 간헐적인 CSV 연결 상한 503이 재현되지 않았다. 결과 문서는 첫 실행에서 1건 실패를 기록했으며, 이 시험의 원인은 여전히 미확인이다(§4.2). 178건은 12개 파일 범위이고 전체 스위트가 아니다.

### 8.4 후속 권고 (비차단)

1. **`readable` 형 변경의 공지:** boolean에서 null로의 변경은 로드맵과 `server.md`에 반영되었지만, 로드맵 A.7 호환성 표와 릴리스 노트에 항목을 추가하라.
2. **ambiguous의 상태 사유:** ambiguous 인용만 있는 항목의 `evidence_state`는 `unverified`인데 `unverified_reason`이 없다(재현). 로드맵 A.4의 `quote_check` 표와 `unverified_reason` 목록에 `ambiguous`가 없다. 사유 값(예: `ambiguous_quote`)을 추가하거나, 사유 없는 unverified를 허용한다고 명시하라. AC2B-4의 "기록된 위치만 verified"도 "출처가 explicit이거나 유일 일치인 기록 위치"로 고쳐 써야 판정 기준이 구현과 일치한다.
3. **이력 파일 자체의 크기:** 목록 비용은 이제 `report.history.json`의 크기에 비례한다. 이 파일의 최대 크기와 행 수 상한은 측정하지 않았다(결과 문서도 미측정).

### 8.5 후속 판정

**승인(비차단).** 이전 수정 지시 1(상위 링크), 2(목록 비용), 3(중복 출현)이 모두 해소되었다. 확인은 독립 프로브 5건, 결함 주입 3종(ambiguity 제거, explicit 무시, 목록에서 본문 읽기, 모두 검출), 178건 4회 통과로 했다. §8.4는 문서와 계약을 정리하는 사항이다. 작업 트리 병합 차단(1단계 원인)과 단계 3·배포 금지는 바뀌지 않는다.

미검증으로 남는 것: 전체 스위트, HTTP 왕복을 포함한 목록 지연, 이력 파일의 최대 크기, 비POSIX·네트워크 파일시스템, CSV 연결 상한 시험의 간헐 실패 원인.

```sh
cd base-harness
.venv/bin/python tests/support/bench_revision_list.py
.venv/bin/python -m pytest -p no:cacheprovider -o addopts='' -q tests/test_revision_views.py tests/test_reporter_workflow.py tests/test_reporter.py tests/test_manager_operations.py tests/test_architecture.py tests/test_evidence_output_boundaries.py tests/test_evidence_download_guards.py tests/test_exports.py tests/test_server.py tests/test_traffic_snapshot_copy.py tests/test_traffic_audit_wait_reasons.py tests/test_traffic_page_snapshots.py   # 178
```

독립 프로브 `s2bf/test_probe_2bf.py`(목록의 open/stat 0과 비용, 목록/본문 오류 구분, 설정 루트 링크, quote_start, 기존 중복 구간)는 세션 스크래치에 있으며 저장소에는 커밋하지 않았다.
