# 저장된 증거의 조회·추적성 개선 계획 (Claude 안)

작성 일시: 2026-11-23 10:41 KST (UTC+09:00)
수정 일시: 2026-11-23 14:22 KST (UTC+09:00)

기준: base-harness `0969ad7`, [플래너 objective와 세션 goal 검토](../background/planner-objective-and-session-goals.md)의 「독립 검토 결과와 개선 순서」. 이 문서는 **계획**이다. 코드는 바꾸지 않았다. 새 수집기, 스캐너 자동화, 실제 운영 자료 검증은 범위 밖이다.

## 1. 목표와 핵심 선택

검토 문서의 수용 기준을 그대로 출발점으로 삼는다. **검토자가 원본 로그를 열거나 실행을 반복하지 않고, 특정 리비전의 결론 하나에서 출발해 마스킹된 인용문을 확인하거나 확인 불가 사유를 말할 수 있어야 한다.**

핵심 선택은 다음 네 가지다.

1. **순서는 마스킹 → 검색 의미 → 리비전 조회 → 인용/ZIP 추적성으로 고정한다.** 과거 리비전을 여는 경로(3단계)를 먼저 넓히면, 이미 디스크에 남은 평문 거절 인용문이 새 API로 그대로 노출된다. 그래서 출구를 늘리기 전에 출구마다 같은 정제를 거치게 한다.
2. **정제는 "쓸 때"와 "보낼 때" 모두 한다. 기준 함수는 하나로 통일한다.** 새로 쓰는 파일은 쓸 때 정제한다. 이미 디스크에 있는 과거 리비전은 다시 쓰지 않고, 읽어서 보낼 때 정제한다(4.1 참조).
3. **"증거 없음"을 하나의 값으로 두지 않고, 검색 결과의 *범위 상태*를 별도 필드로 둔다.** 기존 `VulnerabilityEvidenceStatus`의 값은 바꾸지 않는다. `search_coverage` 같은 필드를 추가로 붙이므로 기존 소비자는 깨지지 않는다.
4. **리비전 파일을 진실의 원천으로 본다.** 과거 리비전은 `revisions/run-report-rev-NNNN.json`을 읽어 재구성한다. 메모리의 최신 `entry.result`로는 만들지 않는다. 새 저장 단위나 DB는 만들지 않는다.

## 2. 현재 코드에서 확인한 공백

| # | 공백 | 위치 | 영향 |
| --- | --- | --- | --- |
| G1 | `_serialize_result`가 정제된 페이로드를 만든 뒤 `final_synthesis`를 원문으로 다시 덮어쓴다. | [api.py:298-307](../../../src/base_harness/server/api.py#L298-L307) | `GET /runs/{id}/result`와 `update_report`/`revalidate` 응답 본문에 플래너 결론 원문이 노출된다. |
| G2 | 리비전 JSON의 `binding_outcomes`와 `revision_history`가 `to_jsonable`만 거친다. 거절된 바인딩의 `quote`, `detail`, 개정 `note`는 정제되지 않는다. history 파일도 같다. | [reporter.py:585-651](../../../src/base_harness/report/reporter.py#L585-L651), [reporter.py:1916-1930](../../../src/base_harness/report/reporter.py#L1916-L1930) | 저장 트래픽에는 마스킹된 값만 있다. 하지만 *요청자가 제출한* 인용문은 거절돼도 디스크에 평문으로 남는다. Markdown의 `개정 메모`도 `_cell`만 거친다. |
| G3 | 트래픽 검색에서 DB 파일이 없으면 `()`를 돌려준다. 일치 없음과 구분되지 않는다. 반면 `update_report`는 `TrafficStore`를 무조건 열어 빈 DB를 만든다. | [app.py:576-638](../../../src/base_harness/app.py#L576-L638), [app.py:640-672](../../../src/base_harness/app.py#L640-L672) | "저장 미구성" run이 한 번 검토되면 "저장됨·일치 없음" run처럼 보이게 된다. |
| G4 | API 응답의 `total`이 `len(entries)`, 즉 반환한 페이지의 길이다. | [api.py:1136-1138](../../../src/base_harness/server/api.py#L1136-L1138) | 전체 일치 건수로 오해된다. 다음 페이지가 있는지 알 수 없다. |
| G5 | 자동 검색은 2,000건(`_AUTO_SEARCH_MAX_SCAN`)에서 멈춘다. 그런데 `search_truncated`는 후보가 상한보다 많을 때만 참이 된다. 스캔 상한에 닿아 멈춘 경우는 표시되지 않는다. `text_query` 경로(5,000건 스캔)와 Reporter의 필터 경로(2,000건)도 같다. | [reporter.py:1255-1300](../../../src/base_harness/report/reporter.py#L1255-L1300), [reporter.py:1045-1079](../../../src/base_harness/report/reporter.py#L1045-L1079), [app.py:612-635](../../../src/base_harness/app.py#L612-L635) | 2,001번째에만 일치가 있으면 `no_evidence`, `검색 제한=아니요`로 기록된다. |
| G6 | 자동 검색은 `response`가 없는 거래를 조용히 건너뛴다. | [reporter.py:1290](../../../src/base_harness/report/reporter.py#L1290) | "관련 거래는 있었으나 응답이 없음"이 "일치 없음"으로 합쳐진다. |
| G7 | `GET /runs/{id}/report/revisions`는 메타데이터 목록만 준다. 리비전 N의 본문, 판정, 스냅샷을 여는 API는 없다. | [api.py:1201-1216](../../../src/base_harness/server/api.py#L1201-L1216) | 과거 결론의 근거를 보려면 디스크 파일을 직접 열어야 한다. |
| G8 | 내보내기는 항상 최신 `entry.result`만 대상으로 한다. 그리고 JSON/Markdown 형식은 Reporter가 쓰는 `run-report.json`/`.md`와 같은 파일명으로 `run_dir`에 쓴다. | [manager.py:535-552](../../../src/base_harness/engine/manager.py#L535-L552), [exporter.py:740-757](../../../src/base_harness/report/exporter.py#L740-L757) | 리비전 1을 내보낼 수 없다. `reports`에 경로가 없는 상태에서 Exporter가 호출되면 리비전 렌더가 일반 렌더로 덮일 수 있다. |
| G9 | 증거 ZIP에는 취약점, 스냅샷, 파일 해시가 있다. 하지만 리비전 번호, 판정 항목별 증거 처리 결과(`vulnerability_outcomes`), 거절·확인 불가 사유, 결론-스냅샷 대응표는 없다. | [exporter.py:618-690](../../../src/base_harness/report/exporter.py#L618-L690) | ZIP만으로는 "B는 왜 확인되지 않았는가"에 답할 수 없다. |

## 3. 단계별 계획

### 단계 1. 출력 보호 (G1, G2)

**방향**
- `_serialize_result`가 `final_synthesis`를 정제된 값으로 유지하게 한다. 덮어쓰기 줄을 정제 함수 호출로 바꾸는 정도의 수정이다.
- 리비전 렌더링(`_render_revision_json`/`_markdown`)과 history 직렬화에 하나의 정제 함수(`sanitize_report_document` 가칭)를 적용한다. 대상은 `binding_outcomes[].quote/detail`, `vulnerability_outcomes[].detail`, `note`, `issues`, `revision_history[].note/binding_outcomes`다.
- 정제 기준은 API의 `_mask_text_full`과 같게 맞춘다. 비밀 토큰, KV/JSON 쌍, URL 쿼리, 호스트 경로가 대상이다. 현재 API(`api.py`)와 Reporter(`mask_text`)의 기준이 다르다. 공통 함수는 `redaction.py`로 옮기고 두 곳에서 같은 함수를 부르게 한다.
- **채택된** 인용문은 정제하지 않는다. 이미 마스킹된 저장 트래픽에서 그대로 확인한 문자열이기 때문이다. 정제하면 `field`의 실제 값과 대조가 깨진다. 거절된 인용문만 정제하고, 원문 길이와 SHA-256 앞 12자리를 함께 남긴다. 그러면 요청자가 자기가 보낸 인용문과 맞춰 볼 수 있다.

**호환성**: 필드 이름과 구조는 그대로다. 값만 마스킹되므로 소비자 쪽 스키마는 깨지지 않는다. 이미 디스크에 있는 평문은 이 단계에서 다시 쓰지 않는다(4.1).

**인수 기준**
- 가짜 비밀값(`sk-test-AAAA…`, `Authorization: Bearer fake…`, `password=hunter2-fake`)과 호스트 경로(`/home/fixture-user/secret.txt`)를 `final_synthesis`, 거절 인용문, 개정 메모, 이슈 문자열에 넣은 fixture를 만든다. 이 fixture로 다음 산출물 어디에도 원문 바이트가 남지 않아야 한다. 결과 API JSON, `update_report` 응답, `rev-NNNN.json/.md`, `run-report.json/.md`, `report.history.json`.
- 채택된 인용문은 리비전 JSON의 `binding_outcomes[].quote`와 스냅샷의 `quote`에서 바이트 단위로 일치해야 한다.

### 단계 2. 검색 결과의 의미 (G3–G6)

**방향**
- 검색 결과에 범위 상태를 붙인다. 이름은 가칭이다.
  - `storage`: `not_configured`(DB 파일 없음) / `available`
  - `coverage`: `complete`(끝까지 스캔) / `scan_limited`(스캔 상한 도달) / `candidate_limited`(후보 상한 초과)
  - `scanned`, `matched_so_far`, `has_more`
- `VulnerabilityEvidenceOutcome`에 `search_coverage`, `skipped_no_response_count`, `storage_state` 필드를 추가한다. 기존 `search_truncated`는 계속 두고, 의미를 `coverage != complete`로 넓힌다. 이렇게 하면 기존에는 거짓이던 경우가 참으로 바뀌는데, 정정에 해당하는 변경이다. 릴리스 노트에 적는다.
- 판정 항목의 표시 상태는 다음 표로 유도한다. 저장 필드가 아니라 렌더링 규칙이다.

| 조건 | 표시 |
| --- | --- |
| 채택 스냅샷 ≥1 | 근거 확인 |
| 저장 미구성 | 판단 보류(트래픽 저장 없음) |
| 스캔 상한 도달, 채택 0 | 판단 보류(검색 범위 제한) |
| 후보 있음, 모두 거절 | 판단 보류(인용 불일치 등, 사유 코드 표시) |
| 응답 없는 거래만 있음 | 판단 보류(응답 없는 거래 N건) |
| 끝까지 스캔, 일치 0 | 일치 기록 없음. 거짓이라는 판정은 아니다. |

- `update_report`는 DB 파일이 없으면 `TrafficStore`를 열지 않는다. 자동 검색을 생략하고 `storage=not_configured`로 기록한다. 명시 바인딩이 있으면 `reason_code=traffic_store_missing`으로 거절한다.
- API `total`은 의미를 바꾸지 않는다. 대신 `returned`(=현재 `total`과 같은 값), `has_more`, `coverage`를 추가한다. `total`은 문서에서 "반환 건수(호환용)"로 명시하고 다음 메이저에서 제거를 검토한다. 전체 건수 COUNT 쿼리는 `text_query` 경로에서 비용이 커서 넣지 않는다(5절).
- 자동 검색에서 "자동으로 찾은 관찰 기록"과 "인용문까지 검증한 기록"을 구분한다. 자동 바인딩 스냅샷은 `quote`가 비어 있다. 렌더링에서 `관찰 기록(인용 미지정)`과 `인용 검증`을 다른 라벨로 표시한다. 저장 구조는 바꾸지 않는다. `quote` 유무로 유도한다.

**의존성**: 단계 1의 공통 정제 함수. 새 `detail` 문자열도 같은 함수를 거친다.

**인수 기준**
- DB 없는 run에 트래픽 조회와 `update_report`를 호출한 뒤에도 `traffic.sqlite3`가 생기지 않는다. 결과는 `storage=not_configured`로 나온다.
- 같은 run·intent에 일치하지 않는 거래 2,000건을 넣고 2,001번째에만 일치 거래를 넣는다. 이 run에서 자동 검색 결과는 `no_evidence`이면서 `search_coverage=scan_limited`, `search_truncated=true`여야 한다. 표시는 「판단 보류(검색 범위 제한)」가 된다. `text_query` 경로에는 5,001번째로 같은 시험을 한다.
- 응답 없는 일치 거래 3건만 있는 run은 `skipped_no_response_count=3`, 「판단 보류(응답 없는 거래 3건)」로 나온다.
- 일치 1건, 끝까지 스캔한 run은 `coverage=complete`, `has_more=false`로 나온다.

### 단계 3. 리비전별 조회와 내보내기 (G7, G8)

**방향**
- `GET /runs/{id}/report/revisions/{n}`을 추가한다. `rev-NNNN.json`을 읽고, 단계 1의 정제 함수를 거쳐 응답한다. 디스크 경로는 빼고 파일명만 남긴다. 리비전 0은 Reporter가 보관한 초기 보고서다. 이 리비전에는 `binding_outcomes`가 없을 수 있으므로 빈 배열로 정규화한다.
- `GET /runs/{id}/report/revisions/{n}/vulnerabilities/{vid}`를 추가한다. 응답은 해당 리비전 시점의 판정 항목, `vulnerability_outcomes` 항목, `snapshot_ids`, 스냅샷의 `field`/`quote`/마스킹된 트랜잭션 발췌다. 검토 문서가 말한 **결론 → 판정 항목 → 채택한 스냅샷 → 필드와 인용문** 동선을 API 한 번으로 따라가게 하는 것이 목적이다.
- 내보내기에 `revision` 매개변수를 추가한다. 지정하면 리비전 파일에서 `EngineRunResult`를 복원하고, 그 결과를 `resolve_export_result(revised_result=…)`로 넘긴다. 복원 함수는 `_deserialize_report_history`와 짝을 이루는 `load_revision_result`(가칭)다.
- 내보내기 산출물은 `exports/` 하위 디렉터리에 `run-r{n}.evidence.zip` 같은 이름으로 쓴다. 그러면 Reporter의 `run-report.*`와 경로가 겹치지 않는다. 기존 경로에 쓰는 동작은 1개 릴리스 동안 그대로 두되, 대상 파일이 Reporter 소유(history에 기록된 경로)이면 덮지 않고 오류를 낸다.

**의존성**: 단계 1이 필수다. 단계 1 없이 이 API를 열면 G2의 평문이 노출된다. 단계 2는 선택이다. 없으면 과거 리비전의 범위 상태는 `unknown`으로 표시한다.

**호환성**: 기존 목록 API와 응답은 그대로 둔다. 새 경로만 추가한다. 리비전 파일의 스키마 버전(`REPORT_REVISION_SCHEMA_VERSION`)별로 복원기를 둔다. 알 수 없는 버전이면 본문은 주고 `restorable=false`를 표시한다.

**인수 기준**
- 리비전 1에서 취약점 A에 스냅샷 S1을 붙이고, 리비전 2에서 S2를 추가한다. 이때 리비전 1 조회와 리비전 1 ZIP에는 S1만 나와야 한다. 리비전 2에는 S1과 S2가 나와야 한다.
- 리비전 1을 내보낸 뒤에도 `run-report.json`, `rev-0001.json`, `rev-0002.json`, `report.history.json`의 SHA-256이 내보내기 전과 같아야 한다.
- 정제 전 평문이 남아 있는 legacy 리비전 파일 fixture를 디스크에 두고 조회한다. 이때 API 응답에는 원문이 없어야 한다.

### 단계 4. 인용·ZIP 추적성 (G9)

**방향**
- ZIP에 `verdicts.json`을 추가한다. 내용은 리비전 번호, `objective_outcome`, `stop_reason`, `incomplete_work`, 판정 항목별 표시 상태(단계 2 표), 채택 스냅샷 ID와 해당 ZIP 멤버 경로, `field`, `quote`, 거절 사유 코드, 범위 상태다.
- `manifest.json`에 `revision`과 `verdicts.json`의 해시를 추가한다. 해시는 **파일 내용 대조용**이다. 인용문이 결론을 입증하는지는 사람이 판단할 일이다. 그래서 `verdicts.json`에는 "검증됨"이라는 표현 대신 `quote_found_in_field: true`처럼 기계가 실제로 확인한 사실만 적는다.
- ZIP 안에서 대조할 수 있게 한다. 각 채택 스냅샷에 대해 `masked_transaction`을 `field`(JSON Pointer)로 따라간 값에 `quote`가 들어 있는지는 ZIP만으로 재현할 수 있어야 한다. 이 대조를 하는 작은 순수 함수(`verify_zip_traceability` 가칭)를 테스트 지원 코드로 둔다.

**의존성**: 표시 상태가 필요하므로 단계 2. 리비전 지정 내보내기가 필요하므로 단계 3.

**인수 기준**
- 합성 run 하나로 시험한다. 필수 항목 A에는 채택 인용이 있고, B는 스캔 상한에 걸린다. 이 run의 ZIP만 읽어 A는 `근거 확인`과 인용문으로, B는 `판단 보류(검색 범위 제한)`로 나와야 한다. B가 A의 스냅샷 수 때문에 확인된 것으로 집계되면 안 된다.
- `verify_zip_traceability`는 모든 채택 스냅샷에서 성공해야 한다. ZIP 안 인용문 한 글자를 바꾸면 실패해야 한다.
- 같은 리비전을 두 번 내보내면 ZIP 바이트가 같아야 한다. 고정 `date_time`은 이미 있다.

## 4. 호환성과 이전

### 4.1 이미 디스크에 있는 평문

이미 저장된 리비전 파일을 일괄로 다시 쓰지 않는다. 다시 쓰면 "리비전 파일은 불변"이라는 현재 성질과 파일 해시가 깨진다. 대신 두 가지를 한다.

- 읽는 경로(단계 3 API, 리비전 지정 내보내기)는 항상 단계 1의 정제를 거친다.
- 별도 오프라인 점검 스크립트(`script/` 하위, 읽기 전용)를 둔다. 이 스크립트는 기존 run 디렉터리에서 평문 후보가 있는 파일 목록만 보고한다. 재작성은 운영자가 명시적으로 결정할 사항으로 남긴다.

### 4.2 스키마와 API

- 리비전 JSON에는 필드만 추가한다. `REPORT_REVISION_SCHEMA_VERSION`을 하나 올리고, 이전 버전 파일도 계속 읽는다.
- API에서 응답 필드를 추가한다. 응답 필드의 제거나 의미 변경은 없다. `search_truncated`의 의미 확장은 예외다. 3절 단계 2에서 설명한 버그 정정이다.
- `EvidenceBindingOutcome.quote`는 거절된 경우 마스킹된 값이 된다. 따라서 이 필드를 요청자 입력의 원문 그대로 비교하던 소비자는 영향을 받는다. 테스트 저장소를 확인해, 이런 비교를 하는 테스트가 있으면 단계 1에서 함께 고친다.

## 5. 대안과 기각 이유

| 대안 | 기각/보류 이유 |
| --- | --- |
| 리비전 조회(단계 3)를 먼저 한다. 가장 큰 사용자 공백이기 때문이다. | 단계 1 없이 열면 디스크의 평문이 새 API로 나간다. 조회 경로 하나로 보호와 조회를 동시에 하려 들면 정제 누락을 시험하기 어렵다. |
| 저장 시점에만 정제하고 기존 파일을 일괄 재작성한다. | 불변 리비전 성질과 해시가 깨진다. 재작성 도중 중단될 때를 위한 복구 설계도 필요하다. 읽기 시 정제가 더 안전하다. |
| `total`을 전체 일치 건수로 바꾼다(COUNT 쿼리). | SQL 필터만 쓰는 경로에서는 가능하다. 하지만 `text_query`와 `target` 필터는 클라이언트 측 스캔이라 전체를 다 읽어야 한다. 의미가 경로마다 달라지므로 `has_more`/`coverage`를 택한다. SQL 경로에 한정한 `total_exact`는 연기 항목으로 둔다. |
| 스캔 상한을 없애거나 크게 늘린다. | 범위 제한을 *표시*하는 문제와 범위를 *넓히는* 문제는 다르다. 상한을 늘려도 표시 문제는 남는다. 상한 조정은 측정한 뒤 별도로 결정한다. |
| 리비전별 결과를 DB 테이블로 저장한다. | 새 저장 단위다. 이미 리비전 파일이 불변으로 있으므로 파일을 읽어 복원하면 충분하다. |
| ZIP에 원본(비마스킹) 트래픽을 포함하는 옵션 | 검토 범위와 출력 보호 원칙에 어긋난다. 기각한다. |

## 6. 연기 항목

- 다중 프로세스 동시 쓰기와 비정상 종료 복구. 현재 잠금은 프로세스 내부 잠금이고, 리비전 쓰기는 파일마다 원자적일 뿐 전체 트랜잭션은 아니다. 검토 문서도 이 부분은 확인하지 않았다.
- 실제 운영 자료의 노출 여부 점검. 4.1의 스크립트를 실행하는 것은 운영자의 결정이다.
- SQL 경로 한정 `total_exact`, 스캔 상한 조정.
- UI에 결론 → 근거 동선 화면 추가. 이 계획은 API와 파일 형식까지만 다룬다.
- 같은 목표를 여러 run에 연결하는 재개 정책. 검토 문서 제안 2·3의 범위다.

## 7. 합성 오프라인 테스트 설계

모든 테스트는 네트워크 없이, `tmp_path` 아래에 합성 `traffic.sqlite3`와 리비전 파일을 직접 만들어 실행한다. 모델 호출은 없다. `EngineRunResult`는 직접 구성한다.

| ID | 파일(제안) | 준비 | 검증 |
| --- | --- | --- | --- |
| T1 | `tests/test_report_redaction.py` | 가짜 비밀값과 호스트 경로를 넣은 `final_synthesis`, 거절 인용문, `note`, `issues` | 결과 API, `update_report` 응답, rev JSON/MD, latest, history에 원문 바이트가 0건이다. 채택 인용문은 그대로 남는다. |
| T2 | 같은 파일 | 평문이 남은 legacy `rev-0001.json`을 직접 기록 | 단계 3 API 응답과 리비전 1 ZIP에 원문이 없다. 디스크 파일의 해시는 바뀌지 않는다. |
| T3 | `tests/test_search_coverage.py` | DB 없는 run 디렉터리 | 조회와 `update_report` 후에도 DB 파일이 없다. 결과는 `storage=not_configured`다. |
| T4 | 같은 파일 | 일치하지 않는 거래 2,000건과 2,001번째 일치 거래 | 결과는 `scan_limited`, `search_truncated=true`이고, 「판단 보류(검색 범위 제한)」으로 표시된다. |
| T5 | 같은 파일 | `text_query`에 5,001번째 일치 | API 응답에 `coverage=scan_limited`가 나온다. `returned`는 0이고 `has_more`는 판단 불가(null)다. |
| T6 | 같은 파일 | 응답 없는 일치 거래 3건 | `skipped_no_response_count=3`이다. |
| T7 | 같은 파일 | 일치 1건 | `complete`, `has_more=false`, `returned=1`, `total=1`(호환)이다. |
| T8 | `tests/test_revision_access.py` | rev1에 S1, rev2에 S2 추가 | rev1 조회와 ZIP에는 S1만, rev2에는 S1과 S2가 나온다. 판정 항목 단건 API가 `field`와 `quote`를 돌려준다. |
| T9 | 같은 파일 | rev1 내보내기 | Reporter 소유 파일 4종의 해시가 바뀌지 않는다. 산출물은 `exports/` 아래에 생긴다. |
| T10 | 같은 파일 | 알 수 없는 스키마 버전의 rev 파일 | 본문은 정제되어 나오고 `restorable=false`다. 내보내기는 명시적 오류를 낸다. |
| T11 | `tests/test_zip_traceability.py` | A는 채택 인용, B는 스캔 상한 | `verdicts.json`에서 A는 근거 확인, B는 판단 보류로 나온다. `verify_zip_traceability`는 성공하고, 인용 1자를 바꾸면 실패한다. |
| T12 | 같은 파일 | 같은 리비전을 2회 내보내기 | ZIP 바이트가 같다. `manifest.revision`이 맞다. |

fixture에 쓰는 비밀값은 모두 `fake`/`test` 접두를 단 합성 문자열로 한다. 검사는 바이트를 직접 검색하는 방식으로 한다(`raw not in file_bytes`). 그래야 마스킹 함수 자체의 결함이 테스트를 통과시키는 일이 없다. 기존 `tests/test_reporter.py`, `tests/test_server.py`, `tests/test_exports.py`는 회귀 확인용으로 계속 돌린다.

## 8. 진행 순서 요약

```text
단계 1 출력 보호 ──┬──▶ 단계 3 리비전 조회·내보내기 ──┐
                  └──▶ 단계 2 검색 의미 ──────────────┴──▶ 단계 4 인용·ZIP 추적성
```

단계 2와 3은 단계 1이 끝나면 병렬로 진행할 수 있다. 단계 4는 둘 다 끝나야 시작한다. 각 단계는 해당 T 테스트가 통과하고 기존 테스트가 회귀하지 않을 때 완료로 본다. 검토 문서의 원칙에 따라, 첫 착수 전에 기존 보고서 한 건으로 결론 → 근거 동선을 손으로 따라가 본다. 연결이 끊기는 지점이 위 G 목록과 다르면 계획을 먼저 고친다.
