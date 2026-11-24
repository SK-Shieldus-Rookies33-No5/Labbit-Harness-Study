# 저장된 증거의 보호·검색·리비전 조회 개선 계획

작성 일시: 2026-11-23 10:57 KST (UTC+09:00)
수정 일시: 2026-11-24 13:13 KST (UTC+09:00)

**목표:** 검토자가 특정 보고서 리비전에서 결론 하나를 골랐을 때, 실행을 반복하지 않고도 당시 마스킹된 근거를 확인하거나 확인할 수 없는 이유를 설명할 수 있게 한다. 이를 위해 출력 보호를 먼저 완료하고, 검색 결과의 의미와 리비전 조회를 정비한 뒤, 같은 정보를 내보내기에 연결한다.

기준은 [기존 검토](evidence-management/background/planner-objective-and-session-goals.md)와 base-harness `0969ad7`이다. 네 독립 초안과 열두 건의 상호 평가를 종합했고, 다음과 같이 계획 확정과 구현 승인을 구분한다.

| 단계 | 확정된 인도물·인수 기준 | 현재 상태와 다음 행동 |
|---|---|---|
| 2A | 검색의 시점·범위·저장 상태를 반환한다. AC2A-1~7. | 기능 승인. [독립 검토 및 R3 부록](evidence-management/verification/evidence-implementation-review-stage2a.md)에서 기존 118건과 청크 복사 시험 4건을 함께 실행해 122건 통과. R2(남은 저널)는 원본을 변경하지 않고 대기 사유를 구분하고, R1(쓰기 포화)은 쓰기 종료 후 조회를 기본으로 한다. 자동 복구나 실시간 읽기 성공은 보장하지 않는다. |
| 2B | 당시 저장된 리비전만 읽는 공통 모듈 → 리비전 본문 API → 항목·인용 위치 조회 순으로 구현한다. AC2B-1~6. | 직접 조회 구현 요청에 따라 작업 트리에서 AC2B-1~6을 검증했다. 1차 독립 검토 후 등록 목록·설정 루트·인용 위치를 보완했다. [초기 기록](evidence-stage2b-revision-read-results.md) · [후속 검증](evidence-management/verification/evidence-stage2b-followup-results.md) |
| 3 | 2B의 읽기 모듈로 리비전 지정 JSON 생성 → 확장 ZIP과 `trace.json` 생성 → ZIP 단독 대조 순으로 구현한다. AC3-1~6. | 저장 리비전 내보내기 구현 및 AC3-1~6 시험 완료. 독립 검토 후 입력 상한·게시 복구·압축 전 한도·항목 계약을 보완했다. [후속 시험](evidence-management/verification/evidence-stage3-export-limits-results.md) [실행 기록](evidence-management/verification/evidence-stage3-revision-export-results.md) |

**착수·병합 조건:** [기준선 조사 기록](evidence-management/release-decisions/evidence-baseline-receipt.md)에서는 공개 출력·디스크 보호·기존 호환성이 같은 후보에서 승인된 기록을 찾지 못했다. [종합 결정](evidence-management/release-decisions/evidence-blocker-decision.md)에 따라 혼합 트리는 병합하지 않는다. 사용자가 2B 조회 경로의 로컬 구현을 후속 요청했다. 병합 심사에는 같은 후보의 버전·승인자·전체 시험 결과가 필요하다. 2A 선택 시험의 통과는 그 승인을 대신하지 않는다.

## 어떤 제안을 채택했나

| 작성자 | 독립 계획 / 다른 세 안에 대한 평가 | 종합안에 반영한 내용 |
| --- | --- | --- |
| Claude | [초안](evidence-management/proposals/evidence-plan-claude.md) / [평가](evidence-management/proposals/evidence-review-by-claude.md) | 리비전의 항목 하나에서 근거까지 조회하는 동선, 기존 API 호환, 구형 파일을 반환할 때도 정제하는 정책 |
| OpenCode 2 Astra | [초안](evidence-management/proposals/evidence-plan-opencode2.md) / [평가](evidence-management/proposals/evidence-review-by-opencode2.md) | 조회와 내보내기가 공유하는 리비전 읽기 모델, 문자열 인용 위치, 마스킹 표지만 일치할 때의 오판 방지 |
| Codex Astra | [초안](evidence-management/proposals/evidence-plan-codex.md) / [평가](evidence-management/proposals/evidence-review-by-codex.md) | 조회 시작 시점의 범위 고정, 거절 인용문 생략, 호스트 경로와 검토 대상 HTTP 경로 구분, 구형 자료의 제한적 조회 |
| Antigravity Hydrogen | [초안](evidence-management/proposals/evidence-plan-antigravity.md) / [평가](evidence-management/proposals/evidence-review-by-antigravity.md) | 비생성 읽기 전용 저장소, 검색 상한 두 종류의 경계 시험, SQL 조건으로 계산 가능한 정확한 일치 건수, 내보내기 경로별 점검 |

## 이견에 대한 결정

- **검색 건수:** 기존 `total`은 해당 페이지 길이로 유지한다. 전체 일치 건수는 `matched_total`로 분리한다. 조회와 동일한 필터·시점으로 정확히 셀 수 있을 때만 수치를 주고, 일부만 검색했다면 `null`과 제한 사유를 준다. 정확한 건수를 얻으려고 모든 텍스트를 무제한으로 읽지 않는다.
- **과거 리비전:** 파일을 고쳐 쓰거나 최신 DB에서 과거 결손을 채우지 않는다. 지원하는 스키마에서 당시 기록하지 않은 값은 `legacy_unknown`으로 표시한다. 파일 없음, 손상, 지원하지 않는 스키마는 구별하고, 정제된 표현을 보장할 수 없는 본문은 반환하지 않는다.
- **거절 인용문:** 내용이나 해시 접두어를 남기지 않고 거절 사유와 항목 식별자만 기록한다. 짧거나 예측 가능한 비밀은 해시의 일부로도 후보를 대조할 수 있어, 검토 편의보다 잔존 위험이 크다.
- **ZIP 호환:** Antigravity는 기존 파일 구조 안에 추적 정보를 더하는 방식을 제안했다. 종합안은 기존 소비자가 파일 목록뿐 아니라 내용을 고정해 사용할 수 있다는 점을 고려해 **기본 ZIP 계약 유지 + 명시적 리비전용 확장 포맷**을 선택한다. 호환성은 민감값 보존을 의미하지 않는다. 기존 바이트 비교는 민감값 없는 고정 fixture에서만 요구한다.

## 구현 순서와 통과 기준

| 단계 | 작업과 선행 조건 | 완료를 판정할 오프라인 시험 |
| --- | --- | --- |
| **1. 출력 보호** | 결과 API, JSON·Markdown 리비전, 이력, 이벤트, CSV·ZIP의 출력 경계를 목록화한다. 공통 정제 규칙을 쓰기와 반환 시점에 적용한다. 거절된 인용은 생략하고, 로컬 파일 경로를 지울 때 검증 대상 HTTP 경로까지 훼손하지 않는다. | 합성 비밀값과 호스트 경로가 디스크·응답·내보내기에 남지 않는다. 반대로 무해한 문장과 정상 HTTP 경로는 보존된다. 구형 파일을 조회한 전후의 파일 해시가 같다. |
| **2A. 검색 완전성** | 1 이후. 저장 미구성, 빈 저장소, 손상, 응답 없는 기록, 일치 없음, 부분 검색을 구분한다. 조회가 DB를 생성하지 않게 하고, 스캔 상한과 결과 수 상한을 별도로 표시한다. 동일 필터·조회 범위를 검색과 건수 계산에 쓴다. | DB 없는 run을 조회한 뒤에도 파일이 없다. 마지막 허용 행에 일치하는 경우와 그 다음 행에만 일치하는 경우를 대조한다. 2,000건 자동 검색·5,000건 텍스트 검색 경계에서 부분 검색을 ‘전체 0건’으로 표시하지 않는다. |
| **2B. 리비전별 조회** | 1 이후 2A와 병행. `run_id`와 리비전으로 당시 보고서를 읽는 단일 경로를 만들고, 기존 항목·스냅샷 ID를 사용한다. ‘관찰 기록만 있음’, ‘필드에서 인용 확인’, ‘미기록’을 구분한다. 재시작 후에는 저장된 보고서만 읽으며 실행 상태는 복원하지 않는다. | 리비전 2에서 추가한 근거가 리비전 1에 섞이지 않는다. 트래픽 DB가 없어도 당시 저장된 스냅샷은 확인된다. 다른 run의 ID는 연결되지 않는다. 문자열 인용은 마스킹 후 Unicode 코드포인트 구간 `[start,end)`로 대조하며, 마스킹 표지만 일치한 경우에는 검증 성공으로 보지 않는다. |
| **3. 리비전 지정 내보내기** | 2A·2B 이후. JSON과 확장 ZIP이 같은 리비전 읽기 모델을 사용한다. 리비전별 출력 경로를 분리하고 결론·판정 항목·스냅샷·인용 또는 미확인 사유의 대응표를 제공한다. | API·JSON·ZIP에서 동일 항목의 리비전과 인용이 일치한다. 내보내기 전후 원본 보고서가 동일하다. 파일 해시는 맞지만 인용이 지정 필드와 어긋난 fixture를 별도로 거절한다. 기존 기본 ZIP 소비자 시험도 통과한다. |

**첫 작업 단위:** 합성 비밀값 하나를 포함한 최종 요약, 거절 인용문, 리비전 메모를 준비해 현행 출력별 결과를 고정한다. 해당 fixture로 1단계 수정 전후를 대조한 뒤 새 리비전 조회 경로를 연다. 2A와 2B는 분리해 배포할 수 있지만, 3단계는 두 단계의 계약이 확정된 뒤 진행한다.

**이번 범위 밖:** 새 수집기, 전체 운영 자료 마이그레이션, 모든 텍스트 검색의 정확한 전체 건수, 다중 프로세스 쓰기 복구, UI 개편. 이미 보관된 민감 자료의 조사·보존 정책은 신규 출력의 정제와 별도로 결정해야 한다. 이번 계획 수립만으로 과거 파일이 정제되거나 위 시험이 통과한 것은 아니다.

**사전 알파 범위 결정 (2026-11-24 사용자 결정):** 이전 형식 자료를 읽거나 현재 형식으로 마이그레이션하는 작업은 새로 계획하지 않는다. 이미 구현·검증 기록이 있는 동작(예: 2B의 `legacy_unknown` 표시)은 당시 기록대로 두며, 이 결정으로 확장하지 않는다. 인증 컨텍스트 참조에 대한 적용은 [회귀 기록](evidence-management/verification/auth-context-evidence-link-regression.md)에 있다.

---

## 부록 A. API 명세 (구현 전 확정안)

이 부록은 위 로드맵의 1 → 2A → 2B → 3 단계를 HTTP 계약으로 옮긴 것이다. 기준은 `0969ad7`의 [server.md](server.md)와 [`server/api.py`](../src/base_harness/server/api.py)의 실제 라우트다. 범위는 **이미 저장된 보고서·스냅샷·트래픽의 사후 감사**이며 새 수집이나 실행 재개는 없다. 아래 필드·코드 이름은 구현 시 그대로 쓰는 것을 원칙으로 하고, 바꿔야 하면 이 부록을 먼저 고친다.

### A.0 공통 규약

| 항목 | 현행 (`0969ad7`) | 이 명세에서 유지·추가하는 규칙 |
| --- | --- | --- |
| 신뢰 범위 | loopback 바인딩, 인증 없음, 경로 재정의 파라미터 금지 | 그대로. 새 endpoint도 `path`·`out_dir`·`file` 계열 파라미터를 받지 않는다. |
| 오류 본문 | `{"error": {"code": "...", "message": "..."}}`, `message`는 경로까지 정제 | 기본 키를 유지한다. 2A의 503은 A.3의 사유와 후속 조치를 추가하고, 오류 코드는 A.6을 따른다. |
| 쿼리 검증 | endpoint별 허용 목록 밖 키는 `400` | 그대로. 새 키는 명시한 endpoint에서만 허용한다. 기존 endpoint에 `revision`을 붙이면 여전히 `400`이다. |
| `run_id` | `_RUN_ID_RE`, 인코딩된 `/`·`\`·NUL과 `..` 거부 | 그대로. |
| `{revision}` 경로 값 | 해당 없음 | 10진 정수 `0..9999`. 부호, 앞자리 0(`"0"` 제외), 공백, 소수는 `400 invalid_revision`. |
| 응답 변경 방식 | — | 기본은 필드 추가다. 정제·`search_truncated` 값 정정·등록 전용 목록의 `readable` 변경은 A.7을 따른다. |
| 정제 | API·exporter·reporter가 서로 다른 규칙 사용 | 단일 정제 함수(`base_harness.redaction`)를 **쓰기 시점과 반환 시점**에 모두 적용한다. 자격증명은 어디서나 마스킹하고, 호스트 경로 치환은 서술·메모·오류·이슈 문자열에만 적용한다. 검증 대상 HTTP 기록(`request`/`response`, `finding.target`, 채택된 인용)의 URL 경로(`/etc/passwd` 등)는 보존한다. |

### A.1 현행 대비 변경 요약

| Endpoint | 현행 | 제안 | 단계 |
| --- | --- | --- | --- |
| `GET /runs/{id}/result` (`/results`) | 정제 후 `final_synthesis`를 원문으로 다시 덮어씀(api.py:304) | `final_synthesis`도 정제. 키·구조 불변 | 1 |
| `POST /runs/{id}/report`, `POST /runs/{id}/revalidate` | 응답의 `final_synthesis` 원문, 거절 `binding_outcomes[].quote` 평문 | 정제 + 거절 인용 생략(`quote: ""`, `quote_omitted: true`). `vulnerability_outcomes[].search` 추가 | 1, 2A |
| `GET /runs/{id}/report/revisions` | 메타데이터 목록 | 등록 이력만 번호순 반환. 각 항목에 `registered=true`, `readable=null`, `unreadable_reason=null` (본문 미검사) | 1, 2B |
| `GET /runs/{id}/exports/{format}`, `GET .../export?format=`, `POST .../exports` | JSON은 저장 파일을 버리고 `_serialize_result`로 재생성(api.py:1581), CSV는 호스트 경로 미치환 | 경로·멤버·형식 불변. JSON은 저장된 정제 바이트를 반환, CSV 서술 열 경로 치환 | 1 |
| `GET /runs/{id}/traffic` | `{"run_id","entries","total"}`, `total`=페이지 길이, DB 없음과 0건 구분 불가 | `total` 유지 + `returned_count`, `matched_total`, `has_more`, `search` 추가. 새 쿼리 `as_of_seq` | 2A |
| **신규** `GET /runs/{id}/report/revisions/{revision}` | 없음 | 해당 리비전의 정제된 본문 + 항목별 근거 요약 | 2B |
| **신규** `GET /runs/{id}/report/revisions/{revision}/items/{vulnerability_id}` | 없음 | 한 판정 항목의 결론 → 스냅샷 → 필드·인용 구간 또는 미확인 사유 | 2B |
| **신규** `GET /runs/{id}/report/revisions/{revision}/exports/{format}` | 없음 | `format ∈ {json, evidence_zip}`. 리비전 확장 형식 | 3 |

### A.2 단계 1 — 출력 보호 (기존 endpoint의 값 계약)

새 경로는 없다. 다음 값 계약만 바뀐다.

- **결과·개정 응답:** `final_synthesis`, `incomplete_work[].detail`, `report_revision.note`, `issues`, `binding_outcomes[].detail`, `vulnerability_outcomes[].detail`은 A.0의 정제를 통과한 값이다.
- **거절 인용 생략:** `accepted: false`인 `binding_outcomes` 항목은 `quote`를 빈 문자열로 두고 `quote_omitted: true`를 붙인다. 길이·해시·접두어도 남기지 않는다. 요청자는 `transaction_id`, `field`, `reason_code`로 자신이 보낸 바인딩을 대조한다. `accepted: true` 항목의 `quote`는 저장된 마스킹 필드 값의 부분 문자열 그대로이며 재정제하지 않는다.
- **디스크 산출물:** `run-report.{json,md}`, `revisions/run-report-rev-NNNN.{json,md}`, `revisions/report.history.json`도 같은 규칙으로 **새로 쓸 때** 정제한다. 이미 존재하는 리비전 파일은 고쳐 쓰지 않는다. `report.history.json`은 리비전마다 통째로 다시 쓰이므로, 다음 개정 시 이전 항목의 `note`와 거절 인용도 정제된 형태로 기록된다(의도된 효과).
- **내보내기:** HTTP JSON 내보내기는 저장된 보고서 바이트를 정제해 반환하며 최신 메모리 결과로 재생성하지 않는다. 파일명·`Content-Disposition`·ZIP 멤버 목록은 불변이다.

`POST /runs/run-demo/report` 응답 발췌 (단계 1 이후):

```json
{
  "final_synthesis": "관리자 토큰 Bearer [MASKED] 로 /admin 접근 확인. 로그는 [path] 참조.",
  "report_revision": {
    "revision": 2,
    "note": "재검토 api_key=[MASKED]",
    "binding_outcomes": [
      {"vulnerability_id": "v-A", "transaction_id": "tx-17", "field": "/response/body/text",
       "quote": "", "quote_omitted": true, "accepted": false,
       "reason_code": "QUOTE_NOT_FOUND", "detail": "quote not present in field"}
    ]
  }
}
```

### A.3 단계 2A — 검색 완전성

#### `GET /runs/{run_id}/traffic`

**쿼리:** 현행 허용 목록(`intent_id`, `worker_run_id`, `transaction_id`, `target`, `status_code`, `text_query`, `limit`, `offset`, `vulnerability_id`)에 `as_of_seq`(정수 ≥ 0)를 추가한다. `as_of_seq`를 주면 `seq <= as_of_seq`인 행만 검색한다. 첫 페이지 응답의 `search.as_of_seq`를 다음 페이지에 넘기면 조회 중 거래가 추가되어도 페이지 경계가 흔들리지 않는다. `seq`는 `traffic_entries.seq INTEGER PRIMARY KEY AUTOINCREMENT`(스키마 v1에 이미 존재)이므로 스키마 변경이 없다.

**응답:**

| 키 | 타입 | 의미 |
| --- | --- | --- |
| `run_id`, `entries` | 현행 | 불변 |
| `total` | int | **현행 의미 유지:** 이 응답의 `entries` 길이. 문서에 "반환 건수(호환용)"로 표기 |
| `returned_count` | int | `total`과 같은 값. 새 소비자는 이 키를 쓴다 |
| `matched_total` | int \| null | 같은 필터·같은 `as_of_seq`에서 정확히 센 전체 일치 수. 셀 수 없으면 `null` |
| `has_more` | bool \| null | 이 페이지 뒤에 일치 행이 있으면 `true`, 없음이 확정되면 `false`, 범위 제한으로 모르면 `null` |
| `search.storage` | `"available"` \| `"not_configured"` | DB 파일 존재 여부. 조회는 DB를 **만들지 않는다**(읽기 전용, `mode=ro`) |
| `search.coverage` | `"complete"` \| `"scan_limited"` | 필터 범위를 끝까지 검사했는지 |
| `search.scanned` | int | SQL 경로는 반환 페이지 행 수, 텍스트 경로는 본문 일치를 검사한 행 수 |
| `search.scan_limit` | int \| null | 적용된 스캔 상한(`text_query` 경로 5,000). SQL 경로는 `null` |
| `search.as_of_seq` | int \| null | 이 검색에 고정한 상한 순번. 저장소가 없으면 `null` |

**`matched_total` 계산 규칙:** `text_query`가 없으면 모든 필터(`intent_id`, `worker_run_id`, `transaction_id`, `target`, `status_code`, `vulnerability_id`에서 유도한 범위)가 SQL 조건이다. 이때 `TrafficStore.count()`를 `search()`와 같은 WHERE 빌더로 확장해 정확한 수를 준다. `text_query`가 있으면 스캔 상한 안에서 범위를 다 읽은 경우(`coverage = complete`)에만 수를 주고, 아니면 `null`이다. 상한에 정확히 닿았을 때는 `seq > 마지막 검사 seq AND seq <= as_of_seq`인 행이 1건이라도 있는지 확인해 `complete`와 `scan_limited`를 가른다.

**상태별 응답:**

| 상황 | HTTP | `entries` | `matched_total` | `has_more` | `search` |
| --- | --- | --- | --- | --- | --- |
| DB 파일 없음 | 200 | `[]` | `null` | `false` | `storage=not_configured`, `coverage=complete`, `scanned=0` |
| v1 스키마가 유효한 빈 DB 또는 일치 0건, 끝까지 검사 | 200 | `[]` | `0` | `false` | `storage=available`, `coverage=complete` |
| `text_query`, 5,000행에서 멈추고 남은 행 있음 | 200 | 찾은 만큼 | `null` | 다음 일치를 관측하면 `true`, 그 외 `null` | `coverage=scan_limited`, `scanned=5000`, `scan_limit=5000` |
| 일관된 사본 확보 실패 또는 복사 기한 초과 | 503 | — | — | — | `traffic_store_busy`, `error.reason=snapshot_unavailable`, `error.next_action=retry_after_writes_settle` |
| 비어 있지 않은 rollback journal 관측 | 503 | — | — | — | `traffic_store_busy`, `error.reason=rollback_journal_present`, `error.next_action=consult_store_owner`. 복구 필요 여부는 소유자가 확인한다. |
| 0바이트·DB 손상·스키마 불일치 | 500 | — | — | — | 오류 `traffic_store_unreadable` |
| 트래픽 검색 미구성 매니저 | 501 | — | — | — | 오류 `not_implemented`(현행) |

```http
GET /runs/run-demo/traffic?text_query=root:x&limit=2
```
```json
{
  "run_id": "run-demo",
  "entries": [{"transaction_id": "tx-5001", "worker_run_id": "w1", "...": "..."}],
  "total": 1,
  "returned_count": 1,
  "matched_total": null,
  "has_more": null,
  "search": {"storage": "available", "coverage": "scan_limited",
             "scanned": 5000, "scan_limit": 5000, "as_of_seq": 7311}
}
```

#### `POST /runs/{run_id}/report`의 검색 결과 (보고서 내부 검색)

요청은 불변이다. 응답과 리비전 파일의 `vulnerability_outcomes[]`에 다음을 추가한다.

| 키 | 의미 |
| --- | --- |
| `search.storage` | `available` \| `not_configured` \| `busy` \| `unreadable` |
| `search.coverage` | `complete` \| `scan_limited` \| `not_searched` |
| `search.scanned`, `search.scan_limit` | 읽은 행 수, 자동 검색 상한(2,000) |
| `search.candidate_limited` | 응답이 있는 후보가 `max_auto_candidates`를 넘었는지 |
| `search.no_response_count` | 범위·대상이 맞지만 `response`가 없는 거래 수(건너뛰지 않고 집계) |
| `search.as_of_seq` | 검색에 고정한 상한 순번 |
| `search_truncated` | **정정:** `coverage = scan_limited` 또는 `candidate_limited`이면 `true` |

내장 사후 보고서의 명시 바인딩은 동일한 읽기 트랜잭션에서 거래 ID를 조회한다. 따라서 자동 검색의 실행별 고정 순번 이후에 커밋된 행도 볼 수 없다. 대기 시 보고서의 `search.reason`과 `search.next_action`에 503 응답과 같은 사유·후속 조치를 기록한다. 경합은 `storage=busy`, 손상은 `storage=unreadable`로 기록하고 명시 바인딩을 각각 `TRAFFIC_STORE_BUSY`, `TRAFFIC_STORE_UNREADABLE`로 거절한다.

기존 `status` 값(`bound`, `already_bound`, `no_evidence`, `rejected`, `skipped`)은 그대로 둔다. "확인할 수 없음"은 새 상태값이 아니라 `status = no_evidence`와 `search`의 조합으로 표현하고, 판정 표시는 A.4의 `evidence_state`가 맡는다. DB 파일이 없으면 저장소를 열지 않고 `storage = not_configured`로 기록하며, 명시 바인딩은 `reason_code = TRAFFIC_STORE_MISSING`으로 거절한다. `revalidate`도 실제로 기록할 프로브가 있을 때만 쓰기용 저장소를 연다.

### A.4 단계 2B — 리비전별 조회

#### 리비전 읽기 모델

조회(2B)와 내보내기(3)가 같은 함수 `load_revision_view(run_dir, revision)`(가칭)을 쓴다. 입력은 `revisions/report.history.json`과 해당 `run-report-rev-NNNN.json`뿐이며 **트래픽 DB와 메모리의 최신 결과를 읽지 않는다.** 처리 순서는 다음과 같다.

1. history에서 `revision`을 찾는다. 없으면 `404 revision_not_found`.
2. 파일 경로를 정한다. run 디렉터리 기준 상대 경로를 먼저 쓰고, 기록된 절대 경로가 run 디렉터리 밖이면 `revisions/<basename>`으로 다시 해석한다. 심볼릭 링크, run 디렉터리 밖, 원시 로그 확장자는 `403 unsafe_revision_path`.
3. 파일이 없으면 `410 revision_file_missing`, JSON 파싱 실패는 `422 revision_unreadable`, 알 수 없는 `schema_version`은 `422 revision_schema_unsupported`.
4. 파일의 `run_id`가 경로의 `run_id`와 다르거나, 리비전 1 이상에서 파일의 `revision`이 요청 값과 다르면 `409 revision_identity_mismatch`.
5. A.0의 정제를 적용한 뒤 반환한다. 정제를 적용할 수 없는 구조(예: 문자열이 아닌 위치에 알 수 없는 객체)가 있으면 본문 대신 `422 revision_unreadable`을 돌려주고 부분 응답을 하지 않는다.

지원 스키마는 `base-harness-report-rev-1`(리비전 ≥ 1)과 `base-harness-export-1`(리비전 0, 초기 보고서 보관본)이다. 당시 기록하지 않은 값(리비전 0의 `binding_outcomes`, 2A 이전 리비전의 `search`, 인용 구간 등)은 `"legacy_unknown"`으로 채우며 현재 규칙으로 유도하지 않는다.

**프로세스 재시작 후:** 매니저 메모리에 run이 없어도, 매니저의 기준 디렉터리 아래 `<run_id>/revisions/report.history.json`이 있고 그 `run_id`가 일치하면 리비전 endpoint는 응답한다(`run_loaded: false`). 실행 상태·이벤트는 복원하지 않으며, 다른 endpoint의 `404` 동작은 바꾸지 않는다.

#### 판정 항목의 근거 상태 `evidence_state`

| 값 | 조건 (해당 리비전 파일 기준) | 표시 예 |
| --- | --- | --- |
| `quote_verified` | 채택 스냅샷 중 `quote_check = verified`가 1건 이상 | 근거 확인 (인용 N건) |
| `observation_only` | 채택 스냅샷은 있으나 모두 `quote`가 비어 있음(자동 관찰) | 관찰 기록만 있음 (인용 미지정) |
| `rejected_only` | 채택 0건, 거절 1건 이상 | 판단 보류 (모든 후보 거절: 사유 코드) |
| `unverified` | 채택 0건이고 `search.storage ≠ available`, `coverage = scan_limited`, `candidate_limited`, 또는 `no_response_count > 0` | 판단 보류 (`unverified_reason`) |
| `no_match_complete` | 채택 0건, `storage = available`, `coverage = complete`, 일치 0건 | 일치 기록 없음 (거짓 판정 아님) |
| `not_searched` | 이번 리비전에서 검색하지 않았고 채택도 없음 | 검색하지 않음 |
| `legacy_unknown` | 판정에 필요한 필드가 당시 기록되지 않음 | 당시 미기록 |

`unverified_reason`은 `storage_not_configured` \| `store_unreadable` \| `store_busy` \| `scan_limited` \| `candidate_limited` \| `no_response_only` 중 하나다. 각 항목의 상태는 독립적으로 정한다. 다른 항목의 스냅샷 수는 영향을 주지 않는다.

#### 스냅샷 인용 검사 `quote_check`

인용 구간 `quote_span = {"start": s, "end": e, "unit": "codepoint"}`는 스냅샷의 `masked_transaction`을 `field`(RFC 6901)로 따라간 **저장된 문자열**에서의 Unicode 코드포인트 반열림 구간 `[s, e)`이다. 사후 보고서 바인딩의 선택적 `quote_start`는 정제된 문자열의 코드포인트 위치다. 해당 위치의 인용이 일치해야 명시 구간을 기록한다. 위치를 생략하면 단일 출현에만 구간을 부여한다.

| 값 | 의미 |
| --- | --- |
| `verified` | 필드 값이 문자열이고 `value[s:e] == quote`이며, `quote`에서 마스킹 표지(`[MASKED]` 등)를 제거해도 공백이 아닌 내용이 남는다 |
| `ambiguous` | 반복 문자열에 선택 근거가 없어 구간 null, 발췌 빈 문자열. 과거 자동 선택 구간에도 적용 |
| `placeholder_only` | 일치하지만 `quote`가 마스킹 표지와 공백만으로 이루어짐. 검증 성공으로 세지 않는다 |
| `mismatch` | 구간 또는 포인터가 저장된 값과 맞지 않음 |
| `not_string_field` | 포인터가 객체·배열을 가리킴(예: `/response/headers`). 인용 대조 대상 아님 |
| `observation_only` | `quote`가 비어 있음 |
| `legacy_unknown` | 구간이 기록되지 않은 과거 바인딩. 이 경우 `quote_span`은 `null`이고, 포함 여부만 `quote_found: true/false`로 보조 표시한다 |

#### `GET /runs/{run_id}/report/revisions/{revision}`

쿼리: 없음(허용 목록 비어 있음). `?format=markdown`은 두지 않는다. Markdown은 단계 3의 내보내기로만 받는다.

```json
{
  "run_id": "run-demo",
  "revision": 1,
  "schema_version": "base-harness-report-rev-1",
  "run_loaded": true,
  "created_at": "2026-11-23T01:30:00Z",
  "note": "1차 검토",
  "conclusion": {
    "status": "completed", "stop_reason": "max_rounds",
    "objective_outcome": "incomplete", "synthesis_status": "completed",
    "final_synthesis": "A 확인, B 미확인 …",
    "incomplete_work": [{"reason": "evidence_missing", "detail": "B 검색 범위 제한"}]
  },
  "items": [
    {"vulnerability_id": "v-A", "verdict": "confirmed", "evidence_state": "quote_verified",
     "snapshot_ids": ["snap-1", "snap-2"]},
    {"vulnerability_id": "v-B", "verdict": "review", "evidence_state": "unverified",
     "unverified_reason": "scan_limited", "snapshot_ids": []}
  ],
  "report": {"...": "정제된 리비전 JSON 본문 전체"}
}
```

#### `GET /runs/{run_id}/report/revisions/{revision}/items/{vulnerability_id}`

`vulnerability_id`는 경로 세그먼트이며 `run_id`와 같은 문자 규칙을 쓴다. 해당 리비전에 없는 항목이면 `404 vulnerability_not_found`(현행 코드 재사용).

```json
{
  "run_id": "run-demo", "revision": 1, "vulnerability_id": "v-A",
  "finding": {"check": "lfi", "verdict": "confirmed", "target": "http://127.0.0.1/dl?file=/etc/passwd",
              "reason_code": "...", "rationale": "..."},
  "evidence_state": "quote_verified",
  "search": {"storage": "available", "coverage": "complete", "scanned": 312,
             "scan_limit": 2000, "candidate_limited": false, "no_response_count": 0, "as_of_seq": 940},
  "snapshots": [
    {"snapshot_id": "snap-1", "transaction_id": "tx-17", "worker_run_id": "w1",
     "field": "/response/body/text", "quote": "root:x:0:0:root:/root:/bin/bash",
     "quote_span": {"start": 0, "end": 31, "unit": "codepoint"}, "quote_check": "verified",
     "excerpt": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1…"}
  ],
  "rejected": [{"transaction_id": "tx-21", "field": "/response/body/text", "reason_code": "QUOTE_NOT_FOUND"}]
}
```

`excerpt`는 인용 앞뒤 최대 120 코드포인트의 저장된 마스킹 값이다. `rejected[]`에는 인용 원문을 넣지 않는다(A.2). 스냅샷이 다른 run의 것이면 응답 전에 `500 cross_run_evidence`로 실패한다(현행 `cross_run_traffic`과 같은 방어).

### A.5 단계 3 — 리비전 지정 내보내기

#### `GET /runs/{run_id}/report/revisions/{revision}/exports/{format}`

- `format ∈ {json, evidence_zip}`. 그 밖(`csv`, `markdown`)은 이번 범위가 아니며 `400 unsupported_revision_export_format`.
- 입력은 A.4의 리비전 읽기 모델뿐이다. 최신 결과, 트래픽 DB, 기존 `run-report.*`를 읽지 않는다.
- 생성물은 `exports/rev-NNNN/` 아래에 원자적으로 쓰고 그 파일을 반환한다. `run-report.*`, `revisions/*`, 기존 `run.evidence.zip`은 건드리지 않는다.
- `Content-Disposition: attachment; filename="<run_id>.rev-NNNN.json"` 또는 `".rev-NNNN.evidence.zip"`.
- 등록 이력과 리비전 원본 각각의 크기, 산출물 크기, 압축 전 ZIP 멤버 총합에 각각 `max_export_bytes`를 적용한다.
- 오류는 A.4의 읽기 오류와 같고, 추가로 `409 run_not_finished`(메모리에 있는 run이 아직 실행 중), `501 not_implemented`, `413 export_too_large`(현행 `max_export_bytes`).

**JSON 형식:** A.4 리비전 응답과 같은 구조에 `items[]`마다 A.4 항목 응답의 `snapshots`·`rejected`·`search`를 펼친 문서. 프로세스 재시작 전후에도 같은 바이트를 제공하도록 파일 안의 `run_loaded`는 null로 고정한다. `schema_version = "base-harness-revision-trace-1"`.

**확장 ZIP 형식 (`base-harness-revision-export-1`):**

| 멤버 | 내용 | 기존 기본 ZIP 대비 |
| --- | --- | --- |
| `vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/NNNN_<id>.json`, `evidence/NNNN_<id>.json` | 해당 리비전 시점의 정제된 레코드 | 같은 이름·같은 생성 규칙 |
| `trace.json` | 위 JSON 형식과 같은 내용. 각 스냅샷에 대응 ZIP 멤버 이름 `evidence_member` 추가 | **신규** |
| `manifest.json` | 기존 필드 + `schema_version = "base-harness-revision-export-1"`, `revision`, `trace_schema_version`, 멤버 목록에 `trace.json`의 크기·SHA-256 | 버전 값이 다름 |

`manifest.json`은 자기 자신을 해시 목록에 넣지 않는다. 같은 리비전을 두 번 내보내면 바이트가 같다(고정 타임스탬프, 고정 멤버 순서). 해시는 멤버 바이트 대조용이며, `trace.json`의 `quote_span`을 `evidence/*.json`의 `masked_transaction`에 다시 적용하는 **인용 대조**는 별도 검증이다. 인용이 결론을 뒷받침하는지는 사람이 판단한다.

**기본 ZIP (`GET /runs/{id}/exports/evidence_zip`)은 그대로다.** 스키마 `base-harness-export-1`, 멤버 5종, 순서, 바이트 규칙을 유지하며 `revision` 파라미터를 받지 않는다(`400`). 단계 1의 정제로 값이 마스킹되는 것 외에는 바뀌지 않는다.

### A.6 오류 코드 총괄

| HTTP | `error.code` | 발생 endpoint | 신규 여부 |
| --- | --- | --- | --- |
| 400 | `invalid_run_id`, `invalid_query_param`, `invalid_request` | 전체 | 현행 |
| 400 | `invalid_revision` | 리비전 경로 3종 | 신규 |
| 400 | `unsupported_revision_export_format` | 리비전 내보내기 | 신규 |
| 403 | `unsafe_revision_path` | 리비전 경로 3종 | 신규 |
| 404 | `run_not_found`, `not_found` | 전체 | 현행 |
| 404 | `vulnerability_not_found` | `/traffic`, 항목 조회 | 현행 코드 재사용 |
| 404 | `revision_not_found` | 리비전 경로 3종 | 신규 |
| 409 | `run_not_finished` | 결과, 내보내기 | 현행 |
| 409 | `revision_identity_mismatch` | 리비전 경로 3종 | 신규 |
| 410 | `revision_file_missing` | 리비전 경로 3종 | 신규 |
| 413 | `export_too_large` | 내보내기 | 현행 |
| 422 | `revision_unreadable`, `revision_schema_unsupported` | 리비전 경로 3종 | 신규 |
| 500 | `cross_run_traffic` | `/traffic` | 현행 |
| 500 | `cross_run_evidence` | 항목 조회, 리비전 내보내기 | 신규 |
| 503 | `traffic_store_busy` | `/traffic` | 신규 |
| 200 | 바인딩 사유 `TRAFFIC_STORE_BUSY`, `TRAFFIC_STORE_UNREADABLE` | `/report` | 신규 |
| 500 | `traffic_store_unreadable` | `/traffic` | 신규 |
| 501 | `not_implemented` | 미구성 매니저 | 현행 |

### A.7 호환성

| 소비자·계약 | 영향 | 처리 |
| --- | --- | --- |
| 리비전 목록 `readable` (배포 전 변경 안내) | **boolean → null** | 목록의 `registered: true`는 이력 등록만 의미한다. `readable: null`을 실패로 해석하거나 목록에서 숨기지 않는다. 실제 열람 가능 여부는 단건 GET 결과로 판정한다. |
| `/traffic`의 `total` | 없음 | 의미·타입 유지. 저장소 미구성 run에서 구 소비자는 여전히 `total: 0`을 본다. 이는 현행과 같으며 구분은 `search.storage`로만 가능하다 |
| `vulnerability_outcomes[].search_truncated` | **값 정정** | 스캔 상한 도달도 `true`가 된다. 이전에 `false`로 기록된 사례는 버그였다. 릴리스 노트에 명시 |
| `binding_outcomes[].quote` (거절) | **값 변경** | 빈 문자열 + `quote_omitted`. 요청 원문과 문자열 비교하던 테스트는 단계 1에서 함께 수정 |
| `VulnerabilityEvidenceStatus` 값 집합 | 없음 | 새 enum 값 없음. `evidence_state`는 별도 키 |
| 리비전 JSON 스키마 | 추가 | `search`, `quote_span`, `quote_omitted` 추가. `schema_version`은 `base-harness-report-rev-1` 유지(추가 필드만). 읽기 모델은 키 부재를 `legacy_unknown`으로 처리 |
| 기본 ZIP (`test_exports.py:330`의 멤버 목록 정확 일치) | 없음 | 멤버·순서·스키마 불변. 바이트 동일성은 민감값 없는 고정 fixture에서만 요구 |
| `RunManager.search_traffic` 반환형, 커스텀 매니저 | 없음 | 새 기능은 선택 콜백·메서드로 추가. 없으면 새 endpoint는 `501` |
| SQLite 스키마 v1 | 없음 | `seq` 기존 열 사용, 쓰기 없음 |

### A.8 보호 요구 (endpoint별)

| 대상 | 정제 시점 | 보존해야 하는 것 | 금지 |
| --- | --- | --- | --- |
| 결과·개정 응답 | 반환 | 판정·상태 enum, ID | 원문 `final_synthesis`, 거절 인용 |
| 리비전 조회·항목 조회 | 반환(구형 파일 포함) | 채택 인용 바이트, `field` 포인터, HTTP URL 경로 | 구형 파일 재작성, 호스트 절대 경로, 부분 정제 본문 |
| `/traffic` | 저장 시(현행) + 반환 | 마스킹된 거래 기록 | DB 생성, 다른 run의 행 |
| 리비전 내보내기 | 생성 | 기본 ZIP과 같은 멤버 규칙 | 원본 보고서·리비전·이력 덮어쓰기, 원시 로그 포함 |

---

## 부록 B. 유즈케이스

![저장된 증거 사후 감사 유즈케이스 다이어그램](diagrams/evidence-audit-usecases.svg)

원본: [diagrams/evidence-audit-usecases.puml](diagrams/evidence-audit-usecases.puml) · 렌더: [diagrams/evidence-audit-usecases.svg](diagrams/evidence-audit-usecases.svg) (검증 절차는 부록 D)

### B.1 역할과 시스템 경계

| 구분 | 이름 | 설명 |
| --- | --- | --- |
| 주 행위자 | 검토자 | 로컬 API로 결론과 근거를 확인한다. 실행을 반복하거나 원시 로그를 열지 않는다 |
| 주 행위자 | 운영자 | 기존 `POST /report`로 리비전을 만든다. 이 부록에서는 2A의 검색 기록이 남는 지점으로만 다룬다 |
| 주 행위자 | 외부 감사자 | 서버 없이 리비전 ZIP만 받아 검증한다 |
| 보조 시스템 | 보고서 저장소 | `run-report.*`, `revisions/`(불변 리비전 파일, 이력) |
| 보조 시스템 | 트래픽 저장소 | `traffic.sqlite3`. 사후 감사 경로에서는 읽기 전용 |
| 경계 1 | base-harness 로컬 HTTP API | loopback, 인증 없음, 사후 감사 범위 |
| 경계 2 | 오프라인 검증 | 서버·DB 없음. ZIP과 그 안의 `trace.json`만 사용 |

### B.2 유즈케이스 명세

| ID | 이름 | 행위자 | 사전 조건 | 주 흐름 | 대안·예외 흐름 |
| --- | --- | --- | --- | --- | --- |
| UC1 | 실행 결과·결론 조회 | 검토자 | run 종료 | `GET /result` → 정제된 결론·`objective_outcome`·`incomplete_work` | 미종료 `409` |
| UC2 | 트래픽 검색과 범위 확인 | 검토자 | — | 필터로 검색 → `matched_total`·`has_more`·`search.coverage` 확인 → `as_of_seq`로 다음 페이지 | 저장소 미구성: `storage=not_configured`, 손상 `500` |
| UC3 | 보고서 개정(기존) | 운영자 | run 종료 | `POST /report` → 항목별 `search` 기록 → 새 리비전 파일 | DB 없음: 저장소를 열지 않고 `not_configured` 기록 |
| UC4 | 리비전 목록 조회 | 검토자 | — | `GET /report/revisions` → 리비전 번호·`registered` 확인 | 이력 미구성 `501` |
| UC5 | 리비전 본문 조회 | 검토자 | UC4로 번호 확인 | `GET /revisions/{rev}` → 당시 결론과 항목별 `evidence_state` | `404`·`410`·`422`·`409`·`403` (A.4) |
| UC6 | 판정 항목 근거 추적 | 검토자 | UC5 | `GET /revisions/{rev}/items/{vid}` → 스냅샷 → `field` → `quote_span`·`excerpt` | 항목 없음 `404 vulnerability_not_found` |
| UC7 | 리비전 지정 내보내기 | 검토자 | UC5 성공 | `GET /revisions/{rev}/exports/{json\|evidence_zip}` → `exports/rev-NNNN/` 파일 | 형식 외 `400`, 크기 초과 `413` |
| UC8 | 확인 불가 사유 확인 | 검토자 | UC6에서 `evidence_state ≠ quote_verified` | `unverified_reason`·`rejected[].reason_code`·`search`로 사유 설명 | `legacy_unknown`이면 "당시 미기록"으로 설명 |
| UC9 | ZIP 단독 검증 | 외부 감사자 | UC7의 ZIP | 해시 대조 → `trace.json`의 구간을 `evidence/*.json`에 적용해 인용 대조 → 미확인 사유 확인 | 해시 실패와 인용 실패를 구분해 보고 |
| UI1 | 출력 정제 | (포함) | — | A.0 규칙 적용 | 정제 불가 구조는 본문 대신 오류 |
| UI2 | 검색 범위 판정 | (포함) | — | `as_of_seq` 고정 → 검사 → 경계 1건 확인 → `coverage` | — |
| UI3 | 리비전 읽기 모델 로드 | (포함) | — | A.4 처리 순서 1–5 | `legacy_unknown` 채움 |

관계: UC1·UC2·UC3·UI3은 UI1을 포함한다. UC2·UC3은 UI2를 포함한다. UC5·UC6·UC7은 UI3을 포함한다. UC8은 근거가 확인되지 않은 경우 UC6을 확장한다. UC9는 UC7의 산출물을 사용하지만 서버 경계 밖에서 수행된다.

---

## 부록 C. 추적 매트릭스 (UC ↔ API ↔ 인수 기준 ↔ 단계)

인수 기준 ID는 본문 「구현 순서와 통과 기준」의 시험을 세분한 것이다. 모든 시험은 합성 fixture와 임시 디렉터리로 오프라인 실행한다.

| AC | 인수 기준 | API | UC | 단계 |
| --- | --- | --- | --- | --- |
| AC1-1 | 합성 비밀값·호스트 경로를 `final_synthesis`·거절 인용·리비전 메모·이슈에 넣으면, `/result`, `POST /report` 응답, `GET .../exports/{json,csv,markdown,evidence_zip}`, `run-report.*`, `rev-NNNN.*`, `report.history.json`의 디코딩된 내용에 원문 0건 | `/result`, `POST /report`, `/exports/*` | UC1, UC3, UI1 | 1 |
| AC1-2 | 검증된 인용 `/etc/passwd`와 대상 URL의 경로가 보존되고 인용 대조가 성공 | `POST /report`, 항목 조회 | UI1, UC6 | 1 |
| AC1-3 | 거절 바인딩의 `quote`가 빈 문자열, `quote_omitted: true`, 길이·해시 흔적 없음 | `POST /report`, `/report/revisions` | UC3, UC4 | 1 |
| AC1-4 | 평문이 남은 구형 리비전 파일을 조회·내보내기한 응답에 원문 0건, 파일 SHA-256 불변 | 리비전 조회, 리비전 내보내기 | UC5, UC7, UI3 | 1→2B |
| AC2A-1 | DB 없는 run에 `/traffic`, `POST /report`, `POST /revalidate`(미지원 체크) 후 `traffic.sqlite3`·`-wal`·`-shm` 없음, `search.storage=not_configured` | `/traffic`, `POST /report` | UC2, UC3, UI2 | 2A |
| AC2A-2 | 불일치 2,000행이면 자동 검색 `coverage=complete`·`no_evidence`. 2,001번째에만 일치하면 `coverage=scan_limited`·`search_truncated=true`·`evidence_state=unverified(scan_limited)` | `POST /report`, 리비전 조회 | UC3, UC5, UI2 | 2A |
| AC2A-3 | `text_query`에서 5,000행 정확 소진은 `matched_total` 수치, 5,001번째 일치는 `matched_total=null`·`has_more=null`·`scan_limited` | `/traffic` | UC2 | 2A |
| AC2A-4 | SQL 필터 35건, `limit=10` 페이지 0·10·30에서 `total`=10·10·5, `matched_total`=35, `has_more`=true·true·false | `/traffic` | UC2 | 2A |
| AC2A-5 | 첫 페이지 후 거래 5건을 추가해도 같은 `as_of_seq`의 다음 페이지와 `matched_total`이 불변 | `/traffic` | UC2, UI2 | 2A |
| AC2A-6 | 응답 없는 일치 거래 3건만 있으면 `no_response_count=3`, `evidence_state=unverified(no_response_only)` | `POST /report`, 항목 조회 | UC3, UC8 | 2A |
| AC2A-7 | 손상 DB에서 `/traffic`은 `500 traffic_store_unreadable`, 빈 DB는 `200`·`matched_total=0` | `/traffic` | UC2 | 2A |
| AC2B-1 | 리비전 1에서 B 미확인, 리비전 2에서 B 인용 추가 후 `/revisions/1`에 B의 새 스냅샷 없음, `/revisions/2`에서만 `quote_verified` | 리비전 조회, 항목 조회 | UC5, UC6 | 2B |
| AC2B-2 | `traffic.sqlite3`를 지우고 매니저를 새로 만든 뒤에도 리비전 조회 성공(`run_loaded: false`) | 리비전 조회 | UC5, UI3 | 2B |
| AC2B-3 | 리비전 `999`→`404`, `-1`·`01`·`abc`→`400`, 등록됐으나 파일 삭제→`410`, 손상 JSON→`422`, 다른 run 파일→`409`, 심볼릭 링크→`403`. 어떤 경우에도 최신 본문으로 대체 응답 0건 | 리비전 경로 3종 | UC5, UI3 | 2B |
| AC2B-4 | 반복 문장의 명시한 `quote_start`와 실제 인용이 일치할 때만 그 구간을 `verified`로 표시한다. 위치를 특정할 수 없는 과거 중복 인용은 `ambiguous`, 마스킹 표지만 남으면 `placeholder_only`다. | 항목 조회 | UC6 | 2B |
| AC2B-5 | A에 인용 2건, B는 `scan_limited`일 때 B의 `evidence_state`가 A와 무관하게 `unverified` | 리비전 조회 | UC5, UC8 | 2B |
| AC2B-6 | 리비전 0(초기 보관본)의 항목은 `evidence_state=legacy_unknown`, 유도된 `objective_outcome` 0건 | 리비전 조회 | UC5, UC8 | 2B |
| AC3-1 | 리비전 1의 JSON·확장 ZIP의 항목·스냅샷·인용 구간이 `/revisions/1/items/*`와 일치 | 리비전 내보내기 | UC7 | 3 |
| AC3-2 | 모든 내보내기 전후 `run-report.*`, `revisions/*`, 기존 `run.evidence.zip`의 SHA-256 불변 | 리비전 내보내기 | UC7 | 3 |
| AC3-3 | 확장 ZIP에서 멤버 1바이트 변조는 해시 검사 실패. `trace.json`의 `field`만 바꾸고 manifest 해시를 다시 맞추면 해시 통과·인용 대조 실패 | (오프라인) | UC9 | 3 |
| AC3-4 | 같은 리비전 2회 내보내기 바이트 동일, `manifest.json`은 자신을 해시 목록에 포함하지 않음 | 리비전 내보내기 | UC7, UC9 | 3 |
| AC3-5 | 기본 ZIP의 멤버 목록·스키마가 변경 전과 같고, 민감값 없는 고정 fixture에서 바이트 동일. `test_exports.py` 통과 | `/exports/evidence_zip` | UC7 | 3 |
| AC3-6 | ZIP만 받은 검토자가 결론 ID에서 A의 필드·인용과 B의 보류 사유를 찾음 | (오프라인) | UC8, UC9 | 3 |

**UC별 커버리지:** UC1(AC1-1) · UC2(AC2A-1,3,4,5,7) · UC3(AC1-1,3, AC2A-1,2,6) · UC4(AC1-3) · UC5(AC1-4, AC2A-2, AC2B-1,2,3,5,6) · UC6(AC1-2, AC2B-1,4) · UC7(AC1-4, AC3-1,2,4,5) · UC8(AC2A-6, AC2B-5,6, AC3-6) · UC9(AC3-3,4,6). 인수 기준이 없는 UC는 없다.

**구현 순서와의 관계:** 단계 1은 새 경로를 열지 않는다. 2A와 2B는 1의 AC가 통과한 뒤 병행할 수 있다. 2B는 2A 이전 리비전의 `search`를 `legacy_unknown`으로 표시하므로 2A에 막히지 않는다. 단계 3은 2A·2B의 응답 계약(A.3, A.4)이 확정된 뒤 시작한다.

### 확정한 호환성 결정

1. 기본 CSV의 열과 순서를 유지한다. `objective_outcome`은 JSON·Markdown에서 확인하며 CSV 열을 새로 추가하지 않는다.
2. 등록된 파일이 없으면 `410`, 본문을 읽거나 해석할 수 없으면 `422`, 다른 run의 파일이면 `409`로 구별한다. 최신 리비전으로 대체하지 않는다.

---

## 부록 D. 다이어그램 소스와 렌더 검증

- 소스: `docs/diagrams/evidence-audit-usecases.puml` (`!pragma layout smetana`, Graphviz 불필요).
- 렌더 도구: PlantUML 1.2024.7 (Maven Central `net.sourceforge.plantuml:plantuml:1.2024.7`, 배포 SHA-1 대조 통과), OpenJDK 17. 네트워크 없이 로컬에서 렌더했다.
- 명령: `java -jar plantuml-1.2024.7.jar -tsvg -charset UTF-8 docs/diagrams/evidence-audit-usecases.puml`
- 동등성 검증: SVG를 소스에서 다시 생성해 기존 파일과 바이트를 비교하고, 소스의 행위자·유즈케이스 라벨과 관계 스테레오타입이 SVG 텍스트에 모두 있는지 확인했다. 결과는 아래 표에 기록한다.

| 검사 | 결과 (2026-11-23 KST) |
| --- | --- |
| 소스에서 재렌더한 SVG와 저장된 SVG의 바이트 비교 | 동일 |
| 소스 라벨(행위자 5, 유즈케이스 12, 경계 2의 각 줄, 총 37줄)의 SVG 텍스트 포함 | 37/37, 누락 0 |
| 관계 스테레오타입 | 소스 `<<include>>` 9건 = SVG `«include»` 9건, `<<extend>>` 1건 = 1건 |
| 관계 선 수 | 소스 22건(연관 11, 의존 11: include 9·extend 1·산출물 사용 1) |
| SHA-256 | `.puml` `c4cca837…bc89`, `.svg` `e255e03a…bcc67` |
| 부록 A의 JSON 예제 | 4개 블록 모두 `json.loads` 통과 |

소스를 고치면 같은 명령으로 SVG를 다시 만들고 위 표를 갱신한다. 이 검증은 다이어그램이 소스와 같다는 것만 보장하며, 명세된 API가 구현되었다는 뜻은 아니다.
