# 반복 탐색 보고서

- **실행 ID:** `run`
- **실행 상태:** `completed`
- **종료 사유:** `planner_completed`
- **목표 결과:** `incomplete`
- **취약점 판정 요약:** FAIL 3건 · REVIEW 2건 · PASS 1건 (총 6건)
- **계약 점검 판정 요약:** FAIL 1건 · REVIEW 1건 · PASS 1건 (총 3건)

## 점검 대상별 결과 요약

| 점검 대상 | 점검 항목 | 결과 | 검증 등급 | 사유/근거 |
| --- | --- | --- | --- | --- |
| example-catalog | Passive fail | 취약 (FAIL) | host_contract | observed |
| https://example.test/api | bola | 취약 (FAIL) | specialist_verifier | BOLA_CASE_READ_CONFIRMED |
| https://example.test/api | fail-rule | 취약 (FAIL) | specialist_verifier | Observed behavior |
| https://example.test/api | sqli | AI_CANDIDATE (AI 추정·미검증) | unassessed | LLM_VERDICT_NOT_ADMITTED |
| example-catalog | Passive review | 미확인 (REVIEW) | host_contract | partial |
| https://example.test/api | sqli | 미확인 (REVIEW) | unassessed | Observed behavior |
| https://example.test/api | xss | FAIL | llm_assessed | Observed behavior |
| example-catalog | Passive pass | 양호 (PASS) | host_contract | clean |
| https://example.test/api | pass-rule | 양호 (PASS) | specialist_verifier | Observed behavior |

## 실행 정보

- **계획기 종료 결정:** `complete` · 계획기 판단 `incomplete` (라운드 1)
- **계획기 종료 사유:** finished
- **계획기 종료 요약:** done
- **목표:** Inspect the API
- **탐색 라운드:** 0
- **실행한 작업:** 0
- **총 단계 수 (계획기 + 워커):** 0 (계획기=0)
- **총 도구 호출 수 (계획기 + 워커):** 0 (계획기=0)
- **LLM 토큰 사용량 (계획기 + 워커):** 합계 271,800 (입력 262,000 · 출력 9,800) · 계획기 12,800 (입력 12,000 · 출력 800) · 워커 259,000 (입력 250,000 · 출력 9,000) · 캐시 읽기 103,000 · 캐시 쓰기 2,048
- **기록된 취약점:** 6
- **FAIL 판정 수 (Finding verdict 집계):** 3
- **FAIL 재검증 상태:** not_run=3
- **추가 확인 필요 (REVIEW):** 2
- **증거 스냅샷:** 0
- **검증 등급 정책:** `assurance-1` · 검증기 예약 계열 없음 · 계약 모드 꺼짐 · LLM 심사 `disabled`
- **검증 등급별 Finding:** `specialist_verifier` PASS 1 · FAIL 2 · REVIEW 0; `host_contract` PASS 0 · FAIL 0 · REVIEW 0; `llm_assessed` PASS 0 · FAIL 1 · REVIEW 0; `unassessed` PASS 0 · FAIL 0 · REVIEW 2
- **검증기 확인 FAIL:** 0
- **검증기 이의 FAIL (재검증 반박·불확정):** 0
- **LLM 평가 FAIL (검증기 미확인):** 1
- **검증 등급 무결성:** 등급은 판정과 같은 게시 기록에 담기며 판정과 같은 무결성을 가집니다.

## 미완료 작업

- 라운드 1 `inspect` (tool_errors): non-auth error

## 최종 요약 (not_attempted)

기록 없음.

## 확인된 영향 범위

별도로 기록된 내용 없음.

## 평가된 영향 (미확정)

별도로 기록된 내용 없음.

## 그 외 가능성 (미확인)

별도로 기록된 내용 없음.

## 계약 점검 (host contract checks)

- **카탈로그:** `example-catalog` (sha256 ``, planner_claim ``)
- **입력 기준:** `` (traffic_hwm ; 저장된 마스킹 기록 기준이며 원본 바이트에 대한 주장이 아님)
- **집계:** total None / pass None / fail None / review None / sampled None / untested None
- `p` [PASS] Passive pass ·  · closed=false · eligible=0 · violating=0
  - 
- `f` [FAIL] Passive fail ·  · closed=false · eligible=0 · violating=0
  - 
- `r` [REVIEW] Passive review ·  · closed=false · eligible=0 · violating=0
  - 

## 점검 기준표 항목별 결과 (Checklist Coverage Matrix)

- **기준표:** `criteria.pdf` (pdf sha256 `8c2ff02ba163dba5252fbee5704d9eb6e32a67f63d21b39b83d7a10a578085e3`, catalog `5be37df7e19ff2ab041ed97fbf46517d20211220bd2c36c2646182ddb9aa8c32`, target_kind `web`)
- **집계:** PASS 0 / FAIL 0 / REVIEW 5 / NOT_APPLICABLE 0 · 어느 항목에도 표시되지 않은 finding 3
- **읽는 법:** `REVIEW` / `unassessed`는 호스트가 항목 전체 범위를 검증하지 못했다는 뜻이며 적합 판정이 아니다. supporting_evidence의 finding은 점검 계열이 같은 참고 증거이고, 함께 적힌 판정·등급·범위는 그 finding 자체의 것이다. 계열 일치만으로는 항목을 FAIL로 판정하지 않으며, 호스트가 항목에 명시적으로 귀속한 finding만 항목 판정에 쓰인다. 호스트가 귀속하는 것은 호스트 검증 도구가 확정한 FAIL과 호스트 계약 규칙(`contract:` 증거)의 FAIL뿐이고, 요청 하나의 PASS는 항목의 PASS가 아니다. `NOT_APPLICABLE`은 target_kind에 해당하지 않는 항목이며 증거가 있어도 판정하지 않는다. 이 표는 실행의 정산 판정과 종료 코드에 영향을 주지 않는다.

| item_id | section | title | verdict | assurance_tier | supporting_evidence |
| --- | --- | --- | --- | --- | --- |
| I-1 | I | SQL Injection | REVIEW | unassessed | `blocked` sqli · REVIEW · unassessed · verifier: GET https://example.test/api/items<br>`candidate` sqli · AI_CANDIDATE (AI 추정·미검증) · unassessed · verifier: GET https://example.test/api/items |
| I-2 | I | 리다이렉트 기능을 이용한 피싱 공격 | REVIEW | unassessed | - |
| I-3 | I | 서버 사이드 템플릿 인젝션 | REVIEW | unassessed | - |
| I-4 | I | 크로스 사이트 스크립팅 | REVIEW | unassessed | `llm-fail` xss · FAIL · llm_assessed · verifier: GET https://example.test/api/items |
| I-5 | I | 세션 관리 | REVIEW | unassessed | - |

## 취약점

- `pass` [PASS · specialist_verifier] **pass-rule** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=1)
  - 검증 등급: `specialist_verifier` · 생산자 `verifier` (`pentest_oracle`) · 호스트 사유 `FIXTURE`
  - 호스트 도출 범위: GET https://example.test/api/items (`verifier`)
  - 저장된 HTTP 증거:
    - snap-1: 저장된 HTTP 기록 없음
- `blocked` [REVIEW · unassessed] **sqli** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=1)
  - 검증 등급: `unassessed` · 생산자 `verifier` (`pentest_oracle`) · 호스트 사유 `FIXTURE`
  - REVIEW: 판정 없음 · 추가 확인 필요
  - 호스트 도출 범위: GET https://example.test/api/items (`verifier`)
  - 저장된 HTTP 증거:
    - snap-1: 저장된 HTTP 기록 없음
- `candidate` [AI_CANDIDATE (AI 추정·미검증)] **sqli** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=1)
  - 사유 코드: `LLM_VERDICT_NOT_ADMITTED`
  - 검증 등급: `unassessed` · 생산자 `verifier` (`pentest_oracle`) · 호스트 사유 `FIXTURE`
  - REVIEW: 판정 없음 · 추가 확인 필요
  - 호스트 도출 범위: GET https://example.test/api/items (`verifier`)
  - 저장된 HTTP 증거:
    - snap-1: 저장된 HTTP 기록 없음
- `llm-fail` [FAIL · llm_assessed] **xss** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=1)
  - 검증 등급: `llm_assessed` · 생산자 `verifier` (`pentest_oracle`) · 호스트 사유 `FIXTURE`
  - 호스트 도출 범위: GET https://example.test/api/items (`verifier`)
  - 저장된 HTTP 증거:
    - snap-1: 저장된 HTTP 기록 없음
- `bola-read` [FAIL · specialist_verifier] **bola** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=1)
  - 사유 코드: `BOLA_CASE_READ_CONFIRMED`
  - 검증 등급: `specialist_verifier` · 생산자 `verifier` (`pentest_oracle`) · 호스트 사유 `FIXTURE`
  - 호스트 도출 범위: GET https://example.test/api/items (`verifier`)
  - 저장된 HTTP 증거:
    - snap-1: 저장된 HTTP 기록 없음
- `fail` [FAIL · specialist_verifier] **fail-rule** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=1)
  - 검증 등급: `specialist_verifier` · 생산자 `verifier` (`pentest_oracle`) · 호스트 사유 `FIXTURE`
  - 호스트 도출 범위: GET https://example.test/api/items (`verifier`)
  - 저장된 HTTP 증거:
    - snap-1: 저장된 HTTP 기록 없음

## 작업별 요약

