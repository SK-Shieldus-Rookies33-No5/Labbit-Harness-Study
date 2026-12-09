# 반복 탐색 보고서

- **실행 ID:** `run`
- **실행 상태:** `completed`
- **종료 사유:** `planner_completed`
- **목표 결과:** `incomplete`
- **판정:** `cb575523f1cf0a8d3ba888ed99348ff98e6cf2117fff89215ce0dd2f008df2ba` · `incomplete` · planner_reported_incomplete
- **취약점 판정 요약:** FAIL 1건 · REVIEW 1건 · PASS 0건 (총 2건)

## 점검 대상별 결과 요약

| 점검 대상 | 점검 항목 | 결과 | 사유/근거 |
| --- | --- | --- | --- |
| https://example.test/api | api-response-fields | FAIL | Observed behavior |
| https://example.test/api | api-response-fields | 미확인 (REVIEW) | Observed behavior |

## 실행 정보

- **계획기 종료 결정:** `complete` · 계획기 판단 `incomplete` (라운드 1)
- **계획기 종료 사유:** finished
- **계획기 종료 요약:** done
- **목표:** Inspect the API
- **탐색 라운드:** 0
- **실행한 작업:** 0
- **총 단계 수 (계획기 + 워커):** 0 (계획기=0)
- **총 도구 호출 수 (계획기 + 워커):** 0 (계획기=0)
- **기록된 취약점:** 2
- **FAIL 판정 수 (Finding verdict 집계):** 1
- **FAIL 재검증 상태:** not_run=1
- **추가 확인 필요 (REVIEW):** 1
- **증거 스냅샷:** 0

## 미완료 작업

- 라운드 1 `inspect` (tool_errors): non-auth error

## 최종 요약 (not_attempted)

기록 없음.

## 확인된 영향 범위

별도로 기록된 내용 없음.

## 그 외 가능성 (미확인)

별도로 기록된 내용 없음.

## 취약점

- `v1` [FAIL] **api-response-fields** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=0)
  - 저장된 HTTP 증거:
    - 이 판정에 연결된 저장 HTTP 증거 없음
- `v2` [REVIEW] **api-response-fields** on `https://example.test/api` (상태=open, 재검증=not_run, 스냅샷=0)
  - 저장된 HTTP 증거:
    - 이 판정에 연결된 저장 HTTP 증거 없음

## 작업별 요약

