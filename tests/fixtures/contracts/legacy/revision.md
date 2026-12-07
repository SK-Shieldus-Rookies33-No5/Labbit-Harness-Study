# 반복 탐색 상세 보안 보고서

| 항목 | 값 |
| --- | --- |
| 실행 ID | `run` |
| 개정 번호 | 1 |
| 생성 시각 | 2026-12-01T00:02:00+00:00 |
| 실행 상태 | `completed` |
| 종료 사유 | `planner_completed` |
| 목표 결과 | `incomplete` |
| 판정 | `cb575523f1cf0a8d3ba888ed99348ff98e6cf2117fff89215ce0dd2f008df2ba` · `incomplete` · planner_reported_incomplete |
| 목표 | Inspect the API |
| 탐색 라운드 | 0 |
| 실행한 작업 | 0 |
| 총 단계 수 (계획기) | 0 (0) |
| 총 도구 호출 수 (계획기) | 0 (0) |
| 취약점 | 2 |
| FAIL 판정 수 (Finding verdict 집계) | 1 |
| FAIL 재검증 상태 | not_run=1 |
| 추가 확인 필요 (REVIEW) | 1 |
| 증거 스냅샷 | 0 |
| 별도 보관 원본 참조 | 제출 참조 없음 |
| 개정 메모 | legacy |

## 점검 대상별 결과 요약

| 점검 대상 | 점검 항목 | 결과 | 사유/근거 |
| --- | --- | --- | --- |
| https://example.test/api | api-response-fields | FAIL | Observed behavior |
| https://example.test/api | api-response-fields | 미확인 (REVIEW) | Observed behavior |

## 요약

| 분류 | 항목 | 개수 |
| --- | --- | --- |
| 판정 | PASS | 0 |
| 판정 | FAIL | 1 |
| 판정 | REVIEW | 1 |
| 재검증 | not_run | 2 |
| 재검증 | confirmed | 0 |
| 재검증 | inconclusive | 0 |
| 재검증 | refuted | 0 |

## 확인된 영향 범위

별도로 기록된 내용 없음.

## 그 외 가능성 (미확인)

별도로 기록된 내용 없음.

> 실행 상태 `completed`는 엔진이 정상 종료됐다는 뜻입니다. 목표 달성 여부는 목표 결과를 확인하세요.

## 미완료 작업

- 라운드 1 `inspect` (tool_errors): non-auth error

## 최종 요약 (not_attempted)

기록 없음.

## 취약점 및 범위 내 증거

### `v1` Title v1 [FAIL]

- **저장된 HTTP 증거:**
  - 이 판정에 연결된 저장 HTTP 증거 없음
- **점검 항목:** `api-response-fields`
- **대상:** `https://example.test/api`
- **상태:** `open`
- **재검증 상태:** `not_run`
- **작업 / 워커 실행:** `inspect` / `worker`
- **판단 근거:** Observed behavior
- **결합된 스냅샷 ID:** 없음
- **결합된 증거 스냅샷:**
  - 없음

### `v2` Title v2 [REVIEW]

- **저장된 HTTP 증거:**
  - 이 판정에 연결된 저장 HTTP 증거 없음
- **점검 항목:** `api-response-fields`
- **대상:** `https://example.test/api`
- **상태:** `open`
- **재검증 상태:** `not_run`
- **작업 / 워커 실행:** `inspect` / `worker`
- **판단 근거:** Observed behavior
- **결합된 스냅샷 ID:** 없음
- **결합된 증거 스냅샷:**
  - 없음

## 작업별 요약

기록된 작업 요약이 없습니다.
