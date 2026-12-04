---
name: sqli-prove
description: Black-box-first verification of one SQL injection input with the deterministic SQLi verifiers. Not for data-exposure assessment.
---

# SQLi HTTP 검증 (블랙박스 우선)

승인 범위 안에서 입력 하나를 위의 SQLi HTTP 검증 규칙대로 검증한다. 데이터 노출 평가는 `sqli-exposure`가 맡는다.

1. **기준선 확인**: 승인된 정상 요청의 응답 형태로 프로필을 고른다. JSON `rows` GET 쿼리는 `sqli_plan`, Boolean 응답 오라클이 관찰된 입력은 `blind_sqli_plan`이다. 이 워커의 기존 정상 캡처는 `sqli_review_captures`로 살핀다(요청 없음).
2. **계획된 요청**: 계획이 반환한 요청만 순서대로 `http_request`(blind는 `http_send`도 가능)로 보낸다. 한 워커 실행에서 두 프로필을 섞지 않는다.
3. **검증기 1회 호출**: `sqli_verify` 또는 `blind_sqli_verify`의 판정을 그대로 보고한다. 맞는 프로필이 없으면 깨끗한 기준선·비교 캡처와 관찰한 응답 형태를 남기고 재시도 없이 `REVIEW`로 마친다.

- 소스가 범위에 제공된 경우에만 `read_file`로 입력→SQL 구성→DB 호출 경로를 확인해 `양호 / 결함 / 미확인`과 `file:line`을 덧붙인다. 소스가 없으면 바로 라이브 검증을 진행한다.
- `sqlmap_sqli_scan`이 제공되면 승인된 단일 요청에 오류·Boolean 기법만, 요청 상한과 제한 시간을 정해 쓰고, 인증은 토큰 대신 `auth_context_id`로 넘긴다.

## 결과

HTTP 판정(`PASS / FAIL / REVIEW`, 미수행·차단이면 사유)과 소스 판정(검토한 경우)을 따로 적는다. HTTP 근거에는 출처 `intent_id`, `worker_run_id`, 원본 `transaction_id`를, 코드 근거에는 `file:line`을 붙인다. 후속 작업에는 이 참조와 경로·입력·인증 문맥 참조만 넘기고 본문·입력값·자격 증명은 넘기지 않는다.
