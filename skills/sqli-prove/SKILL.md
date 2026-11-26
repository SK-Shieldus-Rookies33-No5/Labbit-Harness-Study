---
name: sqli-prove
description: Review an authorized web/API SQL injection candidate and prove or bound the SQLi defect with source, captured traffic, and the repository's deterministic SQLi verifiers. Use for SQLi detection and defect proof, not table-data exposure assessment.
---

# SQLi 탐지와 결함 입증

작업에 지정된 대상, 계정, 실행 범위와 승인만 사용한다. 이 스킬은 SQL 구성 결함 또는 지정된 HTTP 프로필의 SQLi 신호를 입증한다. 테이블 데이터 유출 여부는 `sqli-exposure`에서 별도로 평가한다.

## 근거와 도구

- 코드·설정을 읽을 수 있으면 외부 입력 → 변환 → SQL 구성 → 최종 DB 호출을 추적한다. 데이터 값의 바인딩, 식별자·정렬 방향의 고정 매핑, 예외 분기, 저장 후 재사용 입력을 확인한다. 실행 지점과 구성 분기마다 `양호 / 결함 / 미확인` 및 `file:line`을 남긴다. `read_file`은 작업에 제공된 경우에만 쓴다.
- 기존 정상 트랜잭션이 있으면 `sqli_review_captures`로 입력 이름과 동일 경로의 응답 차이를 살핀다. 차이는 후보 근거이며 SQL 실행 원인은 코드 또는 DB 호출 근거로 확인한다.
- 명시적으로 허용된 라이브 검사만 진행한다. GET도 부작용을 확인한다. 범위·반복 제한·상태 변경 승인에 막히면 우회하지 않고 `REVIEW`로 남긴다. 시간 기반 검사는 별도 명시 요청이 있을 때만 고려한다.
- SQLite JSON 오류/입력 검증형 GET 쿼리는 `sqli_plan` → 계획된 9회 `http_request` → `sqli_verify` 순서로 진행한다. Boolean 응답 오라클이 알려진 GET 쿼리·POST 폼·JSON 입력은 `blind_sqli_plan` → 계획된 12회 `http_request` 또는 `http_send` → `blind_sqli_verify`를 쓴다. 모든 시도를 순서대로 보존하고, 인증·입력 문맥을 같게 유지한다.
- 실험의 private tool 설정으로 `sqlmap_sqli_scan`이 이 워커에 제공된 경우, 승인된 단일 요청에 오류 또는 Boolean 기법으로만 제한해 사용할 수 있다. 요청 상한과 제한 시간을 지정한다. 인증된 경로에는 `auth_context_id`를 전달하고 토큰을 인자에 복사하지 않는다. 이 도구는 플래너의 공개 도구 목록이나 intent의 `tools` 목록에 넣지 않는다. `http_extract`와 `http_compare`는 저장된 응답을 읽거나 비교할 때만 사용한다.

검증기의 `FAIL`은 해당 프로필의 입증 범위만 뜻한다. `PASS`도 검사한 입력과 문맥에만 적용한다. 불완전·상충·차단 근거는 `REVIEW`다. 세 검증 도구는 Finding을 직접 기록하므로 같은 결함에 `report_finding`을 다시 호출하지 않는다. 일반 서버 오류, 응답 차이, 느린 응답만으로 SQLi나 데이터 유출을 단정하지 않는다.

## 결과

취약 입력, SQL 구성 지점, 확인한 방식, 근거 `file:line` 또는 트랜잭션 ID, 반례·누락 근거, 결함 판정을 기록한다. 다음 단계로 넘길 때는 검증된 SQLi 증거와 대상 입력·인증 문맥을 전달하되 원본 응답이나 민감 값을 복사하지 않는다.
