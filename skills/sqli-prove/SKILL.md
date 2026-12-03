---
name: sqli-prove
description: Review an assigned web/API SQL injection candidate and prove or bound the SQLi defect with source, captured traffic, and the repository's deterministic SQLi verifiers. Use for SQLi detection and defect proof, not table-data exposure assessment.
---

# SQLi 탐지와 결함 입증

작업에 지정된 대상, 계정, 실행 범위와 승인만 사용한다. 이 스킬은 SQL 구성 결함 또는 지정된 HTTP 프로필의 SQLi 신호를 입증한다. 테이블 데이터 유출 여부는 `sqli-exposure`에서 별도로 평가한다.

## 근거와 도구

- 코드·설정을 읽을 수 있으면 DB 싱크(ORM의 원시 질의 언어 포함)를 먼저 목록화하고, 필드·헤더·쿠키·저장 데이터에서 온 외부 값과 매개변수 이름이 변환과 SQL 구성을 거쳐 최종 DB 호출에 이르는 경로를 추적한다. 데이터 값의 바인딩, 식별자·정렬 방향의 고정 매핑, 예외 분기, 저장 후 재사용 입력을 확인한다. 실행 지점과 구성 분기마다 `양호 / 결함 / 미확인` 및 `file:line`을 남긴다. `read_file`은 작업에 제공된 경우에만 쓴다.
- 현재 워커에 기존 정상 캡처가 있으면 `sqli_review_captures`로 입력 이름과 동일 경로의 응답 차이를 살핀다. 원본 트랜잭션 ID를 유지하고 실패하거나 불완전한 표본도 함께 계산한다. 도구가 알려 주는 변경된 입력 이름과 개수로 비교가 입력 하나만 바꿨는지 확인한다. 차이는 후보 근거이며 SQL 실행 원인은 코드 또는 DB 호출 근거로 확인한다.
- 명시적으로 허용된 라이브 검사만 진행한다. GET도 부작용을 확인한다. 범위·반복 제한·상태 변경 승인에 막히면 우회하지 않고 `REVIEW`로 남긴다. 시간 기반 검사는 별도 명시 요청이 있을 때만 고려한다.
- SQLite JSON 오류/입력 검증형 GET 쿼리는 `sqli_plan` → 계획된 9회 `http_request` → `sqli_verify` 순서로 진행한다. Boolean 응답 오라클이 알려진 GET 쿼리·POST 폼·JSON 입력은 `blind_sqli_plan` → 계획된 12회 `http_request` 또는 `http_send` → `blind_sqli_verify`를 쓴다. 모든 시도를 순서대로 보존하고, 인증·입력 문맥을 같게 유지한다. 계획 이전의 같은 엔드포인트 탐색은 기록만 되고 판정되지 않으며, 계획 이후 그 엔드포인트로 간 모든 시도(실패·재시도 포함)가 판정된다. `sqli_verify`는 계획당 한 번만 기록한다. 같은 파라미터에 계획 전 수동 작은따옴표 변조를 보냈다면 그 워커는 REVIEW만 가능하니 새 워커에 넘긴다. 워커 실행 하나에서 일반 프로필과 blind 프로필을 섞지 않는다(blind 검증기는 실행 전체 시도를 요구).
- 실험의 private tool 설정으로 `sqlmap_sqli_scan`이 이 워커에 제공된 경우, 승인된 단일 요청에 오류 또는 Boolean 기법으로만 제한해 사용할 수 있다. 요청 상한과 제한 시간을 지정한다. 인증된 경로에는 `auth_context_id`를 전달하고 토큰을 인자에 복사하지 않는다. 이 도구는 플래너의 공개 도구 목록이나 intent의 `tools` 목록에 넣지 않는다. `http_extract`와 `http_compare`는 저장된 응답을 읽거나 비교할 때만 사용한다.

검증기의 `FAIL`은 해당 HTTP 프로필이 관찰한 신호에 대한 판정이다. 특히 Boolean 응답 차이는 DB가 어떤 조건을 평가했는지 보여 주지 않는다. `PASS`도 검사한 입력과 문맥에만 적용하며, 이미 소스에서 확인된 결함을 뒤집지 않는다. 불완전·상충·차단 근거는 `REVIEW`다. 세 검증 도구는 Finding을 직접 기록하므로 같은 결함에 `report_finding`을 다시 호출하지 않는다.

## 결과

SQL 구성 점검(`양호 / 결함 / 미확인`)과 HTTP 프로필 판정(`PASS / FAIL / REVIEW`, 실행하지 않았으면 미수행)을 별도로 기록한다. 입력 위치·이름, SQL 구성 지점, 적용 범위와 누락 근거를 붙인다. 근거는 코드 위치와 HTTP 트랜잭션을 구분해 적는다.

최종 요약에는 HTTP 근거마다 출처 `intent_id`, `worker_run_id`, 원본 `transaction_id`를, 코드 근거에는 `file:line`을 붙인다. 같은 반복 실행의 후속 작업에는 이 참조와 각 참조가 뒷받침하는 주장, 검사한 경로·입력·인증 문맥을 넘긴다. 인증 문맥은 비밀이 아닌 참조만 사용한다. 요청·응답 본문, 입력값, 자격 증명은 인계문에 복사하지 않는다. 코드 수준의 결함, HTTP에서 확인된 신호, 아직 확인되지 않은 원인을 구분해 전달한다.
