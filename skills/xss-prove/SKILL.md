---
name: xss-prove
description: Discover XSS input candidates and verify one reflected, DOM, or stored path with same-worker evidence. A configured collector can record delayed managed-probe fires. Use for execution proof and fire correlation, not session reuse or flag retrieval.
---

# XSS 후보 탐색과 실행 입증

지정된 대상·계정·승인 안에서 **한 입력값과 표시 경로**의 실행을 입증한다. 탐색·계획 도구는 요청을 보내지 않고 판정하지 않는다. 수집 세션의 재사용과 플래그 회수는 범위 밖이다. 승인 경로·잔여 횟수·브라우저 도구가 없으면 부분 실행 없이 결손을 적고 `REVIEW`한다.

## 후보 탐색

- 이 워커에서 성공한 `http_request` 응답에 `xss_discover_inputs`(query·JSON·폼·링크 이름), `xss_js_discover_inputs`(저장된 JavaScript와 인라인 스크립트의 query 이름), `xss_surface_map`(같은 실행의 HTTP·HTML·정적 JS 후보 중복 제거와 순위, 호출 ID 최대 10개)을 쓴다. `xss_reflection_context`는 저장된 HTML 응답에서 무해한 마커의 위치를 분류한다. 반사는 관찰일 뿐이므로 `REVIEW`로 남는다.
- 후보나 순위는 프로브 권한도, source-to-sink 흐름의 근거도 아니다. GET도 상태를 바꿀 수 있다. 반복 안전성이 확인되지 않은 GET과 상태를 바꾸는 GET(별도 전용 승인 도구 필요)은 이 워커에서 `REVIEW`로 남긴다.
- 플래너가 `candidate_id`를 지정했으면 그 후보 하나만 다룬다. 이전 워커의 호출 ID는 출처 참조일 뿐 이 워커의 도구에 근거로 넘길 수 없다. 한 후보의 `PASS`나 `REVIEW`는 다른 후보를 막거나 대신하지 않는다.

## 반사형·DOM형 GET 검증 순서

같은 워커에서 수집한다(최소 6단계·도구 5회). GET 승인은 query 없는 scheme·host·path에 적용되어 같은 경로의 마커·프로브에도 쓰이며 호출당 1회를 소비한다.

1. 마커 GET: 대상 파라미터에 무해한 마커(`[A-Za-z0-9_-]{8,80}`)를 넣어 `http_request`로 보낸다. 할당된 전체 target URL에서 선택한 파라미터 값만 바꾸고 나머지 원시 query 필드·빈 값·순서는 그대로 둔다(`XSS_BASELINE_QUERY_CHANGED` 방지). 프로브 경로와 같으면 이 호출이 검증기 기준 응답이며, 관찰된 상세 링크에서도 원래 레코드 값에 추가 GET을 쓰지 않는다.
2. `xss_probe_plan`: `mode`(`reflected`/`dom`), 그 성공 호출의 `marker_call_id`, `marker`, `parameter`. DOM의 `input_location`은 `query` 또는 `fragment_query`(생략 시 기본값)이므로 query 입력은 `query`를 명시한다. 기본 `core`는 `max_probes` 1–3(예산이 빠듯하면 1), `expanded`는 작업에 지정되고 별도 상한 안에서만 쓴다. 대상은 운영자가 반복 안전으로 확인한 경로여야 한다.
3. 프로브 GET: 계획이 반환한 `request_arguments` 그대로 `http_request`로 보낸다. `expanded` 계획은 `request_arguments`를 주지 않으므로 마커 GET URL의 선택 파라미터 값(`marker_prefix`+`replacement_marker`)만 프로브 `value`의 퍼센트 인코딩으로 바꾸고, 계획의 `auth_context_id`가 있으면 함께 전달한다. 계획에 없는 구문은 만들지 않는다. `xss_probe_feedback`의 변환 분류는 다음 구문 순서의 힌트로만 쓴다.
4. `xss_browser_probe`: 기준·프로브 호출 ID, `parameter`, `mode`, 프로브 값의 `probe_id`, 같은 `input_location`. 브라우저 결과값을 모델이 대신 적지 않는다.
5. `xss_verify_reflected`(반사형) 또는 `xss_verify_dom`(DOM형): 기준·프로브 호출 ID, `parameter`, `probe_id`, 브라우저 관찰의 `observation_call_id`. 선택 파라미터 하나만 달라야 한다. DOM query 입력은 서버 HTML이 완전히 같고 마커 반사가 없어야 하며, fragment 입력은 서버 URL과 HTML이 모두 같아야 한다.

구문이 여럿이면 구문마다 3–5를 반복하고, 연결된 첫 `FAIL`에서 그 입력의 추가 시험을 멈춘다. 브라우저가 오류를 반환하면 다음 구문을 보내지 않는다.

## 반사형 POST(폼 본문) 검증 순서

관찰된 정확한 form action과 본문 템플릿만 쓰고 필드·CSRF 값·표시 경로를 지어내지 않는다. POST 전송과 브라우저 POST 탐색은 각각 **intent에 매핑된 정확 경로 POST 승인(max_calls=1)**을 하나씩 소비한다. 시간 초과된 쓰기는 반복하지 않는다.

1. 폼이 있는 페이지를 승인된 `http_request` GET으로 같은 워커에서 수집한다.
2. `xss_send_marker_post`(`url`=관찰된 action, `source_call_id`=1의 호출 ID, `parameter`, `marker`)로 마커를 보낸다. 숨은 보조 필드는 도구 내부에만 남는다. 이 워커가 이미 캡처한 별도 승인 원시 `http_send` 마커 POST를 기준선으로 써도 된다.
3. `xss_probe_plan`에 기준선 호출 ID와 `input_location=form_body`를 전달한다. 계획은 원본 본문을 노출하지 않는다.
4. `xss_send_planned_post`에 계획의 `source_call_id`·`replacement_marker`·`marker_prefix`·`probe_id`·`value`를 그대로 전달한다. CSRF 토큰 등 다른 본문 필드는 인자나 요약에 옮겨 적지 않는다.
5. `xss_browser_probe_post`를 `observation_role=baseline`과 `observation_role=probe`로 **각각 한 번** 호출한다. 재전송·새로고침은 없다.
6. `xss_verify_reflected`: `input_location=form_body`, 기준·프로브 호출 ID, `parameter`, `probe_id`, `baseline_observation_call_id`, `observation_call_id`.

JSON 본문 POST(`json_body`)는 원래 출처의 브라우저 문서로 재현할 수 없으므로 `REVIEW`다. 별도로 관찰된 반복 안전 GET 표시 경로가 있을 때만 저장형 절차로 넘어간다.

## 저장형 검증 순서

- 전제: 운영자가 선언한 쓰기 대상·정확 URL·횟수, 변경 전후 표시 GET 승인, 쓰기 전 복구 방법, 관찰된 본문 템플릿. 하나라도 없으면 `REVIEW`다. 이 워커의 쓰기는 승인된 POST `http_send`뿐이며 상태 변경 GET은 `REVIEW`한다.
- 순서: 반복 안전하며 query 없는 같은 출처 기준 GET → `xss_probe_plan`(`mode=stored`, `core`, `max_probes=1`, `stored_write_url`, `stored_write_method=POST`, 한 필드에 마커를 넣은 `stored_write_body`, 맞는 `stored_write_content_type`·`input_location`) → 승인된 POST 1회 → 후속 GET → 브라우저 관찰 → 검증.
- 닉네임은 `xss_browser_observe`(같은 출처 표시 페이지, 쓰기·조회 ID, `probe_id`, 조회의 `auth_context_id`) → `xss_verify_stored`(`baseline_call_id`, `write_call_id`, `read_call_id`, `observation_call_id`)를 쓴다. 다른 같은 출처 경로는 `xss_browser_observe_stored_generic` → `xss_verify_stored_generic`(`baseline_call_id`, `write_call_id`, `read_call_id`, `probe_id`, `display_url`)이다.
- POST 응답의 실행과 저장 후 GET 표시의 실행은 별개 Finding이다. POST 응답 HTML에 마커가 없다는 이유만으로 DOM XSS로 분류하지 않는다(관찰된 클라이언트 source-to-sink 경로 필요). 표시 경로가 반복 안전으로 선언되지 않았으면 브라우저 재방문 없이 `REVIEW`다. HTTP 체인만으로는 부족하다.
- 상태 변경 GET·카나리 전송·목표 경로 이동은 별도 운영자 설정의 CLI 예제이며 이 워커 도구가 아니다.

## 관리형 지연 발화 프로브

수집기가 설정된 경우의 순서: 같은 워커의 HTTP 호출 ID와 `candidate_id`로 `xss_fire_issue`(고유 프로브·스크립트 URL만 발급, 전송 없음) → 승인과 반복 안전성을 확인한 뒤 `http_request` 또는 승인된 `http_send`로 입력 → `xss_fire_bind`에 실제 요청 호출 ID·입력 위치·파라미터 전달(고유 프로브 ID가 선택 필드에 없거나 다른 필드에도 있으면 연결하지 않는다) → `xss_fire_poll`로 발화 시각·표시 경로 요약 조회. 지연 실행은 종료 후 관리 화면에서도 확인한다. 콜백은 자체 보고 자료이므로 단독 `FAIL` 근거가 아니며 검증기의 HTTP·브라우저 증거와 구분한다. 쿠키·DOM·스크린샷은 제한된 증거이고 원문 조회나 다른 세션 작업에 쓰지 않는다.

## FAIL 이후 선택 시험

같은 실행에서 검증된 반사형·DOM형 `FAIL`이 있고 작업에 지정된 경우에만 `xss_capability_plan` → 계획된 사례별 `http_request` → `xss_browser_probe` → `xss_capability_summary`를 진행한다(최대 5개의 고정 구문·DOM 접근·읽기 가능 쿠키 존재 확인, 결과 `OBSERVED / NOT_OBSERVED / INCONCLUSIVE`). 결과는 XSS 판정과 분리해 기록하고 판정을 바꾸지 않는다. `NOT_OBSERVED`는 XSS `PASS`가 아니다. `xss_browser_fixture`는 오프라인 테스트의 합성 값이므로 실제 대상 판정의 근거로 쓰지 않는다.

## 판정 기준

| 단계 | `FAIL` | `PASS` | `REVIEW` |
| --- | --- | --- | --- |
| HTTP 연결 | 기준·프로브 또는 쓰기·후속 조회가 같은 대상·인증 문맥·시각 순서로 연결 | 동일 | 기록 누락, 응답 잘림, 순서·계정·경로 불일치 |
| 브라우저 출처 | 같은 실행의 프로그램 관찰이 HTTP 값·호출 ID·표시 경로와 연결, 변조·차단 없음 | 동일 | 합성 관찰, 연결 실패, 수집 중 차단, 관찰 미완료 |
| 실행 신호 | 프로브 화면에서 고유 `window.__xss_probe…` 신호 확인, 새로고침 후 재현, 기준 화면에는 신호 없음 | 입력이 문자 그대로 표시되고 요소 생성·실행 없음, 새로고침 후 재현 | 요소만 생성, 신호 없음, 텍스트 표시와 실행 주장 충돌, 재현 실패 |

- HTTP `200`, 문자열 반사, 후보의 높은 순위, DOM 요소 생성, 제품 버전과 CVE 범위의 일치만으로 `FAIL`을 내지 않는다.
- `PASS`는 시험한 구문·입력·표시 경로·브라우저 조건·관찰 시각에 한정한다. 모든 후보가 `PASS`여도 서비스 전체는 `REVIEW`다.
- `REVIEW`는 안전·취약 판정이 아니다. 부족한 근거를 채워 재검증하며 `FAIL`로 승격하지 않는다.
- 검증기만 `PASS`/`FAIL`을 정하고 모델은 판정을 인자로 넣을 수 없다. 검증기가 Finding을 직접 기록하므로 같은 건에 `report_finding`을 다시 호출하지 않는다.

## 결과와 인계

후보별로 URL·메서드·파라미터·`input_location`·모드, 시도한 구문 수와 남은 범위, 검증기 판정과 사유를 기록한다. 실행한 요청과 실행하지 못한 후보·구문, 승인·예산·브라우저 차단으로 멈춘 지점을 구분한다.

최종 요약의 근거마다 출처 `intent_id`, `worker_run_id`, HTTP `transaction_id`(또는 call_id), 브라우저 관찰 호출 ID와 그 ID가 뒷받침하는 주장을 붙인다. 후속 작업에는 이 참조와 검사한 경로·입력·인증 문맥 참조만 넘긴다. 참조는 출처 설명이며 후속 워커는 근거를 새로 수집한다. 쿠키 값, 응답 본문, 자격 증명, 토큰, 비밀 query 값은 복사하지 않는다.
