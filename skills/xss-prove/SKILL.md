---
name: xss-prove
description: Discover XSS input candidates and verify one reflected, DOM, or stored path with same-worker evidence. A configured collector can record delayed managed-probe fires. Use for execution proof and fire correlation, not session reuse or flag retrieval.
---

# XSS 후보 탐색과 실행 입증

작업에 지정된 대상, 계정, 실행 범위와 승인만 사용한다. 이 스킬은 **한 입력값과 한 표시 경로**에서 스크립트가 실행되는지를 입증한다. 후보 탐색과 구문 계획은 판정이 아니다. 워커가 수집된 세션 정보를 꺼내 다른 요청에 쓰거나 플래그를 회수하는 작업은 범위 밖이다.

## 관리형 지연 발화 프로브

- 수집기가 설정된 실행에서는 같은 워커에서 관찰한 HTTP 호출 ID와 `candidate_id`로 `xss_fire_issue`를 호출할 수 있다. 도구는 고유 프로브와 스크립트 URL을 발급하지만 대상에 요청을 보내지 않는다.
- 실제 입력은 기존 `http_request` 또는 승인된 `http_send` 경로로만 보낸다. 승인과 반복 안전성 판단은 발급된 프로브로 대체되지 않는다. 전송 뒤 `xss_fire_bind`에 실제 요청 호출 ID·입력 위치·파라미터를 전달한다. 선택 필드에 고유 프로브 ID가 없거나 다른 필드에도 같은 ID가 있으면 연결하지 않는다.
- `xss_fire_poll`은 발화 시각·표시 경로 등의 제한된 요약을 조회한다. 관리자 화면에서 나중에 실행된 경우에는 실행 종료 후 관리 화면에서도 확인한다. 콜백은 브라우저가 보낸 관찰 자료이며 단독으로 `FAIL`을 선언하지 않는다. 기존 검증기의 HTTP·브라우저 증거와 구별해 보고한다.
- 수집된 쿠키·DOM·스크린샷은 접근이 제한된 증거로 보관한다. 워커는 원문을 요청하거나 다른 세션 작업에 사용하지 않는다.

## 후보 탐색

- 이 워커에서 성공한 `http_request` 응답을 기준으로 `xss_discover_inputs`(query·JSON·폼·링크 이름), `xss_js_discover_inputs`(저장된 JavaScript와 인라인 스크립트의 query 이름), `xss_surface_map`(같은 실행의 HTTP·HTML·정적 JS 후보 중복 제거와 순위, 호출 ID 최대 10개)을 쓴다. 세 도구 모두 요청을 보내지 않고 판정하지 않는다.
- `xss_reflection_context`는 이미 저장된 HTML 응답에서 무해한 마커의 위치를 분류한다. 반사는 관찰일 뿐 실행 근거가 아니며 판정은 `REVIEW`로 남는다.
- 후보나 surface map 순위는 프로브 권한도, source-to-sink 흐름의 근거도 아니다. GET도 상태를 바꿀 수 있으므로 반복 안전성이 확인되지 않은 GET은 프로브하지 않고 `REVIEW`로 남긴다. 상태를 바꾸는 GET은 별도 전용 승인 도구로만 보낼 수 있으며, 이 계획 워커에서는 `REVIEW`로 남긴다.
- 플래너가 `candidate_id`를 지정했으면 그 후보 하나만 다룬다. 이전 워커의 호출 ID는 출처 참조일 뿐 이 워커의 도구에 근거로 넘길 수 없다. 한 후보의 `PASS`나 `REVIEW`는 다른 후보를 막거나 대신하지 않는다.

## 반사형·DOM형 GET 검증 순서

모든 HTTP·브라우저 근거는 같은 워커에서 새로 수집한다. 최소 6단계·5회 도구 호출이 필요하다. 플래너가 받은 GET 승인은 query 없는 scheme·host·path로 발급되고 같은 경로라면 query 값이 달라도 일치하므로, 마커·프로브 GET도 그 승인으로 보내며 호출마다 승인 1회를 소비한다. 승인·남은 호출 수·브라우저 도구 중 하나라도 없거나 보낼 URL의 scheme·host·path가 승인 목록에 없으면 부분 실행하지 말고 빠진 근거와 함께 `REVIEW`를 보고한다.

1. 대상 파라미터에 무해한 마커(`[A-Za-z0-9_-]{8,80}`)를 넣은 GET을 `http_request`로 보낸다. query 필드가 여럿이면 할당된 전체 target URL을 복사해 선택한 파라미터 값만 마커로 바꾸고, 나머지 원시 query 필드·빈 값·순서는 그대로 둔다(`XSS_BASELINE_QUERY_CHANGED` 방지). 관찰된 상세 링크에서는 이 마커 GET이 기준선이므로 원래 레코드 값에 추가 GET을 쓰지 않는다. 이 호출이 프로브 경로와 같으면 검증기 기준 응답으로 쓸 수 있다.
2. `xss_probe_plan`에 `mode`(`reflected`/`dom`), 그 성공 호출의 `marker_call_id`, `marker`, `parameter`를 전달한다. DOM은 `input_location`을 `query` 또는 `fragment_query`로 지정한다. DOM에서 생략하면 `fragment_query`가 기본값이므로 query 입력은 `query`를 명시한다. 기본 `core`는 `max_probes` 1–3이며, `expanded`는 작업에 지정되고 별도 상한 안에서만 쓴다. 예산이 빠듯하면 1개로 시작한다. 대상은 운영자가 반복 안전으로 확인한 경로여야 하며 계획 도구는 요청을 보내지 않는다.
3. 계획이 반환한 승인 범위의 프로브 GET만, `xss_probe_plan`이 반환한 정확한 `request_arguments` 그대로 `http_request`로 보낸다. `expanded` 계획은 `request_arguments`를 주지 않으므로, 마커 GET URL에서 선택 파라미터 값(`marker_prefix`+`replacement_marker`)만 프로브 `value`의 퍼센트 인코딩으로 바꾸고 나머지 query는 그대로 두며, 계획의 `auth_context_id`가 있으면 함께 전달한다. 계획에 없는 구문이나 공개 payload 목록을 직접 만들지 않는다. 필요하면 `xss_probe_feedback`으로 이 프로브 응답의 변환 분류를 읽어 다음 구문 순서의 힌트로만 쓴다.
4. `xss_browser_probe`에 기준·프로브 호출 ID, `parameter`, `mode`, 프로브 값에 들어 있는 `probe_id`, 같은 `input_location`을 전달한다. 도구가 HTTP 순서와 응답을 확인하고 같은 페이지의 브라우저 동작을 비교한다. 브라우저 결과값을 모델이 대신 적지 않는다.
5. 반사형은 `xss_verify_reflected`, DOM형은 `xss_verify_dom`에 기준·프로브 호출 ID, `parameter`, `probe_id`, 브라우저 관찰의 `observation_call_id`를 전달한다. DOM query 입력은 서버 HTML이 완전히 같고 마커 반사가 없어야 하며, fragment 입력은 서버 URL과 HTML이 모두 같아야 한다. 선택 파라미터 하나만 달라야 한다.

여러 구문을 시도할 때는 구문마다 프로브 GET → 브라우저 관찰 → 검증을 반복하고, 연결된 첫 `FAIL`에서 그 입력의 추가 구문 시험을 멈춘다. 브라우저 자체가 오류를 반환하면 다음 구문을 이어서 보내지 않는다.

## 반사형 POST(폼 본문) 검증 순서

관찰된 정확한 form action과 본문 템플릿만 쓴다. 필드·CSRF 값·표시 경로를 지어내지 않는다.
POST 전송과 브라우저 POST 탐색은 각각 **intent에 매핑된 정확 경로 POST 승인(max_calls=1)**을 하나씩 소비한다. 시간 초과된 쓰기는 반복하지 않는다.

1. 폼이 있는 페이지를 승인된 `http_request` GET으로 같은 워커에서 수집한다.
2. `xss_send_marker_post`(`url`=관찰된 action, `source_call_id`=1의 호출 ID, `parameter`, `marker`)로 마커를 보낸다. 숨은 보조 필드는 도구 내부에만 남는다. 이 워커에서 이미 캡처했고 별도 승인된 원시 `http_send` 마커 POST가 있으면 그것을 기준선으로 쓸 수 있다.
3. `xss_probe_plan`에 기준선 호출 ID와 `input_location=form_body`를 전달한다. 계획은 원본 본문을 노출하지 않는다.
4. `xss_send_planned_post`에 계획이 반환한 `source_call_id`·`replacement_marker`·`marker_prefix`·`probe_id`·`value`를 그대로 전달한다. 도구가 비공개 원래 요청의 표시 필드 하나만 바꾸므로, CSRF 토큰 등 다른 본문 필드를 인자나 요약에 옮겨 적지 않는다.
5. `xss_browser_probe_post`를 `observation_role=baseline`(기준선 호출)과 `observation_role=probe`(프로브 호출)로 **각각 한 번** 호출한다. 재전송·새로고침은 없다.
6. `xss_verify_reflected`에 `input_location=form_body`, 기준·프로브 호출 ID, `parameter`, `probe_id`, `baseline_observation_call_id`, `observation_call_id`를 전달한다.

JSON 본문 POST(`json_body`)는 원래 출처의 브라우저 문서로 재현할 수 없으므로 `REVIEW`로 남긴다. 별도로 관찰된 반복 안전 GET 표시 경로가 있을 때만 저장형 절차로 넘어간다.

## 저장형 검증 순서

- 저장형 쓰기는 운영자가 선언한 쓰기 대상과 정확한 URL·호출 횟수 승인이 있을 때만 진행한다. 이 계획 워커에서 지원하는 쓰기는 승인된 POST `http_send`이며, 변경 전·후 표시 경로 GET을 별도로 승인받아야 한다. 상태를 바꾸는 GET 쓰기는 별도 승인 도구 `xss_stored_get_write`가 필요한 경로이므로 이 워커에서는 `REVIEW`로 남긴다. `xss_probe_plan`의 `stored` 모드는 `max_probes` 1, `core`만 허용하며 `stored_write_url`과 기준 조회가 필요하다. 기준 조회는 query 없는 같은 출처 GET이어야 한다. POST 쓰기는 `stored_write_method=POST`, 관찰된 본문 템플릿의 한 필드에 마커를 넣은 `stored_write_body`, 맞는 `stored_write_content_type`·`input_location`을 전달하며, 템플릿이나 원상 복구 방법이 없으면 `REVIEW`로 남긴다.
- HTTP 순서는 **변경 전 조회 → 승인된 쓰기 → 변경 후 조회**다. 닉네임 사례는 `xss_browser_observe`(같은 출처 표시 페이지, 쓰기·조회 ID, `probe_id`, 조회에 쓴 `auth_context_id`) → `xss_verify_stored`(`baseline_call_id`, `write_call_id`, `read_call_id`, `observation_call_id`)를 쓴다. 그 밖의 같은 출처 표시 경로는 `xss_browser_observe_stored_generic` → `xss_verify_stored_generic`에 `baseline_call_id`, `write_call_id`, `read_call_id`, `probe_id`, `display_url`을 전달한다.
- POST 쓰기는 반복 안전 기준 GET → `xss_probe_plan`(`mode=stored`) → 승인된 `http_send` POST 1회 → 후속 GET → `xss_browser_observe_stored_generic` → `xss_verify_stored_generic` 순서다. 쓰기 전에 원상 복구 방법을 명시한다. POST 응답에서의 실행과 저장 후 GET 표시에서의 실행은 별개 Finding이다.
- POST 응답 HTML에 마커가 없다는 이유만으로 DOM XSS로 분류하지 않는다. 관찰된 클라이언트 source-to-sink 경로가 필요하다.
- 표시 경로가 반복 안전으로 선언되지 않았으면 브라우저 재방문을 하지 않는다. HTTP 체인만으로는 `REVIEW`다.
- 상태 변경 GET의 정확 URL 쓰기, 카나리 전송, 목표 경로 이동은 별도 운영자 설정을 받는 CLI 예제 경로다. 이 계획 워커가 사용할 수 있는 도구로 간주하지 않는다.

## FAIL 이후 선택 시험

같은 실행에서 검증된 반사형·DOM형 `FAIL`이 있고 작업에 해당 시험이 지정된 경우에만 진행한다. 결과는 XSS 판정과 분리해 기록하고 판정을 바꾸지 않는다.

- `xss_capability_plan` → 계획된 사례별 `http_request` → `xss_browser_probe` → `xss_capability_summary`: 최대 5개의 고정 구문·DOM 접근·읽기 가능 쿠키 존재 확인. 결과는 `OBSERVED / NOT_OBSERVED / INCONCLUSIVE`다.

`NOT_OBSERVED`는 XSS `PASS`가 아니다. `xss_browser_fixture`는 오프라인 테스트의 합성 값이므로 실제 대상 판정의 근거로 쓰지 않는다.

## 판정 기준

| 단계 | `FAIL` | `PASS` | `REVIEW` |
| --- | --- | --- | --- |
| HTTP 연결 | 기준·프로브 또는 쓰기·후속 조회가 같은 대상·인증 문맥·시각 순서로 연결 | 동일 | 기록 누락, 응답 잘림, 순서·계정·경로 불일치 |
| 브라우저 출처 | 같은 실행의 프로그램 관찰이 HTTP 값·호출 ID·표시 경로와 연결, 변조·차단 없음 | 동일 | 합성 관찰, 연결 실패, 수집 중 차단, 관찰 미완료 |
| 실행 신호 | 프로브 화면에서 고유 `window.__xss_probe…` 신호 확인, 새로고침 후 재현, 기준 화면에는 신호 없음 | 입력이 문자 그대로 표시되고 요소 생성·실행 없음, 새로고침 후 재현 | 요소만 생성, 신호 없음, 텍스트 표시와 실행 주장 충돌, 재현 실패 |

- HTTP `200`, 응답의 문자열 반사, 후보의 높은 순위, DOM 요소 생성, 제품 버전과 CVE 범위의 일치만으로 `FAIL`을 내지 않는다.
- `PASS`는 시험한 구문·입력·표시 경로·브라우저 조건·관찰 시각에 한정한다. 미시도 구문이나 서비스 전체의 안전을 뜻하지 않으며, 모든 후보가 `PASS`여도 서비스 전체는 `REVIEW`다.
- `REVIEW`는 안전 또는 취약의 대체 표현이 아니다. 부족한 근거를 채운 뒤 같은 경로를 재검증한다. 증거가 부족한 `REVIEW`를 `FAIL`로 승격하지 않는다.
- 검증기만 `PASS`/`FAIL`을 정하며 모델은 판정을 인자로 넣을 수 없다. 검증기가 Finding을 직접 기록하므로 같은 건에 `report_finding`을 다시 호출하지 않는다.

## 결과와 인계

후보별로 URL·메서드·파라미터·`input_location`·모드, 시도한 구문 수와 적용 가능한 구문 중 남은 범위, 검증기 판정과 사유를 기록한다. 실행한 요청과 실행하지 못한 후보·구문을 구분하고, 승인·예산·브라우저 차단으로 멈춘 지점을 적는다.

최종 요약에는 근거마다 출처 `intent_id`, `worker_run_id`, HTTP `transaction_id`(또는 call_id), 브라우저 관찰 호출 ID를 붙이고 각 ID가 뒷받침하는 주장을 밝힌다. 후속 작업에는 이 참조와 검사한 경로·입력·인증 문맥 참조만 넘긴다. 이 참조는 출처 설명이며 후속 워커는 근거를 새로 수집해야 한다. 쿠키 값, 응답 본문, 자격 증명, 토큰, 비밀 query 값은 요약이나 인계문에 복사하지 않는다.
