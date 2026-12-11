---
name: xss-prove
description: Discover XSS input candidates and verify one reflected, DOM, or stored path with same-worker evidence. A configured collector can record delayed managed-probe fires. Use for execution proof and fire correlation, not imported sessions or flag retrieval.
---

# XSS 후보 탐색과 실행 입증

지정된 대상·계정·승인 안에서 **한 입력값과 표시 경로**의 실행을 입증한다. 탐색·계획은 판정이 아니다. 수집 세션의 재사용과 플래그 회수는 범위 밖이다.

## 인증이 필요한 입력

- 로그인 페이지·POST는 이번 실행의 HTTP·JavaScript에서 확인한다. URL을 추정하거나 안전한 화면 관찰·승인 없이 로그인하지 않는다.
- 운영자 계정은 `browser_login`에 출처가 묶인 `credential_id`만 준다. 비밀번호·`user_id`를 인자·지시·보고서에 쓰지 않는다. 정확한 POST 승인 후 받은 `auth_context_id`를 같은 실행의 HTTP·XSS 체인에 쓴다.
- 다른 워커의 문맥은 `auth_context_handoff`의 `ensure`(없으면 `acquire`)로 얻는다. 새 로그인 문맥은 관찰된 계정 확인 GET의 완전한 응답으로만 게시된다: `browser_login` 결과가 `published=false`면 `ensure`로 게시한다. 확인 불가면 공유하지 않고 `REVIEW`한다. 쿠키·토큰·제3자 세션을 복사하지 않는다.
- 관리자 표시 경로는 별도 출처·관리자 계정의 승인된 브라우저 문맥이 없으면 `REVIEW`다.

## 관리형 지연 발화 프로브

- 수집기가 설정되면 같은 워커의 HTTP 호출 ID와 `candidate_id`로 `xss_fire_issue`를 호출한다. 고유 프로브·스크립트 URL만 발급하며 전송은 없다.
- 승인과 반복 안전성을 확인한 뒤 `http_request` 또는 승인된 `http_send`로 입력한다. 전송 후 `xss_fire_bind`에 실제 요청 호출 ID·입력 위치·파라미터를 전달한다. 고유 프로브 ID가 선택 필드에 없거나 다른 필드에도 있으면 연결하지 않는다.
- `xss_fire_poll`로 발화 시각·표시 경로 요약을 조회한다. 지연 실행은 종료 후 관리 화면에서도 확인한다. 콜백은 자체 보고 자료이므로 단독 `FAIL` 근거가 아니며 검증기의 HTTP·브라우저 증거와 구분한다.
- 쿠키·DOM·스크린샷은 제한된 증거다. 원문 조회나 다른 세션 작업에 쓰지 않는다.

## 후보 탐색

- 이번 워커의 `http_request` 응답에 `xss_discover_inputs`(query·JSON·폼·링크), `xss_js_discover_inputs`(정적·인라인 JS의 같은 출처 경로·입력 단서), `xss_surface_map`(HTTP·HTML·JS 후보 정리, 호출 ID 최대 10개)을 쓴다. 이 도구들은 요청·판정을 하지 않는다. JS 경로만으로 입력이나 반복 안전성을 추정하지 않는다.
- `xss_reflection_context`는 저장된 HTML의 마커 위치만 분류한다. 반사·후보 순위는 실행 근거나 프로브 권한이 아니다. 반복 안전을 확인하지 못한 GET과 상태 변경 GET은 `REVIEW`한다.
- 지정된 `candidate_id` 하나만 다룬다. 이전 워커의 호출 ID는 출처 참조일 뿐 이 워커의 도구 근거가 아니다. 한 후보의 판정으로 다른 후보를 대체하지 않는다.

## 반사형·DOM형 GET 검증 순서

JSON API 입력→별도 SPA `#` 화면은 아래 HTML 전용 체인을 쓰지 않는다. 이 워커의 공개 HTML·JS GET에서 해시 라우팅 코드와 경로 문자열(`/...`)을 확인하고, 같은 워커의 성공 GET **호출 ID**와 `출처/#/경로` 표시 URL을 `xss_spa_inspect`에 준다. 이전 워커 ID와 루트 `/` URL은 쓰지 않는다. 반환된 입력·버튼 **index**만 쓰고 차단 요청은 `REVIEW`한다.

동적 상세 경로가 공개 소스에 리터럴로 없으면 앞선 `xss_spa_inspect` 결과의 `links`에 실제로 보인 정확한 URL만 같은 워커의 `prior_surface_call_id`로 후속 관찰한다. 루트의 반복 안전 GET 범위는 그대로 필요하다. 링크 자체나 입력·버튼이 없는 화면은 XSS 판정 근거가 아니다.

`xss_spa_inspect`가 `document_link_input_changes`를 반환하면 각 항목의 `input_index`, `document_url`, `changed_query_key`, `surface_call_id`를 워커 최종 요약에 빠짐없이 기록한다. 이는 무해한 로컬 입력 변경으로 확인한 경로·파라미터 연결이며 XSS 판정은 아니다. 그 경로와 키가 현재 정확한 반복 안전 GET 범위에 없으면 요청하지 않고 `REVIEW` 후보로 남긴다. `document_links`의 초기 query 키와 입력 변경 후 새로 생긴 키를 구분해 적는다.

`xss_js_discover_inputs`가 내는 `route_usage=navigation_literal`과 `navigation_evidence`가 있는 화면 경로를 먼저 선택한다. API 전송 경로 문자열은 해시 화면이라고 가정하지 않는다. `xss_spa_inspect`의 `input_status`가 `READY`가 아니면 그 표면을 검증에 사용하지 말고, 같은 공개 소스에서 제시된 `navigation_route_hints`를 예산 안에서 다시 관찰한다. 실제 입력·버튼이 확인된 **뒤에 새로** 기준 JSON GET을 보내고, 계획된 프로브 GET과 브라우저 검증을 이어 간다. 화면 관찰 전의 GET은 이 검증기의 기준선으로 쓰지 않는다.

승인된 반복 안전 JSON API GET의 한 파라미터에 ASCII 마커를 넣는다. `xss_api_spa_plan`(기준 호출 ID·마커·파라미터)이 반환한 정확한 `probe_url`만 GET으로 보낸다. `xss_api_spa_verify`에는 검사·기준·프로브 호출 ID, 마커·파라미터·`probe_id`, 입력·버튼 index를 준다. 검증기가 실제 API GET·자연 JSON·화면 실행을 연결한다. 텍스트 입력과 클릭 한 번만 지원한다. 요청 불일치·미재현 또는 새 탭·관리자·저장형·단축키는 `REVIEW`다.

HTTP·브라우저 근거는 같은 워커에서 수집한다(최소 6단계·도구 5회). GET 승인은 query 없는 경로로 받되, 실제 `http_request`에는 허용된 query 키와 마커·프로브 값을 넣는다. 호출마다 승인 1회를 소비한다. 빈 query 요청은 마커 기준선이 아니다. 승인·예산·브라우저가 부족하면 `REVIEW`한다.

1. `http_request` GET에서 선택 파라미터만 무해한 마커(`[A-Za-z0-9_-]{8,80}`)로 바꾼다. 다른 원시 query 필드·빈 값·순서는 보존한다(`XSS_BASELINE_QUERY_CHANGED` 방지). 관찰된 상세 링크는 이 마커 GET을 기준선으로 쓴다.
2. `xss_probe_plan`에 `mode`(`reflected`/`dom`), `marker_call_id`, `marker`, `parameter`를 준다. DOM query는 `input_location=query`를 명시한다(기본값은 `fragment_query`). `core`의 `max_probes`는 1–3, `expanded`는 작업에 지정된 경우만 쓴다. 계획 도구는 요청하지 않는다.
3. 계획의 정확한 `request_arguments`로 승인된 GET만 보낸다. `expanded`에서는 마커 URL의 선택 값(`marker_prefix`+`replacement_marker`)만 프로브 `value`로 퍼센트 인코딩해 바꾸고, 다른 query와 계획의 `auth_context_id`를 보존한다. 계획 밖 구문을 만들지 않는다. `xss_probe_feedback`은 다음 구문 힌트일 뿐이다.
4. `xss_browser_probe`에 기준·프로브 호출 ID, `parameter`, `mode`, `probe_id`, 같은 `input_location`을 준다. 브라우저 결과를 모델이 대신 쓰지 않는다.
5. 반사형 `xss_verify_reflected` 또는 DOM형 `xss_verify_dom`에 기준·프로브 호출 ID, `parameter`, `probe_id`, `observation_call_id`를 준다. DOM query는 같은 서버 HTML·마커 무반사, fragment는 같은 서버 URL·HTML이어야 하며 선택 파라미터만 달라야 한다.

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

## 저장형 검증 (호스트 1회 호출, 우선)

`xss_verify_stored_flow`가 도구 목록에 있고 쓰기 요청의 호출 ID(`write_baseline_call_id`)와 표시 경로(`display_url`)를 알면 아래 "저장형 검증 순서" 대신 이 도구를 **한 번** 호출한다.

1. **탐색**: 이 실행에서 기록된 정상 쓰기 요청(POST, 중첩 없는 JSON·폼 본문 또는 `multipart/form-data` 본문)과 그 값이 보이는 query 없는 반복 안전 표시 경로를 찾는다.
2. **검증**: 인자는 `write_baseline_call_id`, `location`(`json_body`/`form_body`/`multipart_body`), `target_field`, `display_url`이다. `multipart_body`는 모든 파트가 텍스트 필드인 기록만 받으며, 호스트가 기록된 Content-Type(boundary 포함)과 나머지 파트를 그대로 다시 보낸다. 파일 파트(`filename`이 있는 파트, 빈 파일 입력 포함)나 텍스트가 아닌 파트가 하나라도 있거나, Content-Type 헤더가 둘 이상 기록됐거나, 따옴표 없는 boundary에 `:` 같은 특수 문자가 있으면 보내기 전에 거부된다. 값이 페이지가 읽는 JSON API 응답에만 있으면 그 GET을 `read_url`로 준다. 로그인이 필요하면 `write_auth_context_id`(쓰기)와 `display_auth_context_id`(표시)에 불투명 ID만 준다. 기록된 쓰기가 인증된 요청이면 `write_auth_context_id`가 필수다(없으면 `XSS_FLOW_WRITE_AUTH_REQUIRED`, 승인 미소비). 표시 맥락을 생략하면 익명 브라우저다.
3. 호스트가 쓰기 전 관찰 → 한 필드만 바꾼 쓰기 1회 → 표시·새로고침 관찰 → 판정을 수행하고 Finding을 직접 기록한다. 쓰기 URL·본문·페이로드·프로브 ID·판정을 인자로 만들지 않으며 `report_finding`을 다시 호출하지 않는다.
4. 쓰기 승인은 이 도구 이름과 정확한 쓰기 URL로 운영자가 준 것만 쓰며, 쓰기를 보내는 순간에만 소비된다. `BLOCKED`이면 부족한 승인·표시 경로를 보고하고 재시도하지 않는다. `REVIEW`이면 `reason_code`와 `write_sent`를 요약에 적고 같은 승인으로 쓰기를 반복하지 않는다.
5. 표시 경로를 이 실행에서 열 수 없으면(`XSS_FLOW_AUTH_SEPARATION`, `XSS_FLOW_DISPLAY_NOT_LINKED`) 결과의 `handoff` 값으로 위 "관리형 지연 발화 프로브" 절차로 넘긴다.
6. CSRF 값이 필요한 폼, 첨부 파일명, 관리자 클릭·단축키, PUT, 쓰기 후 복구는 이 도구가 다루지 않는다. 그 경우와 이 도구가 목록에 없을 때만 아래 다단계 절차를 쓴다.

## 저장형 검증 순서

- 운영자가 선언한 쓰기 대상·정확 URL·횟수와 변경 전후 표시 GET 승인이 필요하다. 이 워커의 쓰기는 승인된 POST `http_send` 또는 고정 PNG 전용 `xss_send_png_attachment`만 사용한다. 상태 변경 GET은 별도 쓰기 도구와 승인이 필요하므로 여기서는 `REVIEW`한다. 쓰기 전 복구 방법과 관찰된 본문 템플릿이 없으면 `REVIEW`한다.
- 반복 안전하며 query 없는 같은 출처 기준 GET → `xss_probe_plan`(`mode=stored`, `core`, `max_probes=1`, `stored_write_url`, `stored_write_method=POST`, 한 필드에 마커를 넣은 `stored_write_body`, 맞는 `stored_write_content_type`·`input_location`; multipart 쓰기는 `input_location=multipart_body`와 관찰한 그대로의 `multipart/form-data; boundary=...`, 파일·바이너리 파트가 없는 텍스트 필드만의 본문에서 한 필드에만 마커. 첨부 파트가 있으면 `XSS_STORED_MULTIPART_FILE_PART_UNSUPPORTED`) → 승인된 POST 1회 → 후속 GET → 브라우저 관찰 → 검증 순서다. POST 응답과 저장 후 GET 표시의 실행은 별개 Finding이다.
- 닉네임은 `xss_browser_observe`(같은 출처 표시 페이지, 쓰기·조회 ID, `probe_id`, 조회의 `auth_context_id`) → `xss_verify_stored`(`baseline_call_id`, `write_call_id`, `read_call_id`, `observation_call_id`)를 쓴다. 다른 같은 출처 경로는 `xss_browser_observe_stored_generic` → `xss_verify_stored_generic`에 `baseline_call_id`, `write_call_id`, `read_call_id`, `probe_id`, `display_url`을 전달한다.
- POST 응답 HTML에 마커가 없다는 이유만으로 DOM XSS로 분류하지 않는다. 관찰된 클라이언트 source-to-sink 경로가 필요하다.
- 표시 경로가 반복 안전으로 선언되지 않았으면 브라우저 재방문을 하지 않는다. HTTP 체인만으로는 `REVIEW`다.
- 상태 변경 GET·카나리 전송·목표 경로 이동은 별도 운영자 설정의 CLI 예제이며 이 워커 도구가 아니다.

## 관리자 쿠키 로그인

- 일반 경로의 관리자 로그인 화면은 승인된 정확한 HTML GET을 같은 워커에서 수집하고 `xss_admin_page_inspect`에 그 호출 ID와 화면 URL을 준다. 도구는 재방문해도 동일한 한 폼의 사용자명·비밀번호·제출 선택자만 반환한다. 명시적인 같은 출처 `<form method="post" action="...">`이 없으면 POST URL은 미관찰 상태다. JavaScript에서 실제 전송 경로를 별도로 확인하기 전에는 로그인 POST를 추측하지 않는다.
- `xss_spa_inspect`가 `XSS_SPA_AUTH_REQUIRED`를 반환하면 query 값이 제거된 로그인 화면 단서만 사용하고 익명 상태의 해당 업무 경로는 `REVIEW`한다. 관리자 브라우저 출처와 다른 고객 GET은 `xss_browser.customer_target_urls`의 운영자 확인된 정확 URL 및 별도 GET 승인에 있는 경로만 읽는다.
- 고객 로그인 후의 SPA 입력은 같은 실행의 `browser_login` 문맥으로 `/api/users/me` 신원 GET을 게시한 뒤, 새로 읽은 공개 JavaScript의 라우트 증거와 `account_id`로 `xss_spa_inspect`를 다시 호출한다. 도구가 실행 메모리의 검증된 Bearer와 원래 로그인 화면에서 확인한 세션 형태만 같은 출처 최상위 프레임에 일시 복원한다. 브라우저는 승인된 GET만 보내며 토큰 갱신 POST는 차단한다. 만료·출처 불일치·로그인 리다이렉트·차단 요청은 `REVIEW`다. `form_fields`는 값 없는 DOM 필드 메타데이터이며 `name`이 비어 있으면 JavaScript가 만드는 multipart 필드명을 추정하지 않는다. 별도 공개 소스 또는 승인된 정상 요청에서 전송 계약을 확인하기 전에는 저장형 프로브를 쓰지 않는다.
- XSS 전용 자격 증명 참조가 도구 목록에 있을 때만 `xss_browser_cookie_login`을 쓴다. 블랙박스 조회에서 관찰한 로그인 화면, 폼 선택자, 실제 POST URL, 인증 전 401/403인 보호된 JSON GET을 지정한다. 정확 POST URL에 대한 이 도구의 1회 승인이 필요하다. 인자는 `credential_id`이며 사용자명·비밀번호·Cookie 문자열을 넣지 않는다.
- 로그인 도구가 반환한 불투명 `auth_context_id`는 같은 출처의 후속 읽기에만 쓴다. 다른 워커는 같은 `credential_id`와 정확한 출처로 `xss_cookie_session_handoff`를 호출한다. 인증 성공만으로 취약점이라 판정하지 않는다.
- 관리자 인증 뒤 `landing_url_lead`가 있으면 같은 실행의 브라우저 이동에서 관찰한 정확 경로 후보로만 취급한다. 운영자가 그 URL을 반복 안전한 GET으로 별도 등록한 경우에만 `xss_admin_surface_inspect`로 읽는다. 후보가 없으면 같은 실행의 공개 HTML/JavaScript GET에 문자 그대로 있는 정확 경로와 그 호출 ID가 필요하다. 이 도구는 인증 쿠키를 내부 브라우저에만 전달하고 링크 경로·폼 구조만 반환하며 클릭, POST, XSS 판정을 하지 않는다.
- 고객 쓰기→관리자 조회는 `xss_admin_stored_probe_plan`에서 클릭·Ctrl+Z·첨부 미리보기 중 관찰한 액션 하나의 고유 프로브를 만든다. 같은 워커에서 관리자 기준 GET → 승인된 고객 POST(`http_send` 또는 고정 PNG용 `xss_send_png_attachment`) → 관리자 후속 GET → `xss_browser_observe_admin_stored` → `xss_verify_admin_stored` 순서로 실행한다. 선행 워커에서 검증된 관리자 쿠키는 `xss_cookie_session_handoff`로 불투명 ID만 받는다. 고객 쓰기는 별도 고객 인증 맥락을 사용한다.
- POST는 정확 경로 1회 승인, 관리자 목록 GET은 변경 전후 2회 승인이 필요하다. 동적 관리자 상세 화면은 고객 쓰기 응답의 생성 ID와 운영자가 지정한 목록 경로 아래 한 세그먼트로만 연다. `click_payload`는 주입된 유일한 클릭 요소, `ctrl_z`는 화면에서 확인한 유일한 미리보기 영역, `attachment_preview`는 저장된 파일명과 연결된 유일한 이미지 미리보기 컨트롤만 조작한다. 실제 쿠키나 세션을 외부에 전송하는 페이로드는 만들지 않는다. 클릭·키·파일 미리보기 전 실행 신호가 없고 새로고침 뒤에도 동일 액션으로 재현되어야 `FAIL`이다.
- PNG 첨부 도구는 고정된 1×1 PNG와 프로브 계획이 만든 파일명만 보낸다. 관찰한 multipart 필드 이름과 짧은 무해 텍스트만 입력한다. 필드·URL을 추측해야 하거나 승인·복구·읽기 증거가 부족하면 `REVIEW`한다.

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
- `REVIEW`는 안전·취약 판정이 아니다. 부족한 근거를 채워 재검증하며 `FAIL`로 승격하지 않는다.
- 검증기만 `PASS`/`FAIL`을 정하며 모델은 판정을 인자로 넣을 수 없다. 검증기가 Finding을 직접 기록하므로 같은 건에 `report_finding`을 다시 호출하지 않는다.

## 결과와 인계

후보별로 URL·메서드·파라미터·`input_location`·모드, 시도한 구문 수와 적용 가능한 구문 중 남은 범위, 검증기 판정과 사유를 기록한다. 실행한 요청과 실행하지 못한 후보·구문을 구분하고, 승인·예산·브라우저 차단으로 멈춘 지점을 적는다.

최종 요약에는 근거마다 출처 `intent_id`, `worker_run_id`, HTTP `transaction_id`(또는 call_id), 브라우저 관찰 호출 ID를 붙이고 각 ID가 뒷받침하는 주장을 밝힌다. 후속 작업에는 이 참조와 검사한 경로·입력·인증 문맥 참조만 넘긴다. 이 참조는 출처 설명이며 후속 워커는 근거를 새로 수집해야 한다. 쿠키 값, 응답 본문, 자격 증명, 토큰, 비밀 query 값은 요약이나 인계문에 복사하지 않는다.
