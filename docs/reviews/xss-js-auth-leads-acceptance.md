# XSS 공개 JavaScript 로그인 단서 인수 기준
작성 일시: 2026-12-04 17:26 KST (UTC+09:00)
수정 일시: 2026-12-04 18:08 KST (UTC+09:00)

기준: 공개 JavaScript를 읽는 XSS 워커가 대형 번들의 로그인 전송과 세션 저장 구조를 값 없이 확인하는 변경.

## 보호할 동작

- `xss_js_discover_inputs`는 같은 실행에서 성공적으로 캡처한 HTML 또는 JavaScript만 읽는다. 로그인 POST는 실제 HTTP 래퍼까지 추적한 정확한 URL만 `auth_login_leads`에 싣고, 암호화 AAD 문자열만으로 POST를 만들지 않는다.
- `session_storage_leads`에는 정적 `sessionStorage.setItem` 키와 `JSON.stringify` 객체의 최상위 토큰 필드 이름, 원본 호출 ID만 싣는다. 동적인 키, 재할당된 키, 주석·문자열 속 가짜 호출, 정적 토큰 값은 제외한다. 토큰 값, 비밀번호 및 쿠키는 출력하지 않는다.
- 16,000자 출력 제한으로 일반 후보가 잘려도 위 두 단서는 온전한 JSON 안에 남긴다. 둘 다 정적 `REVIEW` 단서이며, 로그인 성공·XSS 판정이 아니다.
- 플래너는 같은 워커의 새 공개 JS 호출 ID, 화면에서 관찰한 폼 선택자, 정확한 POST 승인 후에만 `browser_login`을 호출한다. 로그인 도구가 실제 세션 토큰과 신원을 별도로 확인한다.

## 검증과 책임

스캐너의 JavaScript 추출기가 단서를 생성하고 실행별 도구 결과에 기록한다. XSS 워커와 플래너는 이를 읽어 승인 범위 안의 로그인을 계획한다. 인증 도구가 실제 서버 응답과 세션 값을 검증하며, 최종 보고서는 인증·취약점 증거와 정적 단서를 구분한다.

로컬 Docker 작업 서버에서 `docker exec -e PYTHONPATH=/app/src labbit-harness-jobs-local pytest /app/tests/test_xss_js_discovery.py -q`로 44개 테스트가 통과했다. `test_prompts.py`와 `test_planner_conditional_guidance.py`를 포함한 묶음 실행도 종료 코드 0이었다. 이전 실행에 보관된 대형 공개 JavaScript 응답을 새 추출기에 넣었을 때 제한된 JSON 출력에 로그인 POST와 세션 저장 단서가 모두 남았다. `git diff --check`와 새 실험 설정의 JSON 구문 검사를 통과했다.

로컬 대상의 실제 로그인은 서버 재시작 후 별도 실행으로 검증해야 한다. 저장소 규칙의 Claude 설계·구현 독립 검토는 아직 수행되지 않았으므로 완료로 기록하지 않는다.
