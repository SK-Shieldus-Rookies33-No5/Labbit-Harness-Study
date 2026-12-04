# 관리자 XSS 발견 경계 인수 기준
작성 일시: 2026-12-04 14:53 KST (UTC+09:00)
수정 일시: 2026-12-04 18:08 KST (UTC+09:00)

## 범위와 기대 결과

1. 실험 작성자는 관리자 브라우저의 정확한 GET 경로와 다른 출처의 고객 GET 경로를 각각 설정한다. `xss_browser.customer_target_urls`는 한 개의 다른 HTTPS 출처에 있는 query 없는 정확 URL만 허용한다. 하네스가 이를 실행 메타데이터에 고정하고, HTTP 실행기는 그 목록의 정확 URL 및 별도 GET 승인에 있는 요청만 전송한다. 과거 `xss_customer_get_origin` 문자열만으로 고객 출처 전체를 읽을 수 없어야 한다.
2. 관리자 폼 관찰기는 같은 워커의 승인된 HTML GET 기록과 정확한 화면 URL을 요구한다. 프로그램 소유 브라우저는 네트워크 경계를 적용해 GET으로 화면을 읽고, 재방문에서도 동일하게 보이는 한 로그인 폼의 선택자만 반환한다. 입력값·비밀번호·쿠키는 읽거나 기록하지 않는다. 명시적인 같은 출처 POST form action만 전송 경로 후보로 반환하며 실제 POST는 보내지 않고 승인도 생성하지 않는다. JavaScript 전송 URL은 별도 공개 자산 관찰 전까지 미확인으로 남긴다.
3. 공개 SPA가 실제로 같은 출처의 로그인 경로와 redirect query로 이동하면, 브라우저는 query 값을 제거한 로그인 경로만 전달한다. 화면 검사기는 `XSS_SPA_AUTH_REQUIRED`의 `REVIEW`로 기록하고 익명 상태의 업무 입력을 XSS로 판정하지 않는다. 다른 출처나 다른 경로로 이동하면 인증 안내가 아닌 관찰 불완전으로 남긴다.

## 정보 흐름

- 운영자가 작성한 실험 JSON은 원본 범위다. `UiJobService`는 검증된 고객 GET 목록을 실행 메타데이터에 저장한다. 실행기는 매 `http_request` 전 URL과 이 목록을 대조하고, 권한 검토자가 별도의 정확 GET 승인을 부여한 경우에만 네트워크 요청을 전송한다.
- `http_request`가 캡처한 관리자 로그인 HTML은 워커의 원본 거래 기록이다. `xss_admin_page_inspect`는 그 기록을 조회하고, 범위가 묶인 브라우저가 계산한 선택자와 명시적 form action만 모델에 반환한다. 계정 값은 작업 서버 메모리의 자격 증명 참조에 남으며 폼 관찰기에는 전달되지 않는다.
- 브라우저 런타임이 확인한 로그인 이동은 `xss_spa_inspect`가 제한된 `REVIEW` 정보로 공개한다. redirect query 원문은 반환하지 않는다.

## 확인 결과와 남은 검토

- Docker Python 3.12에서 `python -m pytest -q tests/test_experiment.py tests/test_run_xss_browser_binding.py tests/test_ui_xss_runtime_credentials.py tests/test_xss_admin_page_inspect.py tests/test_xss_api_spa.py tests/test_worker_profiles.py tests/test_capability_consistency.py`가 전체 통과했다. 폼 스냅샷은 실제 headless Chromium으로도 확인했다. `compileall`과 `git diff --check`도 통과했다.
- 아키텍처 검사에는 이번 변경 전과 같은 6건이 남았다: `tools`, `planner`, `engine`, `traffic`, `run_db`의 기존 모듈 경계와 `ui_document_analysis.py`의 환경 읽기. 이번 XSS 변경에서 추가된 위반은 없다.
- 실제 배포 관리자 로그인 화면의 전송 경로와 보호 JSON 경로는 이 오프라인 테스트로 확인되지 않는다. 로컬 runner의 승인 함수는 아직 관리자 출처 GET과 인증·문의 POST를 거부한다. 운영자가 실제 공개 화면·자산에서 정확 경로를 확인한 뒤 reviewer 허용표를 별도로 좁혀 갱신해야 한다.
- 저장소 규칙이 요구하는 Claude의 독립 설계 검토와 구현 검토는 아직 완료되지 않았다. Codex 테스트와 내부 검토를 그 검토의 대체로 표시하지 않는다.
