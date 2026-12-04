# XSS 관리자 쿠키 로그인 인수 기준과 검증 기록

작성 일시: 2026-12-04 13:37 KST (UTC+09:00)
수정 일시: 2026-12-04 18:08 KST (UTC+09:00)

기준: XSS 쿠키 로그인 기능 파일과 테스트 변경분.

## 범위와 인수 기준

1. 운영자가 UI 메모리에 등록한 XSS 전용 `credential_id`만 모델에 노출한다. 사용자명·비밀번호·쿠키 원문은 도구 인자, 모델 출력, 공개 보고서, 거래 DB에 기록하지 않는다.
2. XSS 로그인 도구는 관찰된 HTTPS 화면과 보호된 JSON GET, 정확히 승인된 POST URL 및 고유한 폼 컨트롤을 받는다. 익명 GET 401/403, 폼 제출 POST 1회 200, 인증 후 GET 200과 인증 식별값을 모두 확인한 뒤에만 세션을 등록한다. 추가 POST, 다른 출처 요청, 3xx 리다이렉트, 암호가 다른 읽기 요청에 나타나는 경우 실패한다.
3. 브라우저가 실제 응답에서 받은 `Set-Cookie`를 응답 URL에 따라 해석해 `Domain`/host-only, `Path`, `Secure`, `HttpOnly`, `SameSite`, 만료를 보존한다. HTTP 재사용은 정확한 등록 출처로만 제한하고 브라우저 재사용도 동일 출처만 요청한다. 같은 호스트라도 서로 다른 포트는 별도 인증 문맥이다.
4. 같은 실행의 다른 XSS 워커는 검증된 세션의 불투명 ID만 획득한다. 만료·무효화된 ID를 거부한다. 기존 bearer `browser_login`, BOLA `auth_context_handoff` 및 `/api/users/me` UUID 계약은 그대로 둔다.
5. UI의 credential 삭제는 새 실행의 선택에서 즉시 제거한다. 이미 시작한 실행의 스냅샷은 완료할 때까지 유지한다. 완료 실행을 조회하거나 credential을 삭제할 때 끝난 manager/Harness를 메모리에서 정리한다.
6. 관리자 저장형 검증은 같은 워커의 관리자 기준 GET → 고객 POST → 관리자 후속 GET 순서, 별도 인증 출처, 고객 생성 ID, 무변조 브라우저 액션을 묶는다. 액션 전 프로브가 실행되지 않아야 하며 재방문 후 같은 액션으로 재현한다. 고객 입력은 액션별 고정 `window` 프로브와 정확히 일치한다.
7. 첨부 파일명 시험은 정확 URL의 1회 POST 승인 아래 도구가 만든 고정 1×1 PNG만 보낸다. 비공개 원본 바이트와 파일명을 검증하고 공개 거래의 바이너리 본문은 손실 UTF-8 표시로 구별한다. 임의 로컬 파일·파일명·추가 XSS 스크립트는 모델 인자로 받지 않는다.
8. 관리자 브라우저는 한 출처의 반복 안전 타깃에 묶는다. 별도 고객 origin의 GET 탐색은 UI가 붙인 정확 HTTPS origin과 운영자 GET 승인 검토자가 있을 때만 열고, 실제 각 GET에는 별도 정확 경로 승인을 요구한다. 쿼리·경로 인코딩·타 출처는 거부한다.
9. UI의 XSS 자격 등록은 관리자 쿠키와 고객 Bearer를 별도 종류와 출처로 나눈다. 고객 참조는 기존 `login_credentials`에만 전달한다. 관리자 저장형 워커는 앞선 고객 로그인 워커가 검증·게시한 문맥을 `auth_context_handoff`로 받고, 관리자 쿠키 문맥은 `xss_cookie_session_handoff`로 받는다. 이 체인에는 최소 9단계와 8회 도구 호출을 예약한다.

## 정보 흐름

운영자가 UI에 자격 증명을 입력하면 `UiJobService`가 해당 소유자와 작업 ID에 묶어 메모리에 보관한다. 실행 시작 시 관리자 참조는 `HarnessConfig.xss_login_credentials`, 고객 참조는 기존 `HarnessConfig.login_credentials`로 스냅샷을 만든다. XSS 워커는 `credential_id`와 관찰한 경로·선택자만 도구에 준다. `xss_browser_cookie_login`이 메모리의 관리자 원본을 브라우저 폼에 입력하고 허용된 POST와 보호된 GET을 확인한다. 고객 `browser_login`은 별도의 고객 참조로 기존 Bearer 문맥을 만든다. `AuthContextStore`는 응답 쿠키 jar와 고객 Bearer를 실행 범위의 각각 정확한 출처에 묶어 보관한다. 후속 XSS 워커는 `xss_cookie_session_handoff`와 `auth_context_handoff`에서 각 ID만 받고, HTTP/브라우저 도구가 해당 인증 정보를 내부에서 주입한다. 공개 거래와 보고서 작성자는 쿠키·토큰 값을 조회하지 않는다.

고객 쓰기 워커는 별도 고객 인증 문맥을 쓴다. `TransactionStore`는 HTTP 원본과 비공개 PNG 바이트를 실행 중 보관하고, `XssObservationStore`는 관리자 브라우저 관찰을 기록한다. 검증기는 두 저장소의 호출 ID·시각·출처·프로브 값을 대조한다. 공개 거래와 보고서 작성자는 쿠키 값과 원본 PNG 바이트를 조회하지 않는다.

## 검증 결과와 남은 범위

- Windows Python 3.12에서 `tests/test_xss_cookie_login.py` 10건 통과. 가짜 Playwright로 정상 응답, 추가 POST, 타 출처 GET, 3xx 리다이렉트를 검증했다. 쿠키 속성, 경로 및 포트 격리, 만료, BOLA 계정 분리, 승인 1회 소비도 확인했다.
- `test_auth_context_store.py`, `test_auth_trusted_principal.py`, `test_auth_incomplete.py` 25건 통과. `test_browser_login.py`의 로컬 서버·실제 Chromium 외 합성 72건 통과. `test_auth_context_handoff.py`, `test_bola_http_auth.py`, `test_xss_browser_observe.py`, `test_xss_stored_generic.py`, `test_run_xss_browser_binding.py`, `test_capability_consistency.py`와 신규 테스트의 묶음 72건 통과. `python -X utf8`과 짧은 `--basetemp`를 사용했다.
- `test_ui_xss_runtime_credentials.py`는 Windows에서 Linux 전용 `fcntl` import로 수집되지 않았다. 상위 작업자가 실행한 Docker/Linux 검증은 관리자 2건과 고객 Bearer 분리 1건, 총 3/3 통과했다. 두 종류의 원본 비밀이 디스크·공개 API에 남지 않고 시작한 실행의 메모리 스냅샷에만 들어가는지 확인했다. 기존 `test_architecture.py`의 6개 위반은 이 변경 전에 알려진 경계이며 새 쿠키 도구는 위반 목록에 없다.
- Windows Python 3.12에서 `test_xss_admin_stored.py` 합성 18건이 통과했다. 고객/관리자 출처 분리, 생성 ID 상세 경로, 클릭·키보드 상호작용·첨부 미리보기, 액션 전 실행 거부, 고정 PNG 바이너리 송신, 승인 1회 소비, 공개 거래 비밀 마스킹을 확인했다. 기존 `test_xss_post_workflow.py` 8건도 통과했다. 저장형·쿠키 로그인·워크플로·보고서 정산 등 관련 10개 모듈의 통합 회귀 145건이 통과했다.
- 실서버 관리자 로그인·PNG 업로드 요청은 하지 않았고, 서버를 재시작하거나 푸시하지 않았다. 배포 환경의 실제 폼 필드·관리자 화면 선택자·동적 상세 라우팅, 보고서 정산 연동 및 스크린샷은 이 합성 테스트가 검증하지 않는다. `form_fields`의 필드 출처는 현재 모델이 관찰한 UI/요청에 의존하므로 운영 검증에서 별도로 대조해야 한다.
- 저장소 규칙이 요구하는 Claude의 독립 설계 검토와 구현 검토는 아직 수행되지 않았다. 이 문서는 검토 완료 기록이 아니다.
