# MFA 인증 지원 기획 설계안 (`base-harness`)

> 상태: **Draft (기획/설계 문서 — 미구현)**
> 대상: `browser_login` + `AuthContextStore` + `ui_jobs` / `run-plan`

---

## 1. 목적
1차 ID/PW(또는 E2E 암호화) 로그인 이후 **2단계 인증(MFA: SMS/이메일 OTP, TOTP 앱 코드, 모바일 푸시 승인 등)**을 요구하는 웹/API 대상에 대해:
- **외부 사용자 입력(CLI / UI 1회성 입력)** 또는 **테스트 계정 TOTP 시드**를 통해 안전하게 인증 세션을 획득하고,
- 획득한 세션만 `AuthContextStore`에 불투명 핸들(`context_id`)로 격리 저장하여 **MFA 코드·비밀값·토큰이 LLM 프롬프트·로그·`run.sqlite3`에 절대 노출되지 않도록** 한다.

---

## 2. 설정 스키마 (선택 사항, `experiment.json`)
비비밀 설정은 `experiment.json`에만 선언한다(환경변수 폴백 없음).

```json
{
  "auth": {
    "mfa": {
      "mode": "auto",
      "timeout_s": 180,
      "url_pattern": "/(mfa|2fa|otp|verify|challenge)",
      "input_selector": "input[autocomplete='one-time-code']",
      "submit_selector": "button[type='submit']"
    }
  }
}
```

- `mode`:
  - `"none"`: MFA 대기 비활성화 (미완료 시 즉시 로그인 실패)
  - `"auto"` (기본): 1차 로그인 후 아래 3단계 판정 흐름 적용
  - `"interactive_code"`: 1차 로그인 직후 무조건 외부 사용자 코드 입력 대기
  - `"interactive_push"`: 1차 로그인 직후 외부 사용자 앱 승인 완료 신호 대기
  - `"totp"`: 호스트 비밀 저장소의 TOTP 시드로 자동 6자리 코드 생성·주입 (무인 배치용)

---

## 3. MFA 필요 여부 판정 흐름 (3단계 캐스케이드)

1차 로그인 제출 직후 `browser_login`은 결과를 먼저 3가지로 분기한다:
1. **인증 완료**: `identity_url` 200 OK 또는 유효 세션 토큰 획득 → `AuthContextStore` 저장 후 정상 진행
2. **명확한 자격증명 실패**: 401/403 + 비밀번호 오류·계정 잠금 메시지 → 즉시 실패 (MFA로 오인 금지)
3. **CAPTCHA / 봇 차단 감지**: `recaptcha`, `turnstile`, `"로봇이 아닙니다"` 등 → 즉시 `blocked_by_captcha`로 중단 (MFA 취급 금지)
4. **중간 상태(인증 미완료 + 명확한 실패/CAPTCHA 아님)** → 아래 단계로 MFA 판정:

### 3.1 1단계 — 명시 설정 (`mode != "auto"`)
- `interactive_code` / `interactive_push` / `totp`가 명시되어 있으면 즉시 해당 MFA 핸들러로 진입 (오탐 0%).

### 3.2 2단계 — 결정적 신호 감지 (`mode == "auto"`)
아래 신호 중 하나 이상 충족 시 `mfa_challenge_detected`로 판정:
- **API 응답 신호**: 로그인 응답 JSON에 `mfa_required`, `requires_mfa`, `otp_required`, `next_step` (`OTP`/`MFA`/`2FA`), `challenge_id`, `temp_token` 등 존재
- **URL 리다이렉트 신호**: `/mfa`, `/2fa`, `/otp`, `/verify`, `/challenge`, `/auth/second-factor` 등으로 이동
- **DOM / 접근성 신호**:
  - `input[autocomplete="one-time-code"]` 존재
  - 1차 `input[type="password"]`가 사라지고 4~8자리 숫자 입력칸 또는 분할 OTP 입력 박스 등장
  - 화면 라벨/텍스트에 `"인증번호"`, `"OTP"`, `"2단계 인증"`, `"보안코드"`, `"ARS"`, `"앱 승인"`, `"verification code"`, `"authenticator"` 등 존재

### 3.3 3단계 — 커스텀 UI 폴백 (신호 애매 시)
표준 속성이 없는 한국 금융/사내 커스텀 2차 인증 모달·위젯의 경우:
- 인증도 안 되고 실패 메시지도 없는데 페이지 상태가 변한 경우, 호스트가 **현재 URL + 민감값 마스킹된 화면 텍스트 + 입력 필드 목록(및 선택적 스크린샷)**을 외부 사용자에게 전달하여 확인 요청:
  - `[인증 코드 입력]` → 호스트가 Playwright에 직접 입력 후 제출
  - `[앱 승인 완료 후 계속]` → 호스트가 리다이렉트/`identity_url` 재확인
  - `[MFA 아님 · 로그인 중단]` → `authentication_failed`로 안전 종료

---

## 4. 외부 사용자 입력 및 보안 경계 (Secret Hygiene)
- **일시정지/재개 메커니즘**:
  - CLI: `run-plan run` 실행 중 표준입력(비에코 `getpass`) 또는 로컬 일회성 소켓으로 입력
  - UI (`ui_jobs.py`): 잡 상태를 `awaiting_mfa`로 전이하고 `POST /jobs/{id}/mfa-input` 일회성 인메모리 엔드포인트로 수신(디스크 미저장)
- **비밀값 격리**:
  - 입력된 MFA 코드와 TOTP 시드는 **LLM 메시지, 이벤트 로그, `run.sqlite3`, `report.md`, `judge/` 어디에도 기록하지 않음**
  - 제출 직후 메모리 참조 해제
  - 로그인 성공 시 획득한 세션 쿠키/토큰만 `AuthContextStore`에 `context_id`로 보관
- **타임아웃 & 재시도**:
  - `timeout_s` 초과 또는 잘못된 코드 최대 2회 실패 시 fail-closed (`incomplete_work: mfa_timeout` / `mfa_failed`)
  - 기존 실행의 결정적 정산·아카이브 무결성 계약은 그대로 유지

---

## 5. 향후 구현 단계 (예정)
1. `browser_login`에 중간 상태 분류기(`_classify_post_login_state`) + MFA 입력 콜백 프로토콜 추가
2. CLI `getpass` 핸들러 + `ui_jobs.py` `awaiting_mfa` 상태/1회성 입력 API 연결
3. 로컬 mock MFA 앱(표준 OTP / 분할 박스 / 푸시 승인 / CAPTCHA 구분 / 타임아웃 / 시크릿 비노출) 회귀 테스트 작성
