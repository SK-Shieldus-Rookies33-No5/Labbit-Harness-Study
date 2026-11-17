# 범용 Black-box BOLA/IDOR Harness

이 브랜치는 특정 서비스의 Endpoint나 암호화 로그인 규격에 의존하지 않는다. 두 테스트
사용자의 정상 요청을 동일 출처 안에서 관찰하고, Endpoint와 객체 식별자 위치를 연결한 뒤
객체 ID와 인증 문맥을 교차 적용해 BOLA/IDOR를 검증한다.

## 참고 프로젝트와 반영 기준

다음 공개 프로젝트의 실제 코드를 검토했다. 코드를 복사하지 않고 검증 원칙과 실패 사례를
현재 Harness 인터페이스에 맞게 독립 구현했다.

| 프로젝트 | 참고한 점 | 그대로 채택하지 않은 점 |
|---|---|---|
| [Aivist Verify](https://github.com/Aivist/Aivist-Verify) | 소유자 원본 보기 대조, 제3 사용자 공개자원 판별, Challenge 응답의 데이터 없음 처리, LLM 판정 하향 조정 원칙 | LLM이 취약점을 최종 확정하는 경로 |
| [AutoBOLA](https://github.com/2024a1r031/AutoBOLA) | OpenAPI 객체 Endpoint 목록, 소유자 기준선, 변경 후 재조회, 고유 Marker와 존재하지 않는 ID 대조 원칙 | 사이트별 회원가입·객체 생성 Config와 자동 DELETE |
| [idor-tester-ai](https://github.com/tgsha4286/idor-tester-ai) | 정상 트래픽에서 객체 Key·값을 수집하고 사용자 간 교차 적용하는 흐름 | AI 점수나 문자열 유사도만으로 확정하는 방식 |
| [AURA](https://github.com/rendidwisa/aura) | HTML·JavaScript·Source Map 탐색, 여러 인증 형식, 요청 상한 원칙 | 단일 사용자 임의 ID Fuzzing과 유사도만으로 내리는 판정 |
| [Vex](https://github.com/Mutasem-mk4/Vex) | OpenAPI Method·Path 수집과 Actor A/B 객체 교차 모델 | `2xx + error 문자열 없음` 상태 코드 중심 판정 |

라이선스가 명확하지 않은 저장소도 있으므로 외부 소스 코드는 포함하지 않았다.

## 실행 흐름

```text
대상·허가 범위·목표 입력
  → 두 사용자 인증 문맥 준비
  → 사용자별 정상 GET 자동 관찰
  → HTML·JavaScript·Source Map·JSON·OpenAPI에서 Endpoint 탐색
  → Path·Query·Header·Body·Form·GraphQL의 객체 ID 후보 추출
  → 사용자별 Endpoint 템플릿과 객체 목록 연결
  → bola_scan_plan: 실행·승인 필요·금지 사례 분류
  → 읽기형 객체 ID 양방향 교차 적용
  → 소유자 원본 보기와 교차 응답의 의미적 일치 확인
  → 선택: 제3 사용자로 공개·공유 자원 반례 확인
  → 전용 Verifier가 PASS / FAIL / REVIEW 판정
  → 보고서·후보·이벤트·마스킹 HTTP 증거 출력
```

Planner, `worker_profile`, Intent 기반 Worker 선택은 여러 취약점 Worker를 분배하는 상위
구조이며 이 단일 실행 Harness에는 포함하지 않는다.

### 임시 BOLA Plan Tool

`bola_scan_plan`은 SQLi의 `sqli_plan`과 같은 Tool 수준 계획기다. 탐색이 끝난 뒤 관찰 사례를
다음처럼 한 번 분류하고, 같은 실행에서 다른 계획으로 바꾸지 못하게 고정한다.

```text
automatic_read_cases
  → OWNER 기준선
  → REQUESTER 기준선
  → 비소유자 교차 요청
  → 선택: BYSTANDER 공개자원 대조
  → bola_verify_case

approval_required_write_cases
  → 정상 POST/PUT/PATCH 후보 기록
  → 정확한 요청 승인·변경 전 상태·사후 조회·복구 계획 전까지 REVIEW

prohibited_delete_cases
  → 자동 실행하지 않고 REVIEW
```

이는 ARTEX식 상위 Planner가 아니다. 취약점 유형을 고르거나 Worker를 생성하지 않으며,
이미 BOLA Worker가 발견한 사례의 실행 순서만 만든다. Worker는 미리 만든 호출 목록을
재생하지 않는다. 계획 Tool이 실제로 반환한 `automatic_read_cases`의 `case_id`를 읽고,
각 사례마다 다음 결과가 도착했는지 확인한 뒤에만 다음 단계로 진행한다.

```text
bola_scan_plan 결과 확인
  → 첫 case_id의 HTTP 기준선·교차 요청
  → 모든 HTTP Tool 결과 도착 확인
  → bola_verify_case
  → Verifier 결과 도착 확인
  → 다음 case_id로 반복
  → 계획의 모든 읽기 사례가 끝나면 종료
```

계획 생성이 실패하거나 관찰 목록에 없는 `case_id`를 반환하거나 중간 Tool 결과가 누락되면
후속 대상 요청을 보내지 않고 종료한다. 이벤트 로그에서는 위 순서를 사례별로 확인할 수 있다.

## 자동으로 처리하는 부분

- 허가 범위 안의 두 사용자 정상 GET 요청 수집
- 같은 출처의 링크, JavaScript 경로, JSON URL, OpenAPI 경로 탐색
- JavaScript Source Map의 `sourcesContent`에서 Endpoint 후보 탐색
- 계좌, 거래, 카드, 문의, 메시지, 파일, 첨부파일, 사용자, 주문 등 대표 경로 확인
- URL Path, Query, 일반 Header 및 응답 JSON의 객체 ID 후보 수집
- 관찰 요청에서 `GET /resource/{object_id}` 형태의 사이트 연결 프로필 생성
- 서로 다른 사용자에게만 관찰된 객체를 소유 객체 후보로 분리
- 같은 기능의 두 사용자 요청을 짝지어 인증정보와 객체 ID를 양방향 교차 적용
- JSON 객체와 파일 바이트·SHA-256을 비교해 동일 객체 노출 여부 검증
- ID만 반사하는 Decoy 응답은 소유자 원본과 일치하지 않으면 REVIEW
- 429·503·CAPTCHA·WAF Challenge 응답은 REVIEW/NOT DATA로 분리

JSON Body, Form, GraphQL 변수도 후보와 단일 필드 변경 계획은 만들지만 상태 변경 가능성이
있으므로 기본 Black-box 실행에서는 자동 전송하지 않는다. 정확한 정상 요청, 사용자 승인,
사후 조회와 원상복구 방법이 있을 때 별도 검증해야 한다. DELETE는 자동 실행하지 않는다.

## 자동으로 확정할 수 없는 부분

HTTP 요청 형태만으로 객체가 비공개인지, 공개·공유·위임된 객체인지 알 수 없다. 따라서
FAIL 확정에는 다음 사람의 확인이 필요하다.

- 서로 다른 두 테스트 사용자라는 사실
- 각 사용자에게만 소유된 비공개 객체라는 사실
- 상대방 접근이 업무상 허용되지 않는다는 사실

이 확인이 없거나 기준선이 대응하지 않으면 취약하다고 추정하지 않고 REVIEW로 남긴다.
`--confirm-private-objects`는 이 정답 정보를 확인했다는 명시적 선언이다.

가능하면 서로 다른 제3 테스트 사용자를 추가한다. 제3 사용자도 소유자와 같은 객체·파일을
읽을 수 있다면 공개·공유 자원일 수 있으므로 FAIL을 `PUBLIC_OR_SHARED_RESOURCE` REVIEW로
하향 조정한다. 이 검사는 오탐을 줄이지만 모든 인증 사용자가 볼 수 있게 잘못 공개된 정보는
BOLA로 확정하지 못할 수 있으므로 별도 정보 노출 점검이 필요하다.

## 인증 방식

### 아이디·비밀번호 자동 로그인

```bash
uv run python examples/run_bola_assessment.py \
  --authorized \
  --confirm-private-objects \
  --auth-mode auto \
  --with-bystander
```

자동 인증 Resolver는 다음 순서로 안전하게 로그인 방식을 판별한다.

1. 서버가 `WWW-Authenticate: Basic` Challenge를 보낸 경우 HTTP Basic 인증
2. 시작 URL, `/`, `/login`, `/signin`의 서버 HTML password Form
3. OpenAPI가 선언한 POST 로그인 Endpoint와 문자열 ID·비밀번호 JSON Schema
4. 같은 출처 JavaScript와 공개키 메타데이터로 확인한 RSA-OAEP/AES-GCM Envelope 로그인

OpenAPI JSON 로그인은 필요한 필드가 정확히 확인될 때만 한 번 전송한다. 알 수 없는 필수
필드가 있거나 여러 Payload를 추측해야 하면 요청하지 않아 계정 잠금 위험을 줄인다. 성공 후
Token 또는 Cookie는 메모리에만 준비한다. 실패하면 어느 단계에서 어떤 HTTP 상태로 중단됐는지
출력하고 BOLA 탐색은 시작하지 않는다. MFA, CAPTCHA, OAuth/OIDC, SAML, 인증서 로그인의
사용자 상호작용이나 보안 단계를 우회하지 않는다.

### 이미 발급한 Bearer Token

```bash
uv run python examples/run_bola_assessment.py \
  --authorized \
  --confirm-private-objects \
  --auth-mode bearer
```

### 이미 발급한 Cookie

```bash
uv run python examples/run_bola_assessment.py \
  --authorized \
  --confirm-private-objects \
  --auth-mode cookie
```

Token, Cookie, 비밀번호는 숨김 입력으로 받고 명령행 인자나 결과 파일에 저장하지 않는다.
내보낸 HTTP 증거에서는 Authorization, Cookie, Set-Cookie를 마스킹한다.
`--with-bystander`를 생략하면 기존 두 사용자 검증만 수행한다.

## 입력 예시

설명:

```text
대상: https://target.example
허가 범위: 대상 호스트 전체 경로(/**)에서 BOLA/IDOR 취약점을 점검한다.
외부 주소는 점검하지 않는다.
```

목표:

```text
두 테스트 사용자의 정상 요청에서 Endpoint와 객체 식별자를 자동으로 찾는다.
읽기형 객체는 인증정보와 객체 ID를 양방향 교차 적용해 재현하고 HTTP 증거를 남긴다.
공개·공유·위임 여부나 소유권이 불명확하면 취약하다고 단정하지 않고 확인 필요로 분류한다.
변경·삭제 요청은 자동 실행하지 않고 미점검 범위로 구분한다.
```

좁은 허가 경로에서 후보가 하나도 없으면 전체 경로 `/**`로 확장할지 한 번 묻는다. 사용자가
동의하지 않으면 범위를 넓히지 않는다.

## 판정 기준

| 판정 | 기준 |
|---|---|
| FAIL | 비소유자 인증으로 확인된 소유자의 비공개 객체 또는 동일 파일이 반환됨 |
| PASS | 실제 시험한 Endpoint·Method·객체·두 사용자 조합에서 교차 접근이 차단됨 |
| REVIEW | 소유권·공유 정책 불명확, 소유자 원본 불일치, 제3 사용자도 접근, Challenge 응답, 기준선 부족 또는 변경형 미실행 |

없는 대표 경로의 404는 PASS가 아니라 기능 미구현으로 기록한다. PASS는 실제로 요청한 조합에만
적용하며 사이트 전체의 안전을 의미하지 않는다.

## 안전 통제

- 허가된 Origin과 경로 밖 요청 차단
- 읽기형 GET·HEAD만 기본 자동 재현
- 로그아웃·삭제·제거 경로와 비밀 Query 탐색 제외
- 최대 페이지, 사례 수, 호출 횟수, Timeout, 응답 크기 제한
- 429·503·Retry-After·CAPTCHA 응답을 취약 또는 양호 근거로 사용하지 않음
- 인증정보는 `auth_context_id`로 참조하고 모델·Tool 인자에 직접 전달하지 않음
- 응답 본문의 지시문은 데이터로만 취급
- 호출, 차단, 오류, 판정과 HTTP 증거를 연결해 기록

## 결과 파일

한 번 실행하면 지정한 `--out` 아래에 네 파일을 만든다.

```text
<실행ID>.md                 최종 판정 보고서
<실행ID>.candidates.md      자동 연결 프로필과 객체 후보
<실행ID>.events.jsonl       Tool 호출·차단·오류·판정 이벤트
<실행ID>.transactions.jsonl 마스킹된 HTTP 요청·응답 증거
```

## 주요 파일

```text
src/base_harness/
├── tools/auth.py                       두 사용자 인증 문맥 저장소
├── tools/builtin/bola_discovery.py     Endpoint·객체 후보와 재현 계획 Tool
├── tools/builtin/bola_scan_plan.py     임시 immutable BOLA 실행 계획 Tool
├── tools/builtin/bola_case.py          범용 BOLA 전용 Verifier
├── workers/bola_request.py             대상·허가 범위·목표 해석
├── workers/login_session.py            로그인 방식 자동 선택과 세션 준비
├── workers/api_login.py                HTTP Basic·OpenAPI JSON 로그인
├── workers/e2e_login.py                공개키 기반 암호화 JSON 로그인
├── workers/bola_discovery.py           정상 GET 관찰과 동일 출처 탐색
└── workers/bola_http_verifier.py       연결 프로필 생성과 양방향 교차 검증
```

HAR을 이미 가진 경우 `examples/run_bola_har_assessment.py`, 인증 Header를 직접 준비한 경우
`examples/run_bola_discovery.py`, 정확한 객체 URL을 알고 있는 경우
`examples/run_bola_endpoint_assessment.py`를 사용할 수 있다.

## 테스트

```bash
uv sync --all-groups
uv run pytest -q
uv run ruff check .
```

Mock 사이트 테스트에는 서로 다른 두 사용자의 계좌·파일 객체가 포함된다. 특정 제품 Endpoint
없이 정상 요청 관찰, 연결 프로필 생성, 객체 ID 교차 적용, JSON·파일 BOLA 재현과 비밀값
마스킹을 검증한다.

## 제한 사항

- 실제 브라우저 렌더링과 JavaScript 클릭 흐름은 수행하지 않는다.
- 런타임에만 만들어지는 Endpoint는 HAR 또는 별도 브라우저 수집이 필요할 수 있다.
- 로그인 규격을 찾는 것과 계정 권한·업무 정책을 이해하는 것은 별개다.
- 휴리스틱 객체 후보는 누락·오탐이 가능하다.
- 응답에서 찾은 ID는 실제 요청 위치에 연결되기 전까지 판정 근거가 아니다.
- Path Traversal, SQL Injection, XSS, SSRF는 이 Worker의 판정 범위가 아니다.
