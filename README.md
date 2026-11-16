# BOLA/IDOR Harness 변경 사항

이 README는 `BOLA/IDOR` 브랜치에서 `origin/main` 대비 추가·수정한 내용만 설명한다.
기존 단일 실행 Agent Harness 구조는 유지하고, 그 위에 BOLA/IDOR 전용 데이터 수집 Tool,
두 사용자 인증 문맥, 결정적 Verifier, 실행 Worker와 보고서 통합 기능을 연결했다.

## 이번 브랜치의 범위

```text
사용자 BOLA 점검 요청
  → 두 테스트 사용자 로그인
  → 인증정보 메모리 격리
  → Endpoint·객체 식별자 탐색
  → 사용자별 자기 객체 기준선 수집
  → 인증정보와 객체 ID 교차 적용
  → BOLA/IDOR 전용 Verifier
  → PASS / FAIL / REVIEW
  → 보고서와 HTTP 증거 통합
```

다음 상위 구조는 이번 브랜치에 구현하지 않았다.

- Planner
- `worker_profile`
- Intent 기반 Worker 선택
- 여러 취약점 Worker의 동적 생성·분배

이 기능들은 추후 SQL Injection, XSS, SSRF 등 여러 점검 항목을 하나의 상위 실행에서 분배할
때 추가할 구조다.

## 원본 대비 주요 변경

| 구분 | 변경 내용 |
|---|---|
| BOLA Tool | Endpoint 탐색, 객체 ID 후보 수집, 단일 필드 재현 계획 Tool 추가 |
| 인증 관리 | `AuthContextStore`로 두 사용자의 Token·Cookie를 메모리에서 분리 |
| 읽기 검증 | 소유자 기준선과 비소유자 교차 요청을 비교해 객체 노출 여부 확인 |
| 파일 검증 | 파일·이미지·PDF·첨부파일의 응답 바이트 수와 SHA-256 비교 |
| 변경 검증 | 승인된 변경 후 소유자 재조회, 원상복구, 복구 재조회 수행 |
| 판정 통제 | BOLA PASS·FAIL은 전용 Verifier만 생성하고 일반 판정 우회 차단 |
| 탐색 범위 | Path·Query·Header·JSON·Form·GraphQL·응답 JSON의 객체 후보 수집 |
| 보고서 | 반복 PASS·REVIEW는 표로 요약하고 실제 FAIL만 상세 출력 |
| 산출물 | 내부 Worker 결과를 최종 보고서·후보·이벤트·HTTP 증거 4개로 통합 |
| 파일명 | 실행·탐색·Verifier·보고서 역할이 드러나도록 Python 파일명 정리 |
| 테스트 | 인증 격리, 후보 탐색, 양방향 재현, 변경·복구, 보고서 통합 테스트 추가 |

## 추가한 BOLA/IDOR Tool

| Tool | 역할 |
|---|---|
| `discover_endpoints` | 관찰한 HTML·JSON·OpenAPI에서 동일 출처 Endpoint 후보 추출 |
| `bola_find_candidates` | 요청과 응답에서 객체 식별자 후보 추출 |
| `bola_replay_plan` | 관찰 요청의 객체 식별자 한 곳만 바꾼 재현 요청 생성 |
| `bola_plan` | 두 인증 주체의 기준선·교차 요청 계획 생성 |
| `bola_verify` | 정형 계좌 읽기·가역 변경 증거 판정 |
| `bola_verify_case` | 범용 객체 위치의 읽기·변경 BOLA 증거 판정 |

Verifier는 다음 조건을 확인한다.

- 서로 다른 두 인증 주체를 사용했는가
- 각 객체의 소유자 또는 명시적 위임 관계가 등록되어 있는가
- 교차 요청이 실제 소유자 객체를 대상으로 했는가
- 비소유자 응답에서 같은 객체 또는 같은 파일이 노출됐는가
- 변경형 요청 후 소유자 조회에서 상태 변경이 확인됐는가
- 시험 후 원래 값으로 복구됐는가
- 응답 캐시, 잘림, 인증 문맥 충돌 등 판정을 방해하는 조건이 없는가

증거가 부족하면 취약하다고 추정하지 않고 `REVIEW`로 판정한다.

## 실행 방법

### 1. 기본 BOLA/IDOR 점검

승인받은 대상과 서로 다른 두 테스트 계정이 필요하다.

```bash
uv sync --all-groups

uv run python examples/run_bola_assessment.py \
  --authorized \
  --confirm-private-objects
```

설명 입력 예시:

```text
대상: https://target.example
허가 범위: 대상 호스트 전체 경로(/**)에서 BOLA/IDOR 취약점을 점검한다.
외부 주소는 점검하지 않는다.
```

목표 입력 예시:

```text
두 테스트 사용자의 객체 식별자를 찾고 URL Path, Query, Header, JSON Body, Form,
GraphQL 변수에 포함된 식별자를 양방향 검증한다.
읽기형 요청은 자동 재현하고, 변경형은 사용자 승인과 원상복구가 가능한 경우에만 실행한다.
확인한 요청·응답, 재현 성공 여부, 복구 결과와 미점검 범위를 기록한다.
```

그다음 두 테스트 계정의 아이디와 비밀번호를 입력한다. 비밀번호는 화면에 표시되지 않으며
명령행 인자, 이벤트 로그, HTTP 증거 및 보고서에 저장하지 않는다.

Labbit E2E 로그인 환경이 확인되면 다음 질문이 나온다.

```text
계좌 별칭 변경 POST, 소유자 재조회와 자동 복구까지 허용할까요? [y/N]:
```

- `y`: 별칭 변경, 사후 조회, 원상복구, 복구 재조회 실행
- `N` 또는 Enter: 상태 변경 없이 `REVIEW`로 기록

이 실행에는 OpenAI API Key가 필요하지 않다.

### 2. 보조 실행 파일

| 파일 | 용도 |
|---|---|
| `examples/run_bola_discovery.py` | 두 Token·Cookie로 동일 출처 경로 탐색부터 실행 |
| `examples/run_bola_har_assessment.py` | 두 사용자 HAR에서 관찰된 요청을 재현 |
| `examples/run_bola_endpoint_assessment.py` | 알고 있는 객체 URL을 읽기 또는 승인된 가역 변경으로 검증 |
| `examples/run_labbit_account_bola.py` | Labbit 계좌 조회·별칭 변경·복구 전용 실행 |
| `examples/demo_bola_harness.py` | 외부 네트워크·LLM 없이 BOLA 전체 흐름 재현 |

## 점검 범위

| 객체 위치·기능 | 처리 방식 |
|---|---|
| URL Path ID | 사용자별 객체 상세 URL을 양방향 교차 요청 |
| Query ID | 같은 파라미터에서 객체 값만 교체 |
| 객체 Header | Authorization·Cookie 등 비밀 Header를 제외하고 후보 수집 |
| JSON Body | 객체 관련 Key의 값을 후보로 기록하고 단일 필드 재현 계획 생성 |
| Form | 객체 관련 Form 파라미터 후보 수집 |
| GraphQL | `variables` 아래 객체 식별자 후보 수집 |
| 응답 JSON | ID를 상세 요청 위치와 연결하기 위한 단서로 사용 |
| 파일·첨부파일 | 동일 파일 노출 여부를 응답 바이트 수와 SHA-256으로 비교 |
| POST·PUT·PATCH | 승인, 사후 확인, 원상복구 정보가 있을 때만 실행 |
| DELETE | 복구 불가능 작업으로 간주해 자동 실행하지 않음 |
| 없는 대표 경로 | 안전한 GET으로 존재 여부를 확인하되 404를 PASS로 판정하지 않음 |

대표 기능 경로는 계좌, 이체, 결제, 카드, 문의, 티켓, 메시지, 파일, 첨부파일, 문서, 사용자,
프로필, 주문 및 `/api/...` 변형을 제한적으로 확인한다. 실제로 관찰한 링크·JavaScript 경로,
JSON URL, OpenAPI 경로를 우선 사용한다.

## 판정 기준

### FAIL

- 비소유자 인증으로 소유자의 비공개 객체가 반환됨
- 비소유자 인증으로 소유자와 동일한 파일이 반환됨
- 비소유자 요청으로 객체 상태가 실제 변경됨

### PASS

- 시험한 Endpoint·Method·객체 위치·두 사용자 조합에서 비소유자 요청이 차단됨
- 교차 응답에 소유자 객체가 포함되지 않음

PASS는 실제로 시험한 범위에만 적용한다.

### REVIEW

- 객체 소유권 또는 공개·공유·위임 여부가 불명확함
- 두 사용자 기준선이 대응하지 않음
- 응답 ID를 실제 요청 위치에 연결하지 못함
- 변경 전·후 상태 또는 원상복구 증거가 없음
- 사용자가 상태 변경 요청을 거부함
- 기능 또는 Endpoint가 존재하지 않거나 탐색되지 않음

## 실행 통제

- 허가된 Origin과 URL Path 밖의 요청은 Policy Guard가 차단한다.
- Token·Cookie는 모델이나 Tool 인자로 직접 전달하지 않고 `auth_context_id`로 참조한다.
- 내보낸 HTTP 증거의 Authorization, Cookie, Set-Cookie 값은 마스킹한다.
- 읽기형 요청만 기본 자동 실행한다.
- POST·PUT·PATCH는 정확한 URL과 요청에 대한 승인이 필요하다.
- 상태 변경 Timeout은 자동 재시도하지 않고 사후 조회로 상태를 확인한다.
- 복구할 수 없는 삭제와 위험한 작업은 실행하지 않는다.
- 외부 Origin, 로그아웃, 삭제·제거 경로, 비밀값이 포함된 Query는 자동 탐색에서 제외한다.

## 결과 파일

한 번의 기본 실행은 `runs/bola-assessment/`에 다음 네 파일만 새로 만든다.

```text
<실행ID>.md                 최종 통합 보고서
<실행ID>.candidates.md      Endpoint·객체 식별자 후보
<실행ID>.events.jsonl       Tool 호출·차단·오류·판정 이벤트
<실행ID>.transactions.jsonl 마스킹된 HTTP 요청·응답 증거
```

내부 범용 Worker와 Labbit 계좌 Worker의 이벤트·HTTP 증거는 각각 하나의 JSONL로 합친다.
내부 `run_id`는 어느 단계에서 생성된 증거인지 추적할 수 있도록 유지한다.

Markdown 보고서에서는 반복되는 BOLA PASS·REVIEW를 사유 코드별 표로 묶고, 실제 FAIL만
재현 절차와 함께 상세 출력한다. 개별 판정과 HTTP 원문은 JSONL에서 확인할 수 있다.

## 주요 Python 파일

```text
src/base_harness/
├── tools/auth.py                         두 사용자 인증 문맥 저장소
├── tools/builtin/bola_discovery.py       Endpoint·객체 ID 후보 Tool
├── tools/builtin/bola.py                 정형 BOLA 계획·검증 Tool
├── tools/builtin/bola_case.py            범용 객체 BOLA Verifier
├── workers/bola_request.py               사용자 설명·허가 범위 해석
├── workers/login_session.py              로그인 및 세션 준비
├── workers/bola_discovery.py             동일 출처 경로 탐색 Worker
├── workers/bola_http_verifier.py         두 사용자 HTTP 교차 검증 Worker
├── workers/labbit_account_bola.py        Labbit 계좌 변경·복구 Worker
├── report/labbit_account_bola_report.py  계좌 BOLA 한글 보고서
└── report/artifact_consolidation.py      내부 Worker 산출물 4개로 통합
```

Pytest 파일은 자동 탐색 규칙 때문에 `test_` 접두사를 유지하고 역할이 드러나는 이름으로
정리했다.

## 테스트

BOLA 관련 테스트만 실행:

```bash
uv run pytest -q \
  tests/test_auth_context.py \
  tests/test_bola_candidate_tools.py \
  tests/test_bola_discovery_worker.py \
  tests/test_bola_http_verifier.py \
  tests/test_bola_request_and_login.py \
  tests/test_bola_verification_tools.py \
  tests/test_labbit_account_bola_worker.py \
  tests/test_worker_artifact_consolidation.py
```

전체 테스트와 코드 검사:

```bash
uv run pytest -q
uv run ruff check .
```

## 제한 사항

- 자동 탐색은 실제 브라우저 렌더링이나 클릭을 수행하지 않는다.
- DOM에서 런타임에만 생성되는 경로는 놓칠 수 있다.
- MFA, CAPTCHA, 인증서 로그인을 우회하지 않는다.
- 객체 후보는 이름과 값 형식을 이용한 휴리스틱이므로 누락·오탐 가능성이 있다.
- 응답에서 발견한 ID는 재현 가능한 요청 위치와 연결하기 전까지 판정 근거가 아니다.
- 공개·공유·위임 객체는 사전 권한 정보가 없으면 REVIEW가 될 수 있다.
- HAR에는 세션과 개인정보가 포함될 수 있으므로 저장소에 커밋하면 안 된다.
- Path Traversal은 BOLA/IDOR와 별도 취약점이며 이번 Worker의 판정 범위가 아니다.
