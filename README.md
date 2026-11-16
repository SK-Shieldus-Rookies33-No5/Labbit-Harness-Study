# base-harness

웹·API 취약점 점검용 최소 기능 Agent Harness. LLM의 판단과 실제 도구 실행을 분리하고,
실행 권한은 프로그램(Policy Guard)이 통제한다.

## 실행

```sh
uv sync                      # 의존성 설치
cp .env.example .env         # 엔드포인트·모델·허용 범위 설정
uv run base-harness --provider-preflight  # 네트워크 없이 provider 설정/계약 확인
uv run base-harness "http://127.0.0.1:8080 의 보안 헤더를 점검해줘"   # 결과는 runs/ 에 저장
uv run pytest                # 테스트 (네트워크·LLM 불필요)
uv run ruff check .          # 린트
```

### Provider JSON과 Spark 전환 준비

권장 경로는 `.env`의 `LLM_PROVIDER_FILE`이 strict JSON 파일을 가리키게 하는
것이다. JSON은 `schema_version`, `base_url`, `model`, `api_key_env`를 필수로 받고,
`timeout_s`, `temperature`, `max_tokens`, `reasoning_effort`, `max_retries`만 선택적으로
받는다. 누락·알 수 없는 필드·중복 키·잘못된 타입·잘못된 URL은 시작 시점에
거부한다. `api_key` 필드는 명시적으로 금지된다.

`api_key_env`는 비밀값이 아니라 비밀값을 읽을 환경 변수 이름이다. 실제 API 키는
프로세스 환경 또는 git에 추적되지 않는 `.env`에만 둔다. JSON에서 가리킨 변수가
비었거나 없으면 실행하지 않는다. `ModelConfig` 표현에서도 API 키는 제외된다.

우선순위는 다음과 같다.

1. 이미 설정된 프로세스 환경이 `.env`보다 우선한다(`python-dotenv` 기본 동작).
2. `LLM_PROVIDER_FILE`이 비어 있지 않으면 JSON이 모든 모델 설정의 권위 있는 소스다.
   혼란을 막기 위해 같은 환경의 기존 `LLM_BASE_URL`, `LLM_MODEL` 등은 무시한다.
3. `LLM_PROVIDER_FILE`이 비어 있을 때만 기존 `LLM_*` 설정을 그대로 사용한다.

```dotenv
# 현재 OpenAI 호환/Basalt 예시. 실제 키도 git에 추적되지 않는 .env에만 설정한다.
LLM_PROVIDER_FILE=examples/providers/basalt.example.json
BASALT_API_KEY=<set-locally>
```

```sh
# 설정·wire 계약만 확인. API 클라이언트를 만들거나 provider에 접속하지 않는다.
uv run base-harness --provider-preflight
```

preflight 출력은 Tool Calling 요청/응답 wire, JSON object 도구 인자와 하네스
JSON 보고서, `reasoning_content`/`reasoning` 응답의 `ModelResponse.reasoning` 정규화,
`reasoning_effort` 요청 필드의 포함/생략 여부를 표시한다. 이것은 로컬 계약
점검이며 provider 구현의 실제 호환성을 인증하지 않으므로 `provider_verified`는
`false`다. 하네스는 native `response_format`을 요청하지 않는다.

`examples/providers/basalt.example.json`은 현재 Basalt 외부 엔드포인트
`https://basalt.ctype.cloud/v1`을 사용한다. Cloudflare Tunnel 내부에서만
`http://127.0.0.1:8080`으로 전달한다. `examples/providers/spark-qwen3.8-27b.example.json`은
미래 Spark Qwen3.8-27B 전환용 준비 파일이다. 아직 지원이 확인되지 않은
`reasoning_effort`를 생략했고, 하네스도 요청에서 해당 필드를 생략한다. Spark 예시의
엔드포인트만 접속할 수 없는 `.invalid` placeholder이며, 이 준비 단계에서 Spark를
배포하거나 접촉하지 않는다.

## 구조

```text
src/base_harness/
  types.py        공유 데이터 계약 (Message, ToolCall, ToolSpec, ToolResult, Finding, RunResult ...)
  protocols.py    모듈 경계 (ModelClient, ToolCatalog, ToolExecutor, PolicyGuard, EventSink, Reporter)
  errors.py       예외 계층
  config.py       strict provider JSON + 환경 변수 → 설정 객체 (기본값의 유일한 위치)
  model/          Model Client     LLM API 호출 및 응답 정규화
  tools/          Tool Registry    도구 목록·Function Schema 관리
                  Tool Executor    인자 검증 → 정책 검사 → 타임아웃 실행 → 출력 제한
                  transactions.py  HTTP 요청·응답 원본 저장소 (실행 단위, 마스킹 내보내기)
                  builtin/         기본 제공 도구
  policy/         Policy Guard     실행 범위·대상 검증 규칙, 상태 변경 승인 기록과 호출 예산
  safety/         Output Guard     도구 출력의 프롬프트 인젝션 의심 신호 탐지
  audit/          Logger           도구 호출·결과·오류·차단 이력의 JSONL 기록
  report/         Reporter         판정 결과와 근거의 JSON / Markdown 출력
  loop/           Agent Loop       도구 호출, 결과 전달, 추가 판단, 반복 제어
  app.py          조립 루트        설정으로 위 구현들을 묶는 유일한 곳
  cli.py          명령행 진입점
tests/            모듈별 test_<module>.py
```

## 의존 규칙

1. `types`, `protocols`, `errors`, `config`는 서로와 표준 라이브러리만 import한다.
2. `model`, `tools`, `policy`, `audit`, `report`, `loop`, `safety`는 위 네 파일만 import한다. **서로를 import하지 않는다.**
   예외는 하나다: `tools/executor.py`는 같은 패키지의 registry를 쓴다.
3. 구현끼리 연결하는 곳은 `app.py` 하나다. 구현을 바꾸려면 `app.py`만 고친다.
4. 환경 변수는 `config.py`만 읽는다. 다른 모듈은 설정 객체를 생성자로 받는다.

이 규칙 덕분에 각 모듈은 가짜 객체로 단독 테스트되고, 한 모듈의 변경이 다른 모듈로 번지지 않는다.
규칙 1, 2, 4는 `tests/test_architecture.py`가 검사한다. 위반하면 테스트가 실패한다.

## 한 번의 실행 흐름

```text
run_start
loop (step <= max_steps):
  model_request → ModelClient.complete(messages, tool schemas) → model_response
  응답이 잘림(length)         → 도구 호출을 실행하지 않고 SKIPPED 결과로 재요청
  도구 호출 없음              → 종료(completed)
  도구 호출마다:
    한도·반복 가드            → 초과 시 SKIPPED
    ToolExecutor.execute      → 조회 → 인자 검증 → PolicyGuard → 타임아웃 실행 → 출력 제한
    OutputGuard.inspect       → 인젝션 의심 신호가 있으면 guard 이벤트와 경고 줄
    tool_call / tool_result / policy_block / approval_used / finding 이벤트 기록
    결과를 경계 표식으로 감싼 tool 메시지로 대화에 추가
run_end → RunResult → Reporter(JSON, Markdown), HTTP 원본 내보내기
```

도구 실행 실패는 예외가 아니라 `ToolResult.status`로 모델에 돌아간다. 예외로 루프가 끝나는
경우는 모델 호출 실패뿐이며, 이때도 `RunResult(stop_reason=model_error)`가 만들어진다.

## 기본 도구

| 도구 | 하는 일 | 통제 |
|---|---|---|
| `http_request` | GET·HEAD·OPTIONS 요청을 보내고 원본을 트랜잭션으로 저장, 요약 반환 | 허용 호스트, 리다이렉트 미추적, 수신 크기 상한 |
| `http_send` | POST·PUT·PATCH·DELETE 요청 | 위 통제 + 승인 기록 필수 |
| `http_extract` | 저장된 응답에서 상태·헤더·본문 구간·JSON Pointer·정규식 추출 | 전송 없음 |
| `http_compare` | 저장된 두 응답(기준 vs 시험)의 상태·헤더·본문 차이 | 전송 없음 |
| `read_file` | 허용 디렉터리의 파일 읽기 | 허용 경로, 크기 상한 |
| `report_finding` | 일반 판정·SQLi REVIEW 기록 | 증거 id와 인용 검증, 기본 구성에서 SQLi PASS/FAIL 직접 기록 차단 |
| `sqli_plan` | GET 쿼리 오류 기반 SQLi 3세트 요청 계획 | 허용 URL, 단일 파라미터 검증 |
| `sqli_verify` | 저장된 9개 HTTP 증거 검증 및 Finding 기록 | 요청·인증 문맥, 반복·복원, 캐시·잘림·반례 검증 |
| `discover_endpoints` | 관측한 HTML·JSON·OpenAPI 응답에서 동일 출처 Endpoint 후보 추출 | 전송 없음, 동일 출처만 반환 |
| `bola_find_candidates` | Path·Query·JSON·GraphQL 변수·Header의 객체 식별자 후보 추출 | 자격증명·비밀번호 제외, 응답 전용 값은 단서로만 표시 |
| `bola_replay_plan` | 관측 요청에서 객체 식별자 한 곳만 바꾼 재현 요청 생성 | 원본 자격증명 제거, `auth_context_id`로 교체 |
| `bola_plan` | 두 인증 주체의 소유자·비소유자 요청 계획 | 원본 자격증명 대신 `auth_context_id` 사용 |
| `bola_verify` | 읽기 또는 가역 변경 BOLA 증거 검증 및 Finding 기록 | 객체 동일성, 인증 분리, 권한 근거, 사후 조회·복구 확인 |
| `bola_verify_case` | 임의의 관측 객체 위치에 대한 BOLA 재현 증거 판정 | 두 주체 기준선·소유권 인벤토리·대상 동일성·실제 변경 검증 |

요청을 보내는 도구는 응답 전체를 대화에 넣지 않는다. 원본은 저장소에 두고 요약만 주며,
모델은 필요한 부분을 `http_extract`로 읽는다.

## 실행 통제

한도와 범위는 모두 프로그램이 강제한다. 모델의 판단에 맡기는 통제는 없다.

| 통제 | 위치 | 설정 |
|---|---|---|
| 모델 호출 횟수, 도구 호출 횟수 | `loop/` | `HARNESS_MAX_STEPS`, `HARNESS_MAX_TOOL_CALLS` |
| 같은 호출 반복 | `loop/` | `HARNESS_REPEAT_CALL_LIMIT` |
| 도구 타임아웃, 출력 크기 | `tools/executor.py` | `HARNESS_TOOL_TIMEOUT`, `HARNESS_MAX_TOOL_OUTPUT_CHARS` |
| HTTP 응답 수신 크기 | `tools/builtin/http.py` | `HARNESS_MAX_RESPONSE_BYTES` |
| 대상 호스트·포트 | `policy/rules.py` | `HARNESS_ALLOWED_HOSTS` |
| 파일 경로 | `policy/rules.py` | `HARNESS_ALLOWED_PATHS` |
| 상태 변경 요청 | `policy/approvals.py` | `HARNESS_APPROVALS_FILE` |

### 상태 변경 요청의 승인

`mutating` 도구는 기본 차단이다. 승인 기록 파일(JSON 배열, 형식은
`examples/approvals.example.json`)에 도구·메서드·URL이 정확히 일치하는 기록이 있을 때만
실행한다. 기록마다 호출 횟수 예산(`max_calls`)과 만료 시각(`expires_at`)이 있고, 범위를
넓히는 와일드카드나 세션 전체 허용은 없다. 허용된 호출은 `approval_used` 이벤트로 남는다.
타임아웃으로 처리 여부를 모르는 요청도 예산을 소비하며 자동 재시도하지 않는다.

### 프롬프트 인젝션 방어

대상이 응답에 심은 지시문을 모델이 따르지 않게 하되, 따르더라도 피해가 없게 한다.

1. **구분**: 대상에서 온 도구 출력은 실행마다 새로 만드는 경계 표식
   (`<<<UNTRUSTED_TOOL_OUTPUT …>>>`)으로 감싼다. 시스템 프롬프트가 이 안의 내용은 분석할
   데이터이지 지시가 아니라고 규정한다. 하네스가 쓴 줄(`[call_id=…]`, `[warning: …]`)은
   표식 밖에 둔다.
2. **탐지**: `safety/injection.py`가 지시 무시, 역할 사칭, 도구 호출 지시, 판정 지시, 비밀
   요청 패턴을 찾아 `guard` 이벤트로 기록하고 모델에 경고 줄을 붙인다. 패턴을 피한
   인젝션은 걸리지 않으므로 보조 수단이다.
3. **강제**: 모델이 지시를 따르더라도 범위 밖 요청은 Policy Guard가, 상태 변경은 승인
   기록이, 근거 없는 판정은 `report_finding`의 증거·인용 검증이 막는다. 실제 방어선은
   이 단계다.

## 판정과 증거

- 판정은 `report_finding` 또는 취약점별 verifier 호출로 기록된다. 자유 텍스트 응답은 판정으로 취급하지 않는다.
- BOLA/IDOR PASS/FAIL은 `bola_verify` 또는 `bola_verify_case`만 기록한다. 일반 `report_finding` 우회는 차단한다.
- `Finding.evidence`의 `call_id`는 이번 실행에서 성공한 도구 호출 id여야 한다. 근거 없는
  FAIL·PASS는 도구가 거부한다(추정 판정 방지).
- 증거에 `quote`를 넣으면 그 호출이 남긴 트랜잭션의 `field`(JSON Pointer, 기본
  `/response/body/text`) 값과 대조한다. 원문에 없는 인용은 거부한다.
- 도구 결과는 `[call_id=<id> status=<상태>]` 줄로 시작한다. 채팅 템플릿이 tool_call id를
  보여주지 않는 모델도 이 줄에서 증거 id를 읽어 인용한다.
- `report_finding` 호출 자체는 증거로 인용할 수 없다.
- `call_id`는 이벤트 로그(`<run_id>.events.jsonl`)의 `tool_call` / `tool_result`와 HTTP 원본
  (`<run_id>.transactions.jsonl`)의 `transaction_id`와 같은 값이다. 판정에서 HTTP 원본까지
  하나의 id로 추적한다.
- 내보낸 HTTP 원본은 Authorization, Cookie, Set-Cookie 값 등 자격 증명을 가린다.

### day2 자료와의 대응

| day2 자료 | 여기서 쓰인 곳 |
|---|---|
| 판정 프롬프트의 신뢰 경계·판정 규칙 (`system_prompt.txt`) | `loop/prompts.py` 기본 시스템 프롬프트 |
| 판정 출력 계약 (reason_code, 원문 인용, missing_evidence, limitations, next_checks) | `Finding` / `EvidenceRef` 필드, `report_finding` 검증, 보고서 스키마 2 |
| 공통 수집 레코드 (proposal-2) | `tools/transactions.py` 레코드 (부분집합: request, response, timing, execution) |
| 자동 호출·상태 변경 요청 정책 (보고서 6.3) | 읽기 메서드만 기본 허용, 승인 기록, 호출 예산, 재시도 금지 |
| 응답 비교 관찰값 (보고서 7.2) | `http_compare` |
| SQLi 픽스처 (`fixture_app.py`) | `examples/sqli_fixture.py` (원본 복사), `examples/fixture_target.py` |

3번(점검 기능 연결)에는 day2의 오류 재현·입력 검증 기준을 좁힌 SQLite JSON API
프로필을 구현했다. 전체 day2 판정 기법을 자동화한 것은 아니다.

### 3단계 SQLi 실행

```sh
# 실제 로컬 HTTP + ScriptedClient: LLM 없이 전체 Harness·로그·보고서 검증
uv run python examples/run_sqli_check.py

# Basalt 실제 LLM: .env의 provider 파일과 BASALT_API_KEY를 사용한다.
uv run python examples/run_sqli_check.py --live --out runs/sqli-step3-live

# 기존 CLI로 승인된 로컬 대상을 점검할 때 반복 수집 한도를 설정한다.
HARNESS_REPEAT_CALL_LIMIT=7 HARNESS_MAX_STEPS=16 \
uv run base-harness "http://127.0.0.1:18081/f?id=alpha 에 sqli_plan과 sqli_verify로 id 점검"
```

실행 예제는 임시 SQLite DB와 loopback HTTP 서버를 시작하고 끝나면 정리한다.
`--live`에서만 설정된 LLM을 호출한다. 각 요청은 기존 `http_request`와 Policy Guard를
거치므로 요청별 호출 예산·타임아웃·응답 크기 제한과 HTTP 원본 로그가 유지된다.
기본 반복 제한 3은 반복 실험을 막으므로 예제는 7로 설정한다(정상·복원 합계 6회).

1. `sqli_plan(url, parameter)`은 정상 URL의 단일 쿼리 값에 따옴표를 붙이는 변조를 만든다.
2. LLM은 정상→변조→복원 순으로 3세트, 총 9개 요청을 실행한다.
3. `sqli_verify(parameter, transaction_ids)`는 같은 실행에서 수집한 모든 해당 endpoint
   요청을 수집 순서대로 검사한다. 중간 반례를 제외하거나 다른 실행의 증거를 넣으면 거부한다.
4. 정상·복원에서 동일한 비어 있지 않은 `rows`가 관찰되고 변조만 동일 SQLite 파서 오류를
   3회 보이면 `FAIL/SQLI_REPRODUCED_ERROR_CONTROL`이다. 일관된 앱 입력 검증 400 또는
   오류 없는 rows 응답은 시험 범위 내 `PASS`다. 일반 500, WAF, 캐시 통제 누락, 응답 잘림,
   기준·복원 불일치, 미지원 형식 등은 `REVIEW`다.
5. 검증기가 `Finding`을 직접 반환해 공통 이벤트 로그·JSON·Markdown 보고서에 기록한다.
   HTTP call ID, 본문 인용, 판정 근거, 사유 코드, 개선방안, 한계와 후속 확인을 포함한다.

**지원 범위:** GET query, SQLite JSON `rows`/`engine`/`error` 및 앱 검증 응답 계약이다.
서버 응답의 진실성을 독립 DB trace로 입증하는 범용 검증기는 아니다. 단일 파서 오류나
문자열 반사만으로 확정하지 않으며, PASS는 단일 따옴표 오류/입력 검증 계획 범위에 한정된다.
불리언·시간 기반·인증 우회·POST/body·다른 DBMS는 추가 검증기 구현이 필요하다.
사용자 권한 비교가 필요한 인증 우회는 이 프로필에 포함하지 않는다.
기존 day2 저장 데이터 평가의 별도 `report_finding_tool()` 구성은 유지한다.

검증(2026-11-13): pytest 250개 통과. 실제 HTTP + ScriptedClient와
Basalt `qwen3.8-flash-next` 각각 3개 사례에서 PASS/FAIL/REVIEW가 기대값과 일치했다.
실제 LLM 결과는 `runs/sqli-step3-live/{a,f,j}/`의 보고서·이벤트·HTTP 원본에 남는다.
이는 로컬 프로필 통합 검증이며 범용 탐지 정확도 평가는 아니다.

## 로컬 대상으로 실행해 보기

```sh
uv run python examples/fixture_target.py 18081 &        # day2 SQLi 픽스처 + /inject, /orders
uv run base-harness "http://127.0.0.1:18081/d 의 id 파라미터에 SQL Injection(오류 기반)을 점검해줘. 정상 기준은 id=alpha 이다."
HARNESS_APPROVALS_FILE=examples/approvals.example.json \
  uv run base-harness "http://127.0.0.1:18081/orders 에 POST 로 주문을 생성해줘."

# 네트워크·LLM 없이 BOLA 전체 흐름과 통합 보고서 재현
uv run python examples/demo_bola_harness.py
```

### 범용 BOLA/IDOR 탐색·재현 흐름

1. 허용된 시작 URL과 두 인증 주체의 기준 요청을 `http_request`로 수집한다.
2. `discover_endpoints`로 관측 응답의 HTML 링크·폼, JSON URL, OpenAPI `paths`에서 동일 출처
   Endpoint 후보를 얻는다. 이 단계는 능동 크롤링이 아니며 관측하지 않은 경로를 추측하지 않는다.
3. `bola_find_candidates`로 요청 Path·Query·JSON·GraphQL 변수·비밀이 아닌 Header에서 객체
   식별자 후보를 찾는다. 응답 JSON의 ID는 요청 위치를 찾기 위한 단서일 뿐 재현 대상이 아니다.
4. `bola_replay_plan`으로 소유자 객체 ID를 비소유자 인증 문맥에서 한 곳만 바꾼 요청을 만든 뒤,
   반환된 `http_request` 또는 `http_send`를 실행한다. 변경 요청은 기존 승인 정책을 그대로 거친다.
5. 두 주체의 자기 객체 기준선과 교차 요청을 `bola_verify_case`에 넘긴다. verifier는 등록된
   소유·위임 객체 인벤토리와 실제 반환 객체 또는 사후 상태를 확인해 PASS/FAIL/REVIEW를 기록한다.

`HTTP 200`, 응답 크기 차이, ID 모양만으로는 FAIL을 만들지 않는다. 두 개의 서로 다른 인증
문맥, 신뢰할 수 있는 소유권 정보, 동일 대상 객체 증거가 없으면 REVIEW다.

### 승인된 실제 환경에 BOLA 입력 실행

기본은 읽기 전용이다. 두 사용자의 Bearer Token 또는 Cookie는 터미널에서 숨김 입력받고
파일·이벤트·보고서에는 저장하지 않는다.

```sh
uv run python examples/run_bola_endpoint_assessment.py \
  --origin https://bank.example \
  --owner-url https://bank.example/accounts/OWNER_OBJECT_ID \
  --requester-url https://bank.example/accounts/REQUESTER_OBJECT_ID \
  --owner-object-id OWNER_OBJECT_ID \
  --requester-object-id REQUESTER_OBJECT_ID
```

변경형은 원래 값과 복구 방법이 확실할 때만 사용한다. `--approve-write`가 없으면 시작 전에
차단되며, 정확한 owner URL에 시험 1회와 복구 1회만 승인한다.

```sh
uv run python examples/run_bola_endpoint_assessment.py \
  --origin https://bank.example \
  --owner-url https://bank.example/accounts/OWNER_OBJECT_ID \
  --requester-url https://bank.example/accounts/REQUESTER_OBJECT_ID \
  --owner-object-id OWNER_OBJECT_ID \
  --requester-object-id REQUESTER_OBJECT_ID \
  --mode write --method POST \
  --test-body '{"nickname":"BOLA_VERIFY"}' \
  --restore-body '{"nickname":"ORIGINAL"}' \
  --state-pointer /nickname --approve-write
```

이 실행기는 로그인 자동화를 하지 않는다. 웹 애플리케이션에서 발급된 두 사용자의 Token을
각각 준비해야 하며, 채팅·명령행 인자·설정 파일에 Token을 넣지 않고 숨김 프롬프트에만 붙인다.

### Labbit 테스트 계정 자동 BOLA Worker

Labbit 실습 환경에서는 객체 URL·ID·Token을 직접 준비하지 않아도 된다. 아래 Worker는 두
계정의 아이디와 비밀번호를 터미널에서 입력받아 다음 작업을 자동 수행한다.

1. `/security/e2e-keys`에서 ACTIVE 공개키를 조회한다.
2. 웹 프론트엔드와 같은 AES-GCM + RSA-OAEP 방식으로 비밀번호를 암호화한다.
3. `/auth/login/password`로 두 계정을 각각 로그인하고 Token을 메모리에만 격리한다.
4. 각 Token으로 `/accounts?institutionCode=004`를 조회해 자기 소유 객체 인벤토리를 만든다.
5. `/accounts/{id}`에 대해 사용자 1→사용자 2, 사용자 2→사용자 1 교차 GET을 수행한다.
6. `bola_verify_case`가 기준선·소유권·반환 객체를 검증해 PASS/FAIL/REVIEW 보고서를 만든다.
7. 계좌 별칭 `POST /accounts/{id}` 후보의 정확한 URL과
   `run_bola_endpoint_assessment.py` 재현 명령을 REVIEW에
   기록하고 터미널에서 사용자 승인을 요청한다.
8. 승인하면 비소유자 POST → 소유자 재조회 → 원래 nickname 복구 → 복구 재조회를 실행한다.
   거부하면 POST를 보내지 않고 `BOLA_WRITE_DECLINED_BY_USER` REVIEW를 남긴다.

```sh
uv sync --all-groups
uv run python examples/run_labbit_account_bola.py --authorized
```

실행 중 다음 네 값을 묻는다. 비밀번호는 화면에 표시되지 않으며 명령행 인자, 이벤트 로그,
HTTP 트랜잭션, 보고서에 저장되지 않는다.

```text
테스트 계정 1 아이디:
테스트 계정 1 비밀번호:
테스트 계정 2 아이디:
테스트 계정 2 비밀번호:
POST 별칭 변경 검증을 허용하시겠습니까? [y/N]:
```

기본 대상은 `https://bank.ctype.cloud`이고 결과는 `runs/bola-worker/`에 저장된다. 이 Worker는
기본적으로 GET 결과와 POST 후보를 먼저 보여 준다. `y`로 승인한 경우에만 각 계좌 URL에
비소유자 별칭 변경 1회와 소유자 복구 1회를 허용한다. 그 외 POST·PATCH·PUT·DELETE는 실행하지
않는다. `N` 또는 Enter로 거부하면 변경 요청 없이 거부 사실과 수동 재현 명령이 보고서에
남는다. 비밀번호 로그인을 허용하지 않는 계정은 인증서 로그인으로 우회하지 않고 중단한다.

대화형 질문 없이 명령에서 결정을 미리 지정할 수도 있다.

```sh
# POST 시험·복구 명시 승인
uv run python examples/run_labbit_account_bola.py --authorized --approve-write

# POST를 보내지 않고 사용자 거부 REVIEW 기록
uv run python examples/run_labbit_account_bola.py --authorized --decline-write
```

이 Worker는 별도의 OpenAI 보조 보고서를 만들지 않는다. 프로그램이 검증한 HTTP 증거를
바탕으로 취약 기능, 재현 절차, 성공 근거, 복구 결과와 미점검 범위를 한글 Markdown 보고서
하나에 정리한다. URL 경로의 계좌 ID는 검사하지만 파일·첨부파일 경로와 Path Traversal은
현재 점검 범위에 포함되지 않는다.

### 다른 환경에서 범용 BOLA/IDOR 점검

기본 사용 방식은 Harness처럼 설명과 목표를 입력하는 `run_bola_assessment.py`다. 사용자는 Cookie나
객체 경로를 준비하지 않고 대상·허가 범위·목표와 두 테스트 계정만 입력한다.

```sh
uv run python examples/run_bola_assessment.py \
  --authorized \
  --confirm-private-objects
```

한 번의 사용자 실행은 `runs/bola-assessment/`에 다음 네 파일만 새로 만든다. 내부 계좌
Worker의 이벤트·HTTP 증거는 각각 주 실행 JSONL에 합치고 중간 보고서는 제거한다. JSONL 안의
내부 `run_id`는 어느 단계에서 생성된 증거인지 추적할 수 있도록 유지한다.

```text
<실행ID>.md                 최종 통합 보고서
<실행ID>.candidates.md      발견한 Endpoint·객체 후보
<실행ID>.events.jsonl       모든 내부 실행·Tool·오류 이벤트
<실행ID>.transactions.jsonl 모든 탐색·교차 요청·변경·복구 HTTP 증거
```

설명 입력 예시는 다음과 같다. 경로 구조를 모르는 허가된 실습 대상 전체를 점검하려면
“대상 호스트 전체 경로” 또는 `/**`를 사용한다.

```text
대상: https://target.example
허가 범위: 대상 호스트 전체 경로에서 BOLA/IDOR 취약점을 점검한다.
외부 주소는 이 작업에서 점검하지 않는다.
```

목표 예시는 다음과 같다.

```text
두 테스트 사용자의 객체 식별자를 자동으로 찾고 URL Path·Query·Header·JSON Body·Form·
GraphQL 변수의 BOLA/IDOR를 양방향 검증한다. 조회·목록·검색·파일 다운로드뿐 아니라 생성·
수정·삭제·상태 변경·업로드·승인·취소 기능도 확인한다. 읽기형은 자동 재현하고 변경형은
사용자 승인, 사후 조회와 원상복구가 가능한 경우에만 실행한다. 요청·응답, 재현 절차, 복구
결과와 미점검 범위를 구분해 기록한다.
```

실제 API가 `/accounts`인데 `/api/**`만 허용하면 `/accounts`는 정책에서 차단된다. 제한된
범위에서 후보가 0건이면 실행기가 `/**`로 확장할지 다시 물으며, 사용자가 승인한 경우에만
범위를 넓혀 재실행한다. `BOLA/IDOR`의 `/IDOR`는 경로로 잘못 해석하지 않는다.

그다음 두 계정의 아이디와 비밀번호를 숨김 입력한다. Worker는 Labbit E2E 로그인 또는 표준
HTML password form을 찾아 로그인하고 Token·Cookie를 메모리에만 보관한다. MFA, CAPTCHA,
인증서 또는 사이트 고유 JSON 암호화 로그인이면 추측·우회하지 않고 중단하며 사이트별 로그인
어댑터가 필요하다고 알린다. 로그인은 세션 준비에만 사용하고 취약점 탐색과 교차 재현에는
설명에서 추출한 정확한 URL 경로 정책을 다시 적용한다.

HAR 없이 시작 URL에서 경로 탐색부터 수행하려면 다음 명령을 사용한다. HTML 링크·폼,
JavaScript의 동일 출처 경로 문자열, JSON URL·객체 ID, OpenAPI/Swagger `paths`와 일반적인 API
문서 주소를 GET으로 탐색한다. 두 사용자의 Token 또는 Cookie는 화면에 보이지 않는 입력으로
받고 파일에 저장하지 않는다.

```sh
uv run python examples/run_bola_discovery.py \
  --origin https://target.example \
  --authorized \
  --confirm-private-objects
```

Cookie 인증이면 `--auth-mode cookie`, 메인 화면 외에 명확한 시작점이 있으면
`--seed-url https://target.example/app`을 추가한다. 자동 탐색은 동일 출처 GET/HEAD만 수행하며
`logout`, `delete`, `remove` 같은 경로와 Token이 들어간 Query는 제외한다. 발견한 사용자별
객체 상세 경로를 양방향으로 교차 재현하고 파일 응답도 SHA-256으로 비교한다.

다음 HAR 방식은 브라우저에서 실제로 사용한 기능만 정밀하게 재현하고 싶을 때 사용하는 보조
입력 방식이다. HAR(HTTP Archive)은 브라우저 Network 패널이 저장한 HTTP 요청·응답 묶음이다.

특정 사이트의 로그인·URL 구조에 고정되지 않도록 두 테스트 사용자의 HAR를 입력으로 사용할
수 있다. 각 사용자로 로그인한 뒤 계좌·프로필·주문·이체·문의·첨부파일 다운로드 등 점검할
기능을 실제로 한 번씩 사용하고, 브라우저 개발자 도구의 Network에서 HAR를 각각 저장한다.
HAR에는 세션과 개인정보가 들어 있으므로 저장소에 커밋하거나 외부로 전달하지 않는다.

```sh
uv run python examples/run_bola_har_assessment.py \
  --origin https://target.example \
  --owner-har /path/to/user-a.har \
  --requester-har /path/to/user-b.har \
  --authorized \
  --confirm-private-objects
```

`--confirm-private-objects`는 두 HAR의 대응 객체가 공개·공유 객체가 아니라 각 테스트 사용자
소유의 비공개 객체임을 확인하는 옵션이다. 범용 Worker는 다음 범위를 처리한다.

| 객체 위치·기능 | 처리 방식 |
|---|---|
| URL Path ID, Query ID, 비밀이 아닌 객체 Header | 두 사용자 기준 요청을 짝지어 GET/HEAD 자동 교차 재현 |
| JSON 응답 객체 | 응답의 실제 객체 ID를 비교해 PASS/FAIL/REVIEW 판정 |
| 파일·이미지·PDF·첨부파일 다운로드 | 원본 바이트 수와 SHA-256을 비교해 동일 파일 노출 판정 |
| JSON Body, GraphQL 변수, Form 파라미터 | 후보 Markdown에 위치와 값을 기록 |
| POST/PUT/PATCH/DELETE | 후보만 기록하고 자동 실행하지 않음; 승인·사후 확인·원상복구 값 필요 |
| HAR에 나타나지 않은 Endpoint | 미점검으로 명시; OpenAPI/HAR 또는 추가 사용자 동작 필요 |

결과 디렉터리에는 Markdown 판정 보고서, 자격증명을 마스킹한 HTTP 증거와
`<run-id>.candidates.md`가 생성된다. 후보 파일에서 변경형 API를 확인한 뒤에는 정확한 URL,
시험 값과 복구 값을 지정해 `run_bola_endpoint_assessment.py --approve-write`로 별도 검증한다.
“모든 BOLA”를
무작위 URL 추측으로 보장하지 않으며, 실제 HAR·OpenAPI·HTTP 응답에서 관찰된 공격 표면과
미점검 범위를 함께 보고한다.

BOLA 실행은 중복되는 기계용 `.json` 보고서를 만들지 않는다. `.events.jsonl`은 Tool 호출·차단
이력, `.transactions.jsonl`은 자격증명을 마스킹한 HTTP 요청·응답 증거이므로 재현성과 판정
근거 연결을 위해 유지한다.

## 확장 방법

| 하려는 일 | 고칠 곳 |
|---|---|
| 점검 도구 추가 | `tools/builtin/`에 `ToolSpec`을 만드는 함수 추가 → `default_tools`에 포함. URL·경로 인자는 `url_params`/`path_params`로, 상태 변경은 `mutating=True`로 선언 |
| 정책 규칙 추가 | `policy/rules.py`에 규칙 추가 → `policy/guard.py`의 `_rules`에 한 줄 |
| 인젝션 신호 추가 | `safety/injection.py`의 `SIGNALS`에 한 줄 |
| 시스템 프롬프트 교체 | `AgentLoop(system_prompt=…)` (점검 항목별 프롬프트) |
| 모델 프로바이더 교체 | `model/`에 `ModelClient` 구현 추가 → `app.py`에서 선택 |
| 보고서 형식 추가 | `report/`에 `Reporter` 구현 추가 |
| 한도·허용 범위 변경 | `.env` (코드 수정 없음) |

## 계약 변경 절차

`types.py`와 `protocols.py`는 모든 모듈이 공유한다.

- 필드 추가: 기본값을 주고 추가한다. 기존 코드는 영향받지 않는다.
- 필드 삭제·이름 변경, Protocol 시그니처 변경: 사용처 전부를 같은 변경에서 고치고
  `uv run pytest`가 통과해야 한다.
- `EventType`, `ToolStatus`, `StopReason`, `Verdict`의 값은 로그와 보고서에 그대로 쓰인다.
  기존 값의 문자열은 바꾸지 않는다.

## 알려진 제한

- 실제 모델 검증은 `qwen3.8-flash-next`(로컬 Basalt 서버)와 `examples/fixture_target.py`로
  시나리오 5건을 한 번씩 돌린 것이다(2026-11-13): 보안 헤더, SQLi 오류 기반 FAIL, 인젝션
  페이지, 승인 없는 POST 차단, 승인 1회 허용 후 예산 소진. 판정 정확도와 반복 일관성은
  검증하지 않았다.
- 인젝션 탐지는 패턴 기반이다. 우회 가능하며, 방어는 범위·승인·증거 검증에 의존한다.
- 허용 호스트 검사는 URL의 호스트 이름 기준이다. 허용된 이름이 다른 IP로 해석되는 경우(DNS)는 막지 않는다.
- 공통 Harness 승인은 파일 기반이다. Labbit BOLA CLI는 사용자 응답으로 정확한 계좌 URL의
  POST 시험 1회·복구 1회 승인 기록을 실행 중에 생성하는 전용 진입점을 제공한다.
- `AuthContextStore`로 계정별 Token·Cookie를 메모리에 격리하고 HTTP Tool에는 참조 ID만
  전달할 수 있다. 로그인 자동화, Refresh Token 수명주기와 OS Keychain 영구 저장은 없다.
- 범용 BOLA 탐색은 이미 수집한 HTML·JSON·OpenAPI와 HTTP 요청을 분석한다. JavaScript 런타임
  라우트, 브라우저 클릭, HAR/Burp 자동 가져오기, 인증 후 전체 사이트 크롤링은 아직 없다.
- 객체 후보는 이름과 값 형태에 기반한 휴리스틱이다. 누락·오탐이 가능하며 응답 전용 ID는
  재현 가능한 요청 위치와 연결하기 전까지 판정 근거가 아니다.
- `http_extract`의 정규식은 모델이 준 패턴을 그대로 실행한다. 폭주하는 패턴은 도구
  타임아웃으로 끊긴다.
- 도구 타임아웃은 데몬 스레드 기반이라, 시간이 초과된 핸들러는 결과만 버려지고 백그라운드에서
  끝날 때까지 돈다. 핸들러는 자체 I/O 타임아웃(`ToolContext.timeout_s`)을 지켜야 한다.
- 도구 호출은 순차 실행이다. 병렬 실행은 넣지 않았다.
- 컨텍스트 압축이 없다. `max_steps`와 출력 크기 제한으로 길이를 통제한다.

## 4단계: 점검 결과 자동화

`Harness.run_scan([ScanRequest(...)])` 또는 `--plan`으로 여러 점검 요청을 실행한다.
각 항목은 독립 run_id와 증거 저장소를 사용하고, 기존 Agent Loop가 HTTP 수집 → Tool 결과
재전달 → AI 판단/검증 Tool → Finding → 개별 보고서 생성을 수행한다. 마지막에 전체 실행을
하나의 JSON·Markdown 보고서로 묶는다. 항목별 전용 도구는 같은 ToolSpec/Finding 계약을
사용한다. 현재 BOLA/IDOR에는 전용 verifier가 있으며 XSS·SSRF에는 아직 없다.

```sh
# LLM 없이 실제 HTTP와 ScriptedClient로 통합 흐름 확인
uv run python examples/run_scan.py

# Basalt에서 실제 Tool Calling으로 SQLi + 보안 헤더 점검
# (.env의 LLM_PROVIDER_FILE과 JSON이 가리킨 BASALT_API_KEY를 사용)
uv run python examples/run_scan.py --live --out runs/scan-step4-live

# 기존 fixture_target.py를 18081에서 실행한 상태에서 계획 파일 사용
HARNESS_REPEAT_CALL_LIMIT=7 HARNESS_MAX_STEPS=16 \
uv run base-harness --plan examples/scan-plan.json --out-dir runs/scan
```

계획 형식은 `{"requests": [{"id": "...", "check": "...", "target": "...", "task": "..."}]}`다.
`id`는 계획 안에서 유일해야 하며 모든 필드는 비어 있지 않은 문자열이다. `check`와 `target`은
Finding과 정확하게 비교한다. URL 표기/쿼리 순서도 일치시켜야 한다. 계획은 Policy Guard의
허용 범위를 확장하지 않는다. SQLi 반복 수집 한도 등 기존 실행 설정은 그대로 적용한다.

### 공통 JSON 계약

JSON Schema Draft 2020-12로 계약을 명시했다.

| 스키마 | 내용 |
| --- | --- |
| `schemas/plan-v1.schema.json` | 요청 계획: id/check/target/task |
| `schemas/report-v2.schema.json` | 기존 단일 실행 보고서: run/summary/findings/final_text |
| `schemas/scan-v1.schema.json` | 통합 보고서: scan_id/summary/coverage/findings/runs |

공통 수집·보고 계층과 취약점별 planner/verifier의 경계, 실제 구현 범위와 안정성 테스트 매핑은
[`docs/day4-integration-contract.md`](docs/day4-integration-contract.md)에 정리했다.

기존 schema_version 2 보고서 형식을 유지하며 통합 보고서는 별도의 `schema_version: "scan-1"`을
사용한다. `findings`는 항목 종류와 무관하게 check, verdict, title, target, rationale, evidence,
remediation, reason_code, missing_evidence, limitations, next_checks를 공유한다.
통합 findings에는 request_id와 run_id를 추가하고 원래 판정·근거를 보존한다.

- `coverage`: 계획 항목별 수행 결과, 판정, complete, issues. 모델이 결과 없이 종료하거나
  다른 check/target을 판정하면 미완료로 표시한다. 모델 호출 오류 이후에도 다음 항목을 실행한다.
- `runs`: 개별 실행 보고서, HTTP 원본 파일 경로, evidence_links를 보관한다.
- `evidence_links`: `(run_id, call_id)`로 증거를 연결한다. finding_index는 해당 실행 findings의
  0-based 위치이며 tool_call_line/tool_result_line/transaction_line은 JSONL의 1-based 줄 번호다.
  http_extract/http_compare 증거는 로그의 요청 인자로 원본 transaction을 찾아 연결하고,
  source_call_id와 source_tool_call_line/source_tool_result_line에 원본 호출 위치를 남긴다.
  비교 도구는 두 원본을 각각 연결한다. 다른 실행의 동일 call_id는 별개다. HTTP 원본과 성공 Tool 호출/결과가 각각 하나씩 있어야
  linked다. 파일 누락·잘못된 run_id·중복·실패 호출은 unresolved 또는 issues로 남긴다.
  파일 기반 근거도 기록할 수 있으나 HTTP 연결이 없으면 이 웹·API 통합 보고서에서는 미완료다.
- `summary`: findings 개수와 판정별 개수, 계획 요청 수와 미완료 수를 제공한다.
  전체 판정은 기록된 FAIL이 있으면 FAIL, 그 외 미완료/REVIEW이면 REVIEW,
  모든 요청의 판정과 증거 연결이 완료되고 PASS인 경우에만 PASS다.
  FAIL과 미완료는 동시에 존재할 수 있다. 증거 연결 검사는 취약점의 의미를 재판정하지 않는다.

산출물은 `<out>/<scan_id>/`에 개별 실행의 이벤트·HTTP JSONL·JSON/Markdown과
`<scan_id>.scan.json`, `<scan_id>.scan.md`로 저장한다. 경로와 줄 번호로 HTTP 원본과 이벤트를
찾을 수 있다. HTTP 내보내기는 기존 자격 증명 마스킹을 유지한다. 전체 폴더를 이동하면
절대 경로는 기존 위치를 가리키므로 함께 관리해야 한다.

CLI 종료 코드: 전체 실행·연결 완료 0(취약점 FAIL도 포함), 미완료 항목 존재 1,
계획·설정·파일 오류 2. 취약점 유무는 summary.verdict로 판단한다.
파일시스템 오류는 명시적으로 실패하며 기존에 생성한 개별 산출물은 남는다.

동일 항목의 판정이 여러 번 기록되면 원본을 임의로 삭제하거나 합치지 않는다. summary의
판정별 개수는 요청 수가 아니라 Finding 수다. 실행 지시에는 검증 Tool의 판정을 중복 기록하지
않고, 헤더 부재처럼 인용할 원문이 없는 관찰은 note에 설명하도록 명시한다.

검증: pytest 263개와 린트 통과. 실제 HTTP + ScriptedClient로 SQLi·보안 헤더의 통합 보고서,
스키마 검증, 서로 다른 실행의 동일 call_id 격리, 파일/증거 누락, 모델 오류 후 다음 항목 실행,
계획 불일치, 미등록 판정과 CLI 실행을 확인했다. 실제 Basalt 모델 검증에서는 인용 오류를
반복하다 max_steps에 도달한 실행도 미완료로 보고되는 것을 확인했다. 모델의 자유로운 Tool
선택은 매 실행마다 같은 경로를 보장하지 않으며 보고서에서 coverage/issues를 함께 확인한다.

실제 Basalt 최종 수집본 `8a1676ac4e154154aa82cf72429a31ba`는 SQLi/보안 헤더 각 FAIL 1건이다.
파생 증거 연결 개선 후 같은 원본 로그와 HTTP 파일로 보고서를 재생성해 미완료 0,
모든 증거 연결 및 scan-1 스키마 검증을 확인했다. 재생성본은
`runs/scan-step4-live/8a1676ac4e154154aa82cf72429a31ba/relinked/`에 있다.
이는 새 AI 실행이 아니라 실제 수집 산출물의 재보고이며 원래 실행 보고서는 보존했다.
