# 프롬프트 변경 기록

작성 일시: 2026-12-02 15:45 KST (UTC+09:00)

모델에 전달되는 문장을 바꾼 내역을 적는다. 대상은 `prompts/` 의 지시문, `skills/` 의 스킬 문서,
`experiments/*.json` 의 `objective` 다. 새 항목은 위에 추가하고, 항목마다 무엇을 왜 바꿨는지와
근거가 된 실행 기록을 적는다. 코드 변경은 커밋 기록에 맡기고 여기에는 모델이 읽는 문장의 변화만 남긴다.

## 2026-12-02 본문 검색 안내와 예산 중단 요약

같은 실행 기록(`bank-file-download-ef2a2bd5`)에서 나온 코드 수정에 딸린 문장 변경이다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `http_extract` 도구 설명 (`src/base_harness/tools/builtin/common/http.py`) | `part=search` 설명 추가. 큰 본문은 `part=body` 로 순서대로 읽지 말고 검색하라는 안내 | 저장된 본문에서 패턴을 찾는 기능이 생겼다 |
| `http_request` 결과의 미리보기 잘림 안내 (같은 파일) | 잘린 본문은 `http_extract` 의 `part=search` 로 찾으라는 문구 | 워커가 잘린 본문을 처음부터 다시 읽었다 |
| `skills/file-download-prove/SKILL.md` | 큰 번들이나 긴 HTML 에서 경로를 찾을 때 `part=search` 를 쓰라는 문단 | 위와 같다 |
| 워커 마무리 요청 (`src/base_harness/loop/agent_loop.py`) | 요약 항목에 "(4) 남은 일과 이어서 할 구체적인 다음 단계" 추가, 요약의 독자가 플래너임을 명시 | 한도로 끊긴 워커의 요약에 남은 일이 없어 플래너가 같은 조사를 다시 시켰다 |

넣지 않은 곳: 워커 공통 레이어(`prompts/worker/layers/base_http.md`)와 플래너 프롬프트(`prompts/planner/iterative_system.md`)에는
검색 안내를 넣지 않았다. 프로필별 토큰 예산을 고정한 테스트(`tests/test_worker_prompt_layers.py`,
`tests/test_planner_context_compaction.py`)를 넘기 때문이다. 넣으려면 그 고정값을 함께 조정해야 한다.

## 2026-12-02 실험 목표 문장 정리

### 배경

2026-11-24 의 `bank-file-download-ef2a2bd5` 실행은 작업 15개 중 11개가 예산 한도로 끊겼고,
플래너가 "더 진행하려면 경로나 로그인 정보를 추측해야 한다"는 사유로 게시판 진입점을 찾지 못한 채 끝났다.
목표 문장을 점검한 결과 원인이 된 문장과 평문 비밀번호가 확인됐다.

### 바꾼 것

| 파일 | 변경 | 이유 |
|---|---|---|
| `bank-file-download.json`, `bank-idor-bola.json` | 목표에 평문으로 있던 테스트 계정 비밀번호를 `{{ENV:BANK_TEST1_PW}}`·`{{ENV:BANK_TEST2_PW}}`·`{{ENV:BANK_TEST3_PW}}` 로 교체 | 목표 문장은 설정 파일, 유효 설정, 실행 보고서에 그대로 복사된다. 자리표시자는 실행 시에만 값으로 바뀌고 기록에는 자리표시자로 남는다 |
| `bank-file-download.json` | 문장 끝에 띄어쓰기 없이 붙어 있던 계정 정보(`…explored.testID,PW : …`)를 `Login` 단락의 문장으로 옮김 | 모델이 계정 정보로 읽지 못할 수 있었다 |
| `bank-file-download*.json` 3개 | 목표를 `Goal / Done when / Finding entry points / If blocked / Login / Verification / Scope / Reporting` 단락으로 나눔 | 목표, 완료 조건, 절차가 한 문단에 섞여 있어 플래너가 완료 조건을 놓쳤다 |
| `bank-file-download*.json` 3개 | "Do not assume …" 금지 문장을 "관찰된 응답, 렌더링된 화면의 메뉴, 같은 출처 JavaScript 의 라우트·API 정의에 있는 URL 만 요청한다. 번들에서 찾은 경로 문자열은 관찰된 것으로 본다"로 바꿈 | 금지만 있고 허용 범위가 없어 플래너가 번들에서 본 경로조차 추측으로 보고 중단했다 |
| `bank-file-download*.json` 3개 | "큰 JavaScript 본문은 순서대로 읽지 말고 패턴으로 검색한다", "정적 응답에 메뉴가 없으면 렌더링된 화면을 확인한다" 추가 | 워커가 번들을 8,000자씩 읽느라 도구 호출 61회 중 55회를 썼다 |
| `bank-file-download*.json` 3개 | 미완료로 끝내는 조건을 명시(루트 HTML, 렌더링된 메뉴, 번들을 모두 확인한 뒤) | 무엇을 해 보고 포기할지가 없었다 |
| `bank-file-download-basalt.json` | "워커는 좁은 결과물 하나만 맡고 보고 후 중단", "1라운드는 루트 GET 만 계획" 삭제 | 플래너가 작업을 지나치게 잘게 나누는 원인이었다. 한도에 걸린 워커의 부분 결과를 이어받으라는 문장은 남겨 세 파일에 공통으로 넣었다 |
| `bank-file-download-basalt.json`, `-spark.json` | 로그인 절차와 테스트 계정 단락 추가 | spark 판에는 인증 지시가 없었고 basalt 판은 계정이 없어 로그인이 필요한 게시판에서 끝났다 |
| `bank-file-download.json` | 로그인 전에 정확한 POST URL 의 승인을 요청하라는 문장 추가 | 승인 절차 언급이 없어 승인 대기에서 막힐 수 있었다 |
| 로그인하는 실험 전부 | 로그인 실패 5회 제한, 실패한 호출을 그대로 반복하지 말 것, 비밀번호를 바꾸지 말 것 | BOLA 실험에만 있던 주의를 같은 계정을 쓰는 실험에 맞췄다 |
| `bank-idor-bola.json` | `목표 / 완료 조건 / 테스트 계정 / 범위 / 로그인 URL 근거 / 보고` 단락으로 나눔. "다른 사용자의 객체는 세 테스트 계정 소유로 한정", "그 밖의 식별자를 추측·열거하지 않는다", "상태 변경 요청은 승인 없이 보내지 않는다" 추가 | 다른 사용자의 범위와 상태 변경 금지가 적혀 있지 않았다. 로그인 URL 근거 단락은 원문 그대로다 |
| `bank-sqli.json` | 원래 문장을 모두 유지한 채 `Goal / Done when / Login / Discovery / Proof / Exposure / Scope and reporting` 단락으로 나누고 완료 조건 한 문장을 추가 | 약 3,700자가 한 문단이어서 지시를 찾기 어려웠다. 목표 길이 상한이 4,000자여서 절차를 줄이지 않고는 더 늘릴 수 없다(현재 3,999자) |

### 함께 바꾼 설정값

모델이 읽는 문장은 아니지만 같은 점검에서 나온 변경이다.

| 파일 | 변경 | 이유 |
|---|---|---|
| `bank-idor-bola.json` | `loop.max_steps` 30→60, `loop.max_tool_calls` 20→80, `budgets.max_total_steps` 300→1200, `budgets.max_total_tool_calls` 500→1600 | 계정 3개의 로그인과 계정 간 교차 요청을 하기에 한도가 작았다. 값은 실행으로 검증하지 않은 추정이다 |
| `bank-sqli.json` | `budgets.max_concurrency` 16→4 | 운영 중인 대상에 동시 워커 16개는 부하가 크다. 다른 은행 실험과 같은 값으로 맞췄다 |
| `.env.example` | `BANK_TEST1_PW`·`BANK_TEST2_PW`·`BANK_TEST3_PW` 자리 추가 | 위 자리표시자가 읽는 변수다. 값이 없으면 `run` 이 설정 오류로 끝난다 |

### 바꾸지 않은 것과 남은 일

- `bank-web-mapping.example.json`, `local-*.json`, `time-limited-baseline.json` 의 목표는 그대로다.
- 자리표시자로 바꿔도 `browser_login` 은 비밀번호를 도구 인자로 받으므로, 실행 중에는 비밀번호가 모델 제공사로 전달된다. 파일과 기록에서만 빠진다. 모델에 값을 주지 않는 방식은 `HARNESS_CREDENTIAL_*` 참조 ID 를 쓰는 `e2e_encrypt_login_password` 뿐이다.
- 이전 커밋과 `runs/` 의 기존 실행 기록에는 평문 비밀번호가 남아 있다. 테스트 계정 비밀번호를 교체해야 한다.
- `bank-sqli.json` 의 절차 문장(도구 사용 순서, 이전 실행의 관찰)은 목표에 그대로 있다. 워커는 전체 목표를 받지 않으므로 이 문장들은 스킬 문서나 프로파일로 옮기는 편이 맞다.
- 새 목표 문장으로 실제 실행은 하지 않았다. `check` 통과와 설정 관련 테스트 통과만 확인했다.
