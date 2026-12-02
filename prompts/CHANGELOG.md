# 프롬프트 변경 기록

작성 일시: 2026-12-02 15:45 KST (UTC+09:00)
수정 일시: 2026-12-02 20:30 KST (UTC+09:00)

모델에 전달되는 문장을 바꾼 내역을 적는다. 대상은 `prompts/` 의 지시문, `skills/` 의 스킬 문서,
`experiments/*.json` 의 `objective` 다. 새 항목은 위에 추가하고, 항목마다 무엇을 왜 바꿨는지와
근거가 된 실행 기록을 적는다. 코드 변경은 커밋 기록에 맡기고 여기에는 모델이 읽는 문장의 변화만 남긴다.

## 2026-12-02 로그인 도구 비밀번호 참조 ID(`credential_id`) 도입

근거: 설계 검토(`credential_ref_review.md`) 및 구현 작업(`task_be528a8eff37`).
운영자가 미리 제공한 테스트 계정의 비밀번호가 모델 입력, 도구 인자, 이벤트, 실행 DB, 모델 교환 기록, 보고서에 나타나지 않도록 `browser_login`·`bola_observe_normal_request`에 `credential_id`를 추가하고, 프롬프트·스킬·실험 목표를 맞췄다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `browser_login`, `bola_observe_normal_request` 도구 설명 | `credential_id`가 제공될 때만 "운영자 제공 계정은 `credential_id`를 쓰고 `password`는 실행 중 생성/관찰 값에만 쓰며 둘을 함께 주지 말라"는 안내 문구 추가 | 참조가 없을 때의 기존 스키마·설명과 프롬프트 캐시를 유지하면서 참조 사용을 유도 |
| `prompts/planner/login_guidance.md` | 운영자 제공 테스트 계정은 로그인 워커에 `credential_id`를 지시하고 `password`는 실행 중 생성/관찰 값에만 쓰며 둘을 함께 주지 말라는 문장 추가 | 플래너가 평문 대신 참조 ID를 지시하도록 안내 |
| `skills/bola_idor/SKILL.md` | "browser_login takes user_id and password as tool arguments" 문장을 `browser_login`과 `bola_observe_normal_request`의 `credential_id`·`password` 규칙에 맞게 갱신 | 스킬 지침과 실제 도구 계약 일치 |
| `experiments/bank-file-download*.json`, `bank-sqli.json`, `bank-idor-bola.json` | 목표의 `{{ENV:BANK_*_PW}}` 자리표시자를 제거하고 계정과 `credential_id`를 적는 문장으로 교체(`{{ENV:}}` 기능 자체는 유지) | 실행 시 목표 문자열에 비밀번호 평문이 주입돼 모델로 전달되는 경로 차단 |
| `browser_login`, `bola_observe_normal_request` (`credential_refs.py` `PASSWORD_INPUT_ONLY_ERROR`) | 참조 경로 `input[type=password]` 거부 문구를 영어로 변경 (`"credential_id login accepts only an input[type=password] field; do not retry with a plaintext password"`) | 모델에 전달되는 도구 오류 문구의 언어 일관성 유지 및 평문 재시도 방지 |

## 2026-12-02 로그인·E2E 플래너 지침 분리 및 필드별 E2E 변환 감지

근거: 설계 독립 검토(`design-review-login-e2e-guidance.md`) 및 `iterative_system.md` 프롬프트 비대화·E2E 클라이언트 변환 오판 완화 작업(`task_d55eb5444dd7`).
`prompts/planner/iterative_system.md` 의 로그인·E2E 항목 9개(L28, L32~L39, 49문장)를 상시 진입 게이트와 조건부 지침(`login_guidance`, `e2e_guidance`), 도구 설명으로 재구성했다(`iterative_system.md` 25,249자 → 20,045자).

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` | L28 전체, L33 전체, L32 첫 문장만 상시 유지하고 2문장 로그인 진입 게이트를 추가. L32(2~4문장) 및 L34~L39는 제거 | 비로그인 실행의 상시 시스템 프롬프트 비용을 줄이고 `messages[0]` 접두부 캐시를 보존하면서 첫 로그인 라운드의 `browser_login` 직행(B-1)을 차단 |
| `prompts/planner/login_guidance.md` (신규) | L32(2~3문장), L34~L39의 플래너 절차·제약을 자립 문서로 이동·보완 (`sessionStorage.setItem` 값 구조, `[role="tab"]`/`button` 금지, `complete response`/`origin`, B-2 신뢰 계약 문구, `browser_login.py` 진단명) | `prepare_e2e_body`/`browser_login`/`auth_context_handoff` 호출·관찰 이후 라운드에만 `user_payload.login_guidance`로 전달 |
| `prompts/planner/e2e_guidance.md` (신규) | `transformed` 판정이 `e2e_observations`에 있을 때만 `http_send` 수동 본문 금지, `browser_login` 유지, 변조 필요 시 `REVIEW` 기록을 안내 | 인증 후 폼 미지원/프로필 제한과 충돌하는 `prepare_e2e_body mode=prepare` 지시 배제(B-5) |
| `prepare_e2e_body`, `browser_login`, `auth_context_handoff` 도구 설명 | 활성화 컨트롤 disambiguation·AAD 비전송 URL 안내·필드별 판정(`transformed`/`plain`/`not_sent`/`unknown`) 및 fail-closed 보류 안내·실패 진단 해석·`complete response`/`origin` 보완 | 워커가 도구 호출 시 필요한 제약을 도구 스키마에 보완 |

문장별 이동 요약(49문장): 상시 유지 5문장(L28 2문장 + L32-S1 1문장 + L33 2문장) + 진입 게이트 2문장 재구성, `login_guidance.md` 이동·재작성 34문장(L32-S2~S3, L34, L35, L36, L37, L38, L39 전반), 도구 설명 보완/대체 10문장(L32-S4 및 중복·진단 설명). 상세 문장별 대조표는 작업 보고서에 기록했다.

넣지 않은 곳: 인증된 상태에서 E2E 본문을 준비해 `http_send`로 넘기는 신규 도구나 `prepare_e2e_body`의 `auth_context_id` 지원은 이번 범위에서 구현하지 않았다. `e2e_guidance.md`에도 `prepare_e2e_body mode=prepare` 권장을 넣지 않았다.

남은 일: E2E 사이트의 로그인 이후 본문 변조 점검(`REVIEW` 해소)을 위한 인증된 본문 준비 도구 설계 여부 결정, 실제 LLM 모델·실제 대상(`bank.ctype.cloud`) 대상 회귀 평가.

## 2026-12-02 capture_graph 반복 호출: 결정 강제 대신 도구 회수

근거: capture_graph 콜드 스타트 반복 호출 조사(task_f8e4e5379b23). 스크립트 모델로 재현한 구멍 H1·H1c·H2·H2b·H2c에서
인자를 번갈아 쓰면 한 라운드의 플래너 도구 예산 끝까지 실제 읽기가 반복됐다(100/100 설정에서 99회).
코드는 그 도구만 라운드의 남은 단계에서 회수하도록 바꿨고, 아래는 그에 맞춘 문장 변화다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/capture_graph.md` | "성공한 빈 페이지, 실패한 읽기, 이 라운드에 이미 받은 페이지 요청 뒤에는 하네스가 capture_graph를 라운드 끝까지 회수한다. 다른 플래너 도구는 남고 다음 라운드에 다시 제공된다. 실패는 그래프가 비었거나 대상이 안전하다는 뜻이 아니다" 문장 추가 | 도구가 목록에서 빠지는 이유를 모델이 미리 알게 한다 |
| 회수 안내 (`src/base_harness/planner/iterative.py` `_CaptureGraphWithdrawal.notice`) | 빈 결과·실패·재조회 사유 뒤에 "capture_graph is withdrawn from the planner tools for the rest of this round." 를 붙인다. 다른 플래너 도구가 남아 있으면 "No planner tools remain for this round. Return the final JSON decision now…" 를 붙이지 않는다. 도구가 하나도 남지 않거나 예산이 소진됐을 때만 붙인다 | 특정 도구 사정으로 플래너의 결정을 강제하지 않는다 |
| 실패 안내 (같은 곳) | "The same failed capture_graph request was skipped…" 를 "capture_graph failed and is not retried in this planner round. Its failure does not establish that the graph is empty or the target is safe." 로 바꿈 | 같은 인자 재호출이 아니라 첫 실패에서 회수한다 |
| 재조회 안내 (같은 곳) | "The same capture_graph page was already returned." 를 "The capture_graph page at after=N was already returned in this planner round; use that earlier result." 로 바꿈 | 직전 호출이 아니라 라운드에서 읽은 위치 전체를 기준으로 한다 |
| 건너뛴 호출의 도구 결과 (`_CaptureGraphWithdrawal.skip_reason`) | 재조회: "This capture_graph page was already returned in this planner round." (결정 지시 문장 삭제). 실패 뒤 호출: "capture_graph already failed in this planner round and was not retried. The failure does not establish that the graph is empty or the target is safe." (이전의 "Return a JSON decision… without treating the failed graph as an empty graph." 대체). 빈 결과 뒤 호출의 "already exhausted: no new capture data" 는 그대로 | 위와 같다 |

| 강제 결정 안내 (`run_planner_conversation`, 독립 검토 반영) | 다른 플래너 도구가 남아 있는데 회수된 도구만 부른 응답이 두 번 나오면 "Withdrawn planner tools were requested again; no planner tool is offered for the rest of this round." 를 넣고, 이어서 기존 "No planner tools remain for this round. Return the final JSON decision now…" 를 붙인다 | 회수를 두 번 무시한 모델에게 실행 실패 대신 그 라운드의 결정 단계를 준다 |

바꾸지 않은 문장: 빈 결과 안내("capture_graph returned a valid empty page… Do not query the empty graph again."),
예산 소진 안내, 마지막 단계·도구 없는 단계에서 건너뛴 호출의 안내.

독립 검토 반영(2026-12-02 18:09 KST, `docs/reviews/defect-register.md` 같은 절): 문장은 위 강제 결정 안내 한 줄만 늘었다.
"이 라운드에 이미 받은 페이지"(`capture_graph.md`, 재조회 안내)의 뜻이 넓어졌다. 이제 받은 페이지의 `[after, next_after)` 범위 안에 든 `after` 요청도 재조회로 본다.
"rest of this round" 는 이제 결정 검증 재시도를 포함한 라운드 전체에서 사실이다(이전에는 재시도마다 회수 상태가 초기화됐다). 두 문장의 글자는 바꾸지 않았다.

## 2026-12-02 `bank-sqli.json` 목표에서 중복 지시 제거

목표가 3,999자에서 1,653자로 줄었다. 뺀 문장은 플래너 프롬프트나 SQLi 스킬이 이미 말하는 것이고,
남긴 문장은 이 실험과 이 대상에만 해당하는 것이다.

| 뺀 내용 | 이미 있는 곳 |
|---|---|
| 렌더링된 로그인 화면을 `prepare_e2e_body` `mode=inspect` 로 먼저 확인, POST 주소·선택자·저장소 키·토큰 필드를 관찰로 확인, 정확한 POST 승인 요청 | `prompts/planner/iterative_system.md` 의 로그인 항목 |
| 입력이 안 보이면 활성화 선택자를 찾아 다시 확인 | 같은 파일의 로그인 화면 활성화 항목 |
| GET 을 포함해 재요청의 부작용 확인 | `prompts/planner/sqli_guidance.md`, `skills/sqli-prove/SKILL.md` |
| 라이브 SQLi 작업은 `sqli_proof` 프로필에 필요한 도구만 배정, 소스·DB 호출 근거 우선, `sqli_review_captures` 는 같은 워커의 캡처에만 사용 | `prompts/planner/sqli_guidance.md` |
| `sqli_plan`/`sqli_verify` 와 `blind_sqli_plan`/`blind_sqli_verify` 의 적용 조건, 계획된 시도 보존, 시간 기반 검사 금지, 맞는 검증기가 없으면 REVIEW | `prompts/planner/sqli_guidance.md`, `skills/sqli-prove/SKILL.md` |
| `sqlmap_sqli_scan` 의 기법 제한, 요청 상한, `auth_context_id` 전달, 토큰 복사 금지 | `skills/sqli-prove/SKILL.md`. 요청 상한 100은 `private_tools` 설정이 강제한다 |
| 테이블·칼럼 수 확인, 표본 10행 상한, 직접 DB 조회와 앱 경로 노출의 구분 | `prompts/planner/sqli_guidance.md`, `skills/sqli-exposure/SKILL.md` |
| 출력에 자격증명·개인정보 금지, 근거 ID 인용, 결함·노출·미확인 구분 요약 | `prompts/worker/layers/base_output.md`, 두 SQLi 스킬 |

남긴 내용: 목표와 완료 조건, 테스트 계정, 이 사이트 로그인 화면의 두 번째 탭 관찰, 5회 잠금과 재시도 1회,
`auth_context_id` 를 이후 워커까지 전달, 로그인 실패 시 처리, 관찰된 링크만 따라가기,
내장 검증기가 맞지 않을 때의 `sqlmap_sqli_scan` 1회 사용과 데이터 덤프 금지, 노출 평가가 범위에 있다는 선언.

해소한 모순: 이전 목표는 노출 평가에서 "비민감 칼럼에서 최대 10행을 수집하라"고 했지만,
`sqli-exposure` 스킬은 새 HTTP 요청이나 DB 조회 없이 승인된 기존 자료만 검토하게 한다. 스킬 쪽을 따랐다.

판단이 들어간 곳: 이전 목표는 노출 평가를 "데이터 접근이 범위에 있으면"이라고만 적고 범위 여부를 밝히지 않았다.
수집 지시가 있었으므로 범위에 있다고 보고 그렇게 적었다. 범위 밖이면 `Exposure` 단락을 지운다.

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
- 자리표시자로 바꿔도 평문 `password` 인자를 쓰는 경로에서는 실행 중 비밀번호가 모델 제공사로 전달된다. 운영자 제공 계정은 `HARNESS_CREDENTIAL_*` 참조 ID(`_USER`, 선택 `_ORIGIN`)를 통해 `browser_login`과 `bola_observe_normal_request`의 `credential_id`로 전달해 모델 입력에서 뺄 수 있으며, `e2e_encrypt_login_password`는 `HARNESS_ENABLE_LABBIT_E2E_LOGIN=1`일 때만 선택 등록한다.
- 이전 커밋과 `runs/` 의 기존 실행 기록에는 평문 비밀번호가 남아 있다. 테스트 계정 비밀번호를 교체해야 한다.
- `bank-sqli.json` 의 절차 문장(도구 사용 순서, 이전 실행의 관찰)은 목표에 그대로 있다. 워커는 전체 목표를 받지 않으므로 이 문장들은 스킬 문서나 프로파일로 옮기는 편이 맞다.
- 새 목표 문장으로 실제 실행은 하지 않았다. `check` 통과와 설정 관련 테스트 통과만 확인했다.
