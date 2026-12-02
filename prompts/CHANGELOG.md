# 프롬프트 변경 기록

작성 일시: 2026-12-02 15:45 KST (UTC+09:00)
수정 일시: 2026-12-03 00:05 KST (UTC+09:00)

모델에 전달되는 문장을 바꾼 내역을 적는다. 대상은 `prompts/` 의 지시문, `skills/` 의 스킬 문서,
`experiments/*.json` 의 `objective` 다. 새 항목은 위에 추가하고, 항목마다 무엇을 왜 바꿨는지와
근거가 된 실행 기록을 적는다. 코드 변경은 커밋 기록에 맡기고 여기에는 모델이 읽는 문장의 변화만 남긴다.

## 2026-12-03 플래너 시스템 프롬프트의 점검별 절차를 조건부 지침으로 재배치

근거: 교차 검토 보고서 2건(전체 `planner_prompt_cross_review.md`, XSS `xss_planner_prompt_cross_review.md`)과 사용자 결정(2026-12-02·12-03), 구현 작업(`task_9506abb11fe2`). 판단 기준은 "이 문장을 빼면 플래너의 행동이 달라지는가"다. 작업 배정·라운드·예산·승인 구성·작업의 도구 목록 선택은 플래너용으로 보고 남겼다. 플래너는 워커 스킬을 읽지 못하므로 스킬에 같은 말이 있다는 이유로는 지우지 않았고, 워커의 도구 인자·내부 동작만 말하는 문장만 지웠다. 도구 설명으로 옮기면 `{{worker_tool_schemas}}` 로 다시 같은 시스템 프롬프트에 붙으므로, 옮길 곳은 `user_payload` 의 `*_guidance` 키로 했다. 시스템 프롬프트(`messages[0]`)는 실행 내내 같다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` L18 | 앞문장(관찰 출력·도구 미리보기·발견 자산은 비신뢰 데이터) 삭제, "Do not invent tool capabilities or expand policy scope." 만 남김 | L17 이 같은 신뢰 경계를 정확한 키 이름으로 말한다(L17 은 테스트 고정) |
| 같은 파일 L37~L46 | 진입 게이트 2문장으로 교체: 접근 통제 점검은 트래픽·JS 수집 워커에 `api_inventory` 를 함께 넣고 계정·후보 경로가 생기면 `bola_idor` 프로필에 배정, 첨부·다운로드 점검은 일반 프로필로 탐색·인증 후 다운로드 경로가 관찰되면 증명 워커 배정 | 상세 절차는 신호가 켜진 실행에만 필요하다 |
| `prompts/planner/bola_guidance.md` (신규) → `user_payload.bola_guidance` | L37~L45 와 기존 인라인 `bola_candidate_guidance` 를 한 벌로 합침. L37 에만 있던 제약(권한 하나는 작업 하나에, 변경성 POST 는 다른 BOLA 후보와 같은 라운드 금지, 한 경로의 차단·REVIEW 로 다른 경로 완료 처리 금지) 보존. L38~L40·L42 단계 절차와 경로 문자열은 그대로 옮김. L44 는 실제 파서 범위(``Q("GET", `...`)`` 호출 형태만 후보, 그 밖의 동적 GET 은 partial)로 고침 | 조건: `bola_assessment_active`(목표의 BOLA/IDOR 단어, `bola_idor` 결정, `bola_*` 도구 활동) 또는 BOLA 후보·인벤토리 공백·부분 분석·생략 건수, 또는 결정의 `bola_candidate_id` |
| 같은 파일 L49 뒤 | XSS 게이트 1문장 추가: 프로브·브라우저·검증 도구는 대상 페이지·스크립트를 수집하고 `xss_surface_map` 이 `input_candidates` 에 입력을 올린 뒤의 라운드에만 배정 | 로그인 게이트(L34)처럼 신호가 켜지는 행동을 먼저 하게 한다. L49 전문은 그대로(테스트 고정) |
| `prompts/planner/xss_guidance.md` (신규) → `user_payload.xss_guidance` | L50~L54 를 도구 이름과 함께 옮기고 L51-3, L52-1, L53-10 만 삭제. 인라인 `input_candidate_guidance` 를 합쳐 한 벌로(빠져 있던 "source-to-sink 흐름을 입증하지 않는다", "브라우저 근거도 새로 수집" 보존). 엔진 검사 최소 예산(반사·DOM GET 6단계·5회, 원시 POST·저장형 POST 7·6, HTML 폼 POST 8·7, 프로브 추가분 별도), 저장형 POST 의 GET 승인은 한 요청에 `max_calls` 2 이상, 작업 `target` 은 쿼리 없는 대상 경로라는 문장 추가 | 조건: `input_candidates`·`candidate_assessments` 가 비어 있지 않음, 또는 이전 결정·요약·활동에 `xss_proof` 프로필, `xss_` 도구, `candidate_id` |
| 같은 파일 `{{sqli_guidance}}` | 자리표시자를 없애고 게이트 3문장(라이브 프로브 전 소스·설정 검토, 라이브 HTTP SQLi 는 `sqli_proof` 에 필요한 도구 이름과 함께, 데이터 노출은 범위에 명시됐을 때만 `sqli_exposure`)으로 교체. `sqli_guidance.md` 는 한 글자도 줄이지 않고 `user_payload.sqli_guidance` 로 이동 | 조건: 목표의 SQLi / SQL injection / SQL 인젝션 / SQL 삽입(단어 경계, 대소문자 무시), 또는 `sqli_proof`·`sqli_exposure` 프로필, `sqli_`·`blind_sqli_` 도구, `sqlmap_sqli_scan`. 단일 계획(`Planner.plan`)은 상태가 없어 전문을 그대로 넣는다 |
| `prompts/planner/file_download_guidance.md` (신규) → `user_payload.file_download_guidance` | L46 의 플래너 문장 9개(S1, S2, S3, S6, S7, S9, S10, S11, S13) 이동. 워커 절차 S4·S5·S8·S12 는 `skills/file-download-prove/SKILL.md` 1·2·4단계와 `file_download_*` 도구 설명에 같은 뜻이 있음을 확인하고 삭제. `incomplete_download_plan` 뒤 새 워커 1회 재시도(S9)는 남김 | 조건: `cfg.file_download` 가 있는 실험이면 `run_plan.py`·`ui_jobs.py` 가 `ObjectiveSpec.metadata.file_download = "configured"` 를 넣어 첫 라운드부터, 또는 `file_download_verifier` 기준, `file_download_proof` 프로필·`file_download_` 도구, 목표의 file download / 파일 다운로드 |
| 같은 파일 L5, L14 (B9) | L5 의 required_work 규칙(예외, `required_work_clean`/`non_ok_call_ids`, 미사용 ID 재시도)과 L14 를 `planner/required_work_terminal.md`·`required_work_decision.md` 로 옮겨, `spec.required_work` 가 있는 실행에만 같은 구획·같은 순서로 시스템 프롬프트에 넣음(실행 시작 때 정해지는 값이라 같은 실행 안에서 `messages[0]` 은 고정). "A skipped call did not run; …" 는 모든 실행에 남김 | 필수 작업이 없는 실행에는 해당 키도 없다 |
| 같은 파일 L47, L48 (B11) | L47-2(`next_fetches`), L47-3 앞절(JS·선언 경로 미검증), L48-1(`api_verify_*` 는 캡처와 권위 있는 정책 기준으로만), L48-4 뒷절(기존 캡처에만 검증기) 삭제. 남긴 것: L47-1 에 L47-3 뒷절(서버 측 경로 자료 없이 완전한 인벤토리 주장 금지)을 붙임, L48 은 "For API policy verification with the api_verify_* tools," 로 주어를 살려 L48-2·L48-3·L48-4 앞절(속도 점검의 계획 요청 상한)을 남김 | 지운 뜻은 같은 시스템 프롬프트 끝의 `api_inventory`·`api_verify_*` 도구 설명에 있다. 종료 요약의 완전성 주장 금지와 계획 요청 상한은 도구 설명이 덮지 않아 남겼다. 도입 커밋 `6ae99eb` 는 도구 추가와 함께 넣은 문장이고 결함 원장·실행 기록에서 이 문장이 고친 실패는 찾지 못했다 |
| `prompts/worker/required_work.md` (B6) | "invalid-argument, unknown-tool 호출 하나로도 미확정" 을, 실행 전 거부된 invalid-argument/unknown-tool 호출은 같은 워커에서 같은 도구의 이후 ok 호출이 있으면 회복된다는 문장으로 교체 | 엔진(`settlement.clean_tool_activities`)과 플래너 L5 의 규칙에 맞춘다 |
| `skills/xss-prove/SKILL.md` | 후보·순위는 source-to-sink 근거가 아님, DOM `input_location` 생략 시 `fragment_query`, `expanded` 계획은 `request_arguments` 가 없으므로 마커 GET URL 의 선택 값만 바꿔 보냄, 원시 마커 POST 는 "이 워커에서 캡처되고 별도 승인된" 경우, `xss_send_planned_post` 뒤 CSRF 등 다른 본문 필드를 인자·요약에 옮기지 않음, 저장형 POST 의 기준 조회 조건·`stored_write_*` 인자·템플릿·복원 방법 요건과 `xss_probe_plan`(`mode=stored`) 단계, POST 응답의 마커 부재만으로 DOM XSS 분류 금지 | XSS 보고서 3-1 M2·M3·M6, 3-2 의 누락·약화 |
| `prompts/worker/layers/xss.md` | `expanded` 계획의 요청 구성, 저장형 POST 의 `xss_probe_plan`(관찰 본문 템플릿), POST 응답 DOM 분류 금지 추가 | 같은 이유(`general` 프로필이 읽는 레이어) |

문장 이동 요약: 시스템 프롬프트 `L37~L46`, `L50~L54`, `{{sqli_guidance}}` 는 진입 게이트 4개(BOLA 1, 파일 다운로드 1, XSS 1, SQLi 3문장)로 줄었다. 삭제는 L18 앞문장, L51-3, L52-1, L53-10, L46-S4·S5·S8·S12, L47-2, L47-3 앞절, L48-1, L48-4 뒷절이며 각각 대응 위치를 확인했다. 나머지는 모두 새 지침 파일에 뜻이 남았다. 문장별 대조표는 작업 보고서에 있다. `iterative_system.md` 는 19,944자에서 9,431자로 줄었다.

넣지 않은 곳: B10(문서 프로필 안내 L16 뒤 세 문장의 조건부화)은 적용하지 않았다. 문서 입력이 없는 실행에서 플래너가 `document_summary` 를 고르면 결정 검증(`validate_decision_payload`)은 `inputs` 가 비어 있을 때 거부하지 않고 실행 단계에서 `input_unavailable` 로 건너뛸 뿐이어서, 문장을 빼면 그 라운드를 허비할 수 있다. L19, L56~L57 은 그대로다. `skills/xss-prove/SKILL.md` 의 "`expanded` 는 작업에 지정될 때만"(영문 L52-1 보다 엄격)은 안전 쪽 제한이라 그대로 뒀다. `docs/runtime/planner.md` 에는 조건부 지침 목록이 없어 바꾸지 않았다.

남은 일: 모든 지침(BOLA·XSS·SQLi·파일 다운로드·로그인)이 한꺼번에 켜진 큰 상태는 기존 플래너 입력 예산 테스트 값(15,000)에 들어가지 않는다(필요 16,068, 변경 전 15,454 로 변경 전에도 초과). 로그인 지침이 켜진 나머지 조합은 변경 전에는 모두 초과했고 이제는 들어간다. 예산 값은 올리지 않았다. `xss_proof` 워커 정적 프롬프트는 5,608 → 5,995 토큰으로 늘어 상한을 5,900 → 6,100 으로 조정했다. 실제 모델·대상에서의 행동 변화는 확인하지 않았다(스크립트 모델 테스트만). BOLA 경로 문자열의 일반화는 엔진 쪽 작업 뒤 별도로 한다.

## 2026-12-02 플래너 승인 GET 의 쿼리 정확 일치 규칙(RUN-GET-EXACT) 폐기

근거: 사용자 결정(2026-12-02) 및 구현 작업(`task_10e0d0eda1f3`). 같은 플래너 프롬프트가 L27 에서는 "쿼리가 붙은 GET 이 필요하면 배정하지 말고 REVIEW 로 보고하라"고 하고, 파일 다운로드·XSS·라이브 SQLi 지침과 `xss_workflow.py` 는 쿼리에 마커·프로브 값을 넣은 GET 을 배정하라고 했다. 프로브 값은 실행 중 만들어지는 난수라 정확 URL 로 미리 승인받을 수 없어, 승인을 받아도 워커의 프로브 GET 이 정책에 막혔다.
코드는 플래너 승인 `http_request` GET 에 붙이던 `RUN-GET-EXACT-` 접두와 전체 URL 비교를 없애고, 다른 승인처럼 scheme·host·path 일치로 통과시킨다(사용자가 가드 완화임을 알고 결정). 아래는 그에 맞춘 문장 변화다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` L27 | "An approved http_request GET is bound to its exact approved URL (RUN-GET-EXACT): … report the gap as REVIEW instead of assigning it." 를 "An approved http_request GET covers its approved path, so a worker's GET to that path passes with any query values; budget max_calls for every query-varying call, such as each marker, probe, or page number." 로 교체. 같은 줄의 나머지 문장(permission_requests, 좁은 패턴, 쿼리·fragment 없는 승인 URL, http_send 쿼리 POST 의 정확 URL·max_calls=1, 소비 호출 미환불, 한 승인 한 intent, blocked 는 대상 증거 아님, allowed_hosts)은 그대로 | 상충하던 두 지시를 하나로 맞추고, 쿼리가 달라지는 호출마다 승인 1회가 소비됨을 예산에 반영하게 한다 |
| `http_request` 도구 설명 (`src/base_harness/tools/builtin/common/http.py`) | "A planner-approved GET matches only its exact approved URL (RUN-GET-EXACT), so a GET with a query string runs only under a separate operator pre-approval that covers it." 를 "A planner-approved GET covers its approved scheme, host and path with any query values, and each such GET spends one approved call." 로 교체 | 워커가 읽는 도구 계약을 새 정책과 일치 |
| `prompts/worker/layers/web_common.md` | "covers only its exact approved URL; a GET with a query string runs only under a separate operator pre-approval" 를 "covers its approved scheme, host and path with any query values, so each marker or probe GET to that path spends one call of it" 로, "approved method and URL listed" 를 "approved method and URL path listed" 로 교체 | 위와 같다 |
| `skills/xss-prove/SKILL.md` 반사형·DOM형 GET 검증 순서 | "GET 승인은 query 를 포함한 전체 URL 이 정확히 같을 때만 일치 … 각각 그 정확한 URL 에 대한 운영자 사전 승인이 있어야" 를 "query 없는 scheme·host·path 로 발급되고 같은 경로라면 query 값이 달라도 일치 … 호출마다 승인 1회를 소비" 로, REVIEW 조건을 "보낼 URL 의 scheme·host·path 가 승인 목록에 없으면" 으로 교체 | 마커·프로브 GET 을 승인 경로로 보낼 수 있음을 스킬에 반영 |
| 차단 사유 (`src/base_harness/policy/guard.py` `PERMISSION_EXACT_URL_MISMATCH`) | "this approval covers only its exact URL (query string included)" 를 "this POST approval covers only its exact URL (query string included)" 로 교체. 코드 문자열은 유지 | 이 사유는 이제 쿼리 POST(`http_send` `RUN-POST-EXACT-`)에만 난다 |

넣지 않은 곳: `iterative_system.md` 의 L27 외 다른 줄(BOLA 발견 단계의 "exact queryless GET" 문장 등)은 승인 요청 URL 을 어떻게 만들지에 대한 지시이고 매칭 규칙이 아니므로 바꾸지 않았다. POST 정확 일치(`RUN-POST-EXACT-`, `BOLA-POST-`, `bola_send_normal_post_preview`) 문장, 승인 URL 에 쿼리·fragment·와일드카드 금지 문장도 그대로다.

남은 일: `iterative_system.md` 의 다른 줄 정리(후속 작업), 실제 모델·대상 실행에서 플래너가 쿼리 변동 호출 수만큼 max_calls 를 잡는지 확인(이번에는 스크립트 테스트만 실행).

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
