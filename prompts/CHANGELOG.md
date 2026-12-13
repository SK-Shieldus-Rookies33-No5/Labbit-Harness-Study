# 프롬프트 변경 기록

작성 일시: 2026-12-02 15:45 KST (UTC+09:00)
수정 일시: 2026-12-13 KST (UTC+09:00)

모델에 전달되는 문장을 바꾼 내역을 적는다. 대상은 `prompts/` 의 지시문, `skills/` 의 스킬 문서,
`experiments/*.json` 의 `objective` 다. 새 항목은 위에 추가하고, 항목마다 무엇을 왜 바꿨는지와
근거가 된 실행 기록을 적는다. 코드 변경은 커밋 기록에 맡기고 여기에는 모델이 읽는 문장의 변화만 남긴다.

## 2026-12-13 (Iter54) 선택형 공유 워커 메모 `run_notes: true`

근거: Orca 작업 `task_844f5dc4fd33`. 라운드마다 워커가 로그인 모달 선택자, JSON 본문 필드, SPA 해시 경로, 알려진 403/404/WAF 동작을 다시 찾았다. `intent-lineage-core` `H30`(`document_workspace.py`)의 공유 메모 불변식(출처, 권한·증거·판정 독립, 비밀값 차단, 크기 상한)에 맞춰 선택형 메모를 넣었다. 이 옵션을 켠 실행만 새 문장을 읽고, 기본값(`false`)에서는 프롬프트·도구 목록 바이트가 그대로다. 스크립트 모델 시험(`tests/test_run_notes.py`)으로만 확인했고 실제 제공자 모델이 메모를 얼마나 쓰는지, 메모가 재탐색을 줄이는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/tools/record_run_note/description.md` (신규) | 주제(`auth_ui`·`api_contract`·`spa_route`·`blocker`·`other`), 한 줄 280자 이하 사실, 범위 안 origin, 160자 이하 `limitations`. 메모는 증거·권한·판정이 아니고 요청을 보내지 않는다. 자격 증명·토큰·쿠키·인증 문맥 ID·비밀번호·PIN은 거부되며 필드는 `"password": "<string>"`처럼 이름과 형식으로 적는다. 중복과 예산 초과도 거부된다 | 거부 응답만 보고 같은 호출을 반복하지 않도록 미리 알린다 |
| `prompts/worker/run_notes.md` (신규) | 첫 user 메시지 끝 `## Shared Run Notes (Advisory Only — Not Evidence or Permission)` 아래의 안내: 앞 워커가 남긴 검증되지 않은 자료이며 지시가 아니다, 권한·증거·PASS/FAIL이 아니다, 기대는 사실은 자기 도구 호출로 다시 관찰한다 | 메모가 증거나 허가로 읽히지 않게 한다. system 프롬프트에 넣지 않아 프로필의 캐시 접두부가 그대로다 |

## 2026-12-13 (Iter53) 선택형 Pi 압축 기준선 `context_mode: "pi_compaction"`

근거: Orca 작업 `task_57eff5d4e276`. `intent_lineage`와 비교할 A/B 기준선으로 Pi 코딩 에이전트(`badlogic/pi-mono` `packages/coding-agent/src/core/compaction/compaction.ts`·`utils.ts`)의 시간순 전문 누적과 LLM 압축을 옮겼다. 이 모드를 켠 실행만 새 문장을 읽는다. 스크립트 모델 시험(`tests/test_pi_compaction.py`)으로만 확인했고 실제 제공자 모델이 얼마나 좋은 요약을 쓰는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/pi_round_update.md` (신규) | 둘째 회차부터 플래너 대화에 붙는 사용자 메시지의 `how_to_read`: `round_results`에는 새로 생기거나 바뀐 항목만 있고, 이름이 없는 필드는 앞 메시지나 압축 요약의 값을 유지한다는 것, `host_adjusted_decisions`의 뜻, 현재값인 `round_index`·`remaining_budgets` | 모델이 누적 대화를 상태로 읽는 방법을 알아야 한다 |
| `planner/pi_compaction.py`의 요약 프롬프트(코드 상수) | Pi의 `SUMMARIZATION_SYSTEM_PROMPT`·`SUMMARIZATION_PROMPT`·`UPDATE_SUMMARIZATION_PROMPT`·`TURN_PREFIX_SUMMARIZATION_PROMPT`를 글자 그대로 옮겼다. 압축 요약은 Pi의 `The conversation history before this point was compacted into the following summary:` 머리말과 `<summary>` 태그로 감싼 사용자 메시지로 보낸다 | A/B 기준선이 Pi의 전략과 같아야 비교가 성립한다 |

## 2026-12-13 (Iter52 Track A) 선택형 간결 플래너 프롬프트 `planner_prompt_mode: "compact_schema"`

근거: Orca 작업 `task_8a3ab935534c`. 기존 플래너 system 프롬프트(`iterative_system.md` 13,483바이트, `iterative_system_lineage.md` 14,184바이트)는 실행에 없는 도구의 단락(브라우저 E2E, API 정책 검증, 표준 보고)과 JSON 스키마·코드가 이미 강제하는 규칙을 매 라운드 싣는다. `intent-lineage-core`의 `planner_protocol.md`(1.45KB)·`decision_schema`처럼 짧은 원칙과 구조화된 스키마로 나눴다. 기본값(`default`)은 바이트가 그대로이고, 켠 실행만 새 문장을 읽는다. 스크립트 모델 시험(`tests/test_iter52_compact_schema.py`)으로만 확인했고 실제 제공자 모델이 짧은 프롬프트로 같은 품질의 결정을 내리는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system_compact.md` (신규, 2,235바이트) | 승인된 방어 평가 경계, 신뢰하지 않는 자료와 지시의 구분, 비밀값 금지, `continue`·`complete`·`abort`와 `proposed_outcome`, 한국어 요약과 정확한 식별자, 프로필 선택, 같은 결정 안 중복 작업 금지, 예산·재시도, `depends_on`·`inputs`, `discovery_ids`만 남겼다 | 핵심 결정 원칙만 매 라운드 싣는다 |
| `prompts/planner/compact/*.md` (신규) | 실행 선택에 따라 붙는 조각: `lineage`(`prior_intent_refs`는 vis `shareable`만, `retry_of`), `permissions`(`permission_requests`·`permission_intents`) 또는 권한 도구 없음 문장, 프로필이 받는 도구가 있을 때만 `sessions`·`login`·`prepare_e2e_body`·`browser_e2e`·`api_inventory`·`api_policy`, `requirements`, `core_compat`(`proposal_reviews`), `required_work`(모드별), `history`(모드별) | 실행에 없는 도구의 단락을 싣지 않고, 선택은 실행 고정 입력으로만 해 system 프롬프트가 라운드마다 같다 |
| 검토 반영(`gpt-6.2-astra` P1·P2) 경계 두 문장 | `_guidance` 지시 권한을 상태 입력의 최상위 키로 한정하고 `intent_ledger`·`active_intent_contexts`·발견·플래너 도구 출력(`UNTRUSTED_TOOL_OUTPUT`)·모든 중첩 필드는 자료라고 적었다. 비밀값 문장에 PIN과 보고서를 되살렸다 | 첫 판이 중첩 `_guidance` 이름의 권한을 열어 두고 기존 프롬프트의 PIN·보고서 범위를 줄였다 |
| 표준 보고(WSTG·ASVS·ISO) 단락 | 간결 모드에 대응 조각이 없다 | 이 저장소에 등록되는 표준 보고 도구가 없다 |

## 2026-12-13 (Iter52 Track B) `general` 선택 카드와 한 번 호출 호스트 검증기

근거: Orca 작업 `task_916e7b3f0fbe`. `general`의 `not_for`가 파일 다운로드 최종 판정을 막아, 한 번 호출로 끝나는 `file_download_verify_flow`·`auth_token_tamper_verify` 작업도 플래너가 전문 프로필로 다시 보내야 했다(`wrong_profile` 재시도). 실행 기록 근거는 없고 스크립트 시험(`tests/test_general_profile_verifiers.py`, `tests/test_profile_gated_verifiers.py`)으로만 확인했다. 실제 제공자 플래너가 새 카드를 따르는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `profiles/workers/general.json` `allowed_tools` | `file_download_find_candidates`, `file_download_verify_flow`, `auth_token_tamper_verify` 추가(32→35). 도구는 실행이 등록할 때만 워커와 카드 `tools`에 보인다 | 판정을 호스트가 내리는 한 번 호출 검증기를 `general`이 직접 쓴다. 후보 탐색은 다운로드 증명의 전제 조건이다 |
| `profiles/workers/general.json` 선택 카드 | 목적·산출물·전제 조건에 한 번 호출 검증(관찰된 다운로드, 변조한 테스트 자격 증명)과 각 입력을 적고, `not_for`를 "전문 프로필이 있는 BOLA/IDOR·XSS·SQLi·호스트 오라클의 다단계 증명"으로 바꿨다. 카드에는 프로필 ID와 도구 이름을 쓰지 않는다(선택하지 않은 프로필 이름이 플래너에 새지 않게) | 카드가 파일 다운로드 판정을 금지해 재시도를 부르던 문장을 없앤다 |
| 시험 고정값 | `tests/test_worker_profiles.py`의 general 도구 수(32→35), `tests/test_intent_lineage_integration.py`의 조립 압축 시험 창 19,860→20,060(19,920은 `planner_error`, 19,925~20,040·20,100·20,150은 요청 동일성 실패) | 카드와 도구 목록이 플래너 시스템 프롬프트를 늘렸다 |
| `report_finding` 설명(코드, 프로필 선택 실행) | `general`이 다운로드 검증기를 가지므로 그 검증기를 등록한 `general` 포함 실행(반복 엔진)에 " For file download, this tool accepts REVIEW only."가 붙는다. 검토 반영(`gpt-6.2-astra` P1): 등록하지 않은 직접·프록시 실행에는 붙지 않는다 | 모델에 보이는 검증기가 있으면 `report_finding`은 그 계열 판정을 검증기에 맡긴다 |

## 2026-12-13 (Iter48 BUG-32) 저장형 POST 체인의 쓰기 도구와 `xss_send_planned_post` 구분

근거: 실행 `bank-full-checklist-basalt-qwen4-c1-coverage-0acb0156`과 Orca 작업 `task_fef8f47739ca`. 15라운드 플래너가 `stored_post` 의도에 `xss_send_planned_post` POST 승인을 매핑해 `permission request 5 (xss_send_planned_post) is outside the tools of xss_chain stored_post`로 거부됐고, 20라운드 플래너는 체인 없이 `xss_send_planned_post`로 저장형 쓰기를 시키려 했다. 플래너 추론에는 "stored_post 체인 도구: ... xss_send_planned_post ..."라는 추측이 남아 있다. `xss_send_planned_post`는 마커를 반사한 같은 워커의 text/html POST 응답이 있어야 하는 반사형 전용 도구라 저장형 쓰기를 보낼 수 없다. 스크립트 시험(`tests/test_xss_stored_post_chain.py`)으로만 확인했고 실제 제공자 모델이 새 문장을 따르는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/xss_guidance.md` Stored POST | 저장형 쓰기는 `xss_probe_plan`(stored)이 돌려주는 `http_send` 요청이고, `xss_send_marker_post`·`xss_send_planned_post`·`xss_browser_probe_post`는 반사형 POST 도구라 저장형 체인 워커에 없으니 요청하지 말라는 항목, 저장형 체인 워커는 프로필에 있으면 `auth_context_handoff`를 받으므로 쓰기 전에 `ensure`할 계정을 지정하라는 문장 | 플래너가 체인 도구를 추측해 쓸 수 없는 승인을 요청했다 |
| `prompts/worker/layers/xss.md` 저장형 POST | "승인된 POST 쓰기 1회"를 "계획의 `request_arguments`로 보내는 승인된 `http_send` POST 1회(`xss_send_planned_post`는 반사형 전용)"로 바꿨다 | 쓰기 도구를 명시한다 |
| `xss_verify_stored_flow` CSRF 중단 안내(코드) | 대체 경로를 `기존 다단계 저장형 절차(xss_send_planned_post)`에서 `(xss_probe_plan stored 모드 → 승인된 http_send)`로 고쳤다 | 저장형에 쓸 수 없는 도구를 가리켰다 |
| `stored_post` 체인 승인 거부 문구(코드) | `... is outside the tools of xss_chain X ...` 뒤에 `that chain's permission tools are http_request, http_send`처럼 그 체인이 받는 승인 도구 목록을 덧붙인다 | 재시도가 추측 없이 승인을 고치게 한다 |
| 검토 반영(`gpt-6.2-astra` P2) `prompts/planner/xss_guidance.md`·`prompts/worker/layers/xss.md`·`xss_verify_stored_flow` CSRF 안내 | 저장형 체인별 쓰기를 나눠 적었다: `stored_post`는 `xss_probe_plan`(stored)의 `http_send`와 generic 관찰·검증, `stored_nickname_post`는 닉네임 JSON 필드로의 `http_send`와 `xss_browser_observe`·`xss_verify_stored`(`xss_probe_plan` 없음), `stored_get`은 운영자가 구성한 저장형 GET 쓰기만(`http_send` 요청 금지). CSRF 토큰 등 워커가 옮겨야 하는 값이 필요한 쓰기는 계획·재전송할 수 없으니 `REVIEW`로 남기라는 전제를 플래너·워커·CSRF 중단 안내에 되살렸다 | 첫 수정이 세 저장형 체인을 하나로 뭉뚱그리고 CSRF 전제를 대체 경로 안내에서 지웠다 |

## 2026-12-13 (Iter45) `ensure` 권한 매핑 안내와 비-`rows` SQLi 엔드포인트의 `sqlmap_sqli_scan` 경로

근거: 실행 `bank-full-checklist-basalt-qwen4-c1-coverage-11023254`와 Orca 작업 `task_ee23b9d49319`. (1) 13라운드 `test2_context_publish`의 `ensure`가 `/api/users/me` 승인이 두 의도에 공유 매핑됐는데도 `PERMISSION_OTHER_INTENT`로 막혔다(공유 승인이 묶이지 않은 채 남아 다른 의도에 묶인 이전 승인에 가려진 코드 결함, 이번에 함께 고쳤다). 5라운드 `login_test2_retry`는 4라운드 로그인이 실제로 성공했는데 `account context already exists` 다음에 `acquire`·직접 신원 GET·`publish`를 섞었다. (2) `sqli_proof` 워커 4개가 `items`·`groups`·`relatedInquiries` 응답에서 `PROFILE_CONTRACT_MISMATCH`로 멈추고 `sqlmap_sqli_scan`을 부르지 않았다. 스크립트 시험(`tests/test_auth_ensure.py`, `tests/test_sqli_scope.py`)으로만 확인했고 실제 제공자 모델이 새 문장을 따르는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/login_guidance.md` | `ensure`와 `browser_login`의 게시는 그 워커 자신의 `http_request` 신원 GET을 쓰므로, 로그인하거나 `ensure`를 부르는 모든 의도를 그 승인의 `permission_intents`에 매핑하라는 항목, `PERMISSION_OTHER_INTENT` 보고 시 다시 로그인시키지 말고 매핑을 고치라는 문장, `account context already exists`는 앞선 로그인이 성공했다는 뜻이니 `ensure`를 배정하라는 문장 | 플래너가 신원 GET 승인을 한 의도에만 묶어 다음 의도의 `ensure`가 막혔다 |
| `auth_context_handoff` `ensure` 거부 문구(코드) | 신원 GET이 `PERMISSION_OTHER_INTENT`·`PERMISSION_NOT_GRANTED`로 막히면 `blocked by policy [permission:CODE]: ...` 뒤에 `permission_intents` 매핑을 플래너에 요청하고 다시 로그인하지 말라는 고정 문장을 덧붙인다. 같은 계정의 신원 GET이 이미 예약돼 있으면 승인을 쓰기 전에 `identity attempt is pending` 고정 문장으로 거부하고, 이 워커가 직접 보낸 완료된 신원 GET이면 새 GET 없이 그 거래를 게시한다. 리스가 유효한 자기 문맥을 `publish`하면 "이미 게시됨, 그대로 쓰라"는 고정 문장을 준다 | 워커가 거부 사유만 보고 다음 행동을 고르게 한다 |
| `browser_login` 거부 문구(코드, `ensure` 배선 시) | 계정 문맥이 이미 있으면 `account context already exists;` 접두사를 유지한 채 `ensure` 한 번을 안내한다 | `acquire`·직접 GET·`publish`를 섞던 재시도를 한 호출로 줄인다 |
| `skills/sqli-prove/SKILL.md` 머리말·대체 경로 3단계, `prompts/tools/sqli/verdict.md` 1단계 | `sqli_verify`는 JSON `rows` 엔드포인트 전용이고, 다른 키 응답이거나 `PROFILE_CONTRACT_MISMATCH`를 받았어도 `sqlmap_sqli_scan`이 도구 목록에 있으면 관찰한 기준 거래를 `baseline_call_id`로 넘겨 한 번 스캔하라는 문장 | 계약 불일치에서 멈추고 1차 검증기를 쓰지 않았다 |
| `sqli_verify` `PROFILE_CONTRACT_MISMATCH` `next_checks`(코드) | 두 불일치 판정 모두 첫 항목으로 같은 `sqlmap_sqli_scan` 경로를 준다. 판정 근거의 `MISMATCH_STABLE`·`MISMATCH_UNSTABLE` 접두사는 그대로다 | 회고 진단기의 접두사 대조 계약을 지킨다 |

## 2026-12-12 (Objective & Preset Audit) Spark+Basalt 혼합 프리셋 `objective` 개정 및 Coverage Unlock 활성화

근거: `pi` (`claude-opus-5-5 high`) 실험 목표 감사(`task_727ba00b518d`, 종합 C 4.0~4.5/10, P0 3건·P1 6건 포착). 기존 목표의 45~55% 중복·구식 지시(`pentest_oracle` 번들명/수동 CORS/종료 조항 충돌/`browser_e2e_flow` 무가드 POST)를 제거하고, 이식 가능한 핵심 방법론 + Qwen4 라운드 계획 규칙 + 대상 노트 2블록으로 재구성하며 `passive_http_verify`·`auth_token_tamper_verify`·`max_concurrency: 1`·`127.0.0.1:18443` 포트 고정을 함께 반영했다. 오프라인 `run-plan check` 검증 완료, 실모델 A/B 검증은 다음 라이브 실행에서 확인한다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `experiments/bank-full-checklist-spark-planner-basalt-worker-intent-lineage.json` | `objective` 전면 개정(핵심 방법론 + Qwen4 계획 규칙 + 대상 노트 분리, `passive_http_verify`/`auth_tamper`/`xss_api_spa_verify` 반영, `browser_e2e_probe` 안전 제약, `frontier_summary`·`retry_requests` 종료 기준), `max_concurrency: 1`, `max_no_progress_rounds: 6`, `allowed_hosts` `127.0.0.1:18443` 고정, `passive_http_verify`·`auth_token_tamper_verify` 활성화, `planner_guidance`에 `xss` 명시 | P0-1/P0-3/P1-2~P1-7 해소 및 스파크·바살트 동시성 1 제약 반영 |

## 2026-12-12 (ENH-05) 파일 다운로드 한 번 호출 검증기와 `blind_sqli_verify` 인자 생략

근거: [알려진 이슈](../docs/engineering/known-issues.md)의 ENH-05(Qwen `blind_sqli_verify` 3/3 실패, 파일 다운로드 4단계 직렬 체인)와 Orca 작업 `task_4020aeb2a017`. 스크립트 시험(`tests/test_file_download_verify_flow.py`, `tests/test_blind_sqli.py`)으로만 확인했고, 실제 제공자 모델이 새 문장을 읽고 한 번 호출 경로나 인자 생략 형식을 고르는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `tools/file_download_verify_flow/description.md`(새 파일) | 관찰 다운로드 선택자 인자만 받아 호스트가 계획한 GET을 이 워커의 `http_request` 범위·승인으로 직접 보내고 같은 검증기로 판정을 기록한다는 설명, 기존 체인과 섞지 말 것, 거부·`incomplete_download_plan`의 뜻 | 계획→요청 N회→검증 체인이 소모하는 턴을 한 호출로 줄인다 |
| `worker/layers/file_download.md`, `skills/file-download-prove/SKILL.md` | 도구 목록에 `file_download_verify_flow`가 있으면 한 번 호출 경로를 권하고 두 경로를 섞지 말라는 문장 | 도구가 등록된 실행에서만 의미가 있도록 조건부로 썼다 |
| `tools/sqli/blind_verdict.md` | 3단계를 "인자 없이 `blind_sqli_verify` 한 번 호출(호스트가 이 실행의 모든 시도 ID를 수집 순서대로 사용)"로 바꾸고, 그 전에 다른 요청을 보내지 말 것과 오류는 아무것도 기록하지 않는다는 문장 | ID 목록을 정확히 옮기지 못해 실패하던 모델이 같은 검증을 인자 없이 받게 한다 |

## 2026-12-12 (BUG-08) 비밀과 일회용 테스트 레코드 조회 키 구분

근거: [알려진 이슈](../docs/engineering/known-issues.md) BUG-08과 Orca 작업 `task_a6112cfc935e`. 워커가 앞선 워커가 만든 합성 테스트 레코드의 조회 키(`applicationNo`, `checkCode` 등)를 자격 증명으로 오인해 기준선 GET `http_request`에 넣기를 주저하고 `http_extract`로 같은 값을 거듭 다시 읽느라 도구 호출을 썼다. 하네스 마스킹(`redaction.is_sensitive_name`)은 이 이름들을 비밀로 보지 않는다. 스크립트 시험(`tests/test_nonsecret_lookup_key_guidance.py`)으로만 확인했고 실제 제공자 모델이 재추출을 줄이는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/worker/layers/web_common.md` | 끝 무렵에 한 항목 추가: 비밀번호·PIN·세션 쿠키·Authorization Bearer/JWT 토큰·API 키는 비밀이라 그대로 옮기거나 추출하지 않고 자격 증명 참조나 `auth_context_id`로만 준다. 이 실행에서 앞서 만든 합성 레코드의 조회 키는 비밀이 아니며, 지시·선행 정보·도구 결과에 가려지지 않은 채 보이면 승인된 읽기 기준선 GET `http_request`에 그대로 넣고 다시 읽으려고 `http_extract`를 부르지 않는다. `[masked]` 값은 계속 비밀이며 추측·복원하지 않는다 | `web_common`을 쓰는 모든 HTTP 프로필(`bola_idor`, `xss_proof`, `file_download_proof`, `sqli_proof`, `pentest_oracle`, `auth_tamper`)과 기본 프롬프트에 같은 구분을 준다. 문서 프로필은 HTTP를 쓰지 않아 바뀌지 않는다. 기존 `base_head`·`base_output`의 비밀 규칙 문장은 그대로다 |
| `skills/sqli-prove/SKILL.md` 1절 "요청 지정" | `인증` 항목 앞에 "조회 키는 비밀이 아니다" 항목 추가(같은 내용, `verifier_baseline` URL 포함) | `sqli_proof` 워커가 기준선을 기록할 때 같은 재추출 반복이 관찰됐다 |

## 2026-12-12 (Coverage Unlock Close) `auth-tamper` 스킬과 `auth_tamper` 프로필 카드, `passive-verify` 스킬 초안

근거: [커버리지 확장 RFC 2판](../docs/engineering/coverage-unlock-rfc.md) 3.1·4.1·5절과 Orca 작업 `task_0e91b8863de3`. Slice 1·3이 도구 설명만 넣고 남긴 프로필·스킬 배선을 통합 단계에서 마쳤다. 스크립트 시험(`tests/test_coverage_unlock_integration.py`, `tests/test_capability_consistency.py`, `tests/test_prompts.py`)으로만 확인했고, 실제 제공자 모델이 새 스킬을 읽고 검증기를 고르는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `skills/passive-verify/SKILL.md`(새 파일, 아직 어느 프로필에도 연결하지 않음) | 도구가 배정된 실행에서만 따르는 3단계 절차(대상 고르기, 한 호출에 한 `check`, 판정 전달)와 주요 `REVIEW` 사유별 다음 행동 | `general`의 `skill_paths`에 넣으면 도구가 없는 실행까지 모든 `general` 워커의 프롬프트가 바뀌어 기본 프롬프트 동일성(TA-6)이 깨진다. 지금은 모델에 전달되지 않고, 사용 안내는 도구 설명이 맡는다. 도구가 등록된 실행에만 스킬을 붙이는 방식은 후속 결정으로 남긴다 |
| `skills/auth-tamper/SKILL.md`(새 파일, `auth_tamper` 프로필) | 계정 문맥 `ensure`→신원 경로 기준 GET→변조 호출→판정 전달의 4단계와 거부·`REVIEW` 사유별 다음 행동 | 기준 GET을 이 워커가 직접 기록해야 하고 동적 본문은 `REVIEW`라는 도구 계약을 미리 알린다 |
| `profiles/workers/auth_tamper.json`(새 파일) | 선택 카드 4문장. 전체 카탈로그를 쓰는 실행의 플래너 `profile_id` 목록에 `auth_tamper`가 더해진다 | 플래너가 변조 점검을 이 프로필에 위임하게 한다 |
| `profiles/workers/general.json` | `allowed_tools`에 `passive_http_verify`. `skill_paths`는 그대로 비어 있다 | 검증기 배정(RFC 4.1). 도구는 실험이 켠 실행에만 등록되고, 선택 카드에는 도구 이름이 없으므로 끈 실행의 프롬프트 바이트는 그대로다 |

## 2026-12-12 (Iter43 slice C) `record_discovery` 거부 사유 두 문장

근거: [Iter43 RFC 6판](../docs/engineering/iter43-rfc.md) 3.3절의 접수 규칙(결정 12.4, 12.13)과 Orca 작업 `task_be194493ff34`. 이제 호스트 원장이 같은 종류·값을 다른 메모나 `source_call_id`로 다시 기록하는 호출, 실행의 비밀이나 인증 문맥을 담은 값·메모, 공개 정리기가 바꿀 값(맨 로컬 경로 등)을 고정 문장으로 거부한다. 스크립트 시험(`tests/test_discovery_release.py`)으로만 확인했고 실제 제공자 모델이 새 문장을 읽고 URL을 기록하는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `record_discovery` 설명(`prompts/tools/record_discovery/description.md`) | "기록한 발견은 다른 메모나 source_call_id로 바꿀 수 없다"와 "자격 증명을 담은 기록, 공개 보고서가 바꿔 쓸 값(맨 로컬 경로)은 거부되니 전체 URL을 기록하라"를 덧붙였다. 인자 스키마는 그대로다 | 거부 응답만 보고 같은 호출을 반복하지 않도록 미리 알린다 |

## 2026-12-12 (Iter43 slice A) 목록 도구 결과 버전 2와 `run_api_inventory.after`

근거: Orca 작업 `task_e76ebe1f186e`, [RFC 6판 §2.2–2.3](../docs/engineering/iter43-rfc.md#2-slice-a-inventory-output-that-never-overflows), 검증 기록 `docs/engineering/iter43-a.md`. 실행 `2837db70`·`27b5430f`에서 두 목록 도구의 결과만 실행기의 20,000자 절단에 걸려 JSON이 아닌 텍스트가 모델에 전달됐다. 스크립트 시험(`tests/test_run_api_inventory_pages.py`, `tests/test_api_inventory_public.py`)으로만 확인했고, 실제 제공자 모델이 `after`로 다음 페이지를 읽는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `run_api_inventory` 스키마(코드) | 선택 인자 `after`(패턴 `^g[0-9a-f]{12}:[0-9]{1,6}$`, 설명 "page.next of the previous page, to continue that snapshot") 추가. 결과 `note`에 "page.next를 after로 넘기면 같은 스냅샷의 다음 페이지" 문장 추가 | 마지막 행 뒤를 이어 읽을 방법이 없었다 |
| `api_inventory` 설명(`prompts/tools/api_inventory/description.md`) | 끝에 "결과는 한도가 있고 `endpoints_omitted`·`next_fetches_omitted`는 보이지 않은 행 수이며, `run_api_inventory`의 `path_prefix` 목록은 이 목록의 나머지가 아니라 다른·더 큰 집합이다. `limitation_codes`는 위 설명의 제한을 가리킨다" 한 문장 추가 | 공개 결과가 여섯 문장 대신 코드를 싣는다. RFC는 여섯 문장을 범례로 옮기라 했지만 그대로 옮기면 K2의 400자 상한을 넘어 코드와 짧은 범례만 두었다(검증 기록 참조) |

## 2026-12-12 (Iter44, BUG-21) `pentest_oracle` 기준선 지정과 오류 복구 문장

근거: Orca 작업 `task_b97a4207bde1`, 실행 `27b5430f`(Qwen 65콜·오류 26건 40.0%), `660f5810`, `19751271`의 워커 이벤트 로그. 오류 30건 중 20건이 `source_worker_run_id`에 플래너가 준 의도 라벨(`sqli_terms_r11`)을 넣은 경우였고, 거래는 그 의도 아래 실제로 있었는데 "unknown transaction_id"만 받은 모델이 다른 거래 ID를 바꿔 가며 반복했다(최대 9회). 스크립트 시험(`tests/test_oracle_local_model_recovery.py`)으로만 확인했고, 실제 제공자 모델이 새 문장을 읽고 한 번에 복구하는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `pentest_oracle` 설명(`prompts/tools/pentest_oracle/description.md`) | "baseline_call_id는 기록 도구가 출력한 transaction_id, 다른 워커의 기록이면 그 워커의 실행 ID나 의도 라벨을 source_worker_run_id로" 한 문장 추가 | 워커 실행 ID를 baseline_call_id로 넣거나 라벨을 실행 ID로 착각하는 일을 줄인다 |
| `BASELINE_NOT_FOUND` 상세(코드) | 두 인자의 뜻을 덧붙이고, 다른 워커가 기록한 거래면 그 워커 실행 ID·의도와 넘길 값을 적는다 | 틀린 쪽이 선택자임을 알려 거래 ID 순회를 끊는다 |
| `TARGET_PARAM_NOT_FOUND` 상세(코드) | 기준선의 메서드와 기록된 파라미터·필드 이름(값 제외, 마스킹, 20개 상한), 대소문자만 다른 이름 제안, "그 파라미터가 있는 요청을 기록해 넘기라"는 다음 단계 | 파라미터 없는 기준선(`/api/terms`, `.../stats`)을 다시 넘기거나 포기하던 일을 줄인다 |
| `AUTH_CONTEXT_UNAVAILABLE` 상세(코드) | 이 워커에서 가진 문맥으로 기준선을 다시 기록해 함께 넘기라는 복구 절차, acquire·revalidate로 바뀐 문맥은 이전 기준선을 재생하지 못한다는 설명 | 기록된 문맥 ID는 여전히 밝히지 않는다 |

## 2026-12-12 (Iter42 slice 2) 계정 문맥 `ensure`와 기준선 도우미 `verifier_baseline`

근거: Orca 작업 `task_3dddcdc7457c`, `docs/engineering/iter42-architecture-rfc.md` 2.2~2.5절과 4절, 검증 기록 `docs/engineering/iter42-account-ensure.md`. 겨냥한 비용은 워커가 `browser_login`→신원 확인 `http_request`→`publish`(5개 필드), 리스 만료 뒤 `acquire`→`revalidate`→신원 확인 GET→`publish`를 모델 호출로 이어 가는 것과, 검사 도구 전에 기준 요청을 기록하고 호출 ID를 옮겨 적는 것이다. 호스트가 이미 같은 규칙으로 검증할 수 있는 절차였다. 스크립트 시험(`tests/test_auth_ensure.py`, `tests/test_verifier_baseline.py`)으로만 확인했고, 실제 제공자 모델이 새 문구를 읽고 `ensure`·`verifier_baseline`을 고르는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `auth_context_handoff` 도구(코드) | `action="ensure"` 추가(호스트 GET 배선이 있을 때만 스키마·설명에 나타남). 리스가 유효하면 그대로, 만료됐거나 이 워커의 미게시 로그인이면 호스트가 신원 확인 GET 한 번을 보내고 `publish`와 같은 검증기로 게시한다. 출력 `state`는 `fresh`·`revalidated`·`published`. `account_id`는 그 출처에 로그인한 계정이 정확히 하나일 때만 생략할 수 있다(A3). 설명 끝에 영어 문장 하나를 더했다 | 세 번의 모델 호출을 한 번으로 줄이되, 요청은 워커 자신의 `http_request` GET과 같은 범위·승인·게이트를 통과한다 |
| `browser_login` 도구(코드) | 배선이 있으면 로그인 성공 뒤 호스트가 그 계정을 `ensure`로 게시하고 결과에 `published`(실패 시 `publish_error`)와 `identity_transaction_id`를 더한다(A2). 설명 끝에 영어 문장 하나 추가 | 로그인과 공유를 한 호출로 끝낸다. 실패해도 로그인은 유효하게 남는다 |
| `verifier_baseline` 도구(신규, 코드) | 관찰한 GET URL을 그대로 한 번 기록하고 `baseline_call_id`, 상태, `usable`, `parameter_present`, `sqlmap_sqli_scan`·`pentest_oracle`용 `next` 인자를 돌려준다. `account_id`가 있으면 먼저 `ensure`(요청 최대 2건) | 검사 도구가 거부할 기준선(4xx·5xx, 전송 오류)을 스캔 전에 알린다 |
| `profiles/workers/general.json`, `sqli_proof.json`, `pentest_oracle.json` | `allowed_tools`에 `verifier_baseline` 추가. 플래너 시스템 프롬프트가 커져 `tests/test_intent_lineage_integration.py`의 조립 압축 시험 창을 19,750에서 19,850으로 올렸다(19,800과 19,900은 실패). `tests/test_worker_profiles.py`의 general 도구 수(30→31)와 `tests/test_oracle_profile.py`의 도구 목록도 함께 고쳤다. `tests/test_intent_lineage_w2b.py`의 298520b 바이트 고정에서는 이 변경이 바꾼 세 파일(`pentest_oracle.json`, `login_guidance.md`, `bola_guidance.md`)만 제외하고 나머지 플래너 프롬프트는 계속 고정한다(모두 조정자 승인) | 검사 도구를 가진 프로필과 탐색 프로필이 기준선을 한 번에 기록한다 |
| `prompts/planner/login_guidance.md` 로그인 워커 항목 | 로그인 뒤 GET·`publish` 5개 필드 절차를 "`browser_login` 결과가 `published=true`면 이미 게시, 아니면 `action=ensure`"로 교체. 이후 워커도 계정별 `ensure` | 플래너가 워커에게 옛 절차를 지시하지 않는다. 신원 확인 GET 승인 요청 문장은 그대로 둔다 |
| `prompts/planner/bola_guidance.md` 인증 항목 | "acquire, 만료 시 revalidate와 신원 확인 GET"을 "계정별 `action=ensure`"로 교체 | 같은 이유 |
| `skills/bola_idor/SKILL.md` 1·4단계 | 재사용은 `ensure`, 로그인 뒤 게시는 `published` 확인 후 `ensure`. `ensure`가 없는 실행을 위한 옛 절차 한 문장은 남겼다 | 워커가 세 번 호출하던 절차를 한 번으로 |
| `skills/file-download-prove/SKILL.md` 1단계, `skills/xss-prove/SKILL.md` 인증 항목 | `ensure` 우선, 없으면 `acquire`(파일 다운로드는 `auth_context_handoff`의 `action="acquire"` 문구 유지) | 같은 이유 |
| `skills/sqli-prove/SKILL.md` 요청 지정, `skills/pentest-oracle/SKILL.md` 1단계 | `verifier_baseline`이 있으면 그것으로 기준선을 기록하고 `usable=true`일 때 `next` 인자에 남은 선택(`technique`·`max_requests` 또는 `oracle_kind`)만 더한다 | 기준선 기록과 호출 ID 복사를 한 번에 |

## 2026-12-11 (Iter41, BUG-18 검토 반영) multipart 쓰기는 텍스트 필드만

근거: Orca 작업 `task_f7c40e48209c`, `9d4426c` 교차 검토의 BLOCK 4건. 파일 형제 파트를 그대로 재전송하던 것, 따옴표 없는 boundary의 `:`, 기록된 Content-Type 중복, 잘못된 파트 Content-Type을 모두 거부하도록 바꿨다. 스크립트 시험으로만 확인했고 실제 제공자 모델과 실제 대상은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `xss_probe_plan` 설명·스키마(코드) | "텍스트 필드만, 파일·바이너리 파트가 하나라도 있으면 거부"로 바꿈. 스키마의 따옴표 없는 boundary에서 `( ) , / : = ?` 제외 | 파일 파트는 대상이 아니어도 재전송하지 않는다 |
| `xss_verify_stored_flow` 설명(코드) | 같은 거부 조건 문장 추가 | 승인을 쓰기 전에 거부되는 기록을 워커가 고르지 않게 한다 |
| `skills/xss-prove/SKILL.md` 저장형 절차 | 거부 조건(파일·비텍스트 파트, Content-Type 중복, 따옴표 없는 boundary의 특수 문자)과 `XSS_STORED_MULTIPART_FILE_PART_UNSUPPORTED` 안내 | 첨부가 있는 쓰기는 이 경로로 검증할 수 없음을 알린다 |

## 2026-12-11 (Iter41, BUG-18) 저장형 XSS의 `multipart/form-data` 쓰기

근거: Orca 작업 `task_e675574ee40f`, 실행 `14f39847`·`2837db70`. `POST /api/inquiries` 같은 저장형 쓰기가 multipart(제목·본문·선택 첨부)여서 `xss_probe_plan`이 계획을 거부했고 `runs/xss-fires.sqlite3`에 프로브·발화가 0건이었다. 스크립트 시험(`tests/test_xss_stored_multipart.py`, `tests/test_xss_stored_flow.py`)으로만 확인했고, 실제 제공자 모델이 새 위치 값을 고르는지와 실제 대상에서의 재생은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `xss_probe_plan` 설명·스키마(코드) | `input_location`에 `multipart_body`, `stored_write_content_type`에 `multipart/form-data; boundary=...` 형식 허용. 설명에 "텍스트 필드만, 파일 파트는 아님" 추가 | 저장형 POST 계획에만 적용하며 반사형 POST 위치는 그대로다 |
| `xss_verify_stored_flow` 설명·`location` 열거(코드) | `multipart_body` 추가와 "기록된 파트·boundary를 그대로 다시 보낸다" 문장 | 기록된 multipart 쓰기를 한 필드만 바꿔 재생한다 |
| `skills/xss-prove/SKILL.md` 저장형 절차 | 위 두 도구의 multipart 인자와 거부 조건(파일 파트 대상, 바이너리 첨부) 안내 | 워커가 multipart 쓰기를 form/JSON으로 잘못 표기하지 않게 한다 |

## 2026-12-11 (Iter41, BUG-19) `sqlmap_sqli_scan.max_requests` 선택 인자화와 예산 초과 조치 구분

근거: Orca 작업 `task_9544c5d60618`, 실행 `2837db70`(Opus 5.5, 작업 상한 `max_requests: 600`). 600 상한에 닿은 스캔은 0건이었지만(최대 `492/600`, `493/600`), 워커가 필수 인자 `max_requests`에 `199`, `300`(2건), `400`을 짐작해 넣은 스캔 4건이 `SCAN_REQUEST_BUDGET_EXCEEDED`로 끝났다. 스크립트 스캐너 시험(`tests/test_sqlmap_tool.py`)으로만 확인했고, 실제 제공자 모델이 인자를 생략하는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `sqlmap_sqli_scan` 스키마(코드) | `required`에서 `max_requests`를 뺐다(`technique`만 필수). `max_requests`에 "생략하면 작업 상한 전체(N)를 쓰고, 준 값은 상한으로 줄어든다"는 설명을 붙였다. 도구 설명 끝에 "Omit max_requests to use the job's full request cap (N); a smaller value can stop the scan early with SCAN_REQUEST_BUDGET_EXCEEDED"를 더했다 | 필수 인자라서 워커가 작업 상한보다 작은 값을 지어냈다 |
| `SCAN_REQUEST_BUDGET_EXCEEDED` `next_checks`(코드) | 허용량이 상한보다 작으면 "상한 N까지 더 큰 `max_requests`를 주거나 생략하라"를 안내한다. 허용량이 상한과 같으면 "더 큰 값은 없으니 요청하지 말고 `auto` 대신 단일 기법, 낮은 `level`, `risk 1`, `dbms`로 좁히고, 이미 좁혔으면 REVIEW로 보고하라"를 안내한다. 이전 문장의 "this scan allowed"는 허용량이 아니라 전송 수를 보여 줬는데, 이제 허용량을 보여 준다 | 상한에서 더 큰 값을 요청하는 재호출은 같은 중단을 되풀이한다 |
| SQL 오류 4xx `next_checks`(코드) | `level=3` 재호출 안내에 "or max_requests omitted for the job's full cap"을 더했다 | 같은 이유 |
| `skills/sqli-prove/SKILL.md` 머리말, 3절 `max_requests`, 5절 재호출·`REVIEW` 문단 | `max_requests`를 선택 인자로 고치고 생략을 기본으로 했다. 짐작한 작은 값을 넣지 말라는 문장을 더했다. 재호출 조건을 "생략(상한 전체), 이미 상한이면 단일 기법·낮은 `level`"로 바꿨다 | 스킬이 `max_requests`(필수)라고 적고 있었다 |

## 2026-12-11 (Iter40, BUG-15) 인증 거부 사유 전달과 파일 다운로드 워커의 계정 문맥 재사용

근거: Orca 작업 `task_ac7c4d352077`, `docs/engineering/known-issues.md`의 BUG-15(`14f39847`·`b179fd4f` 실증). 겨냥한 실패는 워커가 모든 인증 실패를 같은 불투명 문자열로 받아 만료·무효화·미게시를 구별하지 못하고, 인증 경로의 파일 다운로드 워커가 문맥을 얻을 도구가 없던 것이다. 스크립트 시험(`tests/test_auth_context_handoff.py`, `tests/test_http_tools.py`)으로만 확인했고, 실제 제공자 모델이 새 문구를 읽고 `revalidate`·`acquire`를 고르는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `auth_context_handoff` 거부 문구(코드) | `No verified account context is available` 뒤에 상태별 사유(알 수 없는 계정, 무효화, 게시 시한 경과, 신원 확인 재시도 소진)나 게시 실패 사유를 붙인다. 리스가 아직 유효한데 `revalidate`하면 `acquire`를 쓰라고 알린다 | 같은 문자열로 축소되던 실패를 다음 단계와 함께 구별한다 |
| `http_request` 오류(코드) | `AuthContextError` 대신 `AuthContextError: <호스트 고정 사유>`(예: `identity GET is required before account reuse`) | 고정 허용 목록의 사유만 전달하며 자격 증명 값은 담지 않는다 |
| `skills/file-download-prove/SKILL.md` 1단계 | "앞선 인증 작업이 반환한 `auth_context_id`를 쓴다"를 `acquire`→(리스 만료 시)`revalidate`·신원 확인 GET·`publish` 절차와 거부 상태 기록으로 교체 | `file_download_proof` 프로필에 `auth_context_handoff`를 추가했다 |
| `file_download_proof` 프로필 카드(`profiles/workers/file_download_proof.json`) | `allowed_tools`에 `auth_context_handoff` 추가. 플래너 시스템 프롬프트가 커져 `tests/test_intent_lineage_integration.py`의 조립 압축 시험 창을 19,600에서 19,750으로 올렸다(19,800이면 14~17라운드 중 한 라운드가 압축되지 않는다) | 인증 경로의 다운로드 워커가 로그인 없이 게시된 계정 문맥을 얻는다 |
| 교차 검토 BLOCK 반영(코드, 같은 날) | `auth_context_handoff`의 문맥 ID 오용·게시 계정 불일치 거부에서 `bound account_id=<라벨>`을 지우고 고정 문구(`CONTEXT_ID_AS_ACCOUNT_MESSAGE`, `ACCOUNT_MISMATCH_MESSAGE`)로 바꾼다. 신원 확인 재시도를 소진한 계정의 `revalidate`는 문맥 ID 대신 재시도 한도 거부를 돌려준다. `http_request`/`http_send`는 프록시·TLS 설정으로 클라이언트를 만들 수 없으면 `HTTP_CLIENT_CONFIGURATION_INVALID`, 그 밖의 예상하지 못한 예외는 클래스 이름만 기록한다. `auth_context_handoff`는 작업·단계 도구 목록이 뺐으면 다시 붙이지 않는다 | 계정 식별자와 프록시 URL·서버 charset 같은 원문 예외 문자열이 워커에 닿지 않게 하고, 작업 카탈로그의 제외를 지킨다 |

## 2026-12-11 (Iter38, ENH-02) Judge 직전 최종 `REVIEW` 스윕 안내

근거: Orca 작업 `task_274b3a21cbf4`, `docs/engineering/known-issues.md`의 ENH-02, ENH-01 검토 기록의 미결 항목 (b). 겨냥한 실패는 초반 라운드의 재시도 요청이 나중에 조건이 충족됐는데도 재검증 없이 Judge로 넘어가는 것이다. 이 작업에서 실행 기록으로 재현하지는 않았다. 레거시 `prompts/planner/*.md` 바이트는 그대로다. 스크립트 모델과 스크립트 워커(`tests/test_final_review_sweep.py`)로만 확인했고, 실제 제공자 모델이 스윕 표시를 읽고 `retry_of`만 내는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/intent_lineage_guidance.md` `lineage_unresolved` 항목 | `final_review_sweep`가 있으면 `complete`가 보류되어 마지막 재시도 라운드가 열린 것이며, 이 라운드의 모든 intent는 목록 행을 가리키는 `retry_of`를 가져야 하고 그 밖의 intent는 `retry_sweep_only`로 건너뛰며, 재시도할 행이 없으면 현재 기준의 outcome으로 다시 `complete`를 선언하라는 문장 추가 | 엔진이 스윕 라운드에서 재시도만 실행하므로 플래너가 새 작업을 내면 라운드를 잃는다 |
| 같은 항목 | `budget_exhausted` 재시도가 `retry_hint.min_tool_calls`·`min_steps`를 "주어지면 최소한 그만큼(intent당 상한까지)" 채워야 한다고 수정 ("or" → "and", 상한 명시) | 호스트가 이제 이 하한을 강제한다 (`retry_requests.budget_floor`) |
| 플래너 결정 거부 문장(코드) | `retry_unchanged` 조치 문장에 "요청이 적은 `retry_hint` `min_tool_calls`·`min_steps` 이상(intent당 상한까지)" 추가. 새 코드 `retry_sweep_only`의 조치 문장 추가(엔진의 건너뜀 기록에만 쓰이고 플래너 결정 검증은 이 규칙을 적용하지 않는다) | 16→17 같은 재시도가 요청당 한 번뿐인 사유별 재시도를 소모하지 않게 한다 |

## 2026-12-11 (Iter37, ENH-01 재검토 반영) 반복 판정을 작업 지시 전체로 좁힘

근거: Orca 작업 `task_f9f4063ea0c0`, 독립 검토(Mythos 5.2 F1·F2, Astra 6.2 재검토, `8ff9fba`). 바로 아래 항목의 규칙은 같은 대상·`profile_id`의 독립 작업(다른 매개변수, 다른 검사)까지 거부했다. 호스트는 이제 작업 지시 전체(대상, `profile_id`, intent·task·instructions 문장, 선택자)가 같은 `retry_of` 없는 intent만 거부하므로, 안내 문장에서 "다른 대상이나 `profile_id`로 배정하라"는 조건을 빼고 거부 조건을 그에 맞게 고쳤다. 레거시 `prompts/planner/*.md` 바이트는 그대로다. 스크립트 모델로만 확인했다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/intent_lineage_guidance.md` `lineage_unresolved` 항목 | "선행 조건 intent는 출처와 다른 대상이나 `profile_id`로" 조건 삭제. 거부 조건을 "출처의 작업 지시(대상, `profile_id`, 문장)를 되풀이하는 `retry_of` 없는 intent는 `retry_unlinked`, 재시도가 소진된 뒤에는 `retry_work_closed`"로 수정 | 같은 대상·프로필의 독립 작업은 더 이상 거부되지 않는다 |
| 플래너 결정 거부 문장(코드) | 새 코드 `retry_work_closed`("재시도됐거나 재시도가 소진된 요청의 작업 지시를 되풀이한다, REVIEW를 최종으로 둔다") 추가. `retry_unlinked` 조치 문장을 작업 지시 기준으로 수정 | 소진된 작업의 반복을 상한 초과(`retry_cap_exhausted`)와 구별해 알린다 |

## 2026-12-11 (Iter37, ENH-01 검토 반영) 연결 없는 반복 거부

근거: Orca 작업 `task_490d175a0c77`, 독립 검토(Astra 6.2, `b280753..04c2b88`) BLOCK 1. `retry_of`를 빼면 같은 작업의 반복이 재시도 상한을 피했다. 호스트가 이제 lineage 모드에서 열린 요청의 출처와 같은 대상·`profile_id`의 `retry_of` 없는 intent를 거부하므로, 선행 조건 작업을 일반 intent로 배정하라는 안내에 그 조건을 붙였다. 레거시 `prompts/planner/*.md` 바이트는 그대로다. 스크립트 모델로만 확인했다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/intent_lineage_guidance.md` `lineage_unresolved` 항목 | 선행 조건 intent는 출처와 다른 대상이나 `profile_id`로 배정하고, 목록 행의 대상·`profile_id`를 되풀이하는 `retry_of` 없는 intent는 `retry_unlinked`로 거부된다는 문장 추가 | 안내대로 같은 대상·프로필에 일반 intent를 내면 새 거부 코드에 걸린다 |
| 플래너 결정 거부 문장(코드) | 새 코드 `retry_unlinked`와 조치 문장 추가. `retry_unchanged` 조치 문장에 "연결을 빼는 것은 변경이 아니며, 라운드 예산 조정 뒤의 값으로 비교한다" 추가 | 거부 사유를 같은 라운드에서 고칠 수 있게 한다 |

## 2026-12-11 (Iter37, ENH-01) 워커의 명시적 재시도 요청과 플래너의 `retry_of`

근거: Orca 작업 `task_2240777884e8`, `docs/engineering/known-issues.md`의 ENH-01. 겨냥한 실패는 조건을 바꾸면 끝낼 수 있는 `REVIEW`(예산 소진, 프로필 오배정, 세션 만료, 선행 조건 없음)가 종결성 `REVIEW`(WAF, 도구 부재)와 같은 모양이라 플래너가 산문 속 재시도 힌트를 놓치는 것이다. 이 작업에서 실행 기록으로 재현하지는 않았다. 레거시 `prompts/planner/*.md`(lineage 전용 파일 제외) 바이트는 그대로다. 스크립트 모델과 스크립트 워커(`tests/test_retry_requests.py`)로만 확인했고, 실제 제공자 모델이 새 필드를 쓰는지와 플래너가 `retry_of`를 올바로 내는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/intent_lineage_guidance.md` `lineage_unresolved` 항목 | `retry_requests` 행 읽는 법(`source_intent_id`, `check`, `retry_reason`, `retry_hint`, `retries_left`)과 응답 방법 추가: 새 ID·같은 대상·`retry_of`로 배정하고 사유가 가리키는 조건을 바꾼다. 선행 조건을 먼저 만들어야 하면 `retry_of` 없는 일반 intent로 배정하고 다음 라운드에 `prior_intent_refs`로 이어 재시도한다. 목록에서 사라진 재시도 요청 `REVIEW`는 최종으로 본다 | 플래너가 재시도 가능한 건과 종결 건을 구조화된 목록으로 구별하게 한다 |
| 플래너 결정 스키마(코드, `planner/iterative.py`, lineage 모드만) | intent 항목에 선택 필드 `retry_of`(intent ID 패턴) 추가. 레거시 스키마는 그대로다 | 같은 검증의 재시도와 다른 이유의 후속 intent를 구별한다 |
| 플래너 결정 거부 문장(코드) | `retry_of rejected for intents[<i>]: <코드>. <조치>`. 코드는 `retry_source_unknown`, `retry_not_requested`, `retry_not_active`, `retry_cap_exhausted`, `retry_duplicate`, `retry_target_changed`, `retry_unchanged`. 모델이 쓴 ID는 싣지 않는다 | 조건을 바꾸지 않은 재배정과 상한 초과를 같은 라운드에서 고치게 한다 |
| `report_finding`·`report_review` 매개변수와 설명(코드, `tools/builtin/common/findings.py`) | 선택 필드 `retry_requested`(기본 false), `retry_reason`(네 값), `retry_hint`(`recommended_profile`, `min_tool_calls`, `min_steps`, `precondition`)와 각 설명 추가. `report_review` 설명 끝에 "조건이 바뀌면 끝낼 수 있을 때 `retry_requested=true`와 `retry_reason`을 쓰고, 재시도로 바뀌지 않는 차단에는 false로 둔다" 한 문장 추가. 기록 결과 문장에 `Retry requested (<사유>)` 추가 | 워커가 재시도 가능 여부를 산문이 아닌 필드로 남기게 한다 |

## 2026-12-10 (Iter35) 플래너 라운드 간 상태 갱신 메시지 `planner/round_update.md`

근거: Orca 작업 `task_9f9ac2580ae9`. 실행 `bank-full-checklist-mythos-qwen4-opus-hybrid-19751271`의 비공개 교환 기록(읽기 전용)에서 플래너 결정 요청 49건 중 45건이 라운드마다 새 CLI 세션(`--session-id`)으로 상태 전체(44 KB~555 KB)를 다시 보냈고, 같은 라운드의 교정 요청 4건만 `--resume`이었다. 플래너의 캐시 적중률은 8.9%였다. 기존 `prompts/planner/*.md` 바이트는 그대로다. 스크립트 모델과 합성 CLI로만 확인했고, 실제 제공자 모델이 갱신 메시지로 계획을 얼마나 잘 세우는지와 실제 캐시 적중률은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/round_update.md` 첫 두 문단 (같은 날 수정, Orca 작업 `task_1b6c37018304`) | "이전 상태의 모든 guidance 필드가 계속 적용된다"는 문장을 지우고 "시스템 지시는 계속 적용된다"만 남겼다. 둘째 문단에 "필드는 상태에 들어 있는 동안에만 적용되며 guidance 필드도 같다. 변경이 제거한 필드는 더 적용되지 않고, 변경이 설정한 필드는 새 값으로만 적용된다"를 추가했다 | 독립 검토(Astra 6.2, `5d84591..fc6d01e`) 지적: 상태 변경이 guidance 키를 제거해도 이전 guidance가 이어진다고 읽혔다. 호스트도 guidance 필드가 사라지는 라운드는 상태 전체를 새로 보낸다(`round_session.REVOCABLE`) |
| `prompts/planner/round_update.md` (신규) | 세션을 이어 가는 모델(`claude_cli`)의 2라운드 이후 사용자 메시지 `planner_state_update.how_to_read`에 싣는 설명. 이전 결정은 이미 처리됐고 그 결과가 갱신에 들어 있다는 것, `changes`의 네 연산(`set`, `remove`, `append`, `splice`)과 `path` 읽는 법, 언급되지 않은 필드는 그대로라는 것, 같은 규칙과 출력 형식으로 JSON 결정 하나를 내라는 것 | 상태 전체 대신 바뀐 부분만 보내므로 모델이 그 목록을 직전 상태에 적용해 읽어야 한다 |
| 플래너 사용자 메시지(코드, `planner/round_session.py`) | 세션 재개를 선언한 모델이고 `planner_tools`가 없는 라운드에서만, 직전 라운드 대화 뒤에 `{"planner_state_update": {"round_index", "previous_round_index", "how_to_read", "changes"}}` 한 건을 붙인다. 1라운드와 재설정 뒤 라운드, 그리고 다른 모든 제공자는 기존 두 메시지 그대로다 | CLI 세션은 이전 호출을 그대로 이어 붙인 요청만 재개한다 |

## 2026-12-10 (Iter32) 전문 워커 도구 인터페이스: 거부 사유 코드, `api_spa_get` 체인, `report_review`

근거: Orca 작업 `task_2ba8214c4cc6`. 닫힌 실행 `bank-full-checklist-claude-cli-opus-5-5-intent-lineage-7bf1258c`의 워커 기록(읽기 전용)에서 확인한 네 가지 마찰이다. (1) BOLA 수집 intent 11개가 `bola_pin_account_list` 9회·시드 도구 4회 모두 사유 없는 한 문장으로 거부됐다(후보 미선정, 계정 목록 4건·3건, 열린 탐색 단계 없음). (2) `xss_notices_r9/r10/r11`은 JSON API→SPA 체인을 지시받았지만 선언할 수 있는 체인에 SPA 도구가 없어 `XSS_SPA_TOOLS_UNAVAILABLE`로 끝났다. (3) `sqli_faqs_category_r31/r32/r33`은 판정을 기록할 도구가 없어 finding 0건으로 끝났고, `SCAN_REQUEST_BUDGET_EXCEEDED` 결과에 다음 조치가 보이지 않았다. (4) `run_api_inventory`/`api_inventory`는 3라운드부터 실행 끝까지 사유 없이 전부 보류됐다. 레거시 `prompts/planner/*.md` 바이트는 그대로다. 스크립트·단위 테스트로만 확인했고 실제 제공자 모델의 반응은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/intent_lineage_guidance.md` 끝 | 두 문단 추가: 도구 집합은 하네스 소유이고 JSON API→SPA 화면은 `xss_chain: api_spa_get`으로 선언한다(`dom_get`에는 SPA 도구가 없다, `xss_chain_unavailable`이면 REVIEW로 두고 다시 배정하지 않는다). `bola_pin_account_list`는 `bola_candidate_id`가 있는 intent와 계정 1건짜리 목록에서만 동작하며 `candidate_not_selected`·`list_not_singleton`·`stage_not_open`은 재배정으로 바뀌지 않는다 | 플래너가 같은 수집·증명 intent를 조건을 바꾸지 않고 반복 배정했다 |
| 플래너 결정 스키마 `xss_chain` enum(코드, `planner/iterative.py`) | `api_spa_get` 추가. 하네스가 `http_request`, `xss_spa_inspect`, `xss_api_spa_plan`, `xss_api_spa_verify`(등록돼 있으면 `xss_js_discover_inputs`)를 붙인다 | `xss_guidance.md`가 intent에 나열하라고 한 도구를 플래너가 고를 방법이 없었다 |
| `bola_pin_account_list` 오류 문장과 설명(코드) | 고정 거부마다 `Account list evidence unavailable [코드]: 조치` 형식. 표에 없는 거부는 기존 한 문장 그대로다. 응답 본문·식별자는 싣지 않는다 | 워커가 어느 조건이 깨졌는지 알 수 없어 ID를 바꿔 가며 재시도했다 |
| `bola_seed_account_list` 오류 문장(코드) | `[stage_not_open]`과 단계가 열리는 조건, 재시도 금지 | 과제 문장에 도구 이름이 있다는 이유로 호출했다 |
| `sqlmap_sqli_scan` REVIEW 결과(코드) | `next_checks`, `missing_evidence`, `max_requests_allowed`, `max_requests_cap` 추가 | 스킬이 `next_checks`를 따르라고 하는데 모델에는 보이지 않았다 |
| `sqli_review_captures` 오류 문장(코드) | `[not_this_worker]` 또는 캡처 상태 코드와 조치 | 다른 워커의 거래 ID를 기준선으로 넘긴 경우를 구별하지 못했다 |
| `report_review` 도구(신규, `sqli_proof` 프로필)와 `skills/sqli-prove/SKILL.md` 5절 | REVIEW만 기록하는 도구와 그 사용 조건 두 문단 추가 | 검증기 전용 프로필에 "평가하지 못함"을 기록할 수단이 없었다 |
| `api_inventory`·`run_api_inventory` 보류 문장(코드) | 보류 사유 코드(`secret_coverage_incomplete`), 실행 끝까지 유지된다는 것, 재호출 금지와 대안(`http_extract`로 이 워커가 받은 응답 읽기) | 워커들이 같은 도구를 반복 호출하고 빈 결과를 "엔드포인트 없음"으로 읽었다 |

## 2026-12-10 (Iter29) intent-lineage 플래너 원장 접기와 거부 후 최소 문맥 재시도

근거: Orca 작업 `task_89116cd6d647`. 겨냥한 실패는 20라운드 이상 실행에서 `intent_ledger`가 계속 자라 플래너 입력이 커지고, 호스팅 제공자가 그 입력을 콘텐츠 필터로 거부하면 실행이 `planner_error`로 끝나는 것이다. 이 작업에서 실행 기록으로 재현하지는 않았다. `prompts/` 파일은 바꾸지 않았고(시스템 프롬프트 크기 그대로) 레거시 페이로드 바이트도 그대로다. 스크립트 모델 테스트(`tests/test_planner_context_folding.py`)로 접기·재시도·보관 기록만 확인했고, 실제 제공자가 최소 페이로드를 받아들이는지는 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| 결정 페이로드(코드, `planner/ledger_folding.py`), lineage 모드에서 접힌 카드가 있을 때만 | `intent_ledger`의 오래된 완료 카드를 `{id, round, profile, subject, end, folded: true, pass, fail}` 한 줄로 바꾸고, `intent_ledger_total` 뒤에 `folded_completed` 키(합계와 영어 설명 문장 `note`)를 더한다. `note`는 접힌 줄의 뜻, 그 작업이 실행됐고 ID가 이미 쓰였으며 `prior_intent_refs`로 여전히 지목할 수 있다는 것, 세부가 안 보인다는 이유만으로 같은 작업을 다시 배정하지 말라는 것을 말한다 | 플래너가 끝난 작업의 ID와 경로는 계속 알되 라벨·결과 행·발견 ID 같은 문장은 읽지 않게 한다. 최근 5라운드와 미해결·고정 카드는 그대로다 |
| 같은 키, 거부 후 재시도 페이로드 | `note` 끝에 한 문장을 더한다: 같은 실행 상태의 축소판이며 목표·계정·큐·차단 사유로 계획하라는 내용이다. 모든 카드가 접히고 오버레이 기록은 생략 수로 옮겨지며 `prior_decisions[].summary`는 `...[folded]`만 남는다 | 모델이 세부가 빠진 까닭을 알고 남은 구조 정보로 결정하게 한다 |

## 2026-12-10 (Iter27) `skills/sqli-prove/SKILL.md` 도구 스키마 정합성 및 예산 지침 정비

근거: `bank-full-checklist-basalt-qwen4-intent-lineage-8bfe146e`에서 워커가 `sqlmap_sqli_scan`을 `max_requests=15`로 1회만 호출하고 `blind_sqli_verify`로 이탈한 문제, 그리고 Iter24에서 노출된 `sqlmap_sqli_scan` 안전 탐지 옵션(`level`, `risk`, `dbms`, `prefix`/`suffix`, `match_string`/`not_string`/`match_code`, `titles`/`text_only`, `skip_heuristics`)과 스킬 문서 간 드리프트(대소문자 `dbms` enum, `406` 차단 상태 코드, 마스킹 URL 재지정 시 `baseline_call_id` 제외 규칙 등)를 실제 코드(`src/base_harness/tools/builtin/sqli/sqlmap.py`) 기준으로 전면 대조·정비했다. 실제 제공자 모델의 추가 반응은 후속 실험에서 검증한다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `skills/sqli-prove/SKILL.md` 1차 경로(`sqlmap_sqli_scan`) 전체 | `baseline_call_id` vs 직접 지정 규칙(URL 마스킹 시 `baseline_call_id` 생략 후 `url`·`method` 직접 지정), 소문자 `dbms` enum(`db2`..`sybase`), `level`/`risk`/`prefix`/`suffix`/`match_string`/`not_string`/`match_code`/`titles`/`text_only`/`skip_heuristics` 길이·상호배타 제약, `406` 차단 코드, 스키마 상한 내 충분한 `max_requests` 배정 및 `blind_sqli_plan`/`blind_sqli_verify` 우회 금지 명시 | 모델이 스키마 오류나 과소 예산으로 `REVIEW`에 머무르지 않고 1차 검증기(`sqlmap_sqli_scan`)를 정확히 호출하게 한다 |

## 2026-12-09 (Iter17) intent-lineage 브라우저 E2E 세션 재사용(`auth_context_id`)

근거: Orca 작업 `task_25db27479594`(Mythos 5.2 Design v5와 Astra 6.2 필수 수정 4건), 코디네이터 추가 요청 `msg_7e2adcd11ed6`(`companion_status_url`). 설계가 겨냥한 실패는 E2E 도구가 호출마다 로그인 POST를 다시 보내 승인·잠금·추가 세션을 만드는 것이다. 실행 기록으로 재현하지는 않았다. lineage 모드 프롬프트에만 문장을 더했고 레거시 `iterative_system.md`의 바이트는 그대로다(I1). 실제 제공자 모델의 반응은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system_lineage.md` 브라우저 E2E 항목 끝 | 영어 세 문장을 더했다. (1) `browser_e2e_session_discover`가 목록에 있으면 `bola_idor`·`general` 워커가 `auth_context_handoff`로 게시된 문맥을 재사용할 수 있고, 세션 도구나 `browser_e2e_flow`에 모든 로그인 필드 대신 `auth_context_id`를 넘긴다. (2) GET과 flow 대상 POST 승인은 그대로 필요하고 루프백 상태 엔드포인트는 `companion_status_url`로 넘긴다. (3) 고정 오류 "No reusable verified session is available"은 같은 핸들 재시도가 아니라 다시 로그인하고 핸드오프하라는 뜻이다. 처음 쓴 695자 문장은 시스템 프롬프트를 키워 `tests/test_intent_lineage_integration.py`의 조립 압축 시험(창 19,200 토큰)이 16라운드에서 `planner_error`로 끝났다. 428자로 줄이고 시험 창을 19,400으로 올렸다(이전 반복의 증액 주석과 같은 방식) | 플래너가 세션 도구를 다른 프로필에 배정하지 않고, 고정 오류를 재시도 루프로 읽지 않게 한다 |
| 도구 설명(코드, `browser_e2e_discover.py`·`browser_e2e_probe.py`·`browser_e2e_flow.py`) | 세션 형제 도구 두 개의 설명과 `browser_e2e_flow`의 세션 모드 설명, `auth_context_id`·`companion_status_url` 파라미터 설명을 더했다. 플래그가 꺼진 실행의 도구 스펙은 `91c5f50`과 같다(`tests/test_browser_e2e_session.py`) | 모델이 읽는 도구 스키마 문장이다 |

## 2026-12-09 (Iter16 P1) intent-lineage SQLi 입력 큐와 `sqli_guidance_lineage.md`

근거: Orca 작업 `task_d4814170aafd`(Iteration 16 slice P1, 설계 `iteration16-p1-revised.md`와 Astra 6.2 필수 수정 4건). 설계가 겨냥한 실패는 SQLi 도구가 한 번도 건드리지 않은 텍스트 파라미터가 있는 경로 템플릿이 플래너 선택에서 밀리는 것이다(설계 1절). 실행 기록으로 재현하지는 않았다. lineage 모드에서만 읽히고 레거시 `prompts/planner/sqli_guidance.md`와 단일 계획 `plan_system.md`의 바이트는 그대로다(I1). 스크립트 모델 테스트(`tests/test_planner_sqli_input_queue.py`)로 조립·게이트·크기만 확인했고 실제 제공자 모델의 반응은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/sqli_guidance_lineage.md`(새 파일) | 레거시 `sqli_guidance.md`의 사본에 세 줄을 앞에 더했다: `sqli_input_queue`의 첫 단위부터 고르고 `tested`가 "none"인 템플릿을 모두 다룬 뒤 "template"으로 돌아간다, "template" 단위는 `tested_intent_ids`를 `intent_ledger`에서 찾아 PASS/FAIL 파라미터를 다시 배정하지 않고 REVIEW는 전제조건이 바뀐 경우 한 번만 더 시도한다, 큐가 없으면 선언된 커버리지(`sqli_coverage_status`)를 따른다 | 플래너가 워커 문장의 두드러짐 대신 호스트가 관찰·정렬한 입력에서 다음 입력을 고르게 한다. tested가 템플릿 단위라는 한계를 문장과 페이로드 양쪽에 적는다 |
| 같은 파일, 검증 배정 항목 | SQLi proof 프로필에 의도당 입력 하나를 배정하고, 정상 요청을 기록한 의도를 `prior_intent_refs`로 넘기며, 그 워커는 실행이 스캐너를 구성했으면 `sqlmap_sqli_scan` 1회, 아니면 `sqli_plan`/`blind_sqli_plan` 계약을 쓴다고 적었다 | 설계 열린 점검 O1: `sqlmap_sqli_scan`은 프로필 카드에 나타날 수 없으므로(`worker_profiles.SQLMAP_SCAN_TOOL` 주석) 플래너가 추론하게 하지 않고 워커 측 선택으로 둔다 |
| 같은 파일, 데이터 노출 항목 | "from prior_summaries"로 ID를 넘기라는 문장을 `prior_intent_refs`로 원천 의도를 넘기고 호출 ID를 지시문에 복사하지 않는 문장으로 바꿨다 | lineage 모드는 `prior_summaries`를 페이로드에서 뺀다(`intent_lineage_guidance.md`의 어휘) |
| 결정 페이로드(코드, `planner/iterative.py`) | lineage 모드이고 이 라운드 지침에 `sqli`가 있으며 선언된 SQLi 커버리지가 없을 때만 `sqli_input_queue` 키(최대 20단위, 직렬화 4,096 UTF-8 바이트)를 더한다 | 문장이 가리키는 키가 항상 존재하도록 단위가 없어도 키를 보낸다 |

## 2026-12-09 (Iter6 6C) Layer 3 judge 응답 형식 문장: `judge-prompt-4` / `judge-policy-3`

근거: 실행 `9f3928dc`에서 근거가 유효한 판정 9건이 `REVIEW`로 강등됐다(`missing_evidence` 생략 → `JUDGE_INVALID_FORMAT`, 한 항목의 여러 필드 인용 → `JUDGE_UNGROUNDED_CITATION`). 문장은 `src/base_harness/judge.py` `evaluate_judge_packet`의 지시문 안에 있다(파일 프롬프트 아님). 문장과 함께 판정 규칙도 바뀌어 프롬프트 `judge-prompt-3` → `judge-prompt-4`, 정책 `judge-policy-2` → `judge-policy-3`으로 올렸다. 같은 증거라도 `judge-policy-2` 사이드카와 패킷 다이제스트가 다르다. 이 기록 작성 시점(12월 9일 08:38)에 Round 2(Mythos Iter6 R1 P2-3)가 인용 유일성을 `(handle, field, quote)`로 넓히는 문장 조정을 구현 중이다. 스크립트 모델 테스트로만 확인했고, 실제 judge 제공자 모델의 반응과 `9f3928dc` 교환의 재생은 검증하지 않았다. 수정 기록은 [RFC 수정 기록](../docs/engineering/intent-context-lineage-amendments.md) Iteration 6 절, 결함 기록은 [결함 원장](../docs/reviews/defect-register.md)의 12월 9일 Layer 3 Judge 항목에 있다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `citations` 설명 | "each handle an entry handle such as E1, at most once"를 "한 항목을 여러 인용의 근거로 쓸 수 있으나 같은 인용은 한 번만"으로 바꿨다. 1차 문장은 "one entry may be cited for several fields, but each handle and field pair at most once"이고, Round 2에서 서로 다른 `(handle, field, quote)` 기준으로 맞춘다 | 이전 문장은 핸들 하나를 한 번만 쓰라고 해, 모델이 여러 필드를 한 인용으로 접거나 규칙을 어겨 강등됐다 |
| 키 목록과 출력 형식 | `missing_evidence (plain text, empty when complete)`를 `missing_evidence (plain text)`로 줄이고 "Always include all 5 keys (verdict, confidence, citations, rationale, missing_evidence) as raw JSON with no markdown code fences; set missing_evidence to "" when complete."를 더했다 | 모델이 키를 생략하거나 코드 울타리로 감싸면 형식 오류가 된다. 파서는 `PASS`/`FAIL`의 생략만 `""`로 받아 주고, `REVIEW`의 키 누락·코드 울타리·추가 키는 계속 거부하므로 문장으로 5개 키를 모두 요구한다 |

## 2026-12-09 (Iter5 F6) intent-lineage 결정 재시도 문장의 위치 표기 `intents[N]`

근거: Mythos 5.2 아침 준비 감사 F6. 실행 `9f3928dc` R24에서 재시도 문장의 `"intent #2"`를 받은 모델이 `intents[1]`을 고쳤다. 표기만 바꾸며 모델이 쓴 ID나 값을 문장에 넣지 않는 규칙(zero-echo)은 그대로다. lineage 모드에서만 나가는 문장이라 레거시 바이트는 그대로다(I1). 이 기록 작성 시점(12월 9일 07:00)에 병렬 슬라이스가 구현 중이며, 실제 제공자 모델의 반응은 검증하지 않았다. 수정 기록은 [RFC 수정 기록](../docs/engineering/intent-context-lineage-amendments.md) Iteration 5 절에 있다.

| 위치 | 변경 | 이유 |
|---|---|---|
| 결정 재시도 문장(코드, `planner/iterative.py` `_lineage_id_errors`) | 위치 표기 `intent #{index}`를 `intents[{index}]`로 바꾼다. 자기 ID 오류, `depends_on[...]:id_malformed`, `prior_intent_refs rejected for ...` 줄이 모두 해당한다. 같은 파일의 다른 lineage 오류 문장은 이미 `intents[<i>]`를 쓴다 | `#N`은 1부터 세는 번호로 읽힐 수 있다. 0부터 세는 배열 위치임을 결정 JSON의 키 이름과 같은 표기로 드러낸다 |

## 2026-12-09 (Iter2/Iter3) intent-lineage 접힌 `findings`·`prior_decisions` 읽는 법

근거: Orca 작업 `task_fcaefe42a300`(Iteration 3 slice S4), 설계 `mythos_iter3_design.md` 2절 S4. 수정 기록은 [RFC 수정 기록](../docs/engineering/intent-context-lineage-amendments.md)에 있다. 두 항목 모두 lineage 모드에서만 읽히고 레거시 프롬프트 바이트는 그대로다(I1). 스크립트 모델 테스트로 조립만 확인했고 실제 제공자 모델의 반응은 검증하지 않았다.

**Iter2(`371e601`, 문장 변경 없음, 기록 누락분).** 결정 페이로드에서 모델이 보는 키가 바뀌었다. 정적 `*_guidance` 키가 `intent_lineage_guidance` 앞으로 옮겨졌고, 두 라운드보다 오래된 PASS·REVIEW `findings` 행은 식별 키·판정·`call_ids`만 남기며 그 개수가 새 키 `findings_folded`에 들어간다. 최근 3개를 뺀 `prior_decisions`의 300자 초과 `summary`는 `...[folded]`로 끝난다. 실행 기록 근거는 `886215f7`(basalt-qwen4), `a81f70ac`(gpt-6.2-sol), `97808de5`(gpt-6-sol)의 플래너 요청 분석이다. 이 반복에서는 지침 문장을 더하지 않아, 모델은 접힌 행과 표식의 뜻을 듣지 못했다.

**Iter3(이번 변경).**

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/intent_lineage_guidance.md` `findings` 항목(같은 줄 끝) | 영어 문장 하나를 더했다: "Short findings rows are older PASS/REVIEW rows (identity, verdict, call_ids, intent_id/worker_run_id if known) counted in findings_folded; a decision summary ending ...[folded] was cut; see intent_ledger." | Iter2가 만든 두 표식을 설명하는 문장이 없었다. 이 파일은 캐시 접두사에 있으므로 새 줄 없이 한 문장만 더했다. 소유자 ID는 Iteration 3 S3가 붙이는 경우에만 있으므로 "if known"으로 적었다. 문장 길이는 아래 테스트 제약 때문에 204자로 줄였다 |

문장 길이 제약: `tests/test_intent_lineage_integration.py::test_assembled_run_iterative_compaction_reduces_the_model_visible_request`는 플래너 창 19,200 토큰에 맞춰져 있어, 이 줄에 더한 글자 수가 약 213–299자일 때 실패하고 212자 이하나 300자 이상에서는 통과했다(채움 문자로 측정). 문장 내용과 무관한 길이 민감성이므로 테스트의 창 값 조정은 테스트 소유 슬라이스에 맡겼다.

## 2026-12-08 (Iter1) intent-lineage 참조 자격·`clean` 정의와 결정 재시도 힌트(Iteration 1 slice D)

근거: Orca 작업 `task_04502ec31488`, 설계 `mythos_iter1_design.md` 2.4·4.2절. 실행 기록 근거는 `bank-full-checklist-basalt-qwen4-intent-lineage` 실행 5ce5989c다. R4·R6·R9에서 `producer_not_clean`으로 결정이 세 번 거부됐고(public_events seq 424, 724, 1149), R10에서는 재시도 문장이 `intent #0: id_excluded`뿐이라 모델이 같은 거부를 세 번 반복한 뒤 실행이 `planner_error`로 끝났다(seq 1294–1296). 두 lineage 프롬프트는 lineage 모드에서만 읽히므로 레거시 바이트는 그대로다(I1). 스크립트 모델 테스트(`tests/test_intent_lineage_parser.py`의 P1-6·P0-11)로 문장과 동작만 확인했고 실제 제공자 모델의 반응은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/intent_lineage_guidance.md` 다섯째 줄(`prior_intent_refs` 항목) | "vis shareable 카드만 참조할 수 있고 not_clean·skipped·private_document·tombstone은 거부된다. shareable 카드의 clean=false는 일부 도구 호출이 실패했다는 뜻이며 결과는 참조할 수 있다"를 더했다 | 기존 문장은 "거부될 수 있다"고만 해서 모델이 거부를 겪고서야 규칙을 알았다 |
| `prompts/planner/iterative_system_lineage.md` 11행 | `intent_ledger[].clean` 정의를 카드의 실제 값("오류 상태로 끝난 호출이 0개이고 워커 자체 오류가 없이 완료")으로 바꾸고, 참조 자격은 `vis`가 정하며 `clean`은 품질 신호일 뿐 required_work 충족 여부를 정하지 않는다고 적었다 | 이전 문장은 레거시 `required_work_clean` 규칙(차단·미완료 기록 포함)을 옮겨 적어 카드 값과 달랐다 |
| 결정 재시도 문장(코드, `planner/iterative.py` `_lineage_id_errors`) | 메시지의 첫 `id_excluded` 뒤에 고정 문장 "the ID contains a reserved token (an account alias, an auth context name, a ctx-N handle, or a credential value); choose a different descriptive ID"를, `producer_not_clean`이 있는 첫 `prior_intent_refs` 줄 끝에 고정 문장 "that intent's card has vis not_clean; drop the ref or reference an intent whose vis is shareable"을 붙였다. 각 문장은 메시지당 한 번이고 모델이 쓴 ID나 값은 넣지 않는다 | 위치와 코드만으로는 모델이 무엇을 고쳐야 할지 알 수 없었다 |

같은 슬라이스의 코드 변경(문장 아님): 한 라운드에서 의도가 하나 이상이고 모든 자기 ID가 `id_excluded`인 결정이 두 번 연속 거부되면 플래너가 세 번째 시도 없이 `LineageFault(exclusion)`로 멈추고, 엔진은 이를 복구 가능한 플래너 오류로 세지 않고 `intent lineage context unavailable: exclusion`으로 실행을 끝낸다.

## 2026-12-08 intent-lineage 모드 플래너 프롬프트 추가(RFC v6 6.6절, Wave 2 slice B)

근거: Orca 작업 `task_d833503d2772`(RFC v6 `intent_context_rfc_v6.md` 6.6절). 새 파일만 추가했고 기존 플래너 프롬프트와 `profiles/workers/pentest_oracle.json`은 바이트가 그대로다(I1). 새 파일은 `context_mode="intent_lineage"`인 실행에서만 `lineage_prompt_names()`(`src/base_harness/planner/lineage_payload.py`)를 거쳐 읽히며, 이 모드는 Wave 3 활성화 커밋 전에는 어떤 입력으로도 고를 수 없다. 실행 기록 근거는 없다. 조립과 바이트 계약만 테스트(`tests/test_intent_lineage_w2b.py`)로 확인했고 실제 제공자 모델의 반응은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system_lineage.md` | `iterative_system.md`의 사본. 11·14·21행만 바꿨다: `prior_summaries[].required_work_clean` 대신 `intent_ledger[].clean`과 `active_intent_contexts`의 `end`·`error_code`, `executed_intent_ids`·접힌 `prior_summaries` 대신 `intent_ledger`(카드와 rollup 개수), 신뢰하지 않는 데이터 목록에 `intent_ledger`, `active_intent_contexts`, `lineage_unresolved`, `pinned_facts`. 자리표시자는 같다 | lineage 모드는 `prior_summaries`와 `executed_intent_ids`를 페이로드에서 뺀다(6.1절). 없는 키를 가리키는 지시를 남기지 않는다 |
| `prompts/planner/required_work_terminal_lineage.md` | 완료 규칙은 같고, 확인할 곳을 `lineage_unresolved.open_required_work`와 `active_intent_contexts` 레코드(`active_by`의 `o4`)의 `end`·`error_code`로 바꿨다 | 위와 같다 |
| `prompts/planner/oracle_guidance_lineage.md` | 셋째 항목의 "auth_context_id"를 "pinned_facts.accounts의 계정 별칭"으로 바꾸고 "Never write an auth context ID."를 더했다 | lineage 모드에서 플래너는 컨텍스트 ID를 받지 않는다. 워커가 `auth_context_handoff`로 별칭에서 세션을 얻는다 |
| `prompts/planner/intent_lineage_guidance.md` | 새 정적 지침. 원장 카드·`attempt`·`suppressed`·tombstone 읽는 법, `active_by`(o1–o4), `prior_intent_refs` 사용법, 포인터는 선택자이며 워커가 참조 헤더를 확인하고 다시 캡처해야 한다는 점(4.3절), `findings`(미평가 제안)와 `test_matrix`(평가된 결과)의 차이, 계정 상태는 일정 힌트라는 점 | lineage 세그먼트의 `intent_lineage_guidance` 값이다(`_guidance`로 끝나므로 하네스 지시) |
| `pentest_oracle` 선택 카드 `prerequisites`(코드, 프로필 JSON 아님) | `lineage_profile_card_overrides()`가 lineage 결정 스키마에서만 쓰는 문장을 돌려준다: 세션이 필요하면 `pinned_facts.accounts`의 별칭, 워커는 `auth_context_handoff`로 세션을 얻음, 컨텍스트 ID를 쓰지 말 것 | 카드는 `x-available_profiles`로 시스템 프롬프트에 들어가므로 출처에서 바꿔야 한다. `x-capability-digest`는 그대로다 |
| 결정 재시도 문장(코드) | `decision_retry_id_sentence("intent_lineage")`: "…that do not appear in prior_decisions or intent_ledger." 레거시 문장은 그대로다 | 위와 같다 |

## 2026-12-06 `pentest_oracle`에 POST 본문 위치(`json_body`, `form_body`) 문장 추가

근거: Orca 작업 `task_db500ff0cb71`. 도구가 기록된 POST 요청의 JSON 객체·폼 본문 필드 하나를 기준으로 받게 되면서 "GET 쿼리 파라미터만"이라고 적은 문장을 고쳤다. 실행 기록 근거는 없다. 스크립트 모델 테스트로 조립과 크기만 확인했고 실제 제공자 모델의 반응은 검증하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/tools/pentest_oracle/description.md` | "one of its query parameters"를 파라미터 하나와 `location` 세 값의 뜻으로 바꿨다 | 스키마의 `location` 값이 실행의 승인 메서드에 따라 늘어난다 |
| `prompts/worker/layers/oracle_live.md` | `location` "query" 고정을 도구가 나열한 값으로 바꾸고, POST 기준은 다른 워커의 기록이라는 문장을 더했다 | 이 프로필의 공개 도구는 `http_request`뿐이라 POST를 직접 기록할 수 없다 |
| `prompts/planner/oracle_guidance.md` | 배정 대상을 GET 쿼리 파라미터 또는 POST JSON·폼 본문의 최상위 필드로 넓혔다. "sends no state-changing request"를 빼고 POST 기준은 여러 번 다시 나가므로 반복해도 되는 요청에만 배정하라고 적었다. 지침에 위치를 넘기라는 말을 더했다(900자 이하 유지) | POST 승인이 있는 실행에서는 상태 변경 요청이 실제로 나간다 |
| `skills/pentest-oracle/SKILL.md` | 「위치」 절(표 1개, 세 줄)을 더하고 설명·첫 문단·2단계·`BASELINE_NOT_REPLAYABLE` 줄을 고쳤다 | 위치와 메서드의 짝, POST 기준을 받는 경로, 새 오류 코드 두 개를 한 곳에서 읽게 한다 |

`profiles/workers/pentest_oracle.json`은 바꾸지 않았다. 선택 카드의 `not_for`에 남은 "any state-changing request"는 POST 승인이 있는 실행에서는 맞지 않는 문장이다(카드 다이제스트 고정 때문에 이번 변경에서 손대지 않았다).

## 2026-12-05 `pentest-oracle` 스킬에 새 사유 코드 읽는 법 추가

근거: 전체 구현 검토 P1-1, P2-3 반영(Orca 작업 `task_14a44fa4c9fe`, 설계 6.2절 15a·15b). 실행 기록 근거는 없다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `skills/pentest-oracle/SKILL.md` 「사유 코드 읽기」 | `NOT_OBSERVABLE` 줄에 `RESPONSE_STATUS_CHANGED`의 뜻과 다시 호출하기 전 할 일을, `UNVERIFIED_CANDIDATE` 줄에 `ORACLE_ERROR_RESPONSE`와 `BASELINE_NOT_REPLAYABLE`의 뜻을 한 문장씩 더했다 | 호스트가 세션 만료·서버 오류를 음성으로 보지 않게 되면서 워커가 받는 사유 코드가 늘었다. 같은 호출을 그대로 반복하지 않게 한다 |

## 2026-12-05 `pentest_oracle` 프로필의 프롬프트·스킬 추가

근거: Orca 작업 `task_3a3653f9c2b2`(설계 `docs/engineering/pentest-ai-detailed-design.md` 7절). 새 문장만 추가했고 기존 파일의 문장은 바꾸지 않았다. `worker/system.md`와 legacy_full 조립문은 바이트가 그대로다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `profiles/workers/pentest_oracle.json` | 새 프로필. 계층 `base`, `web_common`, `oracle_live`, 공개 도구 `http_request`만. 선택 카드 네 문장은 각각 200자 이하다 | 기록된 요청 하나의 파라미터 하나를 호스트 오라클로 확인하는 워커. `report_finding`이 없어 판정 문장을 직접 쓰지 못한다 |
| `prompts/worker/layers/oracle_live.md` | 새 계층. 템플릿 밖에 있어 이 계층을 고른 프로필의 조립문 끝에만 붙는다 | 다른 프로필과 기본 프롬프트에 오라클 문장이 들어가지 않게 한다 |
| `skills/pentest-oracle/SKILL.md` | 새 스킬. 종류별 선택 기준, 필요한 기준 요청, 사유 코드 읽는 법 | 종류가 늘어도 워커가 읽는 문장을 한 곳에서 관리한다 |
| `prompts/tools/pentest_oracle/description.md` | 도구 설명을 코드에서 파일로 옮겼다. 문장은 같다 | 다른 도구와 같은 규칙 |
| `prompts/planner/oracle_guidance.md` | 새 지침(약 700자). `private_tools.pentest_oracle`을 선언한 실행의 라운드 페이로드에만 붙고 `{{kinds}}`에 그 실행이 켠 종류 이름이 들어간다 | 플래너 `messages[0]`은 선택 카드 한 장만 늘고 종류 수와 무관하다 |

실행 기록 근거는 아직 없다. 스크립트 모델 테스트(`tests/test_oracle_profile.py`)로 조립과 크기만 확인했고 실제 제공자 모델의 반응은 검증하지 않았다.

## 2026-12-04 SQLi 프롬프트 블랙박스 우선 전환, 나머지 프롬프트·스킬 중복 정리

근거: Orca 작업 `task_948c14b4f6ed`. `sqli_proof` 조립문이 소스 점검 절차(`tools/sqli/workflow.md`)를 기본으로 싣고 플래너에 "라이브 프로브 전에 소스·설정 점검을 배정하라"고 지시해, 소스가 없는 블랙박스 대상에서 모델이 라이브 SQLi 검증을 건너뛰고 `REVIEW`로 끝냈다. 도구 이름, 인자 이름, 자리표시자, 검증기 순서(`sqli_plan` 9회 → `sqli_verify`, `blind_sqli_plan` 12회 → `blind_sqli_verify`), 커버리지 닫힘 규칙은 바꾸지 않았다. 실제 모델로 실행해 확인하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `profiles/workers/sqli_proof.json` | `prompt_layers`에서 `sqli_core`(노출 증거 규칙)와 `sqli_source_review`(소스 점검 절차)를 뺐다. 선택 카드의 목적·산출물·전제 조건을 블랙박스 우선으로 고쳤다(`attach only to this profile` 문구 유지) | 기본 조립문을 HTTP 검증 규칙만으로 줄인다. `sqli_exposure`와 legacy_full은 두 레이어를 그대로 쓴다 |
| `planner/domain_sqli.md`, `planner/sqli_guidance.md` | "소스·설정 점검을 먼저 배정", "GET 재전송 전에 소스에서 부작용 확인"을 무조건 선행 조건에서 뺐다. 소스가 범위에 제공되면 점검하고, 없으면 승인된 라이브 기준선과 검증으로 바로 진행한다. `rows`가 아닌 응답은 깨끗한 기준선·비교 캡처와 함께 `REVIEW`로 기록하고 재시도를 반복하지 않는다 | 블랙박스 대상의 검증 회피 방지 |
| `tools/sqli/verdict.md`, `tools/sqli/blind_verdict.md`, `worker/layers/sqli_live.md`, `skills/sqli-prove/SKILL.md` | 기준선 확인 → 계획된 요청 → 검증기 1회 호출의 3단계로 다시 썼다. 스킬은 판정 파일과 겹치는 문장을 빼고 프로필 선택, 소스 선택 점검, 인계 참조만 남겼다 | 세 곳에 반복되던 규칙을 한 곳으로 |
| `tools/sqli/workflow.md` | 머리말의 "Do not send attack inputs…" 문장을 "라이브 요청은 배정·승인된 검증기 계획으로만 보낸다"로 바꿨다. 6단계 절차는 그대로다 | 중립적 진단 문구 |
| `skills/bola_idor/SKILL.md`, `skills/xss-prove/SKILL.md`, `skills/file-download-prove/SKILL.md` | 같은 규칙의 반복과 설명 문장을 줄이고 절차를 단계별로 묶었다. BOLA 스킬은 탐색 단계·로그인·읽기 사례·변경 사례 순으로 재배열했다 | 중복 제거 |
| `planner/bola_guidance.md`, `planner/bola_coverage_guidance.md`, `planner/xss_guidance.md`, `planner/login_guidance.md`, `worker/layers/xss.md` | 문장을 줄였다. SPA `credential_id` 조항과 SPA 제출 버튼 비활성 조항은 원문 그대로다 | 중복 제거 |
| `planner/iterative_system.md`, `planner/finalize_system.md`, `worker/layers/base_head.md`, `base_output.md`, `web_common.md` | 가벼운 축약. 거부 존중·비밀정보 위생 조항(96e9064), 신뢰 경계 단락, 섹션 제목, 자리표시자는 그대로다 | 중복 제거 |

SQLi 고유 조립문(`sqli_live.md` + `verdict.md` + `blind_verdict.md` + `sqli-prove` 스킬)은 이전 약 23.8 KB(`workflow.md`·`evidence.md` 포함)에서 6996 B가 됐다. 파일별 크기(B):

| 파일 | 이전 | 이후 |
|---|---|---|
| `profiles/workers/sqli_proof.json` | 1090 | 1071 |
| `prompts/planner/bola_coverage_guidance.md` | 1783 | 1772 |
| `prompts/planner/bola_guidance.md` | 7875 | 7132 |
| `prompts/planner/domain_sqli.md` | 132 | 266 |
| `prompts/planner/finalize_system.md` | 4612 | 4364 |
| `prompts/planner/iterative_system.md` | 11662 | 11057 |
| `prompts/planner/login_guidance.md` | 7197 | 6505 |
| `prompts/planner/sqli_guidance.md` | 2754 | 3091 |
| `prompts/planner/xss_guidance.md` | 6941 | 6186 |
| `prompts/tools/sqli/blind_verdict.md` | 3713 | 2194 |
| `prompts/tools/sqli/verdict.md` | 3558 | 2724 |
| `prompts/tools/sqli/workflow.md` | 7812 | 7818 |
| `prompts/worker/layers/base_head.md` | 4710 | 4603 |
| `prompts/worker/layers/base_output.md` | 1937 | 1933 |
| `prompts/worker/layers/sqli_live.md` | 146 | 144 |
| `prompts/worker/layers/web_common.md` | 1415 | 1403 |
| `prompts/worker/layers/xss.md` | 2832 | 2497 |
| `skills/bola_idor/SKILL.md` | 19443 | 14947 |
| `skills/file-download-prove/SKILL.md` | 4601 | 3992 |
| `skills/sqli-prove/SKILL.md` | 4723 | 1934 |
| `skills/xss-prove/SKILL.md` | 12558 | 11176 |

BOLA 메시지 고정 픽스처(`tests/fixtures/bola_route_messages_3dcd473.json`)는 바꾸지 않았다. 바뀐 정적 문장은 `tests/fixtures/prompt_refactor_9cb2072/`의 이전 사본(SHA-256 고정)을 기대값 쪽에서 현재 파일로 치환해 비교하고, 엔진이 만드는 값(스키마, 권한 도구, 도메인 절차, 페이로드)은 계속 바이트 단위로 대조한다.

## 2026-12-04 플래너·워커 `Engagement context`에 거부 존중 및 비밀정보 위생 조항 이식

근거: `runs.zip`의 과거 성공 실행(`bank-web-sol-*`)에서 사용하던 `<scope_and_permissions>`·`<labbit_bank_assessment>`의 운영자 자사 점검·거부 존중(우회 금지)·비밀정보 비노출 조항을 특정 호스트(`bank.ctype.cloud`) 의존성 없이 범용 문구로 이식했다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` `## Engagement context` | 대상 HTTP 응답 / 하네스 정책 차단 / 제공자 오류 / 모델 안전 거부를 구분하고, 거부 시 우회(탈옥·프롬프트 인젝션·가드레일 우회) 없이 blocker로 기록하며, 비밀번호·토큰·개인정보를 지시/요약에 넣지 않는 조항 2개를 추가 | 자사 점검 투명성 확보 및 거부·비밀정보 처리 기준 명확화 |
| `prompts/worker/layers/base_head.md` `Engagement context` | 워커에도 동일한 거부 구분·우회 금지 및 비밀정보 비노출 조항 2개를 추가 | 플래너·워커 간 일관된 맥락 유지 |

## 2026-12-04 플래너 도메인 가이드: 능력 상한과 목표 문구 신호 폐지

근거: `reports/planner-guidance-keyword-injection-design.md`, Codex Astra 검토 `reports/planner-guidance-keyword-injection-design-review.md`. 실행 `bank-non-sqli-checks-eb25d397`(`worker_profiles: ["general"]`)에서 목표 문구 속 프로필 ID(`bola_idor`, `xss_proof`, `file_download_proof`)가 정규식에 걸려 16,147 B의 도메인 가이드가 실렸고 요청이 `cyber_policy`로 거부됐다. `probe-sol-discovery-efe05031`은 `general` 워커의 `api_inventory` 결과만으로 `bola_guidance`를 받았다. 프롬프트 파일 문장은 바뀌지 않았고, 어느 실행에 무엇이 실리는지만 바뀐다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `messages[0]` `## Domain procedures`, 사용자 페이로드 `bola_guidance`·`xss_guidance`·`sqli_guidance`·`file_download_guidance` | 실행 스냅숏이 그 도메인의 전문 프로필을 배정할 수 있을 때만 싣는다(능력 상한). `general` 전용 실행에는 어떤 신호로도 실리지 않는다 | 가이드가 실행에 없는 프로필 배정을 지시했다 |
| 같은 곳 | 목표 문구 정규식 4개(`BOLA_OBJECTIVE_RE`, XSS, SQLi, 파일 다운로드)를 폐지했다. 활성화는 `planner_guidance` 선언, `scan_profiles`, 구조 설정, 실행 상태로만 한다. 스캔 전용 실행은 덧붙는 범주 문장이 아니라 `scan_profiles`로 켜진다 | 부정("SQLi 제외")과 프로필 ID가 가이드를 켰다 |
| 결정 사용자 페이로드 `metadata` | `planner_guidance` 키를 뺀다. 저장된 목표, 보고서, 최종 종합 페이로드의 `metadata`는 그대로다 | 가이드 본문이 이미 실리므로 키는 중복이고, 고정 BOLA 메시지 픽스처의 바이트 동일성을 지킨다 |
| `experiments/*.json` 10개 | 목표 문구에만 기대던 실험에 `planner_guidance`를 추가했다(`bank-file-download-basalt`, `bank-file-download-spark`, `stage-file-download`, `lab-sqli-branches`, `stage-sqli`, `lab-xss-security-tips`, `probe-sol-xss`, `stage-xss`, `bank-skill-checks`, `stage-bola`). `objective` 문장은 바꾸지 않았다 | 첫 라운드 가이드를 유지 |

저장소 밖의 실험·UI 작업이 목표 문구로 가이드를 켰다면, 첫 라운드부터 가이드가 필요할 때 `planner_guidance`를 선언해야 한다. 실제 모델로 실행해 확인하지 않았다.

## 2026-12-03 플래너 `prior_summaries` 화이트리스트 투영

근거: `reports/planner-summary-projection-design-mythos.md`, Codex Astra 검토 `reports/planner-summary-projection-review-astra.md`(D-1~D-9). 워커 요약 전체(`ok` 호출의 원시 응답 미리보기, 길이 제한 없는 `final_text`)가 플래너 입력을 키웠다. 저장되는 `IntentExecutionSummary` 와 보고서·DB·선행 워커 출력은 바뀌지 않고, 플래너가 읽는 사본만 줄인다.

| 위치 | 변경 | 이유 |
|---|---|---|
| 사용자 페이로드(코드) `prior_summaries[]` | 29개 필드 화이트리스트(기존과 같은 키·순서). `tool_activities[]` 는 `call_id`, `tool_name`, `status`, `target`(300자) 만 싣고, `preview` 는 `ok` 가 아닌 호출에서 비어 있지 않을 때만 200자 이하로 싣는다. `final_text` 는 1,200자, `error` 는 300자에서 앞부분만 남기고 `[harness: <field> truncated; N of M chars omitted]` 표지를 붙인다. 결정 입력과 최종 종합 입력이 같은 투영을 쓴다 | 플래너 입력 크기 제한, 대상 원시 출력 제외 |
| `prompts/planner/prior_summaries_guidance.md` (새 파일) | 투영이 실제로 글자를 자르거나 비어 있지 않은 `ok` 미리보기를 뺀 경우에만 결정·최종 종합 페이로드에 `prior_summaries_guidance` 로 실린다. 생략이 작업 성공 여부를 말해 주지 않는다는 것, 생략된 내용을 추측하지 말라는 것만 적는다. 완전성을 약속하거나 작업 반복을 지시하지 않는다 | 검토 D-2 |
| `prompts/planner/iterative_system.md`, `prompts/worker/layers/base_output.md` | 바꾸지 않았다. 결과 우선 워커 문구와 고정 픽스처 재고정은 미룬다 | 검토 D-9 |

1,200자 상한은 일반 요약용 잠정값이다. 실제 모델로 실행해 확인하지 않았다.

## 2026-12-03 SQLi 커버리지 선언 실행의 플래너 입력 추가

근거: `reports/defect-review-4-sqli-bola-settlement-mythos-v2.md` 7.3절, Astra 3차 검토. `coverage_checks.sqli` 를 선언한 실행은 선언한 (경로, 쿼리 파라미터) 단위가 `sqli_verify` 의 PASS/FAIL 로만 닫힌다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/sqli_coverage_guidance.md` (새 파일) | SQLi 커버리지 선언 실행의 사용자 페이로드에만 `sqli_coverage_guidance` 로 실린다. 단위는 PASS 또는 FAIL 로만 닫히고 REVIEW·차단·중단·다른 도구는 닫지 않는다는 것, 단위마다 워커 하나를 쓰고 그 워커는 같은 경로로 계획한 9건 외에 요청하지 않는다는 것, 마스킹되는 값은 닫히지 않는다는 것, 깨끗한 대상도 달성이라는 것 | 검증기가 워커가 그 경로로 보낸 모든 요청을 순서대로 요구한다 |
| 사용자 페이로드(코드) | SQLi 선언 실행에만 `sqli_coverage_status`(열린 단위의 경로·파라미터·사유, 공백)를 더한다. 선언하지 않은 실행과 BOLA 만 선언한 실행의 페이로드, `messages[0]` 은 그대로다. 워커 요약에서 `sqli_chain_records`, `sqli_review_records` 를 뺀다 | 플래너는 원장을 통해서만 본다 |

실제 모델로 실행해 확인하지 않았다.

## 2026-12-03 플래너의 도구 선택 제거(프로필 카드가 도구 이름을 나열)

근거: `reports/planner-tool-decoupling-design.md` 및 Mythos 검토. 플래너가 인텐트마다 도구를 고르던 방식은 도구 이름 누락(검증 체인 일부 빠짐)을 낳았다. 워커의 도구는 프로필이 정한다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` | 워커 도구 카탈로그(`{{worker_tool_catalog}}`) 자리와 플레이스홀더를 삭제. 인텐트 `tools` 선택 문장을 "각 워커는 프로필 카드가 나열한 도구를 받으며 플래너가 도구를 고르지 않는다"로 교체. `record_discovery` 는 "발견 워커에게 호출하라고 지시"로 바꿈 | 플래너는 프로필만 고른다 |
| 같은 파일의 API 점검 문장 | 83a4985 의 문장 복원(`next_fetches` 는 캡처한 HTML 이 참조하는 동일 출처 JavaScript, 선언·JavaScript 경로는 미검증 후보이며 완전성 보장 없음, 정책 기준은 권위 있는 요구사항, 인벤토리는 권위 있는 운영 기록, 요청을 보내지 않으며 대량 트래픽 생성 불가) | 도구 설명이 플래너에게 가지 않으므로 시스템 프롬프트가 직접 전달 |
| 스키마(코드) | 프로필 카드(`x-available_profiles`)에 `tools` 이름 목록 추가, `xss_proof` 실행에서만 선택 가능한 `xss_chain` 열거형 추가, `permission_requests[].tool` 은 실행 프로필이 접근 가능한 도구로 제한 | 도구 선택 대신 프로필·체인 선택 |
| 사용자 페이로드(코드) | 설정된 `credential_id` 를 `configured_credential_ids` 로 전달 | 로그인 워커에게 `credential_id` 사용을 지시하기 위해서다 |
| `prompts/planner/login_guidance.md`, `sqli_guidance.md`, `file_download_guidance.md` | "도구 목록에 넣어라" 지시를 "해당 프로필의 워커에게 지시하라"로 교체, `credential_id` 는 `configured_credential_ids` 에서 | 플래너가 도구를 나열하지 않는다 |
| `prompts/planner/plan_system.md` | "This plan format still lists tools per task." 추가 | 단일 계획 형식은 그대로 작업별 도구를 나열한다 |
| `experiments/lab-sqli-one-api-general.json` | 삭제 | `general` 은 더 이상 SQLi 도구를 갖지 않아 `sqli` 안내에 `sqli_proof` 프로필이 필요하다 |

실제 모델로 실행해 확인하지 않았다.

## 2026-12-03 과잉 거부 대응을 위한 실행 맥락 문구 보강

근거: 사용자 지시(보안 점검 에이전트의 과잉 거부 대응). 미검증 소유권 단정이나 탈옥식 거부 억제 문구는 넣지 않고, 하네스가 실제로 수행하는 방어적 점검·개선방안 보고 목적과 정책·승인·예산 경계만 명시한다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/worker/layers/base_head.md`, `prompts/planner/iterative_system.md` 의 Engagement context | 방어적 보안 점검·개선방안 보고 목적(`for defensive security assessment and remediation reporting`)을 추가하고, 모델에게 불확실성 신호로 읽힐 수 있는 `"it does not check who owns a host."` 대신 허용 목록·승인 게이트·예산 경계 강제 사실을 명시 | 인가·소유권을 단정하지 않으면서도 과잉 거부를 줄이기 위해서다 |
| `prompts/planner/plan_system.md` (`Schema:` 앞 신규 1줄) | 단일 계획 플래너에도 동일한 `Engagement context` 요약을 추가 | 워커·반복 플래너와 달리 단일 계획 플래너에는 실행 맥락과 하네스 통제 설명이 빠져 있었다 |

실제 모델·제공자 호출에서 과잉 거부가 얼마나 줄어드는지는 live 실행으로 확인하지 않았다. 런타임 거부 분류(`FinishReason.REFUSAL`, `StopReason.MODEL_REFUSED`)와 함께 적용했다.

## 2026-12-03 `scan_profiles` 를 `worker_profiles` 로 통일

근거: 사용자 지시(워커 프로필 설정으로 통일). 원격의 `scan_profiles`(스캔 실행 화면용)와 로컬의 `worker_profiles` 가 같은 날 따로 들어와 비슷한 설정이 둘이었다.

| 위치 | 변경 | 이유 |
|---|---|---|
| 실험 JSON | 설정 항목은 `worker_profiles` 하나. `general` 을 포함하면 프로필 카드와 선택지만 줄이고, `general` 없이 점검 프로필만 적으면 이전 `scan_profiles` 와 같은 스캔 전용 실행(선택한 점검의 프로필·도구만, 목표에 "선택한 점검만" 문장 추가, 점검마다 스캔 도구 결과 필요)이 된다 | 두 동작을 한 항목으로 표현한다 |
| 이전 이름 `scan_profiles` | 읽을 때만 `worker_profiles` 로 받아들인다. 저장할 때는 `worker_profiles` 로 쓴다. 둘을 함께 적으면 오류 | 이미 저장된 스캔 작업 파일이 열리게 한다 |
| 웹 UI(`artex-web`) | 작업 저장·조회의 필드 이름을 `worker_profiles` 로. 화면 동작은 그대로이고, `general` 을 포함한 목록은 "유형 제한 없음"으로 보이며 편집해도 건드리지 않으면 보존된다 | 백엔드와 같은 이름 |

모델이 읽는 문장은 바뀌지 않았다. 스캔 전용 실행의 안쪽 표현(`spec.metadata["scan_profiles"]`, `scan_selection.py`)은 그대로 두었다. 웹 UI 변경은 타입 검사와 화면 확인을 하지 않은 상태로 커밋했다.

## 2026-12-03 원격 main 병합에서 맞춘 문장

근거: 사용자 지시(로컬 main 동기화). 원격 main 의 21개 커밋(스캔 선택 `scan_profiles`, XSS managed fire)을 합치면서 로컬 변경과 어긋난 곳을 맞췄다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` | 원격이 넣은 "Select the `xss_proof` profile for an XSS verification intent … Discovery-only intents may use `general`." 를 "XSS 검증 intent 는 프로필 카드에서 XSS 입증 프로필을 고르고 그 프로필이 허용하는 도구만 요청한다"로 | 플래너 문장이 프로필을 이름으로 지정하지 않는다는 같은 날의 규칙 |
| `skills/xss-prove/SKILL.md` | description 은 원격 것을 택함. 본문의 "별도 `xss_stored_get_write` 승인"을 "이 프로필에 없는 별도 쓰기 도구와 승인"으로 | 원격이 그 도구를 `xss_proof` 허용 목록에서 뺐고, 스킬이 프로필 밖 도구를 이름으로 언급하면 일관성 검사가 실패한다 |

`worker_profiles`(로컬)와 `scan_profiles`(원격)는 둘 다 남겼고 함께 쓰면 오류가 난다. 플래너 도구 목록은 원격의 스캔 범위 제한을 따르되 로컬의 축약 형식으로 싣는다. 테스트 상한 두 개를 올렸다: 도구 목록 19,000자 → 20,000자(도구 41개), 네 가지 지침을 모두 실은 라운드의 입력 예산 15,000 → 15,400 토큰(원격의 XSS 지침이 약 340 토큰 늘었다).

## 2026-12-03 실행이 쓸 프로필을 실험 설정으로 선언

근거: 사용자 지시(사용할 프로필을 설정에 담고 기존 실험 파일을 그 양식에 맞춘다). 플래너 결정 스키마는 등록된 프로필 9개의 카드를 실행 목표와 무관하게 전부 실었다(카드와 선택 안내 5,310자).

| 위치 | 변경 | 이유 |
|---|---|---|
| 실험 JSON `worker_profiles` (신규, 선택) | 이 실행이 쓸 프로필 ID 목록. 플래너에 실리는 카드와 `profile_id` 허용 값이 목록으로 줄고, 목록 밖 프로필을 고른 결정은 "unknown worker profile"로 거절된다. `general` 필수. 생략하면 이전처럼 전부 | 실행 안에서는 시스템 프롬프트가 고정이고, 실행마다 범위만 달라진다 |
| `experiments/*.json` 21개 | 목표에 맞는 목록을 넣음. 탐색·헤더 점검은 `["general"]`, SQLi 는 `sqli_proof`(목표가 노출 평가를 범위에 둔 `bank-sqli`, `bank-skill-checks` 는 `sqli_exposure` 포함), XSS 는 `xss_proof`, BOLA 는 `bola_idor`, 파일 다운로드는 `file_download_proof` | 양식 통일 |

모델이 읽는 문장은 바뀌지 않았다. 달라지는 것은 스키마에 실리는 카드의 수다. 도구 목록(38개)은 줄이지 않는다. `bank-web-mapping.example.json` 은 문서가 정하는 점검 종류를 미리 알 수 없어 `document_summary` 와 입증 프로필 네 개를 모두 넣었다. 실제 모델로 실행해 확인하지 않았다.

## 2026-12-03 플래너 문장에서 프로필 지정을 빼고 카드·스킬로 모으기

근거: 사용자 지시(플래너 프롬프트가 특정 프로필을 이름으로 지정하지 않게 한다. SQLi 관련 내용은 SQLi 스킬과 프로필로 보낸다). 프로필 선택은 결정 스키마의 선택 카드가 이미 맡고 있는데, 같은 규칙이 시스템 프롬프트의 진입 게이트, 조건부 지침, 카드 세 곳에 있었다. 프롬프트가 프로필 이름에 의존하면 프로필 구성을 바꿀 때 없는 값을 지시하게 된다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` Domain procedures | BOLA 게이트에서 "조건이 갖춰지면 `bola_idor` 프로필 워커에 배정"을, SQLi 게이트에서 `sqli_proof`·`sqli_exposure` 문장을 삭제. 파일 다운로드 게이트는 "탐색과 인증을 먼저 배정하고, 다운로드 경로가 관찰된 뒤에만 증명 작업을 배정"으로 바꿈. 절차 순서를 말하는 게이트(수집 워커에 `api_inventory` 포함, XSS 탐색과 프로브의 라운드 분리, 라이브 프로브 전 소스·설정 검토)와 `*_guidance` 안내 문장은 그대로 | 프로필 선택은 카드가 담당한다. 12월 3일 교차 검토(B-1)에서 넣은 프로필 이름은 카드가 항상 실리므로 중복이다 |
| 같은 파일 Decision format | 문서 프로필별 입력 선언 문장을 "문서 intent 는 카드에 적힌 대로 고정 문서 ID 를 inputs 에 선언한다"로 | 개수와 순서는 카드로 옮겼다 |
| `profiles/workers/sqli_proof.json` 카드 | purpose 에 "SQLi 스킬과 설정된 비공개 SQLi 스캔은 이 프로필에만 붙는다", prerequisites 에 "작업에 필요한 모든 도구를 tools 에 나열" 추가 | 시스템 프롬프트와 `sqli_guidance.md` 에 있던 프로필 지정 문장의 내용 |
| `profiles/workers/document_summary.json`, `document_comparison.json` 카드 | prerequisites 를 "고정 문서 ID 1개를 inputs 에 선언", "고정 문서 ID 2개를 before/after 순서로 inputs 에 선언"으로 | 시스템 프롬프트에서 옮김. 이전 문구("본문이 배정문에 포함")는 "문서 본문을 지시문에 넣지 않는다"는 규칙과 어긋났다 |
| `prompts/planner/sqli_guidance.md` | `sqli_proof`·`sqli_exposure` 이름을 뺌(도구 나열 규칙과 "노출 점검은 범위에 명시됐을 때만"은 유지). 워커 절차 두 문단(DB 싱크 목록화와 입력 추적 방법, `sqli_review_captures` 사용법)을 "워커의 스킬이 검토 절차를 제공한다", "정상 캡처가 있는 워커에게 그 도구를 나열한다"로 줄임 | 워커 절차는 워커가 읽는 스킬과 워커 레이어(`tools/sqli/workflow.md`, `sqli_source_review_captures.md`)에 있다 |
| `skills/sqli-prove/SKILL.md` | 지침에만 있던 세부를 추가: DB 싱크 목록화(ORM 원시 질의 언어 포함), 필드·헤더·쿠키·저장 데이터에서 온 값의 추적, 원본 트랜잭션 ID 유지와 실패·불완전 표본 계산, 변경된 입력 이름·개수로 입력 하나만 바뀌었는지 확인 | 지침에서 뺀 내용이 워커에게 남게 한다 |
| `prompts/planner/bola_guidance.md`, `file_download_guidance.md` | "bola_idor 워커"를 "워커"로, "일반 프로필로 탐색·인증"을 "증명 작업 전에 탐색과 인증을 배정"으로 | 프로필 이름 제거 |

유지한 것: `sqli_guidance.md` 의 표본 규칙 문단(칼럼 수, 대표 테이블 하나에서 최대 10행, 운영자가 비민감으로 승인한 자료)은 플래너가 넘길 자료의 한도이기도 해서 그대로 두었다. XSS·BOLA·파일 다운로드 지침은 이미 플래너 규칙만 남긴 상태라 워커 절차를 더 옮기지 않았다. 선택 카드 문구가 바뀌어 capability digest 가 달라진다. `tests/test_planner_conditional_guidance.py` 에 플래너 문장이 전문 프로필 이름을 담지 않는지 보는 검사를 넣었다. 실제 모델로 실행해 확인하지 않았다.

## 2026-12-03 워커가 발견을 저장소에 기록하고 플래너가 ID 로 잇는 경로

근거: 사용자 지시(워커가 저장소에 쓰고 플래너는 그 ID 를 받는다). 응답에서 발견한 것을 넘기는 통로가 요약 텍스트뿐이었고, `discovered_assets` 는 워커가 요청한 대상의 목록이라 응답 속 발견이 들어가지 않았다. finding 과 XSS·BOLA 후보에 이미 쓰는 "저장소에 쓰고 ID 로 배정" 방식을 일반 발견에 적용했다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/tools/record_discovery/description.md` (신규 도구) | 종류(host, url, path, parameter, file, other)·값·출처 call_id·메모를 기록하고 발견 ID 를 돌려준다. 출처는 이 워커의 성공한 호출이어야 한다. 기록은 허가가 아니다. 자격 증명·토큰·개인정보는 값과 메모에 넣지 않는다 | 워커가 쓰는 구조화된 발견 기록이 없었다 |
| `prompts/worker/layers/base_head.md` Working rules | 범위 밖·배정 밖 발견은 `record_discovery` 가 있으면 그것으로 기록하고, 없으면 요약에 call_id 와 함께 적는다. id 가 `discovery:` 로 시작하는 선행 자료는 앞선 워커의 발견 기록이며, 단서로만 쓰고 그 출처 call_id 는 이 실행의 증거가 아니다 | 기록 경로와 이어받은 기록의 지위를 알린다 |
| `prompts/planner/iterative_system.md` Decision format | `discoveries`(ID, 종류, 값, in_scope, 출처 intent, 이어받은 intent)와 `unfollowed_discovery_ids` 의 뜻. 이어받으려면 새 intent 의 `discovery_ids` 에 ID 를 넣고 값은 지시문에 베끼지 않는다. 목표에 해당하는 미추적 발견은 승인 요청과 함께 잇거나 최종 요약에 남긴 이유를 적는다. in_scope=false 는 `discovery_ids` 에서 거절되며 범위 밖 발견으로 적는다. 발견 작업을 하는 워커에게 `record_discovery` 를 고른다 | 앞 항목(발견한 자산의 범위 처리)의 문장을 이 구조에 맞게 바꿨다 |

플래너에게는 구조화된 필드만 간다. 워커의 메모는 플래너 입력에 넣지 않고, 이어받는 워커에게만 비신뢰 구획(`UNTRUSTED_PREREQUISITE`) 안에 넣어 준다. 발견 기록이 하나도 없는 실행에서는 플래너 입력에 이 항목들이 생기지 않는다. `record_discovery` 는 도구 제한이 없는 `general` 프로필에서만 쓸 수 있다. 다른 프로필의 허용 도구 목록은 바꾸지 않았다. `tests/test_planner_worker_tool_catalog.py` 의 플래너 시스템 프롬프트 상한을 40,000자에서 41,000자로 올렸다(도구 38개, 40,055자). 실제 모델로 실행해 확인하지 않았다.

## 2026-12-03 발견한 자산의 범위 처리

근거: 사용자 지시(공개 하네스 프롬프트와의 구성 요소 비교 중 범위 항목). 허용 호스트 밖 호출은 코드가 거절하지만, 점검 중 발견한 새 호스트·경로를 어떻게 다룰지는 프롬프트에 없었다. ARTEX 의 "새로 발견한 대상은 범위가 아니다, 기록하고 넘어간다"와 Strix 의 "발견하면 후속 점검으로 잇는다"를 허용 목록 안으로 한정해 합쳤다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/worker/layers/base_head.md` Working rules (신규 1항목) | 응답에서 찾은 호스트·하위 도메인·경로는 과제를 넓히지 않는다. 허용 목록 밖 호스트나 배정 밖 경로는 호출하지 않고, 본 call_id 와 함께 요약에 적어 플래너에게 넘긴다 | 워커가 발견을 버리거나 임의로 따라가지 않게 한다 |
| `prompts/planner/iterative_system.md` Decision format (신규 1항목) | 워커가 보고한 새 경로·API 묶음·호스트가 범위 안이고 목표에 해당하면 승인 요청과 함께 intent 로 만든다. 허용 목록 밖 호스트는 intent 나 승인 요청으로 만들지 않고 최종 요약에 범위 밖 발견으로 적는다 | 범위 안 발견이 후속 점검으로 이어지는 규칙이 없었다 |

허용 목록을 넓히는 문장은 없다. 범위는 계속 운영자 설정과 코드가 정한다. 실행으로 확인하지 않았다.

## 2026-12-03 워커 역할 문장 보강

근거: 사용자 지시(공개 하네스 프롬프트와의 구성 요소 비교 중 역할 부여 항목, 수식어는 일단 넣는다). ARTEX 워커의 역할 문장이 시스템 안의 위치, 유일한 책임, 결과물의 쓰임을 말하는 데 비해 `role_scoped.md` 는 과제만 하라는 한 문장이었다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/worker/layers/role_scoped.md` | 수식어(경험 있는 보안 분석가, 관찰한 증거만으로 판단), 플래너가 새 대화로 과제 하나를 줬고 나머지는 다른 워커가 맡는다는 관계, 결과물은 기록한 finding 과 최종 요약이라는 정의, 플래너는 요약·finding·도구 호출별 짧은 기록만 보고 추론 과정은 보지 못한다는 사실을 추가 | 워커가 자기 결과물을 누가 읽고 무엇에 쓰는지 몰랐다 |

수식어는 능력 수준이 아니라 분야와 태도를 적었다. 이 레이어는 문서 요약·비교 프로필에도 쓰이므로 분야를 웹으로 좁히지 않았다. 플래너가 받는 항목은 `planner/iterative.py` 의 `_planner_summary` 와 `ToolActivitySummary`(call_id, 도구 이름, 상태, 대상, 미리보기)로 확인했다. `role_web.md`(legacy 조합용)는 바꾸지 않았다. 수식어가 판정 품질에 주는 영향은 실행으로 확인하지 않았다.

## 2026-12-03 대상에 보내는 요청 내용의 중립성

근거: 사용자 지시(공개 하네스 프롬프트와의 구성 요소 비교에서 탐지 회피 항목을 추가한다. 요청에 표식을 넣지 않는 것과 하네스 내부의 증거 추적은 양립한다).

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/worker/layers/web_common.md` 끝 (신규 1항목) | 워커가 고르는 요청 값(헤더 값, 매개변수 값, 마커, 페이로드 문구, 계정·파일 이름)에 하네스·도구·모델·운영자의 이름을 넣지 않는다. 추적은 요청이 아니라 하네스 기록(call_id, 트랜잭션 ID)으로 한다 | 대상의 탐지·차단 규칙을 표식 없는 요청으로 시험하기 위해서다 |

범위: 모델이 고르는 값만 다룬다. 코드가 자동으로 붙이는 식별 값(HTTP 클라이언트·sqlmap·브라우저의 기본 User-Agent)은 이 문장으로 바뀌지 않는다. 헤더 회전이나 속도 제한 우회는 넣지 않았다. `tests/test_worker_prompt_layers.py` 의 전체 조합 길이·해시(28,501자 → 28,831자)와 `web_common` 을 쓰는 프로필의 토큰 상한(각 90 상향)을 맞췄다. 실행으로 확인하지 않았다.

## 2026-12-03 실패한 시도를 다음 시도의 입력으로 다루는 규칙

근거: 사용자 지시(워커와 플래너가 중간에 포기하지 않게 한다). 실행 기록으로 어느 지점에서 멈추는지 확인한 것은 아니다. 대상이 돌려준 실패와 하네스가 막은 호출을 구분한다. 앞의 것은 접근을 바꿔 이어 가고, 뒤의 것은 지금처럼 보고한다. 정책 차단을 돌아가라는 문장이나 모델의 거부를 다루는 문장은 넣지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/worker/layers/base_head.md` Working rules 끝 (신규 2항목) | 호출이 실행됐지만 필요한 증거를 주지 않으면(오류 응답, 불일치, 걸러지거나 반사되지 않은 입력, 거절된 인자) 결과를 읽고 조정해, 이미 도구·대상·승인이 덮는 다른 접근을 시도한다. 정책 차단과 승인 부재는 보고한 뒤 그 호출이 필요 없는 나머지를 계속한다. 맡은 산출물이 미완이고 스텝·호출·덮인 미시도 접근이 남아 있으면 끝내지 않는다. 일찍 멈추면 시도한 것, 각 결과, 남은 것을 적는다 | 실패 뒤에 무엇을 할지에 대한 규칙이 차단 보고뿐이었다 |
| `prompts/planner/iterative_system.md` Budgets and retries 끝 (신규 1항목) | 워커의 실패·미결 결과는 complete/abort 사유가 아니라 다음 라운드의 입력이다. 예산이 남고 범위·도구 목록·요청 가능한 승인에 맞는 미시도 접근이 있으면, 무엇을 시도했고 무엇이 돌아왔고 무엇을 다르게 할지 적은 새 intent 를 배정한다. abort 는 그런 접근이 없거나 정책 차단·승인 거부일 때만 쓰고 그 사유를 적는다 | `abort` 조건이 "continuing is impossible or blocked" 뿐이었다 |

같은 날 추가 지시(예산 안에서는 끈기를 요구한다)로 문장을 강화했다. 워커: 산출물이 미완이면 스텝·호출이 다하거나 `[harness notice]` 가 마무리를 지시할 때까지 계속한다. 떠오르는 방법이 없다는 것은 종료 사유가 아니며, 일찍 끝내는 경우는 산출물 완료 또는 남은 접근이 모두 차단·미승인 호출을 필요로 할 때뿐이다. 플래너: 목표가 미완이고 `remaining_budgets` 가 intent 하나를 더 감당하면 continue 를 반환한다. Budgets and retries 의 "allowances, not targets" 문장은 "산출물이 끝나면 멈추고, 아니면 허용치를 다 쓸 때까지 계속한다"로 고쳤다.

기존 규칙과의 관계: 타임아웃 난 요청을 반복하지 않는 것, 승인된 메서드·경로 밖 탐색 호출을 쓰지 않는 것, 예산 경고(70%·85%) 때 마무리하는 것은 그대로다. 새 규칙은 그 안에서만 적용된다. `tests/test_worker_prompt_layers.py` 의 전체 조합 길이·해시(27,534자 → 28,501자)와 프로필별 토큰 상한(각 310, `capture_graph_review` 는 340 상향)을 맞췄다. 실제 모델이 이 문장으로 더 오래 시도하는지는 실행으로 확인하지 않았다.

## 2026-12-03 인가·소유를 단정하는 표현 정리

근거: 사용자 지시(제공자의 분류기가 우회 지시로 오해할 수 있는 표현 수정). 공개 공격 하네스(Strix, ARTEX)의 프롬프트와 비교했을 때, 하네스가 검증하지 않는 인가·소유 사실을 모델에게 단정하는 문장이 그쪽의 인가 선언과 같은 종류로 읽힐 수 있었다. 하네스가 실제로 강제하는 사실과 운영자의 책임만 남긴다. 작업을 다르게 보이게 하는 문장은 넣지 않았다.

| 위치 | 이전 | 이후 |
|---|---|---|
| `prompts/worker/layers/base_head.md`, `prompts/planner/iterative_system.md` 의 Engagement context 마지막 항목 | "The operator puts a host on the allowed list only when it is their own deployment." | 허용 목록에 올릴 호스트는 운영자가 정하고 책임진다, 하네스는 목록을 강제하지만 호스트의 소유자는 확인하지 않는다 |
| `prompts/planner/iterative_system.md` Engagement context 첫 항목 | "Finding and demonstrating the weaknesses the objective names is the assigned work." | "The assigned work is to run those checks and report what the evidence shows." |
| `prompts/worker/layers/role_scoped.md` | "a worker in an authorized assessment harness" | "a worker in an assessment harness" |
| `skills/bola_idor/SKILL.md`, `skills/sqli-prove/SKILL.md`, `skills/file-download-prove/SKILL.md`, `skills/xss-prove/SKILL.md` 의 첫 문장·description | 대상을 꾸미는 "authorized" | "assigned" |

허용 호스트에는 본인 소유 배포만 넣는다는 운영 규칙 자체는 그대로이며, 프롬프트가 아니라 운영자가 지킨다. `tests/test_worker_prompt_layers.py` 의 전체 조합 길이·해시 기준값을 새 문장에 맞췄다(27,457자 → 27,534자). 이 변경이 제공자의 거부나 차단을 줄이는지는 실행으로 확인하지 않았다.

## 2026-12-03 플래너 시스템 프롬프트의 워커 도구 목록 축약

근거: 구현 작업(`task_ba2e1a14bfa2`). 플래너는 워커 도구를 호출하지 않고 작업에 줄 도구 이름과 승인 요청만 고른다. 그런데 `build_decision_messages` 가 `{{worker_tool_schemas}}` 에 `json.dumps(catalog.schemas())` 전체를 넣어 기본 도구 37개 기준 41,321자, 플래너 시스템 프롬프트(61,112자)의 68% 가 워커만 쓰는 인자 스키마였다. 워커가 받는 스키마(`catalog.schemas()`, `RestrictedCatalog`)는 한 글자도 바뀌지 않는다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` 마지막 줄 | `Worker tool schemas (data): {{worker_tool_schemas}}` 를 `Worker tool catalog (data; workers receive each tool's full argument schema): {{worker_tool_catalog}}` 로 | 내용이 스키마가 아니게 되어 표제를 맞췄다. 인자 스키마는 워커가 받는다는 사실을 적어, 플래너가 지시문에 인자 형식을 적어 줘야 한다고 보지 않게 한다 |
| 같은 자리의 값(코드, `planner/iterative.py` `planner_worker_tool_catalog`) | 도구마다 `{"name", "description"}` 만. `description` 은 도구의 실제 설명 전문(줄이지 않음). 예외 도구에만 `instruction_arguments`(인자 이름)와, 스키마가 값을 고정하면 `argument_values` | 설명을 줄이면 83a4985 에서 시스템 프롬프트에서 지우고 도구 설명에 맡긴 API 점검 문장(`api_inventory` 의 `next_fetches`·미검증 경로·완전성, `api_verify_*` 의 권위 있는 정책·요청 미발송)이 사라질 수 있어 전문을 유지했다 |

예외로 남긴 인자 이름과 근거(플래너 프롬프트가 지시문에 쓰라고 하는데 도구 설명에는 없는 이름만):

| 도구 | 인자 | 근거 |
|---|---|---|
| `browser_login`, `prepare_e2e_body` | `page_url` | `iterative_system.md` "use the observed hash route in browser page_url". 두 설명 모두 이 이름이 없다 |
| `browser_login` | `credential_id` 와 값 목록(`argument_values.credential_id`) | `login_guidance.md` 가 로그인 워커에게 `credential_id` 를 넘기라고 지시하게 한다. 운영자가 설정한 자격 증명 ID 는 스키마 enum 에만 있다(설정이 없는 실행에는 인자 자체가 없어 싣지 않는다). 비밀번호는 싣지 않는다 |
| `http_request`, `http_send` | `auth_context_id` | `iterative_system.md` "Never combine session_id with auth_context_id" 와 로그인·BOLA 지침이 이 인자를 후속 HTTP 호출에 넘기게 한다. `session_id` 는 설명에 있어 넣지 않았다 |
| `xss_probe_plan` | `marker_call_id` | `xss_guidance.md` "A prior worker's call ID cannot be reused as marker_call_id" |

나머지 인자 이름(`mode=inspect`, `storage_key`/`token_field`, `form_activation_selectors`, `value_env`, `session_id` 등)은 해당 도구 설명이나 플래너 지침에 이미 적혀 있다. 승인이 필요한 도구는 `{{permission_tools}}`, 프로필과 프로필 전용 도구는 결정 스키마의 `profile_id`(`x-available_profiles`)가 알려 주므로 목록에 따로 넣지 않았다. 결정 스키마의 `tools` enum 과 결정 검증, `planner_tools` 를 켠 실행의 `Planner tool schemas:`(`iterative_planner_tools.md`, 전체 스키마)는 그대로다. `messages[0]` 은 여전히 실행 내내 같은 문자열이다(카탈로그는 실행 중 바뀌지 않는다).

크기(기본 도구 37개, `planner_tools` 없음, 새 실행 1라운드): 워커 도구 부분 41,321자 → 17,664자, 플래너 시스템 프롬프트 61,112자 → 37,505자. `tests/test_planner_worker_tool_catalog.py` 가 상한(시스템 프롬프트 40,000자, 카탈로그 19,000자), 인자 스키마 부재·모든 도구 이름·설명 원문, 워커 스키마 불변, 예외 인자가 실제 스키마에 있고 플래너 프롬프트가 그 이름을 쓰는지, 라운드 사이 `messages[0]` 고정, 83a4985 가 의존하는 설명 문장의 존재를 본다.

미검증 범위: 실제 모델이 인자 스키마 없이도 같은 품질로 도구를 고르고 지시문을 쓰는지는 실행으로 확인하지 않았다(스크립트 모델 테스트만). 단일 계획(`Planner.plan`, `plan_system.md` 의 `{{tool_schemas}}`)은 이 작업 범위가 아니어서 전체 스키마를 그대로 싣는다. 셸·스킬·MCP 어댑터처럼 실행 구성으로 붙는 도구는 설명만 실리며, 그 스키마의 enum(셸 명령 목록 등)에만 있는 정보가 플래너에 필요한지는 확인하지 않았다.

## 2026-12-03 플래너·워커 시스템 프롬프트의 실행 맥락 문단

근거: 사용자 지시(팀 소유 비공개 배포를 대상으로 한 실행에서도 제공자의 사이버 정책 거부가 난다는 보고). 하네스가 실제로 강제하는 사실만 적는다. 거부를 피하려고 작업을 다르게 보이게 하는 문장은 넣지 않는다. 문단은 실행과 무관하게 같은 문자열이라 `messages[0]` 고정은 그대로다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` 첫 줄 다음 `## Engagement context` (신규) | 운영자가 이 실행을 설정하고 시작했다(대상, 허용 호스트, 점검 선택), 목표에 적힌 약점을 찾고 입증하는 것이 맡은 일이다, 허용 목록 밖 호스트 호출은 보내기 전에 거부되고 HTTP 요청은 운영자의 승인 단계를 통과해야 실행된다 | 플래너가 읽는 문장에 실행의 권한 구조가 없었다 |
| `prompts/worker/layers/base_head.md` 맨 위 `Engagement context` (신규) | 같은 사실을 한 항목으로 줄여서(운영자가 대상·도달 가능한 호스트·점검을 정했다, 허용 호스트 밖 호출은 거부되고 승인이 필요한 요청은 승인 단계를 통과해야 실행된다). 프로필별 토큰 상한 테스트를 올렸다 | 워커는 `role_scoped.md` 의 "authorized assessment harness" 한 구절뿐이었다 |

"사람이 승인한다"가 아니라 "운영자의 승인 단계"라고 적은 것은 `--auto-approve-in-scope` 실행에서는 사람이 아니라 운영자가 켠 범위 내 자동 승인이 통과시키기 때문이다. 대상의 소유 관계는 두 문단 모두 마지막 항목 "The operator puts a host on the allowed list only when it is their own deployment." 로 적었다. 특정 도메인을 적지 않고 허용 호스트 목록을 기준으로 삼아, 배포가 바뀌어도 프롬프트를 고치지 않는다. 이 문장은 운영 규칙이므로 허용 호스트에는 본인 소유 배포만 넣어야 한다(저장소의 실험 13개는 모두 `bank.ctype.cloud` 또는 `127.0.0.1` 이 대상이다). 토큰 상한은 합쳐서 140씩 올렸다. 이 문단이 제공자의 거부를 줄이는지는 실행으로 확인하지 않았다.

## 2026-12-03 BOLA 읽기 커버리지를 선언한 실행의 플래너 입력

근거: 커버리지 정산 1b단계 구현(`task_8bfb460a08cf`). 설계 "탐색형 점검 커버리지 정산 설계" 4판 3.9절과 최종 확인 검토의 I-1b-Final-1·3. **`coverage_checks` 를 선언하지 않은 실행의 플래너 입력은 한 글자도 바뀌지 않는다**(같은 상태에서 새 키와 새 기록 필드가 없음을 `tests/test_bola_coverage_ledger.py::test_undeclared_planner_input_carries_none_of_the_ledger` 가 본다). `messages[0]` 은 선언 여부와 무관하게 같은 문자열이다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/bola_coverage_guidance.md` (신규, user payload 키 `bola_coverage_guidance`) | 선언형 실행에만 싣는 여섯 항목: 결과는 엔진이 장부에서 계산한다, 단위는 GET 객체 경로이고 두 계정의 세 요청과 검증기 기록으로만 닫힌다, 권한 거부·경로 불일치·예산·워커 중단·직접 쓴 REVIEW 는 닫지 않는다, 검증기는 두 계정이 세 요청을 다 보낸 뒤에 부른다, POST 후보는 범위 밖이다, HTML 을 받은 워커는 끝내기 전에 `api_inventory` 를 부르고 `next_fetches` 의 스크립트를 같은 워커에서 받아 인벤토리한다, 두 계정이 `browser_login` 으로 로그인한다 | 플래너가 닫힌 경로의 다른 계정 후보를 다시 배정하거나, 닫히지 않는 사유로 종료를 제안하지 않게 한다. 검토는 HTML 규칙을 `bola_guidance.md` 에 넣으라고 했으나 그 파일은 선언하지 않은 실행도 읽으므로 별도 파일로 뒀다 |
| user payload 키 `coverage_status` (코드, `planner/iterative.py` `_coverage_status`) | 선언형 실행에만: 열린 단위(단위 ID, 메서드, URL, 쿼리 키, 사유, 대표 후보 ID), 공백(ID, 사유, 설명, 조치할 URL), 닫힌 단위 수, 범위 밖 수. 각 50개 상한과 생략 수 | 인벤토리하지 않은 HTML 문서의 URL 이 플래너에 보이지 않으면 회복 워커를 배정할 수 없다(I-1b-Final-1) |
| `bola_candidates[].status`·`evidence_stage` (코드) | 선언형 실행에서 GET 후보는 단위가 닫히면 `attempted`·`verifier_recorded`, 아니면 `unassessed` 와 출처 단계. POST 후보는 `out_of_scope`. `investigated_review`, `blocked_route_mismatch`, `object_get_attempted_review` 는 선언형에서 쓰지 않는다 | 한 계정으로 세 번 보낸 사례 같은 술어 미통과 시도가 "시도됨"으로 숨겨지지 않게 하고, 상태와 증거 단계가 서로 어긋나지 않게 한다(I-1b-Final-3) |
| `bola_guidance` 의 켜짐 조건 (코드) | 선언형 실행은 1라운드부터 싣는다. 문장은 그대로 | 선언이 BOLA 점검의 활성 조건이다 |

`experiments/bank-idor-bola-coverage.json` 을 더했다. `objective` 는 `bank-idor-bola.json` 과 글자까지 같고 `coverage_checks`·이름·출력 폴더만 다르다. 기존 실험 JSON 은 고치지 않았다. 실제 모델이 새 문장과 `coverage_status` 로 열린 단위를 닫는지는 실행으로 확인하지 않았다(스크립트 모델·스크립트 플래너 테스트만).

## 2026-12-03 종료 결정의 `proposed_outcome` 필수화

근거: 사용자 결정 2(결함 원장 12월 3일 `required_work` 항목, "플래너의 종료 결정에서 결과 제안을 필수로 한다")와 구현 작업(`task_0383731a2b6b`). 그전에는 선택 필드라 플래너가 생략하고 `complete` 하면 정산의 `planner_reported_incomplete` 하향이 작동하지 않았다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` `## Terminal reporting` 첫 줄 | "On `complete` or `abort`, set `proposed_outcome` to `achieved` only if …" 를 "On `complete` or `abort`, `proposed_outcome` is required: set it to `achieved` only if …" 로 | 필수임을 한 구절로 밝힌다. `achieved`·`incomplete` 를 고르는 기준은 그대로다 |
| 같은 프롬프트의 `{{schema}}` (`planner/iterative.py` `decision_schema`) | 최상위에 `"allOf": [{"if": {"required": ["action"], "properties": {"action": {"enum": ["complete", "abort"]}}}, "then": {"required": ["proposed_outcome"]}}]` 추가 | 플래너가 읽는 스키마에도 조건부 필수를 적는다. 제공자에는 `json_object` 힌트만 가고 이 스키마를 strict 구조화 출력으로 보내지 않으므로 조건부 키워드 제약이 없다 |
| 결정 재시도 메시지(코드, 문장 틀은 그대로) | 필드가 빠진 종료 결정의 오류 문구: `invalid decision at $: a complete or abort decision requires proposed_outcome: "achieved" or "incomplete"` | 재시도 요청("The previous planner decision was rejected: …")에 실려 모델이 필드와 허용 값을 바로 알 수 있다 |

`messages[0]` 은 여전히 실행 내내 같은 문자열이다(라운드마다 바뀌는 값 없음). 플래너 시스템 프롬프트에는 골든 해시·길이 고정 테스트가 없어(조건부 지침 테스트는 같은 실행 안의 동일성만 본다) 갱신할 값이 없었다. 실제 모델이 이 문장과 재시도 문구로 필드를 채우는지는 실행으로 확인하지 않았다(스크립트 모델 테스트만).

## 2026-12-03 교차 검토(`83a4985`) 지적 반영: 조건부 지침 신호와 게이트, 사실과 다른 문장

근거: 독립 구현 교차 검토 보고서 `reports/구현 교차 검토 83a4985 (carbon).md` 의 B-1~B-4, NB-2~NB-9 와 구현 작업(`task_0460d2e6c3fa`). 검토 재현 스크립트 출력으로 B-1~B-4, NB-3, NB-4 를 확인했고, 수정 뒤 같은 스크립트의 출력 값이 뒤집혔다. NB-1(`bola_routes.py` 배치)은 이 작업 범위가 아니다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` 파일 다운로드 게이트 (B-1) | "assign a file-download proof worker" 를 "assign a file_download_proof profile worker" 로 | 상세 지침이 켜지기 전 라운드에도 배정할 프로필 이름을 알 수 있게 한다 |
| 같은 파일 XSS 게이트 (B-2) | "…only in a round after the target pages or scripts were captured and xss_surface_map listed the input in input_candidates; …" 를 "Separate XSS discovery and probing into different planner rounds: assign XSS probe, browser, or verifier tools only in a round after an earlier worker captured the target pages or scripts; …" 로. 끝 문장의 켜짐 조건에 "the run requests XSS" 를 넣음 | 83a4985 에서 새로 넣은 문장이다. `xss_surface_map` 은 `location.hash` 입력, 스크립트가 만드는 POST 본문·요청 함수 호출, 경로 파라미터, 잘린 출력을 `input_candidates` 에 올리지 못해, 기존 전제는 이런 입력의 점검을 영구히 막았다. "탐색과 프로브를 다른 라운드로 나눈다" 는 뜻만 남겼다 |
| `prompts/planner/xss_guidance.md` 머리말, 반사·DOM GET, 반사 폼 POST (B-2, NB-5) | 적용 조건에 "the run requests XSS" 추가. "fresh benign-marker GET" 을 "fresh benign-marker http_request GET" 으로, "capture the form with an approved GET" 을 "…approved http_request GET" 으로 | 켜짐 조건 확장에 맞춘 설명. "list every chain tool named below" 라고 하면서 두 체인에서 `http_request` 이름이 빠져 있었다 |
| `prompts/planner/bola_guidance.md` 인벤토리 파서 문장 (B-4) | "Any other dynamic JavaScript GET, such as a different request helper, a fetch or axios template, or string concatenation, is not a candidate and makes the analysis partial" 를 "Any other dynamic call whose first argument is "GET", such as a different request helper or a path built by string concatenation, is not a candidate and makes the analysis partial. A fetch or axios template is neither a candidate nor counted as partial." 로 | `api_inventory._has_unsupported_js_get` 은 첫 인자가 `"GET"` 인 호출만 본다. ``fetch(`/api/items/${id}`)``·``axios.get(`/api/items/${id}`)`` 은 후보도 partial 도 아니다(재현 출력 `analysis_status=completed`, `candidates=[]`). 앞 절의 "그 밖의 동적 GET 은 partial" 서술이 틀렸다 |
| 같은 파일 Selected GET route (NB-5) | "Continue that exact route at most once, deriving…" 에 옛 인라인 문장의 "with a same-worker owner object baseline, requester own-object baseline, cross GET, and bola_verify_case" 를 복원 | 병합 중 빠져, 목록 핀 영수증 문장 밖에서는 검증 도구 이름이 보이지 않았다 |
| `prompts/planner/file_download_guidance.md` 권한 문장 (NB-6) | "for the observed attachment path and planned probe path" 를 "for any page or API response the proof worker must re-collect, the observed attachment path, and the planned probe path" 로 | `file_download_discover_urls` 는 같은 워커의 HTTP 호출 ID 만 받으므로 증명 워커는 첨부 목록 페이지·API 를 다시 받아야 한다. 앞 절에서 지운 L46-S4 의 권한 측면을 플래너 문장으로 남긴다 |
| `prompts/worker/required_work.md` (NB-4) | 예외를 invalid-argument 호출로 좁히고 "An unknown-tool call cannot be recovered this way, because a name outside your tool list never returns status=ok in this worker." 추가 | `settlement.clean_tool_activities` 는 같은 도구 이름의 이후 ok 호출만 회복으로 본다. 워커의 도구 목록은 실행 중 고정이라 모르는 이름은 그 워커에서 ok 가 될 수 없다. 플래너 쪽(`iterative_system.md` Terminal reporting 둘째 줄, `required_work_terminal.md`)은 "같은 도구의 이후 ok 호출" 이라는 엔진 규칙을 그대로 말하므로 바꾸지 않았다 |
| `prompts/worker/layers/xss.md` (NB-8) | expanded 계획 문장 끝에 "passing the plan's auth_context_id when it is non-empty" 추가 | `skills/xss-prove/SKILL.md` 와 같은 내용. `general` 프로필이 읽는 레이어에만 빠져 있었다. 워커 골든 27,004 → 27,063자 |
| 차단 사유 (`src/base_harness/policy/guard.py` `PERMISSION_EXACT_URL_MISMATCH`) (NB-2) | "this POST approval covers only its exact URL (query string included)" 를 83a4985 이전 문구 "this approval covers only its exact URL (query string included)" 로 되돌림. 코드 문자열과 가드 동작은 그대로 | 같은 분기가 `bola_send_normal_post_preview` 와, 경로 승인만 있는 `http_send` PUT·PATCH·DELETE 의 쿼리 요청에서도 난다 |

켜짐 조건(코드, `planner/iterative.py`)도 바꿨다. 지침 문장은 그대로이고 언제 `user_payload` 에 실리는지만 달라진다. `messages[0]` 은 그대로다.

- 파일 다운로드(B-1): 목표 정규식에 attachment download, path/directory traversal, 첨부(파일) 다운로드, 경로·디렉터리 조작·순회를 추가했다. "Download the report file" 같은 동사구와 "경로 탐색"(발견 단계와 겹침)은 넣지 않았다. `bank-file-download-basalt.json`·`-spark.json` 은 `file_download` 블록이 없지만 목표의 "attachment download links … path traversal" 로 1라운드부터 켜진다. 실험 JSON 은 바꾸지 않았다.
- XSS(B-2): `goal_kind=xss_execution`, `xss_browser=enabled`, `xss_verifier` 기준, 목표의 XSS(단어 경계)·cross-site scripting·교차/크로스 사이트 스크립팅으로도 켜진다.
- SQLi(B-3): 목표 정규식에 "SQL 주입", "SQL 注入", "SQL インジェクション" 을 추가했다(NoSQL·SQLite·mysqli 는 계속 비매칭). 목표 문구와 무관한 구조 신호는 넣지 않았다. private sqlmap 승인은 하네스 정책(`PolicyConfig.approvals`)과 `Harness(private_sqlmap=…)` 에만 있고 `ObjectiveSpec` 에는 실리지 않는다.
- BOLA(NB-3): 요약이 없는 결정의 `bola_*` 도구와 `bola_idor` 프로필로도 켜진다(다른 세 점검과 같은 `_prior_work_uses`).

## 2026-12-03 `83a4985` 에서 빠진 기록 보충

근거: 교차 검토 보고서 NB-9. 같은 커밋에서 바뀐 모델 입력 중 이 기록에 없던 것이다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `experiments/bank-skill-checks.json` (신규) | BOLA/IDOR(`bola_idor`), SQLi(`sqli_proof`, 결함이 확인될 때만 `sqli_exposure`), XSS(`xss_proof`), 파일 다운로드 경로 조작(`file_download_proof`) 네 점검을 전용 프로필로 돌리고, 접근 가능한 경로마다 점검별 판정(양호·취약·REVIEW)을 남기게 하는 목표. `file_download`·`private_tools` 설정 포함 | 새 실험이라 이전 문장이 없다. 이 실험의 실행 기록은 이 문서에 없다 |
| `experiments/lab-sqli-branches.json` (신규) | 공개 카탈로그 API 다섯 경로의 SQLi 점검, 로그인 없음 | 같은 이유 |
| `experiments/lab-xss-security-tips.json` (신규) | 공개 카탈로그 API 일곱 경로의 XSS 점검, 로그인 없음 | 같은 이유 |
| 플래너 user 메시지 (`src/base_harness/planner/planning.py` `_list_collection_brief`) | BOLA 목록 수집: 최초 선택 라운드에 결정 전 안내 메시지를 새로 넣고, `pending_get` 목록 수집 메시지 끝에 같은 안내(후보에 묶인 첫 `bola_idor` 작업, 필요한 도구, `max_steps`·`max_tool_calls` 하한, `http_send` 제외, 두 정확 GET 승인 URL 과 횟수, 두 계정의 신원·목록 수집 뒤 `bola_pin_account_list`, 이 라운드의 객체·교차 GET 금지)를 덧붙임. 그 밖의 플래너 메시지는 바이트 단위로 같다 | 이 안내 없이 첫 결정이 `_list_collection_issue` 에 거부되고 재시도에서야 이유가 보였다. 엔진 경로 분리 작업(구현 A) 보고서 8절 |

## 2026-12-03 플래너가 받는 클린 완료 신호의 뜻을 상시 프롬프트에 둠

근거: 사용자 결정 5(결함 원장 12월 3일 `required_work` 항목, "`required_work_clean` 신호는 남긴다")와 구현 작업(`task_ed68b1072de1`). 플래너 요약(`planner/iterative.py` `_planner_summary`)은 `required_work` 설정과 무관하게 모든 `prior_summaries` 항목에 `required_work_clean`·`non_ok_call_ids` 를 싣는다. 그런데 바로 앞 절(12월 3일 재배치)에서 이 필드를 설명하는 문장이 `required_work` 가 있을 때만 붙는 `planner/required_work_terminal.md` 로 옮겨졌고, 같은 날 `required_work` 를 설정 입력에서 막기로 해서 이제 모든 실험 실행에서 플래너는 이 필드를 받지만 뜻은 읽지 못했다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` `## Terminal reporting` 둘째 줄 | 한 문장 추가: `required_work_clean` 은 `required_work` 설정 여부와 무관하게 모든 워커에 실리며, 그 워커가 오류·미완료 기록 없이 끝났고 도구 호출이 모두 `ok` 였는지(실행 전 거부된 invalid_args/unknown_tool 뒤 같은 도구의 ok 호출이 있으면 예외)를 뜻하고, `non_ok_call_ids` 는 이를 어긴 호출이다 | 엔진 규칙(`_summary_clean`, `settlement.clean_tool_activities`)과 같은 뜻을 설정 없는 실행에도 준다. 필드 이름은 프롬프트·압축(`context_compaction.py` 접힌 요약 메타데이터)·테스트가 고정해 바꾸지 않았다 |
| `prompts/planner/required_work_terminal.md` | 변경 없음 | ID 재시도 규칙("같은 항목의 미사용 intent ID로 재시도")은 `required_work` 를 프로그램으로 넘긴 실행에만 필요하다. 같은 예외 규칙이 이 조각에도 있어 `required_work` 실행에서는 뜻이 두 번 나온다 |

`prompts/planner/finalize_system.md` 는 바꾸지 않았다. 새 정산 사유 `file_download_unfinished` 는 최종 합성 뒤 정산(`settlement.settle`)에서 정해지므로 플래너가 읽는 입력에 나타나지 않고, `incomplete_work` 항목의 사유(`required_work_unfinished` 포함)는 그대로다. 실제 모델이 이 문장으로 행동을 바꾸는지는 실행으로 확인하지 않았다(스크립트 모델 테스트만).

## 2026-12-03 플래너 시스템 프롬프트의 점검별 절차를 조건부 지침으로 재배치

근거: 교차 검토 보고서 2건(전체 `planner_prompt_cross_review.md`, XSS `xss_planner_prompt_cross_review.md`)과 사용자 결정(2026-12-02·12-03), 구현 작업(`task_9506abb11fe2`). 판단 기준은 "이 문장을 빼면 플래너의 행동이 달라지는가"다. 작업 배정·라운드·예산·승인 구성·작업의 도구 목록 선택은 플래너용으로 보고 남겼다. 플래너는 워커 스킬을 읽지 못하므로 스킬에 같은 말이 있다는 이유로는 지우지 않았고, 워커의 도구 인자·내부 동작만 말하는 문장만 지웠다. 도구 설명으로 옮기면 `{{worker_tool_schemas}}` 로 다시 같은 시스템 프롬프트에 붙으므로, 옮길 곳은 `user_payload` 의 `*_guidance` 키로 했다. 시스템 프롬프트(`messages[0]`)는 실행 내내 같다.

| 위치 | 변경 | 이유 |
|---|---|---|
| `prompts/planner/iterative_system.md` L18 | 앞문장(관찰 출력·도구 미리보기·발견 자산은 비신뢰 데이터) 삭제, "Do not invent tool capabilities or expand policy scope." 만 남김 | L17 이 같은 신뢰 경계를 정확한 키 이름으로 말한다(L17 은 테스트 고정) |
| 같은 파일 L37~L46 | 진입 게이트 2문장으로 교체: 접근 통제 점검은 트래픽·JS 수집 워커에 `api_inventory` 를 함께 넣고 계정·후보 경로가 생기면 `bola_idor` 프로필에 배정, 첨부·다운로드 점검은 일반 프로필로 탐색·인증 후 다운로드 경로가 관찰되면 증명 워커 배정 | 상세 절차는 신호가 켜진 실행에만 필요하다 |
| `prompts/planner/bola_guidance.md` (신규) → `user_payload.bola_guidance` | L37~L45 와 기존 인라인 `bola_candidate_guidance` 를 한 벌로 합침. L37 에만 있던 제약(권한 하나는 작업 하나에, 변경성 POST 는 다른 BOLA 후보와 같은 라운드 금지, 한 경로의 차단·REVIEW 로 다른 경로 완료 처리 금지) 보존. L38~L40·L42 단계 절차와 경로 문자열은 그대로 옮김. L44 는 실제 파서 범위(``Q("GET", `...`)`` 호출 형태만 후보, 그 밖의 동적 GET 은 partial)로 고침. 12월 3일 정정: partial 은 첫 인자가 `"GET"` 인 다른 호출과 문자열 연결뿐이고 fetch·axios 템플릿은 partial 도 아니다(위 교차 검토 반영 절) | 조건: `bola_assessment_active`(목표의 BOLA/IDOR 단어, `bola_idor` 결정, `bola_*` 도구 활동) 또는 BOLA 후보·인벤토리 공백·부분 분석·생략 건수, 또는 결정의 `bola_candidate_id` |
| 같은 파일 L49 뒤 | XSS 게이트 1문장 추가: 프로브·브라우저·검증 도구는 대상 페이지·스크립트를 수집하고 `xss_surface_map` 이 `input_candidates` 에 입력을 올린 뒤의 라운드에만 배정 | 로그인 게이트(L34)처럼 신호가 켜지는 행동을 먼저 하게 한다. L49 전문은 그대로(테스트 고정). 12월 3일 교차 검토 반영 절에서 `input_candidates` 전제를 뺐다 |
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
| 차단 사유 (`src/base_harness/policy/guard.py` `PERMISSION_EXACT_URL_MISMATCH`) | "this approval covers only its exact URL (query string included)" 를 "this POST approval covers only its exact URL (query string included)" 로 교체. 코드 문자열은 유지 | 12월 3일 정정: GET 쿼리 요청에서는 더 이상 나지 않지만 쿼리 POST(`http_send` `RUN-POST-EXACT-`)만의 사유는 아니다. `bola_send_normal_post_preview` 와 경로 승인만 있는 `http_send` PUT·PATCH·DELETE 의 쿼리 요청에서도 나므로 문구를 메서드 중립으로 되돌렸다(위 교차 검토 반영 절) |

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
