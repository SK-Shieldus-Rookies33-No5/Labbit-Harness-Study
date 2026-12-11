# base-harness 버그 · 이슈 트래커

- **기준 브랜치**: `main` / `ctype-lab/intent-context-lineage` (`9c4b5e6`)
- **최종 갱신**: 2026-12-11
- **Notion 원본**: [base-harness 버그 · 이슈 트래커](https://app.notion.com/p/4331fd9f0c6681378addf14559329e70) (`LLM 인사이트 정리(웹팀)` 하위 페이지)

---

## 1. 미해결 버그 · 이슈 (Open)

| ID | 영역 / 심각도 | 증상 및 원인 | 위치 / 근거 | 상태 / 후속 조치 |
| :--- | :--- | :--- | :--- | :--- |
| **BUG-01** | 보안 / **High** | `run.sqlite3`의 `public_events` 테이블에 `planner_decision` 요약이 마스킹 없이 그대로 기록됨 (`/runs/<id>/events` API와 보고서는 안전하게 마스킹/제외됨) | `src/base_harness/engine/runtime.py:1193`, `tests/test_ui_xss_runtime_credentials.py` (`strict xfail`) | Open — 엔진 `public_events` 기록 직전에 secret redactor 적용 및 `xfail` 제거 |
| **BUG-02** | 보안 / **Medium** | 참조 로그인(`credential_id`) 성공 후 운영자 원본 `user_id`가 플래너 account facts로 유입될 수 있음 (Astra 6.2 Iter35-A 리뷰 지적) | `src/base_harness/planner/lineage_payload.py:449` | Open — 플래너 컨텍스트에는 불투명 별칭(alias)만 노출하도록 마스킹/치환 |
| **BUG-03** | 관측성 / **Medium** | `b54e577` 이후에도 라이브 실행(`19751271`)에서 Claude CLI(`Mythos 5.2`, `Opus 5.5`)의 `normalized_response.reasoning` 필드가 빈 문자열(`0/35`, `0/9`)로 남음 (Basalt Qwen4는 `46/51` 정상 캡처) | `src/base_harness/model/claude_cli.py` | Open — `claude_cli` `stream-json` 실제 출력 이벤트 포맷과 thinking 블록 파서 일치 여부 점검 |
| **BUG-04** | 테스트 / **Low** | 기존 사전 실패 테스트(Pre-existing) 8건이 `main`에서 상시 실패 | `tests/test_ui_job_edit_guards.py` (6건), `tests/test_ui_pdf_analysis.py` (1건), `tests/test_ui_provider_config.py` (1건) | Open — 프리셋/MIME 경계 변경에 맞춰 테스트 픽스처 정리 |
| **BUG-05** | 보안·정책 / **Low** | `HarnessConfig.credentials` PIN 맵이 호스트 스코프 필터 없이 `default_tools`로 전달됨; `objective` 보간기에서 자격증명 변수 보호 강화 필요 (Opus 5.5 / Astra 6.2 지적) | `src/base_harness/ui_jobs.py` | Open — PIN 맵 스코프 필터링 및 `objective` 보간기 격리 검토 |
| **BUG-06** | 보안 / **Medium** | 4자 이하 짧은 작업 비밀번호가 `run.sqlite3` `public_reports` 및 발행 JSON/Markdown 보고서의 `planner_terminal`에 그대로 에코될 수 있음 (BUG-01 작업 중 Astra 6.2·Opus 5.5 교차 발견) | `src/base_harness/reports/` · `public_reports` | Open — 발행 보고서·`public_reports` 저장 경계에도 run credential redactor 적용 |
| **BUG-07** | 플래너·예산 / **Medium** | `sqli_proof` 등 전문 검증 워커에 플래너가 8회 같은 작은 툴콜 예산을 배정하면 `prior_intent_refs` 조회만으로 예산이 소진돼 기준선 GET·`sqlmap`을 못 쏘고 `WORKER_BUDGET_EXHAUSTED_BEFORE_BASELINE` `REVIEW`로 종료됨 (`r9_sqli_consult_appno_v2` 실측) | `budgets.min_intent_tool_calls` · 플래너 가이던스 | Open — 전문 검증 프로필(`sqli_proof`, `bola_idor`, `xss_proof` 등) 최소 툴콜 하한을 16~20 이상으로 상향 |
| **BUG-08** | 워커·가이던스 / **Low** | 이전 워커가 생성한 익명 테스트 레코드의 조회 키(`applicationNo`, `checkCode` 등)를 워커가 비밀 값으로 오인해 `http_request` 전달을 주저하고 매번 `http_extract`로 재파싱하느라 툴콜을 소모함 | `prompts/` · `sqli-prove` 스킬 | Open — 비밀번호·세션 토큰과 비비밀 일회용 테스트 레코드 조회 키를 명확히 구분해 기준선 GET 즉시 실행 허용 |
| **ENH-01** | 아키텍처·재시도 / **Medium** | 종결성 `REVIEW`(WAF·도구 부재)와 조건 변경 시 해결 가능한 재시도 건(예산 소진·프로필 오배정·세션 만료)이 모두 동일 `REVIEW`로 섞여 플래너가 재시도를 놓칠 수 있음 | `report_review` · `lineage_unresolved` | In Progress (Mythos 5.2) — 워커에 명시적 `retry_requested` + `retry_reason`/`retry_hint` 및 `retry_of` 추가, 엔진이 `lineage_unresolved.retry_requests`에 노출 (**동일 사유당 1회 · 대상당 총 2~3회 상한** + 전제조건 변경 검증, 설정 가능) |
| **BUG-09** | XSS·병목 / **High** | 프리셋에 `repeat_safe_get_confirmed: true`가 켜져 있는데도 `xss_probe_plan`이 SPA 해시 라우트 `fragment_query`를 `XSS_GET_SIDE_EFFECT_UNKNOWN`으로 차단해 DOM XSS 프로브 생성이 멈춤 (`150a7e11` `r4_xss_faq_dom`·`r5_xss_faq_dom_retry` 실측) | `src/base_harness/tools/builtin/xss/` | Open — `repeat_safe_get_confirmed` 활성화 시 `fragment_query` DOM GET을 안전 경로로 인정하도록 수정 |
| **BUG-10** | SQLi·병목 / **Medium** | 프리셋 `sqlmap_sqli_scan.max_requests: 200` 고정 상한 때문에 `groupBy` 등 SQLi 스캔이 `SCAN_REQUEST_BUDGET_EXCEEDED`로 결론 전 중단되며 재시도 시에도 예산 확대 불가 (`150a7e11` `r5_sqli_stats_groupby_retry` 실측) | `experiments/*.json` · `sqlmap` 설정 | Open — `sqlmap_sqli_scan.max_requests` 상향(예: 500~800) 및 재시도 시 예산 확장 경로 검토 |
| **BUG-11** | Download·병목 / **Medium** | `file_download_proof`가 `/etc/passwd` 고정 마커(`root:x:0:0:`)에만 의존해, 상담 첨부 `fileId` 등 실제 경로 탐색 표면을 찾아 프로브를 돌려도 `TRAVERSAL_CONTENT_INCONCLUSIVE` `REVIEW`에 묶임 (`150a7e11` `r9_file_download_proof` 실측) | `src/base_harness/tools/builtin/file_download/` | Open — 응답 차이·대상 파일 다중 마커/상대경로 검증 보강 |
| **BUG-12** | Judge·병목 / **High** | 실행이 `planner_aborted`로 종료되면 사후 Layer 3 LLM Judge가 자동 실행되지 않아, 이미 증거와 함께 수집된 패시브 취약점(보안 헤더·CORS 반사·DB 에러 노출 등)이 `FAIL`로 승격되지 못함 (`150a7e11` 실측) | `src/base_harness/ui_jobs.py` · `judge` 실행 경로 | Open — `planner_aborted`(부분 완료) 종료 시에도 수집된 증거가 있으면 Layer 3 Judge 자동 실행 |

---

## 2. 도구 · 하네스 제약으로 미검증된 점검 영역 (Open Follow-up)

| 영역 | 현재 하네스 제약 | 후속 조치 |
| :--- | :--- | :--- |
| **쿠키 / 세션 · 인증 토큰 변조** | `http.py`에서 `Set-Cookie`/`Authorization` `[masked]` 처리 + `session_id`와 명시적 `Cookie` 헤더 동시 사용 금지 | 전용 토큰/쿠키 변조 검증 도구 또는 안전한 테스트 세션 조작 옵션 추가 후 부분 재실행 |
| **전문 검증기 미지원 카테고리** | 리다이렉트·요청 횟수 제한·CSRF·SSRF·XXE 등은 `assurance-1` 결정적 검증기 없음 (`general` + `pentest_oracle` + Judge 의존) | 카테고리별 전용 `objective` 및 Layer 3 Judge 기준 보강 후 부분 재실행 |
| **SQLi 잔여 경로** | 숨김/비표준 파라미터, `sqlmap` 예산 한계 | SQLi 전용 타겟 프리셋으로 잔여 경로 부분 재실행 |
| **미방문 POST / 상태 변경 경로** | `objective` 쓰기 금지(가입·비번변경·이체·삭제) 및 JS 번들 미노출 경로 | 비파괴 테스트 데이터·허용 경로 명시한 부분 목표로 별도 실행 |

---

## 3. 해결 완료 버그 · 주요 수정 이력 (Resolved)

| 구분 | 증상 및 원인 | 해결 내용 | 커밋 |
| :--- | :--- | :--- | :--- |
| **Iter35-B** | Claude CLI 플래너가 매 라운드 새 `--session-id`를 열어 300K 토큰을 매번 `1h cache write` (캐시율 8.9%), 스레드별 세션 단절 | 크로스-라운드 `--resume` + 델타 업데이트(`round_session.py`, `round_delta.py`), run 단위 `prompt_cache_key`, `compact_boundary` 리베이스, 가이던스 교체 시 스냅샷 강제, 인플라이트 해제 레이스 방지 (라이브 R2 59.9% → R3 68.5%+, 리플레이 87%) | `fc6d01e`, `bac8dc7`, `c4c89b4` |
| **Iter35-A** | UI 작업 서버(`8766`) 실행 시 `ui_jobs.py`가 `base_config.login_credentials`를 빈 `bearer_credentials`로 덮어써 `browser_login`에 `credential_id`가 사라지고 로그인 전면 실패 | `_job_login_credentials`로 `.env` 자격증명 보존 + 기본값 `_ORIGIN` 필수(fail-closed) 및 `PolicyConfig` 호스트 스코프 검증 + 로컬 `.env` `_ORIGIN` 설정 | `6599361`, `81bf2d6`, `436e649`, `884a1df` |
| **UI 프리셋** | 정적 `checklist_pdf` 키가 있는 프리셋을 `8766` 작업 서버로 시작하면 `checklist_pdf_unsupported`로 거부됨 | `Opus 5.5` 프리셋에서 정적 `checklist_pdf` 제거(런타임 `attachments` 첨부로 통일) | `9c4b5e6` |
| **XSS 수집기** | `LABBIT_XSS_FIRE_PUBLIC_BASE_URL` 미설정으로 XSS 발화 프로브가 기록되지 않음 | `start-server.sh`에서 `base_harness.xss_fire.collector`(포트 `8787`) 기본 기동 및 환경변수 자동 export | `3941924` |
| **Iter34 (UI)** | 보고서 하단 표에는 Layer 3 AI 판정이 있으나 상단 요약 `AI_CANDIDATE`가 `0`으로 표시; 권한 요청 패널 스크롤 불가; 그래프 노드 추적 불가 | 상단 `AI 판정·AI 추정` 바 및 Layer 3 카드 추가, 권한 패널 스크롤, `/node-trace`·`/judge-summary` API 및 그래프 노드 더블클릭 추적 다이얼로그 구현 | `6297d1c`, `cfd6c2f`, `600eee7`, `e98787e` |
| **Iter33 (캐시)** | `claude_cli`가 매 턴 `--no-session-persistence`로 전체 히스토리를 재전송해 캐시 적중률 22.8%(비용 $604) | `--session-id` / `--resume` 델타 `stdin` + 32-세션 LRU 풀 + `O_NOFOLLOW` 트랜스크립트 정리 + `workdir` refcount (워커 캐시 61~95%) | `bf544a5`, `5a0d882`, `f78901b` |
| **UI 목록 / Judge** | 65자 `run_id`가 64자 정규식에 걸려 UI에 미표시; `HEAD 200` 0바이트 응답이 Judge에서 `empty_response`로 탈락 | Python·`artex-web` 전체 ID 정규식 64→128자 확장; RFC 9110 `HEAD` 0바이트 응답 Judge 허용 | `ea20bc3`, `f57c567` |
| **Iter32 (도구·Judge)** | `NO_ADMISSIBLE_EVIDENCE` 32% 탈락, `dom_get`이 XSS SPA 도구 제거, BOLA receipt 실패 사유 불투명, SQLi `REVIEW` 보고 불가, 인벤토리 후보 사유 없는 보류 | Judge 0바이트·`body.bytes`·`http_extract` 바인딩 수정(`NO_ADMISSIBLE_EVIDENCE` 0%), XSS `api_spa_get` 체인, BOLA receipt/seed 사유 코드화, SQLi `report_review` + remedy, 인벤토리 보류 사유 명시 | `5ab5514`, `21b789b`, `bf4f122`, `54fcf0e`, `fffd9fb`, `1dd9b01`, `fb1001f` |
| **Judge CLI** | `claude_cli` provider의 `base_url`이 비어 있을 때 `judge_cli.py`에서 `TypeError` 발생 | 빈 `base_url` 시 `endpoint_origin = f"{config.api_format}://local"` 폴백 처리 | `bc31dee` |
| **OpenAI OAuth** | OpenAI OAuth 게이트웨이가 SSE 스트림 응답에 `Content-Type` 헤더를 생략해 `model_exchange_capture_failed` 발생 | `ExchangeHTTPClient._send_single_request`에서 `_requests_stream(body)` 기반으로 청크 SSE 파싱 허용 | `8bbc5a4` |
