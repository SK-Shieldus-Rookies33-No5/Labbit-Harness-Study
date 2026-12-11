# base-harness 버그 · 이슈 트래커

- **기준 브랜치**: `main` / `ctype-lab/intent-context-lineage` (`5370e29`)
- **최종 갱신**: 2026-12-12
- **Notion 원본**: [base-harness 버그 · 이슈 트래커](https://app.notion.com/p/4331fd9f0c6681378addf14559329e70) (`LLM 인사이트 정리(웹팀)` 하위 페이지)

---

## 1. 미해결 버그 · 이슈 (Open)

| ID | 영역 / 심각도 | 증상 및 원인 | 위치 / 근거 | 상태 / 후속 조치 |
| :--- | :--- | :--- | :--- | :--- |
| **BUG-06** | 보안 / **Medium** | 4자 이하 짧은 작업 비밀번호가 `run.sqlite3` `public_reports` 및 발행 JSON/Markdown 보고서의 `planner_terminal`에 그대로 에코될 수 있음 (BUG-01 작업 중 Astra 6.2·Opus 5.5 교차 발견) | `src/base_harness/reports/` · `public_reports` | Open — 발행 보고서·`public_reports` 저장 경계에도 run credential redactor 적용 |
| **BUG-08** | 워커·가이던스 / **Low** | 이전 워커가 생성한 익명 테스트 레코드의 조회 키(`applicationNo`, `checkCode` 등)를 워커가 비밀 값으로 오인해 `http_request` 전달을 주저하고 매번 `http_extract`로 재파싱하느라 툴콜을 소모함 | `prompts/` · `sqli-prove` 스킬 | Open — 비밀번호·세션 토큰과 비비밀 일회용 테스트 레코드 조회 키를 명확히 구분해 기준선 GET 즉시 실행 허용 |
| **BUG-11** | Download·병목 / **Medium** | `file_download_proof`가 `/etc/passwd` 고정 마커(`root:x:0:0:`)에만 의존해, 상담 첨부 `fileId` 등 실제 경로 탐색 표면을 찾아 프로브를 돌려도 `TRAVERSAL_CONTENT_INCONCLUSIVE` `REVIEW`에 묶임 (`150a7e11` 실측; `auth_context_handoff` 누락은 Iter40 BUG-15에서 해결) | `src/base_harness/tools/builtin/file_download/` | Open — 응답 차이·대상 파일 다중 마커/상대경로 검증 보강 |
| **BUG-16** | 판정·UI / **Medium (P1)** | (1) `report_finding`이 FAIL로 수리한 항목이 ledger에서 `WITNESS_NOT_ADMISSIBLE`로 조용히 REVIEW 강등(`#29`, `#33`); (2) 사후 Judge 실행 중 열려 있는 UI 보고서(`published-report.tsx:140`)가 1회만 조회해 완료된 Judge 요약을 자동 갱신하지 못함 | `findings.py` · `verdict_tiers.py` · `artex-web/.../published-report.tsx` | Open — `report_finding` 단계에서 승인 판정·부재 증거 안내 즉시 반환 및 UI 폴링 보강 |
| **BUG-20** | 프로토콜·로컬모델 / **High (Iter44)** | `report_finding`(Qwen 99콜, 에러 43.4%) + `report_review`(17콜, 에러 47.1%) 합계 116콜 중 44% 실패 — 엄격한 스키마/증거 필드 불일치로 반복 재시도 | `src/base_harness/tools/builtin/report/` · `findings.py` | Open (Iter44 편입) — 에러 복구 가이드·필드 계약 단순화 |
| **BUG-21** | 오라클·로컬모델 / **High (Iter44)** | `pentest_oracle`이 Opus 3콜(0% 에러) 대비 Qwen 65콜(에러 40.0%, 35.6s) 소모 — 입력/기준선 프로토콜이 로컬 모델에 과도한 부담 | `src/base_harness/tools/builtin/oracle/` | Open (Iter44 편입) — 로컬 모델 친화적 입력 계약·자동 기준선 연동 |
| **BUG-22** | BOLA·프로토콜 / **High (Iter44)** | BOLA 4단계 수동 파이프라인(`register_inventory`→`seed_account_list`→`find_candidates`→`verify_case`)에서 Opus `register_inventory` 4/4(100%), Qwen `seed_account_list` 3/3(100%)·`verify_case` 6/8(75%) 실패 | `src/base_harness/tools/builtin/bola/` | Open (Iter44 편입) — BOLA 시드 자동화 및 복합 검증 파사드 |
| **BUG-23** | E2E·프로토콜 / **Medium (Iter44)** | `browser_e2e_discover`가 Opus 2/2(100%, 20.6s), Qwen 3/3(100%) 양 모델 모두 100% 실패 (Opus는 `session_discover`+`catalog`+`prepare_e2e_body`로 우회) | `src/base_harness/tools/builtin/browser_e2e/` | Open (Iter44 편입) — 100% 실패 원인 수정 및 E2E 탐색 도구 통합 |
| **ENH-04** | 컨텍스트·대용량 / **High (Iter43)** | `api_inventory` 첫 호출 20,000자 절단, `http_extract` 22.1%(Opus)/13.0%(Qwen) 재조회 루프, `intent_lineage` 고정 상한(`2,242B`/`11,247B`/`150건`)으로 `truncated` 반복 | `intent_lineage` · `http_extract` · `api_inventory` | Designing (Iter43 — Mythos 5.2 RFC + Astra 6.2 리뷰 완료, 4건 계약 보강 예정) |
| **ENH-05** | 프로토콜·파이프라인 / **Medium (Iter44)** | `file_download`(4단계), `xss`(4~5단계), `blind_sqli`(2단계, Qwen `blind_sqli_verify` 3/3 100%·`sqli_review_captures` 4/6 66.7% 실패) 등 도메인별 직렬 체인이 다수 턴을 소모 | `src/base_harness/tools/builtin/{file_download,xss,sqli}/` | Open (Iter44 편입) — 도메인별 복합 검증 파사드(계획+검증 결합) |
| **ENH-06** | 영속성·복구 / **High (Iter43-B)** | `RunState`와 `RunManager`/`_ManagedRun`이 인메모리에만 유지돼 서버 재기동·중단 시 마지막 완료 라운드부터 복구·재개 불가 (`run.sqlite3` WAL에 `public_events`/`traffic_entries`는 이미 영구 저장됨) | `run_db.py` · `engine/run_state.py` · `engine/runtime.py` · `engine/manager.py` · `ui_jobs.py` | Open (Iter43-B 편입) — `run_checkpoints` 테이블 + 라운드 재개 + `POST /runs/{run_id}/resume`·`--resume-run` (Iter42 Slice 1 머지 직후 착수) |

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
| **Iter42 (ENH-03 — Slice 1/2/3)** | (1) 동일 대상 구 `REVIEW` 미정리·반복 재진술, (2) 인증/기준선 다단계 사다리(Qwen 198콜·45% 에러), (3) vLLM 플래너 크로스-라운드 KV 캐시 미스 | **Slice 1 (`supersession.py`)**: 동일 호스트 주체 구 `REVIEW` 자동 supersession + `restated` 표시 그룹핑 + `retry_ledger`/`_planner_findings` 연동 + `ToolOutput.verifier_subject` 타입드 사이드 채널 및 전 컴포넌트 대소문자 무시·짧은 토큰 시크릿 필터(레거시 퍼블릭 바이트 100% 보존); **Slice 2 (`auth_handoff` `action="ensure"` + `verifier_baseline.py` + `call_scope.py`)**: 1-call 인증 획득/재검증/신원확인/게시 + 읽기 전용 기준선 헬퍼 + `http_request` 정책 동등성·감사 이벤트 보존; **Slice 3 (`round_session.py` + `openai_compat.py`)**: opt-in `cross_round_delta` 리플레이 + 실제 HTTP 전송 1:1 `planner_round_shape` + V5/V6 캐시 프로브 — **943+ 통합 테스트 통과, Ruff clean, Astra 6.2 최종 통합 리뷰 PASS** | `f7b1666`, `e3f150e`, `4871e35`, `7d9c83e`, `5370e29` |
| **Iter41 (BUG-17/18/19 + Multipart Redaction)** | `xss_scope_mode=origin`에서 SPA 검색 API GET이 Playwright `query_not_allowed`로 차단(`BUG-17`), `multipart/form-data` 저장형 XSS 폼 거부(`BUG-18`), 워커의 임의 소액 `sqlmap` `max_requests` 자가 중단(`BUG-19`), `multipart/form-data` 민감 필드 공개 트랜잭션 미마스킹 | 정확한 재승인 `expected_api_url`에 한해 origin-scope 쿼리 허용 + 비비밀 진단 코드(`BUG-17`), 엄격한 `multipart/form-data` 텍스트 필드 지원 + RFC 9110 따옴표-인식 `Content-Type` 파서 + 헤더 다중성 보존(`BUG-18`), `sqlmap_sqli_scan.max_requests` 선택 인자화(기본=작업 상한)(`BUG-19`), `redaction.py` `multipart/form-data` 민감 필드·RFC 2231·MIME 주석·stdlib 교차검증·bare-CR·2KiB 가드 마스킹 — **481+ 테스트 통과, Ruff clean, Astra 6.2 최종 통합 리뷰 PASS** | `81e4cad`, `63737ca`, `99c0eec`, `96b2a7c` |
| **Iter40 (BUG-14/15)** | 예산/타임아웃 중단 `sqlmap` HAR 누락 → 런 전체 `secret_coverage_incomplete`·인벤토리 보류·플래너 블라인드(`14f39847`), `AuthContextError` 불투명 축소, `file_download_proof` 인증 핸드오프 누락, `depends_on` 0-에러 게이트 스킵 | 게이트웨이 요청 로그 기반 증명 + 안전 `Accept-Encoding` + 헤더 EOF·중복 소수점/지수·선언 문자셋 불일치 fail-closed(`BUG-14`), 고정 비비밀 `AuthContextError`/HTTP/TLS/StreamError 사유 전달 + `file_download_proof` `auth_context_handoff` 추가 + 회복된 프로듀서 `depends_on` 허용 및 `dependency not ready: <code>` 기록(`BUG-15`) — 503/503 통합 테스트 통과, ruff 통과 | `72f4bb0`, `5127c82`, `2bff2b0`, `7b9e747`, `07f282d`, `45a310a`, `a340897`, `4dfc717`, `0987a0b` |
| **Iter39 (BUG-07/09/10/12)** | XSS SPA `fragment_query` 차단(`XSS_GET_SIDE_EFFECT_UNKNOWN`), `sqlmap` 전역 200 하드캡, UI 실행 및 `planner_aborted` 시 사후 Layer 3 Judge 누락, 전문 검증 프로필 8콜 예산 소진 | `_xss_http_get_scope_check` fragment 분리 + `:0` 포트 거부(`BUG-09`), 작업별 `sqlmap_sqli_scan.max_requests` 전역 상한 해제 + 전 판정/매니페스트 기록 + 5개 full-checklist 프리셋 600(`BUG-10`), CLI/UI 공통 `should_run_post_run_judge` 적격 판정(`BUG-12`), 전문 프로필 12/16 하한 및 라운드 헤드룸 배분(`BUG-07`) — 693/693 통합 테스트 통과, 교차 리뷰 전부 PASS | `f99be92`, `15f0d8d`, `e66e6d1`, `a940d14`, `21cb5fb`, `164dbb0`, `54a6c3b`, `9385b26`, `f82fb39`, `755a6e9` |
| **BUG-13 (Spark vLLM)** | `responses.py`가 입력 메시지에 `"type": "message"`를 생략해 Spark vLLM `/v1/responses` 멀티턴 재시도 시 `HTTP 400 Cannot determine type of 'item'` 발생 (`f659e40f`) | `responses.py:88`에 `"type": "message"` 명시 + 회귀 테스트 추가 (실서버 프로브 400→200, `b179fd4f` R7까지 `http400: 0` 실증) | `11ad865` |
| **Iter38 (ENH-02)** | 초반 라운드에서 미인증·시드 누락·예산 소진으로 `REVIEW`에 묻힌 항목들이 후반에 전제조건이 충족돼도 재검증 없이 Judge로 넘어감 | Pre-Judge 1회성 `COMPLETE` 래치 + `final_review_sweep`(`max_final_review_sweep_rounds` 0~2 기본 1), `retry_hint` 최소 예산 하한, 종속/권한복구 grant 회수 및 held `COMPLETE` 폴백 (235/235 통과, Astra 6.2 PASS) | `ea6f142`, `a28a603`, `f611a34` |
| **Iter37 (ENH-01)** | 종결성 `REVIEW`와 조건 변경 시 해결 가능한 재시도 건이 섞여 플래너가 재시도를 놓침 | `retry_requests.py`, `RetryRequestFinding`, `IntentTask.retry_of`, `lineage_unresolved.retry_requests`, `max_retries_per_reason=1`/`max_retries_per_target=3`, grant 회수·키 섀도잉 방지 (143/143 통과, Mythos 5.2 + Astra 6.2 PASS) | `04c2b88`, `8ff9fba`, `661325e`, `6482a47`, `3663702`, `7f2271a` |
| **Iter36 (BUG-01~05)** | `public_events` 요약 미마스킹, 플래너·BOLA·브라우저 세션 원본 `user_id` 노출, Claude CLI thinking 미캡처(`omitted`), 사전 실패 UI 테스트 8건 및 OAuth 편집 데이터 유실, PIN 오리진 미검증·`{{ENV:}}` 보간 | `mask_public_event_secrets` 재귀 마스킹(`engine_run_finished` `settlement` 보호), run-local 불투명 별칭(`account-<hmac>`) + BOLA 영수증/브라우저 세션 역조회·투영, `--thinking-display=summarized`, OAuth 제공자 보존 + 8개 테스트 수정, PIN `_ORIGIN` fail-closed + 실행 시점 검증 + `ExchangeCapture` JSON 값·인자키 마스킹 (Astra 6.2 통합 리뷰 PASS) | `cd02e54`, `7c96da5`..`30233f1`, `82a9680`, `052117c`, `c08d013`, `9964806`..`0a381ba` |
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
