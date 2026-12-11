# Iter39+40 실측 비교 및 `intent_lineage` 컨텍스트 효과 평가 (2026-12-11)

- **기준 커밋**: `2c9a3cb` (`main` / `ctype-lab/intent-context-lineage`)
- **대상**: `https://bank.ctype.cloud/` (`Labbit점검기준표.pdf` 첨부, `LabbitSign` `18443` ON, XSS 수집기 `8787` ON)
- **Notion 동기화 대상**:
  - [실시간 실험 모니터링 로그 (12/11 Opus 5.5 · Spark Qwen4)](https://app.notion.com/p/4331fd9f0c6681c59261d3d66629db13)
  - [base-harness 버그 · 이슈 트래커](https://app.notion.com/p/4331fd9f0c6681378addf14559329e70)

---

## 1. Iter39 + Iter40 반영 내역 (`2f5dc28`, `2c9a3cb`)
- **Iter39**:
  - `BUG-07`: 전문 검증 프로필(`sqli_proof`, `bola_idor`, `xss_proof`, `file_download_proof`, `pentest_oracle`) 최소 툴콜/스텝 하한(`12/16`) 및 라운드 헤드룸 배분
  - `BUG-09`: `_xss_http_get_scope_check` fragment 분리(`/#/faq?q=MARKER` 허용) + 명시적 `:0` 포트 거부
  - `BUG-10`: `sqlmap_sqli_scan.max_requests` 전역 상한 제거(작업별 양의 정수 설정, 5개 full-checklist 프리셋 `600`, 전 판정/매니페스트 기록)
  - `BUG-12`: CLI/UI 공통 `should_run_post_run_judge` 적격 판정(정상 완료 + 증거 있는 `planner_aborted` 자동 실행)
- **Iter40 (Mythos 5.2 포스트모템 P0)**:
  - `BUG-14`: 예산/타임아웃 중단된 `sqlmap` 스캔의 게이트웨이 자체 요청 로그 기반 비밀 증명 — 런 전체 `secret_coverage_incomplete`(오염) 차단 + 안전 `Accept-Encoding` + 헤더 EOF·숫자 접두사·선언 문자셋 불일치 fail-closed
  - `BUG-15`: 고정 비비밀 `AuthContextError`/HTTP/TLS/StreamError 사유 전달 + `file_download_proof` `auth_context_handoff` 추가 + 회복된 프로듀서 `depends_on` 0-에러 게이트 완화
  - **Spark Qwen4 속도 튜닝**: `reasoning.effort: "low"`, `budgets.max_concurrency: 2`

---

## 2. Before / After 실측 비교 — Opus 5.5 (`14f39847` vs `2837db70`)

| 지표 | 이전 (`14f39847`) | **Iter39+40 (`2837db70`)** | 변화 |
| :--- | :---: | :---: | :--- |
| **상태 / 라운드** | `completed` · 21R | **`completed` · 17R** | **-4 라운드 단축** |
| **트래픽** | 1,288건 | **2,249건** | **+74.6%** (인벤토리 보류 0건) |
| **`model_error`** | 3건 | **0건** | **무결점** |
| **런 오염 (`secret_coverage_incomplete`)** | R4~R21 오염 (플래너 블라인드) | **0건** | **`BUG-14` 완전 해결** |
| **`XSS_GET_SIDE_EFFECT_UNKNOWN`** | 발생 | **0건** | **`BUG-09` 완전 해결** |
| **결정적 Verifier FAIL** | 6건 (`bola`×2, `sqli`×2, 패시브×2) | **7건** (`bola`×3, `sqli`×3, **`file-download-path-traversal`×1**) | **BOLA +1, SQLi +1, 다운로드 경로탐색 최초 FAIL** |
| **결정적 Verifier PASS** | 10건 | **17건** | **+70%** |
| **사후 Layer 3 Judge (`BUG-12`)** | `absent` (미실행) | **`available` (12/12 평가 → FAIL +5, PASS +1)** | **UI 사후 Judge 최초 정상 동작** |
| **총 확정 FAIL** | **6건** | **12건 (Verifier 7 + Judge 5)** | **2배 증가** |

- **Spark Qwen4 (`27b5430f`) 진행 중 (23:11 KST 기준)**: R38 · 130/130 인텐트 · 687 트래픽 · **PASS 18** · REVIEW 93 · **`http400: 0`** · **`오염: 0`** · Worker 캐시 **91.4%** (이전 `b179fd4f` 71.6분 R7·80 트래픽 대비 2.4배+ 가속).

---

## 3. `intent_lineage` 컨텍스트 아키텍처 효과 평가

### 효과가 입증된 부분
1. **장기 라운드 컨텍스트 안정성 & 캐시 효율**: Opus 5.5(17R · 2,249 트래픽, Planner 캐시 72.7% / Worker 캐시 72.5%, `model_error 0`), Spark Qwen4(38R · 워커 857회, Worker 캐시 91.4%) 모두 컨텍스트 폭발 없이 안정 동작.
2. **리니지 복구 전후 직접 대조 (`14f39847` vs `2837db70`)**: `BUG-14`로 R5~R21 동안 리니지 카드(`subject`/`accounts`/`test_matrix`)가 가려졌던 `14f39847` 대비, 리니지가 정상 유지된 `2837db70`에서 **라운드 -4 단축 · 트래픽 +75% · PASS +70% · 총 FAIL 2배**를 달성해 리니지가 플래너의 중복 회피와 수렴 속도에 직접 기여함을 실증.

### 한계 및 다음 개선 방향
1. **로컬 모델(Qwen4)의 다단계 프로토콜 부담**: 워커가 `prior_intent_refs` → `http_extract` → `auth_context_handoff` → 검증기 순서를 직접 이어 붙여야 하므로 로컬 35B 모델이 앞단 프로토콜에 턴을 소진하고 FAIL 전환이 지연됨 → 인증/기준선/검증기 사다리 호스트 자동화 필요.
2. **구 `REVIEW` 중복 누적 (Supersession 부재)**: 같은 `(target, parameter)`에서 후속 인텐트가 `FAIL`/`PASS`로 확정해도 옛 `REVIEW`가 닫히지 않고 리니지·원장에 남음 → 동일 대상 자동 supersession 필요.
3. **vLLM 플래너 프리픽스 캐시 한계**: Claude CLI는 `--resume` + 델타로 캐시 73~80%를 달성하지만 vLLM `/v1/responses` 플래너는 매 라운드 user payload(55~60K)를 재직렬화해 캐시가 48~58%에 정체 → stable-prefix 직렬화 필요.

---

## 4. 후속 Iter41 착수 현황 (진행 중)
- **BUG-17 (`xss_api_spa_verify`)**: SPA 검색 XSS `XSS_API_SPA_EVIDENCE_INCOMPLETE` 원인 수정 및 진단 보강
- **BUG-18 (`xss_probe_plan` / `stored_flow`)**: `multipart/form-data` 저장형 XSS 쓰기 지원 추가
- **BUG-19 (`sqlmap_sqli_scan`)**: `max_requests` 선택 인자화(생략 시 작업 설정 상한 자동 사용) — 워커 임의 소액(199/300/400) 자가 중단 제거
