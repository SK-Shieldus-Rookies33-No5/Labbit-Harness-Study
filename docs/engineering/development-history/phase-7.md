# Phase 7. 하이브리드 실전 튜닝 & Iter35 최종 안정화 (12/10 ~ 12/11)

- **기간**: 2026-12-10 ~ 2026-12-11
- **커밋 범위**: `3941924..f661ccd` (전체 11 commits / First-Parent 8 commits · 18 files, +2,787 / -23)
- **Notion 원본**: [Phase 7 페이지](https://app.notion.com/p/4331fd9f0c6681248d0fea2a6a3b652e)
- **핵심 목표**: 하이브리드 실전 운용에서 발견된 두 가지 핵심 병목(UI 로그인 자격증명 유실 + 플래너 크로스-라운드 캐시 미스)을 근본 해결하고 이슈 트래킹 체계 확립

---

## 1. 역할 분담 하이브리드 프리셋 검증 (`5d84591`)
- Daybreak 없는 `gpt-6.2-sol`의 공격 오라클 자체 거부(`c9bb2254`, `efee42f5`)를 실험적으로 확인한 뒤, **Mythos 5.2 (Planner / Judge / `recon_auth` / `authz_logic`) + Basalt Qwen4 (`machine_oracle`) + Opus 5.5 (`browser_verify`)** 하이브리드 프리셋을 구축.
- 라이브 실행(`19751271`, 44라운드)에서 **전체 워커 호출의 75.6%(700/926회)를 무료 Basalt Qwen4가 소화**하며 `sqlmap` 114회·`pentest_oracle` 71회·SQLi 확정 4건을 달성했으나, 동시에 두 가지 핵심 결함을 발견.

---

## 2. Iter35-A: UI 작업 서버 로그인 자격증명 보존 (`6599361`, `81bf2d6`, `436e649`, `884a1df`)
- **원인**: `ui_jobs.py:3475`에서 `base_config.login_credentials`를 빈 `bearer_credentials`로 덮어써 UI 실행 시 `browser_login`에 `credential_id` 필드가 사라지던 버그.
- **해결 (Opus 5.5 구현 ↔ Astra 6.2 보안 리뷰 2회)**:
  - `_job_login_credentials`로 `.env` 자격증명 보존 및 job 스코프 `bearer_credentials` 병합.
  - Astra 6.2 리뷰 반영: **기본값 `_ORIGIN` 필수(fail-closed)** + `PolicyConfig` 호스트 스코프 검증 + 명시적 운영자 옵트인(`--allow-env-login-credentials`) + `ScriptedClient` 정상 완료 마스킹 테스트.
  - 이 과정에서 기존 `engine/runtime.py:1193` `public_events` 요약 미마스킹 결함(`BUG-01`)을 추가 발견해 `strict xfail`로 고정.
- **라이브 검증 (`150a7e11`)**: `browser_login` 스키마에 `credential_id: ['sqli', 'test1', 'test2', 'test3']` 정상 노출 확인.

---

## 3. Iter35-B: Claude CLI 플래너 크로스-라운드 캐시 (`fc6d01e`, `bac8dc7`, `c4c89b4`, `1a19b41`)
- **원인**: ① 플래너가 매 라운드 전체 상태 JSON을 새 user 메시지로 덮어써 매 라운드 300K `1h cache write`(캐시 8.9%), ② 엔진 각 라운드가 새 스레드에서 실행돼 스레드 스코프 세션이 단절됨.
- **해결 (Mythos 5.2 구현 ↔ Astra 6.2 리뷰 2회, 총 9건 BLOCK 전량 해소)**:
  - `planner/round_session.py`, `planner/round_delta.py`, `prompts/planner/round_update.md` 신설: 2라운드부터 `--resume`으로 상태 델타만 전송하고, 압축·재시도·실패 라운드·8라운드 경과·60% 예산 도달 시 자동 풀 스냅샷 리베이스.
  - run 단위 `prompt_cache_key` 격리, `compact_boundary` 감지 리베이스, 가이던스 교체·철회 시 풀 스냅샷 강제, 엔진 수락 라운드 인덱스 검증, 인플라이트 `release_sessions` 레이스 방지, `planner_tools` 전환 시 세션 해제.
- **검증 결과**:
  - 통합 테스트 **190 passed, 1 strict xfailed, 0 failed**.
  - 실제 45라운드 상태 리플레이: 세션 캐시 읽기 **~7% → ~87%**.
  - 라이브 검증(`150a7e11` Opus 5.5): **R1 30K 생성 → R2 30K 100% 히트(59.9%) → R3 50K 100% 히트(68.5%+)**.

---

## 4. UI 프리셋 정리 & 이슈 트래커 체계화 (`9c4b5e6`, `f661ccd`)
- `9c4b5e6`: Opus 5.5 프리셋 정적 `checklist_pdf` 제거로 `8766` UI 작업 서버 런타임 PDF 첨부 호환.
- `f661ccd`: [known-issues.md](../known-issues.md) 및 [Notion 버그 · 이슈 트래커](https://app.notion.com/p/4331fd9f0c6681378addf14559329e70) 동기화 체계 구축.
