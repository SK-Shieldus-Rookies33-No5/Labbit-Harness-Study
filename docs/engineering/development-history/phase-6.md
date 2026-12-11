# Phase 6. 프론티어 모델 연동 & 대규모 실전 병목 해소 (12/10)

- **기간**: 2026-12-10
- **커밋 범위**: `b970f30..3941924` (38 commits · 123 files, +12,644 / -250)
- **Notion 원본**: [Phase 6 페이지](https://app.notion.com/p/4331fd9f0c6681269afde1370dfae802)
- **핵심 목표**: Claude CLI·ChatGPT OAuth 등 프론티어 모델 공식 연동, 대규모 실전 실험에서 드러난 도구·Judge·캐시·UI 병목 집중 해소

---

## 1. Iter26 ~ Iter31: 멀티 프론티어 모델 연동 & 스케일 확장
- `17f888c` (Iter26): 풀체크리스트 스캔용 `xss_browser.scope_mode='origin'` 추가.
- `8066911`, `79df393`, `11f6e0e` (Iter27): 발행 보고서·프록시 응답 한도 32 MiB → **128 MiB** 확장, 네이티브 루프백 로컬 서명기, `sqli-prove` 스킬 감사.
- `0a5f880` (Iter28): 보고서에 플래너·워커·전체 토큰 사용량 통계 추가, `max_concurrency: 1` 안정화.
- `2012fcf` (Iter29): 슬라이딩 윈도우 완료 카드 폴딩 및 최소 컨텍스트 거부 재시도.
- `588a810`, `8bbc5a4`, `562e694` (Iter30): 공식 **Sign in with ChatGPT (`dynamic_agent_client`) OAuth** 어댑터, `Content-Type` 누락 SSE 스트림 파싱 수정, `access_programs.cyber` 지원.
- `136eb26`, `6166c1d`, `bc31dee` (Iter31): 공식 **Claude Code CLI (`claude_cli`)** 프로바이더(캐시·토큰 사용량 집계), Opus 5.5/Mythos 5.2 프리셋, 빈 `base_url` Judge `TypeError` 수정.
- `eec63e5`, `fbec453`, `0bdad16`: Spark vLLM Qwen4(`100.71.231.96:11434`), GPT-6.2-astra OAuth, Mythos+6.2-sol 하이브리드 프리셋 추가.

---

## 2. Iter32: 도구·Judge 인터페이스 대수술 (7 commits)
실전 실험(`da34e8bc`, `7bf1258c`, `05c110f2`)의 실패 원인을 전수 분석해 5개 축을 동시 개선:
- **Judge 증거 바인딩 (`5ab5514`, `21b789b`, `bf4f122`, `ea20bc3`)**: 검증된 0바이트·`HEAD` 응답 허용, `report_finding` 미바인딩 인용 즉시 피드백, `http_extract` 재바인딩 및 `body.bytes` 스냅샷 정합 → **Opus 5.5 기준 `NO_ADMISSIBLE_EVIDENCE` 32% → 0% 달성**.
- **XSS (`fffd9fb`)**: `dom_get`이 SPA 도구를 제거하던 문제를 `api_spa_get` 체인 추가로 해소.
- **BOLA (`54fcf0e`)**: 다중 계좌 receipt/seed 실패 사유 코드와 해결책 명시.
- **SQLi (`1dd9b01`)**: `sqli_proof` 워커에 `report_review` 허용 및 스캔 오류/예산 초과 시 `remedy`·`next_checks` 반환.
- **인벤토리 (`fb1001f`)**: 후보 보류 사유를 명시해 무의미한 재시도 방지.

---

## 3. Iter33 ~ Iter34: 캐시 비용 혁신 & UI 관측성 대폭 강화
- **Iter33 — Claude CLI 워커 세션 이어하기 (`bf544a5`, `5a0d882`, `f78901b`)**:
  - 기존 매 턴 `--no-session-persistence`로 캐시 22.8%($604)에 머물던 문제를 `--session-id`/`--resume` 델타 `stdin` + 32-세션 LRU 풀 + `O_NOFOLLOW` 트랜스크립트 정리 + `workdir` refcount로 해결 → **워커 캐시 61~95% 달성**.
- **Iter34 — UI 리포트·그래프 UX (`f57c567`, `6297d1c`, `cfd6c2f`, `600eee7`, `e98787e`)**:
  - `run_id` 정규식 64→128자 확장(65자 Mythos run UI 미표시 해결).
  - 보고서 상단 `AI 판정·AI 추정` 집계 바 + Layer 3 카드 추가, 권한 요청 패널 스크롤.
  - 읽기 전용 `/node-trace`·`/judge-summary` API 및 **그래프 노드 더블클릭 → 턴별 생각·응답·툴콜 추적 팝업** 구현.
- **인프라 (`b54e577`, `3941924`)**: OpenAI `reasoning.summary`·Claude CLI `stream-json` 캡처 추가, `start-server.sh`에서 **XSS 발화 수집기(`8787`) 기본 기동**.

---

## 4. 이 단계의 6개 모델 벤치마크 성과
- **Mythos 5.2**: 26 FAIL (확정 12 + Judge 14)
- **Opus 5.5 (Iter32)**: 13 FAIL (확정 7 + Judge 6, 탈락률 0%)
- **GPT-6.2-astra OAuth (`general`)**: 10 FAIL (기록 6 + Judge 4)
- **Basalt Qwen4-35b-a3b**: 9 FAIL (확정 5 + Judge 4, 253 tok/s, 캐시 74.9%)
- **GPT-6.2-sol OAuth (`general`)**: 5 FAIL / **GPT-6-sol OAuth (`general`)**: 3 FAIL
