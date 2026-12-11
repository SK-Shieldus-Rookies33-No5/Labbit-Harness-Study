# Phase 5. 브라우저 E2E 자동화 & RFC v6 `intent_context_lineage` (12/08 ~ 12/09)

- **기간**: 2026-12-08 ~ 2026-12-09
- **커밋 범위**: `82f6280..b970f30` (전체 70 commits / First-Parent 66 commits · 274 files, +83,478 / -2,218)
- **Notion 원본**: [Phase 5 페이지](https://app.notion.com/p/4331fd9f0c668182b086cde3b29bf807)
- **핵심 목표**: 브라우저 E2E 자동화·암호화 필드 프로브 통합, RFC v6 `intent_context_lineage` 전면 구현, Anthropic 네이티브 캐시 및 Iter1~Iter25 하드닝

---

## 1. 운영 제어 · 네이티브 Anthropic · 브라우저 E2E 자동화 (`12/08`)
- `635b7ca`: 엔진·API·Web UI 전반에 **일시정지/재개(`pause`/`resume`)** 제어 추가.
- `bf1223e`, `f7e5ccc`: **네이티브 Anthropic Messages API** 클라이언트(프롬프트 캐싱, 1h 명시 TTL, UI `api_format`/TTL 설정, thinking 리플레이 폴백).
- `9701167` (PR #22 `feat/browser-e2e-automation`), `298520b`: 브라우저 E2E 세션 자동화 및 리다이렉트·승인 게이트·비밀 마스킹·크롤 안전성 하드닝.
- `a177054`, `ba38e66`, `eaccc99`, `40d26ef`, `0413dbc`: `auth_context_id` 세션 재사용, **암호화 필드 프로브(`e2e_crypto_field_probe`)** 및 `encrypt-field` 어댑터 구현 후 3차 적대적 리뷰(C1~C2, H1~H5, N1~N6, T1, R1~R3) 전량 해소.

---

## 2. RFC v6 `intent_context_lineage` 구현 (Wave 1~3, `12/08`)
- `f7f2d37`, `a5b293a`~`b64ed13` (**Wave 1**): 레거시 와이어 픽스처 기준선 확보, RFC v6 공유 계약·단조 증가 `ExclusionEpoch` 저장소 API 구현 및 Astra 12건 리뷰 전량 반영.
- `c5759bc`, `cd876dd`, `6480a63` (**Wave 2**): 플래너·페이로드·압축·엔진·권한 펜스 4개 슬라이스 병렬 구현 + Astra 적대적 리뷰 10건 해소.
- `b215d1a`, `9ee92bf`, `418ce13`, `5e246f1`, `40ac32f` (**Wave 3**): 통합·인수 테스트 스위트(RFC v6 9.4/10), 파서·Web UI `context_mode` 셀렉터 노출.
- `e82eed1`: `start-server.sh`에서 인스코프 자동 승인(`--auto-approve-in-scope`) 및 `run-read-server` 동시 기동.

---

## 3. Iter1 ~ Iter25 집중 하드닝 (`12/08 ~ 12/09`)
- **KV 캐시 & 페이로드 최적화 (Iter1~Iter3)**: `8a075a4`, `59f0c11`, `371e601`, `dfad005` — 플래너 페이로드 중복 제거·O(1) 압축·키 순서 정렬, `findings`/`prior_decisions` 폴딩, 정적 가이던스 프리픽스 호이스팅.
- **HAR 1.2 & Judge 정밀화 (Iter4~Iter6, Iter25)**: `34339ff`, `b105561`, `b7bbb43`, `b970f30` — 닫힌 HAR 1.2 스키마, `sqlmap` 리프 하베스터, Judge 오하향(false-downgrade) 수정 및 라우트 템플릿/단일 오리진 fail-closed 바인딩.
- **리포트·UI·보안 하드닝 (Iter7~Iter13)**:
  - `58512ab` (Iter7): `report.md`·`judge_assessment.md` 상단 FAIL/REVIEW/PASS 요약 및 테이블 우선 레이아웃.
  - `ab4ae4c`~`7542d3d` (Iter8~10): CLI 실행 Web UI 읽기 전용 노출, 워커 중간 일시정지/재개 수정, 오프라인 Judge 정책 리플레이 CLI.
  - `2956a87`, `a1acf1d`, `3ff53f5` (Iter11~13): 닫힌 아카이브 RO 오프너, 바운드 단일 패스 **`_SecretRedactor`**, 128 MiB 하 obs-fold/Markdown 마스킹, `e5d596a` 계보 DAG 그래프(줌·SVG/PNG 내보내기).
  - `fe06a81`, `a64ff2f`, `bee2ae1`: 원자적 `auth_context_handoff` 리스·`Set-Cookie` 격리, `sqlmap` 탐지 정확도 옵션, UI `xss_browser` 기본 활성화.
