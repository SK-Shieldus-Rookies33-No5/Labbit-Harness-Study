# Phase 4. Layer 3 Judge, 체크리스트 PDF & 호스트 검증기 고도화 (12/04 ~ 12/07)

- **기간**: 2026-12-04 ~ 2026-12-07
- **커밋 범위**: `22baa3d..82f6280` (전체 144 commits / First-Parent 96 commits · 400 files, +76,945 / -8,601)
- **Notion 원본**: [Phase 4 페이지](https://app.notion.com/p/4331fd9f0c6681ed9d58eb4bd843d3cc)
- **핵심 목표**: 오프라인 증거 기반 Layer 3 LLM Judge, 점검기준표 PDF 바인딩, `pentest_oracle`·`sqlmap` 원콜 호스트 검증기 및 4대 워커 그룹 완성

---

## 1. Detached Layer 3 LLM Judge & 체크리스트 PDF (`12/04 ~ 12/05`)
- `9cb2072`, `f11eef5`, `a1b8a85`, `70f56db`: **Detached Layer 3 증거 기반 Judge** 구축 및 실행 커밋 직후 자동 사후 판정 → `report.md` 권고 섹션 자동 임베딩.
- `95ffb64`, `0438e93`, `72eb81f`, `0646ce5`: `Labbit점검기준표.pdf` 코어·와이어링 및 **바인딩 v2**(SQLi·오라클·브라우저 XSS·파일 다운로드·패시브 계약 FAIL을 체크리스트 항목에 자동 귀속).
- `0a09bba`, `322152b`: 모델 판정을 `REVIEW`로만 허용하는 Strict Mode(옵트인) 및 분리 아카이브 테스트.
- `c1c3b74`: 대형 실행에서 Judge 항목이 누락되지 않도록 항목별 증거 투영 개선.

---

## 2. 호스트 검증기 고도화 (`pentest_oracle` · `sqlmap` · Stored XSS · BOLA) (`12/05 ~ 12/07`)
- `068f6c0`, `dc33170`: `VerifiedSqlmapScan`을 **`HostVerifierAttestation`**으로 일반화하고 HTTP 기록 전송(`send_recorded`) 분리.
- `2b854db`~`81d8830`, `2310639`, `cb89d71`: **`pentest_oracle`** 카탈로그·게이트웨이·러너·캡슐 검증·프로필·스킬 전면 통합(GET + POST JSON/Form 베이스라인 지원, `max_calls` 50회 상한 해제).
- `0ebe1bc`, `619b2cd`, `abfb77e`: **`sqlmap_sqli_scan`**을 주력 원콜(one-call) SQLi 검증기로 승격하고 실제 `sqlmap 1.10.11` 기준 갭 해소.
- `8b76e65`, `338a99d`: 원콜 Stored XSS 호스트 검증기 `xss_verify_stored_flow` 추가.
- `8eb2615`, `604bab3`, `22711cb`, `c0ea496`: 호스트 증명 기반 BOLA GET 읽기 검증(`bola_read_attestation`) 및 `body_digest` 증명 기본 내장화.
- `f162412`: 워커 간 중복 스크립트 수집을 막는 실행 전역 읽기 전용 **`run_api_inventory` 캐시** 추가.

---

## 3. 4대 작업 그룹 & 오프라인 벤치마크 & 복원력 (`12/06 ~ 12/07`)
- `91a4171`, `2455bd1`, `e58b082`: Astra 승인 설계 기반 **4대 작업 성격 그룹**(`group:recon_auth`, `group:authz_logic`, `group:machine_oracle`, `group:browser_verify`)을 `worker_profiles` 셀렉터로 지원.
- `1b8e0cf`, `4e47a5f`, `9b0a1bc`: 오프라인 전체 커버리지 취약점 벤치마크 설계 및 다중 캠페인 커버리지 병합.
- `21d1aac`, `31bafaa`: `artex-web`에 보증 티어·구조화 발행 보고서 뷰 추가 및 단독 아카이브 뷰어(`web/`) 통합.
- `3c7aa64`, `82f6280`: 2단계 결정론적 인텐트 복구·부분 회수(partial salvage), HTTP 408/`Retry-After` 백오프 재시도.
