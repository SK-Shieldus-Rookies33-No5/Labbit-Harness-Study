# Labbit Loop (`base-harness`) 개발 보고서

> **대상 저장소**: `base-harness` (`main` 브랜치, 기준 커밋 `cbcfec0`)  
> **개발 기간**: 2026년 11월 13일 ~ 2026년 12월 15일 (KST)  
> **작성일**: 2026-12-15 (KST)

---

## 1. 프로젝트 개요 및 개발 목표

**Labbit Loop (`base-harness`)** 는 LLM 기반 자동화 웹·API 보안 점검의 세 가지 구조적 문제를 해결하기 위해 설계·구현된 에이전트 하네스입니다.

1. **환각(False Positive)과 증거 부재 문제**: 일반 LLM 에이전트는 HTTP 응답을 과대해석하거나 실행되지 않은 페이로드를 취약점으로 보고하는 경향이 있습니다. Labbit Loop는 **호스트 결정론적 검증기(`specialist_verifier`)** 와 **사후 Layer 3 LLM Judge(`llm_assessed`)** 를 분리해, 모든 판정이 저장된 실제 HTTP 트랜잭션·브라우저 실행 증거와 연결되도록 설계했습니다.
2. **장기 탐색 시 컨텍스트 붕괴 및 비용 폭증**: 대형 웹 애플리케이션을 15~73라운드 이상 점검하면 대화 이력이 급격히 길어져 앞선 탐색 결과를 잊거나 토큰 비용이 기하급수적으로 증가합니다. 이를 해결하기 위해 구조화된 작업 원장·의존성 기반 컨텍스트 관리(**`intent-lineage v0.8.1`**)와 **Stable-Prefix / 라운드 증분(Delta)** 투영을 도입했습니다.
3. **운영 안전성 및 감사 추적성**: 테스트 대상 외부 호스트로의 이탈, 승인 없는 상태 변경(쓰기·송금 등), 보고서 내 비밀정보(토큰·API 키) 유출을 정책 가드(`PolicyConfig`, `write_policy`)와 단조 에폭 비밀 마스킹(`redaction.py`, `ExclusionState`)으로 구조적으로 차단합니다.

---

## 2. 시스템 아키텍처

### 2.1 전체 실행 흐름

```mermaid
flowchart TD
    U["사용자 (Web UI / CLI)"] -->|프리셋 · 대상 · 프로바이더| E["Engine Runtime"]
    E --> P["반복 계획기 (Iterative Planner)"]
    P -->|라운드별 작업 배치| W["격리 워커 풀 (Isolated Workers)"]
    W -->|허용된 HTTP/브라우저 요청| G["Policy Guard & Write Policy"]
    G --> R["기록 프록시 (Traffic Proxy)"]
    W -->|검증 요청| V["호스트 결정론적 검증기\n(SQLi · XSS · BOLA · File Download · E2E)"]
    R -->|저장된 HTTP 트랜잭션| V
    R -->|마스킹된 트래픽| DB[("run.sqlite3\n(트래픽 · 이벤트 · 리비전 · 정산)")]
    V -->|확정 판정 + 스냅샷| E
    W -->|작업 요약| P
    E -->|최종 정산 & 게시| DB
    DB -->|게시 스냅샷| J["Detached Layer 3 Judge"]
    J -->|사후 평가| JF["judge/judge_assessment.json · .md"]
    DB --> SRV["run-jobs-server (8766)\nrun-read-server (8765)"]
    JF --> SRV
    SRV --> WEB["artex-web Web UI (3000)"]
    SRV --> EXP["보고서 생성기\n(JSON · MD · HTML · DOCX)"]
```

### 2.2 핵심 구성요소 및 모듈 책임

| 계층 | 주요 모듈 | 핵심 역할 |
| :--- | :--- | :--- |
| **실행 엔진 & 계획기** | `src/base_harness/engine/runtime.py`, `planner/iterative.py`, `planner/projection.py` | 라운드 단위 계획 수립, 워커 병렬 실행, `StablePrefixProjector` + `intent-lineage` 기반 컨텍스트 투영, 종료 정산 |
| **격리 워커 & 도구** | `profiles/workers/*.json`, `tools/registry.py`, `tools/executor.py`, `tools/builtin/` | 프로필별 최소 권한 도구 배정 (`http_request`, `http_send`, `browser_e2e_*`, `code_sandbox`, `web_search`, `auth_handoff` 등) |
| **정책 가드 & 프록시** | `policy/write_policy.py`, `traffic/proxy.py`, `redaction.py` | 허용 호스트·경로·계정·호출 예산 강제, 전 구간 HTTP 트랜잭션 영속 기록, 비밀정보·토큰 자동 마스킹 |
| **결정론적 검증기** | `tools/builtin/` (`sqlmap_sqli_scan`, `pentest_oracle`, `bola_verify_case`, `xss_*`, `file_download_*`) | 실제 HTTP 응답·차분·브라우저 실행 신호를 호스트 코드로 검증해 `specialist_verifier` 등급의 `FAIL`/`PASS`/`REVIEW` 확정 |
| **판정 등급 & 정산** | `verdict_tiers.py`, `settlement.py`, `supersession.py`, `run_db.py` | `assurance-1` 4등급 분류, 동일 대상 구 `REVIEW` 자동 대체(supersession), 불변 리비전 게시(`run.sqlite3`) |
| **사후 Layer 3 Judge** | `judge_post_run.py`, `judge_cli.py` | 실행 종료 후 게시된 스냅샷을 독립 LLM으로 사후 심사해 패시브·설정 결함 보완 (`llm_assessed`, 원본 정산 불변) |
| **모델 클라이언트 & 폴백** | `model/anthropic.py`, `model/claude_cli.py`, `model/failover.py` | Anthropic API(5m/1h 프롬프트 캐시 + `input_schema` 정규화), Claude Code CLI, OpenAI/vLLM 연동 및 429/한도 소진 시 자동 폴백 |
| **보고서 & 웹 UI** | `report/exporter.py`, `report/summary.py`, `report/html_report.py`, `report/docx_report.py`, `ui_jobs.py`, `artex-web/` | JSON·Markdown·**흑백 표 중심 HTML(양방향 증거 앵커)**·**무의존성 DOCX** 생성, 실시간 인텐트 그래프 및 결과 대시보드 |

---

## 3. 핵심 기술 구현 상세

### 3.1 4대 결정론적 검증기 & 브라우저 E2E 자동화
- **SQL Injection (`sqli_proof` / `sqlmap_sqli_scan` / `pentest_oracle`)**: 기준선 응답과 참·거짓 불리언/에러/시간차 응답을 비교하고 `sqlmap` 원콜 검증으로 오탐 없이 확정.
- **XSS (`xss_proof` / `xss_browser_*` / `xss_fire`)**: 단순 문자열 반사가 아닌 실제 Chromium(Playwright) DOM 해석·JS 실행 신호 및 지연 발화 콜백(`xss_fire` 수집기)을 연결해 반사형·DOM·저장형 XSS를 검증.
- **BOLA / IDOR (`bola_idor` / `bola_verify_case`)**: 다중 테스트 계정(`test1`, `test2`, `test3`)의 인증 컨텍스트를 `auth_handoff ensure`로 원자 확보한 뒤 타인 객체 접근 허용 여부를 대조.
- **파일 다운로드 (`file_download_proof`)**: 경로 순회(`..`) 및 타인 소유 첨부파일 다운로드 권한 검증.
- **브라우저 E2E 입력 도구 체인**: 비전송 관측 → 필드별 변환 판정 → 암호화/필터 어댑터 → 세션 재사용 탐색의 4계층으로 SPA·암호화 폼까지 자동 탐색.

### 3.2 `intent-lineage v0.8.1` 기반 장기 컨텍스트 관리
- 독립 코어 패키지 `intent-lineage==0.8.1`을 `src/base_harness/lineage_pkg_bridge.py`로 통합하고, `StablePrefixProjector`에서 `Focus.render(snapshot_last=True)`를 연동했습니다.
- 라운드가 누적되어도 불변 프리픽스(시스템 지시·과거 원장)를 앞단에 고정하고 변하는 스냅샷을 뒷단에 배치함으로써, **65~79%의 높은 프롬프트 캐시 적중률**을 유지합니다.
- 모든 `intent_lineage` 투영 필드는 비밀 격리 규칙(`ExclusionState`)을 거쳐 인증 토큰이나 자격증명이 다음 라운드나 다른 워커로 유출되지 않도록 보호합니다.

### 3.3 다중 모델 라우팅 및 무중단 폴백
- **플래너 / 워커 / 심사자 모델 분리**: 고추론 모델(예: Mythos 5.2 API)을 플래너에 배치하고, 호출량이 많은 워커·심사자에 비용 효율적인 모델(예: Opus 5.5 CLI, 로컬 Qwen4)을 배치하는 하이브리드 구성을 지원합니다.
- **자동 폴백 (`ENH-11`, `e5e1885`)**: Claude Code CLI의 구독 한도 초과(`"You've hit your limit"`)나 API HTTP 429 발생 시 `status_code=429`로 정규화해 대기 중인 대체 프로바이더(예: Anthropic API)로 즉시 전환합니다.
- **Anthropic API 도구 스키마 정규화 (`d86ee34`)**: Anthropic API가 거부하는 최상위 `oneOf`/`allOf`/`anyOf` 스키마를 전송 사본에서 자동 병합해 호환성 오류(HTTP 400)를 해소했습니다.

### 3.4 역할·라운드별 토큰 통계 및 HTML / DOCX 보고서 생성기
- **토큰 사용 통계 (`97a3ad8`)**: `TokenUsageLedger`가 전체·계획기·워커별 입력/캐시 읽기/캐시 쓰기/출력 토큰과 라운드별 추이를 자동 집계해 보고서와 JSON에 수록합니다.
- **HTML 보고서 생성기 (`html_report.py`, `d823942` / `1766e08`)**: 흑백 표 중심의 인쇄 친화적 단일 HTML 파일을 생성하며, 취약점 옆 증거 번호(`[E-001]`) 클릭 시 하단 증거 부록으로 이동하고, 증거 표 상단의 역인덱스(`↩ V-001`) 및 `↩ 방금 본 위치로` 버튼으로 즉시 복귀하는 양방향 앵커를 제공합니다.
- **DOCX 보고서 생성기 (`docx_report.py`, `cbcfec0`)**: 외부 라이브러리 없이 Python 표준 라이브러리만으로 유효한 OOXML(`.docx`)을 생성해, 웹 UI(`HTML 보고서 보기` · `HTML 다운로드` · `DOCX 다운로드`)와 CLI 양쪽에서 바로 제출용 문서를 뽑을 수 있습니다.

---

## 4. 개발 연대기 (Phase 1 ~ 8)

2026년 11월 13일 최초 커밋(`f98aff3`)부터 12월 15일(`cbcfec0`)까지의 주요 발전 단계입니다.

| Phase | 기간 | 커밋 구간 | 핵심 마일스톤 |
| :---: | :---: | :--- | :--- |
| **Phase 1** | 11/13 ~ 11/17 | `f98aff3..a55c7ac` | 최소 웹/API 에이전트 하네스, 반복 플래너, 영속 트래픽·HTTPS 검사 프록시 구현 |
| **Phase 2** | 11/18 ~ 11/27 | `a55c7ac..c615f9c` | SQLi·XSS·BOLA·파일 다운로드 4대 결정적 검증기, 감사 볼트·정산·SQLite WAL 보호 |
| **Phase 3** | 11/28 ~ 12/03 | `c615f9c..22baa3d` | `run-jobs-server`·`artex-web` Web UI 통합, 결정론적 컨텍스트 압축, 워커 프로필·모델 라우팅 |
| **Phase 4** | 12/04 ~ 12/07 | `22baa3d..82f6280` | Detached Layer 3 LLM Judge, 체크리스트 PDF 바인딩 v2, `pentest_oracle`·`sqlmap` 원콜·4대 작업 그룹 |
| **Phase 5** | 12/08 ~ 12/09 | `82f6280..b970f30` | 브라우저 E2E·암호화 필드 프로브, RFC v6 `intent_context_lineage` 도입, Anthropic 네이티브 캐시 |
| **Phase 6** | 12/10 | `b970f30..3941924` | Claude CLI·ChatGPT OAuth 연동, 워커 `--resume` 캐시, 인텐트 그래프·Judge UX 고도화 |
| **Phase 7** | 12/10 ~ 12/11 | `3941924..f661ccd` | Mythos·Qwen4·Opus 하이브리드, UI 로그인 자격증명 수정, 플래너 크로스-라운드 캐시 |
| **Phase 8** | 12/11 ~ 12/15 | `f661ccd..cbcfec0` | `intent-lineage v0.8.1` 코어 패키지 통합 및 `Focus.render`, Claude CLI→API 자동 폴백, Anthropic 스키마 정규화, 역할·라운드별 토큰 통계, 랩 `write_policy` 확장, Web UI `AI_CANDIDATE`·필터 개선, **흑백 표 HTML(양방향 앵커) 및 DOCX 보고서 생성기·UI 연동** |

---

## 5. 타 에이전트 하네스(ARTEX/NORMA · Strix)와의 비교 분석

### 5.1 아키텍처·운영 관점 3자 비교

Notion 정리 자료(2026-12-11 기준 `artex-ko-plus` 및 `strix` 분석)와 최신 `base-harness` (`cbcfec0`) 구현을 기준으로 비교했습니다.

| 비교 축 | ARTEX (`artex-ko-plus`, Go · NORMA 기반) | Strix (`strix`, Python · OpenAI Agents SDK) | Labbit Loop (`base-harness`, Python) |
| :--- | :--- | :--- | :--- |
| **에이전트 구조** | 이벤트 구동 플래너 + 비동기 워커 (`steerWork`/`killWork` 중간 개입) | 자유 트리형 멀티-에이전트 그래프 (부모·자식 동적 생성, 비동기 `mailbox`) | **계층적 라운드 배치 (Planner → Isolated Workers)** + 호스트 권한 펜스 |
| **상태·기억 저장** | PostgreSQL 영속 그래프 블랙보드 (`Node`/`Edge` + 회사·자산 테이블) | 에이전트별 `SQLiteSession` 영속 대화 + 공유 `notes`/`Filesystem` | 실행 단위 호스트 원장(`IntentContextStore`) + 선택적 SQLite 판본·영수증 |
| **컨텍스트 전달** | 에이전트 **Pull 중심** (그래프·자산 조회 도구 직접 호출) | 부모 대화 상속 + 메시지·공유 파일 조회 + 대용량 출력 파일 spill | **호스트 주도 Push** (`prior_intent_refs` → 호스트 검증·마스킹 후 제한 뷰 주입) |
| **증거·판정 신뢰성** | 도구/가드 중심, 에이전트 보고 의존 | 에이전트가 셸/프록시로 자유 PoC 작성 후 보고서 직접 생성 | **4대 호스트 결정론적 검증기(`specialist_verifier`) + 사후 Layer 3 Judge + `ExclusionState` 비밀 격리** |
| **강점과 트레이드오프** | 런 간 자산 그래프 누적과 중간 개입에 강하나, LLM Cold-Digest 압축 비용·캐시 비효율 존재 | 비정형 PoC·복합 체이닝·중단 재개에 강하나, 오탐 차단·비밀 격리·비용 통제가 약함 | **감사 가능한 증거 무결성·높은 캐시 효율(65~79%)·비밀 격리에 최강**; 사전에 없는 비정형 검증은 도구 확장 필요 |

### 5.2 판본별 컨텍스트 관리 메커니즘 비교 (연구 하네스 공식 정리)

2026년 12월 15일자 연구 부록 「장기 작업에서 다음 입력을 고르는 기준」을 기준으로, 세 시스템의 **컨텍스트 보존 경계 결정 방식**을 정확한 판본과 출처로 대조했습니다.

| 비교 기준 | NORMA v0.4.3 (ARTEX에서 사용) | Strix (`e458d8a`) | Intent Lineage `0.8.1` (독립 라이브러리) |
| :--- | :--- | :--- | :--- |
| **보존 범위를 정하는 기준** | 최근 메시지 수 | 최근 대화의 추정 토큰 수 | 호출자가 선택한 업무와 그 의존 관계 |
| **기본 동작** | 자동 요약 시 최근 메시지 **8개**를 기준으로 요약 구간과 원문 구간을 분리 | 최근 약 **8,000토큰**을 목표로 하며 도구 호출과 결과가 갈라지면 경계를 조정 | 마지막 확인 판본과 검토 진행 상태를 바탕으로 **변경된 항목**과 **범위에서 빠진(이탈) 항목**을 구분 |
| **다음 단계에 넘기는 내용** | 이전 대화 요약 + 최근 메시지 | 이전 구간의 체크포인트 + 최근 대화 원문 | 아직 확인할 항목 + 이탈 목록 (실제 모델 전송 범위는 호출자가 결정) |

- **해석 시 주의사항**: NORMA의 "메시지 8개"와 Strix의 "약 8,000토큰"은 단위가 다른 기본 보존 기준이며, 세 방식을 동일 과제·조건에서 동시 실행해 성능을 비교한 벤치마크는 수행하지 않았습니다.
- **독립 연구 실험과 현행 하네스 적용 범위의 구분**:
  - 독립 연구 실험(`intent-lineage-resume/report.md`, 2절 ‘2개, 현재 항목 먼저’ 조건)에서는 강좌 일정에서 판본마다 강의실을 교체할 때 이전 이탈 확인을 미루면 4,096회 교체 후 현재 항목이 2개뿐이어도 미확인 이탈이 4,096개 누적됨을 보였습니다. 이는 현재 업무 크기만으로 밀린 검토량을 알 수 없다는 독립 연구 사례이며, Labbit Loop의 실측 성과로 직접 인용하지 않습니다.
  - 현행 Labbit Loop(`base-harness`)는 원본 발표 부록(`컨텍스트비교_부록2장.pdf` 1~2쪽) 및 `planner/round_session.py` · `planner/round_delta.py` 구현에 따라, 첫 라운드·세션 초기화 시 **스냅샷(누적 작업 상태)** 을 전달하고 연속 라운드에서는 **증분(직전 대비 변경 항목)** 만 전달하는 방식을 사용합니다.

#### 판본별 소스 출처
- **ARTEX / NORMA v0.4.3**: [go.mod#L6](https://github.com/bdg9412/artex-ko-plus/blob/556495c52ce724f02858b02d0efd61af93dcac1b/go.mod#L6) · [compaction.go#L35-L73](https://github.com/Autumn-27/norma/blob/320ae32989da97dd91469bb89164cbfe87d83d5d/compaction/compaction.go#L35-L73) · [L224-L245](https://github.com/Autumn-27/norma/blob/320ae32989da97dd91469bb89164cbfe87d83d5d/compaction/compaction.go#L224-L245) · [L299-L339](https://github.com/Autumn-27/norma/blob/320ae32989da97dd91469bb89164cbfe87d83d5d/compaction/compaction.go#L299-L339)
- **Strix `e458d8a`**: [settings.py#L169-L171](https://github.com/usestrix/strix/blob/e458d8a76152c34f35965326cf484f7803be923f/strix/config/settings.py#L169-L171) · [compaction.py#L208-L222](https://github.com/usestrix/strix/blob/e458d8a76152c34f35965326cf484f7803be923f/strix/llm/compaction.py#L208-L222) · [L340-L401](https://github.com/usestrix/strix/blob/e458d8a76152c34f35965326cf484f7803be923f/strix/llm/compaction.py#L340-L401)
- **Intent Lineage `0.8.1`**: [README.md#L16-L119](https://github.com/ctype-lab/intent-lineage/blob/daa31b7490d3809181ff3e31e86223f9e5f665f8/README.md#L16-L119) · [focus.py#L280-L337](https://github.com/ctype-lab/intent-lineage/blob/daa31b7490d3809181ff3e31e86223f9e5f665f8/src/intent_lineage/focus.py#L280-L337)

---

## 6. 모델 조합별 실측 실행 비교 (2026-12-15)

동일 테스트 랩 대상에서 4가지 모델 조합으로 수행한 실측 결과입니다. (`SV` = `specialist_verifier` 확정, `LLM` = `llm_assessed` 모델 평가)

| 모델 조합 (계획기 / 워커) | 실행 ID | 라운드 | 소요 시간 | 총 토큰 | 캐시 적중률 | 보고서 FAIL (SV + LLM) | Judge FAIL / 적격 | 비고 |
| :--- | :---: | ---: | ---: | ---: | ---: | :---: | :---: | :--- |
| **Claude Code Opus 5.5 CLI 단독** | `6c4912e9` | 15R | 47분 26초 | 17,163,044 | **79.2%** | 14 (11 + 3) | 4 / 15 | 최고 캐시 효율, 짧은 라운드 내 높은 SV 확정 수 |
| **Basalt Qwen4 로컬 단독** | `2b81ebca` | **73R** | 2시간 57분 | 52,691,749 | 64.9% | 14 (10 + 4) | 1 / 49 | API 비용 $0, 최장 73R 완주, 정렬 파라미터 SQLi 최초 확정 |
| **Mythos 5.2 API 단독** | `73bdd70d` | 31R | 1시간 03분 | 24,397,753 | 69.3% | 7 (7 + 0) | 0 / 0 | 신규 카탈로그 SQLi 2건 발굴; 실행 당시 스키마 400 제약(`d86ee34`에서 수정) |
| **Mythos 5.2 API + Opus 5.5 CLI** | `9862463f` | 36R | 1시간 48분 | 33,689,123 | 66.5% | **17 (10 + 7)** | **3 / 43** | **단일 실행 최다 FAIL (중복 제외 18건)**, 워커 토큰 76.6%를 CLI로 오프로드 |

> **핵심 시사점**: 네 실행 모두 대규모 체크리스트 특성상 잔여 `REVIEW`가 남아 정산 평가는 `incomplete`이지만, **Mythos 5.2 API(전략적 계획) + Opus 5.5 CLI(대량 워커 실행)** 결합이 단일 실행 기준 가장 넓은 취약점 커버리지(본문 17건 + Judge 추가 1건)와 비용 효율을 동시에 달성했습니다. 상세 분석은 **[Mythos 5.2 + Opus 5.5 혼합 실행 평가 보고서](MYTHOS_OPUS_RUN_REPORT.md)** 를 참고하세요.

---

## 7. 검증 현황 및 향후 과제

- **자동화 테스트**: 핵심 단위 테스트(플래너·검증기·리니지·폴백·토큰 통계·HTML/DOCX 보고서 생성기) 및 프런트엔드 보고서 테스트(`harness-report.test.mjs` 18/18, `tsc --noEmit`, `ruff`) 통과 확인.
- **향후 고도화 과제**:
  1. **플래너 캐시 TTL 최적화**: 라운드 간격이 3~5분 이상인 하이브리드 구성에서 플래너의 `prompt_cache_ttl`을 `5m` → `1h`로 전환해 캐시 적중률 및 API 비용 절감.
  2. **오프라인 Judge 선택 범위 확장**: 필요 시 `specialist_verifier` 보류(`REVIEW`) 항목도 옵션으로 Judge 심사에 포함할 수 있는 플래그 추가.
  3. **무비용 폴백 체인 다양화**: Claude Code CLI 한도 소진 시 Anthropic API 외에 로컬 Basalt/Spark 모델로도 자동 전환할 수 있는 프로바이더 체인 제공.
