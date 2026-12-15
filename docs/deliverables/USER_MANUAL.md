# Labbit Loop (`base-harness`) 사용자 및 운영 설명서

> **대상 독자**: 이 저장소를 처음 내려받아 설치·실행하거나, 웹 UI와 CLI로 보안 점검을 운영하고 보고서를 검토하는 사용자  
> **기준 버전**: `base-harness` `main` (`cbcfec0`, 2026-12-15 KST)

---

## 1. Labbit Loop란 무엇인가?

Labbit Loop는 **사전 승인된 웹·API 대상**에 대해 LLM 플래너와 격리된 워커 에이전트가 반복적으로 표면을 탐색하고, 호스트의 결정론적 검증기(SQLi · XSS · BOLA/IDOR · 파일 다운로드 · 브라우저 E2E)와 사후 Layer 3 Judge로 증거 기반 보안 점검 보고서를 생성하는 자동화 하네스입니다.

```
[사용자 (Web UI / CLI)]
   │  점검 대상 URL · 프리셋 JSON · LLM 프로바이더 선택
   ▼
[반복 계획기 (Planner)] ──라운드별 작업 배정──▶ [격리 워커 (Workers)]
   ▲                                                │
   │           작업 요약 · 미해결 항목 전달          │ HTTP / 브라우저 / 샌드박스 도구 호출
   └────────────────────────────────────────────────┤
                                                    ▼
                                     [정책 가드 · 기록 프록시 · 호스트 검증기]
                                                    │
                                                    ▼
                                     [run.sqlite3 + 사후 Layer 3 Judge]
                                                    │
                            ┌───────────────────────┼───────────────────────┐
                            ▼                       ▼                       ▼
                    Web UI (3000)           HTML 보고서 (.html)     Word 보고서 (.docx)
```

---

## 2. 사전 요구사항 및 설치

### 2.1 시스템 요구사항

| 항목 | 최소 요구 버전 | 용도 |
| :--- | :--- | :--- |
| **Python** | 3.12 이상 | 코어 엔진, 검증기, CLI, 작업/조회 서버 |
| **uv** | 최신 권장 | `pyproject.toml` / `uv.lock` 기반 가상환경 및 의존성 관리 |
| **Node.js / npm** | Node.js 22 이상 | `artex-web` 웹 UI (Next.js) 실행 및 빌드 |
| **Chromium / Playwright** | 선택 (권장) | XSS 브라우저 실행 검증 및 E2E 폼·암호화 입력 탐색 |

### 2.2 설치 절차

```bash
# 1. 저장소 진입 및 Python 가상환경·의존성 설치
cd base-harness
uv sync --locked --extra browser

# 2. (브라우저 검증 사용 시) Playwright Chromium 설치
uv run --locked --extra browser python -m playwright install chromium

# 3. 프런트엔드 의존성 설치
cd artex-web
npm install
cd ..
```

### 2.3 환경 변수 및 API 키 설정 (`.env`)

프로젝트 루트에 `.env` 파일을 생성해 사용할 모델 프로바이더의 키를 등록합니다. (`.env`는 Git 추적 제외 대상이며, 외부 공유·문서 첨부를 금지합니다.)

| 환경 변수 | 용도 | 비고 |
| :--- | :--- | :--- |
| `ANTHROPIC_API_KEY` | Anthropic Claude API (Mythos 5.2, Opus 5.5 등) | `providers/anthropic-*.json`에서 참조 |
| `OPENAI_API_KEY` | OpenAI API | `providers/openai-*.json`에서 참조 |
| `OPENROUTER_API_KEY` | OpenRouter 경유 모델 | OpenRouter 프로바이더 사용 시 |
| `WEB_SEARCH_PROVIDER` | 워커 웹 검색 백엔드 (`searxng`, `brave`, `tavily` 등) | 선택 사항 |
| `SEARXNG_BASE_URL` / `BRAVE_API_KEY` / `TAVILY_API_KEY` | 선택된 웹 검색 백엔드 접속 정보 | 선택 사항 |

> **팁**: Claude Code CLI(`providers/claude-cli-*.json`)를 사용하면 별도 API 키 없이 로컬 Claude Code 인증으로 실행할 수 있으며, 한도 소진 시 Anthropic API로 자동 전환하는 폴백 체인(`providers/claude-cli-opus-5-5-api-fallback.json`)도 기본 제공됩니다.

---

## 3. 웹 UI 실행 및 사용법 (가장 쉬운 방법)

### 3.1 서버 일괄 기동

```bash
./start-server.sh
```

기동이 완료되면 아래 서비스가 로컬에서 함께 실행됩니다.

| 서비스 | 기본 주소 | 역할 |
| :--- | :--- | :--- |
| **Labbit Loop Web UI** | `http://127.0.0.1:3000/` | 작업 생성·실행·중지, 실시간 인텐트 그래프, 보고서 열람 및 HTML/DOCX 다운로드 |
| **보관본 조회 뷰어** | `http://127.0.0.1:3000/function/archive/` | 기존 실행 폴더(`runs/`)의 읽기 전용 보관본 열람 |
| **작업 관리 서버 (`run-jobs-server`)** | `http://127.0.0.1:8766` | 작업 실행, 프로바이더·프로필 관리, 게시 보고서(JSON/MD/HTML/DOCX) 제공 |
| **보관본 조회 서버 (`run-read-server`)** | `http://127.0.0.1:8765` | `HARNESS_READ_OUT_DIR`(기본 `runs`) 내 완료된 실행 기록 조회 |
| **XSS 발화 수집기** | `http://127.0.0.1:8787` | 저장형/지연형 XSS 콜백 발화 증거 수집 |

다른 디렉터리의 실행 결과를 UI에서 보고 싶으면 환경 변수를 지정해 기동합니다.

```bash
HARNESS_READ_OUT_DIR=/path/to/runs ./start-server.sh
```

### 3.2 웹 UI 주요 화면 안내

1. **프로바이더 설정 (`/system/llm`)**: 사용할 LLM 모델(Anthropic API, Claude Code CLI, OpenAI, vLLM 로컬 모델 등)과 API 키·연결 상태를 확인합니다.
2. **작업 목록 및 새 점검 실행 (`/function/tasks`)**:
   - 점검 대상 URL, 허용 호스트(`allowed_hosts`), 쓰기 정책(`write_policy`), 라운드·도구 호출 예산, 플래너/워커/심사자 모델을 선택해 실행을 시작합니다.
   - 실행 중에는 **인텐트 그래프** 탭에서 라운드별 작업 흐름과 상태를 실시간으로 확인할 수 있습니다.
3. **실행 상세 및 게시 보고서 (`/function/tasks/detail?runId=...`)**:
   - 실행이 종료되면 **게시 보고서** 패널에 요약 카드, 취약점 표, 점검 기준표, 토큰 통계, 사후 Judge 결과가 표시됩니다.
   - 패널 우측 상단의 버튼으로 정식 보고서를 즉시 열람·저장할 수 있습니다:
     - **`HTML 보고서 보기`**: 새 탭에서 흑백 표 중심의 정식 HTML 보고서를 엽니다(취약점 ↔ 증거 양방향 앵커 및 인쇄/PDF 지원).
     - **`HTML 다운로드`**: `<run_id>.rev-0000.html` 단일 파일로 저장합니다.
     - **`DOCX 다운로드`**: Word·한컴·LibreOffice에서 바로 편집·제출할 수 있는 `<run_id>.rev-0000.docx` 파일로 저장합니다.

---

## 4. CLI 실행 및 운영 가이드

대규모 장기 실험이나 자동화 파이프라인에서는 CLI(`run-plan`)를 직접 사용할 수 있습니다.

### 4.1 주요 CLI 명령어

| 명령어 | 설명 |
| :--- | :--- |
| `uv run --no-sync run-plan check <프리셋.json>` | 실험 설정·호스트 정책·예산 유효성만 사전 검증 (실제 요청 없음) |
| `uv run --no-sync run-plan run <프리셋.json> [옵션]` | 실제 보안 점검 실행 (완료 후 `run.sqlite3` 게시 및 사후 Judge 실행) |
| `uv run --no-sync run-plan status <런_디렉터리>` | 종료된 실행의 게시 정산(settlement)과 목표 결과를 JSON으로 조회 |
| `uv run --no-sync run-judge --run-dir <런_디렉터리> --judge-provider-file <프로바이더.json>` | 종료된 실행에 대해 Layer 3 LLM Judge를 오프라인으로 별도 실행 |

### 4.2 CLI 실행 예시

```bash
# 1) 설정 유효성 사전 확인 (네트워크 호출 없음)
uv run --no-sync run-plan check experiments/local-baseline.json

# 2) 플래너(Mythos 5.2 API) + 워커(Opus 5.5 CLI) 혼합 구성으로 점검 실행
uv run --no-sync run-plan run \
  experiments/bank-full-checklist-mythos-5-2-planner-opus-5-5-worker-hybrid.json \
  --planner-provider-file providers/anthropic-claude-mythos-5-2-5m.json \
  --worker-provider-file providers/claude-cli-opus-5-5-api-fallback.json \
  --judge-provider-file providers/claude-cli-opus-5-5-api-fallback.json \
  --auto-approve-in-scope \
  --out-dir runs/experiments

# 3) 종료된 실행의 상태 및 정산 확인
uv run --no-sync run-plan status runs/experiments/<실행_디렉터리>
```

### 4.3 HTML / DOCX 보고서 CLI 생성

이미 완료된 실행 디렉터리(`run.sqlite3` 포함, `judge/judge_assessment.json` 자동 연동)에서 언제든 독립형 보고서를 생성할 수 있습니다.

```bash
# 흑백 표 중심 HTML 보고서 생성 (취약점 [E-001] ↔ 증거 ↩ V-001 양방향 앵커 포함)
.venv/bin/python -m base_harness.report.html_report \
  --run-dir runs/experiments/<실행_디렉터리> \
  --out report.html

# Word(.docx) 보고서 생성 (앵커·접기 없이 인쇄·제출용 선형 표 구성)
.venv/bin/python -m base_harness.report.docx_report \
  --run-dir runs/experiments/<실행_디렉터리> \
  --out report.docx
```

---

## 5. 보고서 및 판정 결과 해석법

Labbit Loop 보고서는 **판정(Verdict)** 과 **검증 등급(Assurance Tier)** 을 분리해 표시합니다. 두 축을 함께 읽어야 오탐 없이 결과를 정확히 해석할 수 있습니다.

### 5.1 판정(Verdict)의 의미

| 판정 | 의미 | 해석 주의사항 |
| :--- | :--- | :--- |
| **`FAIL`** | 점검 대상에서 취약점 또는 보안 설정 미흡이 확인됨 | 검증 등급이 `specialist_verifier`인지 `llm_assessed`인지 확인 |
| **`PASS`** | **점검한 입력·경로·조건 범위**에서 안전함이 확인됨 | 서비스 전체의 무결점을 의미하지 않으며 확인된 표본 범위에 한정 |
| **`REVIEW`** | 증거 부족, 도구 제약, 인증 미완료 등으로 판정 보류 | **`PASS`로 간주하지 않으며**, 후속 확인 또는 수동 검토 대상으로 관리 |

### 5.2 검증 등급(Assurance Tier)의 의미

| 등급 | 결정 주체 | 의미 |
| :--- | :--- | :--- |
| **`specialist_verifier`** | 호스트 전용 검증기 | `sqlmap`, `bola_verify_case`, Playwright XSS 실행 관측, 파일 다운로드 검증기 등 결정론적 호스트 검증기가 원시 HTTP/브라우저 증거를 대조해 확정 |
| **`host_contract`** | 호스트 계약 점검기 | 사전 정의된 계약(Contract) 규칙을 저장된 트래픽에 대조해 판정 |
| **`llm_assessed`** | 워커 LLM 또는 Layer 3 Judge | 저장된 HTTP 응답·헤더 증거를 바탕으로 모델이 평가 (보안 헤더 누락, 정보 노출 등 패시브/설정 항목) |
| **`unassessed`** | 미확정 | 근거 부족으로 보류된 `REVIEW` 항목 |

### 5.3 Web UI 요약 카드와 필터

- **확정 FAIL**: `specialist_verifier` 등급으로 확정된 최우선 조치 대상입니다.
- **LLM · Judge FAIL / AI 추정**: 본문 `llm_assessed FAIL`과 사후 `Layer 3 Judge FAIL`을 한눈에 모아 보여줍니다. 두 계층이 같은 항목을 중복 지적할 수 있으므로, 고유 결함 수는 상세 표와 Judge 섹션을 대조해 집계합니다.
- **원클릭 필터**: 결과 요약 표 상단의 `전체` · `확정 FAIL` · `LLM FAIL` · `REVIEW` · `PASS` 버튼으로 원하는 등급만 즉시 걸러 볼 수 있습니다.
- **LLM 토큰 사용 통계**: 역할별(전체 · 계획기 · 워커) 입력/캐시 읽기(적중률)/캐시 쓰기/출력 토큰과 라운드별 추이를 표로 제공합니다.

---

## 6. 주요 설정 옵션 및 안전 경계

실험 프리셋 JSON(`experiments/*.json`)에서 핵심 동작과 안전 범위를 제어합니다.

| 설정 항목 | 설명 |
| :--- | :--- |
| `target.allowed_hosts` | 요청을 허용할 대상 호스트 화이트리스트. 범위 밖 요청은 정책 가드가 사전 차단 |
| `write_policy` | 상태 변경 요청(`POST`/`PUT`/`PATCH`/`DELETE`)의 허용 경로(`allow`), 금지 경로(`deny`), 허용 테스트 계정(`accounts`), 전체/경로별 호출 상한(`max_writes_total`, `max_writes_per_path`), 본문 크기 상한(`max_body_bytes`) 제어 |
| `budgets.context_mode` | 컨텍스트 관리 방식 선택: `intent_lineage` (권장, 구조적 원장·의존성 기반), `pi_compaction` (시간순 대화 요약), `legacy` |
| `worker_profiles` | 워커에 허용할 도구 묶음 지정 (`sandbox_recon`, `bola_idor`, `sqli_proof`, `xss_proof`, `file_download_proof`, `group:machine_oracle`, `group:browser_verify` 등) |
| `fallback_provider_files` | 주 프로바이더 장애·한도 초과(HTTP 429 등) 시 자동 전환할 대체 프로바이더 목록 및 재사용 대기 시간(`failover_cooldown_s`) |
| `prompt_cache_ttl` | Anthropic 프롬프트 캐시 유지 시간 (`"5m"` 또는 `"1h"`). 라운드 간격이 긴 플래너에는 `"1h"`가 유리 |

---

## 7. 자주 겪는 문제와 해결 방법

| 증상 | 원인 및 해결 방법 |
| :--- | :--- |
| **웹 UI가 열리지 않거나 포트가 충돌함** | `ARTEX_UI_PORT`(기본 3000), `HARNESS_JOBS_PORT`(8766), `HARNESS_READ_PORT`(8765) 점유 프로세스를 확인하고 다른 포트를 지정해 재기동 |
| **기존 CLI 실행 결과가 UI 목록에 안 보임** | `start-server.sh` 실행 시 `HARNESS_READ_OUT_DIR`이 해당 `runs` 폴더를 가리키는지 확인 |
| **Claude Code CLI 한도 초과 오류** | `providers/claude-cli-opus-5-5-api-fallback.json`처럼 `fallback_provider_files`를 연결하고 `.env`에 `ANTHROPIC_API_KEY`를 설정하면 자동 전환됨 |
| **실행 중인 `run.sqlite3` 복사 시 데이터 누락** | SQLite WAL 모드를 사용하므로 반드시 실행 종료 후 복사하거나 일관된 백업 도구(`sqlite3 .backup`)를 사용 |
| **목표 결과(`objective_outcome`)가 `incomplete` / `failed`** | `FAIL` 취약점이 없어서가 아니라, 점검 기준표 중 미완료(`REVIEW`) 또는 미탐색 범위가 남아 있음을 의미. 보고서의 `미완료 작업` 및 `REVIEW` 사유 코드를 확인 |
