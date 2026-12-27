# Labbit Loop (`base-harness`) 사용자 및 운영 설명서

> **대상 독자**: 이 저장소를 처음 내려받아 설치·실행하거나, 웹 UI와 CLI로 보안 점검을 운영하고 보고서를 검토하는 사용자  
> **기준 버전**: `base-harness` `main` (2026-12-15 KST)  
> **수정 일시**: 2026-12-27 12:23 KST (UTC+09:00)

---

이 문서는 Labbit Loop를 처음 설치해 실행하거나, 웹 UI와 CLI로 보안 점검을 운영하고 보고서를 해석하는 사용자를 위한 안내입니다. 핵심은 설치부터 실행, 보고서 해석, 문제 해결까지 순서대로 따라 할 수 있게 정리한 것입니다.

> **이 문서에서 쓰는 말**
> - **하네스**: AI 모델이 제안한 행동을 프로그램이 정해진 권한 안에서 대신 실행하고 기록하는 바깥 틀입니다.
> - **계획기(Planner)**: 라운드마다 어떤 점검 작업을 맡길지 정하는 역할입니다.
> - **워커(Worker)**: 맡은 작업 하나를 자기 대화와 허용된 도구로 실행하는 역할입니다.
> - **검증기**: 실제로 오간 HTTP 요청·응답과 브라우저 실행 기록을 정해진 규칙으로 대조해 판정을 확정하는 프로그램입니다.
> - **사후 심사(Layer 3 Judge)**: 실행이 끝난 뒤 저장된 기록을 별도 AI 모델이 다시 읽고 참고 의견을 내는 단계입니다.
> - **정산(settlement)**: 필수 작업과 기준을 모두 충족했는지 호스트가 판정해 `run.sqlite3`에 확정 기록하는 최종 결정입니다.

## 1. Labbit Loop란 무엇인가?

Labbit Loop는 **점검해도 된다고 미리 승인한 웹 사이트와 API**를 자동으로 살펴보고, 증거에 기반한 보안 점검 보고서를 만드는 자동화 하네스입니다. AI 모델(LLM)이 계획기(Planner)로 점검 작업을 나누면, 워커(Worker)가 맡은 작업을 실행하며 화면과 API를 탐색합니다.

SQL 인젝션(SQLi), 크로스사이트 스크립팅(XSS), 다른 사용자의 객체 접근(BOLA/IDOR), 파일 다운로드, 브라우저 E2E 같은 핵심 항목이 있습니다. 이 항목들은 프로그램(호스트)에 미리 구현한 결정론적 검증기가 실제 HTTP 요청·응답과 브라우저 실행 결과로 판정합니다. 결정론적 검증기는 같은 증거에는 항상 같은 규칙을 적용해 결과를 정하는 검증기입니다. 브라우저 E2E는 실제 브라우저로 화면을 열어 입력·제출·표시까지 이어서 확인하는 시험입니다. 실행이 끝나면 별도의 사후 심사(Layer 3 Judge)가 저장된 기록을 다시 읽고 참고 의견을 덧붙입니다.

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

그림에 나오는 말은 다음과 같습니다.

- `정책 가드`: 도구를 실행하기 전에 허용 호스트·경로·메서드·예산을 검사해 허용하거나 막는 코드 경계입니다.
- `기록 프록시`: 워커와 대상 사이에서 HTTP 요청·응답을 중계하면서 그 기록을 저장하는 서버입니다.
- `호스트 검증기`: 프로그램에 미리 구현한 검증기로, 저장된 실제 HTTP·브라우저 증거를 대조해 판정을 확정합니다.
- `run.sqlite3`: 한 번의 실행에서 오간 요청·응답, 사건, 판정, 게시본을 담는 SQLite 데이터베이스 파일입니다.

---

## 2. 사전 요구사항 및 설치

### 2.1 시스템 요구사항

이 표는 Labbit Loop를 실행하는 데 필요한 프로그램과 그 용도를 답합니다.

| 항목 | 최소 요구 버전 | 용도 |
| :--- | :--- | :--- |
| **Python** | 3.12 이상 | 코어 엔진, 검증기, CLI, 작업/조회 서버 |
| **uv** | 최신 권장 | `pyproject.toml` / `uv.lock` 기반 가상환경 및 의존성 관리 |
| **Node.js / npm** | Node.js 22 이상 | `artex-web` 웹 UI (Next.js) 실행 및 빌드 |
| **Chromium / Playwright** | 선택 (권장) | XSS 브라우저 실행 검증 및 E2E 폼·암호화 입력 탐색 |

운영체제 요구사항은 다음과 같습니다.

- `./start-server.sh`는 Bash 스크립트이며, Linux에서 전체 기능을 실행하는 것을 기준으로 합니다.
- 이 스크립트는 Node.js 22 이상과 npm, `uv`, `/dev/tcp`, Bash 4.3 이상의 `wait -n`을 사용합니다. macOS 기본 Bash 3.2에서는 마지막 `wait -n`이 실패하므로 Bash 4.3 이상이 필요합니다.
- Windows 네이티브에서는 작업 관리 서버(`run-jobs-server`)가 `fcntl` import에서 중단되어 웹 UI와 작업 서버를 함께 띄울 수 없습니다. WSL2는 별도 Linux 환경이지만 저장소 문서에서 검증된 범위가 아닙니다.
- 저장소 문서에는 UI를 `npm --prefix artex-web run dev`로 따로 시작하는 방법과 보관본 조회 서버를 `uv run run-read-server --out-dir <폴더>`로 따로 실행하는 방법이 있습니다. 다만 이는 Windows 네이티브에서 전체 기능이 검증됐다는 뜻이 아닙니다.

자세한 지원 범위는 [macOS·Windows 호환성 조사](../engineering/macos-windows-compatibility.md)를 확인하세요.

### 2.2 설치 절차

아래 명령은 Python 의존성을 설치하고, 브라우저 검증에 쓸 Playwright Chromium과 프런트엔드 의존성을 이어서 설치합니다.

```bash
# 1. 저장소 진입 및 Python 가상환경·의존성 설치
cd base-harness
uv sync --locked

# 2. (브라우저 검증 사용 시) Playwright Chromium 설치
uv run --locked python -m playwright install chromium

# 3. 프런트엔드 의존성 설치
cd artex-web
npm install
cd ..
```

`uv sync --locked`는 `uv.lock`에 고정된 의존성을 설치합니다. Playwright는 별도 선택 항목이 아니라 기본 의존성에 포함되어 있으므로 `--extra browser`를 붙이지 않습니다.

### 2.3 환경 변수 및 API 키 설정 (`.env`)

프로젝트 루트에 `.env` 파일을 만들어 사용할 모델 프로바이더의 키를 등록합니다. (`.env`는 Git 추적 제외 대상이며, 외부 공유·문서 첨부를 금지합니다.)

| 환경 변수 | 용도 | 비고 |
| :--- | :--- | :--- |
| `ANTHROPIC_API_KEY` | Anthropic Claude API (Mythos 5.2, Opus 5.5 등) | `providers/anthropic-*.json`에서 참조 |
| `OPENAI_API_KEY` | OpenAI API | `providers/openai-*.json`에서 참조 |
| `OPENROUTER_API_KEY` | OpenRouter 경유 모델 | OpenRouter 프로바이더 사용 시 |
| `WEB_SEARCH_PROVIDER` | 워커 웹 검색 백엔드 (`searxng`, `brave`, `tavily` 등) | 선택 사항 |
| `SEARXNG_BASE_URL` / `BRAVE_API_KEY` / `TAVILY_API_KEY` | 선택된 웹 검색 백엔드 접속 정보 | 선택 사항 |
| `HARNESS_CREDENTIAL_<ID>` / `_USER` / `_ORIGIN` | 인증 점검용 테스트 계정 비밀번호·아이디·허용 출처 | 로그인/BOLA 점검 시 필수 (자세한 규칙은 4.2절 ③ 참고) |

> **팁**: `providers/claude-cli-*.json`으로 Claude Code CLI를 쓰면 별도 API 키 없이 로컬 Claude Code 인증으로 실행할 수 있습니다. 기본 제공되는 `providers/claude-cli-opus-5-5-api-fallback.json`은 한도 소진 시 Anthropic API로 자동 전환하는 폴백 체인입니다. 여기서 폴백은 주 모델이나 경로가 한도 초과나 오류로 실패하면 미리 정한 예비 경로로 자동 전환하는 것입니다.

---

## 3. 웹 UI 실행 및 사용법 (가장 쉬운 방법)

### 3.1 서버 일괄 기동

웹 UI와 백엔드 서버를 한 번에 시작하려면 다음 명령을 실행합니다. 이 스크립트는 Bash로 작성했으며 Linux 기준입니다. macOS에서는 Bash 4.3 이상이 필요하고, Windows 네이티브에서는 실행할 수 없습니다.

```bash
./start-server.sh
```

기동이 끝나면 아래 서비스가 로컬에서 함께 실행됩니다. 이 표는 각 서비스가 어느 주소에서 무엇을 하는지 답합니다.

| 서비스 | 기본 주소 | 역할 |
| :--- | :--- | :--- |
| **Labbit Loop Web UI** | `http://127.0.0.1:3000/` | 작업 생성·실행·중지, 실시간 인텐트 그래프, 보고서 열람 및 HTML/DOCX 다운로드 |
| **보관본 조회 뷰어** | `http://127.0.0.1:3000/function/archive/` | 기존 실행 폴더(`runs/`)의 읽기 전용 보관본 열람 |
| **작업 관리 서버 (`run-jobs-server`)** | `http://127.0.0.1:8766` | 작업 실행, 프로바이더·프로필 관리, 게시 보고서(JSON/MD/HTML/DOCX) 제공 |
| **보관본 조회 서버 (`run-read-server`)** | `http://127.0.0.1:8765` | `HARNESS_READ_OUT_DIR`(기본 `runs`) 내 완료된 실행 기록 조회 |
| **XSS 발화 수집기** | `http://127.0.0.1:8787` | 저장형/지연형 XSS 콜백 발화 증거 수집 |

보관본 조회 화면은 3000번 웹 UI에 통합되어 있습니다. 8765번 보관본 조회 서버는 그 화면이 읽는 별도 서버입니다.

다른 디렉터리의 실행 결과를 UI에서 보고 싶으면 `HARNESS_READ_OUT_DIR` 환경 변수를 지정해 기동합니다.

```bash
HARNESS_READ_OUT_DIR=/path/to/runs ./start-server.sh
```

### 3.2 웹 UI 주요 화면 안내

1. **프로바이더 설정 (`/system/llm`)**: 사용할 AI 모델(Anthropic API, Claude Code CLI, OpenAI, vLLM 로컬 모델 등)과 API 키·연결 상태를 확인하는 화면입니다. 프로바이더는 모델 이름, API 주소, 키 환경변수 이름, 캐시 설정 등을 적은 `provider-1` JSON 설정입니다.
2. **작업 목록 및 새 점검 실행 (`/function/tasks`)**:
   - 점검 대상 URL, 허용 호스트(`allowed_hosts`), 쓰기 정책(`write_policy`), 라운드·도구 호출 예산, 계획기/워커/심사자 모델을 선택해 실행을 시작합니다. 쓰기 정책은 대상을 바꾸는 요청(`POST`/`PUT`/`PATCH` 등)을 허용할 경로·계정·횟수를 정한 규칙입니다.
   - 실행 중에는 **인텐트 그래프** 탭에서 라운드별 작업 흐름과 상태를 실시간으로 확인할 수 있습니다. 인텐트 그래프는 작업과 결과가 어떻게 이어졌는지 보여 주는 화면입니다.
3. **실행 상세 및 게시 보고서 (`/function/tasks/detail?runId=...`)**:
   - 실행이 끝나면 **게시 보고서** 패널에 요약 카드, 취약점 표, 점검 기준표, 토큰 통계, 사후 심사(Layer 3 Judge) 결과가 표시됩니다.
   - 패널 우측 상단의 버튼으로 게시된 정식 보고서를 바로 열거나 저장할 수 있습니다.
     - **`HTML 보고서 보기`**: 새 탭에서 정식 HTML 보고서를 엽니다(취약점 ↔ 증거 양방향 앵커 및 인쇄/PDF 지원).
     - **`HTML 다운로드`**: `<run_id>.rev-0000.html` 단일 파일로 저장합니다.
     - **`DOCX 다운로드`**: Word·한컴·LibreOffice에서 바로 편집·제출할 수 있는 `<run_id>.rev-0000.docx` 파일로 저장합니다.

---

## 4. CLI 실행 및 운영 가이드

대규모 장기 실험이나 자동화 파이프라인에서는 CLI(`run-plan`)를 직접 사용할 수 있습니다. 이 절은 자주 쓰는 명령과 설정 파일 작성법을 설명합니다.

### 4.1 주요 CLI 명령어

이 표는 자주 쓰는 CLI 명령이 무엇을 하는지 답합니다.

| 명령어 | 설명 |
| :--- | :--- |
| `uv run --no-sync run-plan check <프리셋.json>` | 실험 설정·호스트 정책·예산 유효성만 미리 검증합니다. 실제 요청은 보내지 않습니다. |
| `uv run --no-sync run-plan run <프리셋.json> [옵션]` | 실제 보안 점검을 실행합니다. 완료 후 `run.sqlite3`를 게시하며, Judge 프로바이더(`judge_provider_file` 또는 `--judge-provider-file`)를 지정한 경우에만 사후 Judge도 실행합니다. |
| `uv run --no-sync run-plan status <런_디렉터리>` | 종료된 실행의 게시 정산(settlement)과 목표 결과를 JSON으로 조회합니다. |
| `uv run --no-sync run-judge <런_디렉터리> --judge-provider-file <프로바이더.json> --revision <리비전> --expected-snapshot-sha256 <SHA-256>` | 종료된 실행의 게시된 리비전에 대해 Layer 3 LLM Judge를 오프라인으로 별도 실행합니다. |

`run-judge` 명령의 인자는 다음과 같습니다.

- `<런_디렉터리>`: `run.sqlite3`가 들어 있는 종료된 실행 폴더입니다.
- `--judge-provider-file`: 사후 심사에 쓸 프로바이더 JSON 파일입니다.
- `--revision`: 사후 심사가 읽을 게시 리비전 번호입니다. 첫 게시본은 `0`입니다.
- `--expected-snapshot-sha256`: 닫힌 `run.sqlite3` 파일 전체(첫 바이트부터 끝까지)의 SHA-256입니다. 파일을 바꾸지 않은 상태에서 계산한 값을 넘깁니다.
- `--out-dir`(선택): 결과를 쓸 새 폴더입니다. 지정하지 않으면 원본 실행 폴더 밖에 새 폴더를 만듭니다.

`run-judge`는 원본 실행의 판정·정산·종료 코드를 바꾸지 않고, 별도 폴더에 사후 심사 결과를 씁니다.

### 4.2 JSON 설정 파일 작성법

CLI(`run-plan`)로 실행하려면 두 종류의 JSON 파일이 필요합니다.

1. **실험(작업) 설정 파일 (`schema_version: "experiment-1"`)**: 점검 대상 URL, 목표, 예산, 워커 프로필, 쓰기 정책 등을 정의합니다 (`experiments/*.json` 참고).
2. **프로바이더 설정 파일 (`schema_version: "provider-1"`)**: 사용할 LLM 모델, API 형식, 키 환경변수명, 캐시 TTL, 폴백 체인을 정의합니다 (`providers/*.json` 참고).

> **팁**: `experiments/` 폴더의 기존 프리셋을 `work/my-scan.json` 등으로 복사한 뒤 `target`, `objective`, `provider_file`만 수정해서 쓰는 것이 가장 빠릅니다.

#### ① 실험 설정 JSON (`experiment-1`) 최소 작성 예시

아래는 실험 설정 JSON의 예시입니다. 이어지는 표가 각 주요 필드의 필수 여부와 뜻을 설명합니다.

```json
{
  "schema_version": "experiment-1",
  "name": "my-web-security-scan",
  "llm_admission": "admit",
  "ledger_projection": "stable_prefix",
  "core_compat": true,
  "planner_prompt_mode": "compact_schema",
  "target": {
    "base_url": "http://127.0.0.1:8080/",
    "allowed_hosts": ["127.0.0.1"]
  },
  "objective": "대상 웹·API의 SQLi, XSS, BOLA/IDOR, 파일 다운로드 및 보안 헤더 취약점을 점검하고 증거 기반으로 판정하라.",
  "provider_file": "../providers/claude-cli-opus-5-5-api-fallback.json",
  "planner_provider_file": "../providers/anthropic-claude-mythos-5-2-5m.json",
  "worker_provider_file": "../providers/claude-cli-opus-5-5-api-fallback.json",
  "judge_provider_file": "../providers/claude-cli-opus-5-5-api-fallback.json",
  "worker_profiles": [
    "sandbox_recon",
    "group:machine_oracle",
    "group:browser_verify",
    "bola_idor"
  ],
  "budgets": {
    "max_rounds": 15,
    "max_intents_per_round": 6,
    "max_concurrency": 4,
    "max_total_steps": 5000,
    "max_total_tool_calls": 6000,
    "max_no_progress_rounds": 5,
    "context_mode": "intent_lineage"
  },
  "loop": {
    "max_steps": 60,
    "max_tool_calls": 90,
    "repeat_call_limit": 8
  },
  "timeouts": {
    "run_s": 7200,
    "planner_round_s": 600,
    "request_s": 300,
    "tool_s": 300,
    "finalize_reserve_s": 180
  },
  "write_policy": {
    "mode": "test_account",
    "lab_confirmed": true,
    "accounts": ["test1", "test2"],
    "allow": [
      { "path": "/api/**", "methods": ["POST", "PUT", "PATCH"], "max_calls": 500 }
    ],
    "deny": ["/api/admin/**"],
    "max_writes_total": 500,
    "max_writes_per_path": 100,
    "max_body_bytes": 65536
  },
  "xss_browser": {
    "enabled": true,
    "repeat_safe_get_confirmed": true
  },
  "output": {
    "dir": "../runs/experiments/my-web-security-scan"
  }
}
```

이 표는 실험 설정 JSON의 주요 필드가 필수인지, 무엇을 정하는지 답합니다.

| 주요 필드 | 필수 여부 | 설명 |
| :--- | :---: | :--- |
| `schema_version` | 필수 | 반드시 `"experiment-1"`로 지정합니다. |
| `name` | 필수 | 실행을 구분하는 이름입니다. 결과 폴더 이름의 접두사로 씁니다. |
| `target.base_url` / `allowed_hosts` | 필수 | 점검을 시작할 URL과 요청을 허용할 호스트 목록입니다. 목록 밖 호스트로 가는 요청은 자동으로 차단합니다. |
| `objective` | 필수 | 플래너에 전달할 점검 목표 문장입니다. |
| `provider_file` | 필수 | 기본 모델 설정 파일 경로입니다. 이 JSON 파일 위치를 기준으로 한 상대 경로입니다. |
| `planner_provider_file` / `worker_provider_file` / `judge_provider_file` | 선택 | 역할마다 다른 모델을 배정할 때 지정합니다. 생략하면 `provider_file`을 사용합니다. |
| `worker_profiles` | 선택 | 활성화할 워커 프로필·그룹 목록입니다 (`sandbox_recon`, `bola_idor`, `group:machine_oracle`, `group:browser_verify` 등). |
| `budgets.max_rounds` | 필수 | 최대 탐색 라운드 수입니다. `0`으로 두면 플래너가 스스로 완료하거나 중단할 때까지 진행합니다. |
| `budgets.context_mode` | 권장 | `"intent_lineage"` (권장) · `"pi_compaction"` · `"norma_compaction"` · `"strix_compaction"` · `"legacy"` 중 하나를 고릅니다. |
| `write_policy` | 선택 | 상태 변경(`POST`/`PUT`/`PATCH`) 테스트가 필요할 때만 선언합니다. 선언하지 않으면 읽기 전용(GET) 요청만 허용합니다. |
| `xss_browser.enabled` | 선택 | `true`로 설정하면 실제 Chromium(Playwright)으로 XSS 실행 여부를 검증합니다. |
| `checklist_pdf` | 선택 | 점검 기준표 PDF를 연결할 때 `{"path": "..."}` 형태로 지정합니다. |

#### ② 프로바이더 설정 JSON (`provider-1`) 작성 예시

**A. Anthropic API 직접 호출 (`providers/anthropic-claude-mythos-5-2-5m.json` 형태)**
```json
{
  "schema_version": "provider-1",
  "api_format": "anthropic",
  "base_url": "https://api.anthropic.com/v1",
  "model": "claude-mythos-5-2",
  "api_key_env": "ANTHROPIC_API_KEY",
  "timeout_s": 900,
  "context_window_tokens": 1000000,
  "context_output_reserve_tokens": 32768,
  "max_output_tokens": 32000,
  "reasoning": { "effort": "medium" },
  "max_retries": 5,
  "prompt_cache_ttl": "5m"
}
```
> **팁**: 두 모델을 나눠 쓰는 구성에서 계획기 라운드 간격이 5분을 넘기기 쉬우면 `"prompt_cache_ttl": "1h"`를 권장합니다.

**B. Claude Code CLI + API 자동 폴백 (`providers/claude-cli-opus-5-5-api-fallback.json` 형태)**
```json
{
  "schema_version": "provider-1",
  "api_format": "claude_cli",
  "model": "claude-opus-5-5",
  "timeout_s": 900,
  "context_window_tokens": 1000000,
  "context_output_reserve_tokens": 32768,
  "reasoning": { "effort": "medium" },
  "max_retries": 2,
  "fallback_provider_files": [
    "anthropic-claude-opus-5-5-5m.json"
  ],
  "failover_cooldown_s": 1800.0
}
```
> `api_format`은 `"openai_responses"`, `"anthropic"`, `"claude_cli"` 중 하나를 적습니다. 기본값은 `"openai_responses"`입니다. `api_key_env`에는 실제 키 값이 아니라 **`.env`에 정의된 환경 변수 이름**만 적습니다. `claude_cli` 형식에는 API 키를 적지 않습니다.

#### ③ 테스트 계정 아이디·비밀번호 등록 방법 (`.env` 환경 변수)

보안을 위해 **테스트 계정의 비밀번호는 실험 JSON 파일에 그대로 적지 않습니다.** `write_policy.accounts`에는 계정 식별자(`["test1", "test2"]`)만 적습니다. 실제 로그인 아이디·비밀번호·허용 출처는 `.env`(또는 셸 환경 변수)에 `HARNESS_CREDENTIAL_<대문자ID>` 규칙으로 등록합니다.

```dotenv
# 예: credential_id="test1", "test2" 계정 등록
HARNESS_CREDENTIAL_TEST1="TestAccount1!Pass"
HARNESS_CREDENTIAL_TEST1_USER="test1"
HARNESS_CREDENTIAL_TEST1_ORIGIN="http://127.0.0.1:8080"

HARNESS_CREDENTIAL_TEST2="TestAccount2!Pass"
HARNESS_CREDENTIAL_TEST2_USER="test2"
HARNESS_CREDENTIAL_TEST2_ORIGIN="http://127.0.0.1:8080"

# (선택) 이체 PIN 등 추가 시크릿이 필요한 경우
HARNESS_CREDENTIAL_TEST2_PIN="123456"
```

| 환경 변수 패턴 | 필수 여부 | 설명 |
| :--- | :---: | :--- |
| `HARNESS_CREDENTIAL_<ID>` | 필수 | 해당 계정의 비밀번호입니다. **최소 8자 이상**이어야 하며, 단순 영소문자·숫자 11자 이하 약한 비밀번호는 과마스킹 경고가 발생합니다. |
| `HARNESS_CREDENTIAL_<ID>_USER` | 필수 (로그인용) | 로그인 폼이나 API에 입력할 사용자 아이디입니다. |
| `HARNESS_CREDENTIAL_<ID>_ORIGIN` | 권장 | 자격증명 사용을 허용할 출처입니다 (`https://...` 또는 로컬 `http://127.0.0.1:...`). CLI(`run-plan`)는 미지정 시 출처 제한 없이 사용합니다. 웹 UI 작업은 기본적으로 `_ORIGIN`이 지정되어 작업의 허용 호스트 범위에 드는 자격증명만 사용합니다(fail-closed). `write_policy.accounts`는 출처가 없는 자격증명을 거부합니다. |

CLI와 웹 UI는 `.env` 자격 증명을 다루는 범위가 다릅니다. **웹 UI 작업**은 운영자가 고른 작업별 호스트 범위 밖으로 `.env` 자격 증명이 나가지 않도록, `_ORIGIN`이 지정되어 있고 그 출처가 작업의 허용 호스트 범위 안에 드는 자격 증명만 기본으로 씁니다. 출처가 없는 자격 증명은 기본적으로 쓰지 않습니다(fail-closed: 확인할 수 없으면 허용하지 않습니다). 운영자가 `run-jobs-server --allow-env-login-credentials` 또는 `HARNESS_UI_ALLOW_ENV_LOGIN_CREDENTIALS=1`을 명시한 경우에만 출처 없는 `.env` 자격 증명을 작업 호스트에도 제공합니다.

CLI(`run-plan`)는 `.env`에 선언한 로그인 자격 증명을 작업 호스트 범위로 거르지 않고 씁니다. `_ORIGIN`을 지정한 자격 증명은 해당 출처에서만 쓰고, 지정하지 않은 자격 증명은 출처 제한 없이 씁니다. 다만 `write_policy`에 계정(`write_policy.accounts`)을 선언한 실행은 CLI와 UI 모두에서 그 계정이 대상 URL의 출처와 정확히 같은 출처로 묶여 있어야 하며, 출처가 없는 자격 증명은 거부합니다.

> **동작 방식**: 워커나 브라우저 도구가 `credential_id: "test1"`로 로그인을 요청하면 호스트가 `.env`에서 `test1`의 아이디·비밀번호를 찾아 직접 넣습니다. 비밀번호 값은 AI 모델 프롬프트, HTTP 기록, 보고서에서 자동으로 가려집니다(마스킹).

### 4.3 CLI 실행 예시

다음은 자주 쓰는 CLI 실행 예시입니다. 각 블록의 주석은 그 명령이 무엇을 하는지 적은 것입니다.

```bash
# 1) 작성한 JSON 설정 유효성 사전 확인 (네트워크 호출 없음)
uv run --no-sync run-plan check work/my-scan.json

# 2) 계획기(Mythos 5.2 API) + 워커(Opus 5.5 CLI) 역할 분리 구성으로 점검 실행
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

### 4.4 HTML / DOCX 보고서 CLI 생성

이미 끝난 실행 폴더(`run.sqlite3` 포함)가 있으면 언제든 HTML·DOCX 보고서를 따로 만들 수 있습니다. 폴더 안에 `judge/judge_assessment.json`이 있으면 자동으로 함께 읽습니다. 명령은 운영체제에 관계없이 저장소 루트에서 `uv run --no-sync python -m ...` 형식으로 실행합니다.

```bash
# HTML 보고서 생성 (취약점 [E-001] ↔ 증거 ↩ V-001 양방향 앵커 포함)
uv run --no-sync python -m base_harness.report.html_report \
  --run-dir runs/experiments/<실행_디렉터리> \
  --out report.html

# Word(.docx) 보고서 생성 (앵커·접기 없이 인쇄·제출용 선형 표 구성)
uv run --no-sync python -m base_harness.report.docx_report \
  --run-dir runs/experiments/<실행_디렉터리> \
  --out report.docx
```

---

## 5. 보고서 및 판정 결과 해석법

Labbit Loop 보고서는 두 가지를 나눠 보여 줍니다. 하나는 **판정(Verdict)** 으로, 그 항목이 `FAIL`·`PASS`·`REVIEW` 중 무엇인지입니다. 다른 하나는 **검증 등급(Assurance Tier)** 으로, 그 판정을 누가 무엇으로 확인했는지입니다. 두 가지를 함께 읽어야 잘못된 판정(오탐)에 속지 않고 결과를 정확히 해석할 수 있습니다.

### 5.1 판정(Verdict)의 의미

이 표는 세 가지 판정이 각각 무엇을 뜻하고 어떻게 읽어야 하는지 답합니다.

| 판정 | 의미 | 해석 주의사항 |
| :--- | :--- | :--- |
| **`FAIL`** | 점검 대상에서 취약점이나 보안 설정 미흡이 확인되었습니다 | 검증 등급이 `specialist_verifier`인지 `llm_assessed`인지 확인합니다 |
| **`PASS`** | **점검한 입력·경로·조건 범위**에서 결함이 확인되지 않았습니다 | 서비스 전체에 문제가 없다는 뜻이 아니며, 확인한 표본 범위에만 해당합니다 |
| **`REVIEW`** | 증거가 부족하거나 도구 제약, 인증 미완료 등으로 판정을 보류했습니다 | **`PASS`로 보면 안 되며**, 추가 확인이나 사람의 검토 대상으로 관리합니다 |

`llm_assessed`는 본문 발견 항목에서 모델이 저장된 증거를 보고 평가한 등급입니다. 사후 심사(Layer 3 Judge)의 참고 의견은 본문 판정과 별도로 기록됩니다.

### 5.2 검증 등급(Assurance Tier)의 의미

이 표는 본문 발견 항목의 판정이 누가 무엇으로 확인되었는지 답합니다.

| 등급 | 결정 주체 | 의미 |
| :--- | :--- | :--- |
| **`specialist_verifier`** | 호스트 전용 검증기 | `sqlmap`, `bola_verify_case`, Playwright XSS 실행 관측, 파일 다운로드 검증기 등 프로그램에 미리 구현한 호스트 검증기가 원시 HTTP·브라우저 실행 증거를 대조해 판정을 확정합니다 |
| **`host_contract`** | 호스트 계약 점검기 | 미리 정한 계약(Contract) 규칙을 저장된 트래픽에 대조해 판정합니다 |
| **`llm_assessed`** | 호스트(루프·엔진이 증거 관문으로 확정) | 모델이 저장된 HTTP 응답·헤더 증거를 보고 평가한 주장이 증거 관문을 통과해 본문 발견 항목의 등급이 됩니다 (보안 헤더 누락, 정보 노출 등 패시브/설정 항목) |
| **`unassessed`** | 미확정 | 근거가 부족해 보류한 `REVIEW` 항목입니다 |

사후 심사(Layer 3 Judge)는 실행이 끝난 뒤 별도 산출물(`judge/judge_assessment.json`, `judge/judge_assessment.md`)에 자기 의견의 표기로 `llm_assessed` 또는 `unassessed`를 적습니다. 이것은 `run.sqlite3`에 게시된 본문 발견 항목의 등급이 아니며, 정산·종료 코드·`confirmed_findings`를 바꾸지 않습니다.

### 5.3 Web UI 요약 카드와 필터

- **확정 FAIL**: `specialist_verifier` 등급으로 확정된 항목이며, 가장 먼저 조치할 대상입니다.
- **LLM · Judge FAIL / AI 추정**: 본문 `llm_assessed FAIL`과 사후 `Layer 3 Judge FAIL` 의견을 한곳에 모아 보여 줍니다. 두 계층이 같은 항목을 중복으로 지적할 수 있으므로, 실제 고유 결함 수는 상세 표와 Judge 섹션을 대조해 셉니다.
- **원클릭 필터**: 결과 요약 표 상단의 `전체` · `확정 FAIL` · `LLM FAIL` · `REVIEW` · `PASS` 버튼을 누르면 원하는 등급만 바로 걸러 볼 수 있습니다.
- **LLM 토큰 사용 통계**: 역할별(전체 · 계획기 · 워커) 입력 토큰, 캐시 읽기(적중률), 캐시 쓰기, 출력 토큰과 라운드별 변화를 표로 보여 줍니다.

---

## 6. 주요 설정 옵션 및 안전 경계

실험 프리셋 JSON(`experiments/*.json`)에서 핵심 동작과 안전 범위를 정합니다. 이 표는 각 설정이 무엇을 제어하는지 답합니다.

| 설정 항목 | 설명 |
| :--- | :--- |
| `target.allowed_hosts` | 요청을 보내도 되는 대상 호스트 목록입니다. 목록 밖 호스트로 가는 요청은 정책 가드가 보내기 전에 막습니다. |
| `write_policy` | 상태 변경 요청(`POST`/`PUT`/`PATCH`/`DELETE`)의 허용 경로(`allow`), 금지 경로(`deny`), 허용 테스트 계정(`accounts`), 전체·경로별 호출 상한(`max_writes_total`, `max_writes_per_path`), 본문 크기 상한(`max_body_bytes`)을 정합니다. |
| `budgets.context_mode` | 컨텍스트 관리 방식을 고릅니다. `intent_lineage`는 권장 방식이며 구조적 작업 기록과 변경분을 전달합니다. `pi_compaction` / `norma_compaction` / `strix_compaction`은 대화 요약 기반 비교 모드이고, `legacy`도 고를 수 있습니다. |
| `worker_profiles` | 워커에 허용할 도구 묶음을 정합니다 (`sandbox_recon`, `bola_idor`, `sqli_proof`, `xss_proof`, `file_download_proof`, `group:machine_oracle`, `group:browser_verify` 등). |
| `fallback_provider_files` | 주 프로바이더가 장애를 겪거나 한도 초과(HTTP 429 등)로 실패하면 자동으로 넘어갈 대체 프로바이더 목록과 다시 쓰기까지 기다리는 시간(`failover_cooldown_s`)을 정합니다. |
| `prompt_cache_ttl` | Anthropic 프롬프트 캐시를 얼마나 유지할지 정합니다 (`"5m"` 또는 `"1h"`). 라운드 간격이 긴 계획기에는 `"1h"`가 유리합니다. |

---

## 7. 자주 겪는 문제와 해결 방법

이 표는 자주 겪는 증상과 그 원인·해결 방법을 답합니다.

| 증상 | 원인 및 해결 방법 |
| :--- | :--- |
| **웹 UI가 열리지 않거나 포트가 충돌함** | `ARTEX_UI_PORT`(기본 3000), `HARNESS_JOBS_PORT`(8766), `HARNESS_READ_PORT`(8765), `LABBIT_XSS_FIRE_PORT`(기본 8787)를 점유한 프로세스가 있는지 확인합니다. `LABBIT_XSS_FIRE_PORT`도 다른 포트와 서로 달라야 하며, 이 포트가 점유되어 있으면 기동이 막힙니다. 각 포트를 다른 값으로 지정해 다시 기동합니다. `./start-server.sh --ports`로 현재 포트 설정과 사용 여부를 확인할 수 있습니다. |
| **기존 CLI 실행 결과가 UI 목록에 안 보임** | `start-server.sh` 실행 시 `HARNESS_READ_OUT_DIR`이 해당 `runs` 폴더를 가리키는지 확인합니다. |
| **Claude Code CLI 한도 초과 오류** | `providers/claude-cli-opus-5-5-api-fallback.json`처럼 `fallback_provider_files`를 연결하고 `.env`에 `ANTHROPIC_API_KEY`를 설정하면 Anthropic API로 자동 전환됩니다. |
| **실행 중인 `run.sqlite3` 복사 시 데이터 누락** | SQLite는 WAL 모드로 동작합니다. WAL은 변경분을 별도 로그 파일에 먼저 쓴 뒤 본 파일에 합치는 방식이라, 실행 중 파일을 그냥 복사하면 최근 변경이 빠질 수 있습니다. 실행이 끝난 뒤 복사하거나, 일관된 백업 도구(`sqlite3 .backup`)를 사용해야 합니다. |
| **목표 결과(`objective_outcome`)가 `incomplete` / `failed`** | `incomplete`는 점검 기준표에 아직 끝내지 못한 항목(`REVIEW`)이나 보지 못한 범위가 남았다는 뜻입니다. 취약점이 없어서가 아닙니다. 보고서의 `미완료 작업`과 `REVIEW` 사유 코드를 확인합니다. `failed`는 플래너 중단(`planner_aborted`), 플래너 오류(`planner_error`), 워커 실패(`worker_failed`), 실행 상태 `FAILED`처럼 실행 자체가 실패로 끝났다는 뜻입니다. `stop_reason`을 함께 확인합니다. |
