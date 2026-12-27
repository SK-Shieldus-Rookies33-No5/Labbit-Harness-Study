# base-harness

이 저장소는 웹·API 취약점 점검용 최소 기능 에이전트 하네스입니다. AI 모델(LLM)이 다음에 할 일을 제안하면, 하네스 프로그램이 그 제안을 검사하고 실제 HTTP·브라우저 도구를 대신 실행해 기록하고 보고합니다. 모델은 도구를 직접 실행하거나 허용 범위를 넓힐 수 없습니다. 실행 권한, 대상 범위, 상태를 바꾸는 요청의 승인은 프로그램인 정책 가드(Policy Guard)가 통제합니다. 이 저장소는 점검 대상 서버를 띄우지 않고, 데모 서버나 가짜 모델도 제공하지 않으며, 근거 없이 취약점이 있다고 판정하지 않습니다. 처음 읽는 분은 아래 용어표와 [빠른 시작](#빠른-시작)을 보고, 운영자는 ‘실행 통제’와 ‘판정과 증거’, 유지보수자는 ‘구조’와 ‘계약 변경 절차’ 이후 절을 참고하면 됩니다.

## 이 문서에서 쓰는 말

아래 표는 이 문서에서 반복해 쓰는 핵심 용어를 한 줄로 풀어 둔 것입니다. 각 용어의 자세한 동작은 해당 절에서 설명합니다.

| 용어 | 뜻 |
|---|---|
| **하네스** | AI 모델이 제안한 도구 호출을 대신 실행하고 권한 검사·기록·보고를 맡는 바깥 프로그램. 모델은 도구를 직접 실행하지 못한다. |
| **플래너(계획기)** | 다음에 어떤 점검을 맡길지 작업을 나누고 고르는 역할. |
| **워커** | 맡긴 작업 하나를 정해진 프로필·도구·예산 안에서 실행하는 역할. |
| **도구** | 모델이 이름과 JSON 인자로 요청하면 하네스가 대신 실행하는 기능(HTTP 요청, 브라우저 조작 등). |
| **정책 가드(Policy Guard)** | 도구를 실행하기 전에 허용 대상·범위·상태 변경·승인·호출 예산을 검사해 허용하거나 거부하는 코드. |
| **승인** | 상태를 바꾸는 요청을 도구·메서드·URL 패턴·최대 호출 횟수·만료 시각 같은 조건을 붙여 허락하는 것. |
| **검증기** | 저장된 HTTP·브라우저 기록을 정해진 절차로 비교해 `PASS`·`FAIL`·`REVIEW`를 내는 하네스 소유 코드. |
| **판정** | 점검 항목 하나의 결론. `PASS`는 점검한 범위에서 위험이 확인되지 않음, `FAIL`은 위험·결함이 확인됨, `REVIEW`는 근거 부족이나 판단 보류를 뜻한다. |
| **검증 등급** | 판정을 누가 확인했는지 나타내는 표시. `specialist_verifier`, `host_contract`, `llm_assessed`, `unassessed`가 있다. |
| **판정 결과(Finding)** | 점검 항목 하나에 대해 구조화해 남긴 판정 레코드. `PASS`·`REVIEW`도 포함할 수 있다. |
| **증거** | 판정을 뒷받침하는 실제 도구 호출과 그 결과, 저장된 HTTP 기록. |
| **HTTP 트랜잭션** | 요청·응답·타이밍·실행 정보를 한 건으로 묶어 `transaction_id`로 남긴 HTTP 기록. DB의 SQLite 트랜잭션과 다르다. |
| **정산** | 실행이 끝난 뒤 선언한 기준·필수 작업·증거 영수증을 대조해 목표 달성 여부와 미완료 목록을 확정하는 최종 집계. 게시 판정의 기준이다. |
| **게시** | 정산을 마친 보고서와 판정을 `run.sqlite3`에 바꿀 수 없는 리비전으로 확정 저장해 조회·다운로드에 쓰게 하는 일. |
| **리비전** | 게시된 보고서와 판정의 바꿀 수 없는 버전. `0`이 첫 게시본이다. UI 작업 설정의 `revision`은 저장 파일 바이트의 SHA-256 잠금 토큰이라 다른 뜻이다. |
| **커버리지** | 선언한 점검 범위(경로·파라미터 등)와 그 결과. 테스트 커버리지 비율이 아니다. |
| **커버리지 장부** | 선언한 점검 범위의 단위별 결과를 적는 CSV 체크리스트. 열린 행이 하나라도 있으면 해당 기준을 충족하지 못한다. |
| **영수증** | 정산기가 장부·요약을 기준(스키마·해시·시도 이름 등)과 대조해 유효/무효를 기록한 내부 접수증. |
| **프로바이더(provider, 제공자)** | 모델 API를 제공하는 외부 서비스나 실행 방식, 그리고 그 `provider-1` JSON 설정. |
| **의도 계보(`intent_lineage`)** | 작업 사이의 연결과 이력을 구조화해, 바뀐 부분만 플래너에 넘기는 컨텍스트 모드. |

## 디렉터리 지도

이 표는 저장소의 주요 폴더와 파일이 하는 일을 정리한 것입니다.

| 위치 | 역할 |
|---|---|
| `src/base_harness/` | 워커 CLI `run-worker`, 실행 명세 CLI `run-plan`, 하네스 라이브러리 |
| [experiments/](experiments/README.md) | 플래너와 워커가 수행할 실행 명세 JSON (`run-plan` 입력) |
| [examples/](examples/README.md) | 한국어 매뉴얼, 단계별 사용법 스크립트 (`01_http_tools` … `04_reporting`), XSS URL 점검 실행기, CLI 입력 `scan-plan.json` |
| [approvals/](approvals/) | 파일 방식 승인의 형식 예시 (`app.py` 자동 탐색은 파일 없이 시작 가능) |
| `providers/` | 모델 설정 `provider-1` JSON (비밀값 없음, `api_key_env`는 환경 변수 **이름**) |
| [prompts/](prompts/README.md) | 시스템 프롬프트 원문 (`base_harness.prompts.load_prompt`) |
| `runs/` | 생성되는 산출물 (git 비추적) |
| `work/` | XSS URL 점검 등 로컬 실습 산출물 (git 비추적) |
| [artex-web/](docs/artex-ui.md#전체-artex-ui-시작하기) | 로컬 Artex 대시보드, 작업 추적, 모델 프로필 설정 |
| [artex-web/ 보관본 조회](docs/artex-ui.md#실제-하네스-보관본-연결하기) | Artex의 `/function/archive/`: 실행 목록·보고서·활동·마스킹 트래픽·인텐트 그래프 조회 (예전 `web/` 통합) |
| `.env` | 비밀값·`HARNESS_*`·`LLM_PROVIDER_FILE`/`LLM_PLANNER_PROVIDER_FILE`/`LLM_WORKER_PROVIDER_FILE` (git 비추적, `.env.example` 참고) |
| `tests/` | 테스트. `tests/support/`는 테스트 전용 loopback 픽스처와 유지보수자 수용 검증 CLI |
| `docs/` | 정본 문서: [execution-limits](docs/runtime/execution-limits.md)(실행 한도: 기본값·시간 자르기·중단 사유·종료 코드의 단일 출처), [planner](docs/runtime/planner.md), [traffic](docs/api/traffic.md), [reporter](docs/api/reporter.md), [server](docs/api/server.md), [adapters](docs/runtime/adapters.md), [backend-example](docs/api/backend-example.md), [day4-integration-contract](docs/engineering/day4-integration-contract.md) |

## 빠른 시작

```sh
uv sync                                                    # 의존성 설치
uv run pytest                                              # 테스트 (네트워크·LLM 불필요)
uv run ruff check .                                        # 린트
uv run run-plan check experiments/local-baseline.json
                                                           # 실험 설정 검증 + 마스킹된 유효 설정 출력 (모델·네트워크 없음)
uv run python app.py check experiments/local-baseline.json # 루트 진입점으로 설정 검증
```

Artex UI는 `npm --prefix artex-web run dev`로 시작합니다. 최초 의존성 설치, 운영 빌드, 로컬 작업 관리, 게시된 실행 기록 연결 방법은 [Artex UI 사용법](docs/artex-ui.md)에 있습니다.

모델이 필요한 실행(선택)을 하려면 두 가지를 준비합니다.

1. **점검 권한이 있는 로컬 대상**을 직접 띄웁니다. 하네스는 대상을 띄우지 않으며 데모 서버나 가짜 모델도 없습니다. `experiments/local-baseline.json`의 `http://127.0.0.1:8080/`는 자리 표시자이므로 본인 대상으로 바꿉니다.
2. `providers/<name>.json`을 고르고, 그 `api_key_env`가 가리키는 환경 변수(또는 `.env`)에 키를 둡니다.

```sh
uv run run-worker --provider-preflight --provider-file providers/basalt.json   # 네트워크 없는 설정 점검
uv run run-plan run experiments/local-baseline.json \
    --provider-file providers/basalt.json --out-dir runs/my-run                  # live 실행, 산출물은 runs/ 아래
uv run python app.py experiments/local-baseline.json  # 루트 진입점으로 live 실행
uv run python app.py experiments/local-baseline.json --auto-approve-in-scope
                                                           # allowed_hosts 내 권한 요청 자동 승인
uv run run-worker "http://127.0.0.1:8080 의 보안 헤더를 점검해줘"               # 단일 CLI 실행 (결과는 runs/)
```

학습용 단계별 스크립트(HTTP 도구 → 프록시 증거 → 플래너 라운드 → 보고서 내보내기)는 [examples/README.md](examples/README.md)를 봅니다. 스크립트는 모두 사용자가 지정한 `--target`에 실제 API를 호출합니다. 실험 스키마와 경로·우선순위 규칙은 [experiments/README.md](experiments/README.md), 프롬프트 구조는 [prompts/README.md](prompts/README.md)에 있습니다.

`bank.ctype.cloud` 실험은 `uv run python app.py experiments/bank-file-download.json`으로 실행합니다. 터미널에서 권한 요청을 검토해 `y`로 승인하거나, 같은 명령에 `--auto-approve-in-scope`를 붙여 `target.allowed_hosts` 안의 유효한 요청을 자동 승인합니다.

`auto_criteria: true`이고 `criteria`가 없으면 실행 전에 보고 기준을 자동 채택합니다. `file_download` 대상 설정이 있으면 파일 다운로드 검증 기준을 채택하고, 그 외에는 증거 목록 기준을 채택합니다. `--auto-approve-in-scope`는 요청 승인만 자동화합니다.

기준을 충족하려면 같은 워커의 관찰 다운로드, 변형 요청, 정상 요청 복원과 전용 검증기의 근거 있는 `FAIL` 또는 `PASS`가 확인되어야 합니다. `REVIEW`는 기준 충족으로 세지 않습니다. 이 기준은 취약점 `FAIL`이나 모든 게시판 탐색 완료를 뜻하지 않으며, 미완료 작업은 별도로 남습니다. 두 방식 모두 승인 파일은 필요하지 않습니다.

검증 범위: 오프라인 테스트와 `--help`/`check`/`--provider-preflight`는 네트워크·모델 없이 재현할 수 있습니다. 실제 모델을 호출하는 실행은 `backend_acceptance.py --live`(로컬 loopback(같은 컴퓨터를 가리키는 주소) 합성 서버 한정, 프로바이더 파일 필요)나 실험 설정 CLI(명령줄 인터페이스)로 수행합니다. 검증된 범위와 한계는 [개발 보고서](docs/deliverables/DEVELOPMENT_REPORT.md)와 [실행 평가 보고서](docs/deliverables/MYTHOS_OPUS_RUN_REPORT.md)에 나누어 기록합니다. 유지보수자용 오프라인 수용 검증은 `uv run python tests/support/backend_acceptance.py --out-dir DIR`([docs/api/backend-example.md](docs/api/backend-example.md))입니다.

### XSS URL 점검 (선택)

이 절은 XSS(크로스 사이트 스크립팅, 공격자가 넣은 스크립트가 다른 사용자의 브라우저에서 실행되게 하는 취약점)를 점검하는 URL 실행기를 설명합니다.

**기본 설정과의 호환성:** `examples/check_xss_url.py`, `examples/check_xss_stored_get.py`, `examples/explore_xss_url.py`는 모델 API를 호출하지 않고 프로세스 내부 모델을 사용합니다. `examples/check_xss_auto.py`도 `explore_xss_url`에 위임하는 경로에서 같은 제한을 받습니다. 따라서 모델 교환 기록이 켜진 기본 설정에서는 전송을 관측할 수 없어 **첫 모델 호출 전에 `model_exchange_capture_failed`로 중단됩니다.** 아래 명령은 기본 설정에서 점검 결과를 생성하지 않습니다. 이 종료 사유는 대상에 대한 점검 판정이 아닙니다.

승인된 읽기 전용 GET 경로의 한 파라미터를 점검합니다. 실행기는 `xss_probe_plan → http_request → xss_browser_probe → xss_verify_*`를 연결합니다. 모델 API 키가 필요하지 않으며 플래그 회수나 상태 변경 요청은 수행하지 않습니다.

```sh
uv sync --locked
# 로컬 Chrome과 Playwright Chromium이 모두 없을 때만:
uv run --locked python -m playwright install chromium

# 서버 HTML에 반사되는 입력
PYTHONPATH=src .venv/bin/python examples/check_xss_url.py \
  --url 'http://127.0.0.1:8080/search?q=hello' \
  --parameter q --mode reflected --repeat-safe

# location.search를 사용하는 DOM 입력
PYTHONPATH=src .venv/bin/python examples/check_xss_url.py \
  --url 'http://127.0.0.1:8080/page?input=hello' \
  --parameter input --mode dom --dom-input query --repeat-safe
```

예시 URL은 점검 권한이 있는 실제 경로로 바꿉니다. `--repeat-safe`는 기준·마커·프로브 GET과 브라우저 재방문·새로고침이 대상 상태를 바꾸지 않음을 확인한 경우에만 지정합니다. 페이지가 같은 출처의 정적 파일을 불러오면, 캡처한 HTML에서 확인한 정확한 경로를 `--browser-asset-path /static/app.js`처럼 반복해 지정합니다(최대 64개). 이 경로는 브라우저 관찰에만 허용됩니다.

결과는 `work/xss-url-checks/`에 저장됩니다. `summary.json`의 `verdict`, `reason_code`, `evidence_call_ids`와 JSON/Markdown 보고서를 확인합니다. `FAIL`은 브라우저 실행 확인, `PASS`는 점검한 표시 경로의 안전한 렌더링 확인, `REVIEW`는 증거 부족입니다. 종료 코드 0만으로 판정하지 않습니다. 현재 이 URL 실행기는 저장형 자동 점검(`--mode stored`)을 지원하지 않습니다.

목록의 한 파라미터가 `PASS`여도 다른 파라미터와 상세 페이지를 점검하려면 [`examples/explore_xss_url.py`](examples/explore_xss_url.py)를 사용합니다. 이 스크립트는 원본 목록 응답에서 후보를 추출하고, 명시적으로 허용한 같은 출처의 상세 GET 경로를 후보별로 순회합니다. 작은따옴표 JavaScript 문자열에 반사되는 단순 함수 문맥도 무해한 변수 프로브와 브라우저 증거로 검증합니다. 후보별 `PASS`는 전체 서비스 안전 판정으로 넓히지 않습니다. 실행 예시와 한계는 [`docs/xss/xss-linked-exploration.md`](docs/xss/xss-linked-exploration.md)에 정리했습니다.

문맥별 실행 확인 구문을 3개까지 시험하려면 `--max-probes 3`을 지정합니다. 검토된 확장 구문 전체를 요청하려면 `--payload-portfolio expanded --max-probes all`을 사용합니다. 이때 `--probe-request-budget`과 `--time-budget-seconds`를 별도로 설정합니다. 확인된 `FAIL` 뒤에는 `--characterize-impact --canary-cookie-transfer`로 제한된 영향 시험과 합성 쿠키 전송 시도 관찰을 이어갈 수 있습니다. 실제 세션 쿠키 값이나 플래그는 수집하지 않습니다. 실행 순서와 결과 해석은 [`docs/xss/xss-iterative-objectives.md`](docs/xss/xss-iterative-objectives.md)를 봅니다.

기존 로그인 브라우저에서 `PHPSESSID`를 로컬 프록시로 캡처해 점검 도구에 전달하는 방법은 [`docs/xss/xss-proxy-session.md`](docs/xss/xss-proxy-session.md)를 봅니다. 전용 브라우저 로그인부터 시작하는 한 URL 실행기는 `PYTHONPATH=src .venv/bin/python examples/check_xss_auto.py 'https://approved.example.test/search?q=test'`입니다.

관리형 XSS 발화 기능은 별도 수집기에서 지연 실행 콜백과 화면 증거를 보존합니다. 워커의 `xss_fire_issue`·`xss_fire_bind`·`xss_fire_poll`, 수집기 실행법, DOM(브라우저가 만든 문서 구조)·쿠키·화면 증거의 조회와 한계는 [`docs/xss/managed-fire-collector.md`](docs/xss/managed-fire-collector.md)를 봅니다.

### 모델 설정: provider JSON 전용

모델 설정은 오직 엄격한(strict) `provider-1` JSON 파일에서만 읽습니다. `.env`와 환경 변수에는 비밀값, `HARNESS_*` 가드·예산·정책·로그 설정, `LABBIT_XSS_FIRE_*` 수집기 설정, 그리고 JSON 경로 선택자 `LLM_PROVIDER_FILE`(공통 기본), `LLM_PLANNER_PROVIDER_FILE`, `LLM_WORKER_PROVIDER_FILE`만 둡니다.

| 필드 | 필수 | 기본값/동작 |
| --- | --- | --- |
| `schema_version` | 필수 | `"provider-1"` |
| `base_url` | 필수 | OpenAI 호환 `http(s)` URL |
| `model` | 필수 | 모델 이름 |
| `api_key_env` | 필수 | 비밀값을 읽을 환경 변수 **이름** |
| `timeout_s` | 선택 | `600` |
| `temperature` | 선택 | reasoning effort가 `"none"`인 경우에만 전송 |
| `max_output_tokens` | 선택 | 생략 또는 정수 `0`이면 제공자 기본 동작. 양의 정수는 Responses 요청에 전송 |
| `reasoning` | 선택 | `{"effort": "medium"}` 등의 객체; 생략하면 요청에 보내지 않음 |
| `max_retries` | 선택 | `2` |
| `api_format` | 선택 | `openai_responses`(기본, OpenAI 호환 `/v1/responses`)·`anthropic`(Messages API)·`claude_cli`(Claude Code CLI) |
| `auth_mode` | 선택 | `api_key`(기본)·`openai_oauth`(`openai_responses` 전용) |
| `anthropic_version`, `prompt_cache_ttl` | 선택 | `anthropic` 전용. 버전 기본 `2023-06-01`, 캐시 TTL `5m`/`1h` |
| `fallback_provider_files`, `failover_cooldown_s` | 선택 | 일시 오류 시 순서대로 전환할 provider 파일 목록과 쿨다운(초) |

기본 `api_format`인 `openai_responses`는 SDK의 `/v1/responses`를 사용합니다. `anthropic`은 Messages API, `claude_cli`는 아래 절의 Claude Code CLI를 사용합니다. 제공자 편집 폼에서 출력 한도를 비우거나 `0`으로 저장하면 해당 키를 제거합니다. 잘린 응답과 재시도 동작은 [실행 한도](docs/runtime/execution-limits.md#4-비용-보호-호출토큰)를 봅니다.

`providers/openai-gpt-6-luna.json`은 `reasoning: {"effort": "medium"}`을 설정합니다. `temperature`는 reasoning을 명시적으로 `"none"`으로 설정한 경우에만 전송합니다. 기존 function 도구와 도구 결과는 같은 `ModelClient` 계약으로 사용할 수 있습니다. 요청은 `store: false`이며, reasoning 도구 호출의 암호화된 continuation 항목은 같은 클라이언트 인스턴스의 메모리에 보관합니다. 도구 결과를 이어 보낼 때는 같은 클라이언트를 사용해야 합니다. `gpt-6-luna` 검증은 로컬 단위 테스트 범위이며 실제 API 호출은 검증하지 않았습니다.

누락·알 수 없는 필드·중복 키·`NaN`/`Infinity`·잘못된 타입·잘못된 URL은 시작 시점에 거부합니다. 비밀값을 직접 넣는 `api_key` 리터럴 필드는 금지됩니다.

#### 공식 Claude Code CLI provider (`api_format: "claude_cli"`)

`providers/claude-cli-opus-5-5.json`, `providers/claude-cli-mythos-5-2.json`, `providers/claude-cli-sonnet.json`은 설치된 공식 `claude` CLI를 비대화형(`claude -p`)으로 호출합니다. 인증에는 사용자가 `claude auth login`으로 만든 CLI 세션만 씁니다. 하네스는 Claude 자격 증명 파일을 읽지 않고, API 키나 인증 헤더를 보내지 않으며, CLI에는 허용 목록 환경만 넘깁니다. 그래서 하네스 환경의 `ANTHROPIC_*` 값은 전달되지 않습니다.

| 필드 | 필수 | 기본값/동작 |
| --- | --- | --- |
| `schema_version`, `api_format`, `model` | 필수 | `"provider-1"`, `"claude_cli"`, CLI 모델 이름 또는 별칭(`sonnet` 등) |
| `executable` | 선택 | 명령 이름 또는 절대 경로. 없으면 `HARNESS_CLAUDE_CLI_BIN`, 그다음 PATH의 `claude` |
| `reasoning` | 선택 | `{"effort": "low"｜"medium"｜"high"｜"xhigh"｜"max"}`는 `--effort`로 전달, `"none"`·생략은 전달 안 함 |
| `timeout_s`, `max_retries`, `retry_backoff_*`, `context_*_tokens` | 선택 | 다른 형식과 같은 의미 |

`base_url`, `api_key_env`, `temperature`, `max_output_tokens`, 프롬프트 캐시 필드는 CLI에 대응 옵션이 없으므로 거부합니다. CLI는 도구를 실행하지 않습니다. 호출마다 `--tools ""`, 비어 있는 엄격한(strict) MCP(외부 도구 서버와 도구 목록·호출을 주고받는 규약) 설정, safe/restricted 모드, 빈 전용 작업 디렉터리를 씁니다. 하네스 도구는 프롬프트에 정의만 전달하고, 모델이 요청한 호출은 하네스가 정책 가드·승인을 거쳐 실행합니다. 대화는 stdin의 JSON Lines로 보내고, 도구 호출 응답은 `--json-schema` 구조화 출력으로 받습니다. 도구 호출 ID는 하네스가 발급합니다. 시간 초과가 나면 CLI 프로세스 그룹을 종료합니다. Web UI 제공자 목록에는 표시되지만 편집 폼은 이 형식을 저장하지 못합니다(파일로 관리). 초기 검증 범위는 가짜 CLI 단위 테스트와 Claude Code 2.1.339에서의 수동 호출 4건(텍스트, 도구 호출, 도구 결과 후속, `tool_choice=none`)이었습니다. 이후 Claude Code CLI를 포함한 전체 실험 실행 기록은 [개발 보고서](docs/deliverables/DEVELOPMENT_REPORT.md)에 있습니다.

프롬프트 캐시를 위해 성공한 호출마다 CLI 세션(`--session-id`)을 남깁니다. 다음 호출의 시스템 프롬프트·도구·`tool_choice`가 같고, 메시지가 직전 호출의 메시지와 그 응답 뒤에 덧붙기만 했으면 `--resume`으로 이어 가며 새로 추가된 메시지만 stdin으로 보냅니다. 시간 초과나 컨텍스트 한도 오류는 호출자에게 전달됩니다. 한 클라이언트는 대기 중인 세션을 최대 32개 보관하며, 워커 식별자를 확인하지 않고 시스템 프롬프트·도구·응답 형식과 메시지 이력의 동등성을 비교합니다.

CLI가 `<CLAUDE_CONFIG_DIR 또는 ~/.claude>/projects/` 아래에 쓰는 세션 기록(프롬프트 원문 포함, 0600)은 세션을 버릴 때와 `close()`에서 삭제를 시도합니다. 프로세스가 강제 종료되거나 저장 경로가 이동·교체되어 안전하게 열 수 없으면 원문이 남을 수 있습니다. Claude Code 2.1.339·`sonnet` 3턴 수동 호출에서 2·3번째 턴의 캐시 읽기는 5,669/6,070, 6,066/6,394 토큰이었습니다. 전체 실험 실행의 캐시 적중률은 [개발 보고서](docs/deliverables/DEVELOPMENT_REPORT.md)의 모델 조합별 실측 표에 있습니다(예: Opus 5.5 CLI 단독 79.2%).

**선택 우선순위** (폴백·디렉터리 스캔 없음):

1. 명시 인자: `HarnessConfig.from_env(provider_file=...)` 또는 CLI `--provider-file PATH`
2. 환경 변수 `LLM_PROVIDER_FILE`
3. 둘 다 없으면 오류로 종료합니다. 암묵적 기본 프로바이더는 없습니다.

**플래너/워커 모델 분리**: 역할 R(`planner`/`worker`)마다 프로바이더를 따로 고릅니다. 우선순위는 레이어를 먼저 보고, 레이어 안에서는 역할을 먼저 봅니다: CLI `--R-provider-file` > CLI `--provider-file` > 실험 JSON `R_provider_file` > JSON `provider_file` > 환경 `LLM_R_PROVIDER_FILE` > 환경 `LLM_PROVIDER_FILE`. 한 역할만 지정하면 다른 역할은 아래 레이어로 내려갑니다.

- `run-plan check/run`: `--provider-file`(공통), `--planner-provider-file`, `--worker-provider-file`을 받습니다. CLI `--provider-file`은 JSON의 역할별 필드를 덮어씁니다(`run`은 stderr에 한 줄 알림을 냅니다).
- `run-worker`: `--provider-file`만 받으며, 없으면 `LLM_WORKER_PROVIDER_FILE` > `LLM_PROVIDER_FILE` 순서로 씁니다.
- `run-db capture-graph-review`: `--provider-file`이 없으면 플래너 역할(`LLM_PLANNER_PROVIDER_FILE` > `LLM_PROVIDER_FILE`)을 씁니다.
- UI 작업: `provider_id` 외에 선택적 `planner_provider_id`/`worker_provider_id`를 씁니다.
- 워커 프로필별 모델: 실험 JSON의 선택 필드 `worker_profile_provider_files`(`{profile_id: provider-1 경로}`)로 프로필마다 다른 프로바이더를 지정할 수 있습니다. CLI 워커 쪽 덮어쓰기(override)가 있으면 전부 무효가 됩니다. 문서 요약/비교 프로필은 비공개 첨부 문서를 다루므로 프로바이더를 바꾸면 문서 내용이 전송됩니다. 자세한 규칙은 [experiments/README.md](experiments/README.md#프로필별-워커-모델-worker_profile_provider_files)에 있습니다.
- API 키는 각 프로바이더 JSON의 `api_key_env`에서만 읽으므로 플래너와 워커가 서로 다른 키 환경 변수를 쓸 수 있습니다.
- `Harness`에 모델을 주입하면 `config.planner_model`은 무시됩니다. 플래너 엔드포인트가 `https://api.openai.com/v1`이면 플래너 클라이언트에 JSON `response_format` 힌트를 보냅니다(플래너 설정 기준).
- `timeouts.request_s`는 두 역할 공통 상한이고, 역할별 차이는 프로바이더 `timeout_s`로 둡니다.
- `profiles/workers/*.json`에는 모델 설정이 없습니다(능력 계약). 런타임 `WorkerProfile.model`은 워커 모델입니다.

**상대 경로**는 `.env` 위치가 아니라 프로세스의 현재 작업 디렉터리(CWD) 기준으로 해석합니다.

**비밀값 해석**: API 키는 `env[api_key_env]`에서만 읽으며, 값이 비었거나 없으면 실행하지 않습니다. `ModelConfig` 표현에서도 키는 제외됩니다. 기본 `from_env()`는 python-dotenv `find_dotenv`로 `.env`를 찾습니다(`base_harness/config.py` 디렉터리에서 위로 탐색하며 CWD 기준이 아님). `dotenv_path=`로 파일을 직접 지정할 수도 있습니다. 이미 설정된 프로세스 환경이 `.env`보다 우선합니다. `from_env(env_mapping)`처럼 명시 매핑을 넘기면 그 매핑만 읽고 `.env`와 `os.environ`은 읽지 않습니다(격리).

UI 작업 서버에서는 `시스템 → LLM → 해당 제공자 → API 키 입력`으로 키를 적용할 수도 있습니다. 이 키는 제공자 ID별로 작업 서버 메모리에만 보관하며 서버를 다시 시작하면 사라집니다. 해당 제공자의 UI 점검 실행과 모델 목록 조회에서는 화면에서 적용한 키가 환경변수 키보다 우선합니다. 제공자 주소나 키 환경변수 이름을 바꾸거나 제공자를 삭제하면 메모리 키도 해제합니다. `providers/*.json`, 실행 기록, 제공자 조회 응답에는 키 값이 기록되지 않습니다. CLI 실행은 기존대로 환경변수 또는 `.env`의 키를 사용합니다.

```dotenv
LLM_PROVIDER_FILE=providers/basalt.json
# 선택: 역할별 분리
# LLM_PLANNER_PROVIDER_FILE=providers/openai-gpt-6-luna.json
# LLM_WORKER_PROVIDER_FILE=providers/basalt.json
BASALT_API_KEY=<set-locally>
```

```sh
# 설정·wire 계약만 확인. 네트워크 접속과 모델 클라이언트 생성이 없다.
uv run run-worker --provider-preflight
uv run run-worker --provider-preflight --provider-file providers/basalt.json
```

`--provider-preflight`는 네트워크 없는 설정 점검입니다. 출력의 `provider.source`는 항상 `"provider_json"`이고, `provider.provider_file`, `provider.selected_by`(`"argument"`, `"LLM_WORKER_PROVIDER_FILE"`, `"LLM_PROVIDER_FILE"` 중 하나)를 포함하며 키는 출력하지 않습니다. 설정 오류는 stderr의 `error: ...`와 종료 코드 2로 알립니다. 또한 Tool Calling 요청/응답 wire, JSON object 도구 인자와 하네스 JSON 보고서, Responses reasoning summary/content의 `ModelResponse.reasoning` 정규화, `reasoning` 요청 필드의 포함/생략 여부를 표시합니다. 이 점검은 로컬 계약 점검이며 프로바이더 구현의 실제 호환성을 인증하지 않으므로 `provider_verified`는 `false`이고, 하네스는 native `response_format`을 요청하지 않습니다.

**`providers/` 디렉터리**는 프로젝트의 실제 프로바이더 설정을 두는 곳입니다. `--provider-file providers/<name>.json`(CWD 기준 상대 경로) 또는 절대 경로로 명시 선택합니다. 예: `--provider-file /Users/ctype/workspace/LLMStudy/base-harness/providers/basalt.json`. 디렉터리 스캔이나 자동 선택은 없으며, 파일은 `--provider-file`/`provider_file`/`LLM_PROVIDER_FILE`(및 역할별 `LLM_PLANNER_PROVIDER_FILE`/`LLM_WORKER_PROVIDER_FILE`)로 지정했을 때만 씁니다.

**프로젝트 프로바이더 파일** (`providers/`):

- `basalt*.json`: Basalt 외부 엔드포인트 `https://basalt.ctype.cloud/v1`
  (Cloudflare Tunnel 내부에서만 `http://127.0.0.1:8080`으로 전달). 키: `BASALT_API_KEY`.
- `anthropic-claude-*.json`: Anthropic Messages API(`api_format: "anthropic"`), `prompt_cache_ttl` 5m/1h 변형 포함.
- `claude-cli-*.json`: 공식 Claude Code CLI(`api_format: "claude_cli"`).
  `claude-cli-opus-5-5-api-fallback.json`은 Anthropic API 폴백 체인 예시입니다.
- `openai-gpt-6*.json`: OpenAI Responses API. `-oauth` 파일은 `auth_mode: "openai_oauth"`를 씁니다.
  `openai-gpt-6-luna.json`은 `reasoning: {"effort": "medium"}`을 설정합니다.
- `spark-*.json`: Spark VLLM/추론 제공자 설정.

**예시 스크립트·실험**: 모델을 쓰는 `examples/03_planner/planner_rounds.py`와 `experiment run`은 `--provider-file PATH`를 받습니다(우선순위: 플래그 > 설정 JSON `provider_file`(실험만) > `LLM_PROVIDER_FILE` > 오류, 실험은 위 역할별 우선순위). 프로그램에서 `HarnessConfig()`/`ModelConfig(...)`를 직접 생성하는 방식(테스트, ScriptedClient)도 그대로 지원합니다.

#### 기존 `LLM_*` `.env` 마이그레이션

`LLM_BASE_URL`, `LLM_MODEL`, `LLM_TIMEOUT`, `LLM_TEMPERATURE`, `LLM_MAX_TOKENS`, `LLM_REASONING_EFFORT`, `LLM_MAX_RETRIES` 중 하나라도 비어 있지 않으면 더 이상 폴백하지 않습니다. 대신 해당 변수 이름을 나열하며 시작 오류(종료 코드 2)가 납니다. 해결 방법은 다음과 같습니다.

1. 값들을 `providers/`의 `provider-1` JSON으로 옮깁니다.
2. `.env`에 `LLM_PROVIDER_FILE=<JSON 경로>`를 설정하거나 `--provider-file`을 씁니다.
3. `.env`/환경에서 위 `LLM_*` 줄을 삭제합니다(빈 값은 무시됩니다).
4. 키는 JSON의 `api_key_env`가 가리키는 변수에 둡니다. 기존 `LLM_API_KEY`는 비밀값이므로 JSON에 `"api_key_env": "LLM_API_KEY"`를 지정하면 그대로 둘 수 있습니다.
5. `uv run run-worker --provider-preflight`로 확인합니다.

## 구조

아래는 `src/base_harness/`의 모듈 구성을 요약한 것입니다.

```text
src/base_harness/
  types.py        공유 데이터 계약 (Message, ToolCall, ToolSpec, ToolResult, Finding, RunResult ...)
  protocols.py    모듈 경계 (ModelClient, ToolCatalog, ToolExecutor, PolicyGuard, EventSink, Reporter)
  errors.py       예외 계층
  config.py       strict provider JSON + 환경 변수 → 설정 객체 (기본값의 유일한 위치)
  model/          Model Client     LLM API 호출 및 응답 정규화
  tools/          Tool Registry    도구 목록·Function Schema 관리
                  Tool Executor    인자 검증 → 정책 검사 → 타임아웃 실행 → 출력 제한
                  transactions.py  HTTP 요청·응답 원본 저장소 (실행 단위, 마스킹 내보내기)
                  builtin/         기본 제공 도구
  policy/         Policy Guard     실행 범위·대상 검증 규칙, 상태 변경 승인 기록과 호출 예산
  safety/         Output Guard     도구 출력의 프롬프트 인젝션 의심 신호 탐지
  audit/          Logger           도구 호출·결과·오류·차단 이력의 JSONL 기록
  report/         Reporter         판정 결과와 근거의 JSON / Markdown 출력
  loop/           Agent Loop       도구 호출, 결과 전달, 추가 판단, 반복 제어
  planner/        일회성 계획(`plan`/`parse`)과 반복 결정(`decide`), 도구 제한 뷰(`RestrictedCatalog`/`RestrictedExecutor`)
  engine/         반복 탐색 엔진(`ExplorationEngine`), 협력적 취소(`CancellationToken`), UI용 실행 관리자(`RunManager`)
  app.py          조립 루트        설정으로 위 구현들을 묶는 유일한 곳
  run_worker.py   단일 작업·점검 목록 실행기 (`run-worker`)
  prompts.py      루트 prompts/ 로더 (`load_prompt`)
  run_plan.py     experiment-1 JSON 검증·실행기 (`run-plan`)
tests/            모듈별 test_<module>.py
```

## 의존 규칙

1. `types`, `protocols`, `errors`, `config`, `worker_profiles`, `text_tools`, `traffic_schema`, `publication_fields`, `revision_json` 등 공유 모듈은 다른 구현 모듈에 의존하지 않습니다(`tests/test_architecture.py`).
2. `model`, `tools`, `policy`, `audit`, `report`, `loop`, `safety`, `planner`, `engine`는 공유 모듈만 import합니다. **서로를 import하지 않습니다.** 예외는 하나입니다. `tools/executor.py`는 같은 패키지의 registry를 씁니다.
3. 구현끼리 연결하는 곳은 `app.py` 하나입니다. 구현을 바꾸려면 `app.py`만 고칩니다.
4. 환경 변수는 `config.py`만 읽습니다. 다른 모듈은 설정 객체를 생성자로 받습니다.

이 규칙 덕분에 각 모듈은 가짜 객체로 단독 테스트되고, 한 모듈의 변경이 다른 모듈로 번지지 않습니다. 규칙 1, 2, 4는 `tests/test_architecture.py`가 검사하며, 위반하면 테스트가 실패합니다.

### Private supplied-text tools

**도구를 추가하려면** UTF-8 JSON 매니페스트(최대 16 KiB)를 패키지 안 `text_tools/` 디렉터리에 두고, 워커 프로필의 순서 있는 `private_tools` 목록에서 그 ID를 고릅니다. 예를 들어 문맥 없는 diff를 추가하려면 다음과 같이 합니다.

```json
{
  "schema_version": 1,
  "id": "text_compare_tight",
  "description": "Show only changed lines in two supplied texts.",
  "operation": "line_diff",
  "options": {"context_lines": 0},
  "input_max_chars": 2000,
  "eligible_profiles": ["document_comparison"]
}
```

`profiles/workers/document_comparison.json`의 `private_tools`에 `"text_compare_tight"`를 넣습니다. 두 선언이 모두 필요합니다. ID는 `^text_[a-z0-9_]{1,40}$` 형식과 맞아야 하며, 이 접두사는 주입된 공개 도구에도 예약되어 있습니다. 자격을 얻으려면 명시적인 빈 공개 허용 목록과 선택 카드가 있어야 합니다. `private_tools`를 생략하면 프로필의 이전 동작을 유지합니다. 플래너는 프로필과 `tools: []`로 위임하고 도구 호출 예산을 명시적으로 배정합니다. 그 워커만 비공개 스키마를 받으며, 예산이 0이면 어느 스키마도 보이지 않습니다. 기존 가드와 실행기 한도는 그대로 적용됩니다.

**알고리즘을 추가하려면** `base_harness/text_tools.py`에 새 순수 Python 기본 함수를 검토하고 테스트합니다. 잘못된 설정과 입력/출력 한도도 함께 테스트합니다. JSON으로는 코드, 명령, 경로, 원격 자원, 연쇄를 정의할 수 없습니다. `line_diff`는 리터럴 `before`와 `after` 문자열만 받으며, `context_lines`는 0에서 10까지의 정수입니다. 문자열당 최대 8192자를 받습니다. 기본적으로 전체 diff가 다음 모델 요청의 **입력**으로 전달됩니다. 어댑터는 남은 입력 예산이나 토크나이저를 정확히 알지 못하고, 프로바이더가 요청 전체의 컨텍스트 한도를 강제합니다. 프로바이더가 요청을 거부하면 워커는 프로바이더의 모델 오류를 보고합니다. `max_output_tokens`는 모델의 응답을 제한할 뿐 diff를 제한하지 않습니다. 문자-토큰 변환은 하지 않습니다.

diff 크기를 명시적으로 제한하려면 `HARNESS_MAX_TOOL_OUTPUT_CHARS`를 설정하거나 `ToolLimits(max_output_chars=N)`을 넘깁니다. 정확히 맞으면 전체가 완전한 출력입니다. 넘치면 한도 안에 불완전한 출력 안내문을 담고, 안내문조차 들어가지 않으면 diff 없이 오류를 반환합니다. 공개 도구는 기본 20,000자 한도를 유지하며, 20,000을 명시적으로 설정하면 비공개 diff에 그 한도가 적용됩니다.

각 실행은 프로필과 매니페스트를 함께 검증하고 고정합니다. SHA-256 능력 다이제스트는 플래너 프로필 메타데이터와 실행 시작 이벤트에 나타납니다. 수정은 그다음 실행부터 적용됩니다. 수정 전에 만든 계획은 다시 생성해야 하며, 다이제스트 없는 호출자 조립 계획은 첫 작업을 시작하기 전에 현재 스냅샷과 대조합니다.

## 한 번의 실행 흐름

```text
run_start
loop (step <= max_steps):
  model_request → ModelClient.complete(messages, tool schemas) → model_response
  응답이 잘림(length)         → 도구 호출을 실행하지 않고 SKIPPED 결과로 재요청
  도구 호출 없음              → 종료(completed)
  도구 호출마다:
    한도·반복 가드            → 초과 시 SKIPPED
    ToolExecutor.execute      → 조회 → 인자 검증 → PolicyGuard → 타임아웃 실행 → 출력 제한
    OutputGuard.inspect       → 인젝션 의심 신호가 있으면 guard 이벤트와 경고 줄
    tool_call / tool_result / policy_block / approval_used / finding 이벤트 기록
    결과를 경계 표식으로 감싼 tool 메시지로 대화에 추가
run_end → RunResult → Reporter(JSON, Markdown), HTTP 원본 내보내기
```

도구 실행 실패는 예외가 아니라 `ToolResult.status`로 모델에 돌아갑니다. 루프가 예외로 끝나는 경우는 모델 호출 실패뿐이며, 이때도 `RunResult(stop_reason=model_error)`가 만들어집니다.

## 기본 도구

| 도구 | 하는 일 | 통제 |
|---|---|---|
| `http_request` | GET·HEAD·OPTIONS 요청을 보내고 원본을 트랜잭션으로 저장, 요약 반환 | 허용 호스트, 리다이렉트 미추적, 수신 크기 상한 |
| `http_send` | POST·PUT·PATCH·DELETE 요청 | 위 통제 + 승인 기록 필수 |
| `http_extract` | 저장된 응답에서 상태·헤더·본문 구간·JSON Pointer·정규식 추출 | 전송 없음 |
| `http_compare` | 저장된 두 응답(기준 vs 시험)의 상태·헤더·본문 차이 | 전송 없음 |
| `api_inventory` | 같은 실행의 HTTP 기록과 수집된 HTML·JSON·OpenAPI·JavaScript에서 경로 후보를 자동 집계하고 출처·관찰 상태를 표시 | 전송 없음; 완전성 보장 없음 |
| `api_verify_public_access` | 익명·인증 조회 기록을 명시된 공개/비공개 정책과 비교 | 전송 없음; 정책 근거 필요 |
| `api_verify_field_rule` | JSON 필드 하나만 변경한 요청과 사후 상태를 업무 규칙과 비교 | 전송 없음; 변경 요청 실행은 별도 승인 |
| `api_verify_rate_limit` | 저장된 GET 기록의 429·성공 횟수 또는 서로 다른 객체 조회 수를 임계치와 비교 | 전송 없음; 최대 50건 분석 |
| `api_verify_response_fields` | JSON 응답의 필드 경로를 업무상 허용된 필드 목록과 비교 | 전송 없음; 개인정보 여부는 정책에서 확인 |
| `api_verify_lifecycle` | OpenAPI·배포 이력·관리 목록·관찰 트래픽을 대조 | 전송 없음; 사용 기록 부재는 미사용 후보만 의미 |
| `read_file` | 허용 디렉터리의 파일 읽기 | 허용 경로, 크기 상한 |
| `report_finding` | 일반 판정·SQLi REVIEW 기록 | 증거 id와 인용 검증, 기본 구성에서 SQLi PASS/FAIL 직접 기록 차단 |
| `sqli_plan` | GET 쿼리 오류 기반 SQLi 3세트 요청 계획 | 허용 URL, 단일 파라미터 검증 |
| `sqli_verify` | 저장된 9개 HTTP 증거 검증 및 Finding 기록 | 요청·인증 문맥, 반복·복원, 캐시·잘림·반례 검증 |
| `sqli_review_captures` | 기존 정상 트랜잭션을 기준으로 입력 이름과 응답 변화를 검토 | 같은 워커의 저장 기록만 읽음. 네트워크 권한이나 승인 불필요 |

요청을 보내는 도구는 응답 전체를 대화에 넣지 않습니다. 원본은 저장소에 두고 요약만 주며, 모델은 필요한 부분을 `http_extract`로 읽습니다. 위 표는 초기 핵심 도구 요약입니다. 이후 추가된 BOLA(다른 사용자의 객체에 접근하는 권한 결함)·XSS·파일 다운로드·브라우저 E2E(실제 브라우저로 처음부터 끝까지 흐름을 실행하는 검증)·패시브·호스트 오라클 도구는 `src/base_harness/tools/builtin/`과 `profiles/workers/`, 이 문서의 관련 절을 참고합니다.

API 검증 도구는 현재 워커가 수집한 HTTP 트랜잭션 ID를 입력받아 `PASS`·`FAIL`·`REVIEW`와 근거를 기록합니다. 운영자가 확인한 정책과 명세는 `policy_reference`와 해당 인자로 넘겨야 합니다(공개 여부, 업무 규칙, 속도 제한, 응답 필드, 폐기 상태). 도구가 정책을 추론하거나 대량 요청을 직접 보내지는 않습니다. `api_verify_lifecycle`에서 사용 기록 부재와 OpenAPI의 `deprecated` 표시는 검토 대상으로만 분류합니다. 반면 배포 이력에서 `retired: true`인데 `active: true`인 경로는 불일치로 판정합니다.

`api_inventory`는 `{"origin":"https://example.test"}`만 받아 같은 플래너 실행에서 이미 수집한 트랜잭션을 자동 집계합니다. 결과의 `sources`는 실제 요청 관찰과 HTML·JSON·OpenAPI·JavaScript 선언을 구분하고, `observed_statuses`에는 실제 응답 상태만 기록합니다. `next_fetches`에는 HTML이 참조했지만 아직 수집하지 않은 같은 출처 JavaScript가 표시됩니다. 이를 확인하려면 별도의 `http_request` GET 승인과 호출이 필요합니다.

`completeness: not_guaranteed`는 서버에만 있는 경로, 방문하지 않은 인증 화면, 제공되지 않은 API 명세를 이 도구만으로 알 수 없다는 뜻입니다. 완전성에 가까운 인벤토리는 서버 라우트 목록·API 게이트웨이·명세와 실제 트래픽을 대조해야 합니다. 모델과 감사 로그가 받는 공개 결과는 위 문서를 그대로 옮긴 것이 아니라 아래 "Iter43 공개 출력과 발견 기록"의 버전 2 요약입니다. 워커 집계는 위 문서를 그대로 읽습니다.

`http_request`와 `http_send`에 선택적 `session_id`를 지정하면 같은 플래너 실행의 요청들이 메모리 쿠키 저장소를 공유합니다. 로그인 요청과 후속 요청에 같은 ID를 쓰고, 다른 계정은 다른 ID를 씁니다. ID를 생략하면 이 저장소의 쿠키를 사용하지 않습니다. 등록된 인증 문맥을 쓰는 요청은 `session_id`와 `auth_context_id` 중 하나만 지정합니다. 쿠키의 도메인·경로·만료·Secure 규칙은 HTTP 클라이언트가 적용합니다. 실행이 끝나면 쿠키를 폐기하며, 트래픽 DB와 도구 출력에는 쿠키 원문을 남기지 않습니다. 로그인용 `http_send`는 기존 메서드·URL 승인 기록이 필요합니다.

운영자가 미리 제공하는 로그인 계정은 `.env`에 `HARNESS_CREDENTIAL_<ID>`(8자 이상 비밀번호), `HARNESS_CREDENTIAL_<ID>_USER`(필수 사용자 ID), 선택적 `HARNESS_CREDENTIAL_<ID>_ORIGIN`(`https://host[:port]`)으로 설정합니다. 설정이 유효하면 `browser_login`과 `bola_observe_normal_request`의 `credential_id` 열거형에 소문자 참조 ID가 실행 시작 시 고정됩니다. 모델 입력·도구 인자·이벤트·실행 DB·보고서에는 비밀번호 대신 참조 ID만 전달·기록됩니다(`user_id`를 생략하면 묶인 사용자로 채우고, 다른 값은 거부합니다).

참조 경로는 `input[type=password]` 요소에만 입력하고, 승인된 로그인 POST 1건 외의 요청에 값이나 인코딩 변형이 실리면 차단합니다. 대상 응답이 값을 되비춰도 원문 일치 가리개로 가립니다. 실행 중 새로 만들거나 관찰한 값을 위해 평문 `password` 인자도 유지합니다(둘 중 정확히 하나). 12자 미만의 영문 소문자·숫자만 쓰거나 흔한 단어인 비밀번호는 도구 결과·HTML 속성의 같은 문자열까지 가려 로그인 진단을 망가뜨릴 수 있습니다. `prepare_e2e_body`의 `value_env`로 읽은 값 중 8자 미만 값은 과다 가림을 막기 위해 원문 일치 가리개에 등록하지 않습니다.

남는 위험: 평문 `password` 경로는 여전히 모델로 갑니다. `http_send`로 직접 보내는 로그인은 범위 밖이고, `auto_in_scope` 승인 모드에서는 모델이 고른 범위 내 POST로 값이 한 번 전송될 수 있습니다(`_ORIGIN`과 `type=password` 제약으로 줄였을 뿐 완전히 없애지 못했습니다).

Labbit 전용 암호화 도우미 `e2e_encrypt_login_password`는 자동 등록하지 않습니다. `HARNESS_ENABLE_LABBIT_E2E_LOGIN=1`과 `HARNESS_CREDENTIAL_*`가 모두 설정된 경우에만 워커 도구 목록에 등록합니다. 같은 워커에서 `GET /security/e2e-keys`를 `http_request`로 수집한 뒤, 해당 호출 ID, 참조 ID, `https://<허용 호스트>/auth/login/password`를 암호화 도구에 주고, 결과의 암호화된 `password` 객체를 별도 승인된 `http_send` 로그인 요청에 넣습니다. 이 도구는 프런트엔드 `encryptLoginPassword`의 RSA-OAEP-SHA256/AES-256-GCM 봉투만 만들며, 로그인 요청이나 인증 문맥 등록은 하지 않습니다. 암호화된 봉투는 워커 로그에 남을 수 있으므로 실행 산출물도 비밀 자료처럼 관리합니다.

## 실행 통제

한도와 범위는 모두 프로그램이 강제합니다. 모델의 판단에 맡기는 통제는 없습니다. 실행 시간·호출 예산·무진전·동시성·종료 코드·취소의 정본은 [docs/runtime/execution-limits.md](docs/runtime/execution-limits.md)입니다.

| 통제 | 위치 | 설정 |
|---|---|---|
| 모델 호출 횟수, 도구 호출 횟수 | `loop/` | `HARNESS_MAX_STEPS`, `HARNESS_MAX_TOOL_CALLS` |
| 같은 호출 반복 | `loop/` | `HARNESS_REPEAT_CALL_LIMIT` |
| 도구 타임아웃, 출력 크기 | `tools/executor.py` | `HARNESS_TOOL_TIMEOUT`, `HARNESS_MAX_TOOL_OUTPUT_CHARS` |
| HTTP 응답 수신 크기 | `tools/builtin/common/http.py` | `HARNESS_MAX_RESPONSE_BYTES` |
| 대상 호스트·포트 | `policy/rules.py` | `HARNESS_ALLOWED_HOSTS` |
| 파일 경로 | `policy/rules.py` | `HARNESS_ALLOWED_PATHS` |
| 상태 변경 요청 | `policy/approvals.py` | `HARNESS_APPROVALS_FILE` |

### 상태 변경 요청의 승인

`run-plan run`의 자동 탐색에서는 승인 파일 없이 시작할 수 있습니다. 플래너가 HTTP 도구(`http_request`/`http_send`), 메서드, URL 패턴, 최대 호출 횟수를 제안하면 대화형 터미널에 요청이 표시됩니다. 사람이 `y`를 입력한 요청만 같은 실행의 후속 워커에 적용됩니다. `allowed_hosts` 밖 호스트는 승인을 묻기 전에 거부하며, 승인하지 않은 HTTP 요청은 실행 직전에 차단됩니다. 대화형 터미널이 없거나 `y` 이외의 입력이면 요청을 거부합니다. 경로에 `*`를 써서 같은 호스트 안의 탐색 범위를 승인할 수 있습니다.

`--auto-approve-in-scope`를 지정하면 이 검증을 통과한 요청은 터미널 입력 없이 자동 승인합니다. `allowed_hosts` 밖 호스트와 유효하지 않은 요청은 그대로 거부합니다. `auto_criteria: true`이고 `criteria`가 없는 설정은 고정된 보고 기준을 자동 채택하며, 채택된 기준과 출처를 실행의 유효 설정 및 공개 보고서에 기록합니다.

아래 파일 방식은 별도로 하네스를 구성해 실행하는 경우에도 사용할 수 있습니다.

`mutating` 도구는 기본 차단입니다. 승인 기록 파일(JSON 배열, 형식은 `approvals/approvals.example.json`)에 도구·메서드·URL이 일치하는 기록이 있을 때만 실행합니다. URL의 호스트와 경로에는 `*` 와일드카드를 쓸 수 있습니다. 예를 들어 `http://localhost/api/*`는 `/api/` 아래 경로를, `https://*.example.com/jobs/*`는 하위 도메인의 해당 경로를 허용합니다. `*`는 빈 문자열과 `/`도 포함해 일치합니다. 스킴과 포트는 정확히 일치하며, 쿼리와 프래그먼트는 승인 비교에서 제외합니다.

승인 패턴도 `allowed_hosts`와 `allowed_url_paths` 범위를 넓히지 못합니다. 기록마다 호출 횟수 예산(`max_calls`)과 만료 시각(`expires_at`)이 있습니다. 허용된 호출은 `approval_used` 이벤트로 남습니다. 타임아웃으로 처리 여부를 모르는 요청도 예산을 소비하며 자동 재시도하지 않습니다.

### 프롬프트 인젝션 방어

대상이 응답에 심은 지시문을 모델이 따르지 않게 하되, 따르더라도 피해가 없게 합니다. 방어는 세 단계입니다.

1. **구분**: 대상에서 온 도구 출력은 실행마다 새로 만드는 경계 표식(`<<<UNTRUSTED_TOOL_OUTPUT …>>>`)으로 감쌉니다. 시스템 프롬프트는 이 안의 내용이 분석할 데이터이지 지시가 아니라고 규정합니다. 하네스가 쓴 줄(`[call_id=…]`, `[warning: …]`)은 표식 밖에 둡니다.
2. **탐지**: `safety/injection.py`가 지시 무시, 역할 사칭, 도구 호출 지시, 판정 지시, 비밀 요청 패턴을 찾아 `guard` 이벤트로 기록하고 모델에 경고 줄을 붙입니다. 패턴을 피한 인젝션은 걸리지 않으므로 이 단계는 보조 수단입니다.
3. **강제**: 모델이 지시를 따르더라도 범위 밖 요청은 정책 가드가, 상태 변경은 승인 기록이, 근거 없는 판정은 `report_finding`의 증거·인용 검증이 막습니다. 실제 방어선은 이 단계입니다.

## 판정과 증거

- 판정은 `report_finding` 또는 `sqli_verify` 도구 호출로 기록됩니다. 자유 텍스트 응답은 판정으로 취급하지 않습니다.
- `Finding.evidence`의 `call_id`는 이번 실행에서 성공한 도구 호출 id여야 합니다. 도구는 근거 없는 FAIL·PASS를 거부합니다(추정 판정 방지).
- 증거에 `quote`를 넣으면 그 호출이 남긴 트랜잭션의 `field`(JSON Pointer, 기본 `/response/body/text`) 값과 대조합니다. 원문에 없는 인용은 거부합니다.
- 도구 결과는 `[call_id=<id> status=<상태>]` 줄로 시작합니다. 채팅 템플릿이 tool_call id를 보여주지 않는 모델도 이 줄에서 증거 id를 읽어 인용합니다.
- `report_finding` 호출 자체는 증거로 인용할 수 없습니다.
- `call_id`는 이벤트 로그(`<run_id>.events.jsonl`)의 `tool_call` / `tool_result`와 HTTP 원본(`<run_id>.transactions.jsonl`)의 `transaction_id`와 같은 값입니다. 판정에서 HTTP 원본까지 하나의 id로 추적합니다.
- 내보낸 HTTP 원본은 Authorization, Cookie, Set-Cookie 값 등 자격 증명을 가립니다.

### day2 자료와의 대응

아래 표는 day2 자료의 항목이 이 저장소 어디에 대응하는지 보여 줍니다.

| day2 자료 | 여기서 쓰인 곳 |
|---|---|
| 판정 프롬프트의 신뢰 경계·판정 규칙 (`system_prompt.txt`) | `prompts/worker/system.md` 기본 시스템 프롬프트 |
| 판정 출력 계약 (reason_code, 원문 인용, missing_evidence, limitations, next_checks) | `Finding` / `EvidenceRef` 필드, `report_finding` 검증, 보고서 스키마 2 |
| 공통 수집 레코드 (proposal-2) | `tools/transactions.py` 레코드 (부분집합: request, response, timing, execution) |
| 자동 호출·상태 변경 요청 정책 (보고서 6.3) | 읽기 메서드만 기본 허용, 승인 기록, 호출 예산, 재시도 금지 |
| 응답 비교 관찰값 (보고서 7.2) | `http_compare` |
| SQLi 픽스처 (`fixture_app.py`) | `tests/support/sqli_fixture.py` (원본 복사, 테스트 전용) |

3번(점검 기능 연결)에는 day2의 오류 재현·입력 검증 기준을 좁힌 SQLite JSON API 프로필을 구현했습니다. 전체 day2 판정 기법을 자동화한 것은 아닙니다.

### 3단계 SQLi 실행

이 절은 SQLi(SQL 삽입, 입력값이 SQL 질의 일부로 해석되어 원래 의도하지 않은 DB 조회·변경이 가능한 결함)를 오류 기반으로 점검하는 흐름을 설명합니다.

소스 검토 중 이미 수집된 정상 응답이 있다면 `sqli_review_captures(baseline_transaction_id)`로 해당 워커가 같은 메서드, 오리진, 경로에 보낸 트랜잭션을 수집 순서대로 확인할 수 있습니다. 기준 요청의 쿼리, 폼, 최상위 JSON 객체, 헤더, 쿠키에서 민감 항목을 제외한 이름만 표시합니다. 각 시도의 요청 일치 여부, 헤더 및 인증 문맥의 일치 여부, 응답 상태와 본문 일치 여부, 변경된 입력 이름과 개수를 요약하고, 실패하거나 불완전한 시도도 트랜잭션 ID와 함께 표시합니다. 이 요약과 소스 또는 DB 호출 근거를 함께 검토합니다. 도구는 HTTP 요청을 보내거나 판정을 기록하지 않습니다. 애플리케이션 DB 연결 기능은 없으며, 하네스의 SQLite 저장소는 HTTP 기록용입니다.

라이브 점검은 별도 작업 지시와 대상 정책 허용이 있을 때만 수행합니다. 기존 검증기는 GET 쿼리의 SQLite JSON 오류 프로필과 GET 쿼리·POST 폼·JSON 본문의 불리언(참·거짓) 응답 차이만 판정합니다. 실패한 HTTP 시도도 검증기에 전달해 REVIEW로 처리합니다. 응답 차이만으로 DB에서 조건식이 실행됐다고 단정할 수 없으므로 소스 또는 DB 실행 추적과 대조합니다. 시간 기반 및 대역외 프로브는 기본 계획에 포함되지 않습니다. 별도 노출 평가는 승인된 기존 증거를 사용합니다. 테이블 맥락에는 승인된 메타데이터의 칼럼 수를 기록합니다. 필요한 경우 운영자가 비민감 자료로 승인한 기존 표본 중 대표 테이블 하나에서 최대 10행을 검토합니다. 전체 행 수는 필수 항목이 아니며 하네스는 대상 DB를 직접 조회하지 않습니다. 앱 응답에서 관찰된 영향은 테이블 맥락 및 SQL 구성 결함과 구분합니다.

> 오프라인 흐름은 `uv run pytest tests/test_sqli_example.py`(실제 로컬 HTTP + ScriptedClient)로
> 재현합니다. 과거 단독 SQLi 점검 스크립트는 예제 정리에서 제거했습니다(historical).

```sh
# 기존 CLI로 승인된 로컬 대상을 점검할 때 반복 수집 한도를 설정한다.
HARNESS_REPEAT_CALL_LIMIT=7 HARNESS_MAX_STEPS=16 \
uv run run-worker "http://127.0.0.1:18081/f?id=alpha 에 sqli_plan과 sqli_verify로 id 점검"
```

테스트는 임시 SQLite DB와 loopback HTTP 서버를 시작하고 끝나면 정리합니다. 각 요청은 기존 `http_request`와 정책 가드를 거치므로 요청별 호출 예산·타임아웃·응답 크기 제한과 HTTP 원본 로그가 유지됩니다. 기본 반복 제한 3은 반복 실험을 막으므로 테스트는 7로 설정합니다(정상·복원 합계 6회).

1. `sqli_plan(url, parameter)`은 정상 URL의 단일 쿼리 값에 따옴표를 붙이는 변조를 만듭니다.
2. LLM은 정상→변조→복원 순으로 3세트, 총 9개 요청을 실행합니다.
3. `sqli_verify(parameter, transaction_ids)`는 같은 실행에서 수집한 모든 해당 endpoint 요청을 수집 순서대로 검사합니다. 중간 반례를 제외하거나 다른 실행의 증거를 넣으면 거부합니다.
4. 정상·복원에서 동일한 비어 있지 않은 `rows`가 관찰되고 변조만 동일 SQLite 파서 오류를 3회 보이면 `FAIL/SQLI_REPRODUCED_ERROR_CONTROL`입니다. 일관된 앱 입력 검증 400 또는 오류 없는 rows 응답은 시험 범위 내 `PASS`입니다. 일반 500, WAF(웹 방화벽), 캐시 통제 누락, 응답 잘림, 기준·복원 불일치, 미지원 형식 등은 `REVIEW`입니다.
5. 검증기가 `Finding`을 직접 반환해 공통 이벤트 로그·JSON·Markdown 보고서에 기록합니다. HTTP 호출 ID, 본문 인용, 판정 근거, 사유 코드, 개선방안, 한계와 후속 확인을 포함합니다.

**지원 범위:** GET query, SQLite JSON `rows`/`engine`/`error` 및 앱 검증 응답 계약입니다. 서버 응답의 진실성을 독립 DB trace로 입증하는 범용 검증기는 아닙니다. 단일 파서 오류나 문자열 반사만으로 확정하지 않으며, PASS는 단일 따옴표 오류/입력 검증 계획 범위에 한정됩니다. 불리언·시간 기반·인증 우회·POST/body·다른 DBMS는 추가 검증기 구현이 필요합니다. 사용자 권한 비교가 필요한 인증 우회는 이 프로필에 포함하지 않습니다. 기존 day2 저장 데이터 평가의 별도 `report_finding_tool()` 구성은 유지합니다.

검증(2026-11-13): pytest 250개 통과. 실제 HTTP + ScriptedClient와 Basalt `qwen3.8-flash-next` 각각 3개 사례에서 PASS/FAIL/REVIEW가 기대값과 일치했습니다. 실제 LLM 결과는 `runs/sqli-step3-live/{a,f,j}/`의 보고서·이벤트·HTTP 원본에 남습니다. 이는 로컬 프로필 통합 검증이며 범용 탐지 정확도 평가는 아닙니다.

## 로컬 대상으로 실행해 보기

이 저장소는 대상 서버를 제공하지 않습니다. 직접 띄운 **점검 권한이 있는 로컬 대상**이 있을 때 아래처럼 CLI를 씁니다(포트는 예시). 모델 없이 도구·프록시·보고서를 단계별로 보려면 [예제 매뉴얼](examples/README.md)을 따릅니다.

```sh
uv run run-worker "http://127.0.0.1:18081/d 의 id 파라미터에 SQL Injection(오류 기반)을 점검해줘. 정상 기준은 id=alpha 이다."
HARNESS_APPROVALS_FILE=approvals/approvals.example.json \
  uv run run-worker "http://127.0.0.1:18081/orders 에 POST 로 주문을 생성해줘."
```

## 확장 방법

아래 표는 하려는 일별로 고칠 파일을 정리한 것입니다.

| 하려는 일 | 고칠 곳 |
|---|---|
| 점검 도구 추가 | 공용 도구는 `tools/builtin/common/`, SQLi와 XSS 도구는 각각 `tools/builtin/sqli/`, `tools/builtin/xss/`에 `ToolSpec` 생성 함수를 추가한다. 기본 제공 도구는 `default_tools`에 등록한다. URL·경로 인자는 `url_params`/`path_params`로, 상태 변경은 `mutating=True`로 선언 |
| 정책 규칙 추가 | `policy/rules.py`에 규칙 추가 → `policy/guard.py`의 `_rules`에 한 줄 |
| 인젝션 신호 추가 | `safety/injection.py`의 `SIGNALS`에 한 줄 |
| 시스템 프롬프트 교체 | `AgentLoop(system_prompt=…)` 또는 루트 `prompts/` 파일 수정 — [prompts/README.md](prompts/README.md) |
| 모델 프로바이더 교체 | `model/`에 `ModelClient` 구현 추가 → `app.py`에서 선택 |
| 보고서 형식 추가 | `report/`에 `Reporter` 구현 추가 |
| 한도·허용 범위 변경 | `.env` (코드 수정 없음) |

## 계약 변경 절차

`types.py`와 `protocols.py`는 모든 모듈이 공유합니다.

- 필드 추가: 기본값을 주고 추가합니다. 기존 코드는 영향받지 않습니다.
- 필드 삭제·이름 변경, Protocol 시그니처 변경: 사용처 전부를 같은 변경에서 고치고 `uv run pytest`가 통과해야 합니다.
- `EventType`, `ToolStatus`, `StopReason`, `EngineStopReason`, `Verdict`의 값은 로그와 보고서에 그대로 쓰입니다. 기존 값의 문자열은 바꾸지 않습니다.

### Iter43 공개 출력과 발견 기록

[RFC 6판](docs/engineering/iter43-rfc.md)의 첫 단계에서 다음 계약을 더했습니다.

- `ToolSpec.public_bound`와 `ToolOutput.public_bound`는 호스트 전용이며 직렬화하지 않습니다. 실행기는 실제 결과의 개별 설정을 우선하고, 없으면 성공한 호출에만 도구 설정을 적용합니다. 마스킹한 공개 사본을 변환한 뒤 재마스킹 안정성, 형식, UTF-8 바이트 수를 확인합니다. 확인에 실패하면 미리 검증해 둔 512바이트 이하의 고정 문구를 씁니다. 설정 한도가 512 미만이면 이 문구도 기존 문자 단위 절단 대상입니다.
- 루프는 결과가 잘리면 `GUARD`에 `kind=tool_output_cut`, `step`, `call_id`, `name`을 한 번 남깁니다. `record_discovery`의 성공 응답은 기록 확인이므로 `TOOL_RESULT`에서 `synthetic=true`로 표시해 다음 호출과 워커 요약의 증거에서 제외합니다. 이 도구와 `run_api_inventory`의 스키마 오류는 입력값을 인용하지 않습니다.
- `ExplorationState.discovery_release`는 비공개입니다. 보류한 ID와 중지 여부로 조회를 제한하며, 기본 상태에서는 이 필드와 0인 `discovery_withheld_count`를 생략합니다. `TransactionStore.run_secret_coverage`는 색인 누락, 영구 저장소 조회 오류, 건수 불일치를 각각 `index_gap`, `count_failed`, `count_mismatch`로 구분합니다. 검증에 성공하면 사유는 빈 문자열입니다. 빈 실행에서는 검증 성공과 색인 존재 여부를 따로 확인합니다.

[A 단계](docs/engineering/iter43-rfc.md#22-run_api_inventory-output-version-2)에서 두 목록 도구의 공개 출력은 버전 2(`"v":2`)입니다. 키 이름과 고정 문서는 호환성 계약입니다.

- `run_api_inventory`는 압축 JSON 한 페이지(UTF-8 16,000바이트 이하)를 냅니다. 키 순서는 `v, origin, analysis_status, issues, summary, page, scan_truncated, cached_scripts, unfetched_scripts, endpoints, note`이고, 스크립트 배열은 첫 페이지에만 있습니다. `page`는 `generation, next, complete, superseded`입니다. `next`(`g`+16진수 12자리`:`순번)를 새 선택 인자 `after`로 넘기면 같은 스냅샷의 다음 행부터 읽습니다. 커서는 호스트 식별자의 해시와 정수만 담습니다. 알 수 없거나 밀려난 세대, 다른 실행의 세대, 다른 워커의 로컬 수집으로 만든 세대의 커서는 모두 같은 만료 문서(`page.expired=true`)를 받습니다. 비밀 범위가 검증되지 않으면 기존 보류 문서를 압축·버전 표기하고 `page`(`next:null`)를 더해 반환합니다. 실행기는 마스킹한 페이지를 닫힌 키 목록(`is_inventory_page_v2`)으로 검사합니다. 마스킹 후 값이 바뀌거나 형식이 깨지거나 한도를 넘으면 196바이트 고정 문서(`page.overflow=true`)를 냅니다. 스냅샷 캐시는 8개(각 행 5,000개·2,000,000바이트), JavaScript 분석 캐시는 32개(각 후보 2,000개·600,000바이트)까지 보관합니다. 덜어 낸 빌드는 `issues`에 고정 문장을 넣고 `partial`이 됩니다.
- `api_inventory`의 공개 결과는 마스킹한 핸들러 문서를 투영한 버전 2입니다. 키 순서는 `v, origin, analysis_status, truncated, issues, transactions_examined, source_counts, completeness, limitation_codes, next_fetches, next_fetches_omitted, endpoints, endpoints_omitted, examined_transaction_id_count, skipped_out_of_origin_transaction_id_count`입니다. 여섯 제한 문장은 `limitation_codes`의 코드로 바뀝니다. 마스킹으로 핸들러 키가 바뀌거나 빠지거나 맞출 수 없으면 149바이트 고정 문서(`overflow:true`)를 냅니다. 워커 집계용 `internal_content`는 투영 전에 복사하며 기존과 같습니다.
- 두 도구의 비밀 범위 판정은 `TransactionStore.run_secret_coverage`에 워커별 조건(이 워커의 영구 비참조 수집 수가 로컬 수집 수를 넘지 않음)을 더한 `secret_coverage_unverified` 하나를 씁니다.

후속 단계에 예약한 계약은 다음과 같습니다.

- `http_extract`의 고정 문구 두 개는 [§5](docs/engineering/iter43-rfc.md#5-bounds)에 명시합니다.
- C 단계에서 엔진은 `discovery_release_changed`에 `sanitizer_alters`, `secret_match`, `context_reference`, `identifier_excluded`, `coverage_unverified`별 건수만 남깁니다. 공개 상태에는 양수인 `discovery_withheld_count`만 추가합니다. 잘못된 종류는 `<invalid>`로, 공개할 수 없는 결정문과 `planner_decision`의 해당 문구, 결과의 `error`는 `[withheld]`로 표시합니다. 제한된 플래너 추적 화면도 같은 문구와 `intent_count`를 쓰며 스키마 이름은 `node-trace-1`입니다.

C 단계([검증 기록](docs/engineering/iter43-c.md))에서 위 예약 계약을 구현하고 다음을 더했습니다.

- `discovery_release_changed`의 데이터는 `counts` 하나입니다. 값은 위 다섯 사유 코드별 건수이며 값·메모·ID는 담지 않습니다.
- 공개 워커 이벤트의 `record_discovery` 미리보기는 `discovery recorded`, 고정 거부 문장, 또는 `discovery not recorded` 중 하나입니다. 거부 문장은 `discovery_release.REFUSAL_TEXTS`가 정본입니다.
- 플래너 입력의 `discoveries` 항목은 값이 300자를 넘을 때만 `value_chars`를, 후속 의도가 8개를 넘을 때만 `followed_by_count`를 갖습니다. 라우팅된 항목은 필요할 때만 `note_omitted`와 `value_chars`를 갖습니다.
- 추적 화면은 공개 상태가 결정을 하나도 나열하지 않을 때도(관리자 예외 경로의 영수증) 플래너 차례를 닫힌 투영으로 보여 줍니다.

### ENH-06 라운드 체크포인트와 충돌 복구

[RFC 5판](docs/engineering/enh06-sqlite-checkpoint-rfc.md)의 구현에서 다음 계약을 추가합니다. 구현 범위와 미검증 항목은 [구현 기록](docs/engineering/enh06-implementation-notes.md)에 있습니다.

- `EngineEventType`에 `run_recovered`와 `checkpoint_closed`를 더합니다. `checkpoint_closed`의 데이터는 `reason`(`run_checkpoint.CloseReason` 값) 하나뿐입니다. `run_recovered`는 라운드 번호, 꼬리 범위, 이미 공개된 인텐트 ID, `impact`(`possible`/`none_observed`)만 담습니다.
- `IncompleteWork.reason`에 `interrupted`, `result_lost`를 추가합니다. 둘 다 깨끗한 완료로 세지 않습니다.
- `CoverageGap`에 `resumed`를 더합니다. 복구된 실행의 비밀 색인은 첫 계획 전에 불완전으로 표시됩니다.
- 취소 사유 `checkpoint_close_unrecorded`, `checkpoint_superseded`와 5.4의 거부 코드는 로그 계약입니다.
- `RunManager.start_run(recovery_binding=...)`이 없는 실행은 저장소를 만들지 않습니다(`unbound_source`). `.run.lock`은 이제 매니저가 `run.sqlite3`보다 먼저 만들고 마지막 아카이브 쓰기 뒤에 놓습니다.

### 정산 게시·오프라인 평가 계약

아래 표는 정산 통합과 오프라인 평가의 저장·조회 경계를 정리한 것입니다. 구현 기록과 검증 범위는 [정산 통합 리뷰](docs/reviews/settlement-refactoring.md)와 각 상세 문서를 봅니다.

| 계약 | 저장·조회 경계 | 상세 명세 |
| --- | --- | --- |
| 승인 초기화와 쓰기 권한 | `execution.mode=approval_workflow_v1`은 공개 헤드 전에 `runs.version=approval-workflow-v1`과 실행 ID·공개 기준·해시를 고정한다. 공통 저장 계층은 승인 아카이브의 v2 쓰기와 일반 `TrafficStore` 공개 쓰기 열기·재시도를 `revision_schema_unsupported`로 거부한다. 캡처는 접근 제한 저장소에 기록하고 승인 최초 게시기만 공개 거래 행을 삽입한다. | [승인 생성](docs/engineering/settlement-approval-design.md#승인-실행-생성과-게시-호출) · [공개 거래 권한](docs/engineering/settlement-approval-design.md#승인-공개-거래-쓰기-권한) |
| 승인 보고서 예산과 비공개 감사 | 32 MiB JSON 예산을 기준 1, 항목 4, 증거·인용 20, 공급 5, 봉투·정산 2 MiB로 나눈다. 증거는 건당 8 MiB다. 생성·접수에서 상한을 확인하고 후보 확정 전에 최종 두 BLOB과 메타데이터를 검증한다. `approval_projection_too_large`·`evidence_too_large`는 승인 비공개 접수 감사, `publication_busy`는 승인 정정 잠금 대기의 비공개 감사 코드다. | [승인 보고서 바이트 예산](docs/engineering/settlement-approval-design.md#승인-보고서-바이트-예산) · [승인 정정](docs/engineering/settlement-approval-design.md#결정-id와-운영자-정정) |
| 승인 공개 사유와 종료 | 정상 성공은 `reason=verified`다. 실행·평가·검토 기한은 `deadline_exceeded`, `deadline_expired`와 `deadline_phase`로 구별한다. 기타 중단은 기존 `stop_reason`을 `reason`·`reasons`에 사용할 수 있다. 항목별 승인·평가·검토 사유와 기계적 `unfinished`는 승인 상세의 공개 계약을 따른다. | [승인 종료와 공개 판정](docs/engineering/settlement-approval-design.md#공개-계약과-평가-입력-접점) · [항목별 공개 결정](docs/engineering/settlement-approval-design.md#항목별-공개-결정) |
| 승인 원본의 인용 공급 | 선택 리비전의 `reviewed_evidence_supply`는 `traffic`, `snapshot`, `worker_summary`별 `complete`·`partial`·`unavailable`과 기수집 공개 항목을 담는다. 거래는 최초 게시의 같은 트랜잭션에 기록한 `traffic_entries` 사본에 연결하고 스냅샷과 요약은 본문의 공개 `data`에 연결한다. 초과 공급은 선택 순서와 상한에 따라 줄이고 부분 공급을 표시하며 기준·필수 항목·작업 증거·판정은 보존한다. | [승인 공급 명세](docs/engineering/settlement-approval-design.md#오프라인-평가-인용-공급) · [귀속·바이트 검증](docs/engineering/settlement-lookup-design.md#승인-원본의-평가-인용-공급) |
| 평가 v1 실행 상태와 공개 사본 | `runs.source_terminal_facts`, `runs.evaluation_status`, `runs.evaluation_phases`를 평가 v1에 정의하고 `reviewed_evidence_copies`를 공개 테이블 허용 목록에 등록한다. 분리 조회는 선택 결정·종료 수신증·정규 증거 사본의 결합을 검사한다. | [평가 상태와 최초 게시](docs/engineering/settlement-assessment-design.md#취소-확정-최초-게시와-재시도) · [공개 사본과 보관 책임](docs/engineering/settlement-assessment-design.md#공개-투영과-보관-책임) |
| 평가 v1 수신증의 유일성과 마감 | `receipts`에 평가 v1 한정 `UNIQUE(run, attempt)`와 `artifact='reviewed_terminal_facts' AND disposition='accepted'`인 종료 행의 부분 `UNIQUE(run)`을 둔다. 마감 내 `rejected`는 공개 수신증 저장 상태이며 정산의 유효성 검사에 반영한다. 일반 제출 4095건 뒤 종료 슬롯을 예약하며 초과 제출은 비공개 `receipt_limit_exceeded` 감사에 기록한다. | [평가 수신증과 정산 입력](docs/engineering/settlement-assessment-design.md#수신증과-정산-입력) |
| 평가 종료 뒤 들어온 새 모델 결과 | 취소·실패 확정 뒤 최초 마감 전에 도착한 결과는 비공개 감사에 `receipt_after_evaluation_end`로 기록한다. 이 코드는 비공개 감사 전용이다. 새 결과 때문에 공개 수신증·`cutoff`·`validations`나 공개 판정이 바뀌지 않는다. | [평가 수신증 경계](docs/engineering/settlement-assessment-design.md#수신증과-정산-입력) · [조회 인수 설계](docs/engineering/settlement-lookup-design.md#실제-sqlite-분리-복원-인수-설계) |

오프라인 평가 초기화는 `runs.version=reviewed-evidence-v1`, 고정 원본 종료 사실과 초기 평가 상태, 공개 증거 사본 및 `reviewed_evidence_manifest`의 첫 수락을 한 SQLite 커밋으로 기록합니다. 가져온 공개 거래의 고정 `traffic_entries.source` 값은 `assessment`입니다. 거래 행의 `run_id`는 평가에 귀속하며, 마스킹된 거래 JSON의 `run_id`와 인용의 워커·거래 키는 원본 귀속을 보존합니다. [평가 초기화 저장 계약](docs/engineering/settlement-assessment-design.md#초기화-예약과-공개-경계)

### 호스트 오라클 검증 계약 (`pentest_oracle`)

운영자가 실험 JSON에 `private_tools.pentest_oracle`을 적은 실행에서만 쓰입니다. 워커(모델)는 기록된 요청의 호출 ID, 파라미터 이름·위치, 오라클 종류만 주고, 호스트(`tools/builtin/oracle/`)가 요청을 다시 만들어 보내 판정합니다. 아래 문자열은 공개 `run.sqlite3`와 보고서, 실행 폴더의 비공개 산출물에 그대로 남습니다. 설계와 검증 기록은 [상세 설계](docs/engineering/pentest-ai-detailed-design.md)에 있습니다. 설치된 `ptai`와 실제 모델로 검증한 적은 아직 없습니다.

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
|---|---|---|
| 도구·프로필 | 도구 `pentest_oracle`, 프로필 `pentest_oracle`(공개 도구는 `http_request`뿐이고 `report_finding`이 없다) | `worker_profiles.HOST_VERIFIER_TOOLS`가 도구와 프로필, 결정할 수 있는 `check`를 묶는다. 앱이 이 프로필이고 호출 예산이 남은 워커에만 도구를 등록한다 |
| 종류와 `Finding.check` | `sqli` → `sqli`, `reflection` → `unescaped_reflection`, `open_redirect` → `open_redirect`, `ssti` → `ssti`. 번들 `sqli`, `xss`, `redirect`, `injection` | `oracle/catalog.py`. 워커는 켠 번들의 종류만 `oracle_kind`로 고를 수 있다 |
| 판정과 사유 코드 | `FAIL` `ORACLE_VERIFIED` · `PASS` `NO_ORACLE_SIGNAL_IN_SCOPE`(`limitations` 필수) · `REVIEW`의 사유는 `<분류>:<세부 코드>` 형식이다. 분류는 `NOT_OBSERVABLE`, `BLOCKED_BY_WAF`, `UNVERIFIED_CANDIDATE` 중 하나이고 세부 코드는 `ORACLE_NO_SIGNAL`, `ATTACK_BLOCKED`, `ORACLE_TIMEOUT`, `BASELINE_NOT_REPRODUCED`, `RESPONSE_STATUS_CHANGED`(공격·대조 요청이 401·407·5xx 또는 기준에 없는 리다이렉트를 받음), `ORACLE_ERROR_RESPONSE`(`ssti` 공격 입력만 5xx), `INPUT_REJECTED`(`NOT_OBSERVABLE`: 공격 요청의 403·406을 뒤이은 무해한 대조 값도 같은 상태·본문으로 받음. 입력 형식 거절과 공격 뒤 시작된 클라이언트 차단을 구별하지 못한다) 등이다. `sqli`는 신호가 없어도 `PASS`가 아니라 `REVIEW`다 | `oracle/verdict.py`가 호스트 기록으로 정한다. 러너의 주장만으로는 `FAIL`도 `PASS`도 나오지 않는다. 검토자는 보고서의 발견 항목에서 읽는다 |
| 증명과 등급 | `specialist_verifier` / `VERIFIER_ATTESTED`. 증명 객체(`HostVerifierAttestation`)와 산출물 지문은 공개 문서에 없다 | 루프가 신뢰한 도구 객체의 결과에만 증명을 발급하고 엔진이 최종화 때 다시 확인한다. `sqlmap_sqli_scan`과 같은 경로다 |
| 승인과 거부 | 승인 참조 `EXPERIMENT-ORACLE-GET`(호출 1회에 1건 소비). 거부는 도구 상태 `blocked`, 이벤트 `policy_block`, 본문이 `ORACLE_NOT_APPROVED: <CODE>: `로 시작한다. 소비는 `approval_used` 이벤트에 남는다 | `run_plan`이 `approval_url`과 `max_calls`로 승인을 만들고 운영자가 실행 시작 때 승인한다. 어댑터가 `PolicyGuard`로 소비하고 `ToolOutput.approval_ref`, `approval_remaining`, `policy_blocked`로 실행기에 알린다. 실행기는 `ToolSpec.self_authorizing=True`인 스펙(지금은 이 도구뿐)의 값만 받는다 |
| 호출별 증거 ID | 기준 재전송 `<call_id>`, 오라클 요청 `<call_id>.http.NNNN`, 호스트 대조 요청 `<call_id>.control`(오라클 요청이 403·406을 받았을 때만 1건). 역할 `baseline_replay`, `oracle_request`, `benign_control` | 게이트웨이가 워커의 `TransactionStore`에 기록한다. 프록시를 켠 실행은 `TrafficStore`에도 같은 ID가 남는다 |
| 비공개 산출물 | `<run_dir>/oracle/<worker_run_id>/<call_id>/manifest.json`(`base-harness-oracle-1`), `FAIL`일 때만 `capsule.portable.json` | 어댑터가 쓴다. 운영자가 실행 폴더에서 읽는다. 인증 문맥의 쿠키·토큰 값은 들어가지 않는다 |
| 모델 판정 반영 | `llm_admission`: `admit`(`assurance-1`, 기존 동작) 또는 `review_only`(`assurance-2`). `review_only`에서 검증기가 증명하지 않은 `PASS`/`FAIL`은 `REVIEW` / `unassessed` / `LLM_VERDICT_NOT_ADMITTED`로 게시되고 `proposed_verdict`가 남는다 | 운영자가 실험 JSON 또는 `--llm-admission`으로 정한다. `private_tools.pentest_oracle`을 선언하면 반드시 적어야 한다. `verdict_tiers`가 적용하고 공개 `assurance_policy`에 기록된다 |
| 체크리스트 귀속 | `binding_version` `checklist-binding-v2`. 호스트 검증 도구가 증명한 `FAIL`만 항목을 `FAIL`로 만든다: `sqli` → SQL Injection 항목, `open_redirect` → 리다이렉트 항목, `ssti` → 템플릿 인젝션 항목. `unescaped_reflection`과 모든 `PASS`는 관련 증거로만 보인다 | `report/checklist_matrix.verifier_attributions`가 보고서를 만들 때 계산한다. 정산과 종료 코드에는 쓰이지 않는다 |
| 설정 오류 | `run-plan check`는 프로세스를 시작하지 않고 선언만 검사한다. `run`은 실행 폴더를 만들기 전에 인터프리터의 `ptai` 버전(`1.6.2` 고정)을 확인한다. UI 작업 오류 코드 `oracle_approval_denied`(403), `pentest_oracle_unavailable`(422) | `run_plan`, `ui_jobs`. 환경 변수는 어떤 값도 바꾸지 않는다 |
| 플래너 입력 | 목표 메타데이터 `oracle_kinds`가 있는 실행의 라운드 페이로드에만 `oracle_guidance`가 붙는다. `messages[0]`에는 선택 카드 한 장만 늘어난다 | `run_plan`/`ui_jobs`가 켠 종류로 메타데이터를 만들고 `planner/iterative.py`가 읽는다. 키 자체는 모델에게 보이지 않는다 |

### 커버리지 확장 계약 (`write_policy`·`passive_http_verify`·`auth_token_tamper_verify`)

[커버리지 확장 RFC 2판](docs/engineering/coverage-unlock-rfc.md)의 세 기능이 로그·보고서에 남기는 문자열입니다. 세 기능 모두 실험 JSON에 키가 없으면 꺼져 있고 동작이 바뀌지 않습니다. 사유 코드 문자열은 호환성 계약입니다(위 계약 변경 절차).

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
|---|---|---|
| 쓰기 정책 선언 | 최상위 `write_policy`, 규칙 묶음 `write-policy-1`, `mode` `off`·`test_account`. `allow[].methods`는 `POST`·`PUT`·`PATCH`만(`DELETE` 불가) | `run_plan`이 읽고 `PolicyConfig.write_policy`에 고정한다. UI 작업은 `write_policy_unsupported`로 거부한다 |
| 쓰기 정책 판정 | 규칙 이름 `write_policy`. 거부 코드 `WRITE_POLICY_CROSS_ORIGIN`, `WRITE_POLICY_PATH_AMBIGUOUS`, `WRITE_POLICY_DENIED_DESTRUCTIVE`, `WRITE_POLICY_BODY_DENIED`, `WRITE_POLICY_BUDGET_EXHAUSTED`. `WRITE_POLICY_ACCOUNT_REQUIRED`는 예약된 값이다. RFC는 감사 메모 기록을 정했지만 현재 어떤 기록에도 쓰지 않는다(W7은 의견 없음으로 기존 승인 흐름이 결정). 허용은 `approval_ref` `WRITE-POLICY-<allow 항목 번호>` | `policy/write_policy.py`·`policy/guard.py`가 `http_send`에만 적용한다. 허용은 `approval_used`, 거부는 `policy_block` 이벤트에 코드와 함께 남는다 |
| 쓰기 정책 계정(W7) | 실행별 `WritePolicyLedger`의 `account_ids`는 `HarnessConfig.login_credentials`의 `credential_id → user_id`다(`app.write_policy_account_ids`). `accounts`의 자격 증명이 로그인한 `user_id`의 실행 소유·검증 문맥만 통과한다. `user_id`가 없는 자격 증명, 매핑되지 않은 계정, `operator_static` 문맥, `session_id`는 정책 허용을 받지 못한다 | `app.py`가 엔진 실행마다 원장을 만든다. 보호 계층(`resolve_write_account`)이 인증 문맥 저장소에서 계정을 읽는다 |
| `passive_http_verify` | 선언 `passive_http_verify: {"enabled": true}`, 프로필 `general`. `check` 10종: `missing_hsts`, `missing_csp`, `missing_x_content_type_options`, `missing_clickjacking_protection`, `cors_credentialed_origin_reflection`, `cookie_missing_httponly`, `cookie_missing_secure`, `cookie_missing_samesite`, `debug_stack_trace_disclosure`, `credential_value_disclosure` | `worker_profiles.HOST_VERIFIER_TOOLS`가 도구·프로필·`check`를 묶는다. 호스트가 읽기 1건을 다시 보내 그 응답만 판정하고 `specialist_verifier`로 증명한다 |
| `passive_http_verify` 사유 코드 (`PassiveReason`) | `FAIL`: `HSTS_MISSING`, `HSTS_MAX_AGE_ZERO`, `CSP_MISSING`, `XCTO_MISSING`, `CLICKJACKING_UNPROTECTED`, `CORS_CREDENTIALED_REFLECTION`, `COOKIE_ATTRIBUTE_MISSING`, `STACK_TRACE_DISCLOSED`, `CREDENTIAL_VALUE_DISCLOSED`, `CREDENTIAL_HASH_DISCLOSED`. `PASS`: `HSTS_PRESENT`, `CSP_ENFORCED`, `XCTO_NOSNIFF`, `CLICKJACKING_PROTECTED`, `CORS_ORIGIN_NOT_REFLECTED`, `COOKIE_ATTRIBUTE_PRESENT`, `STACK_TRACE_ABSENT`, `CREDENTIAL_VALUE_ABSENT`. `REVIEW`: `RESPONSE_UNCLASSIFIED`, `NOT_APPLICABLE`, `STATUS_NOT_APPLICABLE`, `NOT_HTML`, `DUPLICATE_HEADER`, `MASKED_VALUE`, `CSP_REPORT_ONLY`, `CSP_META_ONLY`, `ORIGIN_REFLECTED_WITHOUT_CREDENTIALS`, `COOKIE_CLEARED`, `NOT_OBSERVED`, `EXPIRES_WITHOUT_DATE`, `DUPLICATE_ATTRIBUTE`, `TRACE_IN_CONTENT`, `REFLECTED_RUN_INPUT`, `RUN_INPUT_UNAVAILABLE`, `SENSITIVE_FIELD_NAME_ONLY`, `SHORT_SECRET_AMBIGUOUS`, `BODY_NOT_JSON`, `NO_DECLARED_SECRET`, `ARTIFACT_WRITE_FAILED` | `tools/builtin/passive/checks.py`의 `PassiveReason`이 정본이다. 산출물은 `<run_dir>/passive_http_verify/<worker_run_id>/<call_id>/manifest.json`(`base-harness-passive-http-1`) |
| `auth_token_tamper_verify` | 선언 `private_tools.auth_token_tamper_verify: {"accounts": [...], "max_tampered_requests_per_account": 1..12}`, 프로필 `auth_tamper`(실행 선택에 반드시 포함). `general`에도 제공된다(`HostVerifierBinding.shared_profiles`, Iter52 Track B). `mutation` `jwt_alg_none`·`jwt_sig_strip`·`jwt_sig_corrupt` → `check` `jwt_signature_validation`, `jwt_claim_swap` → `jwt_claim_integrity`, `cookie_value_corrupt` → `session_cookie_integrity` | `tools/builtin/auth/token_tamper.py`. 토큰·쿠키 값은 `AuthContextStore.inject_variant` 밖으로 나오지 않는다 |
| `auth_token_tamper_verify` 사유 코드 | `FAIL`: `TAMPERED_CREDENTIAL_ACCEPTED`, `CLAIM_TAMPER_IDENTITY_CHANGED`. `PASS`: `TAMPERED_CREDENTIAL_REJECTED`. `REVIEW`: `OWNER_CONTROL_FAILED`, `NOT_AUTH_GATED`, `CONTROLS_NOT_DISCRIMINATING`, `IDENTITY_NOT_HOST_VERIFIED`, `TAMPER_OUTCOME_UNCLASSIFIED`, `SESSION_DISTURBED`, `ARTIFACT_UNAVAILABLE`, `CARRIER_NOT_PRESENT`, `TOKEN_NOT_JWT`, `CLAIM_NOT_PRESENT`, `MUTATION_NOT_EFFECTIVE`. 변조 요청 전 거부(`refused`): `ARGUMENTS_INVALID`, `CLAIM_ARGUMENT_INVALID`, `BASELINE_NOT_ELIGIBLE`, `CONTEXT_NOT_ELIGIBLE`, `PEER_NOT_ELIGIBLE`, `ACCOUNT_CLOSED`, `TAMPER_BUDGET_EXHAUSTED`, `TAMPER_NOT_ISOLATED`. 예산은 대조 조회 전과 변조 요청 직전에 확인한다. 같은 계정의 호출이 겹치면 대조 조회를 마친 뒤 두 번째 확인에서 거부될 수 있다 | 도구 결과와 발견 항목의 `reason_code`. 산출물은 `<run_dir>/auth_token_tamper_verify/<worker_run_id>/<call_id>/manifest.json`(`auth-token-tamper-manifest-1`) |
| 후속 결과의 대체 | 두 검증기는 `supersession._STAMP_TOOLS`에 등록된 주제 표식 도구다. 패시브 헤더 점검은 출처, 그 밖의 패시브 점검은 쿼리를 포함한 요청 URL, 자격 증명 변조 점검은 경로 단위의 비공개 `verifier_subject`로 같은 주제의 이전 `REVIEW`를 정산한다. 표식 거부(`REJECTED_SUBJECT`)는 대상 URL로 대신하지 않는다 | 엔진이 비공개 실행 상태에 보관하고 정산 때 링크를 만든다. 공개 행만으로 다시 계산하면 대상 URL로 대신하므로 결과가 다를 수 있다(`reproducible_from_public_rows`) |

### Iter58a 실행 비밀 범위: 전송 전 거부와 첫 공백 이벤트

아래 표는 전송 전 거부의 수집 출처와 `secret_coverage_first_gap` 엔진 이벤트 계약입니다.

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
|---|---|---|
| 전송 전 거부의 수집 출처 | 자격 증명 요청이라도 인증 문맥의 사전 검증이나 클라이언트 설정 단계에서 거부되어 비공개 헤더·쿠키·파생값 준비가 시작되지 않았고, 클라이언트에 진입하지 않았고, `prepared_request_sha256`과 응답이 없으면 `raw`다. 그 밖의 미증명 실패(자격 증명 준비 중 오류, 주입 후 예산 거부, 전송 시도 후 오류)는 그대로 `unattested`(`capture_unattested`)다 | `http.send_recorded`가 `_WireProgress`로 판정해 `TransactionStore.add`에 넘긴다. 실행 비밀 색인과 `run_notes`·`run_api_inventory`·발견 공개가 읽는다 |
| `secret_coverage_first_gap` 엔진 이벤트 | 실행당 한 번, 비밀 색인이 처음 불완전해질 때. 초기 자격 증명 등록에서 생긴 공백도 실행 시작 이벤트 다음에 기록한다. 복구 시 기존 공개 로그에 첫 공백이 있으면 그 기록을 유지한다. 데이터는 `gap`(`CoverageGap` 값), `producer`(`GapProducer`: `tool_capture`·`proxy_capture`·`secret_registration`·`browser_login`·`sqlmap`·`run_recovery`·`unspecified`), `capture_seq`(그때까지의 색인 수집 수), `traffic_seq`(영구 트래픽 저장소의 마지막 순번, 없으면 0)뿐이며 값·다이제스트·URL은 담지 않는다. 체크포인트 꼬리 분류는 `release`(진단 전용) | `TransactionStore.set_run_secret_gap_listener`에 엔진이 `CheckpointSupport.set_gap_listener`로 등록한다. 운영자가 실행 비밀 범위가 언제·무엇 때문에 닫혔는지 이벤트 로그에서 찾는다 |

### Iter51 실행 선택 항목 (`ledger_projection`, `ledger_fold_threshold_bytes`, `core_compat`)

실험 JSON 최상위의 세 키는 모두 선택이며 파일에만 둡니다. UI 편집 대상이 아니고, 관련 없는 저장에도 그대로 남습니다. 키가 없거나 기본값이면 `ObjectiveSpec`·플래너 입력·결정 스키마·체크포인트 바이트·`spec_shape_digest`가 바뀌지 않습니다.

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
|---|---|---|
| `ledger_projection` | `sliding_window`(기본)·`stable_prefix` | 실험 검증이 읽어 `ObjectiveSpec`에 고정한다. `run_plan`과 `ui_jobs`(시작·복구)는 `ExperimentConfig.objective_options()` 하나로 같은 값을 넘긴다. `app`이 `lineage_assembly.lineage_bundle_for`로 묶음을 만들고 `bundle.projector`를 `Planner`에 준다. 투영은 `intent_lineage` 모드의 원장 화면에만 적용된다 |
| `ledger_fold_threshold_bytes` | 양의 정수 또는 `null`, `stable_prefix`에서만 허용 | 플래너가 `LedgerProjector.project(threshold_bytes=…)`로 넘긴다. `null`이면 플래너 입력 예산의 절반(토큰당 3바이트), 예산을 모르면 196608바이트 |
| `core_compat` | `true`·`false`(기본) | 켜지면 플래너 검증과 엔진 차단이 같은 규칙을 쓴다(`core_compat_wiring`). 목표가 ID나 `task_1`·`r1t1` 같은 자리표시자인 intent는 위치만 밝혀 거부한다. 워커 제안(`IntentExecutionSummary.proposals`)은 공유 프로필이고 비공개 입력이 없는 intent의 것만 호스트 ID `P1..Pn`으로 `pending_proposals`에 보이고, 결정마다 `proposal_reviews`로 모두 검토해야 한다. intent-lineage 모드에서는 그 회차 입력의 공개 상태(공유 가능·미가림·미제외 기록, 제외 문구 없음)를 통과한 제안만 원장에 들어간다. 한 결정이 검토할 대기 제안은 최대 64건이고 나머지는 순서대로 줄을 선다. 검토가 잘못되면 행동과 관계없이 결정 이벤트 전에 실행을 실패로 닫는다. 대기·보류·줄 선 제안이 남으면 `complete`를 거부하고, 스윕이 붙잡아 둔 `complete`도 되살리지 않는다. 한 `continue` 결정 안에서 같은 작업(프로필·대상·정규화한 목표와 지시·참조·도구가 같은 intent, ID 차이는 무시)이 두 번 나오면 워커를 하나도 실행하지 않고 결정 전체를 위치만 밝혀 다시 요청한다(intent-lineage-core H26, c9b3032). 검토는 `prior_intent_refs`를 추가하거나 공개 범위를 넓히지 않는다. 제안 원장은 기록된 결정·요약에서 재생하므로 따로 저장하지 않는다. `U1..Un` 요구사항과 `Q1..Qn` 질문은 섞지 않는다 |

### Iter52 실행 선택 항목 (`planner_prompt_mode`)

실험 JSON 최상위의 선택 키이며 파일에만 둡니다(관련 없는 UI 저장에도 남습니다). 키가 없거나 `default`이면 플래너 시스템 프롬프트·결정 스키마·사용자 입력·스펙 JSON·`spec_shape_digest`가 `d3cc6b6`과 바이트가 같습니다(`tests/fixtures/iter52/default_parity_d3cc6b6.json`).

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
|---|---|---|
| `planner_prompt_mode` | `default`(기본)·`compact_schema` | 실험 검증이 읽어 `ObjectiveSpec`에 고정하고 `ExperimentConfig.objective_options()`로 `run_plan`과 `ui_jobs`(시작·복구)에 같은 값을 넘긴다. `compact_schema`이면 `planner.iterative.compact_system_prompt`가 `prompts/planner/iterative_system_compact.md`(2,235바이트, 기존 13,483바이트)와 `prompts/planner/compact/*.md` 조각으로 system 프롬프트를 만든다. 조각은 스펙(문맥 모드·`required_work`·`requirements`·`core_compat`)과 실행 프로필이 받는 도구로만 고르므로 실행 내내 같은 바이트다(접두 캐시·`cross_round_delta` 유지). 회차마다 바뀌는 상태는 사용자 입력에만 있다. 결정 스키마는 공백 없이 직렬화하고, `requirements`가 있으면 `requirement_ids`·`requirement_closures[].id`를 `U1..Un` enum으로 좁힌다(검증기도 같은 스키마를 쓴다). 켜진 실행은 `spec_shape_digest`에 묶인다 |

### Iter53 실행 선택 항목 (`context_mode: "pi_compaction"`)

Pi 코딩 에이전트(`badlogic/pi-mono`)의 시간순 전사(대화 기록) 누적과 LLM 압축을 플래너에 옮긴 A/B 기준선입니다. `budgets.context_mode`(또는 `--context-mode`)가 `pi_compaction`일 때만 켜지고, `legacy`·`intent_lineage` 실행의 바이트는 그대로입니다. 결정 스키마·프롬프트·도구·프로필·검증기·`write_policy`·판정은 `legacy`와 같습니다.

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
|---|---|---|
| `context_mode` | `legacy`(기본)·`intent_lineage`·`pi_compaction`. 오류 문구는 `CONTEXT_MODES`를 순서대로 나열한다 | `RunConstraints`, 실험 검증, `run_plan`, `server/api.py`, `ui_job_config`가 같은 enum을 쓴다 |
| `pi_compaction` | 실험 JSON 최상위 선택 블록(파일 전용, UI 저장에도 남는다). `reserve_tokens`(기본 16384), `keep_recent_tokens`(기본 20000), `context_window`(없거나 `null`이면 플래너 모델의 `context_window_tokens`, 그것도 없으면 131072). 블록이 없으면 `to_dict`·스펙 JSON·`spec_shape_digest`에서 빠진다 | `PiCompactionConfig` → `ObjectiveSpec.pi_compaction` → `planner.pi_compaction.PiCompactionSettings` |
| 플래너 대화 | `[system, (압축 요약)?, 첫 회차 전체 입력, 결정 1, 회차 2 결과, 결정 2, …]`. 결정은 모델이 낸 JSON 그대로, 회차 결과는 새로 생기거나 바뀐 항목·값만 담는다(`prompts/planner/pi_round_update.md`). 엔진이 기록하지 않은 회차는 버리고 다음 회차 결과에 다시 싣는다. 보낼 때마다 현재 상태의 규칙 D로 가린다: 미공개 기록의 문구와 발견 ID, 그 ID를 가진 발견 행(출처 메타데이터 포함)을 가리고, 코드 울타리·`\uXXXX` 이스케이프 안의 기록도 찾는다. JSON이 아닌 구조 메시지는 가릴 것이 있으면 통째로 가린다. 다시 공개된 기록은 다음 회차 결과에 다시 싣는다. 결정 기록이 없는 실행(같은 run_id의 새 실행)은 빈 대화로 시작한다 | `planner.pi_compaction.PlannerPiTranscripts` |
| 압축 이벤트 | `guard` 이벤트 `kind` `pi_compaction`, `status` `compacted`·`failed`·`skipped`, 필드 `tokens_before`·`estimated_tokens_after`·`first_kept_round`·`compaction_count`·`context_window`·`reserve_tokens`·`client_preflight_over`, 건너뛰거나 버린 사유 `reason` `nothing_to_compact`·`planner_step_budget`·`summary_not_smaller`. 압축은 Pi 기준(`context_window - reserve_tokens`)을 넘거나 클라이언트 사전 점검 추정이 입력 예산을 넘으면 돈다. 요약 요청은 성공·거부와 관계없이 회차의 플래너 단계이고 토큰 사용량이 기록되며, 결정 1단계를 남기고 회차 단계 상한 안에서만 보낸다. 요청을 줄이지 못하는 요약은 버린다 | 요약 요청은 모델 교환 단계 `planner_compaction`(도구 없음). 실패한 요약은 쓰지 않는다. 문맥 창 안이면 압축 없이 계속하고, 넘으면 회차의 플래너 오류다 |
| 체크포인트 참여자 | 선택 참여자 `pi_transcript`(버전 1). `pi_compaction` 실행의 호환 문서만 이 참여자를 적는다. 이 참여자가 없는 저장소는 새 대화로 이어 간다 | `engine/checkpoint.py`(`OPTIONAL_PARTICIPANT_VERSIONS`, `export_pi_transcript`, `pi_transcript_data`), `engine/runtime.py` |

### 커버리지 정산 계약 (1a단계)

정산(`src/base_harness/settlement.py`)이 읽고 공개 `run.sqlite3`·보고서에 그대로 남는 문자열입니다. 1a단계는 계약만 넣었고, 장부를 계산하는 엔진 코드와 선언 필드는 아래 1b단계 표가 더했습니다(BOLA 읽기만). 장부를 계산하는 코드가 없는 점검(`xss`·`sqli`·`file_download`)은 범위 문법이 받지 않습니다. [결함 원장](docs/reviews/defect-register.md)의 12월 3일 `required_work` 항목에 범위와 검증 기록이 있습니다.

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
| --- | --- | --- |
| 기준 생산자 | `coverage_ledger` | 호출자가 기준(`Rule.producer`)에 적고 정산이 검사한다. `required=true`, `allow_empty=true`, `kind=csv`, 아래 다섯 열, 시도 이름 하나를 생성 시 강제한다. 실험 JSON 과 UI 작업 저장은 이 생산자가 든 `criteria` 를 거부한다. |
| 산출물 ID | `coverage_bola`, `coverage_xss`, `coverage_sqli`, `coverage_file_download` | 기준과 영수증의 `artifact`. 범위 문법이 받는 점검은 지금 `bola` 와 `sqli` 둘이다(`settlement.validate_coverage_scope`). |
| CSV 열 | `unit_id`, `state`, `reason`, `worker_run_id`, `verifier_call_id` | 엔진이 `SettlementStore.collect_outputs(coverage=…)` 로 넘기면 정산이 영수증으로 기록한다. |
| `unit_id` | `<점검>_<16자리 hex>`(단위), `gap_<이름>` 또는 `gap_<이름>_<16자리 hex>`(공백) | 원문 URL·경로를 넣지 않는다(공개 출력 가리개가 바꾸면 영수증 본문이 버려진다). 단위 키의 해시는 `coverage_unit_id` 가 만든다. |
| `state` | 닫힘 `pass`, `fail`, `review`, `out_of_scope` · 열림 `unassessed`, `gap` | 열린 행이 하나라도 있거나 형식이 어긋나면 영수증은 `invalid` 다. `gap` 상태와 `gap_` ID 는 서로만 짝이 된다. |
| 닫힌 `review` 사유 | `coverage_bola`: `verifier_review` · 나머지 셋: 없음 | 코드 상수(`COVERAGE_REVIEW_REASONS`). 설정으로 바꿀 수 없다. 검증기가 닿지 못한 후보의 REVIEW 는 닫힌 단위가 아니다. |
| 영수증 시도 이름 | `scope:<sha256>` | 범위의 정규 JSON 문자열의 SHA-256. 기준의 `attempts` 와 영수증의 `attempt` 가 같아야 한다. |
| 목표 메타데이터 키 | `coverage_scope` | 범위의 정규 JSON 문자열. `ObjectiveSpec` 이 기준의 해시·산출물과 대조한다. 받는 값은 `{"bola":{"methods":["GET"]}}` 와 아래 2a단계 표의 `sqli` 선언(정규형으로 정렬된 것만)이다. |
| 미완료 항목 | `coverage:<artifact>:unverified` | 유효한 장부 영수증이 없고 그 점검의 열린 항목(`<점검>:…`)도 없을 때 정산이 `unfinished` 에 스스로 더한다. 정산 사유는 기존 `coverage_unfinished` 다. |
| 결정 본문의 추가 키 | `coverage`, `coverage_unfinished`, `file_download_unfinished` | 커버리지 규칙이 있는 실행의 결정에만 쓴다. `coverage` 는 점검별 건수(`pass`, `fail`, `review_verifier`, `unassessed`, `gaps`, `out_of_scope`, `details` 는 `[이름, 수]` 배열)다. 다른 실행의 결정 본문은 바뀌지 않는다. |
| 정정 거부 문구 | `cannot mark unverified coverage complete` | `SettlementStore.correct` 와 `run_db.publish_correction` 이 보호 생산자(`coverage_ledger`, `xss_verifier`, `file_download_verifier`) 기준 중 하나라도 영수증이 정산에서 유효(`valid`·`valid_empty`)하지 않거나 선택(`selected`)되지 않은 실행의 `complete` 정정을 거부한다. `publish_correction` 은 이 판단을 보고서 head 의 정산, 부모 원장 행, 첫 정산(원장 사슬의 뿌리) 모두에 대해 하므로 첫 정산이 미검증으로 남긴 기준은 어느 리비전에서도 미검증이다. 검증기 두 생산자는 2026-12-03 사용자 결정으로 더했고, 문구는 그대로 쓴다(이 문구의 "coverage" 는 세 보호 생산자 전체를 뜻한다). 첫 정산(`settle`)이 스스로 더하는 미완료 항목은 커버리지 산출물에만 해당한다. |
| 정정 거부 문구 | `correction validations differs from its parent`, `correction selected differs from its parent` | `run_db.publish_correction` 이 부모 원장 행의 영수증 판정(`validations`, `selected`)을 바꾼 정정을 판정과 무관하게 거부한다. `SettlementStore.correct` 는 부모 본문을 복사하므로 이 문구를 내지 않는다. 원장 부모 행과는 마스킹 전 결정을 대조한다(공개 보고서에서는 `auth_check` 처럼 민감 단어가 든 산출물의 판정이 `[masked]` 로 보인다). |

### 커버리지 정산: BOLA 읽기 장부와 선언 (1b단계)

운영자가 실험 설정에 `coverage_checks`를 적으면, 엔진(`src/base_harness/coverage.py`의 `bola_units`)이 실행 기록에서 BOLA 읽기 장부를 계산해 위 1a 계약의 영수증으로 냅니다. 단위는 GET 객체 경로 하나이고, 단위를 닫는 근거는 "두 계정 문맥이 세 요청을 보냈고 검증기가 교차 응답까지 평가했다"는 검증기 기록 하나입니다. 선언하지 않은 실행은 이 표의 어떤 값도 쓰지 않으며(아래 "모든 실행" 표시가 있는 기록 필드 제외), 정산 결과가 그대로입니다.

| 계약 | 값 | 누가 쓰고 누가 읽는가 |
| --- | --- | --- |
| 선언 필드 | `coverage_checks`: 받는 값은 `{"bola": {"methods": ["GET"]}}` 하나 | 운영자가 실험 JSON 또는 Artex 작업 설정에 적는다. `run_plan.apply_coverage_checks` 가 `coverage_ledger` 규칙 하나와 메타데이터 `coverage_scope` 를 만든다. `methods` 누락·빈 배열·`GET` 이외 값, 다른 점검 키, `auto_criteria: true`·같은 산출물의 `criteria`·`private_tools.sqlmap_sqli_scan` 병용은 설정 오류다. |
| 승인 표시 | `criteria_approval`: `auto_proposed:coverage-ledger-v1` | 유효 설정 기록과 목표 메타데이터에 남는다. |
| HTTP 거부 문구 | `coverage cannot be declared on a run start request; declare coverage_checks in an experiment config` | `POST /api/v1/runs` 는 `coverage_ledger` 기준이나 `coverage_scope` 메타데이터가 든 요청을 400 `invalid_request` 로 거부한다. 프로그램에서 `ObjectiveSpec` 을 직접 만드는 호출은 그대로 받는다. |
| 범위 메타데이터의 양방향 검사 | `coverage_scope metadata requires a coverage_ledger criterion` | `ObjectiveSpec` 이 규칙 없는 범위 메타데이터도 거부한다. |
| 검증기 표식 (모든 실행) | finding 의 `collection.chain_evaluation`: `BOLA_CASE_DENIED_IN_SCOPE`, `BOLA_CASE_READ_CONFIRMED`, `BOLA_CASE_FILE_READ_CONFIRMED`, `CONFLICTING`, `OWNER_VIEW_NOT_CORROBORATED`, `SUSPECTED_UNCONFIRMED`, `CHALLENGE_RESPONSE_NOT_DATA`, `PUBLIC_OR_SHARED_RESOURCE` | `bola_verify_case`(읽기)가 공개 판정·사유 코드와 별개로 쓴다. 두 문맥의 세 요청이 관찰 가능하고, 두 기준이 200 이며 서로 다른 객체이고(본문 해시 방식은 두 기준 본문도 달라야 함), 교차 요청이 소유자 객체를 향할 때만 남는다. 앞의 일곱 값이 단위를 닫고, `PUBLIC_OR_SHARED_RESOURCE` 는 그 경로에 시험하지 않은 다른 관찰 객체가 없을 때만 닫는다. |
| 읽기 검증 기록의 추가 필드 (모든 실행) | `verdict`, `reason_code`, `chain_evaluation`, `evidence_call_ids`, `response_statuses`, `context_refs` | 워커 요약기(`app.py`)가 검증기의 finding 이벤트와 마스킹 거래에서 채워 `state.summaries[].bola_read_verifications[]` 에 싣는다. 장부가 읽고, 엔진은 정산할 때 워커 산출물의 마스킹 거래·finding 과 다시 대조한다. 플래너 입력에는 싣지 않는다. |
| 워커 요약의 추가 필드 (모든 실행) | `bola_inventory_examined_ok_count`, `observed_html_documents`, `observed_html_omitted_count`, `inventoried_html_documents`, `inventoried_html_omitted_count`, `login_results`(`account_ref`, `ok`) | 요약기가 쓴다. `account_ref` 는 (origin, 정규화한 사용자 ID)의 해시이고 자격증명 참조와 직접 입력을 같은 계정으로 센다. 플래너 입력에는 싣지 않는다. |
| 단위 행의 사유 | 닫힘 `verifier_review` · 범위 밖 `method_out_of_scope` · 열림 `not_dispatched`, `permission_denied`, `route_mismatch`, `budget`, `worker_incomplete`, `verifier_review_unqualified`, `unsupported_route_shape`, `public_resource_only` | 장부의 `reason` 열과 결정의 `coverage.bola.details`(`unassessed_<사유>`). 열린 사유는 진단용이며 어느 것도 단위를 닫지 않는다. |
| 공백 행 | ID `gap_discovery_not_run`, `gap_accounts`, `gap_inventory_<16자리 hex>`, `gap_inventory_html_overflow` · 사유 `discovery_not_run`, `accounts`, `inventory_js`, `inventory_partial`, `inventory_secret_blocked`, `candidate_limit`, `inventory_html`, `inventory_html_overflow` | 장부가 비었든 아니든 계산한다. 결정의 `details` 에는 `gap_<사유>` 로 실린다. |
| 정산 게이트 항목 | `bola:<unit_id>` | 열린 단위와 공백마다 하나. 영수증이 닫힘 ⇔ 이 접두의 항목이 없다. 선언형 실행은 레거시 사유 여섯 개(`bola_candidate_unassessed` 등)를 쓰지 않는다. |
| 미완료 기록의 사유 | `coverage_unit_open`, `coverage_gap` | 선언형 실행에서 엔진이 `incomplete_work` 에 남긴다(`intent_id` 는 위 게이트 항목). |
| 플래너 입력 | 키 `coverage_status`, `bola_coverage_guidance` · 후보 `status` 의 `out_of_scope` | 선언형 실행의 user payload 에만 실린다. `messages[0]` 은 그대로다. |

### 커버리지 정산: SQLi 쿼리 장부 (2a단계)

`coverage_checks.sqli`를 적은 실행은 운영자가 적은 (경로, 쿼리 파라미터) 쌍마다 장부 행 하나로 정산합니다. 단위를 닫는 근거는 하나입니다. 조립 루트가 그 실행의 정본 거래 저장소로 만든 **바로 그 `sqli_verify` spec(명세) 객체**가 실제로 호출되어 낸 PASS 또는 FAIL을 루프가 증명했고(`RunResult.verified_sqli_executions`), 엔진이 보관된 거래에서 9건 사슬의 양성 사실(F1~F10)을 모두 다시 확인한 경우입니다. REVIEW는 사유가 무엇이든 닫지 않습니다(`COVERAGE_REVIEW_REASONS["coverage_sqli"]`는 빈 집합).

성공의 뜻은 이렇습니다. "선언한 경로의 선언한 쿼리 파라미터마다 `sqli_verify`의 9건 요청 사슬이 전송됐고 오류 기반 단일 따옴표 기법으로 PASS 또는 FAIL 판정을 받았다." 이 성공은 **"SQLi 없음"으로 읽지 않습니다.** 다른 기법·선언하지 않은 입력·다른 위치는 말하지 않으며, 다른 계열(`blind_sqli_verify`, sqlmap)의 의심 신호는 `path_review_unattributed` 건수와 finding·취약점 기록에서 따로 봅니다.

| 항목 | 값 | 뜻 |
|---|---|---|
| 선언 | `{"sqli": {"locations": ["query"], "verifiers": ["sqli_verify"], "targets": [{"method": "GET", "path": "/…", "parameters": ["…"]}]}}` | 대상 1~16개, 대상마다 이름 1~8개(`[A-Za-z0-9_.-]{1,64}`), 단위 합계 64 이하, 정규형 4096바이트 이하. 경로는 ASCII 200바이트 이하, `/` 로 시작, 세그먼트 `[A-Za-z0-9._~-]+` 또는 `{name}`, 끝의 `/` 는 그대로 비교(정규화 안 함). 겹치는 템플릿·중복 이름·`?`·`%`·`#`·`.`·`..`·중간의 빈 세그먼트는 설정 오류. 로더가 `targets` 는 경로순, `parameters` 는 이름순으로 정렬해 고정한다. `auto_criteria`, 같은 산출물의 `criteria`, `private_tools.sqlmap_sqli_scan` 과 함께 쓸 수 없고 `worker_profiles` 를 적으면 `sqli_proof` 를 포함해야 한다 |
| 신뢰 기준 | `bind_sqli_verifier(store)` → `SqliVerifierBinding`, `AgentLoop(trusted_sqli_verifier=…)`, `ToolResult.dispatched_spec` | 실행기는 핸들러를 실제로 호출한 결과에만 그 spec 객체를 싣고, 루프는 `is` 로 비교한다. 이름·코드 객체가 같아도 다른 저장소로 만든 인스턴스는 증명되지 않는다. 사용자 지정 도구 레지스트리는 기준을 받지 않으며, SQLi 선언 + 사용자 지정 도구는 `coverage_sqli requires the built-in verifier tools` 로 거부된다 |
| 새 내부 필드 (공개 사본에서 제외) | `RunResult.verified_sqli_executions`, `RunResult.attested_sqli_reviews`, `IntentExecutionSummary.sqli_chain_records`, `IntentExecutionSummary.sqli_review_records` | 모두 기본값 `()`. JSON 보고서·API 결과는 앞의 둘을 빼고, 플래너 요약은 뒤의 둘을 뺀다 |
| 단위 ID | 쿼리 `coverage_unit_id("sqli", ["GET", origin, path, "query", name, "sqli_verify"])` · 범위 밖 `coverage_unit_id("sqli", ["GET", origin, path, "path", placeholder])` | origin 은 `spec.scope.target_urls` 의 유일한 `scheme://netloc` |
| 단위 행의 사유 | 닫힘 `pass`·`fail`(사유 빈 문자열) · 범위 밖 `location_out_of_scope` · 열림 `not_attempted`, `verifier_unattested`, `evidence_unqualified`, `contradicting_review` | 유효 FAIL 은 뒤의 PASS·반박 관찰로 덮이지 않는다. PASS 뒤에 **같은 단위(경로+이름)에 귀속된, 루프가 증명한** `sqli_verify` 의 `CONFLICTING`/`SUSPECTED_UNCONFIRMED` 가 오면 `contradicting_review` 로 다시 열린다. 다른 계열·다른 이름·증명 없는 REVIEW 는 열지 않는다 |
| 공백 | ID `gap_sqli_origin_unbound`, 사유 `origin_unbound` | 대상 origin 이 하나로 정해지지 않을 때 장부는 이 행 하나뿐이다(단위 행 없음). 행 수 불변식(쿼리 행 수 = 선언 쌍 수)은 결속된 범위에만 적용 |
| 영수증 모양 (공유 검사) | `coverage_ledger_status` 가 `coverage_sqli` 에만 적용 | 받는 모양은 둘뿐이다: (1) 쿼리 단위 행(`pass`·`fail`·`unassessed`)이 하나 이상이고 상태별 사유가 위 목록 안이며 공백 없음, (2) `gap_sqli_origin_unbound` 한 줄. 헤더만 있는 CSV, `out_of_scope` 행만 있는 CSV, 단위 행과 공백이 섞인 CSV 는 `malformed` 라 영수증 기록·정산·오프라인 판독 어디서도 규칙을 닫지 못한다(`SettlementStore.receive` 가 바이트를 보관하지 않고 정산은 `coverage:coverage_sqli:unverified` 를 붙인다). BOLA 장부의 기존 동작(헤더만 있으면 `valid_empty`)은 그대로다 |
| 건수 `details` 이름 | `unassessed_<사유>`, `gap_origin_unbound`, `declared_units_unmaterialized`, `observed_undeclared_query_names`, `path_review_unattributed` | 뒤의 둘은 진단이며 결과를 바꾸지 않는다. `review_verifier` 는 항상 0 |
| 정산 게이트 항목 | `sqli:<unit_id>` | 열린 단위·공백마다 하나. BOLA 를 선언하지 않은 실행의 레거시 BOLA 미완료 항목은 그대로 함께 실린다 |
| 플래너 입력 | 키 `sqli_coverage_status`, `sqli_coverage_guidance`(`prompts/planner/sqli_coverage_guidance.md`) | SQLi 선언 실행의 user payload 에만. `messages[0]` 과 다른 실행의 payload 는 그대로 |
| 오프라인 판독 | `AssessmentSource.coverage_unfinished`, `file_download_unfinished`, `coverage_identities_unverified` | 결정의 `receipts`·`cutoff`·`selected` 로 정산이 검증한 영수증을 찾아 열린 행 집합과 정확히 대조한다. 어느 영수증이 ID 를 냈는지 입증할 수 없으면 `coverage:coverage_<check>:unverified` 표식 하나로 낮춘다. 선택된 영수증도 정산과 같은 자격(같은 실행, 고정 attempt, 수행됨)을 갖춰야 하고, 저장 행의 메타데이터가 결정 항목과 어긋나면(바이트 누락·변경과 달리) 보관본 전체를 거부한다. 사유 우선순위 검사는 최초 정산에만, 정정은 부모 사슬과 대조하고 운영자 사유를 보존하며, 어느 리비전을 읽든 뿌리 정산의 평가·결과·미완료 목록이 먼저 맞아야 한다. `terminal` 에는 두 목록이 비어 있지 않을 때만 같은 이름의 키가 붙는다 |
| UI 작업 저장 | GET 의 `revision`(저장 파일 바이트의 SHA-256, 설정과 같은 스냅샷에서 계산), 갱신의 `expected_revision`, 오류 `job_conflict`(409)·`job_busy`(409, 작업 잠금 5초 초과)·`invalid_job_config`(가려진 `[path]`·`[masked]`·`[redacted]` 재저장) | `coverage_checks` 는 점검별 부분 갱신이다(키 없음 = 유지, `null` = 삭제). 작업별 `flock`(`<experiments>/.locks/<job_id>.lock`)이 읽기–병합–검증–교체를 직렬화한다. 잠금 밖에서 파일을 손으로 고치는 편집자는 이 보장 밖이다(잠금 안에서 다시 읽으므로 `expected_revision` 을 보낸 클라이언트는 409 로 막힌다) |

### 오프라인 회고 보고서의 인증 오류 기록

[실행 후 보고서 조회 안내](docs/api/retrospective-cli.md): 게시 원문은 `export`, 리비전별 증거 대조는 `retrospective`를 사용합니다.

`retrospective_accounting_view.v4_erratum`의 `authentication_accounting.by_worker_run_id`에 워커별 `unclassified_non_ok_calls`를 추가합니다. 워커 요약 작성기는 호출별 상태와 미리보기를 게시 보고서에 기록합니다. 회고 보고서 조회기는 게시된 리비전 0의 워커 요약에서 기존 `unclassified_non_ok_count`에 해당하는 `browser_login` 호출을 기록 순서대로 한 건씩 표시합니다. 각 항목은 게시된 호출 ID의 SHA-256(UTF-8, Python `surrogatepass`), 원래의 `ToolStatus`, 원인 분류가 불가능했다는 설명을 담습니다. 같은 워커의 공개 요약에서 호출 ID를 해시해 해당 행을 대조할 수 있습니다.

`public_error_detail`은 같은 호출의 공개 미리보기에서 확인한 고정 문구만 `observed`로 표시합니다. 공개 이벤트와 보고서의 마스킹은 알려진 값과 정해진 패턴을 가리므로, 임의의 예외 문자열에 들어 있는 비밀까지 식별할 수는 없습니다. 따라서 미리보기의 자유 텍스트는 제외합니다. 미리보기가 없거나 텍스트로 기록되지 않았으면 `not_recorded`, 안전하게 표시할 문구를 확인할 수 없으면 `not_derivable`이며 두 경우 모두 값은 `null`입니다.

해당 호출이 없는 워커의 목록은 `observed` 상태의 빈 배열입니다. 워커 활동을 확인할 수 없는 아카이브에서는 기존대로 `by_worker_run_id`가 `null`입니다. 이 필드는 조회 결과에 추가되며, 기존 스키마 버전, 상태, 집계, 완전성 판정 및 게시 리비전은 그대로 유지합니다.

### 비공개 모델 API 호출 기록

기본값은 켜짐입니다. 실행 전에 `HARNESS_CAPTURE_MODEL_EXCHANGES=0`을 지정하면 기존 기록을 보존하고 새 모델 요청과 응답을 기록하지 않습니다. Python에서는 `HarnessConfig(capture_model_exchanges=False)`로 설정합니다. 키 마스킹은 캡처가 켜져 있는 동안에만 플래너·워커 두 역할의 API 키를 모두 가립니다. 캡처에 실패한 실행은 `model_exchange_capture_failed`로 종료합니다. 캡처가 켜져 있으면 `Harness(model=...)`에 주입한 클라이언트의 전송을 관측할 수 있어야 합니다. 관측할 수 없는 클라이언트는 첫 전송 전에 거부됩니다. HTTP를 보내지 않는 내장 `ScriptedClient`에는 캡처할 교환이 없습니다. 다른 프로세스 내 테스트 더블은 해당 실행의 `HarnessConfig`에서 캡처를 명시적으로 끌 수 있습니다.

`python -m base_harness.run_db_cli model-exchanges <run-dir>`는 커밋된 요청과 응답을 읽습니다. JSON 출력에서 각 본문 필드는 Base64이며, 마스킹 위치의 오프셋과 길이는 치환 전 본문의 바이트 기준입니다. 응답 본문은 HTTP 클라이언트가 SDK에 넘긴 바이트이며, 인코딩에 대한 관찰은 송수신 상태 및 실제 결정 처리 결과와 함께 조회할 수 있습니다. 단일 워커 호출은 출력 디렉터리 아래 해당 실행 ID의 디렉터리에 기록합니다. `capture-graph-review`에서 캡처를 켠 경우 `--run-dir`로 원래 실행 디렉터리를 지정합니다. 비공개 기록은 제공자 키를 마스킹한 뒤에도 민감한 본문을 포함할 수 있습니다.

## 알려진 제한

- 실제 모델 실행: 초기 확인(2026-11-13)은 `qwen3.8-flash-next`(로컬 Basalt 서버)와 당시의 로컬 픽스처 스크립트(historical, 제거됨)로 시나리오 5건을 한 번씩 돌린 것입니다(보안 헤더, SQLi 오류 기반 FAIL, 인젝션 페이지, 승인 없는 POST 차단, 승인 1회 허용 후 예산 소진). 이후 모델 조합별 실측 기록은 [개발 보고서](docs/deliverables/DEVELOPMENT_REPORT.md)에 있습니다. 판정 정확도와 반복 일관성은 별도로 검증하지 않았습니다.
- 인젝션 탐지는 패턴 기반입니다. 우회할 수 있으며, 방어는 범위·승인·증거 검증에 의존합니다.
- 허용 호스트 검사는 URL의 호스트 이름 기준입니다. 허용된 이름이 다른 IP로 해석되는 경우(DNS)는 막지 않습니다.
- 상태 변경 승인은 실행 경로에 따라 다릅니다. `run-plan` 실행에서는 플래너가 제안한 HTTP 권한을 터미널에서 `y`로 승인하거나 `--auto-approve-in-scope`로 자동 승인할 수 있고, 파일 방식 사전 승인(`approvals/`)도 쓸 수 있습니다. 단독 `run-worker` 실행은 파일 기반 사전 승인을 씁니다.
- 테스트 계정 자격 증명은 `.env`의 `HARNESS_CREDENTIAL_*`과 인증 문맥으로 참조 ID만 노출·주입할 수 있습니다. 그러나 평문 `password` 인자, `http_send`로 직접 보내는 로그인, `--auto-approve-in-scope`에서의 범위 내 POST 1회 전송 같은 잔여 위험은 남아 있습니다(위 "기본 도구" 절의 세션·자격 증명 설명 참고).
- `http_extract`의 정규식은 모델이 준 패턴을 그대로 실행합니다. 폭주하는 패턴은 도구 타임아웃으로 끊깁니다.
- 도구 타임아웃은 데몬 스레드 기반이라, 시간이 초과된 핸들러는 결과만 버려지고 백그라운드에서 끝날 때까지 돕니다. 핸들러는 자체 I/O 타임아웃(`ToolContext.timeout_s`)을 지켜야 합니다. (버려진 스레드의 동작은 [docs/runtime/execution-limits.md](docs/runtime/execution-limits.md) §7)
- 한 워커 안의 도구 호출은 순차 실행합니다. 라운드 안의 워커들은 `max_concurrency`로 병렬 실행합니다.
- 컨텍스트는 `context_mode`(`legacy`·`intent_lineage`·`pi_compaction`)와 출력·단계 제한으로 통제합니다. 압축 모드의 동작과 한계는 위 `Iter53` 절과 [개발 보고서](docs/deliverables/DEVELOPMENT_REPORT.md)의 A/B 비교를 참고합니다.

## 4단계: 점검 결과 자동화

`Harness.run_scan([ScanRequest(...)])` 또는 `--plan`으로 여러 점검 요청을 실행합니다. 각 항목은 독립 run_id와 증거 저장소를 사용합니다. 기존 실행 루프(Agent Loop)가 HTTP 수집 → 도구 결과 재전달 → AI 판단/검증 도구 → 판정 결과(Finding) → 개별 보고서 생성을 수행하고, 마지막에 전체 실행을 하나의 JSON·Markdown 보고서로 묶습니다. 항목별 전용 도구는 같은 ToolSpec/Finding 계약을 사용합니다. 통합 기능 자체가 XSS/BOLA/SSRF(서버가 공격자가 지정한 주소로 요청하게 하는 결함) 전용 검증기를 제공하는 것은 아닙니다.

```sh
# 승인된 로컬 대상이 18081에서 실행 중일 때 계획 파일 사용
# (오프라인 통합 흐름은 `uv run pytest tests/test_scan_integration.py`로 확인한다.)
HARNESS_REPEAT_CALL_LIMIT=7 HARNESS_MAX_STEPS=16 \
uv run run-worker --plan examples/scan-plan.json --out-dir runs/scan
```

계획 형식은 `{"requests": [{"id": "...", "check": "...", "target": "...", "task": "..."}]}`입니다. `id`는 계획 안에서 유일해야 하며 모든 필드는 비어 있지 않은 문자열입니다. `check`와 `target`은 판정 결과(Finding)와 정확하게 비교합니다. URL 표기와 쿼리 순서도 일치시켜야 합니다. 계획은 정책 가드의 허용 범위를 넓히지 않습니다. SQLi 반복 수집 한도 등 기존 실행 설정은 그대로 적용합니다.

### 공통 JSON 계약

현재 등록된 JSON 스키마는 JSON Schema Draft 2020-12를 사용합니다.

| 스키마 | 내용 |
| --- | --- |
| `schemas/plan-v1.schema.json` | 요청 계획: id/check/target/task |
| `schemas/report-v2.schema.json` | 기존 단일 실행 보고서: run/summary/findings/final_text |
| `schemas/scan-v1.schema.json` | 통합 보고서: scan_id/summary/coverage/findings/runs |

승인·평가와 리비전 조회는 공통 JSON 스키마 외에 아래 표식·계약을 씁니다. 상태가 **제안(미구현)**인 형식은 배포 스키마와 별도로 관리합니다.

| 표식·계약 | 상태 | 상세 명세 |
| --- | --- | --- |
| `base-harness-approval-workflow-rev-1` | 구현(`report/approval_validation.py`) | [승인 본문과 작업 기록](docs/engineering/settlement-approval-design.md#공개-계약과-평가-입력-접점) · [평가 인용 공급](docs/engineering/settlement-lookup-design.md#승인-원본의-평가-인용-공급) |
| `base-harness-reviewed-evidence-rev-1` | 제안(미구현) | [오프라인 평가 명세](docs/reviews/reviewed-evidence-settlement.md#게시-본문-스키마와-조회-호환) · [평가 상세](docs/engineering/settlement-assessment-design.md) |
| 이력 스키마 2, `retrospective_accounting_view.v5`, `base-harness-revision-trace-2` | 구현(`report/revision_export.py`, `report/retrospective_accounting.py`) | [공개 JSON과 이력](docs/engineering/settlement-lookup-design.md#공개-json과-이력의-저장-위치) · [상세·항목·추적·회고](docs/engineering/settlement-lookup-design.md#상세항목추적회고) · [저장·변경 계약](#정산-게시오프라인-평가-계약) |

공통 수집·보고 계층과 취약점별 planner/verifier의 경계, 실제 구현 범위와 안정성 테스트 매핑은 [`docs/engineering/day4-integration-contract.md`](docs/engineering/day4-integration-contract.md)에 정리했습니다.

기존 schema_version 2 보고서 형식을 유지하며, 통합 보고서는 별도의 `schema_version: "scan-1"`을 사용합니다. `findings`는 항목 종류와 무관하게 check, verdict, title, target, rationale, evidence, remediation, reason_code, missing_evidence, limitations, next_checks를 공유합니다. 통합 findings에는 request_id와 run_id를 추가하고 원래 판정·근거를 보존합니다.

- `coverage`: 계획 항목별 수행 결과, 판정, complete, issues. 모델이 결과 없이 종료하거나 다른 check/target을 판정하면 미완료로 표시합니다. 모델 호출 오류가 나도 다음 항목을 실행합니다.
- `runs`: 개별 실행 보고서, HTTP 원본 파일 경로, evidence_links를 보관합니다.
- `evidence_links`: `(run_id, call_id)`로 증거를 연결합니다. finding_index는 해당 실행 findings의 0부터 세는 위치이고, tool_call_line/tool_result_line/transaction_line은 JSONL(한 줄에 JSON 객체 하나씩 적는 로그 형식)의 1부터 세는 줄 번호입니다. http_extract/http_compare 증거는 로그의 요청 인자로 원본 transaction을 찾아 연결하고, source_call_id와 source_tool_call_line/source_tool_result_line에 원본 호출 위치를 남깁니다. 비교 도구는 두 원본을 각각 연결합니다. 다른 실행의 같은 call_id는 별개입니다. HTTP 원본과 성공한 Tool 호출/결과가 각각 하나씩 있어야 linked입니다. 파일 누락·잘못된 run_id·중복·실패 호출은 unresolved 또는 issues로 남습니다. 파일 기반 근거도 기록할 수 있으나, HTTP 연결이 없으면 이 웹·API 통합 보고서에서는 미완료입니다.
- `summary`: findings 개수와 판정별 개수, 계획 요청 수와 미완료 수를 제공합니다. 전체 판정은 기록된 FAIL이 있으면 FAIL, 그 외 미완료/REVIEW이면 REVIEW, 모든 요청의 판정과 증거 연결이 완료되고 PASS인 경우에만 PASS입니다. FAIL과 미완료는 동시에 존재할 수 있습니다. 증거 연결 검사는 취약점의 의미를 다시 판정하지 않습니다.

산출물은 `<out>/<scan_id>/`에 개별 실행의 이벤트·HTTP JSONL·JSON/Markdown과 `<scan_id>.scan.json`, `<scan_id>.scan.md`로 저장합니다. 경로와 줄 번호로 HTTP 원본과 이벤트를 찾을 수 있습니다. HTTP 내보내기는 기존 자격 증명 마스킹을 유지합니다. 전체 폴더를 옮기면 절대 경로가 기존 위치를 가리키므로 함께 관리해야 합니다.

CLI 종료 코드: 전체 실행·연결 완료 0(취약점 FAIL도 포함), 미완료 항목 존재 1, 계획·설정·파일 오류 2. 취약점 유무는 summary.verdict로 판단합니다. 파일시스템 오류는 명시적으로 실패하며 기존에 생성한 개별 산출물은 남습니다.

같은 항목의 판정이 여러 번 기록되면 원본을 임의로 삭제하거나 합치지 않습니다. summary의 판정별 개수는 요청 수가 아니라 판정 결과(Finding) 수입니다. 실행 지시에는 검증 도구의 판정을 중복 기록하지 않고, 헤더 부재처럼 인용할 원문이 없는 관찰은 메모(note)에 설명하도록 명시합니다.

초기 검증 시점에는 pytest 263개와 린트가 통과했습니다. 실제 HTTP + ScriptedClient로 SQLi·보안 헤더의 통합 보고서, 스키마 검증, 서로 다른 실행의 동일 call_id 격리, 파일/증거 누락, 모델 오류 후 다음 항목 실행, 계획 불일치, 미등록 판정과 CLI 실행을 확인했습니다. 실제 Basalt 모델 검증에서는 인용 오류를 반복하다 max_steps에 도달한 실행도 미완료로 보고되는 것을 확인했습니다. 모델의 자유로운 도구 선택은 실행마다 같은 경로를 보장하지 않으므로 보고서에서 coverage/issues를 함께 확인합니다.

실제 Basalt 최종 수집본 `8a1676ac4e154154aa82cf72429a31ba`는 SQLi/보안 헤더 각 FAIL 1건입니다. 파생 증거 연결 개선 후 같은 원본 로그와 HTTP 파일로 보고서를 다시 생성해 미완료 0, 모든 증거 연결 및 scan-1 스키마 검증을 확인했습니다. 다시 생성한 보고서는 `runs/scan-step4-live/8a1676ac4e154154aa82cf72429a31ba/relinked/`에 있습니다. 이는 새 AI 실행이 아니라 실제 수집 산출물의 재보고이며, 원래 실행 보고서는 보존했습니다.

## Model-driven planner and iterative engine

- **한 번에 계획하는 플래너:** `Harness.run_planned(objective)`(그리고 `Harness.plan` / `Harness.run_plan`)는 역할별 전문 프롬프트, 제한된 도구, 한도 있는 루프로 검증된 독립 작업을 만듭니다.
- **반복 엔진과 UI용 관리자:** `Harness.run_iterative(spec)`과 `Harness.create_manager()`는 유한 예산(`RunConstraints`), 한도 있는 동시성(`max_concurrency`), 협력적 취소(`CancellationToken`), 무진전 보호(`max_no_progress_rounds`)로 `Planner -> Intent Workers -> State Feedback -> Planner` 라운드를 실행합니다. 플래너와 워커의 도구 실행은 정책 가드를 거치며, `ExplorationState` / `VulnerabilityRecord` / `EvidenceSnapshot`은 분리됩니다. `EngineEvent` 스트림은 커서 페이지로 조회합니다(`RunManager.get_events`).

```mermaid
flowchart LR
    OBJ["ObjectiveSpec / ScopeSpec / RunConstraints"] --> RM["RunManager (UI-ready lifecycle, snapshots, cursor events)"]
    RM --> EE["ExplorationEngine (rounds, budgets, max_concurrency, cancel, no-progress)"]
    EE --> PD["Planner.decide (+ optional policy-guarded planner_tools)"]
    PD -->|IntentTask batch| WRK["Bounded Workers (RestrictedCatalog + RestrictedExecutor + AgentLoop)"]
    WRK --> ST["ExplorationState + VulnerabilityRecord + EvidenceSnapshot"]
    ST --> PD
```

전체 목표(대상)와 실제 구현을 그린 Mermaid(텍스트로 흐름도를 그리는 문법) 다이어그램, 공개 계약, 기본값, 확장 프로토콜(`VulnerabilityRevalidator`, `RunExporter`), 한계(데몬 스레드 도구 타임아웃과 협력적 취소 포함)는 [docs/runtime/planner.md](docs/runtime/planner.md)를 봅니다. 실행 한도 의미(예산, 시간 자르기, 결과, 종료 코드)는 [docs/runtime/execution-limits.md](docs/runtime/execution-limits.md)에 정의합니다. 점검 권한이 있는 본인 대상을 실제 모델로 점검하는 플래너 라운드는 `uv run python examples/03_planner/planner_rounds.py --target URL --provider-file providers/<name>.json`으로 실행합니다([examples/README.md](examples/README.md) 참고). `RunManager` HTTP/SSE(서버가 응답 하나로 이벤트를 계속 보내는 방식) 흐름은 [docs/api/server.md](docs/api/server.md)와 유지보수자 수용 검증 CLI에서 다룹니다.

HTTPS 프록시는 CONNECT(프록시 터널 연결)의 TLS(HTTPS 암호화 연결)를 종료해 HTTP와 같은 요청별 정책 검사, 민감정보 마스킹, 트래픽 기록을 적용합니다. 공용 HTTP 도구는 실행 중인 프록시 인스턴스의 임시 CA(인증서 발급 기관)를 자동으로 신뢰합니다. 외부 클라이언트는 `proxy.ca_file`을 신뢰 저장소에 추가하거나 Python에서 `httpx.Client(proxy=proxy.proxy_url, verify=proxy.client_ssl_context())`를 사용합니다. CA는 프록시 인스턴스마다 생성되고 종료 시 삭제됩니다. 원격 HTTPS 서버의 인증서는 계속 검증하며, 사설 CA 서버는 `ProxyConfig(upstream_ca_file="ca.pem")`으로 지정합니다.

## 라이선스

- **하네스 본체** (`src/base_harness/`, `tests/`, `docs/`, `experiments/`, `examples/`, `prompts/` 등): **All Rights Reserved (열람 전용)** — 코드 검토 및 포트폴리오 열람 목적에 한해서만 공개됩니다. 사전 서면 허가 없는 사용·복제·수정·재배포·상업적 이용 및 특허 실시권은 부여되지 않습니다. ([LICENSE](LICENSE))
- **서드파티 파생 UI** (`artex-web/`): Artex KO Plus / ARTEX 파생물로 기존 상류 라이선스(**AGPL-3.0** 및 내장 MIT 고지)가 그대로 적용됩니다. ([artex-web/NOTICE.md](artex-web/NOTICE.md), [artex-web/LICENSE-ARTEX](artex-web/LICENSE-ARTEX))
