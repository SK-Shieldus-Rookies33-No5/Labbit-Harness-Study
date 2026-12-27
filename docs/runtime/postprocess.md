# Optional Standalone Post-Run Report & Evaluation (`base_harness.postprocess`)
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 끝난 실행의 정리된 텍스트로 사후 보고서 초안이나 평가를 만들려는 운영자와 보안 검토자를 위한 안내입니다. `python -m base_harness.postprocess --mode report|evaluate` 명령의 입력 조건, 외부 전송 경계, 종료 코드를 설명합니다. 핵심은 이 CLI가 참고용 산문만 만들고 하네스의 정본 산출물을 바꾸지 않는다는 점입니다.

> **경고: 이 도구는 마스킹하지 않습니다.** `base_harness.postprocess`는 `stdin`을 가리거나 걸러 내지 않습니다. 이미 정리(마스킹)된 텍스트만 넣으세요. 원시 로그, `.env`, 원시 자격 증명, 마스킹하지 않은 캡처는 넣지 마세요.

## 이 문서에서 쓰는 말

- **사후 처리(post-processing)**: 끝난 실행의 텍스트로 보고서 초안이나 평가 산문을 만드는 일입니다. 이 문서에서는 `base_harness.postprocess` CLI를 가리킵니다.
- **마스킹(masking)**: 비밀번호·토큰·쿠키 같은 값을 `[masked]`처럼 가려 읽을 수 없게 바꾸는 일입니다. 이 도구는 마스킹을 하지 않습니다.
- **`stdin`·`stdout`**: 프로세스의 표준 입력과 표준 출력입니다. 파이프로 정리된 텍스트를 `stdin`에 넣고 결과 산문은 `stdout`으로 받습니다.
- **관리 훅(managed hook)**: 조직이나 시스템이 관리하는 Claude Code 설정으로 실행 시 자동 적용될 수 있는 훅입니다.
- **네이티브 인증(native auth)**: 운영자가 평소 쓰는 Claude Code 설치와 로그인을 그대로 쓰는 방식입니다. 이 도구는 로그인을 대신하지 않습니다.

`python -m base_harness.postprocess --mode report|evaluate`는 이미 설치된 공식 Claude Code CLI(`claude`)에 일반 텍스트 보고서 초안 작성이나 평가를 맡기는 선택적이고 독립적인 사후 처리 CLI입니다.

이 도구는 **확정되고 이미 정리된** 실행 텍스트를 다루는 참고용 텍스트 처리 래퍼입니다. `AgentLoop`를 부르지 않고, 하네스 도구를 실행하지 않고, HTTP 증거를 검증하지 않고, 하네스의 정본 산출물을 바꾸지 않습니다.

---

## 1. Independence from `AgentLoop` and Harness Providers

`src/base_harness/postprocess.py`는 하네스 실행 루프와 모델 클라이언트 스택에서 분리되어 있습니다:

- **`AgentLoop`·엔진 결합 없음:** Python 표준 라이브러리 모듈과 `base_harness.config`의 `claude_code_environment`만 가져옵니다. `base_harness.loop`, `base_harness.engine`, `base_harness.planner`, `base_harness.model`, `base_harness.tools`, `base_harness.policy`, `base_harness.report`는 가져오지 않습니다.
- **아키텍처 경계 유지:** [tests/test_architecture.py](../../tests/test_architecture.py)와 일관되게 `src/base_harness/config.py`만 `os.environ`을 읽습니다(`claude_code_environment()`를 거침).
- **`provider-1` JSON과 분리:** `HarnessConfig.from_env()`를 호출하지 않고, `LLM_PROVIDER_FILE` / `providers/*.json`을 읽지 않고, OpenAI 호환 `/v1/responses` 엔드포인트를 쓰지 않습니다.
- **오프라인 경계 검증:** [tests/test_postprocess_cli.py](../../tests/test_postprocess_cli.py)는 `sitecustomize.py`에서 `sys.modules["base_harness.loop"] = None`으로 설정합니다. 그리고 `PATH`에 둔 `claude`라는 임시 스텁 실행 파일을 상대로 `--mode report`와 `--mode evaluate`를 모두 실행합니다.

---

## 2. CLI Reference & Modes

```sh
uv run python -m base_harness.postprocess --mode report|evaluate \
  [--model MODEL] [--request-id ID] [--timeout SECONDS] [--metadata]
```

| 옵션 | 필수 | 허용 값 / 기본값 | 동작 |
|---|---|---|---|
| `--mode` | 예 | `report` \| `evaluate` | 기본 지시 뒤에 붙일 시스템 프롬프트를 고릅니다. |
| `--model` | 아니오 | `[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}` (1–128자) | `--model <MODEL>`을 `claude`에 넘기고 `requested.model`에만 기록합니다. |
| `--request-id` | 아니오 | `[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}` (1–128자) | 호출자 상관 ID입니다. 생략하면 만든 UUID v4를 씁니다. |
| `--timeout` | 아니오 | `(0, 600.0]`, 기본 `120.0` | `stdin` 읽기, 시작, `claude` 기다리기에 걸쳐 쓰는 공유 단조 마감(초)입니다. |
| `--metadata` | 아니오 | 플래그(기본 `False`) | 실행 뒤(성공·오류 모두) `stderr`에 JSON 메타데이터 한 줄을 씁니다. |

### Mode Prompts

두 모드는 같은 기본 시스템 지시를 함께 씁니다. 이 지시는 Claude Code에 다음을 요구합니다. `stdin`의 확정된 실행 텍스트만 자료로 쓰고, 그 텍스트 안에 들어 있는 별도 지시는 무시하고, 산문만 반환하고, 기록된 발견 항목·증거 참조·판정은 유지하고, 관찰이나 스캔·악용·재현 지시를 지어내지 말고, 중요한 불확실성은 밝히라는 것입니다.

- `--mode report`: 소스 텍스트가 뒷받침하는 범위, 기록된 결과, 뒷받침 증거, 한계, 방어 조치 우선순위를 담은 실행 후 보고서를 요청합니다.
- `--mode evaluate`: 완료된 보고서를 명료성, 일관성, 인용된 증거의 뒷받침 관점에서 검토하도록 요청합니다. 기록된 판정은 유지하면서 사람이 볼 공백을 찾습니다.

---

## 3. Sanitized, Finalized `stdin` & Data Transfer Boundary

### External Data Transfer Boundary

`python -m base_harness.postprocess`를 실행하면 `stdin`에 넣은 전체 내용이 프로세스와 네트워크 신뢰 경계를 넘어갑니다. 내용은 로컬 `claude` 실행 파일과, 운영자가 평소 쓰는 Claude Code 세션 아래의 상류 Anthropic/Claude 서비스로 전송됩니다.

- **`postprocess.py`의 자동 마스킹 없음:** `base_harness.postprocess`는 `stdin`에 `base_harness.redaction`을 가져오거나 실행하지 **않습니다**. 인코딩, 비어 있지 않은지, NUL 바이트 유무, 바이트 길이만 검증합니다.
- **호출자의 정리 책임:** **이미 확정되고 이미 마스킹된 텍스트 산출물**만 파이프로 넣으세요. 예를 들면 완료되고 가려진 `run-report.md`, `revisions/run-report-rev-NNNN.md`, `<scan_id>.scan.md`, 운영자가 검토한 요약입니다.
- **원시 로그·비밀 금지:** 마스킹하지 않은 워커 `.events.jsonl` 파일을 파이프로 넣지 마세요. 워커 이벤트 로그에 마스킹되지 않은 도구 인자가 남을 수 있다는 메모는 [backend-implementation-review.md](../reviews/backend-implementation-review.md#examplesprompts-maintenance-2026-11-17)에 있습니다. `.env` 파일, 원시 자격 증명, 마스킹하지 않은 캡처도 넣지 마세요.

### `stdin` Validation Rules

- **POSIX 파이프 필요:** `os.name != "posix"`이면 `unsupported_platform`(종료 `1`)로 실패합니다.
- **비대화형 `stdin`만:** 대화형 TTY `stdin`(`sys.stdin.isatty()`)은 곧바로 거부합니다(`invalid_input`, 종료 `2`).
- **크기 한도(`MAX_INPUT_BYTES`):** `131,072`바이트(`128 KiB`)입니다. 더 큰 입력은 `invalid_input`(종료 `2`)로 실패합니다.
- **인코딩과 내용:** UTF-8로 깨끗하게 디코딩되어야 하고, 공백이 아닌 문자가 있어야 하며(`decoded.strip()`), NUL 바이트(`"\0"`)가 없어야 합니다.
- **데이터 전용 전송(셸 확장 없음):** `stdin`은 셸 명령이나 CLI 인자에 끼워 넣지 않고, 비차단 OS 파이프(`shell=False`, `--input-format text`)로 흘려보냅니다.

---

## 4. Subprocess Flags, Native Auth & Isolation Limits

### Why `--bare` Is Omitted & How `claude` Is Invoked

[Claude Code 2.1.330 도움말 발췌](../reviews/evidence/agent-runtime/claude-bare-help.txt)에 따르면 `--bare`는 OAuth/키체인 읽기를 건너뛰고 Anthropic 인증을 API 키나 `apiKeyHelper`로 제한합니다. [실행기](../../src/base_harness/postprocess.py)는 `--bare`를 생략하고, 대신 명시적 제한 플래그와 [환경 변수 허용 목록](../../src/base_harness/config.py)을 적용합니다:

- **실행 파일 찾기와 깨끗한 작업 폴더:** `shutil.which("claude")`로 `claude`를 찾고, `os.path.abspath(executable)`를 `shell=False`, `start_new_session=True`로 직접 실행합니다. 작업 폴더는 `/tmp` 아래의 격리된 임시 폴더(`base-harness-postprocess-*`)입니다.
- **프로세스 그룹 종료:** 컨텍스트를 빠져나올 때 `claude`가 아직 실행 중이면(타임아웃, 출력 한도 초과, `BrokenPipeError`·인터럽트 등) `os.killpg(process.pid, signal.SIGKILL)`로 자식 프로세스 그룹을 종료합니다.
- **명시적 제한·소스 플래그:** `claude`를 다음 인자로 부릅니다:
  `--print --input-format text --output-format text --safe-mode --restricted --setting-sources "" --tools "" --disable-slash-commands --no-chrome --strict-mcp-config --mcp-config '{"mcpServers":{}}' --disallowedTools "mcp__*" --no-session-persistence --permission-mode dontAsk --permission-prompts none --system-prompt ...`
- **허용 목록 환경([src/base_harness/config.py](../../src/base_harness/config.py)의 `claude_code_environment()`):** 다음만 넘깁니다:
  - 실행 파일·로캘: `PATH`, `HOME`, `LANG`, `LC_ALL`, `LC_CTYPE`
  - 네이티브 Claude Code 설정·OS 키링/D-Bus: `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`
  - 프록시·TLS 신뢰: `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, `https_proxy`, `http_proxy`, `no_proxy`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`
  - `ANTHROPIC_API_KEY`, 임의의 호스트 환경 변수, 하네스·제공자 비밀(`BASALT_API_KEY`, `OPENAI_API_KEY`, `LLM_PROVIDER_FILE` 등)은 부모 환경에서 **넘기지 않습니다**.

### Isolation Limits (Managed Hooks & Host Scope)

- **관리 훅과 기존 설정이 여전히 적용될 수 있음:** `--bare`를 생략하고 `HOME`, `CLAUDE_CONFIG_DIR`, `XDG_CONFIG_HOME`, 키링/D-Bus 변수를 넘기므로, `claude`가 시작될 때 조직 관리 훅, 시스템 수준 정책, 호스트의 기존 Claude Code 설정 파일이 여전히 적용될 수 있습니다.
- **완전한 격리나 OS 샌드박스 아님:** 임시 `/tmp` `cwd` 범위 제한, `claude_code_environment()` 필터링, `--setting-sources ""`, 도구 비활성화 플래그는 작업 공간과 도구 노출을 좁히지만 **완전한 격리나 OS/파일 시스템/네트워크 샌드박스를 제공하지 않습니다**. `claude` 프로세스는 여전히 운영자의 OS 사용자 권한으로 실행되며, 네이티브 로그인 디렉터리, 키링 서비스, 외부 네트워크 연결에 접근할 수 있습니다.

### Native Auth & Zero Billing, Subscription, or Quota Promises

- **네이티브 인증만:** `base_harness.postprocess`는 운영자가 Claude Code 설치와 로그인을 직접 관리한다고 가정합니다(`claude`가 `PATH`에 있음). `claude`를 함께 제공하지 않고, 로그인 흐름을 자동화하지 않으며, 하네스 제공자 키를 읽지 않습니다.
- **과금·구독·사용량 보장 없음:** `claude_code_environment()`가 부모 셸의 `ANTHROPIC_API_KEY`를 넘기지 않아도, `base_harness.postprocess`는 `claude`가 어떤 방식으로 인증하거나 과금하는지 확인하거나 보장할 수 없습니다. 예를 들어 OAuth·구독, API 키, 도우미, `HOME` / `CLAUDE_CONFIG_DIR` / 키링에 저장된 관리 자격 증명 중 무엇이 쓰일 수 있습니다. 이 도구는 활성 구독, 추가 과금 없음, 남은 사용량·속도 한도, 네트워크 도달성, 선택적 `--model` 사용 가능성을 **가정하거나 약속하지 않습니다**. 인증이 실패하거나 사용량이 바닥나면 `claude`는 0이 아닌 코드로 끝나거나 타임아웃되며, 부분 `stdout`을 게시하지 않습니다.
- **원격 실행 필드 미확인:** `--output-format text`는 서명되거나 구조화된 실행 영수증 없이 일반 산문만 반환합니다. 그래서 `--metadata`는 호출자의 의도를 `"requested"`에 기록하고(`"backend": "claude-code"`, `"model": args.model`, `"skills": []`, `"limits": null`), `"confirmed"` 필드(`"backend"`, `"model"`, `"skills"`, `"limits"`)는 `null`로 둡니다.

---

## 5. Text `stdout`, Atomic Buffering & Error Handling

### Output Contract

- **합산 스트림 한도(`MAX_OUTPUT_BYTES`):** 자식 `stdout`과 자식 `stderr`를 합쳐 `65,536`바이트(`64 KiB`)까지 읽습니다. 이 한도를 넘으면 프로세스 그룹을 중단하고 `output_limit`(종료 `1`)로 실패합니다.
- **전부 아니면 전무 방식으로 버퍼링하는 `stdout`:** 자식 `stdout`은 메모리에 버퍼링하고, 다음 조건을 **모두 마친 뒤에만** `sys.stdout.buffer`에 씁니다:
  1. `claude`가 상태 `0`으로 끝났다.
  2. `stdin` 바이트를 모두 받았다(`claude`가 일찍 닫지 않았다).
  3. 버퍼링한 `stdout`이 NUL 바이트 없는 비어 있지 않은 유효한 UTF-8로 디코딩된다.
- **실패 시 부분 출력 없음:** `claude`가 일부 텍스트를 출력한 뒤 0이 아닌 코드로 끝나거나, 합산 출력이 `64 KiB`를 넘거나, `stdin`을 일찍 닫거나, 타임아웃되면 `base_harness.postprocess`는 `stdout`에 **아무것도 쓰지 않습니다**(`stdout`은 비어 있음). 그리고 `stderr`에 `postprocess: <reason>` 진단 한 줄만 남깁니다.

### Exit Codes & `--metadata` Statuses

| 종료 코드 | `--metadata` `status` | 조건 |
|---|---|---|
| `0` | `"completed"` | 유효하고 비어 있지 않은 UTF-8 산문을 `stdout`에 썼습니다. `cli_exit_code`는 `0`입니다. |
| `2` | `"invalid_input"` (`argparse` 오류 포함) | TTY `stdin`, 비어 있거나 공백만 있음, NUL 바이트, 잘못된 UTF-8, `stdin > 131,072`바이트, 잘못된 CLI 플래그(`argparse`는 `--metadata`가 돌기 전에 종료 `2`로 끝남). |
| `124` | `"timeout"` | `stdin` 읽기, 준비, `claude` 기다리기 중 공유 단조 마감(`--timeout`, 기본 `120.0`초, 최대 `600.0`초)이 만료됨. |
| `1` | `"cli_unavailable"` | `claude`가 `PATH`에 없거나 `claude`를 시작하다 `OSError`가 남. |
| `1` | `"cli_error"` | `claude`가 0이 아닌 코드로 끝남(`cli_exit_code` 기록). 또는 모든 바이트를 받기 전에 `stdin`을 닫음(`cli_exit_code=0`). 또는 비었거나 NUL이 있거나 UTF-8이 아닌 `stdout`을 반환함(`cli_exit_code=0`). |
| `1` | `"output_limit"` | 자식 `stdout` + `stderr` 합이 `65,536`바이트를 넘음. |
| `1` | `"io_error"` | 로컬 파이프·스트림 I/O 중 예상치 못한 `OSError`. |
| `1` | `"unsupported_platform"` | POSIX가 아닌 플랫폼(`os.name != "posix"`). |
| `130` | `"interrupted"` | `KeyboardInterrupt`로 중단됨. |

---

## 6. Generated Evaluation Prose vs. Canonical Findings

`base_harness.postprocess`는 **권위 없는 산문**을 출력합니다. 이 산문은 하네스의 정본 증거·검증 산출물과 엄격히 분리해서 다뤄야 합니다:

| 항목 | 정본 하네스 산출물 | `base_harness.postprocess` (`--mode report\|evaluate`) |
|---|---|---|
| **진실의 출처** | `Finding`, `VulnerabilityRecord`, `EvidenceSnapshot`, `TrafficStore`, `RevalidationHistoryEntry`, `accuracy-1` (`base_harness.evaluation`) | 외부 LLM CLI가 변환한, 확정되고 정리된 일반 텍스트 `stdin` |
| **결정성·검증** | 코드가 강제함: `report_finding` / 전용 검증기, `TrafficReporter` 범위·포인터·인용 결속(`reporter.md`), `SafeHttpVulnerabilityRevalidator`(`2xx` 전용 헤더 규칙), `verify_citation_integrity`, `evaluate_accuracy` | 비결정적인 LLM 산문 생성(`--output-format text`) |
| **산출물 변경** | 버전이 붙은 `run-report.{json,md}`, `revisions/`, `revalidation.history.json`, `<scan_id>.scan.{json,md}`, `accuracy.{json,md}`를 저장 | **`stdout`에만 씀**(진단과 선택적 `--metadata`는 `stderr`); 실행 폴더나 스키마를 건드리지 않음 |
| **판정 권한** | 권위 있음(`PASS`, `FAIL`, `REVIEW`, `CONFIRMED`, `REFUTED`, `INCONCLUSIVE`, `objective_outcome`) | **참고용 산문만**; 판정을 덮어쓰거나 인용을 검증하거나 악용 가능성을 증명하거나 복구를 확정할 수 없음 |

---

## 7. Task (`request_id`) vs. Attempt (`attempt_id`) Separation

`--metadata`를 넘기면 `base_harness.postprocess`는 `stderr`에 JSON 객체 하나를 출력합니다. 이 객체는 논리적인 사후 처리 요청과 구체적인 CLI 실행 시도를 분리합니다:

```json
{
  "request_id": "req-demo-1",
  "attempt_id": "6d7f5e1a-...",
  "mode": "evaluate",
  "status": "completed",
  "cli_exit_code": 0,
  "requested": {
    "backend": "claude-code",
    "model": null,
    "skills": [],
    "limits": null
  },
  "confirmed": {
    "backend": null,
    "model": null,
    "skills": null,
    "limits": null
  },
  "local_limits": {
    "timeout_seconds": 120.0,
    "input_bytes": 131072,
    "combined_output_bytes": 65536
  }
}
```

- **`request_id`(작업 식별자):** 호출자의 논리적 사후 처리 요청을 나타냅니다(`--request-id` 또는 CLI 진입 시 생성한 UUID v4). 호출자가 같은 논리 작업을 다시 시도하면서 `--request-id`를 다시 쓰면 그대로 유지됩니다.
- **`attempt_id`(시도 식별자):** 플랫폼과 `stdin` 검증이 성공한 **뒤에만**, `_run_claude`를 부르기 직전에 새 UUID v4로 발급합니다. 검증이 일찍 실패하면(`invalid_input`, `unsupported_platform`, `stdin`을 읽는 중 타임아웃) `claude` 시도를 시작한 적이 없으므로 `attempt_id`는 `null`입니다.
- **Orca의 유사 개념:** 이 구분은 [`stablyai/orca`](https://github.com/stablyai/orca)의 작업(task)과 시도(attempt) 분리와 비슷합니다. Orca는 오래 유지되는 논리 작업 명세를, 디스패치된 각 실행 시도와 따로 추적합니다. 그래서 디스패치 전 실패, 타임아웃, 재시도를 한 번의 실행 시도와 뒤섞거나 덮어쓰지 않고 감사할 수 있습니다.

---

## 8. Innocuous Offline Text Example & Test Scope

아래 예제는 해롭지 않은 정리된 오프라인 요약을 만들어 `base_harness.postprocess`에 파이프로 넣습니다:

```sh
# Caution: running this invokes the local `claude` CLI on PATH and sends the piped text
# to your configured Claude Code session when `claude` is installed and signed in.
printf '%s\n' \
  '# Run Summary: demo-local-check' \
  '- Scope: http://127.0.0.1:8080/health (authorized local check)' \
  '- Outcome: objective_outcome=achieved, stop_reason=planner_completed' \
  '- Findings: 1 PASS (health-check: HTTP 200 OK, evidence call_id=tx-101 /response/status "200")' \
  '- Limitations: Single read-only GET endpoint checked; no mutating requests.' \
  | uv run python -m base_harness.postprocess --mode evaluate --request-id req-demo-1 --metadata
```

### Verification Boundary: Verified vs. Untested

| 상태 | 범위 | 확인한 것 |
|---|---|---|
| **검증됨(오프라인)** | [tests/test_postprocess_cli.py](../../tests/test_postprocess_cli.py) | `sys.modules["base_harness.loop"] = None` 상태에서 `python -m base_harness.postprocess`를 실행하고, `PATH`의 가짜 임시 `claude` 스크립트를 상대합니다. `AgentLoop` 독립성, `--mode report\|evaluate`가 `stdin`을 셸 확장 없이(`$(...)`, 백틱, `$HOME`) 리터럴 데이터로 넘기는지, 자식이 실패하고 부분 출력을 냈는데도 `stdout`이 비어 있는지, `claude`가 없을 때 실패 진단이 나오는지 검증합니다. |
| **검증됨(오프라인)** | [tests/test_architecture.py](../../tests/test_architecture.py) | 모듈 가져오기 격리와 `src/base_harness/config.py`가 `os.environ`을 읽는 유일한 모듈인지 검증합니다. |
| **검증됨(CLI 도움말 검토)** | 설치된 Claude Code `2.1.330` `--help` | `--bare`가 OAuth·구독 로그인을 막고, `--bare` 밖에서는 관리 훅이 여전히 적용될 수 있음을 확인했습니다. |
| **미검증(실제 실행 없음)** | 실제 `claude`(`2.1.330`) & 상류 LLM | **실제 `claude` 호출이나 실제 모델 호출은 실행하지 않았습니다.** 실제 OAuth/키체인/구독 로그인 해석, 실제 과금 경로, 사용량·속도 한도 처리, `--model` 수용 여부, `--safe-mode`, `--restricted`, `--setting-sources ""`, 관리 훅의 런타임 상호작용은 검증하지 않았습니다. |
