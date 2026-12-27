# End-to-End Backend Acceptance Example & Test Guide

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

> 이 문서는 백엔드 인수 시험을 돌리거나 백엔드 실행 흐름을 재현하려는 유지보수자와 개발자를 위한 안내입니다. 핵심은 지금 실행할 명령과 과거에 관측한 기록을 구분해 읽는 것입니다.

처음에는 [1. Quickstart Commands](#1-quickstart-commands)의 오프라인 인수 시험부터 실행합니다. 실제 제공자 모델을 쓰는 시험은 `--live` 스모크로 따로 다룹니다. 3절과 4절은 과거 실행 기록과 남은 한계이므로, 현재 동작은 1절과 2절을 봅니다.

## 이 문서에서 쓰는 말

- **스모크 시험**: 전체 기능을 조금씩만 써서 처음부터 끝까지 연결이 도는지 빠르게 확인하는 작은 시험입니다.
- **오프라인과 라이브**: 오프라인 시험은 가짜 모델과 로컬 시험 대상으로 같은 결과를 검증합니다. 라이브는 실제 제공자 모델과 새 시험 대상을 쓰며, 스크립트 시험이 통과해도 라이브 동작이 보장되지는 않습니다.
- **루프백**: 이 컴퓨터 안에서만 통하는 주소(`127.0.0.1`)로 통신하는 것을 뜻합니다.
- **목표 달성과 실행 완료**: 실행이 끝났다는 것(`status="completed"`)과 목표를 실제로 달성했다는 것(`objective_completed=True`)은 다릅니다.
- **증거 ZIP**: 마스킹된 증거 스냅샷, 취약점 목록, 파일별 SHA-256을 담은 `manifest.json`을 묶은 ZIP입니다.

`tests/support/backend_acceptance.py`(유지보수자용 인수 시험 CLI, 삭제된 `examples/run_backend.py`에서 옮김)와 `tests/test_backend_e2e.py`는 `base-harness` 백엔드 실행 흐름이 어떻게 동작하는지 보여 주고 검증합니다. 두 시험은 외부 네트워크 없이, 격리된 로컬 루프백 HTTP 가상 서버(`SyntheticBackendServer`)를 대상으로 돕니다. 사용자가 직접 쓰는 단계별 스크립트(HTTP 도구, 프록시 증거, 플래너 라운드, 보고 흐름. 실제 API와 사용자가 권한을 확인한 대상을 쓰며, 함께 들어 있는 서버나 가짜 모델은 없음)는 [`examples/README.md`](../../examples/README.md)를 봅니다.

---

## 1. Quickstart Commands

### Deterministic Offline Acceptance (Default)

`SyntheticBackendServer`(`127.0.0.1:0`)를 상대로 오프라인 모델 `BackendAcceptanceOfflineModel`을 써서 전체 다중 라운드 흐름을 끝까지 실행합니다. 외부 LLM이나 네트워크에 의존하지 않습니다.

```sh
uv run python tests/support/backend_acceptance.py --out-dir /tmp/harness-backend-demo
```

종료 코드 `0`으로 끝나고, 검증 요약 JSON을 표준 출력에 찍습니다.

### Bounded Live-Provider Smoke (`--live`)

엄격한 `provider-1` JSON 파일 하나를 읽고(비밀값은 출력하지 않음), **로컬 루프백 `SyntheticBackendServer`에만 한정해** 한도가 있는 라이브 모델 실행을 돌립니다. 예산은 플래너 라운드 4회와 전체 인텐트 3개까지입니다(`max_rounds=4`, `max_intents_per_round=1`, `max_total_intents=3`, `max_total_steps=20`, `max_total_tool_calls=16`, `LoopLimits(max_steps=6, max_tool_calls=6)`, `total_deadline_s=180.0`). 작업 라운드 두 번이 지나도 라운드 3의 `planner_completed`에 쓸 여유가 남도록 잡았습니다.

```sh
uv run python tests/support/backend_acceptance.py --live --provider-file providers/basalt.json --out-dir /tmp/harness-backend-live
# or select the file through the environment instead of the flag:
LLM_PROVIDER_FILE=providers/basalt.json uv run python tests/support/backend_acceptance.py --live
```

**제공자 선택 우선순위**(대체 없음, 디렉터리 탐색 없음):

1. `--provider-file PATH` (아래 모든 방법보다 우선합니다. 충돌하는 `LLM_PROVIDER_FILE`도 이깁니다.)
2. 프로세스 환경(또는 `.env`)의 `LLM_PROVIDER_FILE`
3. 위 둘 다 없으면 `live_status="unavailable"`과 사유 `no model provider file selected: ...`를 냅니다.

상대 경로는 현재 작업 디렉터리를 기준으로 해석합니다. 파일은 라이브러리(`HarnessConfig.from_env(provider_file=...)`)만 읽습니다. API 키는 `api_key_env`가 가리키는 환경변수에서 가져옵니다(프로세스 환경 먼저, 그다음 `.env`). `ConfigError`가 나면(잘못된 JSON, 중복 키, 리터럴 `api_key`, 키 환경변수 누락, 값이 비어 있지 않은 옛 `LLM_BASE_URL`/`LLM_MODEL`/... 모델 변수) 그 사유와 함께 `live_status="unavailable"`로 보고합니다. 그 밖의 값은 보지 않습니다. `spark-vllm-27b.json`도, `.env`의 모델 값도 사용하지 않습니다.

**라이브 스모크 상한**(`LIVE_SMOKE_CAPS`, 읽은 파일 위에 `dataclasses.replace`로 적용): `timeout_s=min(file, 45)`, `max_output_tokens=min(file, 2048)`, `reasoning.effort="none"`, `max_retries=0`. `base_url`, `model`, `temperature`와 키는 파일에서 가져옵니다. 결과의 `provider.file_config`에는 파일 값이, `provider.effective_config`에는 상한을 적용한 값이 들어갑니다(`planner_response_format="json_object"`, `worker_response_format="none"` 포함).

`live_status="ok"`가 되려면 다음 조건을 모두 만족해야 합니다.

- `planner_completed=True` (`status="completed"`, `stop_reason="planner_completed"`)
- `round2_feedback_with_prior_summaries=True`
- `second_endpoint_observed=True` (라운드 2 이상에서 허용된 루프백 `/api/items` 또는 `/api/legacy`가 프록시를 거쳐 관측됨)
- `multi_round_feedback_verified=True`
- `traffic.secrets_masked=True`와 `server.secrets_masked=True`가 모두 참

`max_total_intents` 같은 예산 때문에 멈추면 `live_status="incomplete:<stop_reason>"`으로 보고하고 종료 코드 `1`로 끝냅니다. 탐색은 통과했지만 확인한 출력 어딘가에 시험용 비밀값이 나타나면 `live_status="failed:secrets_not_masked"`로 보고하고 종료 코드 `1`로 끝냅니다. `server.secrets_masked`는 결과, 산출물, 트래픽, 보고서, 재검증과 이벤트 응답, SSE 스트림, Markdown/JSON/CSV 내보내기, 증거 ZIP 안 모든 구성원의 디코딩한 내용을 대상으로 계산합니다.

### Integrated Acceptance Tests & Lint

```sh
uv run pytest -v tests/test_backend_e2e.py
uv run ruff check tests/support/backend_acceptance.py tests/test_backend_e2e.py
```

시험은 실제 `.env`에서 제공자 선택을 격리합니다. `load_dotenv`를 스텁으로 바꾸고 `LLM_PROVIDER_FILE`과 옛 `LLM_*` 모델 변수를 지웁니다.

---

## 2. End-to-End Architecture & Native Seams Verified

```text
SyntheticBackendServer (127.0.0.1:0, /, /api/items?id=1, /api/legacy?id=1)
  <-- HttpForwardProxy (internal x-harness-* headers stripped before upstream)
    <-- Harness(config, use_http_proxy=True).create_manager(...)
      <-- LocalRunServer (127.0.0.1:0)
        ├── POST /runs -> ExplorationEngine (Planner + AgentLoop workers)
        ├── TrafficStore (run_dir/traffic.sqlite3, source="proxy", secret-masked)
        ├── RunManager.update_report / POST /runs/{id}/report -> EvidenceSnapshot & report history
        ├── fixture.set_remediated(True) -> RunManager.revalidate_run / POST /runs/{id}/revalidate
        └── GET /runs/{id}/{traffic,results,artifacts,events,events/stream}
            GET /runs/{id}/exports/{markdown,json,csv,evidence_zip}
```

### Native Manager Wiring (Zero Fallback Patches)

- `Harness(..., use_http_proxy=True)`와 `Harness.create_manager(..., exporter=DefaultRunExporter(), use_http_proxy=True)`(`src/base_harness/app.py`)는 `search_traffic`, `update_report`, `revalidate_run`, `on_run_complete`, `on_run_cleanup`을 기본으로 연결합니다.
- `tests/support/backend_acceptance.py`와 `tests/test_backend_e2e.py`에는 비공개 콜백 패치나 대체 shim이 전혀 없습니다. 두 시험은 `manager.search_traffic(...)`, `manager.update_report(...)`, `manager.revalidate_run(...)`과 `LocalRunServer` 경로를 직접 호출합니다(`tests/test_backend_e2e.py`는 `ensure_manager_callbacks`와 `_narrow_policy_for_objective`가 없음을 명시적으로 확인합니다).
- `LocalRunServer`(`src/base_harness/server/api.py`)는 `POST /runs`, `GET /runs`, `GET /runs/{id}`, `POST /runs/{id}/cancel`, `GET /runs/{id}/results`, `GET /runs/{id}/artifacts`, `GET /runs/{id}/traffic`, `POST /runs/{id}/report`, `POST /runs/{id}/revalidate`, `GET /runs/{id}/events`, `GET /runs/{id}/events/stream` (`text/event-stream`이며 `event: stream_end`로 끝남), `GET /runs/{id}/exports/{markdown,json,csv,evidence_zip}`을 제공합니다.

### Verification Assertions

1. **루프백 격리와 외부 범위 거부 시험:**
   - `PolicyConfig(allowed_hosts=(fixture.authority,))`와 `ScopeSpec(allowed_hosts=(fixture.authority,), target_urls=(f"{fixture.base_url}/",))`가 모든 도구 호출과 독립 HTTP 재검증을 임시 루프백 대상(`127.0.0.1:<port>`)에만 허용합니다.
   - 예약된 시험 도메인 `https://external.example.invalid/api`를 쓰는 비-루프백 외부 도구 시도(`test_provider_inspection_masks_secrets_and_blocks_external_tool_targets`)는 네트워크에 나가기 전에 정책 검증에서 상태 `blocked`(`url_scope`)로 실패합니다.
2. **다중 라운드 탐색과 프록시 수집(`source="proxy"`):**
   - 오프라인 모드에서 라운드 1은 `/`에서 엔드포인트를 찾습니다. 라운드 2는 라운드 1 워커의 피드백(`final_text`)을 써서 `/api/items?id=1`과 `/api/legacy?id=1`을 가져오고, 발견 항목 두 개(`security-headers`는 `FAIL`, `custom-workflow`는 `REVIEW`)를 기록합니다. 라운드 3은 깔끔하게 끝납니다(`objective_completed=True`, `stop_reason="planner_completed"`).
   - HTTP 요청 3건은 모두 `HttpForwardProxy`를 거쳐 `traffic.sqlite3`에 `source="proxy"`로 들어갑니다. 상관 정보 `(run_id, intent_id, worker_run_id, transaction_id)`가 유효하고, 비밀값은 마스킹되며(`Authorization: Bearer worker-secret-bearer-token`과 `Set-Cookie: sid=fixture-session-secret...`은 직렬화한 트래픽, HTTP 응답, 내보내기에 나타나지 않음), 내부 상관 헤더 `x-harness-*`는 `SyntheticBackendServer`로 새어 나가지 않습니다.
   - 영속 `TrafficStore` 항목은 워커 범위 `TransactionStore.discard` 뒤에도 `manager.search_traffic`과 `GET /runs/{id}/traffic`으로 조회됩니다.
3. **비파괴 보고서 리비전과 독립 재검증:**
   - `manager.update_report`는 `security-headers`에 영속 프록시 `EvidenceSnapshot`(`/response/status` 인용 `"200"`)을 하나 더 붙입니다. 스냅샷은 `2 -> 3`이 되고 처음 스냅샷은 유지됩니다(`originals_preserved=True`).
   - `fixture.set_remediated(True)`를 호출하면 `/api/items`에 `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`가 추가됩니다. 이어서 `POST /runs/{id}/revalidate`를 보내면 다음 결과가 나옵니다.
     - `security-headers`(`FAIL`): `revalidation_status="refuted"`, `snapshot_count=2` (원래 스냅샷이 새 `reval-snap-*` 스냅샷과 함께 보존됨).
     - `custom-workflow`(`REVIEW`): `revalidation_status="inconclusive"`, `snapshot_count=1` (지원하지 않는 점검은 `confirmed`도 `refuted`도 아님).
   - `fixture.set_service_unavailable(True)`(`HTTP 503`)를 설정하면 독립 재검증은 `revalidation_status="inconclusive"`를 냅니다(`test_revalidation_error_inconclusive_cross_run_isolation_and_cancel`).
4. **실행 사이 격리와 협조적 HTTP 취소:**
   - `iso_run_a`(`503`)를 재검증하면 재검증 HTTP 트래픽 항목이 `iso_run_a`에만 붙습니다(`4`건). `iso_run_b`는 `3`건을 그대로 유지하고 `RevalidationStatus.NOT_RUN` 상태입니다.
   - `POST /runs/{id}/cancel`은 활성 실행을 `cancel_requested` / `cancelled`로 바꾸고, `RunLifecycleStatus.CANCELLED`로 정산하며, 반복 호출에도 `"cancelled"`를 그대로 유지합니다(멱등).
5. **산출물과 증거 ZIP 검증:**
   - `traffic.sqlite3`, `revisions/report.history.json`, `revalidation.history.json`을 저장합니다.
   - 유효한 CSV(오프라인에서 `2`행), Markdown, JSON, 단조 증가 `seq` 이벤트(`report_updated`, `revalidation_completed`), 깔끔한 SSE `stream_end`, 증거 ZIP(`manifest.json`, `vulnerabilities.csv`, `vulnerabilities.json`, `vulnerabilities/*.json`, `evidence/*.json`)을 제공합니다.

---

## 3. Observed Verification Results (historical)

> 이 절의 모든 내용은 이전 실행을 날짜와 함께 남긴 기록입니다. 당시에는 JSON 전용 제공자 선택 이전이어서, 실행이 지금은 없는 암시적 탐색으로 `examples/providers/spark-vllm-27b.json`을 자동 선택했습니다. 현재 동작은 1절에 설명합니다.

### Offline CLI (`uv run python tests/support/backend_acceptance.py --out-dir /tmp/harness-backend-demo`)

- 종료 코드 `0` (`run_id="backend_offline_58afe493"`, `status="completed"`, `stop_reason="planner_completed"`, `completed=True`, `objective_completed=True`)으로 끝났습니다.
- **라운드와 예산:** `rounds=3`, `intents_executed=2`, `steps_used=9`, `tool_calls_used=5`, `planner_steps_used=3`, 예산 `budgets={"max_rounds": 4, "max_intents_per_round": 2, "max_total_intents": 4, "max_total_steps": 16, "max_total_tool_calls": 12}` 안.
- **결정과 반복 피드백:**
  - 라운드 1: `action="continue"`, `intent_ids=["discover_api"]`. 워커 완료(`steps=2`, `tool_calls=1`, `progressed=True`, `final_text="Discovered endpoints /api/items?id=1 and /api/legacy?id=1."`).
  - 라운드 2: `action="continue"`, `intent_ids=["audit_endpoints"]`. 워커 완료(`steps=4`, `tool_calls=4`, `progressed=True`, `final_text="Recorded security-headers and custom-workflow findings with cited evidence."`).
  - 라운드 3: `action="complete"`, `intent_ids=[]`, `summary="Completed acceptance exploration with 2 finding(s)."`.
- **트래픽과 재검증:** `entries_count=3`, `sources=["proxy"]`, `correlation_valid=True`, `secrets_masked=True`, `upstream_stripped_internal_headers=True`; `snapshots={"initial_count": 2, "revised_count": 3, "revalidated_count": 4, "originals_preserved": True}`; `security-headers` (`FAIL -> refuted`, `snapshot_count=2`), `custom-workflow` (`REVIEW -> inconclusive`, `snapshot_count=1`).
- **서버와 내보내기:** `traffic_total=3`, `events_count=47`, `event_seqs_monotonic=True`, `has_report_updated_event=True`, `has_revalidation_completed_event=True`, `sse_ends_cleanly=True`, `csv_row_count=2`, `zip_members` 파일 9개(`4` evidence JSON, `2` vulnerability JSON, `manifest.json`, `vulnerabilities.csv`, `vulnerabilities.json`), `secrets_masked=True`.

### Test Suite & Lint (`tests/test_backend_e2e.py`)

- `uv run pytest -v tests/test_backend_e2e.py`: **6 passed**
  - `test_offline_backend_cli_and_full_e2e_pipeline`
  - `test_revalidation_error_inconclusive_cross_run_isolation_and_cancel`
  - `test_provider_inspection_masks_secrets_and_blocks_external_tool_targets`
  - `test_inspect_live_provider_applies_bounded_overrides_for_provider_file`
  - `test_metadata_capturing_wrapper_sanitizes_completion_and_excludes_raw_text`
  - `test_run_live_smoke_rejects_budget_stop_and_requires_multi_round_completion`
- `uv run ruff check tests/support/backend_acceptance.py tests/test_backend_e2e.py`: **All checks passed!**

### Live Provider Probe & Runs (Loopback Target Only)

안전한 메타데이터 프로브 요약(비밀값은 하나도 출력하거나 저장하지 않음):

- 고른 도달 가능 제공자(과거 기록, 암시적 탐색은 삭제됨): `source="examples/providers/spark-vllm-27b.json"`, `base_url="http://192.168.23.210:11434/v1"`, `model="orcarouter/Qwen3.8-27B-Uncensored-FP8"`, `api_key_env="VLLM_API_KEY"` (`api_key_present=True`, `/models` HTTP `200`).
- **제공자 파일과 실제 런타임 설정의 차이**(`examples/providers/spark-vllm-27b.json`은 수정하지 않음):
  - 파일 기본값: `timeout_s=600.0`, `temperature=0.0`, `max_output_tokens=8192`, `reasoning.effort="medium"`, `max_retries=1`.
  - 실제 `--live` 런타임 설정(`inspect_live_provider` + `run_live_smoke`): `timeout_s=45.0`, `temperature=0.0`, `max_output_tokens=2048`, `reasoning.effort="none"`, `max_retries=0`, `planner_response_format="json_object"`, `worker_response_format="none"`.

#### A. Prior Single-Round & Initial Failed Runs (Historical Baseline)

- **`backend_live_bedbcd23`** (`max_total_intents=1`): 라운드 1 `inspect-root`(`/`) 뒤 `stop_reason="max_total_intents"`로 멈췄습니다(`completed=False`). 당시 인수 검사는 `status="completed"`만 보고 `live_status="ok"`를 잘못 내놓았습니다.
- **`backend_live_1cffb1f2`** (`max_total_intents=2`, `max_total_steps=6`): 라운드 1 `inspect-root`(`PASS`, `vuln-backend_-1`) 뒤 `stop_reason="max_total_steps"`로 멈췄습니다.
- **`backend_live_f79d17cc`** (`--provider-file examples/providers/spark-vllm-27b.json`, `max_total_intents=2`): 라운드 1에서 `stop_reason="planner_error"`, `error="malformed plan JSON: Expecting value: line 1 column 1 (char 0)"`로 실패했습니다. 고치기 전 버그 두 가지가 원인이었습니다.
  1. `--provider-file`을 직접 넘기면 `inspect_live_provider`가 런타임 덮어쓰기를 건너뛰었습니다(`reasoning.effort="medium"`, `max_output_tokens=8192`, `timeout_s=600.0` 전송).
  2. `max_total_intents=2`가 라운드 3 전에 `rem_intents`를 다 써 버려서, 작업 라운드가 두 번인 실행은 라운드 3의 `planner_completed` 결정에 이를 수 없었습니다.

#### B. Follow-Up Bounded Diagnostic & Live Verification Attempts (3 Counted Attempts Total)

3회 시도 모두 `examples/providers/spark-vllm-27b.json`, `max_retries=0`, `timeout_s=45.0`, `max_output_tokens=2048`, `temperature=0.0`, 루프백 `SyntheticBackendServer` 대상만, 메타데이터만 담는 SDK 캡처(원시 완료문이나 추론 텍스트는 저장하지 않음)를 썼습니다.

1. **Attempt 1 (1 of 3) — Standalone Round 1 Diagnostic Probe (`reasoning.effort="medium"`, `has_response_format=False`):**
   - **결과:** `planner_outcome="ok"` (`action="continue"`, `intent_ids=["r1-discover-root"]`).
   - **정리한 메타데이터:** `latency_s=22.8591`, `finish_reason="stop"`, `top_level_non_null_fields=["choices", "created", "id", "model", "object", "system_fingerprint", "usage"]`, `message_non_null_fields=["content", "model_extra.reasoning", "role"]`, `content_type="str"`, `content_length=1017`, `content_starts_with_fence=False`, `content_starts_with_brace=True`, `content_json_valid=True`, `reasoning_present=True`, `reasoning_source="reasoning"`, `reasoning_length=405`, `usage={"prompt_tokens": 2532, "completion_tokens": 391, "total_tokens": 2923}`, `token_truncated=False`.
2. **Attempt 2 (2 of 3) — Bounded Live Run `backend_live_98d4adde` (`reasoning.effort="none"`, `has_response_format=False`, prompt `"without markdown"`):**
   - **결과:** 종료 코드 `1`로 끝났습니다(`status="failed"`, `stop_reason="planner_error"`, `error="malformed plan JSON: Expecting value: line 1 column 1 (char 0)"`).
   - **정리한 라운드 1 메타데이터:** `latency_s=15.1674`, `finish_reason="stop"`, `message_non_null_fields=["content", "role"]`, `content_type="str"`, `content_length=957`, `content_is_blank=False`, `content_starts_with_fence=True`, `content_starts_with_brace=False`, `content_ends_with_brace=False`, `content_json_valid=False`, `content_json_error="JSONDecodeError: Expecting value: line 1 column 1 (char 0)"`, `reasoning_present=False`, `usage={"prompt_tokens": 2576, "completion_tokens": 292, "total_tokens": 2868}`, `token_truncated=False`.
   - **확인한 근본 원인:** `response_format`이 없으면 Spark vLLM(`orcarouter/Qwen3.8-27B-Uncensored-FP8`)이 `reasoning.effort="none"`과 `"without markdown"` 지시에도 불구하고 멀쩡한 비어 있지 않은 JSON을 Markdown 코드 펜스로 감쌌습니다. 그래서 `parse_strict_json`(`json.loads`)이 문자 `0`에서 실패했습니다.
3. **Attempt 3 (3 of 3) — Bounded Multi-Round Live Run `backend_live_324d833b` (Planner-scoped `response_format={"type": "json_object"}`, `worker_response_format="none"`, `reasoning.effort="none"`, `max_total_intents=3`, `max_rounds=4`, `total_deadline_s=180.0`):**
   - **당시 기록한 결과(아래 비밀 유출 메모 참고: `live_status="ok"` 판정은 잘못이었음):** **`0`**으로 끝났으며 `live_status="ok"`, `status="completed"`, **`stop_reason="planner_completed"`**, `completed=True`, `objective_completed=True`, `planner_completed=True`, `round2_feedback_with_prior_summaries=True`, `second_endpoint_observed=True`, `multi_round_feedback_verified=True`였습니다.
   - **라운드와 예산:** `rounds=3`, `intents_executed=2`, `steps_used=11`, `tool_calls_used=8`, `planner_steps_used=3`, `{"max_rounds": 4, "max_intents_per_round": 1, "max_total_intents": 3, "max_total_steps": 20, "max_total_tool_calls": 16}` 안.
   - **플래너와 워커 피드백 추적(모델 호출 총 11회):**
     - 라운드 1 플래너(호출 1, `has_response_format=True`, `planner_round_index=1`, `prior_summaries_count=0`, `15.4342s`): `finish_reason="stop"`, `content_length=954`, `content_starts_with_brace=True`, `content_json_valid=True`, `usage={"prompt_tokens": 2576, "completion_tokens": 269, "total_tokens": 2845}` → `/`에서 `r1-root-inspect` 예약.
     - 라운드 1 워커(호출 2–4, `has_response_format=False`): `http_request` `/` + 2× `http_extract` → `steps=3`, `tool_calls=3`, `progressed=True`.
     - 라운드 2 플래너(호출 5, `has_response_format=True`, `planner_round_index=2`, `prior_summaries_count=1`, `21.914s`): `finish_reason="stop"`, `content_length=1355`, `content_starts_with_brace=True`, `content_json_valid=True`, `usage={"prompt_tokens": 3779, "completion_tokens": 390, "total_tokens": 4169}` → `/api/items?id=1`에서 `r2-items-inspect` 예약.
     - 라운드 2 워커(호출 6–10, `has_response_format=False`): `http_request` `/api/items?id=1` + 2× `http_extract` + `report_finding`(인용 오류 뒤 재시도) → `vuln-backend_-1`(`endpoint-inspection`, `PASS`) 기록, `steps=5`, `tool_calls=5`, `progressed=True`.
     - 라운드 3 플래너(호출 11, `has_response_format=True`, `planner_round_index=3`, `prior_summaries_count=2`, `findings_count=1`, `7.171s`): `finish_reason="stop"`, `content_length=342`, `content_starts_with_brace=True`, `content_json_valid=True`, `usage={"prompt_tokens": 5685, "completion_tokens": 88, "total_tokens": 5773}` → `action="complete"`, `intents=[]`.
   - **트래픽, 재검증과 서버 산출물:** `traffic={"entries_count": 2, "sources": ["proxy"], "correlation_valid": True, "secrets_masked": True, "upstream_stripped_internal_headers": True}`; `snapshots={"initial_count": 1, "revised_count": 1, "revalidated_count": 1, "originals_preserved": True}`; `endpoint-inspection` (`PASS -> inconclusive`); `events_count=56`, `event_seqs_monotonic=True`, `has_report_updated_event=True`, `has_revalidation_completed_event=True`, `sse_ends_cleanly=True`, `csv_row_count=1`, `zip_members` 파일 5개, **`server.secrets_masked=False`**.
   - **이 실행에서 찾은 비밀 유출(탐색은 통과, 인수는 실패):** 워커가 `http_request`/`http_extract` 도구 출력에서 합성 `Set-Cookie: sid=<fixture cookie>` 값을 읽었고, 그 값을 자신의 finding rationale/limitations와 최종 텍스트에 다시 적었습니다. `TrafficStore`는 헤더 자체를 마스킹했고 이름 기반 내보내기 마스킹도 `sid=<value>` 형태는 걸렀습니다. 그러나 문장 안에 그대로 인용된 값은 제공한 결과와 내보내기까지 통과했습니다. 당시 인수 조건은 `secrets_masked`를 무시했기 때문에 실행이 종료 코드 `0`으로 끝났습니다. 현재 조건이라면 같은 요약이 `live_status="failed:secrets_not_masked"`와 종료 코드 `1`이 됩니다. 승인된 라이브 시도 3회를 모두 써 버려서, **아래 수정은 오프라인에서만 검증했고 이 라이브 실행은 다시 하지 않았습니다**.

---

## 4. Traversal vs. Completion Distinction & Residual Notes

- **라이브 탐색과 목표 달성:** 예산 때문에 멈춘 이전 실행(`backend_live_bedbcd23`, `backend_live_1cffb1f2`)은 한 라운드 탐색만 보여 줬습니다(`stop_reason="max_total_intents"` 또는 `"max_total_steps"`). `max_total_intents=3`의 여유, 엄격한 `live_status="ok"` 완료 조건, 플래너 전용 `response_format={"type": "json_object"}`(엄격한 `Planner` JSON 스키마 검증은 유지하고 워커 도구 호출은 제약하지 않음)를 갖춘 Attempt 3(`backend_live_324d833b`)이 3라운드 라이브 탐색 전체(`/` → 라운드 2 `prior_summaries`와 함께 `/api/items?id=1` → 라운드 3 `planner_completed`)를 확인했습니다.
- **Attempt 3 뒤의 비밀 유출 수정(오프라인에서만 검증):**
  - *모델에 보이는 출력:* `http_request` 요약과 `http_extract`(`headers`/`header`), `http_compare` 헤더 출력이 이제 공유 `redaction.mask_header_value`를 거칩니다(`Set-Cookie`는 쿠키 이름과 속성을 남기고 값을 `[masked]`로 바꾸며, 다른 자격 증명 헤더는 통째로 마스킹함). 원시 교환 내용은 메모리 안 `TransactionStore`에 그대로 남으므로 `report_finding` 인용 검증과 증거 스냅샷은 바뀌지 않습니다.
  - *워커 경계:* 워커가 실행되는 동안 `redaction.harvest_record_secrets`가 그 워커의 원시 트랜잭션에서 실제로 관측한 자격 증명 값(자격 증명 헤더, 쿠키 값, 민감한 쿼리/JSON/폼 필드, URL userinfo, 8자 이상)을 모읍니다. 그리고 `redaction.mask_known_secrets`가 워커의 발견 항목, 최종 텍스트, 이벤트 페이로드(전달되는 엔진 이벤트와 워커별 `*.events.jsonl` 모두)에서 정확히 일치하는 부분을 `_LoopIntentWorker` 밖으로 나가기 전에 바꿉니다. 값은 메모리에만 두며 절대 저장하지 않습니다.
  - *회귀 시험:* `test_live_shape_cookie_echo_in_finding_is_masked_in_every_output`은 라이브에서 본 발견 항목 모양을 스크립트 모델로 재현합니다. 이 모델은 rationale, limitations, 증거 메모, 최종 텍스트에 시험용 쿠키를 그대로 적고, 그 값이 실행 디렉터리의 모든 파일과 ZIP 구성원을 포함해 확인한 모든 서버/내보내기 출력에 없음을 확인합니다. 발견 항목 텍스트, 검증된 증거 인용, 처음 스냅샷은 유지됩니다. 수정 양쪽 중 하나만 꺼도 이 시험은 실패합니다.
  - *남은 경계(설계상 고치지 않음):* 마스킹은 구조적으로 자격 증명 위치로 확인된 값의 정확한 일치만 처리합니다. 민감하지 않은 키 아래 응답 본문에만 있거나 자유 텍스트에 있는 비밀, 변형한 사본(부호화, 잘림, 대소문자 변경), 8자보다 짧은 자격 증명 값, 모델이 다른 곳에서 아는 비밀은 추론할 수 없으므로 모델이 쓴 문장에서는 마스킹되지 않습니다. 응답 본문은 여전히 마스킹하지 않은 채 모델에 보입니다. 단일 루프 `Harness.run` 경로는 모델에 보이는 헤더 마스킹은 받지만 워커 경계 문장 마스킹은 받지 않습니다.
- **오프라인 전체 흐름 검증:** 발견 항목 두 개(`security-headers` `FAIL -> refuted`, `custom-workflow` `REVIEW -> inconclusive`), 영속 프록시 바인딩, 503 `inconclusive` 처리, 실행 사이 격리, 취소를 포함한 3라운드 오프라인 탐색 전체는 `backend_offline_58afe493`과 `tests/test_backend_e2e.py`에서 오프라인으로 검증된 상태로 남아 있습니다.
