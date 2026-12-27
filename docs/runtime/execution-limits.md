# 실행 한도 (Execution limits)
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 실행 한도를 설정하고 결과를 읽는 운영자와 개발자를 위한 안내입니다. 예산, 마감, 타임아웃이 어떻게 계산되고 목표 결과·종료 코드로 이어지는지 설명합니다. 핵심은 시간 한도가 실행을 강제로 종료하는 장치가 아니라, 새 단계의 시작과 대기 시간을 줄이는 장치라는 점입니다.

## 이 문서에서 쓰는 말

- **예산**: 실행·라운드·intent에 허용한 횟수나 시간의 양입니다.
- **마감**: 시작 시각과 예산에서 계산한 절대 종료 시각입니다. 작업 마감과 라운드 마감이 있습니다.
- **타임아웃**: 모델 호출, 도구 호출, 대기처럼 한 번의 작업에 걸 수 있는 제한 시간입니다. 실제 값은 남은 마감 시간으로 더 줄어듭니다.
- **정산**: 종료 시점에 모은 결과와 정해진 기준을 대조해 목표 결과와 미완료 작업을 확정하는 일입니다.
- **목표 결과(`objective_outcome`)**: 정산이 정하는 `achieved`, `incomplete`, `failed`, `cancelled` 같은 결과입니다. 실행이 끝났다는 수명주기 상태와 다릅니다.

이 문서는 실행 한도의 **정본**입니다. 기본값과 의미는 여기서만 정의하고, 다른 문서는 링크합니다.
근거 코드는 `src/base_harness/` 아래 모듈입니다. 값이 코드와 다르면 코드가 맞습니다.

- 시간 예산: `types.py` `RunConstraints`, `deadline.py`, `engine/runtime.py` 모듈 독스트링
- 루프·도구·모델: `config.py`, `loop/agent_loop.py`, `tools/executor.py`, `model/openai_compat.py`
- 실험 JSON: `run_plan.py` · HTTP 제약: `server/api.py` · 대기·취소: `engine/manager.py`

## 1. 한도의 출처와 우선순위

실험 CLI에서는 **실험 작성자**가 실험 JSON에 상한을 정합니다. HTTP로 실행할 때는 **API 호출자**가 요청의 `constraints`를 정하고, 라이브러리를 직접 쓸 때는 **호출 코드 작성자**가 `RunConstraints`를 지정합니다. 이 객체는 한 번의 엔진 실행에 적용됩니다.

**플래너**는 주어진 범위 안에서 각 `IntentTask`의 예산을 제안합니다. **엔진**은 전체 잔여량에 맞춰 워커에 예산을 배정합니다. **워커**는 배정된 intent 하나를 `AgentLoop`로 실행합니다.

시간 제한을 포함한 필드별 설정 주체, 적용 객체, 집행 주체는 [로컬 기준 설정 표](../../experiments/README.md#로컬-기준-설정)에 정리했습니다.

| 한도 | 실험 JSON (`experiment-1`) | HTTP `POST /runs` `constraints` | 라이브러리 객체 | 환경 변수 (`.env`) |
|---|---|---|---|---|
| 라운드·intent·전체 예산·동시성·무진전·플래너 도구 | `budgets.*` | `constraints.*` | `RunConstraints` | 없음 |
| 실행 시간 (`max_run_seconds`, `planner_round_timeout_s`, `request_timeout_s`, `finalize_reserve_s`) | `timeouts.run_s` / `planner_round_s` / `request_s` / `finalize_reserve_s` | `constraints.max_run_seconds` 등 | `RunConstraints` | 없음 |
| 워커 루프 (`max_steps`, `max_tool_calls`, `repeat_call_limit`, `max_truncated_retries`, `stop_after_findings`) | `loop.*` | 없음 | `LoopLimits` | `HARNESS_MAX_STEPS`, `HARNESS_MAX_TOOL_CALLS`, `HARNESS_REPEAT_CALL_LIMIT`, `HARNESS_MAX_TRUNCATED_RETRIES`, `HARNESS_STOP_AFTER_FINDINGS` |
| 도구 호출 타임아웃·출력 크기 | `timeouts.tool_s` | 없음 | `ToolLimits` | `HARNESS_TOOL_TIMEOUT`, `HARNESS_MAX_TOOL_OUTPUT_CHARS`, `HARNESS_MAX_RESPONSE_BYTES` |
| 모델 호출 타임아웃·출력 상한·재시도·추론 | 없음 | 없음 | `ModelConfig` | provider JSON만: `timeout_s`, `max_output_tokens`, `reasoning.effort`, `max_retries` |
| 매니저 대기 한도 | `timeouts.run_wait_s` | 없음 | 없음 (`RunManager.wait(timeout_s=)`) | 없음 |

**우선순위**

- 실행 명세 러너(`run-plan`, 루트 `app.py`)는 JSON을 실험 설정의 원천으로 씁니다. `loop`와 도구 타임아웃은 `HARNESS_*` 값을 **덮어씁니다**. 정책은 처음에 `target.allowed_hosts`만 넘기고 사전 승인 파일은 사용하지 않습니다. 플래너의 HTTP 권한 요청은 실행 중 사람의 `y` 입력 또는 `--auto-approve-in-scope`로 승인할 수 있습니다. 어느 경우든 `allowed_hosts`는 상한입니다. 모델은 provider 파일에서만 옵니다.
- HTTP 요청은 `constraints`에 없는 키를 `400 invalid_constraints`로 거부합니다. 생략한 키는 `RunConstraints` 기본값입니다.
- 라이브러리는 명시한 인자가 기본값보다 우선합니다. `HarnessConfig.from_env()`는 `LoopLimits`와 `ToolLimits`만 `HARNESS_*`에서 읽습니다. `RunConstraints`에는 환경 변수가 없습니다.
- provider 파일 선택: `--provider-file` > JSON의 `provider_file` > 환경 `LLM_PROVIDER_FILE`. 셋 다 없으면 `no model provider file selected` 오류이며 대체 값은 없습니다.

### 기본값 (정본)

**RunConstraints** (`types.py`)

| 필드 | 기본값 | 의미 |
|---|---|---|
| `max_rounds` | 4 | 플래너 라운드 상한 (`0`이면 실행 시간 제한을 따르는 자동 모드) |
| `max_intents_per_round` | 4 | 라운드당 intent 상한 |
| `max_total_intents` | 8 | 실행 전체 intent 상한 |
| `max_total_steps` | 24 | 실행 전체 모델 단계 상한 (플래너 + 워커 + 종료 평가 1단계 예약) |
| `max_total_tool_calls` | 60 | 실행 전체 도구 호출 상한 |
| `min_intent_steps` | 8 | 도구를 선택한 intent에 보장하려는 계획 단계 예산 하한. 플래너가 더 작은 값을 정해도 결정 검증(`planner/iterative.py`)이 이 값까지 올리되 `loop.max_steps`를 넘지 않는다. 실제 배정은 전체 잔여 예산으로 제한. 실험 설정에서 생략하면 `min(8, loop.max_steps)` |
| `min_intent_tool_calls` | 16 | 도구를 선택한 intent에 보장하려는 계획 도구 호출 예산 하한. 플래너가 더 작은 값을 정해도 이 값까지 올리되 `loop.max_tool_calls`를 넘지 않는다. 실제 배정은 전체 잔여 예산으로 제한. 실험 설정에서 생략하면 `min(16, loop.max_tool_calls)`. 전문 검증 프로필(`sqli_proof`, `bola_idor`, `xss_proof`, `file_download_proof`, `pentest_oracle`)은 BUG-07에 따라 이 값과 별도로 최소 12단계·16호출까지 올린다. 전문 하한은 해당 차원의 실행 하한이 `0`이면 꺼지며, BOLA 후보에 묶인 하네스 단계 intent(`bola_candidate_id`)에는 적용하지 않는다. 실행 하한과 전문 하한 모두 `min(하한, loop.max_*, 실행 잔여 예산)`이고(`intent_budget_floor`), 한 라운드의 올림은 planner가 요청한 예산 합이 남긴 여유분만 나눠 쓴다. 모든 대상 intent에 실행 하한을 먼저, 그다음 전문 하한을 결정 순서대로 채우므로 올림 때문에 라운드의 `max_steps`·`max_tool_calls` 합이 잔여 예산을 넘지 않는다. 요청 자체가 잔여 예산을 넘으면 낮추지 않고 엔진의 `fit_intents_to_budget`이 조정한다(`planner/iterative.py` `raise_to_budget_floors`) |
| `max_concurrency` | 2 | 라운드 안 워커 동시 실행 수 |
| `max_no_progress_rounds` | 2 | 연속 무진전 라운드 상한 |
| `stop_on_worker_failure` | `False` | 워커 실패 시 나머지 intent 중단 |
| `planner_tools` | `()` | 플래너에 허용하는 도구 이름 (빈 값이면 플래너 도구 없음) |
| `max_planner_steps_per_round` | 8 | 플래너 한 결정의 모델 단계 상한 |
| `max_planner_tool_calls_per_round` | 8 | 플래너 한 결정의 도구 호출 상한 (`planner_tools`일 때만 의미) |
| `max_plan_chars` | 32,000 | 플래너 계획(JSON)과 최종 합성 텍스트의 글자 수 상한 |
| `max_run_seconds` | 1800 | 실행 전체 벽시계 한도 (`None` = 무제한) |
| `planner_round_timeout_s` | 300 | 플래너 결정 1회의 한도 (`None` = 비활성) |
| `request_timeout_s` | `None` | 모델 호출 1회의 추가 상한 (`None`이면 provider `timeout_s`만 적용) |
| `finalize_reserve_s` | 120 | 최종 합성용으로 `max_run_seconds`에서 떼어 두는 시간 |
| `max_retries_per_reason` | 1 | 워커가 `retry_requested`로 요청한 재시도를 같은 `(target, check)`·같은 `retry_reason`에 대해 허용하는 횟수 (`0..10`, `0`이면 재시도 없음). 기본값은 직렬화한 제약에서 생략한다. [재시도 큐](planner.md#worker-retry-requests-and-the-bounded-retry-queue-enh-01-iteration-37) |
| `max_retries_per_target` | 3 | 같은 `(target, check)`에 대해 사유를 통틀어 허용하는 재시도 횟수 (`0..10`). 기본값은 직렬화한 제약에서 생략한다 |
| `max_final_review_sweep_rounds` | 1 | 플래너가 `complete`를 선언했을 때 아직 열려 있고 지금은 조건을 바꿀 수 있는 워커 재시도 요청이 있으면, 엔진이 Judge로 넘기기 전에 실행당 한 번 여는 재시도 전용 라운드 수 (`0..2`, `0`이면 끔). `context_mode="intent_lineage"`에서만 쓰이며 레거시 모드에서는 값과 무관하게 동작하지 않는다. 스윕 라운드는 `max_rounds`와 모든 실행 예산에 포함되고, 스윕 라운드와 마무리 `complete` 라운드가 `max_rounds` 안에 들어가지 않거나 재시도와 마무리 라운드에 쓸 intent 2개가 남지 않으면 열지 않으며, 스윕 라운드의 예산 배정은 마무리 라운드 몫으로 intent·step·도구 호출을 1개씩 남긴다. 기본값은 직렬화한 제약에서 생략한다. [최종 REVIEW 스윕](planner.md#pre-judge-final-review-sweep-enh-02-iteration-38) |
| `max_consecutive_planner_errors` | 0 | 같은 라운드에서 연속으로 복구할 플래너 오류 수 (`0..10`, `0`이면 즉시 실패). 아래 "플래너 라운드 복구" 참고. 기본값 `0`은 직렬화한 제약에서 생략한다 |

기본값 변경 기록: `max_run_seconds` 1800초는 이전에 시간 제한이 없던 라이브러리 호출자에게 새 동작입니다. 30분을 넘는 실행은 `deadline_exceeded`로 끝납니다. 무제한이 필요하면 `None`(실험 JSON은 `run_s: null`)을 씁니다. 플래너 라운드 상한 `max_planner_steps_per_round`·`max_planner_tool_calls_per_round`의 기본값은 예전 2/2에서 8/8로 바뀌었습니다. 2/2는 플래너 도구 사용을 사실상 막았습니다.

**LoopLimits** (워커 한 intent의 루프, `config.py`)

| 필드 | 기본값 | 의미 |
|---|---|---|
| `max_steps` | 12 | 모델 호출 횟수 상한 |
| `max_tool_calls` | 30 | 도구 호출 상한 |
| `repeat_call_limit` | 3 | 같은 (도구, 인자) 호출을 이 횟수째부터 실행하지 않음 |
| `max_truncated_retries` | 2 | 잘린 응답(`finish_reason=length`)을 연속 허용하는 횟수 |
| `stop_after_findings` | 0 | 0이면 비활성. 양수면 그 수만큼 Finding이 쌓이면 중단 |

**ToolLimits** (`config.py`)

| 필드 | 기본값 | 의미 |
|---|---|---|
| `timeout_s` | 30 | 도구 호출 1회의 타임아웃 (단, 도구 스펙이 자체 `timeout_s`를 가지면 그 값) |
| `max_output_chars` | 미지정 (`None`) | 공용 도구 기본값은 20,000자. 전용 문서 비교는 기본적으로 전체 diff를 다음 모델 요청에 전달한다. 명시 값은 두 경로 모두에 적용한다. [문서 비교의 모델 입력 한도](../../README.md#private-supplied-text-tools) |
| `max_response_bytes` | 1,000,000 | HTTP 응답 본문 수신 상한 |

**ModelConfig** (`config.py`, provider JSON)

| JSON 키 | 기본값 | 의미 |
|---|---|---|
| `timeout_s` | 600 | 모델 HTTP 요청 1회의 타임아웃 (0은 거부) |
| `max_output_tokens` | 미지정 | 파일에서 생략하거나 정수 `0`이면 요청에서 키를 생략한다. 양의 정수는 그대로 전송한다 |
| `reasoning.effort` | 키 생략 시 **요청에 `reasoning` 객체를 넣지 않음** | 값이 있으면 `reasoning: {effort}` 전송 |
| `max_retries` | 2 | 일시 오류 재시도 횟수 (연결·타임아웃·429·5xx) |
| `temperature` | 0.0 | 샘플링 온도 |

참고: `ModelConfig()`를 직접 만들면 `reasoning_effort`의 기본값은 `"none"`이지만, provider JSON에서 읽으면 `reasoning`을 생략할 때 빈 값이 됩니다.

**실험 JSON `timeouts`** (`run_plan.py`)

| 키 | 기본값 | 대응 필드 | 비고 |
|---|---|---|---|
| `run_s` | 1800 | `max_run_seconds` | `null` 허용 (무제한) |
| `planner_round_s` | 300 | `planner_round_timeout_s` | `null` 허용 |
| `request_s` | `null` | `request_timeout_s` | `null` 허용 |
| `finalize_reserve_s` | 120 | `finalize_reserve_s` | |
| `tool_s` | 30 | `ToolLimits.timeout_s` | |
| `run_wait_s` | `run_s` + 60 (`run_s`가 `null`이면 86400) | 매니저 대기 한도 | 초과하면 취소 |

실험 JSON 관계 검사: `finalize_reserve_s < run_s`, `planner_round_s ≤ run_s`, `request_s ≤ run_s`, `run_wait_s ≥ run_s + 1`. 위반하면 설정 오류(종료 코드 64)입니다. 키별 허용 범위는 [experiments/README.md](../../experiments/README.md)의 표를 봅니다.

## 2. 범위와 단위

| 범위 | 한도 | 단위 | 적용 대상 |
|---|---|---|---|
| 실행 전체 | `max_run_seconds` | 초 (단조 시계) | 실행 시작부터 끝까지. 작업 마감은 `max_run_seconds − finalize_reserve_s` |
| 플래너 라운드 | `planner_round_timeout_s` | 초 | 플래너 `decide()` 1회 (도구 호출 포함) |
| 워커 intent | `LoopLimits.max_steps`, `max_tool_calls` 등 | 개수 | intent 1개의 `AgentLoop`. 플래너가 낸 intent 값은 `LoopLimits`를 넘을 수 없다 |
| 모델 요청 | `request_timeout_s`, provider `timeout_s` | 초 | HTTP 요청 1회. 재시도마다 새로 적용 |
| 도구 호출 | `ToolLimits.timeout_s` (또는 `ToolSpec.timeout_s`) | 초 | 도구 핸들러 1회 |
| 최종 합성 | `finalize_reserve_s` | 초 | 작업이 멈춘 뒤 받는 새 마감 (합성 호출 1회) |

## 3. 남은 시간에 따른 자르기

시간 한도는 **실행을 강제로 죽이지 않습니다.** 대신 새 단계의 시작을 막고, 대기와 I/O 타임아웃을 남은 시간으로 줄입니다.

- **작업 마감** `W = 시작 + max_run_seconds − finalize_reserve_s`. 라운드·intent·워커는 시작하기 전에 `W`까지 남은 시간이 `MIN_PHASE_SECONDS`(1초) 이상인지 확인합니다. 부족하면 시작하지 않고 `IncompleteWork`(`timeout`)를 남깁니다.
- **라운드 마감** `R = min(planner_round_timeout_s, W 남은 시간)`. 라운드 마감을 넘기면 그 라운드만이 아니라 **실행 전체가 `deadline_exceeded`로 끝납니다**(이후 합성 시도). 기록은 `round_timeout`입니다.
- **모델 요청** `timeout = min(provider timeout_s, request_timeout_s, 남은 시간)`. 남은 시간이 0 이하이면 호출하지 않습니다.
- **재시도 대기** 지수 백오프는 1초, 2초, 4초(`2^attempt`)입니다. 남은 시간이 대기 시간 이하이면 재시도하지 않고 `DeadlineExceeded`로 끝납니다.
- **도구 호출** `timeout = min(도구 타임아웃, 남은 시간)`. 도구 타임아웃은 `ToolSpec.timeout_s`가 있으면 그 값이 `ToolLimits.timeout_s`(`HARNESS_TOOL_TIMEOUT`, 실험 `tool_s`)를 **대체**합니다(더 길 수도 있음). `request_timeout_s`는 도구에 적용하지 않습니다. 남은 시간이 없으면 정책 검사 전에 `timeout`으로 끝납니다.
- **워커 루프**는 단계 사이마다 마감을 확인하고, 마감을 지났으면 `StopReason.TIMEOUT`으로 끝납니다.
- **최종 합성**은 작업이 멈춘 뒤 새 `finalize_reserve_s`를 받습니다. 합성이 시간을 넘기면 `synthesis_status=failed`이며, 실행은 정상적으로 끝납니다.
- **벽시계 상한**: 전체 소요 ≤ `max_run_seconds` + 약 2 × `ABANDON_GRACE_SECONDS`(1초) + 폴링 주기(0.02초). 작업을 중단한 뒤에도 합성에 예약분을 한 번 더 주기 때문입니다.

## 4. 비용 보호 (호출·토큰)

| 한도 | 기본값 | 범위 | 동작 |
|---|---|---|---|
| `max_total_intents` | 8 | 실행 전체 | 라운드 시작 때 예약한다. 넘치는 intent는 `budget`으로 버린다 |
| `max_total_steps` | 24 | 실행 전체 (플래너 + 워커 + 선택적 종료 평가) | 2 이상이면 마지막 1단계를 종료 평가용으로 예약한다. 1이면 플래너 결정 1회만 허용한다. 동시 워커도 상한을 넘지 못한다 |
| `max_total_tool_calls` | 60 | 실행 전체 | 같은 방식. 0 이하가 되면 `max_total_tool_calls`로 끝난다 |
| `max_rounds` | 4 | 실행 | 라운드 수 도달 시 `max_rounds`로 끝난다 |
| `max_intents_per_round` | 4 | 라운드 | 플래너 결정의 intent 수 상한 |
| `max_planner_steps_per_round` | 8 | 플래너 결정 1회 | 전체 남은 단계 수로도 줄어든다 |
| `max_planner_tool_calls_per_round` | 8 | 플래너 결정 1회 | `planner_tools`가 있을 때만 쓰인다 |
| `max_plan_chars` | 32,000 | 계획·합성 텍스트 | 넘으면 파싱 오류(플래너 실패 또는 합성 실패) |
| `max_output_tokens` | 미지정 | 모델 응답 1회 | 양의 정수만 Responses 요청에 실린다. 워커의 텍스트가 잘리면(`finish_reason=length`) 즉시 `output_truncated`로 끝나고, 저장된 텍스트는 부분 응답으로 표시한다 |

잘린 워커 응답에 함수 호출이 포함되면 기존 `max_truncated_retries`와 남은 단계 예산 안에서만 다시 요청합니다. 잘린 호출은 실행하지 않습니다. 전송 오류 재시도는 `max_retries`를 따릅니다. 정상 종료(`STOP`) 뒤 잘못된 플래너 결정 JSON의 교정은 별도 플래너 동작입니다.

워커는 모델이 반환한 `usage`를 intent별로 합산해 워커 결과에 저장합니다. 실행 전체에는 토큰 예산이 없습니다. `max_total_steps`는 모델 단계를 셉니다. 명시한 `max_output_tokens`는 응답 한 건의 출력 토큰 수를 제한합니다.

## 5. 무진전과 동시성

- **무진전** (`max_no_progress_rounds`, 기본 2): 새 Finding, 트랜잭션, 자산, OK 관찰 또는 최종 텍스트가 있으면 진전입니다. 워커가 `max_steps`/`max_tool_calls`로 끝나도 이런 기록이 있으면 진전입니다. 증거 없는 후보는 실패 이유와 함께 다음 planner 라운드에 전달됩니다. 다른 후보로 전환하면 기존 후보의 무진전 streak를 이어받지 않습니다. 같은 후보 구성에서 무진전이 이 값만큼 연속되면 종료 사유는 `no_progress`가 됩니다. 종료 평가는 그때까지 쌓인 결과로 목표 달성 여부를 판정합니다(§6). 의미 정의와 2026-11-17 결함 기록은 [planner.md](planner.md)와 [iterative-engine-report.md](../reviews/iterative-engine-report.md#plan-004--budget-stopped-evidence-is-misclassified-as-no-progress)를 봅니다.
- **워커 동시성** (`max_concurrency`, 기본 2): 라운드마다 만드는 워커 풀 크기는 `min(max_concurrency, intent 수)`입니다.
- **실행 동시성** (`RunManager(max_concurrent_runs=…)`, `Harness.create_manager()` 기본 4): 백그라운드 실행을 담는 풀 크기입니다. `RunConstraints`의 값이 아닙니다.
- 한 워커 안의 도구 호출은 순차 실행합니다.

## 6. 결과: 중단 사유, 목표 결과, 종료 코드

`stop_reason`은 실행을 멈춘 이유입니다. 한도에 도달한 경우 종료 평가는 기존 결과만으로 `objective_outcome`을 판정합니다. CLI 종료 코드는 이 목표 결과로 결정합니다.

| 중단 사유 (`stop_reason`) | 목표 결과 (`objective_outcome`) | 종료 코드 |
|---|---|---|
| `planner_completed` | 정산에서 필수 기준 충족을 확인하면 `achieved`, 미확인이면 `incomplete` | 0 또는 2 |
| `verified_goal_achieved` | XSS 실행 목표에서 같은 워커의 검증 도구와 HTTP·브라우저 증거가 정산 기준을 충족하면 `achieved` | 0 |
| `xss_review` | XSS 검증 작업의 증거·승인·예산 체인을 완성하지 못하면 `incomplete` | 2 |
| `planner_aborted`, `planner_error`, `worker_failed` | `failed` | 1 |
| `planner_round_budget` | 마지막 플래너 단계에서 결정 없이 종료하면 `incomplete`. 증거 평가가 완료되어도 운영자 정정으로 이 결과를 `achieved`로 바꾸지 않는다. | 2 |
| `permission_denied` (policy denial, completed) | 기존 영수증과 필수 작업이 `achieved` 또는 `incomplete`를 정합니다 | 0 또는 2 |
| `permission_denied` (gate failure, failed) | `failed` | 1 |
| `permission_recovery_completed` | 실제 완료한 작업과 고정한 기준이 `achieved` 또는 `incomplete`를 정합니다 | 0 또는 2 |
| 실행 상태 `FAILED` | `failed` | 1 |
| `max_rounds`, `max_total_intents`, `max_total_steps`, `max_total_tool_calls`, `no_progress`, `deadline_exceeded` | 종료 평가가 기존 결과로 달성을 확인하면 `achieved`, 그 외 `incomplete` | 0 또는 2 |
| `cancelled` (또는 실행 상태 `CANCELLED`) | `cancelled` | 130 |

- 플래너의 `COMPLETE`는 추가 배정을 멈춘다는 뜻입니다. 정상 종료한 메모리 결과에 정산이 없으면 합성 모델이 달성을 주장하더라도 `incomplete`(2)입니다. 게시된 실행은 정본 판정을 조회하며 읽기 오류를 미완료로 바꾸지 않습니다.
- 진행 중에는 목표 결과가 없습니다. 실패 정산마저 저장하지 못한 경우 매니저는 메모리 상태를 `failed`로 닫고 목표 결과를 비워 둡니다. 결과 없음의 종료 코드는 1입니다.
- **합성 상태** (`synthesis_status`): `not_attempted`(합성 조건 아님: 플래너 완료, 실패, 취소 등), `completed`, `unavailable`(플래너에 합성 기능이 없거나 단계 예산이 없음), `failed`(호출 실패, 시간 초과, 빈 텍스트).

**IncompleteWork.reason**: `tool_errors`(도구 오류만 남은 intent), `budget`(예산에 맞추려고 버림), `permission_denied`(권한 요청 거부), `input_unavailable`(고정 문서 또는 선행 작업 결과 없음), `cancelled`, `worker_error`, `worker_stopped`, `model_refused`(모델/제공자 안전 정책 거부), `skipped`(워커 실패 뒤 건너뜀), `timeout`(시간 예산 소진 전·중), `round_timeout`(라운드가 시간 안에 결정을 내지 못함; `intent_id`는 `planner-round-<n>`).

**워커 `StopReason`** (루프 단위): `completed`, `max_steps`, `max_tool_calls`, `model_error`, `model_refused`, `model_exchange_capture_failed`, `output_truncated`, `timeout`.

**플래너 라운드 복구** (`engine/runtime.py`): `max_consecutive_planner_errors`가 양수일 때만 동작합니다. 엔진은 다음 조건을 모두 만족할 때만 같은 `round_index`로 다시 시도합니다.

- 플래너 스레드가 오류(`outcome == "error"`)로 정상 반환했어야 합니다.
- `__cause__` 사슬 전체(순환이면 거부)에 재시도 가능한 `ModelError`가 있어야 합니다.
- `XssWorkflowPlanError`·`PlannerRefusalError`·`PlannerRoundBudgetExhausted`·`ModelContextLimitError`·`DeadlineExceeded`가 하나도 없어야 합니다.

버려진 스레드, 라운드·실행 마감, 취소, 모델 교환 기록 실패, 스키마 검증 오류는 이전처럼 바로 끝납니다. 실패한 시도의 단계는 실행 예산에 남습니다. 미완료 작업·라운드 수·`planner_round_started`는 늘지 않습니다. 대기 시간은 `min(15 × 2^(n-1), 60)`초이며 폴링 간격마다 취소를 확인합니다. 남은 작업 시간이 대기 시간 + 1초보다 짧으면 기다리지 않고 `failed`/`planner_error`로 끝납니다. 대기 뒤 라운드 예산·마감 검사를 다시 통과해야 `planner_round_retry`(`round_index`, `attempt`, `cooldown_s`, 300자로 자른 `error`)를 기록하고 다시 호출합니다. 결정이 접수되면 연속 횟수를 0으로 되돌립니다. 한도만큼 복구한 뒤 다시 실패하면 `failed`/`planner_error`이며 `error`에 연속 복구 횟수를 적습니다.

**이벤트**: `permission_decision`(원 요청 해시·안전한 거부 코드, 수정 배치 해시·별도 승인 여부), `planner_round_timeout`(`reason`은 `run_deadline` 또는 `round_timeout`, `abandoned` 여부 포함), `planner_round_retry`(위 플래너 라운드 복구), `late_result_discarded`(실행이 열려 있을 때 버려진 늦은 결과), `final_review_sweep_started`(`rounds`, 후보 요청의 출처 `intent_ids`)·`final_review_sweep_finished`(`outcome`: `rounds_exhausted`·`planner_completed`·`refused_only`·`run_stopped`, `rounds_used`), `intent_skipped`(`reason`: `timeout`, `budget`, `cancelled`, `permission_denied`, `input_unavailable`), `run_paused`(`checkpoint`: `before_planner_round`·`before_intent_dispatch`(엔진 스레드, `round_index`) 또는 `before_worker_step`(워커 스레드, `round_index`·`intent_id`·`step` = 다음에 시작할 단계 번호)), `run_resumed`(`run_paused`와 같은 위치 필드, `paused_seconds` = 이 스레드가 속했던 공유 정지 구간 전체 시간(동시에 멈춘 스레드마다 같은 값), `credited_seconds` = 이 스레드가 마감에 실제로 더한 시간(모든 `run_resumed`의 합 = 마감 연장 = 스냅샷 `paused_seconds`), `cancelled`, `pause_limit_reached`), `cancel_requested`, `engine_run_finished`. 원문 요청·수정 초안·검토 기록은 공개 DB 밖에 둔다.

**CLI 종료 코드** (`run-plan run|check`): 위 표의 0/1/2/130, 설정 오류 64(메시지만 출력, 트레이스백 없음). argparse 사용법 오류는 2이며, 미완료 2와 같은 값입니다.

## 7. 취소와 버려진 작업

- `cancel_run()`은 출력 수집 직전까지 취소를 접수합니다. 실행 중 접수하면 `CANCEL_REQUESTED`를 반환하고, 대기열에서 취소하면 게시 후 `CANCELLED`를 반환합니다. 중복 요청은 현재 상태를 반환합니다. 마감 후 게시 중인 실행에 처음 취소를 요청하면 HTTP 409 `run_not_settled`가 반환됩니다. 게시가 끝나면 기존 종료 상태를 반환합니다.
- 마감 시점에 확인한 모델 교환 기록 실패는 취소보다 우선합니다. 실제 정산·게시 오류는 실패로 처리합니다.
- 엔진은 플래너·합성·워커 대기를 하면서 취소를 확인합니다. 끝나지 않은 호출은 **실시간 1초 유예** 뒤 버려지고, 실행은 시간 예산을 기다리지 않고 `CANCELLED`(130)로 끝납니다.
- **Python 스레드와 원격 HTTP 요청은 강제로 죽일 수 없습니다.** 시간 한도와 취소는 대기와 I/O 타임아웃만 줄입니다.
- 버려진 스레드가 나중에 돌려준 결과는 버립니다. 실행이 열려 있으면 `late_result_discarded`를 남기고, 이미 끝났으면 조용히 셉니다. 결과·상태·보고서·엔진 이벤트는 바뀌지 않습니다.
- **원시 기록은 예외입니다.** 버려진 워커의 트래픽·트랜잭션 기록은 I/O가 끝날 때까지 실행 종료 뒤에도 추가될 수 있습니다. 이 기록은 실제로 보낸 요청의 증거이며 정상 결과에 합치지 않습니다.
- **일시정지**: 운영자가 `pause_run()`(HTTP `POST /runs/{id}/pause`)을 요청하면 매니저는 실행의 `PauseControl`에 요청을 기록하고 스냅샷을 `pause_requested`로 보여 줍니다. 엔진은 진행 중인 플래너 호출·워커·게시를 끊지 않습니다. 대신 각 스레드가 다음 안전 지점에서 멈춥니다.
  - 엔진 스레드의 안전 지점은 플래너 라운드 직전(`before_planner_round`) 또는 라운드의 intent 배정 직전(`before_intent_dispatch`)입니다.
  - 실행 중인 각 워커의 안전 지점은 두 단계 사이에서 다음 모델 호출 직전(`before_worker_step`, `intent_id`·`step`)입니다.
  - 각 스레드는 실제로 멈춘 뒤에만 `run_paused`를 기록합니다.
  - 상태는 실행 중인 워커가 모두 멈추거나 끝난 뒤에야 `paused`가 됩니다. 워커가 없으면 엔진 스레드가 멈추는 즉시 `paused`가 됩니다. 다른 워커의 모델·도구 호출이 아직 진행 중이면 `pause_requested`로 남습니다.
  - 정지 시간도 이 정지(quiescent) 구간만 셉니다. 멈추기 전에 재개가 먼저 처리되면 이벤트도 시간 보정도 남기지 않습니다.
  - `resume_run()`은 즉시 `running`을 반환하고 엔진을 깨웁니다. 엔진은 실제로 멈춰 있던 시간만 작업 마감에 한 번 더하고(동시에 멈춘 스레드 중 먼저 깨어난 스레드가 받음) `run_resumed`를 기록합니다. 그래서 일시정지는 시간 예산과 무진전 라운드를 소모하지 않습니다.
  - 같은 보정은 그때 열려 있는 권한 재검토 창(`permission_review`, 작업 마감에 연결된 하위 마감)에도 같은 양만큼 더해집니다. 그래서 재검토 중 일시정지해도 곧바로 승인된 수정 요청이 창 만료로 버려지지 않습니다. 단, 권한 수정 스레드(`revise_permission` 모델 호출·검토 게이트)는 안전 지점이 없어 정지 중에도 계속 진행됩니다.
  - 누적 정지 시간은 스냅샷 `paused_seconds`로 공개되며 UI의 남은 시간 추정에 더합니다.
- **정지 허용량**: 한 실행의 누적 정지 시간은 `RunManager(max_total_pause_s=…)`(기본 86400초, 유한한 양수)로 제한합니다. 허용량을 다 쓰면 게이트가 스스로 깨어나 닫히고, 엔진은 마감을 연장하지 않고 즉시 만료시켜 `deadline_exceeded`로 끝냅니다(남은 intent는 `timeout`). 따라서 실행 전체 벽시계 상한은 `max_run_seconds + max_total_pause_s` + 위 유예 시간입니다.
- 일시정지 요청은 `queued`·`running`이고 취소·정지 요청이 없을 때만 받습니다. 라운드 루프가 끝나 합성·정산이 시작되면 엔진이 게이트를 닫습니다. 그래서 이후 요청과 그 밖의 잘못된 전이(종료된 실행 정지, `running` 재개 등)는 `RunStateConflict`(HTTP 409 `invalid_run_state`)입니다. `pause_control` 인자를 받지 않는 사용자 엔진은 정지를 거부합니다.
- 정지 중 `cancel_run()`은 게이트를 즉시 깨워 취소가 진행됩니다. `RunManager.shutdown()`은 풀을 기다리기 전에 `pause_requested`·`paused` 실행을 취소하고(운영자가 멈춘 점검을 재개하지 않음) 모든 게이트를 닫습니다. 그래서 `shutdown(wait=True)`가 정지된 실행 때문에 멈추지 않습니다.
- `RunManager.wait(run_id, timeout_s=…)`는 시간이 지나면 `TimeoutError`만 던지고 실행을 취소하지 않습니다. 실험 러너는 `run_wait_s`가 지나면 취소하고 15초를 더 기다립니다. 그때도 끝나지 않았으면 현재 스냅샷으로 종료 코드 1을 돌려줍니다(트레이스백 없음).

## 8. 도메인별 한도 (각 문서가 정본)

| 영역 | 한도 예 | 문서 |
|---|---|---|
| 트래픽 캡처 프록시 | `max_request_body_bytes`, `upstream_timeout_s`, `client_timeout_s`, `max_request_duration_s`, `max_total_requests` | [traffic.md](../api/traffic.md) |
| 로컬 HTTP 제어면·SSE | `max_concurrent_connections`, `max_concurrent_streams`, `request_timeout_s`, `max_stream_duration_s`, 이벤트 페이지 크기 | [server.md](../api/server.md) |
| 도구 어댑터 | `ShellAdapter`·`MCPAdapter`의 `timeout_s`, 출력 크기 | [adapters.md](adapters.md) |
| 상태 변경 승인 | 승인 기록의 `max_calls`, `expires_at` | [README](../../README.md#상태-변경-요청의-승인) |
| 단독 Claude Code 후처리기 (`base_harness.postprocess`) | `--timeout` (기본 `120`초, 최대 `600`초), `MAX_INPUT_BYTES` (`131,072`), `MAX_OUTPUT_BYTES` (`65,536`), 종료 코드 `0`/`1`/`2`/`124`/`130` | [postprocess.md](postprocess.md) |

## 9. 기준 설정 확인

로컬 헤더 점검 예시의 설정값은 [local-baseline.json](../../experiments/local-baseline.json)에 있습니다. 예산 배분과 결과 해석은 [실험 안내](../../experiments/README.md#로컬-기준-설정)를 참고합니다.

저장소 루트에서 다음 명령을 실행하면 모델 호출 없이 기본값까지 반영한 유효 설정을 확인할 수 있습니다.

```sh
uv run run-plan check experiments/local-baseline.json
```
