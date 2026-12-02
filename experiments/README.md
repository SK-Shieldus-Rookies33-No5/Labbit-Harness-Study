# experiments/ — 실험 설정(입력 전용)

수정 일시: 2026-12-02 15:34 KST (UTC+09:00)

실제 실험을 **JSON 한 파일**로 서술한다. 이 폴더에는 입력만 두고, 산출물은 `runs/`(gitignore)에 쓴다.
예제(`examples/`)가 설정 파일을 쓸 때도 **같은 검증 계약·러너**(`base_harness.run_plan`)를 쓴다. 로더/스키마는 하나뿐이다.

| 위치 | 역할 |
|---|---|
| `experiments/*.json` | 실험 서술(목표·대상·예산·타임아웃). **비밀 없음** |
| `providers/*.json` | 모델 설정(provider-1). API 키는 `api_key_env`가 가리키는 환경 변수/`.env` |
| `prompts/` | 프롬프트 원문(`base_harness.prompts.load_prompt`) |
| `examples/` | 학습용 단계별 예제 |
| `runs/` | 모든 산출물(이벤트, 보고서, 유효 설정) |

## 스키마 `experiment-1`

알 수 없는 필드, 잘못된 타입(`true`는 정수가 아님), 범위 밖 값, 잘못된 JSON, 파일 없음은 모두 **오류**다.
오류 형식: `<파일>: <JSON 경로>: <이유>` (예: `$.budgets.max_rounds`). 조용한 대체값·env 치환·코드 실행은 없다.

| 필드 | 필수 | 설명 |
|---|---|---|
| `schema_version` | O | 반드시 `"experiment-1"` |
| `name` | O | `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`; run_id 접두사 |
| `objective` | O | 목표 문장. `{base_url}`은 실행 시 대상 주소로 치환. `{{ENV:VARIABLE_NAME}}`은 실행 시 환경 변수로 치환하며 유효 설정에는 원래 자리표시자만 기록 |
| `auth_header` | 선택 | 예: `{"name":"Authorization","value_env":"LAB_AUTH_HEADER"}`. 마스킹 대상인 인증 헤더 이름과 환경 변수 **이름**만 선언한다. `check`와 유효 설정에는 선언이 남고, 매 라운드 플래너에는 헤더 이름과 `declared_only` 상태만 전달된다. `run`은 환경 변수 값이 없거나 잘못되면 실행 전에 오류를 낸다. 워커는 `auth_context_id: "experiment_auth"`로 대상 origin에 보내는 HTTP 요청에 인증 헤더를 사용할 수 있다. 인증값은 모델 입력·도구 인자에 넣지 않는다. |
| `target` | O | `{"base_url": "http://host:port/", "allowed_hosts": ["host:port"]}` — 사용자가 직접 선언한 대상만. `allowed_hosts`에 대상 호스트가 있어야 함 |
| `budgets` | | `max_rounds`(1–100, `0`이면 `run_s` 시간 제한을 따르는 자동 모드) `max_intents_per_round`(1–50) `max_total_intents` `max_total_steps` `max_total_tool_calls` `min_intent_steps`(0–200) `min_intent_tool_calls`(0–1000) `max_concurrency`(1–16) `max_no_progress_rounds` `stop_on_worker_failure`(bool) `max_planner_steps_per_round`(1–100) `max_planner_tool_calls_per_round`(0–100). 두 `min_intent_*` 값은 각각 `loop.max_steps`·`loop.max_tool_calls` 이하. 생략하면 `RunConstraints` 기본값. 각 한도의 의미·기본값·상호작용은 **[docs/runtime/execution-limits.md](../docs/runtime/execution-limits.md) §1·§4·§5**가 정본이다 |
| `loop` | | intent별 워커 한도 `max_steps` `max_tool_calls` `repeat_call_limit` `max_truncated_retries` `stop_after_findings` (`LoopLimits`, 정본: [execution-limits §1](../docs/runtime/execution-limits.md)) |
| `timeouts` | | 시간 예산(초, 단조 시계). `run_s` 실행 전체 · `planner_round_s` 플래너 라운드 1회 · `request_s` 모델 호출 1회 상한 · `finalize_reserve_s` 최종 합성용으로 `run_s`에서 떼어 두는 시간 · `tool_s` 도구 1회 타임아웃 · `run_wait_s` 매니저 대기 한도(초과 시 취소). `run_s`·`planner_round_s`·`request_s`는 `null` 허용. 키별 기본값과 시간 자르기 규칙은 [execution-limits §1·§3](../docs/runtime/execution-limits.md). 관계 검증: `finalize_reserve_s < run_s`, `planner_round_s ≤ run_s`, `request_s ≤ run_s`, `run_wait_s ≥ run_s+1` |
| `provider_file` | | 플래너·워커가 함께 쓰는 기본 provider JSON 경로(아래 경로 규칙) |
| `planner_provider_file` | | 플래너 전용 provider JSON 경로. 생략하면 `provider_file`로 내려간다 |
| `worker_provider_file` | | 워커 전용 provider JSON 경로. 생략하면 `provider_file`로 내려간다 |
| `worker_profile_provider_files` | | `{profile_id: provider-1 경로}`. 워커 프로필별로 모델을 달리 쓴다(아래 「프로필별 워커 모델」). 최대 32개, id는 `[A-Za-z0-9_-]{1,64}`, `reporting_audit`는 예약어. 경로는 JSON 기준 상대 경로 |
| `private_tools` | | 선택한 실험에서만 `sqlmap_sqli_scan`을 SQLi proof 워커에 제공. `executable`, 대상 출처의 `approval_url`, `methods`(GET/POST), `max_requests`(1–100), `timeout_s`(≤600), `max_calls`(1–10)를 지정. 실행 시 자동 승인 옵션 또는 대화형 승인이 필요 |
| `output` | | `{"dir": ...}` 산출물 기준. 기본 `runs/experiments/<name>` (실행 CWD 기준) |

**대상**: 하네스는 대상을 **띄우지 않는다**(데모 서버·가짜 모드 없음). `local-baseline.json`의 `http://127.0.0.1:8080/`는
**자리 표시자**이므로 **본인이 점검 권한을 가진 로컬 대상 주소로 바꿔 쓴다**. 권한 확인은 전적으로 사용자 책임이다.

## 로컬 기준 설정

[local-baseline.json](local-baseline.json)은 로컬 HTTP 응답의 보안 헤더를 점검하는 예시다. 최종 요약에는 실제로 점검한 엔드포인트와 발견했지만 응답 헤더를 확인하지 못한 엔드포인트를 구분해 기록한다.

[time-limited-baseline.json](time-limited-baseline.json)은 같은 로컬 점검을 `max_rounds: 0`으로 실행하는 예시다. 라운드 수 제한 대신 `timeouts.run_s: 600`을 사용한다. `finalize_reserve_s: 90`이므로 일반 탐색 작업은 최대 510초, 종료 합성은 남은 예약 시간 안에서 진행한다. 전체 intent·모델 단계·도구 호출·무진전 한도는 별도 보호 장치로 계속 적용된다. `max_rounds`를 생략하면 자동 모드가 아니라 기본값 4라운드가 적용된다.

반복 플래너의 결정 JSON이 검증에 실패하면 오류를 이벤트 로그에 남기고, `max_planner_steps_per_round`에 남은 단계가 있을 때 오류 메시지와 함께 같은 라운드의 수정 결정을 한 번 요청한다. 오류가 반복되거나 단계가 남지 않으면 기존처럼 `planner_error`로 종료한다. 재시도까지 허용하려면 해당 값을 최소 2로 둔다.

실험 작성자가 JSON에 목표와 한도를 정한다. 실행자가 CLI에 파일을 지정하면 `load_experiment`가 값을 검증하고, `run_experiment`가 `RunManager`를 통해 엔진을 시작한다. 아래 수치는 이 파일을 선택한 실행에 적용된다.

| 설정 | 설정 주체 | 적용 객체와 범위 | 실행·집행 주체 |
|---|---|---|---|
| `schema_version`, `name`, `output.dir` | 실험 작성자. 실행자가 CLI의 `--out-dir`로 출력 위치를 지정할 수 있음 | 입력 파일 형식, 실험 이름, 실행별 산출물 디렉터리 | 로더가 형식과 이름을 검증한다. 러너는 실행 ID와 디렉터리를 만들고 유효 설정을 기록한다. |
| `provider_file`, `planner_provider_file`, `worker_provider_file` | 실험 작성자가 파일을 고르고 제공자 설정 작성자가 모델·요청 기본값을 정함. 실행자는 `--provider-file`(공통)·`--planner-provider-file`·`--worker-provider-file`로 선택 가능 | 플래너와 워커의 모델 클라이언트(역할별 분리 가능). 기준 파일은 `providers/basalt.json` | 러너가 선택된 제공자 설정을 하네스에 전달하고 모델 클라이언트가 요청을 보낸다. |
| `objective`, `target` | 실험 작성자 | `ObjectiveSpec`의 점검 목표와 대상 범위 | 러너가 목표에 대상 주소를 채운다. 플래너는 이 목표로 작업을 제안하고, 도구 실행 시 정책 검사가 허용 호스트를 확인한다. |
| `budgets.max_total_steps`, `max_total_tool_calls` | 실험 작성자 | `RunConstraints`가 적용되는 실행 1건. 모델 25단계, 도구 30회 | `ExplorationEngine`이 최종 판정 1단계를 예약하고 나머지 24단계를 플래너와 워커에 배분한다. 도구 사용량도 실행 전체에서 합산한다. |
| `budgets.min_intent_steps`, `min_intent_tool_calls` | 실험 작성자 | 도구를 선택한 각 intent의 계획 단계·호출 예산 하한. 기본 8단계·16호출(생략 시 `loop.max_*`를 넘지 않게 낮춤) | 플래너가 더 작은 값을 제안해도 검증 단계에서 하한까지 올린다. 전체 잔여 예산이 부족하면 엔진이 배정량을 줄이거나 작업을 미룬다. |
| `max_rounds`, `max_intents_per_round`, `max_total_intents`, `max_concurrency`, `max_no_progress_rounds` | 실험 작성자 | 실행당 4라운드·5개 intent, 라운드당 최대 2개 intent, 동시 워커 1개, 같은 후보 구성의 연속 무진전 2라운드 | 플래너가 다음 intent를 제안한다. 엔진이 잔여 예산에 맞춰 배정하고 워커를 시작하며 다음 라운드 진행 여부를 결정한다. |
| `max_planner_steps_per_round`, `max_planner_tool_calls_per_round` | 실험 작성자 | 플래너의 `decide()` 한 번에 모델 1회·도구 0회 | 엔진이 남은 예산을 전달하고 `Planner`가 해당 범위에서 모델을 호출한다. |
| `loop.max_steps`, `loop.max_tool_calls`, `loop.repeat_call_limit` | 실험 작성자가 워커 상한을 설정하고, 플래너가 각 `IntentTask`의 단계·도구 예산을 요청 | 워커 1개가 실행하는 intent 1개. 최대 6단계·10호출, 같은 도구·인자는 세 번째 요청부터 건너뜀 | 플래너가 요청값을 설정 상한 안에서 검증한다. 엔진이 전체 잔여량에 맞춰 배정하고, 워커의 `AgentLoop`가 배정량과 반복 제한을 집행한다. |
| `timeouts.run_s`, `planner_round_s`, `finalize_reserve_s` | 실험 작성자 | 실행 전체 600초 중 일반 작업 510초, 최종 판정 90초. 계획 결정 1회는 최대 120초 | 엔진이 단계별 마감을 관리한다. 한도로 멈추면 엔진이 `Planner.finalize()`를 호출하고 플래너가 기존 결과로 도구 없이 판정한다. |
| `timeouts.request_s`, `tool_s` | 실험 작성자. 모델 제공자 설정과 개별 도구 스펙도 적용 | 모델 HTTP 요청 1회에 최대 90초(플래너·워커 공통 상한 하나), 도구 호출 1회의 기본값 15초 | `OpenAICompatClient`가 제공자 타임아웃과 남은 시간을 함께 적용한다. `DefaultToolExecutor`는 도구별 타임아웃이 있으면 그 값을 사용하고 남은 시간으로 제한한다. |

예를 들어 마지막 도구 호출로 점검을 마치면 종료 사유는 `max_total_tool_calls`다. 최종 판정에서 기존 기록으로 목표 달성을 확인하면 `objective_outcome=achieved`(종료 코드 0), 근거가 부족하면 `incomplete`(2)다. 라이브러리 기본값과 다른 종료 사유는 [실행 한도 문서](../docs/runtime/execution-limits.md)에 있다.

## 경로·우선순위

- JSON 안의 상대 경로(`provider_file`, `planner_provider_file`, `worker_provider_file`, `output.dir`)는 **JSON 파일이 있는 디렉터리** 기준. CLI `--out-dir`/`--provider-file`/`--planner-provider-file`/`--worker-provider-file`은 **CWD** 기준.
- `--out-dir`이 `output.dir`을 덮어쓴다.
- provider 선택은 **역할(플래너 `planner`/워커 `worker`)별**로 한다. 역할 R의 우선순위(레이어 먼저, 레이어 안에서 역할 우선):
  CLI `--R-provider-file` > CLI `--provider-file` > JSON `R_provider_file` > JSON `provider_file` > 환경 `LLM_R_PROVIDER_FILE` > 환경 `LLM_PROVIDER_FILE`.
  한 역할만 지정하면 다른 역할은 아래 레이어로 내려간다. CLI `--provider-file`은 JSON의 역할별 필드를 덮어쓴다(`run`은 stderr에 한 줄 알림을 출력). 역할 하나라도 아무것도 없으면 `no model provider file selected` 오류(대체 없음).
- 플래너와 워커가 서로 다른 provider를 쓰면 API 키도 각 provider JSON의 `api_key_env`로 따로 둘 수 있다(키는 JSON·유효 설정에 쓰지 않는다).
- `timeouts.request_s`는 두 역할이 공유하는 상한 하나다. 역할별 차이는 provider의 `timeout_s`로 둔다(실제 타임아웃 = min(provider `timeout_s`, `request_s`, 남은 마감)).
- `profiles/workers/*.json`은 모델 설정을 담지 않는다(능력 계약). 런타임 `WorkerProfile.model`은 워커 모델을 쓴다.
- `check`는 모델·네트워크·API 키·`.env`를 읽지 않는다.

## 프로필별 워커 모델 (`worker_profile_provider_files`)

선택 필드다. 워커 프로필 id마다 다른 provider-1 파일을 지정하면 그 프로필의 intent만 해당 모델로 실행한다.

```json
{
  "provider_file": "../providers/basalt.json",
  "worker_profile_provider_files": {
    "http_security_headers": "../providers/openai-gpt-6-luna.json",
    "general": "../providers/basalt.json"
  }
}
```

- 키는 `[A-Za-z0-9_-]{1,64}`, 최대 32개, `reporting_audit`는 예약어(오류). `general`은 허용되며 general 프로필만 덮어쓴다.
- 항목이 없는 프로필은 기본 워커 provider(`worker_provider_file`/`provider_file`/환경)를 쓴다. **기본 워커 provider는 여전히 필수**다.
- 우선순위: CLI > JSON > ENV. CLI 워커 override(`--provider-file` 또는 `--worker-provider-file`)가 있으면 JSON의 `worker_profile_provider_files`는 **전부 무효**가 된다(파일을 열지 않고 stderr에 알림 한 줄, `effective.json`에 `worker_profile_provider_overridden_by_cli` 기록). Phase 2에는 프로필별 환경 변수와 `--worker-profile-provider-file` CLI 플래그가 없다.
- 알 수 없는 프로필 id: `load`/`check`는 문법만 검사한다(`check`는 stderr 경고, 종료 코드 0). `run_experiment`와 UI 시작은 아무것도 만들기 전에 거부한다.
- `experiment.effective.json` 키: `worker_profile_provider_files`, `worker_profile_provider_selections`(`{id: {source, file, exists, note}}`, run 후 `model` 추가; `base_url`·API 키 이름은 기록하지 않음), `worker_profile_provider_overridden_by_cli`.
- **개인정보 주의(P2-9)**: `document_summary`/`document_comparison`은 사용자가 첨부한 비공개 문서를 다룬다. 이 프로필에 다른 provider를 지정하면 첨부 문서 내용이 그 provider로 전송된다.
- **프로필 삭제 복구**: `delete_worker_profile`은 job 참조를 검사하지 않는다. 삭제된 id를 참조하는 job은 목록에 남고, 시작하면 해당 id를 명시한 `invalid_job_config`로 거부된다. job 편집 시트에서 그 행의 값을 비우고 저장하거나(또는 JSON에서 키를 제거) 하면 복구된다.

## 실행

SQLi private tool을 사용하는 실험은 저장소 루트에서 `./setup.sh`를 먼저 실행해
의존성과 공식 sqlmap 소스를 준비한다.

```sh
# 검증 + 유효 설정 출력 (모델·네트워크·서버 없음, 키를 읽지 않음)
uv run run-plan check experiments/local-baseline.json
uv run python app.py check experiments/local-baseline.json
# 실행 (실제 모델 호출 — 키는 provider JSON의 api_key_env; 대상은 직접 띄워 둔다)
uv run run-plan run experiments/local-baseline.json
uv run python app.py experiments/local-baseline.json
# allowed_hosts 안의 유효한 HTTP 권한 요청만 자동 승인
uv run python app.py experiments/local-baseline.json --auto-approve-in-scope
```

`app.py`에 실험 JSON만 전달하면 `run-plan run`과 같은 실행을 시작한다. 설정 확인은
`app.py check`를 쓴다. 기본 실행에서는 플래너가 제안한 HTTP 도구·메서드·URL
패턴·호출 횟수를 대화형 터미널에 표시하고 `y` 입력 후 워커에 반영한다.
`--auto-approve-in-scope`는 이 검토 입력을 생략한다. 제안 URL의 호스트가
`target.allowed_hosts` 밖이면 어느 방식에서도 거부한다. 승인 파일은 필요하지 않다.
승인된 범위와 호출 예산은 실행 중에만 적용되고, 승인 방식은
`experiment.effective.json`의 `permission_approval`에 기록된다.

콘솔 스크립트: `run-plan`. 종료 코드: 목표 달성 0 · 실패 1 · 미완료 2 · 취소 130,
설정 오류 64(메시지만 출력, 트레이스백 없음), 인자 사용법 오류 2(argparse).

Python에서: `cfg = load_experiment(path)`; `run_experiment(cfg, out_dir=None, provider_file=None)`.

## 산출물

`runs/experiments/<name>/<run_id>/` 아래에 `experiment.effective.json`(비밀 없는 유효 설정: provider는 경로·모델 ID만),
`engine.events.jsonl`, 보고서가 생긴다. 유효 설정에는 항상 `planner_provider_file`, `worker_provider_file`,
`provider_selections`(`{planner: {source, file, exists, note, model(run만)}, worker: {...}}`)가 기록된다.
기존 `provider_file`/`provider_selection`은 worker 항목과 같다. `base_url`·`api_key_env`는 기록하지 않으며,
`check`는 오프라인이라 `.env`나 provider 파일을 읽지 않는다.

## 새 실험 추가·재현

1. `local-baseline.json`을 복사해 `name`/`objective`/`budgets`를 바꾼다.
2. `check`로 검증하고, 같은 JSON + 같은 provider 파일로 `run`을 반복한다(`experiment.effective.json`이 기록).

## 한계

프로그램에서만 다루는 것(JSON 아님): 사전 승인 파일(approvals)·`planner_tools`·reporter/search 옵션
(해당 공개 API가 JSON 설정을 받지 않음). 모델 재시도·타임아웃은 provider JSON이 정한다. live 실행은 모델 비용이 든다.
### 필수 작업 종료 검토 (선택)

실험 JSON의 `required_work`는 필수 작업 ID별로 **각각 단독으로 그 작업을 완료할 수 있는**
intent ID를 나열한다. 예: `"required_work": {"report": ["report", "report_followup"]}`.
서로 다른 두 단계가 모두 필요하면 별도 필수 작업으로 선언한다. 이름 접미사나 자유문에서
연결을 추측하지 않는다. 플래너는 이 매핑을 설정에서 직접 받으므로 목표 문구에 ID를 반복하지 않는다.
정상 종료 시 해당 ID의 정상 완료 기록이 없거나 오류·미완료 기록만 있으면
`incomplete_work`에 `required_work_unfinished`가 남고 결과는 `incomplete`가 된다.
이는 실행 기록에 대한 검사이며 증거의 내용 검증이나 재시도 예약이 아니다.
