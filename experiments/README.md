# experiments/ — 실험 설정(입력 전용)

수정 일시: 2026-12-06 23:16 KST (UTC+09:00)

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
| `budgets` | | `max_rounds`(1–100, `0`이면 `run_s` 시간 제한을 따르는 자동 모드) `max_intents_per_round`(1 이상, 상한 없음) `max_total_intents`(1 이상, 상한 없음) `max_total_steps` `max_total_tool_calls` `min_intent_steps`(0–200) `min_intent_tool_calls`(0–1000) `max_concurrency`(1–16) `max_no_progress_rounds` `stop_on_worker_failure`(bool) `max_planner_steps_per_round`(1–100) `max_planner_tool_calls_per_round`(0–100). 두 `min_intent_*` 값은 각각 `loop.max_steps`·`loop.max_tool_calls` 이하. 생략하면 `RunConstraints` 기본값. 각 한도의 의미·기본값·상호작용은 **[docs/runtime/execution-limits.md](../docs/runtime/execution-limits.md) §1·§4·§5**가 정본이다 |
| `loop` | | intent별 워커 한도 `max_steps` `max_tool_calls` `repeat_call_limit` `max_truncated_retries` `stop_after_findings` (`LoopLimits`, 정본: [execution-limits §1](../docs/runtime/execution-limits.md)) |
| `timeouts` | | 시간 예산(초, 단조 시계). `run_s` 실행 전체 · `planner_round_s` 플래너 라운드 1회 · `request_s` 모델 호출 1회 상한 · `finalize_reserve_s` 최종 합성용으로 `run_s`에서 떼어 두는 시간 · `tool_s` 도구 1회 타임아웃 · `run_wait_s` 매니저 대기 한도(초과 시 취소). `run_s`·`planner_round_s`·`request_s`는 `null` 허용. 키별 기본값과 시간 자르기 규칙은 [execution-limits §1·§3](../docs/runtime/execution-limits.md). 관계 검증: `finalize_reserve_s < run_s`, `planner_round_s ≤ run_s`, `request_s ≤ run_s`, `run_wait_s ≥ run_s+1` |
| `provider_file` | | 플래너·워커가 함께 쓰는 기본 provider JSON 경로(아래 경로 규칙) |
| `planner_provider_file` | | 플래너 전용 provider JSON 경로. 생략하면 `provider_file`로 내려간다 |
| `worker_provider_file` | | 워커 전용 provider JSON 경로. 생략하면 `provider_file`로 내려간다 |
| `judge_provider_file` | | Layer 3 Judge 전용 provider JSON 경로(opt-in). 생략하면 Judge 비활성이며 `provider_file`·역할 파일·환경 변수로 대체하지 않는다. CLI `--judge-provider-file`만 덮어쓴다 |
| `worker_profile_provider_files` | | `{profile_id: provider-1 경로}`. 워커 프로필별로 모델을 달리 쓴다(아래 「프로필별 워커 모델」). 최대 32개, id는 `[A-Za-z0-9_-]{1,64}`, `reporting_audit`는 예약어. 경로는 JSON 기준 상대 경로 |
| `coverage_checks` | | 커버리지 정산 선언. 받는 값은 `{"bola": {"methods": ["GET"]}}` 하나다(아래 「커버리지 점검 선언」) |
| `worker_profiles` | | 이 실행이 쓸 워커 프로필 ID 목록. 두 가지로 쓰인다. (1) `general`을 포함하면(예: `["general", "sqli_proof"]`) 플래너에 실리는 프로필 카드와 `profile_id` 허용 값만 이 목록으로 줄어든다. (2) `general` 없이 점검 프로필(`xss_proof`, `sqli_proof`, `bola_idor`, `file_download_proof`)만 1~4개 적으면 스캔 전용 실행이 된다: 선택한 점검의 프로필과 도구만 실리고, 목표에 "선택한 점검만 수행" 문장이 덧붙으며, 선택한 점검마다 스캔 도구 결과가 있어야 완료된다. `coverage_checks.bola`는 `bola_idor`를 목록에 요구한다. `general`을 포함한 목록에서는 `private_tools.sqlmap_sqli_scan`이 `sqli_proof`, `file_download`가 `file_download_proof`, `worker_profile_provider_files`의 키가 그 프로필을 요구한다. 생략하면 모든 프로필을 쓴다. 이전 이름 `scan_profiles`는 읽을 때만 같은 뜻으로 받아들이고, 둘을 함께 쓰면 오류다 |
| `planner_guidance` | | 반복 플래너에 명시적으로 주입할 도메인 가이드 목록(`["bola"]`, `["xss"]`, `["sqli"]`, `["file_download"]` 중 중복 없는 1개 이상). 스캔 전용 선택과 구조 설정(`coverage_checks.bola`, `file_download`, XSS 실행 목표) 밖에서 첫 라운드부터 해당 `*_guidance`와 `messages[0]` 도메인 절차를 싣는 유일한 방법이다. `objective` 문구는 읽지 않으므로 취약점 이름·부정("SQLi 제외")·프로필 ID를 적어도 가이드가 켜지거나 꺼지지 않는다. 가이드는 그 도메인의 전문 프로필(`bola_idor`, `xss_proof`, `sqli_proof`, `file_download_proof`)을 배정할 수 있는 실행에만 실린다 |
| `private_tools` | | 선택한 실험에서만 비공개 호스트 도구를 제공. `sqlmap_sqli_scan`(SQLi proof 워커용): `executable`, 대상 출처의 `approval_url`, `methods`(GET/POST), `max_requests`(작업별 호출 1회 요청 상한, 1 이상 정수, 기본 40, 전역 상한 없음), `timeout_s`(≤600), `max_calls`(1 이상 정수, 기본 1)를 지정. `pentest_oracle`(`pentest_oracle` 프로필 워커용): 아래 「호스트 오라클 선언」. 둘을 함께 적을 수 있다. 실행 시 자동 승인 옵션 또는 대화형 승인이 필요 |
| `llm_admission` | | 검증기가 증명하지 않은 모델 판정을 어떻게 게시할지. `"admit"`(생략 시와 같은 기존 동작, `assurance-1`) 또는 `"review_only"`(`PASS`/`FAIL`을 `REVIEW`로 게시하고 제안 판정을 남김, `assurance-2`). `private_tools.pentest_oracle`을 선언한 실험은 반드시 적는다. CLI `--llm-admission`이 덮어쓴다. 환경 변수는 없다 |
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

### 커버리지 점검 선언 (`coverage_checks`)

`coverage_checks` 를 적은 실험은 "점검을 다 했는가"로 정산한다. 지금 받는 점검은 BOLA 읽기와 SQLi 쿼리(아래 2a단계 절) 둘이다.

```json
"coverage_checks": {"bola": {"methods": ["GET"]}}
```

- **뜻:** 실행 중 관찰된 GET 객체 경로(같은 origin·경로 형태·쿼리 키)마다, 두 계정이 소유자 기준·요청자 기준·교차 조회 세 요청을 한 워커에서 보내고 `bola_verify_case` 가 교차 응답까지 평가한 기록이 있어야 `achieved` 다. 권한 거부, 경로 불일치, 예산 소진, 워커 중단, 모델이 적은 REVIEW 는 경로를 닫지 않는다. 발견 공백(인벤토리가 성공 응답을 하나도 검사하지 않음, 받은 HTML 문서나 JavaScript 를 인벤토리하지 않음, 부분 분석, 후보 상한)과 계정 공백(유효한 사례가 하나도 없는데 `browser_login` 에 성공한 계정이 둘 미만)도 미완료다. POST 후보는 범위 밖으로 장부에 남는다.
- **성공의 뜻:** "관찰된 GET 객체 경로 전부에 두 계정 교차 요청을 보내 응답을 평가했다"이다. 방문하지 않은 페이지의 경로는 장부에 없다. 검증기의 공개 판정은 여전히 REVIEW 이며, 교차 응답 평가(읽기 확인, 차단 등)는 결정의 `coverage.bola.details` 건수로 본다.
- **검증:** `methods` 는 필수이고 정확히 `["GET"]` 이어야 한다. 빈 배열, 다른 메서드, 다른 키, `bola`·`sqli` 이외의 점검은 설정 오류다. `auto_criteria: true`, 같은 산출물(`coverage_bola`)을 적은 `criteria`, `private_tools.sqlmap_sqli_scan` 과 함께 쓸 수 없다(sqlmap 실행 뒤에는 인벤토리가 부분 분석이 되어 장부가 닫히지 않는다). `criteria` 에 `coverage_ledger` 규칙을 직접 적는 것과 HTTP API 로 선언하는 것은 거부한다.
- **기록:** 유효 설정과 목표 메타데이터의 `criteria_approval` 은 `auto_proposed:coverage-ledger-v1` 이고, 결정에는 `coverage`(건수)와 `coverage_unfinished`(`bola:<단위 ID>`)가 실린다. 문자열 목록은 [README 의 1b단계 표](../README.md#커버리지-정산-bola-읽기-장부와-선언-1b단계)에 있다.
- **한계:** `browser_login` 을 쓰지 않는 인증으로 후보가 0개인 실행은 미완료다. 경로에 객체 자리가 둘 이상이거나 쿼리에 객체 자리가 있는 단서는 닫을 수 없어 미완료로 남는다.
- **예:** `bank-idor-bola-coverage.json` 은 `bank-idor-bola.json` 에 이 선언만 더한 설정이다(이름과 출력 폴더는 따로). 기존 `bank-idor-bola.json` 은 선언이 없어 계속 `criteria_unspecified` 로 끝난다. 이 선언으로 실제 대상을 돌린 기록은 아직 없다.

#### SQLi 쿼리 선언 (`coverage_checks.sqli`, 2a단계)

```json
"coverage_checks": {
  "sqli": {
    "locations": ["query"],
    "verifiers": ["sqli_verify"],
    "targets": [
      {"method": "GET", "path": "/api/catalog/branches/items", "parameters": ["category"]}
    ]
  }
}
```

- **분모는 운영자가 적는다.** 대상 경로마다 쿼리 파라미터 이름이 필수이고, 관찰에서 이름을 추론하지 않는다. 아무도 요청하지 않은 대상도 `not_attempted` 행으로 장부에 있다. 경로 자리표시자(`{id}`)는 `out_of_scope` 행으로 보인다.
- **성공의 뜻:** "선언한 경로의 선언한 쿼리 파라미터마다 `sqli_verify` 의 9건 요청 사슬이 전송됐고 오류 기반 단일 따옴표 기법으로 PASS 또는 FAIL 판정을 받았다." 취약 0건(전부 PASS)도 달성이고, FAIL 이 있어도 점검은 끝난 것이다. **REVIEW 는 미완료다.** "SQLi 없음"으로 읽지 않는다.
- **닫히지 않는 경우:** 요청이 정책에 막힘·승인 없음, 대상이 403·429·401·407·3xx 응답, 응답 본문 잘림·응답 없음·타임아웃, 헤더·세션·다른 파라미터 변경, `no-store` 누락·JSON 계약 아님·세트 간 불일치(모두 검증기 REVIEW), 예산 소진·워커 중단, 모델이 글로 쓴 판정, 이름만 같은 대체 도구나 다른 저장소로 만든 같은 구현의 PASS, 대상 파라미터 값이 보관본에서 가려지는 경우(F9). 플래너가 열린 단위를 두고 끝내면 정산이 `coverage_unfinished` 로 낮춘다.
- **엔진 제약:** `sqli_verify` 는 그 워커가 해당 경로로 보낸 모든 요청을 수집 순서대로 요구한다. 열린 단위 하나에 워커 하나를 쓰고, 그 워커는 계획한 9건 외에 같은 경로를 요청하지 않는다. 실제 값은 앞선 다른 워커가 관찰한다.
- **함께 쓸 수 없는 것:** `auto_criteria`, 같은 산출물의 `criteria`, `private_tools.sqlmap_sqli_scan`. `worker_profiles` 를 적으면 `sqli_proof` 를 포함해야 한다. 그래서 `bank-sqli.json`, `bank-skill-checks.json` 은 이 선언으로 풀리지 않는다.
- **출고 파일과 짝 파일:** 출고된 `lab-sqli-one-api.json`, `stage-sqli.json`, `lab-sqli-branches.json`, `bank-sqli.json` 은 바꾸지 않는다(원본의 성공 조건은 REVIEW 를 포함하므로 좁은 종결과 뜻이 다르다). 선언형 짝 파일은 운영자가 경로별 쿼리 파라미터 이름을 확정한 뒤에 새 파일(`*-coverage.json`)로 둔다. 지금 목표 문장들은 이름을 적지 않고 "관찰하라"고만 하므로 이 변경에서는 짝 파일을 만들지 않았다.

#### 파일 다운로드 기준의 도달 가능한 결과

출고 경로의 `file_download_verify` 는 관찰된 다운로드에 `evaluate_observed` 를 쓰고, 이 평가기는 FAIL 아니면 REVIEW 만 낸다.

| 대상의 상태 | 검증기 판정 | 정산 |
|---|---|---|
| 변형 요청 응답에 마커가 모두 있고 정상·복원 응답에는 없음 | FAIL `TRAVERSAL_TARGET_CONTENT_OBSERVED` | 행 1건 → 기준 충족 → 다른 미완료가 없으면 `achieved` |
| 경로 변형이 막힘(깨끗한 대상) 또는 응답 불안정 | REVIEW `TRAVERSAL_CONTENT_INCONCLUSIVE` | 행 없음 → `incomplete` |
| `file_download` 블록 없음 | REVIEW `OBSERVED_DOWNLOAD_REQUIRES_CONTROLLED_FILE` | `incomplete` |
| PASS `PATH_BLOCKED_IN_TESTED_SCOPE` | 운영자가 `TraversalCase` 를 준 다른 평가기에서만 | 실험 설정 경로로는 도달하지 않음 |

따라서 이 기준은 취약한 대상에서만 달성되고 "0건 달성"은 불가능하다(`coverage_file_download` 장부의 몫). `bank-file-download-basalt.json`·`-spark.json` 은 운영자 결정 전까지 그대로 둔다(본판에 맞추면 실행 범위·기준·비교 가능성이 바뀐다).

### 호스트 오라클 선언 (`private_tools.pentest_oracle`)

운영자가 이 선언을 적은 실험에서만 `pentest_oracle` 프로필의 워커가 `pentest_oracle` 도구를 받는다. 워커는 기록된 요청의 호출 ID, 파라미터, 종류만 주고 호스트가 요청을 다시 만들어 보내고 판정한다. 공개 문자열은 [README의 계약 표](../README.md#호스트-오라클-검증-계약-pentest_oracle), 설계는 [상세 설계 9장](../docs/engineering/pentest-ai-detailed-design.md#9-설정-스키마)에 있다.

```json
{
  "llm_admission": "review_only",
  "private_tools": {
    "pentest_oracle": {
      "python": "/opt/ptai-venv/bin/python",
      "ptai_version": "1.6.2",
      "approval_url": "http://127.0.0.1:8080/*",
      "bundles": ["xss", "redirect"]
    }
  }
}
```

| 필드 | 필수 | 값 |
|---|---|---|
| `python` | ✓ | `ptai`가 설치된 Python 인터프리터의 절대 경로. 적힌 그대로 쓴다(`PATH` 탐색, `~`, 변수 확장 없음). 실행 가능한 일반 파일이어야 한다. CLI `--pentest-oracle-python`이 덮어쓴다 |
| `ptai_version` | ✓ | `"1.6.2"`만 받는다 |
| `approval_url` | ✓ | 승인할 URL 패턴. `target.base_url`과 스킴·호스트·포트(netloc)가 같아야 하고 경로는 `/`로 시작한다. 쿼리, 프래그먼트, 사용자 정보(`user:pass@`)는 적을 수 없고 호스트 자리에 `*`를 쓸 수 없다. 경로의 `*`는 임의 문자열이다(`sqlmap_sqli_scan.approval_url`과 같은 규칙) |
| `bundles` | ✓ | `sqli`(종류 `sqli`), `xss`(`reflection`), `redirect`(`open_redirect`), `injection`(`ssti`) 중 1개 이상 |
| `methods` | | `GET`, `POST` 중 1개 이상, 중복 없이. 기본 `["GET"]`. 메서드마다 승인 기록이 하나씩 생기고 각각 `max_calls`회다. `POST`를 적어야 기록된 POST 요청의 JSON·폼 본문 필드(`location` `json_body`, `form_body`)를 기준으로 쓸 수 있다 |
| `intensity` | | `"normal"`(기본) 또는 `"safe"`. 반복 횟수를 정한다 |
| `max_requests` | | 호출 1회의 요청 상한(기준 재전송 포함), 1–100, 기본 40. 켠 종류가 신호 없이 끝까지 도는 데 필요한 수보다 작으면 설정 오류다 |
| `timeout_s` | | 호출 1회 전체의 시간 상한, 10–600, 기본 120 |
| `max_calls` | | 이 실행에서 승인하는 오라클 호출 수, 1–50, 기본 5 |

- **함께 지켜야 하는 것:** `llm_admission`을 적는다(JSON 또는 CLI). `worker_profiles`를 적었다면 `pentest_oracle`을 포함한다. 프로필 파일이 없는 저장소에서는 `check`가 거부한다.
- **`check`와 `run`의 차이:** `run-plan check`는 선언과 파일만 보고 프로세스를 시작하지 않는다. `run`은 실행 폴더를 만들기 전에 그 인터프리터로 `ptai` 버전을 한 번 조회하고(10초 한도), 다르거나 조회에 실패하면 요청이 나가기 전에 설정 오류로 끝난다.
- **기록:** `experiment.effective.json`에 `private_tools.pentest_oracle`과 `llm_admission`이 선언한 경우에만 남는다. 호출별 비공개 산출물은 `<run_dir>/oracle/<worker_run_id>/<call_id>/`에 생긴다.
- **UI 작업:** Artex 작업 요청으로는 이 선언을 추가하거나 바꿀 수 없다. 실험 파일에 적힌 선언은 다른 편집에서 보존되고 요약에는 인터프리터 경로 없이 보인다.
- **`REVIEW`가 되는 경우 몇 가지:** 공격 요청이 401·407·5xx를 받거나 기준에는 없는 리다이렉트(로그인 이동)를 받으면 `NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED`다. 세션을 확인하고 정상 요청을 다시 기록한 뒤 호출한다. 기준 URL의 경로에 등록된 비밀이나 그 요청의 쿠키·토큰 값, JWT가 들어 있으면 요청을 보내지 않고 `UNVERIFIED_CANDIDATE:BASELINE_NOT_REPLAYABLE`이다.
- **POST 기준:** `methods`에 `POST`가 있으면 호스트가 기록된 POST 요청을 본문의 대상 필드 값 하나만 바꿔 다시 보낸다(기준 재전송 1회와 오라클 입력 N회, 모두 상태를 바꿀 수 있는 요청이다). 받는 본문은 값이 모두 스칼라인 JSON 객체(`application/json`, 대상은 문자열 필드)와 폼(`application/x-www-form-urlencoded`)뿐이고 URL에 쿼리가 없어야 한다. 본문이 잘렸거나 형식이 틀리면 도구 오류(`BASELINE_BODY_UNSUPPORTED`), 메서드와 위치가 맞지 않으면 `BASELINE_LOCATION_MISMATCH`이며 요청도 승인 소비도 없다. 본문에 가려진 값, 등록된 비밀, 자격 증명 이름의 필드(`password`, `token`, `secret` 등)가 있으면 요청 없이 `UNVERIFIED_CANDIDATE:BASELINE_NOT_REPLAYABLE`이다. `pentest_oracle` 프로필 워커는 POST를 기록할 수 없으므로 기준은 다른 워커의 기록(`source_worker_run_id`와 원본 `transaction_id`)으로 넘긴다. POST 기준은 GET 승인으로 나가지 않는다.
- **한계:** GET 요청의 쿼리 파라미터 하나 또는 POST JSON·폼 본문의 최상위 필드 하나, 네 종류뿐이다. `sqli`는 신호가 없어도 `PASS`가 아니라 `REVIEW`다. 나머지 세 종류의 `PASS`는 그 요청·그 입력에 한정된 결과이고 체크리스트 항목을 `PASS`로 만들지 않는다. 설치된 `ptai`로 돌린 검증 기록은 아직 없다.

### 필수 작업 종료 검토 (`required_work`, 지원 중단)

`required_work`는 더 이상 설정으로 받지 않는다(2026-12-03). 실험 JSON, Artex UI 작업 저장,
HTTP API `POST /api/v1/runs` 모두 이 키가 있으면 빈 객체여도 오류로 거부한다. 오류 문구는
`required_work is no longer supported; declare the success condition with criteria instead`다.
성공 조건은 판정 기준 `criteria`(또는 지원 목표의 `auto_criteria`)로 적는다. 이 키가 남은 작업 파일은
UI 작업 목록과 파일 카탈로그 양쪽에서 오류(목록 제외 또는 오류 행)로 보이므로 키를 지우고 저장한다.

이 키는 작업 ID와 intent ID의 이름 대응만 보고 워커가 깨끗이 끝났는지를 검사해 판정력이 약했고,
저장소의 설정과 실행 기록 어디에서도 값이 채워진 적이 없다. 근거와 결정은
[결함 원장 12월 3일 항목](../docs/reviews/defect-register.md)에 있다. 프로그램에서
`ObjectiveSpec(required_work=...)`를 직접 만드는 호출과 과거 실행 기록 조회는 그대로 동작하며,
그 경우 미확인 작업은 여전히 `required_work_unfinished`로 정산된다.

`file_download` 검증기 기준(`file_download_verifier`)이 붙은 실행에서 미완료 작업이 남으면 정산 사유는
`file_download_unfinished`이고 결과는 `incomplete`다. 이전 실행 기록에는 같은 경우가
`required_work_unfinished`로 남아 있으며 두 사유 모두 운영자 정정으로 `complete`가 될 수 없다.
