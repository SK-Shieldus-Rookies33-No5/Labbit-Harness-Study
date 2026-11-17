# experiments/ — 실험 설정(입력 전용)

실제 실험을 **JSON 한 파일**로 서술한다. 이 폴더에는 입력만 두고, 산출물은 `runs/`(gitignore)에 쓴다.
예제(`examples/`)가 설정 파일을 쓸 때도 **같은 검증 계약·러너**(`base_harness.experiment`)를 쓴다. 로더/스키마는 하나뿐이다.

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
| `objective` | O | 목표 문장. `{base_url}`은 실행 시 대상 주소로 치환 |
| `target` | O | `{"base_url": "http://host:port/", "allowed_hosts": ["host:port"]}` — 사용자가 직접 선언한 대상만. `allowed_hosts`에 대상 호스트가 있어야 함 |
| `budgets` | | `max_rounds`(1–100) `max_intents_per_round`(1–50) `max_total_intents` `max_total_steps` `max_total_tool_calls` `max_concurrency`(1–16) `max_no_progress_rounds` `stop_on_worker_failure`(bool) `max_planner_steps_per_round`(1–100) `max_planner_tool_calls_per_round`(0–100). 생략하면 `RunConstraints` 기본값. 각 한도의 의미·기본값·상호작용은 **[docs/execution-limits.md](../docs/execution-limits.md) §1·§4·§5**가 정본이다 |
| `loop` | | intent별 워커 한도 `max_steps` `max_tool_calls` `repeat_call_limit` `max_truncated_retries` `stop_after_findings` (`LoopLimits`, 정본: [execution-limits §1](../docs/execution-limits.md)) |
| `timeouts` | | 시간 예산(초, 단조 시계). `run_s` 실행 전체 · `planner_round_s` 플래너 라운드 1회 · `request_s` 모델 호출 1회 상한 · `finalize_reserve_s` 최종 합성용으로 `run_s`에서 떼어 두는 시간 · `tool_s` 도구 1회 타임아웃 · `run_wait_s` 매니저 대기 한도(초과 시 취소). `run_s`·`planner_round_s`·`request_s`는 `null` 허용. 키별 기본값과 시간 자르기 규칙은 [execution-limits §1·§3](../docs/execution-limits.md). 관계 검증: `finalize_reserve_s < run_s`, `planner_round_s ≤ run_s`, `request_s ≤ run_s`, `run_wait_s ≥ run_s+1` |
| `provider_file` | | provider JSON 경로(아래 경로 규칙) |
| `output` | | `{"dir": ...}` 산출물 기준. 기본 `runs/experiments/<name>` (실행 CWD 기준) |

**대상**: 하네스는 대상을 **띄우지 않는다**(데모 서버·가짜 모드 없음). `local-baseline.json`의 `http://127.0.0.1:8080/`는
**자리 표시자**이므로 **본인이 점검 권한을 가진 로컬 대상 주소로 바꿔 쓴다**. 권한 확인은 전적으로 사용자 책임이다.

## 시간 예산과 한도의 동작

시간 자르기, 비용 보호, 무진전, 결과·종료 코드, 취소와 버려진 스레드의 정본은
**[docs/execution-limits.md](../docs/execution-limits.md)** 다. 요약: 작업은 `run_s − finalize_reserve_s`에서 멈추고,
예약분 안에서 최종 합성을 한다. 파이썬 스레드와 원격 요청은 강제로 죽일 수 없어 버려질 뿐이다.
`run_s: null`이면 무제한이다.

## 경로·우선순위

- JSON 안의 상대 경로(`provider_file`, `output.dir`)는 **JSON 파일이 있는 디렉터리** 기준. CLI `--out-dir`/`--provider-file`은 **CWD** 기준.
- `--out-dir`이 `output.dir`을 덮어쓴다.
- provider 선택: `--provider-file` > JSON `provider_file` > 환경 `LLM_PROVIDER_FILE`. 아무것도 없으면 `no model provider file selected` 오류(대체 없음).
- `check`는 모델·네트워크·API 키·`.env`를 읽지 않는다.

## 실행

```sh
# 검증 + 유효 설정 출력 (모델·네트워크·서버 없음, 키를 읽지 않음)
uv run python -m base_harness.experiment check experiments/local-baseline.json
# 실행 (실제 모델 호출 — 키는 provider JSON의 api_key_env; 대상은 직접 띄워 둔다)
uv run python -m base_harness.experiment run experiments/local-baseline.json \
    [--provider-file providers/<name>.json] [--out-dir DIR]
```
콘솔 스크립트: `base-harness-experiment`. 종료 코드: 목표 달성 0 · 실패 1 · 미완료 2 · 취소 130,
설정 오류 64(메시지만 출력, 트레이스백 없음), 인자 사용법 오류 2(argparse).

Python에서: `cfg = load_experiment(path)`; `run_experiment(cfg, out_dir=None, provider_file=None)`.

## 산출물

`runs/experiments/<name>/<run_id>/` 아래에 `experiment.effective.json`(비밀 없는 유효 설정: provider는 경로·모델 ID만),
`engine.events.jsonl`, 보고서가 생긴다.

## 새 실험 추가·재현

1. `local-baseline.json`을 복사해 `name`/`objective`/`budgets`를 바꾼다.
2. `check`로 검증하고, 같은 JSON + 같은 provider 파일로 `run`을 반복한다(`experiment.effective.json`이 기록).

## 한계

프로그램에서만 다루는 것(JSON 아님): 승인(approvals)·`planner_tools`·reporter/search 옵션
(해당 공개 API가 JSON 설정을 받지 않음). 모델 재시도·타임아웃은 provider JSON이 정한다. live 실행은 모델 비용이 든다.
