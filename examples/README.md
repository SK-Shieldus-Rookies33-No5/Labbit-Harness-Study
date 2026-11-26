# 예제 사용자 매뉴얼

이 폴더는 하네스의 공개 API와 로컬 UI 실행을 **사용법 예제 5개**로 보여 줍니다. 점검 예제는 가짜 모델을
쓰지 않으며, **직접 지정한 대상에 실제 API를 호출**합니다. 5단계는 로컬 제어 화면을 띄웁니다.

> **권한 안내**: `--target`에는 점검 권한이 있는 대상만 지정하세요. 권한 확인은 전적으로 사용자 책임입니다.
> 스크립트는 지정한 호스트만 `allowed_hosts`로 허용하며, 외부 대상은 기본값에 없습니다.

## 준비

```bash
uv sync     # 의존성 설치
```

모든 명령은 저장소 루트 기준이지만 다른 위치에서도 실행됩니다. 산출물은 `--out-dir`(기본
`runs/examples/<이름>/`, git 비추적) 아래에만 생깁니다. 각 스크립트는 `--help`로 인자를 확인할 수 있습니다.

## 폴더 지도 · 읽는 순서

| 단계 | 파일 | 보여 주는 것 | 준비물 |
|---|---|---|---|
| 1 | `01_http_tools/http_tools.py` | HTTP 도구(ToolSpec)·실행기·정책 가드 | 권한 있는 HTTP(S) URL |
| 2 | `02_proxy_evidence/proxy_evidence.py` | 포워드 프록시 캡처 → 영구 검색 → 증거 스냅샷 | 권한 있는 **http://** URL |
| 3 | `03_planner/planner_rounds.py` | 반복 플래너 실행, 예산, 종료 코드 | 대상 URL + provider JSON + API 키 환경 변수 |
| 4 | `04_reporting/reporter_workflow.py` | 끝난 실행에서 검색 → 바인딩 → 리비전 → 내보내기 | 기존 run 폴더(예: 3단계 산출물) |
| 5 | `05_local_ui/run_ui.py` | 로컬 웹 화면에서 목표·URL·API 선택 → 플래너/워커 반복 실행과 결과 확인 | 로컬 모델 서버 또는 API 키 환경 변수 |

각 스크립트는 `examples/` 안의 다른 모듈을 import하지 않는 독립 파일입니다.

---

## 1단계 — HTTP 도구

`http_tools()`가 만드는 ToolSpec 4개(`http_request`, `http_send`, `http_extract`, `http_compare`)를
`ToolRegistry` + `DefaultPolicyGuard` + `DefaultToolExecutor`로 직접 호출합니다(모델 없음).

```bash
uv run python examples/01_http_tools/http_tools.py --target http://127.0.0.1:8000/ \
    [--allowed-host HOST[:PORT]] [--method GET|HEAD|OPTIONS] [--header "Name: value"] \
    [--extract-json-pointer /items/0] [--compare-url URL] [--timeout 10] [--out-dir DIR]
```

실행하면 다음을 출력합니다.
* 요청 → 추출(`status`, 선택적으로 JSON 포인터) → 비교(`http_compare`)
* 저장된 트랜잭션 id 목록. 도구 호출 id(`call_id`)가 곧 `transaction_id`이며 `store.get`/`store.records`로 다시 찾습니다.
* **차단되는 것이 정상인 호출**: 허용 호스트 밖 URL(`url_scope`), 승인 기록 없는 POST(`approval`)
* 오류 결과: 잘못된 인자(`invalid_args`), 없는 트랜잭션(`error`). 오류는 예외가 아니라 `ToolResult.status`로 돌아옵니다.

산출물: `transactions.jsonl`(자격 증명이 마스킹된 사본), `summary.json`.
한계: 리다이렉트를 따라가지 않습니다(허용 호스트 우회 방지). 상태 변경 요청은 `Approval` 기록이 있어야 하며
이 스크립트는 승인을 만들지 않으므로 POST는 항상 차단됩니다(승인 기록 형식은 [승인 예시](../approvals/approvals.example.json) 참고).

## 2단계 — 프록시 캡처와 증거

`HttpForwardProxy`를 직접 시작하고(이 단계의 주제), `--target`으로 가는 요청을 프록시 경유로 보냅니다.
프록시는 요청·응답을 마스킹해 SQLite `TrafficStore`에 `source="proxy"`로 저장합니다.

```bash
uv run python examples/02_proxy_evidence/proxy_evidence.py --target http://127.0.0.1:8000/path \
    [--header "Authorization: Bearer ..."] [--allowed-host HOST[:PORT]] [--timeout 10] [--out-dir DIR]
```

출력: 프록시 주소와 허용 호스트, 캡처된 항목(seq, transaction id, **source**, 메서드, URL, 상태 코드),
**저장된 요청 헤더**(민감 헤더는 `[masked]`), 증거 바인딩 결과와 스냅샷 id, 리포트 리비전 경로,
그리고 프록시에 직접 보낸 `CONNECT`에 대한 응답 상태줄입니다.

* 스냅샷은 frozen dataclass이고 `masked_transaction`은 읽기 전용이라 만들어진 뒤 바뀌지 않습니다.
* 실행마다 새 `run_id`를 쓰므로 같은 `--out-dir`로 다시 실행해도 충돌하지 않습니다.
* 증거 스냅샷을 만들기 위해 손으로 구성한 최소 `EngineRunResult`(취약점 1건)를 리포터에 넘깁니다.
  이 컨테이너는 리포터 API 호출을 위한 것이며 실제 점검 결과가 아닙니다.

산출물: `traffic.sqlite3`, `report/<run_id>/`(리비전 JSON/MD와 이력).
수명 주기: `with` 블록이 프록시 → 저장소 순으로 닫으며 활성 핸들러 스레드를 기다립니다.
**이 예제는 평문 HTTP를 다룹니다.** `https://` 대상은 인자 검증에서 거부됩니다.
범위 밖 `example.invalid:443`으로 보낸 `CONNECT`는 허용 호스트 검사에서 403으로 거절됩니다.
프록시 자체의 HTTPS 검사와 임시 CA 신뢰 설정은 [트래픽 문서](../docs/api/traffic.md)를 참고하세요.
프록시는 루프백에만 바인드하고 요청 수·크기·시간에 상한이 있습니다.
존재하지 않는 업스트림을 만들어 내지 않습니다. 대상이 응답하지 않으면 실패를 그대로 보고합니다.

## 3단계 — 반복 플래너

`Harness(HarnessConfig.from_env(provider_file=...))` → `harness.create_manager()` → `start_run()` →
`wait()` → `get_result()`. 실제 모델을 호출하므로 비용과 시간이 듭니다.

준비:
* provider JSON(`providers/<name>.json`)과 그 파일의 `api_key_env`가 가리키는 환경 변수에 API 키
  (값은 화면에 출력되지 않으며 JSON에 넣지 않습니다).
* provider 선택 우선순위는 `--provider-file` > 환경 변수 `LLM_PROVIDER_FILE`입니다.
  **자동 탐색·대체가 없고**, 선택이 없으면 `ConfigError: no model provider file selected`로 모델 호출 전에 멈춥니다.

```bash
export <api_key_env 이름>=...        # 예: providers/basalt.json 의 api_key_env
uv run python examples/03_planner/planner_rounds.py --target http://127.0.0.1:8000/ \
    --provider-file providers/<name>.json [--allowed-host HOST[:PORT]] [--objective "..."] \
    [--max-rounds 4] [--max-intents-per-round 2] [--max-total-intents 8] [--max-total-steps 24] \
    [--max-total-tool-calls 30] [--max-concurrency 1] [--wait-timeout 600] [--use-proxy] [--out-dir DIR]
```

출력: 라운드별 플래너 결정(action과 intent id), 발견·취약점·증거 스냅샷 수, `incomplete_work`(있을 때),
`status`/`stop_reason`, 그리고 **`objective_outcome`과 `exit_code`**, 산출물 경로입니다.

종료 코드(`objective_exit_code`): **achieved 0 · failed 1 · incomplete 2 · cancelled 130**.
`status=completed`는 "엔진이 정상 종료"라는 뜻일 뿐 목표 달성이 아닙니다. 예산(라운드·의도·스텝·도구 호출)에
걸려 멈추면 `incomplete`(2)이고 버려진 작업은 `incomplete_work`에 남습니다. 대기 시간 초과나 Ctrl-C는
협조적 취소(`cancel_run`) 후 130입니다. 인자 오류(예: 잘못된 `--target`)는 argparse의 exit 2입니다.

산출물(`<out-dir>/<run_id>/`): `engine.events.jsonl`, `run-report.json`, `run-report.md`,
`traffic.sqlite3`, `workers/`. 정리는 `finally`의 `manager.shutdown()`이 합니다.
같은 일을 JSON 설정으로 서술해 돌리려면 먼저 검증 후 실행합니다(`experiments/README.md`).

```bash
uv run run-plan check experiments/local-baseline.json   # 검증만, 부작용 없음
uv run run-plan run   experiments/local-baseline.json --provider-file providers/<name>.json
```

이 저장소의 테스트는 `Harness`를 대체해 설정이 올바른 provider 파일에서 만들어지는지만 확인합니다.
**실제 모델 호출은 검증하지 않았습니다.**

## 4단계 — 보고 워크플로

3단계 등이 만든 **끝난 실행 폴더**(`run-report.json` 또는 기존 `run.report.json`과 `traffic.sqlite3` 포함)를 읽기만 합니다.
`RunManager`는 이미 끝난 실행을 다시 올리는 공개 API가 없어서, 이 스크립트는 JSON 보고서에서
범위·취약점·스냅샷을 복원해 `TrafficReporter`와 `DefaultRunExporter`를 직접 호출합니다.

```bash
uv run python examples/04_reporting/reporter_workflow.py --run-dir runs/examples/planner_rounds/<run_id> \
    [--bind VULN_ID TX_ID FIELD QUOTE] [--note "메모"] [--out-dir DIR]
```

`--bind`는 반복할 수 있고 `FIELD`/`QUOTE`는 빈 문자열(`""`)도 됩니다(예: `/response/status 200`).

출력 순서:
1. 취약점별 트래픽 검색(intent·worker·target 범위): 건수, transaction id, source
2. 자동 탐색 + 명시 바인딩 → 취약점별 상태(`bound`, `already_bound`, `no_evidence`, `rejected`)와
   바인딩별 결과(`BOUND`, `ALREADY_BOUND`, `QUOTE_MISMATCH` 등)·`issue` 메시지.
   **증거가 없거나 거부된 경우도 그대로 출력**합니다. 인용이 저장된 응답과 다르면 거부됩니다.
3. 리비전 이력(리비전 번호와 메모)
4. 내보내기 경로: Markdown, JSON, CSV, 증거 ZIP

산출물(`--out-dir`, 기본 `<run-dir>/reporting-example`): `run-report.md`, `run-report.json`,
`run.vulnerabilities.csv`, `run.evidence.zip`(`manifest.json`, 취약점·증거 JSON), `revisions/`.
**입력 run 폴더는 수정하지 않습니다.** 복원은 보고에 필요한 부분만이라 라운드 상태 등은 담기지 않습니다.

---

## 5단계 — 로컬 점검 화면

아래 명령으로 LABBIT 화면을 시작하고, 실행마다 화면의 API 목록에서 공급자를 선택합니다.
OpenAI·Basalt 등 외부 API는 해당 provider JSON의 `api_key_env`가 가리키는 환경 변수에
키가 있을 때만 선택할 수 있습니다. 키와 API 주소는 브라우저로 전송하지 않습니다.
로컬 LM Studio 예시는 `providers/local-openai-compatible.json`에 있으며, 실제 로컬 서버에서
사용하는 모델 ID로 `model` 값을 바꾸고 서버를 실행해야 합니다. 목록의 '사용 가능'은
설정 상태를 뜻하며 모델 서버와의 연결을 미리 확인한 결과는 아닙니다.
`ui.html` 파일을 직접 열면(`file://`) 서버 API가 없으므로 `Failed to fetch`가 납니다.
`--use-proxy`를 붙이면 워커 HTTP 도구의 트래픽을 실행별 하네스 프록시로 기록합니다. 이 옵션은
기존 브라우저의 로그인 쿠키를 가져오지 않습니다. 로그인된 PHP 실습 대상은 UI의 선택형
`PHPSESSID 값` 칸에 **값만** 입력할 수 있습니다. 전체 `Cookie:` 헤더나 다른 쿠키는 입력하지 마세요.
입력값은 한 실행의 단일 origin에만 연결되고, 화면 입력란은 제출 시 비워집니다. 쿠키 값은 모델의
목표/메타데이터·실행 기록에 넣지 않으며 실행 종료 시 인증 컨텍스트를 지웁니다. 여러 origin을 한 번에
점검할 때는 이 칸을 사용할 수 없습니다. PHPSESSID를 자동으로 XSS 점검에 연결하려면
`examples/check_xss_auto.py`의 전용 브라우저 로그인·프록시 캡처 흐름을 사용하세요.

```bash
PYTHONPATH=src .venv/bin/python examples/05_local_ui/run_ui.py \
    --allowed-host lab.example:8443
```

처음 선택할 API는 `--provider-file providers/<name>.json` 또는 `LLM_PROVIDER_FILE`로
지정할 수 있습니다. 추가 OpenAI 호환 API는 `--provider custom=providers/custom.json`처럼
등록합니다. 화면에서는 서버에 등록된 공급자만 선택할 수 있고, 각 실행을 시작하기 전에
공급자를 바꿀 수 있습니다. 기존 CLI와 달리 이 UI 실행기에는 번들 로컬 API 예시가 있습니다.
화면은 `127.0.0.1`의 임의 포트에 열립니다. 대상이 로컬 외부 호스트이면 `--allowed-host lab.example:8443`을
반복해 추가하세요. 실제 점검 URL과 목표, 라운드·작업 수·총 단계·도구 호출 상한은 화면에서 입력합니다. 실행을 취소할 수 있고,
현재 라운드·도구 호출·이벤트와 최종 `objective_outcome`·`stop_reason`을 확인할 수 있습니다.
플래너가 HTTP 요청을 계획하면 화면에 도구·메서드·대상 경로·최대 호출 횟수가 표시됩니다. 해당 요청을
검토해 승인하거나 거절해야 실행이 이어집니다. 응답하지 않으면 제한 시간이 지난 뒤 거절됩니다.

입력 URL은 탐색의 시작점이며, 호스트 안의 모든 경로를 자동으로 제한하지 않습니다. 특정 URL 경로만
허용하려면 로컬 `HARNESS_ALLOWED_URL_PATHS` 정책을 별도로 지정하세요. 모델·도구 사용량은 화면의 예산과
`RunConstraints` 기본 시간 상한으로 제한됩니다. 일반 점검에서 성공 기준 `criteria`가 없으면 엔진이
완료돼도 목표 결과는 `incomplete`입니다. 화면의 고급 JSON 칸에 검증 가능한 산출물 기준을 넣어야
`achieved`가 가능합니다. XSS 브라우저 실행 검증을 선택하면 하네스가 검증 도구의 실행 증거를 기본
기준으로 추가합니다. 같은 워커의 HTTP·브라우저 증거로 `XSS_BROWSER_EXECUTION`이 확인된 `FAIL`만
목표 달성으로 처리하며, `PASS`나 `REVIEW`는 이 실행 목표를 달성한 것으로 표시하지 않습니다.
이 화면의 승인은 표시된 요청 묶음에만 적용되며, 하네스의 허용 호스트·경로·메서드 정책도 계속 적용됩니다.
XSS 브라우저 실행 검증은 화면에서 별도로 선택합니다. 선택은 입력한 대상 GET이 반복 조회해도 상태를
바꾸지 않는다는 확인을 뜻합니다. 브라우저는 해당 대상 경로와 화면에서 지정한 정적 파일 경로만
읽습니다. 버전 쿼리가 붙은 폰트는 `/fonts/file.woff2?v=4.7.0`처럼 정확한 경로를 별도 칸에
입력합니다. 외부 CSS·폰트가 필요하면 정확한 HTTPS origin을 최대 4개 입력할 수 있습니다.
차단된 자산이나 검증 증거가 남으면 결과는 `REVIEW`이며, 이 경우 허용 경로를 검토해 다시 실행하세요.
기존 `check_xss_url.py`와 `explore_xss_url.py`는 전용 CLI 점검에도 사용할 수 있습니다.

---

## 관련 폴더의 역할

| 위치 | 역할 |
|---|---|
| `providers/*.json` | 모델 설정(provider-1). 비밀값 없음. 키는 `api_key_env`가 가리키는 환경 변수 |
| `prompts/` | 프롬프트 원문. 로더 사용법은 `prompts/README.md` |
| `experiments/` | JSON 실험 설정(입력 전용). `experiments/README.md` |
| `runs/` | 모든 산출물(git 비추적) |
| `.env` | 로컬 환경 변수 파일(git 비추적). API 키 등 비밀값은 여기나 셸 환경에만 둡니다 |

## CLI 입력 파일

[승인 예시](../approvals/approvals.example.json)와 [점검 계획](scan-plan.json)은 `run-worker` CLI의 입력입니다.

```bash
uv run run-worker --plan examples/scan-plan.json --provider-file providers/<name>.json
```

* `scan-plan.json`: 점검 요청 목록(`requests`: `id`, `check`, `target`, `task`). 대상 URL은 직접 맞게 수정하세요.
* `approvals/approvals.example.json`: `http_send` 같은 상태 변경 호출을 허용하는 승인 기록 형식 예시
  (`approval_ref`, `tool`, `method`, `url`, `max_calls`, `expires_at`).

## 문제 해결

| 증상 | 확인 |
|---|---|
| `--target must be ...` 등 exit 2 | 인자 검증 실패입니다. `--help`로 형식을 확인하세요 |
| 2단계에서 `nothing captured` | 대상이 허용 호스트 밖이거나 업스트림이 실패했습니다. `--allowed-host`와 대상 주소를 확인 |
| 3단계 `no model provider file selected` | `--provider-file providers/<name>.json` 또는 `LLM_PROVIDER_FILE` 지정 |
| 3단계가 exit 2 | 오류가 아니라 **미완료**입니다. 출력의 `incomplete_work`와 `stop_reason`을 보세요 |
| 4단계 `not found (expected a finished run folder)` | `--run-dir`에 `run-report.json`(또는 기존 `run.report.json`), `traffic.sqlite3`가 있어야 합니다 |
