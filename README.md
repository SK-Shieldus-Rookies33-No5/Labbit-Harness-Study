# base-harness

웹·API 취약점 점검용 최소 기능 Agent Harness. LLM의 판단과 실제 도구 실행을 분리하고,
실행 권한은 프로그램(Policy Guard)이 통제한다.

## 실행

```sh
uv sync                      # 의존성 설치
cp .env.example .env         # 엔드포인트·모델·허용 범위 설정
uv run base-harness "http://127.0.0.1:8080 의 보안 헤더를 점검해줘"   # 결과는 runs/ 에 저장
uv run pytest                # 테스트 (네트워크·LLM 불필요)
uv run ruff check .          # 린트
```

## 구조

```text
src/base_harness/
  types.py        공유 데이터 계약 (Message, ToolCall, ToolSpec, ToolResult, Finding, RunResult ...)
  protocols.py    모듈 경계 (ModelClient, ToolCatalog, ToolExecutor, PolicyGuard, EventSink, Reporter)
  errors.py       예외 계층
  config.py       환경 변수 → 설정 객체 (기본값의 유일한 위치)
  model/          Model Client     LLM API 호출 및 응답 정규화
  tools/          Tool Registry    도구 목록·Function Schema 관리
                  Tool Executor    인자 검증 → 정책 검사 → 타임아웃 실행 → 출력 제한
                  builtin/         기본 제공 도구
  policy/         Policy Guard     실행 범위·대상·입력값·권한 검증 규칙
  audit/          Logger           도구 호출·결과·오류·차단 이력의 JSONL 기록
  report/         Reporter         판정 결과와 근거의 JSON / Markdown 출력
  loop/           Agent Loop       도구 호출, 결과 전달, 추가 판단, 반복 제어
  app.py          조립 루트        설정으로 위 구현들을 묶는 유일한 곳
  cli.py          명령행 진입점
tests/            모듈별 test_<module>.py
```

## 의존 규칙

1. `types`, `protocols`, `errors`, `config`는 서로와 표준 라이브러리만 import한다.
2. `model`, `tools`, `policy`, `audit`, `report`, `loop`는 위 네 파일만 import한다. **서로를 import하지 않는다.**
   예외는 하나다: `tools/executor.py`는 같은 패키지의 registry를 쓴다.
3. 구현끼리 연결하는 곳은 `app.py` 하나다. 구현을 바꾸려면 `app.py`만 고친다.
4. 환경 변수는 `config.py`만 읽는다. 다른 모듈은 설정 객체를 생성자로 받는다.

이 규칙 덕분에 각 모듈은 가짜 객체로 단독 테스트되고, 한 모듈의 변경이 다른 모듈로 번지지 않는다.
규칙 1, 2, 4는 `tests/test_architecture.py`가 검사한다. 위반하면 테스트가 실패한다.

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
    tool_call / tool_result / policy_block / finding 이벤트 기록
    결과를 tool 메시지로 대화에 추가
run_end → RunResult → Reporter(JSON, Markdown)
```

도구 실행 실패는 예외가 아니라 `ToolResult.status`로 모델에 돌아간다. 예외로 루프가 끝나는
경우는 모델 호출 실패뿐이며, 이때도 `RunResult(stop_reason=model_error)`가 만들어진다.

## 판정과 증거

- 판정은 `report_finding` 도구 호출로만 기록된다. 자유 텍스트 응답은 판정으로 취급하지 않는다.
- `Finding.evidence`의 `call_id`는 이번 실행에서 성공한 도구 호출 id여야 한다. 근거 없는
  FAIL은 도구가 거부한다(추정 판정 방지).
- 도구 결과는 `[call_id=<id> status=<상태>]` 줄로 시작한다. 채팅 템플릿이 tool_call id를
  보여주지 않는 모델도 이 줄에서 증거 id를 읽어 인용한다.
- `report_finding` 호출 자체는 증거로 인용할 수 없다.
- `call_id`는 이벤트 로그의 `tool_call` / `tool_result` 항목과 같은 값이므로 판정에서 HTTP
  증거까지 추적할 수 있다.

## 확장 방법

| 하려는 일 | 고칠 곳 |
|---|---|
| 점검 도구 추가 | `tools/builtin/`에 `ToolSpec`을 만드는 함수 추가 → `app.py`에서 등록 |
| 정책 규칙 추가 | `policy/rules.py`에 규칙 추가 → `policy/guard.py`의 규칙 목록에 포함 |
| 모델 프로바이더 교체 | `model/`에 `ModelClient` 구현 추가 → `app.py`에서 선택 |
| 보고서 형식 추가 | `report/`에 `Reporter` 구현 추가 |
| 한도·허용 범위 변경 | `.env` (코드 수정 없음) |

## 계약 변경 절차

`types.py`와 `protocols.py`는 모든 모듈이 공유한다.

- 필드 추가: 기본값을 주고 추가한다. 기존 코드는 영향받지 않는다.
- 필드 삭제·이름 변경, Protocol 시그니처 변경: 사용처 전부를 같은 변경에서 고치고
  `uv run pytest`가 통과해야 한다.
- `EventType`, `ToolStatus`, `StopReason`, `Verdict`의 값은 로그와 보고서에 그대로 쓰인다.
  기존 값의 문자열은 바꾸지 않는다.

## 알려진 제한

- 실제 모델 검증은 `qwen3.8-flash-next`(로컬 Basalt 서버)로 보안 헤더 점검 1건과 범위 밖 차단 1건만 했다(2026-11-13). 판정 정확도는 검증하지 않았다.
- 허용 호스트 검사는 URL의 호스트 이름 기준이다. 허용된 이름이 다른 IP로 해석되는 경우(DNS)는 막지 않는다.

- 도구 타임아웃은 데몬 스레드 기반이라, 시간이 초과된 핸들러는 결과만 버려지고 백그라운드에서
  끝날 때까지 돈다. 핸들러는 자체 I/O 타임아웃(`ToolContext.timeout_s`)을 지켜야 한다.
- 도구 호출은 순차 실행이다. 병렬 실행은 넣지 않았다.
- 컨텍스트 압축이 없다. `max_steps`와 출력 크기 제한으로 길이를 통제한다.
