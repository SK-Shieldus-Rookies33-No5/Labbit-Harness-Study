# Model-driven task planner
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 단발 플래너 API와 반복 실행 엔진의 플래너 규칙을 함께 다루는 개발자와 운영자를 위한 안내입니다. 계획 검증, 라운드·재시도·스윕 규칙, 플래너와 워커의 모델 설정을 설명합니다. 핵심은 플래너가 제안한 계획과 결정을 호스트가 다시 검증하고 예산·권한 안에서 집행한다는 점입니다.

> **읽기 안내:** 이 문서는 단발 플래너(`Harness.run_planned`)와 반복 엔진을 함께 다룹니다. "Target architecture vs implemented boundaries" 절의 구조도와 "Extension points & deferred target components" 표는 `d3ea043` 기준 기록입니다. 그 뒤의 "Backend extensions added after d3ea043 (2026-11-17)" 절이 이후 구현을 설명합니다.

## 이 문서에서 쓰는 말

- **플래너(planner)**: 모델을 불러 다음 라운드의 결정(`continue`, `complete`, `abort`)과 intent 목록을 만드는 구성요소입니다.
- **인텐트(intent)**: 플래너가 워커에게 맡기는 단일 작업 주문(`IntentTask`)입니다.
- **라운드(round)**: 플래너가 결정을 한 번 내리고, 그 결정으로 배정한 워커들을 실행하는 단위입니다.
- **워커(worker)**: 배정된 intent 하나를 `AgentLoop`로 실제 실행하는 주체입니다.
- **스냅샷(snapshot)**: 시점의 상태를 고정한 사본입니다. 이 문서에서는 실행 상태 조회용 `RunSnapshot`, 라운드에 보내는 전체 상태 입력, 증거 스냅샷 `EvidenceSnapshot`을 문맥으로 구분합니다.

`Harness.run_planned(objective)`는 모델에 독립적인 전문 작업 배정을 맡기고, 전체 계획을 검증한 뒤, 계획 순서대로 작업마다 새 `AgentLoop`를 만듭니다. 각 루프는 자기 지시, 대화, 실행 ID, 도구 허용 목록, 예산을 따로 받습니다. 기존 단발 실행과 `run_scan` 동작은 바뀌지 않습니다.

실행 한도(예산, 시간 자르기, 중단 사유, 종료 코드)는 [execution-limits.md](execution-limits.md)에서 한 번만 정의합니다.

## 실행 구조

`run_planned`는 아래 계획 생성과 실행을 연결합니다. `plan`과 `run_plan`을 따로 호출하면 실행 전에 계획을 확인하거나 저장할 수 있습니다.

```mermaid
flowchart TD
    A["목표 objective"] --> B["Harness.plan / Planner.plan"]
    C["주입된 ToolCatalog의 도구 스키마"] --> B
    B --> D["ModelClient: 계획 JSON 생성<br/>도구 실행 없는 모델 요청 1회"]
    D --> E["Planner 검증<br/>형식 · ID · 도구 이름 · 작업별/전체 예산"]
    E -->|유효| F["Plan: 독립적인 PlannedTask 목록"]
    E -->|무효 또는 잘린 응답| X["PlannerError: 작업 실행 전 종료"]
    F --> G["Harness.run_plan<br/>현재 카탈로그와 한도로 전체 계획 재검증"]
    G -->|무효| X
    G -->|유효| H["다음 작업의 새 AgentLoop 생성<br/>프롬프트 · 도구 목록 · 실행 한도 설정"]
    H --> I["작업 루프 실행<br/>별도 대화 · run_id · 증거 상태"]
    I --> J["RunOutput 저장<br/>결과 · 로그 · 트랜잭션 · 보고서"]
    J --> K{"stop_reason == COMPLETED?"}
    K -->|아니오| L["남은 작업을 skipped_task_ids에 기록"]
    K -->|예| M{"남은 작업이 있는가?"}
    M -->|예| H
    M -->|아니오| N["PlanOutput 반환"]
    L --> N
```

작업별 도구 제한은 모델에 보여 주는 목록과 실제 실행 경로 양쪽에 적용합니다. 허용된 도구도 기존 실행기의 검증과 정책 검사를 거칩니다.

```mermaid
flowchart LR
    C["RestrictedCatalog<br/>작업에 배정된 스키마만 제공"] --> L["AgentLoop / ModelClient"]
    L -->|도구 호출| R{"RestrictedExecutor<br/>배정된 도구인가?"}
    R -->|아니오| B["차단 결과"]
    R -->|예| E["기존 ToolExecutor<br/>인자 검증 · PolicyGuard<br/>타임아웃 · 출력 제한"]
    E --> T["ToolResult"]
    B --> L
    T --> L
```

작업 간에 결과나 증거를 자동으로 넘기지 않습니다. 수집 후 검증처럼 증거를 공유해야 하는 단계는 하나의 작업 루프 안에 배치합니다. `COMPLETED`는 루프의 정상 종료이며, 보안 판정의 PASS나 모든 도구 호출의 성공을 뜻하지 않습니다.

자신이 권한을 가진 대상을 상대로 플래너 예제를 실행하려면 [examples/README.md](../../examples/README.md)를 봅니다. 이전 `examples/run_planner.py`는 예제 정리에서 삭제됐습니다. 예제에는 실제 제공자가 필요하며 오프라인이나 스크립트 모델 모드는 없습니다. provider-1 JSON 파일을 고르고(`--provider-file` > `LLM_PROVIDER_FILE`; 모델 설정은 그 JSON에만 있으며, 실험 러너는 플래너와 워커 제공자를 따로 고를 수 있습니다. 아래 참고), 그 JSON의 `api_key_env`가 가리키는 키를 환경에 내보냅니다:

고정 문서 프로필을 쓰는 `run-plan run`에는 각 입력을 `--document ID=PATH`로 넘깁니다(UTF-8 파일 최대 20개, 파일당 1 MiB). 러너는 작업을 시작하기 전에 바이트를 고정합니다. 문서 워커의 원시 모델 출력은 비공개 워커 로그에 남고, 공개 요약에는 고정된 완료 표시만 기록합니다.

```sh
uv run python examples/03_planner/planner_rounds.py --target http://127.0.0.1:8080/ \
  --provider-file providers/<name>.json --out-dir runs/examples/planner
```

같은 실행을 `experiments/*.json`으로 선언형으로 적을 수도 있습니다(`uv run python app.py <experiment.json>` 또는 `uv run run-plan run <experiment.json>`; [experiments/README.md](../../experiments/README.md) 참고). 이전의 독립 실행 플래너 예제는 등록된 기본 도구를 쓰며, 그 작업 계획은 권한을 부여하지 않습니다.

반복 실험 실행에서 플래너는 `continue` 결정에 `permission_requests`를 넣을 수 있습니다. 각 요청은 HTTP 도구, 메서드, URL 패턴, 호출 예산을 밝힙니다. 또 `permission_intents`로 각 요청 인덱스를 의도한 작업 ID에 연결합니다. 작업 선행 조건은 `depends_on`을 씁니다. 문서 작업은 `inputs`에 고정 입력 ID를 적고, 실행을 시작할 때 바이트를 받습니다.

권한이 거부된 뒤에는 고정 입력이 검증된 독립 문서 작업을 실행할 수 있습니다. 동시에 제한된 수정 신청 하나를 검토합니다. 그 수정 배치가 승인되면 원래 대기 중이던 작업과 그에 의존하는 작업이 같은 실행에서 다시 진행됩니다.

러너는 수정을 요청할 때 `y` 또는 `r`을 묻습니다. `--auto-approve-in-scope`는 유효한 요청을 자동으로 승인합니다. 두 경로 모두 `target.allowed_hosts` 밖의 요청을 거부합니다. 명시적 `criteria`가 없는 지원 목표에서는 같은 플래그가 실행 전에 고정 보고 기준 제안도 채택합니다. 채택 내용은 유효 설정과 공개 보고서에 기록됩니다. 실제 모델·제공자 경로는 2026-11-17 유지보수에서 검증하지 않았습니다.

관리 실행의 비공개 `.permission-review.jsonl`에는 원래 거부 내용과 후보가 기록됩니다. 실행이 끝난 뒤 호출자는 `prepare_revision`을 써서 별도 후보 초안을 만들 수 있습니다. 그리고 `python -m base_harness.review_approvals <draft.json> --revision
--private-record <run/.permission-review.jsonl> --archive <run/run.sqlite3>`로 URL을 가린 검토 영수증을 받습니다. 이 영수증은 승인 파일이 아니며, 이미 정산된 실행을 다시 시작하거나 바꾸지 않습니다.

## Public API

```python
from base_harness.app import Harness, PlanOutput
from base_harness.config import HarnessConfig
from base_harness.planner import PlannerLimits

harness = Harness(
    HarnessConfig.from_env(provider_file="providers/basalt.json"),
    tools=my_tool_specs,
)
limits = PlannerLimits(max_tasks=3, max_total_steps=18, max_total_tool_calls=30)
plan = harness.plan("Inspect the authorized API", limits=limits)
# Inspect or save dataclasses.asdict(plan) here if desired.
output: PlanOutput = harness.run_plan(plan, limits=limits)
# Or: harness.run_planned(objective, limits=limits)
for task_id, run_output in output.outputs.items():
    print(task_id, run_output.result.stop_reason, run_output.reports)
```

- `Harness.plan`은 선택적으로 별도 `planner_model: ModelClient`를 받습니다. 없으면 `HarnessConfig.planner_model`이 설정된 경우 그 모델을 쓰고, 그것도 없으면 하네스(워커) 모델을 씁니다. `Harness`를 주입한 `model`로 만들면 `config.planner_model`은 무시합니다. 계획 요청은 도구 없이 모델 요청 한 번만 합니다.
- `Planner(model, catalog, limits=..., loop_limits=...)`는 주입한 `ToolCatalog`과 독립적으로 쓸 수 있습니다. `plan(objective)`는 불변 `Plan`을 반환합니다. `parse(objective,
  json_text)`는 저장했거나 모델이 만든 JSON을 검증하고, `validate(plan)`은 직접 만든 계획을 다시 검증합니다.
- `Plan`은 `objective`와 `PlannedTask` 튜플을 담습니다. 각 작업에는 `id`, `task`, `instructions`, `tools`(이름 튜플), `max_steps`, `max_tool_calls`가 필수입니다.
- 모델 JSON은 정확히 `{"tasks": [{...}]}` 형식입니다. 알 수 없는 필드, 의존성, 중복 ID나 도구 이름, 알 수 없는 도구, 빈 지시문·작업, 잘못된 JSON, 중복 JSON 키, 정수가 아니거나 범위를 벗어난 예산, 도구 호출 응답, 잘린 응답은 작업을 하나도 시작하기 전에 `PlannerError`를 냅니다. 작업 ID는 1–64자의 영문자·숫자·`_`·`-`를 씁니다.
- 기본값은 작업 최대 4개, 전체 작업 모델 단계 24개, 전체 도구 호출 60개, 계획 출력 32,000자입니다. 작업별 상한은 `HarnessConfig.loop`도 함께 지킵니다. 단계는 양수여야 하고 도구 호출은 0일 수 있습니다. 계획 요청은 작업 단계 예산에 추가로 셉니다. 제공자 재시도·타임아웃과 토큰 한도는 모델 설정을 따릅니다.
- `run_plan`은 직접 만든 계획까지 포함해, 루프를 하나라도 시작하기 전에 현재 카탈로그와 한도로 **전체** 계획을 다시 검증합니다. 계획과 실행에 같은 사용자 지정 한도를 넘기세요. 나머지 루프 보호 장치는 하네스 설정을 유지합니다.
- `PlanOutput.outputs`는 작업 ID를 실행 순서대로 기존 `RunOutput` 객체에 대응시키며, 결과·오류·중단 사유·이벤트 로그·트랜잭션·보고서를 보존합니다. 처음으로 `COMPLETED`가 아닌 루프가 나오면 실행을 멈추고, `skipped_task_ids`에 남은 작업을 모두 적습니다. `completed`는 모든 루프가 정상 종료했다는 뜻이며, **발견 항목이 PASS라거나 모든 도구 호출이 성공했다는 뜻이 아닙니다**. 개별 도구 오류·차단은 평소 루프 메시지와 감사 로그에 남고, 작업 모델이 회복을 시도할 수 있습니다.

## Invariants and extension points

계획과 검증은 `planner`에 있고 공유 계약에만 의존합니다. `app.py`는 조립 루트로 남아 기존 `AgentLoop` 인스턴스를 만들며 루프 로직을 복사하지 않습니다. 아키텍처 시험이 이 경계를 강제합니다.

`RestrictedCatalog`는 배정된 도구만 알립니다. `RestrictedExecutor`는 허용된 호출을 기존 실행기에 넘기기 전에 다른 호출을 거부합니다. 그래서 스키마 검증, 정책, 타임아웃, 출력 집행이 유지됩니다. 기본 시스템 프롬프트와 출력 주입 가드는 그대로 둡니다. 생성된 지시는 작업 안내일 뿐 권위가 아닙니다.

새 도구는 `Harness`에 평소 `ToolSpec`을 등록·주입하거나 `Planner`에 새 카탈로그를 넘기면 됩니다. 플래너 도구 이름이나 브랜치별 지식을 고칠 필요가 없습니다. 카탈로그와 실행기는 신뢰하는 호스트 구성요소이며 모델이 제어하는 코드가 아닙니다. 계획·실행 중에는 주입한 카탈로그를 안정적으로 유지하세요.

작업은 의도적으로 독립적이고 순차적입니다. 의존성, DAG, 결과 인계, 공유 증거 ID, 자동 재시도·재계획, 합성된 최종 판정이 없습니다. 수집·검증 사슬이 필요한 작업은 사슬과 도구를 모두 하나의 루프 안에 둬야 합니다. 도구 선택은 점검의 의미적 완전성을 증명하지 못합니다. 전용 검증기가 그 책임을 집니다. 새로운 취약점 전용 검증기가 암시되지도 않습니다.

계획과 집계 `PlanOutput`은 메모리에 남습니다. 호출자가 데이터클래스를 저장할 수 있습니다. 작업 산출물은 고유한 하위 출력 폴더에 씁니다. 계획 응답 자체에는 작업 이벤트 로그가 없습니다. 모델 출력 길이는 받은 뒤에 확인하므로, 요청 비용을 제한하려면 제공자 출력 토큰·시간 한도도 함께 설정하세요.

---

# Iterative exploration engine and UI-ready RunManager

`Harness.run_iterative(spec)`와 `Harness.create_manager()`는 기존 `Harness.run`, `Harness.plan`, `Harness.run_plan`, `Harness.run_planned`, `Harness.run_scan` 호환성을 유지하면서 단발 플래너를 예산이 있는 반복 루프로 확장합니다:

`Engine -> Planner -> Intent Workers -> ExplorationState / VulnerabilityRecords / EvidenceSnapshots -> Planner`

Harness 반복 실행과 매니저 실행에서 플래너는 실행이 `constraints.planner_tools`로 선택을 켠 경우 `capture_graph`로 현재 실행의 캡처 그래프를 읽을 수 있습니다(예: `"planner_tools": ["capture_graph"]`). 기본으로 켜지지 않습니다. 워커는 캡처한 응답을 실행 아카이브에 기록합니다. 그래프 도구는 그 호스트 결속 아카이브만 읽고, 관찰한 응답 출처, 응답 종류, 크기 제한을 적용한 스크립트 요소 구조를 반환합니다. 응답 본문, URL, 헤더, 스크립트 속성 값은 뺍니다. 플래너는 이 관찰을 나중의 보통 intent를 위한 단서로 쓸 수 있지만, 권한 부여나 취약점 판정은 아닙니다. 도구는 숫자 커서와 1–5 페이지 한도만 받고, 페이지마다 응답당 스크립트 요소를 최대 8개까지 보여 주며, 뺀 요소는 개수로 셉니다. 12,000자를 넘는 페이지는 unavailable을 반환합니다. 플래너 호출은 기존 라운드·전체 예산을 소비합니다. 후속 intent는 여전히 평소 스케줄러, 범위 가드, 권한 검토, 취소, 마감 검사를 거칩니다.

한 플래너 라운드 안에서 `run_planner_conversation`은 다시 호출할 이유가 없어지면 모델에 보내는 도구 목록에서 `capture_graph`를 뺍니다. 해당 경우는 다음과 같습니다.

- 성공한 빈 페이지 또는 `already_exhausted`(`empty_result`)입니다.
- 이번 라운드에서 이미 반환한 페이지 안에 요청 커서(`after`, 기본 0)가 들어오는 요청입니다. 페이지의 `[after, next_after)` 범위 안이면 `limit`과 관계없이 해당하며 `already_read`로 기록합니다.
- 실패한 읽기(`tool_error`)입니다.

범위 규칙은 호출마다 적용하며, 한 응답에 `capture_graph` 호출이 여러 개 있어도 각각 적용합니다. 반환된 `next_after`를 요청하는 것은 다음 페이지이므로 읽습니다. `already_read`는 한 위치가 아니라 도구 전체를 뺍니다. 한 번 실수로 다시 읽으면 그 라운드에서는 정당한 다음 페이지(`next_after`)도 읽을 수 없습니다. 다음 라운드에서는 읽을 수 있습니다. 뺀 도구 호출은 실행하지 않고 건너뛴 결과로 답합니다. 플래너 루프는 모델에 이유를 한 번 알리고 `guard` 이벤트를 기록합니다(`kind=planner_tool_withdrawn`, `scope=planner`, `name`, `reason`; 이 사유 문자열은 로그 값입니다). 다른 플래너 도구는 그대로 남으므로 도구를 뺐다고 해서 결정을 요구하지는 않습니다.

남은 플래너 도구가 없으면 그 단계는 결정 전용입니다. `tool_choice="none"`을 지원하는 모델은 캐시된 접두사를 유지하려고 그 라운드의 원래 도구 목록을 그대로 두고 `tool_choice="none"`을 씁니다. 지원하지 않으면 목록을 비웁니다. 일부 도구만 빼면 `tool_choice`가 도구 하나만 제외할 수 없으므로 그 도구만 목록에서 뺍니다. `tool_choice="none"`을 지원하는 모델에서 일부 도구를 빼면 한 라운드에 도구 목록이 두 번 바뀝니다(전체 목록 → 줄인 목록 → 예약된 마지막 단계나 다른 결정 전용 단계에서 `tool_choice="none"`을 쓴 전체 목록). 그래서 캐시된 프롬프트 접두사는 도구를 뺀 시점부터 라운드 끝까지 맞지 않습니다. 이는 정확성 문제가 아니라 비용이며, 플래너 도구가 둘 이상 켜졌을 때만 생깁니다.

뺀 도구 요청은 혼란스러운 모델의 첫 신호만으로 실행을 실패시키지 않고 제한합니다:

- 응답이 제공된 플래너 도구도 함께 호출하면 생산적인 응답으로 보고 세지 않습니다. 그 응답의 뺀 호출만 실행하지 않고 건너뛴 것으로 닫습니다.
- 다른 플래너 도구가 남아 있는데 두 응답이 뺀 도구만 요청하면, 남은 라운드를 결정 전용 단계로 바꿉니다(모델에 "No planner tools remain for this round…"라고 알림). 그리고 `guard` 이벤트를 기록합니다(`kind=planner_decision_required`, `scope=planner`, `reason=withdrawn_tool_requests`).
- 결정 전용 단계(도구를 뺐거나, 도구 호출 예산이 바닥났거나, 예산이 0이거나, 위에서 결정을 강제한 경우라 도구를 제공하지 않음)에서는 도구 호출이 든 모든 응답을 도구 이름과 관계없이 세고 건너뛴 것으로 닫습니다. 그래서 혼란스러운 모델이 라운드의 남은 단계를 소비할 수 없습니다. 중단 시점은 결정 전용이 된 이유에 따라 다릅니다:
  - 도구를 뺀 경우(남은 플래너 도구 없음) 또는 결정 강제: 이런 응답이 두 번 나오면 플래너 오류 "planner did not return a decision with no tools available"로 라운드를 끝냅니다(`FAILED`, `planner_error`). `capture_graph`가 유일한 플래너 도구일 때는 도구를 빼기 전과 같은 한도입니다.
  - 도구 호출 예산만으로 결정 전용이 된 경우(`tool_calls_used >= max_planner_tool_calls_per_round` 또는 예산 0이면서 도구는 아직 제공되고 결정 강제도 아님): 이런 응답이 최대 두 번 나온 뒤의 결정은 이 한도가 생기기 전처럼 계속 받아들입니다. 세 번째 응답은 `PlannerRoundBudgetExhausted`를 냅니다("planner kept requesting tools after the planner tool-call budget was exhausted"). 엔진은 이를 계속 `planner_round_budget`으로 분류하고 `budget` 미완료 항목과 `planner_failure`를 남깁니다. 예약된 마지막 단계의 도구 호출과 같은 정산·인계 경로이며 실행 실패로 보지 않습니다. 예외의 `steps`는 그 시도가 실제로 쓴 모델 단계 수입니다.

도구 빼기는 라운드 안에서만 유지됩니다. `Planner.decide`는 라운드마다 `PlannerContextRecovery`를 하나 만들고 모든 `run_planner_conversation` 시도에 넘깁니다. 그래서 뺀 도구, 반환한 페이지 범위, 강제한 결정이 같은 라운드 안의 결정 검증 재시도에서도 유지됩니다. 위의 두 요청 카운터는 시도마다 새로 시작합니다. 다음 라운드는 도구를 다시 제공하고, 도구 자체의 소진 상태가 아카이브를 읽을지 `already_exhausted`로 답할지 정합니다. 마지막 단계 예약과 플래너 도구 호출 예산은 모든 도구에 계속 적용됩니다.

## Target architecture vs implemented boundaries

플랫폼용으로 제공된 전체 목표 구조는 탐색 상태, HTTP 트래픽 캡처, 취약점 기록, 불변 증거 스냅샷, 재검증, 서버 내보내기를 분리합니다. 실선/구현됨 노드는 이 저장소의 실제 코드를 뜻합니다. 확장/지연 노드는 명시적 `Protocol` 경계나 나중 서버 기능을 표시합니다. 이 절의 구조도와 아래 지연 항목 표는 `d3ea043` 기준 기록입니다.

```mermaid
flowchart TD
    OBJ["User Objective / Scope / Constraints (Implemented: ObjectiveSpec)"] --> MGR["Server / RunManager (Implemented: RunManager; HTTP API deferred)"]
    MGR --> ENG["ExplorationEngine: rounds, budgets, concurrency, cancellation, no-progress (Implemented)"]
    ENG --> PLN["Planner: initial & follow-up decisions (Implemented: Planner.decide)"]
    PLN --> INT["Intent exploration tasks (Implemented: IntentTask)"]
    INT --> WRK["N Isolated Workers (Implemented: AgentLoop via _LoopIntentWorker)"]

    PLN -->|planner_tools| GRD["Common Guard / Intercept (Implemented: RestrictedExecutor + DefaultToolExecutor + DefaultPolicyGuard; External proxy intercept deferred)"]
    WRK -->|worker tool calls| GRD

    GRD --> DOM["Domain Tools / HTTP / File (Implemented) | Skill / MCP / Shell (Deferred / injectable via ToolSpec)"]
    DOM --> RES["Execution Results & Masked Transactions (Implemented: RunResult, TransactionStore)"]
    RES --> GPH["Exploration Graph / Assets / Activity (Implemented: ExplorationState)"]
    GPH --> PLN

    DOM --> PRX["Proxy Traffic Store (Implemented: per-run TransactionStore; External MITM proxy store deferred)"]
    DOM -->|report_finding / verifiers| VREC["Vulnerability Records (Implemented: VulnerabilityRecord)"]
    VREC --> ESNP["Evidence Snapshots referencing traffic (Implemented: EvidenceSnapshot)"]
    PRX --> ESNP

    RPT["Reporter / Evidence Binder (Implemented: run-report.json/md + scan.py; Traffic search/re-binding beyond run_id deferred)"] --> VREC
    REV["Separate Revalidation (Extension Protocol: VulnerabilityRevalidator; concrete impl deferred)"] --> VREC
    EXP["Server Export / Report Formatters (Implemented: JSON/Markdown; CSV & Evidence ZIP via RunExporter Protocol)"] --> OUT["Markdown / JSON (Implemented) | CSV / Evidence ZIP (Deferred)"]
```

## Actual implemented iterative flow

```mermaid
flowchart TD
    U["ObjectiveSpec / ScopeSpec / RunConstraints"] --> RM["RunManager (start_run / cancel_run / get_snapshot / get_events / get_artifacts)"]
    RM -->|per-run isolated dir & scoped PolicyGuard| EE["ExplorationEngine.run"]
    EE --> CHK{"Cancelled or total budget exhausted?"}
    CHK -->|Cancelled| CAN["RunLifecycleStatus.CANCELLED (EngineStopReason.CANCELLED)"]
    CHK -->|Budget exhausted| LIM["RunLifecycleStatus.COMPLETED (MAX_TOTAL_INTENTS / STEPS / TOOL_CALLS)"]
    CHK -->|Within budget| PD["Planner.decide(ObjectiveSpec, ExplorationState)"]

    PD -->|optional planner_tools| PGUARD["RestrictedCatalog -> RestrictedExecutor -> DefaultToolExecutor -> PolicyGuard"]
    PGUARD --> PD
    PD -->|PlannerError / ModelError| ERR["RunLifecycleStatus.FAILED (PLANNER_ERROR)"]
    PD -->|action=abort| ABRT["RunLifecycleStatus.FAILED (PLANNER_ABORTED)"]
    PD -->|action=complete| DONE["RunLifecycleStatus.COMPLETED (PLANNER_COMPLETED)"]
    PD -->|action=continue + IntentTasks| POOL["Bounded ThreadPoolExecutor(max_concurrency)"]

    POOL --> WK["Worker per Intent: RestrictedCatalog -> RestrictedExecutor -> AgentLoop"]
    WK --> TS["TransactionStore (worker_run_id isolated, masked before discard)"]
    WK --> SUM["IntentExecutionSummary + ToolActivitySummary"]
    SUM --> STATE["Update ExplorationState (nodes, edges, assets, activity, findings)"]
    TS --> SNAP["Create EvidenceSnapshot + VulnerabilityRecord (+ optional VulnerabilityRevalidator)"]
    STATE --> PROG{"Progress made or max_no_progress_rounds hit?"}
    SNAP --> PROG
    PROG -->|No progress limit| NOP["RunLifecycleStatus.COMPLETED (NO_PROGRESS)"]
    PROG -->|Continue within max_rounds| CHK
    CHK -->|max_rounds reached| MAXR["RunLifecycleStatus.COMPLETED (MAX_ROUNDS)"]
```

## Examples and acceptance

`examples/run_iterative.py`는 예제 정리에서 삭제됐습니다. [examples/README.md](../../examples/README.md)를 보세요. 자신이 권한을 가진 대상을 상대로 여러 라운드 플래너 실행을 하려면 실제 제공자를 씁니다(예제에는 오프라인·스크립트 모드가 없습니다):

```sh
uv run python examples/03_planner/planner_rounds.py --target http://127.0.0.1:8080/ \
  --provider-file providers/<name>.json
```

`RunManager` + HTTP/SSE 흐름은 [server.md](../api/server.md)에 설명되어 있습니다. 유지보수자는 `tests/support/backend_acceptance.py`와 `tests/test_backend_e2e.py`로 오프라인 검증합니다.

## Public API & contracts

### Input and decision contracts (`src/base_harness/types.py`)

- `ScopeSpec(allowed_hosts=(), allowed_paths=(), target_urls=(), notes="")`: 실행마다 설정된 `PolicyConfig` 호스트·경로 허용 목록을 좁힙니다. 와일드카드, 스킴, 또는 `HarnessConfig.policy`를 넘어 넓히려는 시도는 실행 전에 `PlannerError`로 거부합니다. `allowed_hosts` 없이 `target_urls`를 주면 `PolicyConfig.allowed_hosts`를 그 대상 `host:port` 항목으로 좁혀 `DefaultPolicyGuard`가 모든 도구 실행에서 이를 집행하게 합니다.
- `RunConstraints`: 필드 목록, 기본값, 시간 예산 의미, 비용 상한은 [execution-limits.md](execution-limits.md)(§1, §3, §4)에서 한 번 정의합니다. 필드는 `max_rounds`, `max_intents_per_round`, `max_total_intents`, `max_total_steps`, `max_total_tool_calls`, `max_concurrency`, `max_no_progress_rounds`, `stop_on_worker_failure`, `planner_tools`, `max_planner_steps_per_round`, `max_planner_tool_calls_per_round`, `max_plan_chars`, `max_run_seconds`, `planner_round_timeout_s`, `request_timeout_s`, `finalize_reserve_s`입니다.
- `ObjectiveSpec(objective, scope=ScopeSpec(), constraints=RunConstraints(), metadata={})`
- `IntentTask(id, intent, task, instructions, tools, max_steps, max_tool_calls, target="", rationale="")`
- `PlannerAction`: `continue | complete | abort`
- `PlannerDecision(round_index, action, summary, intents=(), stop_reason="", planner_steps=1, planner_tool_calls=0, permission_requests=())`

### State, vulnerabilities, snapshots, and lifecycle (`src/base_harness/types.py`)

- `ExplorationState`: `round_index`, `steps_used`, `tool_calls_used`, `planner_steps_used`, `planner_tool_calls_used`, `intents_executed`, `no_progress_rounds`, `decisions`, `summaries`(`IntentExecutionSummary`, 가려진 `ToolActivitySummary` 미리보기 포함), `assets`(`DiscoveredAsset`), `nodes`(`ExplorationNode`), `edges`(`ExplorationEdge`), `activity`(`ActivityRecord`), `findings`를 추적합니다.
- `EvidenceSnapshot`: `snapshot_id`, `run_id`, `intent_id`, `worker_run_id`, `call_id`, `transaction_id`, `finding_check`, `finding_target`, `note`, `field`, `quote`, `masked_transaction`을 보존하는 불변 스냅샷입니다(`TransactionStore.discard` 전에 복사).
- `VulnerabilityRecord`: `vulnerability_id`, `run_id`, `intent_id`, `worker_run_id`, `finding`, `status`(`open | review | passed`), `revalidation_status`(`not_run | confirmed | inconclusive | refuted`), `snapshot_ids`를 추적합니다.
- `RunLifecycleStatus`: `queued | running | pause_requested | paused | cancel_requested |
  completed | cancelled | failed`이 있고 `.is_terminal`은 `completed`, `cancelled`, `failed`만 참입니다. `pause_requested`/`paused`는 `RunManager`가 실행의 `PauseControl`에서 대기 중이거나 실행 중인 실행 위에 투영합니다. [execution-limits.md §7](execution-limits.md)를 봅니다.
- `EngineStopReason`: `planner_completed | verified_goal_achieved | xss_review | planner_aborted | max_rounds | max_total_intents | max_total_steps | max_total_tool_calls | no_progress | worker_failed | planner_error | planner_round_budget | cancelled` 등입니다. 종료 의미와 종료 코드는 [실행 한도](execution-limits.md#6-결과-중단-사유-목표-결과-종료-코드)를 따릅니다.
- `EngineEvent` & `EventPage`: 단조 `seq`(1..N), `ts`, `run_id`, `event`(`EngineEventType`), `round_index`, `intent_id`, `worker_run_id`, `data`를 가진 순서 있는 이벤트와 커서 페이지(`next_cursor`, `has_more`)입니다.
- `RunSnapshot`: UI 바로 쓰기용 실시간 상태 스냅샷입니다(`active_intent_ids`, 개수, `last_event_seq`, `stop_reason`, `error`, `out_dir`).
- `EngineRunResult`: 최종 실행 결과이며 `completed` 속성이 있습니다(정산이 `objective_outcome == achieved`를 확인하면 `True`. 검증된 XSS 실행 목표 포함).

### Manager & Harness API (`src/base_harness/engine/`, `src/base_harness/app.py`)

```python
from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.types import ObjectiveSpec, RunConstraints, ScopeSpec

harness = Harness(HarnessConfig.from_env(provider_file="providers/basalt.json"))
spec = ObjectiveSpec(
    objective="Discover endpoints and check security headers",
    scope=ScopeSpec(allowed_hosts=("127.0.0.1:8080",)),
    constraints=RunConstraints(max_rounds=4, max_concurrency=2),
)

# Synchronous iterative run:
result = harness.run_iterative(spec)

# Or framework-independent RunManager for UI / server control:
manager = harness.create_manager(max_concurrent_runs=4)
snap = manager.start_run(spec, background=True)
page = manager.get_events(snap.run_id, after_seq=0, limit=50)
final = manager.wait(snap.run_id)
artifacts = manager.get_artifacts(snap.run_id)
manager.shutdown()
```

- `RunManager` 메서드:
  - `start_run(spec, *, run_id=None, out_dir=None, background=False) -> RunSnapshot`
  - `run(spec, *, run_id=None, out_dir=None) -> EngineRunResult`
  - `wait(run_id, *, timeout_s=None) -> RunSnapshot`
  - `get_snapshot(run_id) -> RunSnapshot`
  - `list_runs(*, status=None) -> tuple[RunSnapshot, ...]`
  - `cancel_run(run_id, *, reason="cancelled by caller") -> RunSnapshot`
  - `get_events(run_id, *, after_seq=0, limit=None, intent_id=None) -> EventPage`
  - `get_state(run_id) -> ExplorationState`
  - `get_result(run_id) -> EngineRunResult | None`
  - `get_artifacts(run_id) -> Mapping[str, Any]`
  - `export_run(run_id, fmt: ExportFormat) -> ExportArtifact`
  - `shutdown(*, wait=True) -> None`

## Extension points & deferred target components

| 대상 구성요소 | 상태 | 경계 / 메모 |
|---|---|---|
| `IntentPlanner` / `Planner.decide` | Implemented | `RestrictedCatalog` + `RestrictedExecutor` + `DefaultToolExecutor` + `DefaultPolicyGuard`로 `planner_tools`를 지원합니다 |
| `IntentWorker` / `_LoopIntentWorker` | Implemented | `AgentLoop`, `JsonlEventLog`, `TransactionStore`, `PatternOutputGuard`, `write_reports`를 재사용합니다 |
| `ExplorationEngine` & `RunManager` | Implemented | 예산이 있는 라운드, 전체 예산 예약(플래너 + 동시 워커), 동시성, 협조적 취소, 무진전 가드, 가려진 커서 이벤트, 방어적 불변 사본 |
| External Proxy Traffic Capture | Deferred | 실행별 `TransactionStore`가 HTTP 도구 트래픽을 캡처합니다. 외부 MITM 프록시 데몬은 포함하지 않습니다 |
| `VulnerabilityRevalidator` (`protocols.py`) | Extension Contract | 기록된 `VulnerabilityRecord` + `EvidenceSnapshot`마다 선택적으로 부르는 훅입니다. 구체 재검증기는 제공하지 않습니다 |
| `RunExporter` (`protocols.py`) | Extension Contract | 기본 `JSON`과 `MARKDOWN` 엔진 보고서는 동작합니다. `CSV`와 `EVIDENCE_ZIP`은 `RunExporter`를 주입하지 않으면 `NotImplementedError`를 냅니다 |
| Web/HTTP UI server | Deferred | `RunManager`가 프레임워크 독립 상태·이벤트·산출물 경계를 제공합니다. HTTP/WebSocket 핸들러는 의도적으로 뺐습니다 |
| Shell / MCP / Skill runners | Deferred | 새 도구는 플래너나 엔진 변경 없이 `ToolSpec`으로 `Harness(..., tools=...)`에 주입할 수 있습니다 |

## Ownership, concurrency, and cancellation limitations

시간 예산, 취소 유예, 버려진 스레드, 벽시계 상한은 [execution-limits.md](execution-limits.md)(§3, §7)에 명시되어 있습니다. 아래 불릿은 플래너에 특정한 세부만 남깁니다.

- **상태·실행 격리:** 각 `RunManager` 실행은 자체 `_ManagedRun` 잠금, `CancellationToken`, 단조 이벤트 시퀀스(`engine.events.jsonl`), 출력 폴더, 범위가 정해진 `DefaultPolicyGuard` / `ApprovalLedger`, `TransactionStore`(기본 도구 사용 시)를 가집니다. 한 실행 안에서 각 워커는 자기 `worker_run_id`, 대화, `evidence_ids`로 실행되므로 `report_finding`에서 intent 간 증거 인용을 막습니다. 공유 `ModelClient`, `ToolCatalog`, `PolicyGuard`, `ToolExecutor` 구현은 `max_concurrency > 1`이거나 동시 실행이 있을 때 스레드 안전해야 합니다(`OpenAICompatClient`, `ScriptedClient`, `TransactionStore`, `ApprovalLedger`는 `threading.Lock`으로 공유 상태를 동기화합니다).
- **방어적 불변성과 UI 이벤트 가리기:** `RunSnapshot`, `EngineEvent`, `ExplorationState`, `EvidenceSnapshot`, `EngineRunResult`, `RunManager` 조회 메서드는 중첩 매핑을 동결하고 깊은 사본을 반환해 호출자가 엔진 내부를 바꾸지 못하게 합니다. UI `EngineEvent` 페이로드와 `ToolActivitySummary` 미리보기는 비밀 헤더·키(`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `Bearer`/`Basic`, `token`/`secret`)를 가리고 원시 문자열 길이를 제한합니다(`redact_event_data`).
- **전체 예산 예약:** 플래너 라운드 비용(`planner_steps_used`, `planner_tool_calls_used`)은 `max_total_steps`와 `max_total_tool_calls`에 포함됩니다. 합계가 2 이상이면 한도 중단 뒤 선택적으로 하는 도구 없는 종료 평가용으로 1단계를 예약합니다. 합계가 1이면 플래너 결정만 허용합니다. `finalize`가 없는 플래너는 예약된 단계를 쓰지 않습니다. 평가는 기존 결과를 바탕으로 짧은 요약과 `achieved` 또는 `incomplete`를 반환합니다. 지원되지 않는 평가나 레거시 텍스트 전용 평가는 기본으로 `incomplete`입니다. 동시 워커 배치를 시작하기 전에 `ExplorationEngine`은 예약된 각 `IntentTask`의 최악 `max_steps`/`max_tool_calls`를 남은 전체 예산에 대조해 검증·예약하므로, 병렬 워커가 전체 상한을 넘지 않습니다.
- **협조적 취소와 데몬 스레드 타임아웃 한계:** `cancel_run()`은 종료 상태가 아닌 실행을 곧바로 `CANCEL_REQUESTED`로 표시하고 `CancellationToken`을 설정합니다. 대기열에 있어 아직 시작하지 않은 작업은 풀이 시작하지 않고 바로 `CANCELLED`로 전이합니다. 실행 중인 작업은 소유한 오케스트레이션이 멈추고 산출물이 정산될 때까지 `CANCEL_REQUESTED`로 남습니다. 실행 중인 핸들러나 모델 호출 안의 차단 I/O는 강제로 종료하지 않습니다. 버려진 스레드는 [execution-limits.md §7](execution-limits.md)에 설명되어 있습니다. 종료 상태(`COMPLETED`, `CANCELLED`, `FAILED`)는 오케스트레이션이 멈추고 산출물이 확정됐다는 뜻이지, 버려진 도구 호출의 외부 부작용이 멈췄다는 뜻이 아닙니다.
- **종료 상태 보존:** 실행이 `COMPLETED`, `CANCELLED`, `FAILED`에 도달하면 이후 `cancel_run()` 호출은 그 종료 상태를 바꾸지 않고 보존합니다.
- **안정적인 무진전 의미:** 진전은 새 발견 항목 `(check, verdict, target, reason_code, title)`, 캡처한 트랜잭션, 새 `DiscoveredAsset` `(kind, value)`, 새 `OK` 도구 관찰 `(tool_name, target, preview)`, 새로운 `(target, final_text)` 결론으로 평가합니다. 워커가 `max_steps`/`max_tool_calls`로 끝나도 이미 모은 증거는 취소되지 않으며, 별도로 `incomplete_work`에 기록됩니다. 새 증거가 없는 후보는 실패 이유와 전환 안내와 함께 다음 플래너 호출의 `failed_candidates`에 표시됩니다. 다른 대체 후보들은 하나의 무진전 streak를 함께 쌓지 않습니다. 의미적으로 같은 비효율 행동이 반복될 때만 `max_no_progress_rounds`에 도달합니다(`EngineStopReason.NO_PROGRESS`).

## Intent-lineage planner view: ledger folding and the minimal-context retry (Iteration 29)

`context_mode="intent_lineage"`에만 적용합니다. 레거시 페이로드는 건드리지 않습니다.

- **접는 주체.** `LineagePayloadBuilder.decide_payload`가 결정 페이로드를 만든 뒤, `build_decision_messages`가 그 페이로드를 `planner/ledger_folding.fold_planner_ledger`에 넘깁니다. 이 처리는 그 페이로드와 호출자가 고정한 ID만 읽습니다. `IntentContextStore`, 스냅샷, `LineageHandoff`는 읽거나 쓰지 않습니다. 모든 기록은 저장된 그대로 `run.sqlite3`에 보관되고 `prior_intent_refs`로 인용할 수 있습니다. 바뀌는 것은 플래너 모델이 읽는 텍스트뿐입니다. finalize 페이로드는 접지 않습니다.
- **창.** 최근 5라운드 카드(`round >= round_index - 5`)는 바이트를 그대로 유지합니다. 더 오래된 카드도 다음이면 전체를 유지합니다. 미해결 상태이거나(REVIEW 결과, 차단 요인, clean 아님, 건너뜀, 결과 일부 생략, 같은 대상·프로필의 나중에 정산된 카드 없음) 고정된 경우입니다. 고정 조건은 열린 `required_work` 항목의 intent, 오버레이 기록, `pinned_facts` 차단 요인이나 REVIEW 행렬 행, `incomplete_work`, `worker_budget_stops`, `failed_candidates`, 평가되지 않은 입력 후보나 REVIEW 입력 후보, `attempted` 또는 `out_of_scope`가 아닌 BOLA 후보, 마지막 판정이 PASS나 FAIL이 아니거나 경로 템플릿이 아직 매개변수를 둘 이상 보여 주는 SQLi 큐 단위(판정은 템플릿 단위이고, 카드 라벨은 플래너가 intent가 어느 매개변수를 시험했는지 읽는 곳입니다), 계정별로 성공한 로그인을 가진 최신 intent입니다.
- **압축 행.** 그 밖의 오래된 카드는 모두 `intent_ledger`에서 카드 위치에 `{id, round, profile, subject, end,
  folded: true, pass, fail}`(필요하면 `review`, `vis`, `skip`, `attempt` 추가)로 바뀝니다. 그래서 `intent_ledger_total`과 압축 식별자가 유지됩니다. 최대 128개의 압축 행은 ID를 유지하고, 더 오래된 행은 압축 사다리 모양의 `rollup` 행 하나로 합쳐집니다. `folded_completed`(`intent_ledger_total` 뒤)는 합계와 그 행들을 모델에 설명하는 문장을 담습니다. 아무것도 접히지 않은 페이로드는 접지 않은 페이로드와 바이트가 같습니다.
- **최소 문맥 재시도.** lineage 라운드의 플래너 모델 호출이 거부되면(`finish_reason=refusal`, 또는 제공자 콘텐츠 필터 코드나 메시지를 가진 재시도 불가 `ModelError`; `iterative.is_model_refusal`), `Planner._decide`는 `minimal_context=True`로 라운드의 상태 메시지를 한 번 다시 만듭니다. 모든 카드를 접고, 오버레이 기록을 생략 개수로 옮기고, 발견 항목을 구조화 키로 줄이고, 이전 결정 요약을 자릅니다. 재시도는 라운드의 다음 평소 시도이자 모델 단계이므로 남은 `_MAX_DECISION_ATTEMPTS`와 `max_planner_steps_per_round`가 각각 하나씩 필요하며 한도를 늘리지 않습니다. 시스템 프롬프트, 호스트 브리핑, 결정 검증, 승인, 도구 정책은 같습니다. 플래너는 `guard` 이벤트를 기록합니다(`kind=planner_minimal_context_retry`, `scope=planner`, `attempt`, `error`, `retrying`, `payload_chars_before`, `payload_chars_after` 또는 `rebuild_error`; kind 문자열은 로그 값입니다). 두 번째 거부이거나 최소 페이로드가 더 작지 않으면 이전처럼 라운드를 끝냅니다. `PlannerRefusalError`는 엔진에 계속 종료 오류입니다.
- **검증하지 않음.** 스크립트 모델만 썼습니다(`tests/test_planner_context_folding.py`). 실제 제공자가 전체 페이로드를 거부한 뒤 최소 페이로드를 받아들이는지는 측정하지 않았습니다.

## Cross-round planner conversation for session-resuming models (Iteration 35)

`resumes_sessions`를 선언한 플래너 모델(`protocols.model_resumes_sessions`; 현재는 `ClaudeCliClient`와 그 교환 캡처 래퍼)이 `planner_tools` 없이 도는 라운드에만 적용합니다. 다른 모델에는 예전처럼 같은 두 메시지만 보내고 `prompt_cache_key`를 보내지 않습니다.

- **이유.** `ClaudeCliClient`는 호출이 이전 호출의 메시지와 응답을 그대로 덧붙일 때만 CLI 세션을 잇습니다(`--resume`). 그리고 세션을 호출한 스레드 범위로 묶었습니다. 각 계획 라운드는 `[system, user(whole state)]` 쌍을 새로 만들었고 엔진은 라운드마다 새 스레드에서 실행했으므로, 매 라운드가 새 세션을 시작하고 전체 상태를 제공자의 프롬프트 캐시에 다시 썼습니다. 실행 `bank-full-checklist-mythos-qwen4-opus-hybrid-19751271`의 비공개 교환 로그에는 `--session-id`를 쓴 45라운드와 44 KB~555 KB의 stdin이 있고, `--resume`은 같은 라운드의 교정 턴 네 번에만 쓰였습니다.
- **누가 무엇을 만드는가.** `Planner.decide`는 플래너의 `PlannerRoundSession`(`planner/round_session.py`)에 `RoundTurn`을 엽니다. `build_decision_messages`는 여전히 라운드의 전체 상태(스냅샷)를 만듭니다. 페이로드 빌더, lineage 변환, 원장 접기, 가리기는 바뀌지 않았습니다. 그다음 `RoundTurn.start`가 라운드가 먼저 보낼 것을 정합니다. 스냅샷이거나, 이전 라운드의 메시지, 모델이 반환한 결정 텍스트, 그리고 사용자 메시지 하나 `{"planner_state_update": {round_index,
  previous_round_index, how_to_read, changes}}`입니다. `changes`는 `planner/round_delta.state_delta(previous payload, this payload)`에서 나오고, `how_to_read`는 `prompts/planner/round_update.md`입니다. 실행의 모든 요청에는 그 실행만의 `prompt_cache_key="planner-<random>"`가 붙어, CLI 클라이언트가 다른 스레드에서 세션을 찾을 수 있습니다. 이 키는 실행마다 만들며 플래너마다 만들지 않습니다. `Planner`(와 클라이언트)를 공유하는 두 실행은 대화를 따로 유지하고 서로의 세션을 잇거나 지우지 않습니다. 플래너는 최근에 계획한 8개 실행(`MAX_RUNS`)의 대화를 유지합니다.
- **모델이 읽은 것과 호스트가 검증하는 것.** 변경 목록은 `apply_state_delta`가 이전 페이로드에서 새 페이로드를 정확히 다시 만든 뒤에만 보냅니다. 식별자 필드(`id`, `*_id`, 또는 `round_index` 같은 고유한 짧은 필드)가 있는 기록은 그 값으로 주소를 정하고, 그런 필드가 없는 목록은 항목 추가나 `splice` 위치로 바꿉니다. 결정 파싱, 검증, salvage, ID 확인은 라운드의 전체 페이로드를 읽으며 업데이트를 읽지 않습니다.
- **라운드가 다시 스냅샷이 되는 조건.** 다음 중 하나라도 해당하면 그 라운드는 다시 스냅샷입니다.
  - 이 실행에 채택된 이전 라운드가 없습니다.
  - 시스템 프롬프트가 바뀌었습니다.
  - 바로 직전에 채택된 라운드가 아닙니다.
  - 엔진이 기록한 이전 결정(`state.decisions[-1]`의 라운드·행동·요약·intent ID; 더 오래된 라운드의 같은 기록은 치지 않음)이 플래너가 돌려준 결정과 다르거나 기록이 없습니다. 엔진은 유효 결정을 기록하므로 예산 맞춤이나 lineage admission이 intent를 버린 경우, 버려진 결정, 다시 요청한 라운드가 모두 여기서 끝납니다.
  - 클라이언트가 더 이상 그 실행의 세션을 유지하지 않습니다(`protocols.model_holds_session`: CLI가 세션을 압축했거나, 세션 호출이 실패했거나, 더 새 세션이 밀어냄).
  - 새 상태가 이전 상태에 있던 `guidance`가 이름에 든 필드 값을 더 이상 담지 않습니다.
  - 라운드가 `planner_tools`를 씁니다. 실행이 유지하던 세션은 그때 놓습니다.
  - 호출이 실행을 지목하지 않습니다(상태 `run_id`도 `run_id` 인자도 없음). 그런 호출은 대화와 `prompt_cache_key`를 받지 않으므로 관련 없는 호출자가 같은 것을 공유하지 않습니다.
  - 8라운드가 이미 같은 스냅샷을 확장했습니다(`MAX_DELTA_ROUNDS`).
  - 변경 목록이 상태의 절반보다 깁니다.
  - 이어가는 대화가 입력 예산의 60%를 넘습니다(`SESSION_BUDGET_SHARE`).
  - 이전 라운드 스냅샷이 맞추려고 압축됐습니다.
  - 이전 라운드의 어느 요청이 압축된 투영이었습니다.
  - 이전 라운드가 최소 문맥 재시도를 썼거나, salvage한 결정·오류로 끝났거나, 마감에 버려졌습니다(이전 `decide`가 아직 반환하지 않았는데 라운드가 시작됨).
- **라운드 안에서.** 거부된 결정 뒤의 교정 턴, frontier-gate 재질문, 잘림 알림은 예전처럼 뒤에 덧붙고 다음 라운드가 이어가는 대화에 남습니다. 이어가는 라운드를 압축하기 전에는(사전 압축이든 제공자 컨텍스트 한도 오류 뒤이든) `PlannerContextRecovery.rebase_session`이 앞선 라운드들을 그 라운드의 스냅샷으로 제자리에서 바꾸고 그 라운드가 덧붙인 내용은 유지합니다. 그래서 압축과 `reproject_initial_user`는 두 메시지 형식만 봅니다. 컨텍스트 한도 오류 뒤의 rebase는 라운드의 반응형 압축 횟수를 쓰지 않습니다. 최소 문맥 재시도는 먼저 rebase하므로 이 라운드의 상태 메시지를 바꿉니다.
- **되돌려진 안내.** 업데이트 텍스트(`round_update.md`)는 필드가 상태의 일부일 때만 적용된다고 말합니다. 호스트는 지시를 판단할 때 그 문장에 기대지 않습니다. 모든 `*guidance*` 필드의 값을 깊이와 관계없이, 필드가 목록이면 항목마다 하나씩, 내용과 필드 이름으로 이전 상태와 새 상태 사이에서 비교합니다(`round_delta.marked_values`). 새 상태에서 어떤 값이 빠지면(삭제되거나 다른 값으로 바뀐 경우, 같은 목록 자리에서 바뀐 경우 포함) 그 라운드는 스냅샷입니다. 그래서 철회된 텍스트는 모델에 보내는 무엇에도 들어가지 않습니다. 추가된 안내만 업데이트로 보냅니다.
- **상태 뒤의 호스트 브리핑.** `Planner._decide`는 라운드 지시 일부를 상태 메시지 뒤의 사용자 메시지로 쓰며, 페이로드 밖에 둡니다(BOLA 사례, 탐색 단계, REVIEW로 남은 단서). 이를 `RoundTurn.start(instructions=...)`에 넘기면 둘 중 어느 형식에서도 마지막에 보내고 받아들인 라운드와 함께 유지합니다. 다음 라운드가 이어받는 라운드의 브리핑을 하나라도 반복하지 않으면(하나가 철회되거나 다시 쓰임) 다음 라운드는 스냅샷입니다. 그래서 철회된 브리핑이 대화에 남지 않습니다. 이번 라운드에 추가한 브리핑은 업데이트 뒤에 보냅니다.
- **CLI 클라이언트가 하는 일.** 맞는 호출은 세션을 잇습니다. 유지한 세션을 확장하지 않는 호출(잘림 알림, 잃어버린 전사)은 플래너가 가진 대화를 새 세션에 보내고 낡은 세션을 지웁니다. 유지한 세션은 항상 보낸 것과 답한 것만 정확히 담습니다. 호출의 CLI 이벤트 스트림에 `compact_boundary` 이벤트가 있으면 답은 쓰되 세션은 버리고 전사를 지웁니다(그러면 `holds_session`은 False이고 다음 라운드는 스냅샷입니다). 실행이 스냅샷에서 다시 시작할 때마다(라운드 시작 또는 라운드 안의 rebase) 플래너는 `release_sessions(prompt_cache_key)`를 불러 바꾸는 대화의 전사를 지웁니다. 첫 메시지가 달라 `_take_session`만으로는 할 수 없습니다. 키를 놓는 시점에 아직 실행 중인 호출(버려진 라운드)은 반환될 때 세션을 유지하지 않고 지웁니다. 교환 로그는 요청을 보낸 그대로 기록하므로 이어간 라운드의 `request_body`에는 업데이트만 들어갑니다.
- **기대 효과.** 위 실행의 기록된 45개 라운드 상태를 `state_delta`로 재생하면(모든 변경 목록이 다음 상태를 다시 만듦) 나중 업데이트는 상태의 6-12%이고, 위 한도 안에서 45라운드 중 5개가 스냅샷을 보냅니다. 요청 바이트로 세면 플래너 입력의 87%를 세션에서 읽고 7%만 새로 읽습니다(실행은 토큰 기준 8.9%를 보고했습니다). 새로 쓰는 바이트는 15.9 MB에서 3.4 MB로 줄어듭니다.
- **Stateless Responses 클라이언트(Iter42, 선택).** 제공자 파일에 `cross_round_delta:
  true`가 있으면(`api_format`이 `openai_responses`일 때만, checked-in 파일 모두 기본 꺼짐) `OpenAICompatClient`가 `replays_transcript`를 선언합니다. 같은 대화를 매 요청마다 통째로 보내므로 제공자의 접두사 캐시가 이전 요청과 응답을 다시 쓸 수 있습니다. CLI 경로와 다른 점은 다음과 같습니다. 실행별 `prompt_cache_key`가 없고(파일의 고정 키가 있으면 유지), 스냅샷당 최대 `cross_round_delta_rounds`(기본 4) 라운드이며, 대화가 라운드 스냅샷의 2×를 넘으면 다시 스냅샷이고(`MAX_REPLAY_GROWTH`), 클라이언트가 보고하는 HTTP 전송마다 `guard` 이벤트 하나 `kind=planner_round_shape`(`request`, `projected`, `mode` `snapshot`|`delta`, `delta_rounds`, `prefix_chars`, `total_chars`)를 남깁니다(`OpenAICompatClient.observe_sends`). 어댑터 재시도도 포함하며 실행 ID가 없는 라운드도 포함합니다. 보내기 전에 거부된 요청(마감 사전 확인, OAuth 토큰 미획득, 재시도 백오프 중 마감 종료)은 이벤트가 없습니다. `docs/engineering/iter42-planner-replay.md`를 보세요.
- **검증하지 않음.** 합성 CLI와 스크립트 모델만 썼습니다(`tests/test_planner_round_session.py`, `tests/test_planner_round_delta.py`). 실제 제공자가 보고하는 캐시 적중률과 실제 모델이 업데이트 턴으로 계획하는 정도는 측정하지 않았습니다. `planner_tools`가 있는 라운드는 이어가지 않습니다. 라운드 안에서 도구 목록과 응답 모드가 바뀌고, 바뀔 때마다 새 CLI 세션을 시작합니다. CLI가 `-p --output-format stream-json` 출력에 `compact_boundary`를 시험 스트림과 똑같이 인쇄하는지는 실제 압축이 아니라 이벤트의 문서화된 형태에서 가져온 것입니다.
- **독립 검토.** Astra 6.2(`high`)가 `5d84591..fc6d01e`(구현)를 검토하고 네 가지 지적에서 막았습니다. 네 가지 모두 `bac8dc7`에서 반영했습니다. `bac8dc7` 재검토는 그 지적들을 통과했고 다섯 가지 경계 사례를 지명했는데, 그다음 커밋에서 반영했고 다시 검토받지는 않았습니다. 경계 사례는 같은 목록 자리에서 안내가 바뀐 경우, 릴리스 뒤 실행 중인 호출이 세션을 유지한 경우, 실행이 `planner_tools`로 바뀔 때 릴리스가 없는 경우, 더 오래된 라운드의 같은 결정 기록을 이전 라운드로 받아들인 경우, 실행 ID 없는 호출이 한 범위를 공유하는 경우입니다.

  | 지적 | 변경 |
  |---|---|
  | CLI `compact_boundary`가 있으면 플래너가 압축된 세션을 계속 확장함 | 클라이언트가 그런 세션을 버림. 플래너는 이어가기 전에 `holds_session`을 확인함 |
  | 플래너당 `prompt_cache_key` 하나 때문에 두 실행이 클라이언트 범위를 공유함 | 대화와 키를 실행별로 둠 |
  | `round_update.md`가 필드가 삭제된 뒤에도 이전 안내가 계속 적용된다고 말함 | 문구를 고침. 삭제된 guidance 필드는 스냅샷을 강제함 |
  | 엔진이 결정으로 기록하지 않을 수 있는 결정으로 대화가 진행됨. 일반 rebase가 이전 전사를 남김 | 엔진 기록이 맞을 때만 이어감. 대체된 세션은 릴리스함 |

## Worker retry requests and the bounded retry queue (ENH-01, Iteration 37)

계약은 모듈 하나가 소유합니다: `src/base_harness/retry_requests.py`. 순수 모듈이며 아래 모든 사용자가 이 모듈을 부르고 규칙을 다시 구현하지 않습니다.

- **이유.** 워커의 `REVIEW`는 두 결과를 덮었습니다. 재시도로 바뀌지 않는 차단 요인(WAF 차단, 빠진 기능)과 조건이 바뀌면 끝낼 수 있는 작업(기준선 전에 예산 소진, 잘못된 프로필, 만료된 세션, 빠진 선행 조건)입니다. 플래너는 산문에서 이 차이를 읽어야 했고 두 번째 종류를 미완료로 남기곤 했습니다.
- **요청을 기록하는 주체.** 워커가 `report_review` 또는 `report_finding`에서 verdict `REVIEW`로 기록합니다. `retry_requested=true`, `retry_reason`(`budget_exhausted`, `wrong_profile`, `auth_expired`, `precondition_missing`), 선택적 `retry_hint`(`recommended_profile`, `min_tool_calls` 1..1000, `min_steps` 1..200, `precondition`; 닫힌 식별자와 범위가 정해진 정수만 허용하므로 힌트에 비밀이나 자유 텍스트가 들어갈 수 없음)를 씁니다. 도구는 잘못된 메타데이터를 거부하고 아무것도 기록하지 않습니다. 요청은 `types.RetryRequestFinding`으로 기록되며, 이는 세 필드를 더한 하위 클래스입니다. 요청이 없는 보고는 평소 `Finding`으로 남습니다. `Finding` 자체에는 필드를 더하지 않습니다. 검증기 도구와 루프가 `dataclasses.asdict(finding)`을 저장 바이트와 비교하기 때문입니다. 이 필드는 공개 report-v2 발견 항목(`report/json_reporter.PUBLIC_FINDING_FIELDS`)에 들어가지 않고, 워커 `finding` 이벤트와 플래너의 `findings`에 나타납니다.
- **원장을 만드는 주체.** `build_retry_ledger(state.decisions, state.summaries, caps,
  assessed=...)`가 필요할 때마다 기록된 결정과 워커 요약에서 원장을 다시 계산합니다. 저장하지 않습니다. 플래너와 엔진은 같은 `assessed_verdicts(round_input)`(라운드 스냅샷의 평가된 결과 사실; assurance 정책이 없는 실행에서는 `None`이고 워커 자체 판정을 씀)을 넘깁니다. 요청 상태는 `active`, `retried`(`retry_of`가 그 요청을 가리키는 intent가 실행됨), `resolved`(결정됨. assurance 실행에서는 호스트가 허용한, 같은 대상·점검의 PASS 또는 FAIL. 요청 워커 자신의 요약에 나중에 나온 발견 항목도 포함해 어느 워커든), `cap_exhausted`입니다. 배정된 모든 재시도는 두 상한에 모두 청구됩니다. 실행된 재시도는 같은 라운드의 형제가 먼저 그 출처를 정산했어도 청구됩니다. 워커가 오류를 낸 재시도(`incomplete_work` 항목의 사유 `worker_error`; 응답을 만들지 않았으므로 요청은 열린 채로 남음)도 청구됩니다. 예약됐지만 시작하지 않은 재시도는 아무것도 쓰지 않습니다.
- **연결되지 않은 반복.** intent는 점검을 싣지 않고 플래너는 매개변수를 글에만 적으므로, 호스트는 새 intent가 어떤 (대상, 점검) 키에 대해 보고할지 배정 전에 알 수 없습니다. 그래서 같은 URL에 대한 독립 작업(다른 매개변수, 다른 점검)이 결코 거부되지 않도록 두 규칙을 둡니다:
  - 배정 전에는 전체 작업 주문의 반복만 거부합니다. `work_identity(task)`는 정규화한 대상, `profile_id`, intent, task, 지시 텍스트(공백을 접고 대소문자는 유지: `userId`와 `userid`는 다름), 호스트 선택자(`inputs`, 후보 ID, `xss_chain`)입니다. ID, 예산, 링크는 여기에 들지 않습니다. 식별자는 자기 시도가 만든 공개된 요청으로만 울타리가 쳐지고, 같은 키의 다른 요청으로는 쳐지지 않습니다. lineage 모드에서 열린 공개 요청이 있는 키의 시도와 같은 식별자를 가진 `retry_of` 없는 intent는 `retry_unlinked`로 거부됩니다(연결하세요). 공개 요청이 새 요청 없이 재시도됐거나 재시도를 다 쓴 키에 대한 intent는 `retry_work_closed`로 거부됩니다(REVIEW가 최종). 최신 이벤트가 결정된 결과인 키는 아무것도 거부하지 않습니다. 라운드가 감춘 요청은 울타리를 치지 않으므로, 플래너는 볼 수 없는 요청 때문에 거부되지 않습니다.
  - 배정 후에는 `retry_of` 없이 요청 뒤에 배정된 intent가 그 요청의 키에 대해 결정하지 않고 보고하는 발견 항목을 내면 두 상한에 모두 반복으로 청구됩니다(결정하지 않은 키마다 한 번). 요청은 계속 열려 있습니다. 그 키를 결정하는 intent는 요청을 정산하고 청구되지 않습니다. 요청을 보지도 `retry_of`도 쓰지 않는 플래너인 레거시 모드는 기존 intent를 유지합니다.
- **상한.** `budgets.max_retries_per_reason`(기본 1)과 `budgets.max_retries_per_target`(기본 3)은 각 `0..10`이며 논리 키 `(target, check)`마다 셉니다. 재시도는 출처의 키를 물려받으므로 체인 `wrong_profile -> budget_exhausted -> auth_expired`는 워커가 대상을 다르게 써도 한 키로 셉니다. 상한을 쓰면 요청은 종료 `REVIEW`가 되어 플래너 목록에서 빠집니다.
- **플래너가 읽는 것.** `context_mode="intent_lineage"`에서 어떤 워커든 요청한 뒤에는 `LineagePayloadBuilder`가 `retry_requests`, `retry_requests_total`, `retry_requests_omitted`를 `lineage_unresolved`에 더합니다. 행은 `{source_intent_id, check,
  retry_reason, retry_hint, retries_left: {reason, target}}`입니다. 활성 요청만 나열합니다. 출처가 라운드 스냅샷의 보이는 기록이 아니거나(tombstone 또는 비공개 문서) 식별자가 제외되면 행을 생략하고 셉니다. 제외된 점검은 `other`로 보입니다. 행은 두 `retry_of` 게이트가 함께 쓰는 `retry_projection(ledger, round_input)`에서 나옵니다. 감춘 요청이나 라운드가 기록으로 보여 주지 않는 intent를 가리키는 `retry_of`는 `retry_source_unknown`으로 거부됩니다(그 intent가 아무것도 요청하지 않았을 때도). 그래서 admission은 egress가 보여 줄 수 있는 것만 받아들이고 숨은 intent에 대해 아무것도 알려 주지 않습니다. 아무 워커도 요청하지 않은 실행은 이전 네 키를 유지하므로 페이로드 바이트가 같습니다. 레거시 모드에는 투영이 없습니다.
- **힌트가 없는 곳.** 플래너의 원시 `findings`(와 `prior_summaries`의 findings)는 `retry_hint`를 뺍니다. `retry_requested`와 `retry_reason`은 남습니다. 워커 결과 가리기는 알려진 비밀인 힌트 값을 뺍니다(닫힌 문법에는 가려진 값이 들어갈 수 없음). 공개 취약점 내보내기(`report/exporter.py`)는 세 재시도 필드를 모두 뺍니다.
- **`retry_of`와 후속 intent.** `IntentTask.retry_of`(lineage 결정 스키마에만 있음. intent ID는 여전히 새로 만듦)는 조건이 바뀐 상태에서 같은 대상과 점검을 다시 하라는 뜻입니다. `check_retries`는 다음을 모두 만족하지 않으면 거부합니다. 활성 요청을 가리켜야 하고, 상한이 남아야 하고, 대상이 같아야 하고, 사유가 말하는 조건이 바뀌어야 합니다. 조건은 `budget_exhausted`의 경우 `min_intent_*` 하한을 적용한 뒤 비교한 더 큰 `max_tool_calls`나 `max_steps`이면서 요청의 힌트 하한에도 닿아야 합니다(`budget_floor`: 워커가 적은 `retry_hint.min_tool_calls` / `min_steps`는 플래너의 intent별 최대 `LoopLimits`로 제한하므로 항상 닿을 수 있음. intent별 최대를 모르는 호출자는 힌트를 적힌 그대로 적용하고 엔진의 맞춤 후 검사가 실행이 줄 수 있는 것과 비교함). `wrong_profile`의 경우 다른 `profile_id`, `auth_expired`와 `precondition_missing`의 경우 새 `depends_on`, `prior_intent_refs`(출처만 가리키는 참조는 세지 않음), `discovery_ids`, 입력 또는 후보입니다. 출처에 있던 링크를 빼는 것은 변경이 아닙니다. 대상은 정규화해 비교합니다. 먼저 선행 조건을 만들어야 하는 작업은 `depends_on` / `prior_intent_refs`로 연결한 보통 intent입니다. `retry_of`가 없고 재시도를 쓰지 않습니다.
- **누가 집행하는가.** `validate_decision_payload`는 위치와 코드로 거부를 보고합니다(`retry_of rejected for intents[<i>]: <code>. <hint>`). 그래서 플래너 모델이 같은 라운드에서 결정을 고칠 수 있습니다. 엔진은 모든 플래너에 같은 검사를 적용합니다(`engine/runtime.py`의 `without_rejected_retries`).
  - 거부된 재시도는 사유 `input_unavailable`, `incomplete_work.detail = retry_of:<code>`로 건너뜁니다.
  - 두 라운드 연속으로 거부된 재시도만 제안하면 실행은 미완료 플래너 완료로 끝납니다.
  - 거부된 재시도가 권한 요청을 하나 소유했다면 lineage admission의 `current_requests`(각 요청 위치의 원래 인덱스)를 필터의 `kept_requests`로 다시 매핑하고, 거부된 intent를 제거된 것으로 기록합니다. 그래서 승인과 승인 울타리가 원래 인덱스를 유지합니다.
  - `fit_intents_to_budget` 뒤에 엔진은 `unchanged_retries`로 각 재시도를 다시 확인합니다. 예산 맞춤이 출처의 예산이나 힌트 하한 아래로 다시 깎은 재시도는 같은 방식으로 건너뜁니다. 권한 게이트가 그런 재시도에만 준 승인은 모두 승인 울타리로 철회하고(`RoundAdmission.fence_grants_of`; 건너뜀 이벤트에 `permission_fenced`가 실림), 맞춤이 버린 intent는 계속 `budget`으로 건너뜁니다.
  - 같은 라운드 intent가 `depends_on`으로 거부된 intent에 직접 또는 다른 intent를 거쳐 닿으면 절대 시작할 수 없으므로 함께 건너뜁니다. 사유는 `input_unavailable`, `incomplete_work.detail = retry_of:retry_dependency_refused`입니다(`retry_requests.dependents_of`). 게이트 전에는 권한 요청이 거부된 intent의 요청과 함께 제거됩니다. 맞춤 후에는 승인이 같은 방식으로 울타리가 쳐지며, 맞춤 자체가 그 의존 intent를 `budget`으로 버린 경우도 마찬가지입니다.
  - 권한 복구(`_handle_permission_denial`)를 거치는 라운드는 예약하는 모든 웨이브에 같은 맞춤 후 검사를 적용합니다. 그래서 복구가 평소 승인 경로에서 거부할 재시도를 배정하지 못합니다. 그리고 웨이브의 맞춤이 마지막 남은 소유자를 떨어뜨리면 나중 웨이브를 위해 남겨 둔 승인을 철회합니다.
  - 받아들인 재시도는 `intent_scheduled` 이벤트에 `retry_of`를 싣습니다.
- **하지 않은 것.** 게시된 보고서는 아직 출처 intent의 중간 `REVIEW`를 재시도 결과 옆에 나열합니다. 정산은 바뀌지 않았습니다. `retry_hint.recommended_profile`과 `precondition`은 조언입니다. 두 최소값은 `budget_exhausted`에만 집행합니다(위 참고). 문구를 바꾼 반복은 배정 전에 거부되지 않습니다. 한 번 실행하고 나중에 그 발견 항목의 키로 청구됩니다. 승인 철회는 admission이 승인을 추적하는 lineage 모드에서만 일어납니다. 스크립트 모델과 스크립트 워커로만 검증했습니다(`tests/test_retry_requests.py`, 두 검토의 회귀 포함). 실제 제공자 실행은 이 필드를 시험하지 않았습니다.

## Pre-Judge final REVIEW sweep (ENH-02, Iteration 38)

스윕은 ENH-01이 남긴 한 가지 경우를 다룹니다. 워커가 일찍 재시도를 요청했고, 그때 말한 조건이 나중에 충족됐는데(예산 확보, 로그인 실행, seed 생성), 플래너가 돌아가지 않고 실행을 완료로 선언한 경우입니다. 새 큐를 더하지 않습니다. 스윕 재시도는 위 ENH-01 규칙으로 검사하고 청구하는 평소 `retry_of` intent입니다.

- **스윕할 것이 있는지 정하는 주체.** `retry_requests.sweep_candidates(ledger,
  projection, facts)`는 순수 함수입니다. `active`이고 라운드 투영이 공개한(플래너가 이름을 댈 수 있는) `resolvable` 요청을 고릅니다. 종료 `REVIEW`는 원장에 들어오지 않고, 재시도됨·해결됨·상한 소진 요청은 상태로 제외됩니다. `resolvable(entry, facts)`는 엔진이 `build_sweep_facts`로 만드는 `SweepFacts`에서 사유마다 호스트 사실 하나를 확인합니다:

  | `retry_reason` | 해결 가능 조건 |
  | --- | --- |
  | `budget_exhausted` | 실행이 아직 한 intent에 출처가 받은 것보다 엄격히 더 많은 단계나 도구 호출을 줄 수 있고(남은 실행 예산, intent별 최대까지 제한) 힌트 하한 이상일 때 |
  | `wrong_profile` | 실행의 기능 스냅샷에 출처와 다른 프로필이 있을 때 |
  | `auth_expired` | 출처 뒤에 끝난 intent가 성공한 로그인을 기록했고 공유 가능한 기록이어서 재시도가 `prior_intent_refs`에 이름을 댈 수 있을 때 |
  | `precondition_missing` | 요청보다 나중 라운드의 공유 가능한 기록이 있고 출처가 이미 이름을 대지 않았을 때 |

  해결할 수 없는 요청은 워커가 보고한 상태로 남습니다.
- **엔진이 시작하는 때.** `engine/runtime.py`의 `COMPLETE` 분기에서 BOLA/커버리지 재계획 확인 뒤, 실행당 한 번(래치) 시작합니다. 다음을 모두 만족할 때만입니다: `context_mode="intent_lineage"`(레거시 스키마에는 `retry_of`가 없음), `max_final_review_sweep_rounds > 0`, 후보가 하나 이상, 끝낼 여유. 여유 조건은 스윕 라운드와 마무리 `COMPLETE` 라운드가 `max_rounds` 안에 들어야 하고(들어가도록 스윕을 줄임), intent 자리 두 개가 남아야 하고(재시도용과 마무리 라운드를 시작할 하나), 후보 점검이 남은 호출보다 도구 호출을 하나 적게 세고, 단계 예산이 플래너 라운드 두 개와 워커 하나를 덮고, 작업 마감에 시간이 남아야 합니다. 여유가 없으면 `COMPLETE`는 이전처럼 종료입니다. 그래서 완료할 수 있는 실행이 스윕 때문에 한도로 끝나지 않습니다. 후보는 라운드가 발급될 때의 상태만이 아니라 그때 호스트의 제외 상태(`LineageHost.exclusion_state`)로도 다시 확인합니다. 플래너가 결정하는 동안 제외된 출처나 힌트 값은 후보가 아니고, 유효한 상태를 주지 않는 호스트는 스윕을 시작하지 않습니다. 엔진은 촉발한 결정을 `proposed_outcome` 없는 `CONTINUE`로 기록하고 `final_review_sweep_started`를 냅니다(`rounds`, `intent_ids` = 남은 후보의 출처 intent).
- **스윕 라운드란.** 두 가지가 다른 평소 플래너 라운드입니다. 플래너 페이로드는 바뀌지 않은 `retry_requests` 행 옆에 `lineage_unresolved.final_review_sweep = {"active": true, "round": <1-based>,
  "rounds_left": <sweep rounds after this one>}`를 싣습니다(`retry_requests.sweep_marker`가 만들고, 페이로드 빌더는 다른 것을 받지 않음). 그리고 엔진은 `retry_of`가 있는 intent만 받습니다. 다른 intent는 권한 게이트 전에 사유 `input_unavailable`, `incomplete_work.detail = retry_of:retry_sweep_only`로 건너뛰며, 거부된 재시도와 같은 필터를 거칩니다. 그래서 건너뛴 intent만 소유한 권한 요청은 운영자에게 표시되지 않고 lineage admission이 제거를 기록합니다. `depends_on`이 건너뛴 intent에 닿는 재시도도 게이트 전에 `retry_dependency_refused`로 함께 건너뛰므로 승인을 받지 못합니다. 스윕 라운드의 예산 맞춤은 마무리 라운드용으로 intent 하나, 단계 하나, 도구 호출 하나를 남깁니다. 그 예약 옆에 들어맞는 것이 없으면 스윕은 `refused_only`로 끝나고 플래너에 다시 묻습니다. 플래너 자체 결정 검증은 재시도 전용 규칙을 적용하지 않고, 엔진이 모든 플래너에 적용합니다.
- **끝나는 방식.** `final_review_sweep_finished`는 `outcome`과 `rounds_used`를 싣습니다. `rounds_exhausted`(허용된 라운드를 모두 시작함), `planner_completed`(스윕 중 `COMPLETE`, 종료), `refused_only`(스윕 라운드가 호스트가 받아들이는 것을 하나도 제안하지 못함. 남은 스윕 라운드를 버리고 그 라운드는 공유하는 두 번 연속 거부 재시도 중단에 셈), `run_stopped`(한도·취소·오류가 먼저 실행을 끝냄)입니다. `rounds_exhausted`나 `refused_only` 뒤에는 계획이 다시 평소대로 돌아갑니다. 래치는 설정된 채로 남으므로 요청이 열려 있어도 다음 `COMPLETE`는 종료입니다.
- **결과.** 정산에 넘기는 `planner_outcome`은 종료 `COMPLETE`의 `proposed_outcome`이며, 스윕을 시작한 결정의 것이 아닙니다. 정산 자체는 바뀌지 않았습니다.
- **상한과 비용.** 스윕 재시도는 다른 재시도처럼 `max_retries_per_reason` / `max_retries_per_target`을 쓰고, 스윕 라운드는 `max_rounds`와 모든 실행 예산에 듭니다. 그러다 플래너가 다시 완료를 선언하기 전에 실행이 `max_total_intents`, `max_total_steps`, `max_total_tool_calls`, `max_rounds`로 멈추고 스윕 뒤에 평소 라운드가 실행을 이어 가지 않았다면, 스윕을 시작한 `COMPLETE`가 유효합니다. 실행은 그 `proposed_outcome`으로 `planner_completed`로 끝납니다(스윕이 없었다면 거기서 끝났을 것입니다). 권한 복구를 거치는 스윕 라운드는 모든 복구 웨이브에서 같은 예약을 유지합니다. 복구가 실행을 끝내므로, 복구가 완료되거나 거부되거나 작업을 미완료로 남겨도 그 결과로 `planner_completed`로 끝납니다(복구 진단은 실행의 오류 텍스트에 남음). 마감·취소·오류는 여전히 자기 원인으로 실행을 끝냅니다.
- **하지 않은 것.** 워커가 `retry_requested`를 세우지 않은 초기 `REVIEW`는 스윕하지 않습니다. 원장에 없습니다. `resolvable`은 호스트 사실에 대한 필터일 뿐 재시도가 성공한다는 증명이 아닙니다. 특히 `precondition_missing`은 나중의 공유 가능한 intent 아무거나로 충족됩니다. `retry_hint.precondition`은 워커가 고른 라벨이라 호스트가 맞춰 볼 수 없기 때문입니다. `decide`가 `final_review_sweep` 키워드를 받지 않는 플래너도 마커 없이 스윕 라운드와 엔진 규칙을 받습니다. 스크립트 모델과 스크립트 워커로만 검증했습니다(`tests/test_final_review_sweep.py`). 실제 제공자 실행에서 플래너 모델이 마커를 쓰는 것은 보여 주지 못했습니다.

## Backend extensions added after d3ea043 (2026-11-17)

앞의 목표 대 실제 구조도와 지연 구성요소 표는 `d3ea043` 기준선을 설명합니다. 이제 백엔드 통합이 구체 구현을 더했습니다. 최종 인수 상태는 [백엔드 구현 검토](../reviews/backend-implementation-review.md)를 보고, 정확한 지원 동작은 [traffic](../api/traffic.md), [Reporter/재검증](../api/reporter.md), [server/내보내기](../api/server.md), [adapters](adapters.md)를 봅니다.

`Harness(..., use_http_proxy=True)`는 기본 반복 실행 HTTP 도구를 로컬 HTTP 포워드 프록시로 옵트인합니다. 기본 반복 실행은 각각 실행 폴더 아래 `traffic.sqlite3`에 가려진 트래픽을 저장합니다. HTTPS CONNECT 트래픽은 기본 도구가 자동으로 신뢰하는 임시 CA로 검사합니다. 사용자 지정 주입 도구 핸들러는 자체 캡처를 마련해야 합니다. 영속 트래픽은 워커 메모리를 버린 뒤에도 검색할 수 있습니다.

Manager에 다음이 추가됩니다:

- `search_traffic(run_id, **filters)`: 범위가 정해지고 상한이 있는 영속 조회.
- `update_report(run_id, **options)`: 검증한 증거 결속과 영속 보고서 리비전.
- `revalidate_run(run_id, **options)`: 새로 지원하는 안전한 HTTP 점검, 유지한 이력, 원본 증거 옆의 새 불변 스냅샷.

실행 후 변경은 정산을 요구하고, 같은 실행의 내보내기와 직렬화하며, 실행 ID와 원본 스냅샷을 보존하고, `report_updated` / `revalidation_completed` 이벤트를 덧붙입니다. 완료된 엔진 수명주기를 다시 시작하거나 바꾸지 않습니다. 재검증은 의도적으로 제한된 보안 헤더 점검이며 지원하지 않는 점검은 inconclusive입니다. 발견 항목의 원본 스냅샷 참조는 그대로 남습니다. 실행 폴더는 소유 프로세스나 Manager가 하나여야 합니다.

`base_harness.server.LocalRunServer(manager)`는 로컬 HTTP 실행 수명주기·결과·산출물, 트래픽·보고서·재검증 엔드포인트, SSE 커서 스트리밍을 제공합니다. UI나 다중 테넌트 인증은 없습니다. 기본은 루프백 단일 사용자입니다. 서버 취소는 Manager의 협조적 의미를 유지합니다. 호출자가 명시적으로 넘기지 않는 한 Manager 수명주기를 소유합니다.

`DefaultRunExporter`는 JSON과 Markdown뿐 아니라 CSV와 증거 ZIP도 지원합니다. ZIP 증거는 임의의 원시 로그 파일이 아니라 구조화된 불변 스냅샷에서 나옵니다. 하위 프로세스·MCP 어댑터는 컨텍스트 관리자로 자기 자원을 소유합니다. ToolSpec으로 주입한 어댑터의 소유권은 호출자에게 남습니다. 어댑터의 cwd·환경 제한은 운영체제 샌드박스가 아닙니다.

### Planner/worker model split

`HarnessConfig.planner_model`(선택)은 플래너 클라이언트를 설정합니다. `config.model`은 워커 모델이고, 런타임 `WorkerProfile.model`이 그 값을 씁니다. `profiles/workers/*.json`에는 모델 설정이 없습니다(기능 계약). 역할 R마다 `run-plan`은 다음 순서로 provider 파일을 고릅니다: CLI `--R-provider-file` > CLI `--provider-file` > 실험 JSON `R_provider_file` > JSON `provider_file` > 환경 `LLM_R_PROVIDER_FILE` > 환경 `LLM_PROVIDER_FILE`([experiments/README.md](../../experiments/README.md) 참고). API 키는 각 provider JSON의 `api_key_env`에서만 옵니다. 그래서 역할마다 다른 키 환경 변수를 쓸 수 있습니다. `timeouts.request_s`는 두 역할이 공유하는 상한 하나이며, 유효 타임아웃은 `min(provider timeout_s, request_s, remaining deadline)`입니다. 모델 교환 키 가리기는 캡처가 켜져 있을 때만(`HARNESS_CAPTURE_MODEL_EXCHANGES=1`, 기본) 두 역할의 키를 모두 덮습니다. 플래너 엔드포인트가 `https://api.openai.com/v1`이면 플래너 클라이언트가 JSON `response_format` 힌트를 받습니다(플래너 설정에서 평가).

### Per-profile worker model routing

워커는 기능 프로필마다 다른 모델을 쓸 수 있습니다. `HarnessConfig.worker_profile_models`는 `profile_id`를 `ModelConfig`에 대응시킵니다. 각 intent의 워커 모델은 `worker_profile_models.get(Intent.profile_id, default worker model)`입니다(`HarnessConfig.worker_model_for`). 플래너 프롬프트는 프로필별 모델 정보를 전혀 보지 못합니다(`spec.metadata` 없음). 기능 프로필 JSON과 `CapabilitySnapshot.digest`도 바뀌지 않습니다. 모델 교환 키 가리기는 모든 프로필 클라이언트의 키를 덮습니다. 설정(실험 JSON `worker_profile_provider_files`, 우선순위, 개인정보 메모)은 [experiments/README.md](../../experiments/README.md)에 있습니다.

### Live provider compatibility and observed-credential masking

JSON 모드를 지원하는 제공자에서는 별도 플래너 클라이언트를 `create_manager(planner_model=...)`로 `OpenAICompatClient(model_config, response_format={"type": "json_object"})`처럼 주입할 수 있습니다. 이 옵션은 도구 없는 요청에만 보냅니다. 지원하지 않는 제공자는 거부할 수 있습니다. 엄격한 로컬 JSON·스키마 검증은 계속 필수입니다. 실제 백엔드 예제는 이 플래너 전용 모드를 쓰고 예산 종료가 아니라 완료를 검증합니다.

반복 워커는 추가로 관찰한 자격 증명 값(8자 이상)이 나가는 발견 항목, 최종 텍스트, 이벤트에 그대로 나타나면 가립니다. HTTP 자격 증명 헤더 값은 도구 표시에서 가리지만, 원시 메모리 교환은 검증을 위해 그대로 남습니다. 이는 일반 비밀 탐지가 아닙니다. 변형됐거나, 알려지지 않았거나, 짧거나, 본문에만 있는 자유 텍스트 비밀은 남을 수 있습니다. 응답 본문은 모델에 보이며, 단발 `Harness.run`에는 헤더 표시 변경만 있습니다. 날짜가 있는 실제 진단과 오프라인 유출 회귀는 [backend-example.md](../api/backend-example.md)를 봅니다.
