# 범용 워커 프로필

[`WorkerProfile.general()`](../src/base_harness/app.py)은 반복 엔진이 검증한 `IntentTask` 하나를 내장 워커의 실행 설정으로 변환한다. 여기서 ‘범용’은 작업 종류에 관계없이 같은 설정 규칙을 쓴다는 뜻이다. 모든 도구를 기본 제공한다는 뜻은 아니다.

| 설정 | 범용 기본값 |
|---|---|
| 모델 | 하네스가 전달한 워커용 `ModelClient`. 모델 이름이나 제공자를 고정하지 않는다. |
| 도구 | 해당 intent의 `tools`만 사용한다. 빈 목록이면 도구 없이 실행한다. [도구 카탈로그와 실행기](../src/base_harness/planner/restricted.py)가 목록을 집행한다. |
| 예산 | `max_steps`, `max_tool_calls`는 검증된 intent 값, 나머지는 하네스의 `LoopLimits`를 상속한다. 팩토리 자체가 예산 승인이나 검증을 대신하지 않는다. |
| 스킬 | `skill_ids=()`. 기본으로 로드하는 절차가 없고 도구 권한도 추가하지 않는다. |

### 참고한 설계와 적용 범위

참고본 `artex-ko-plus` (`556495c52ce724f02858b02d0efd61af93dcac1b`)의 `web/src/lib/api.ts`에서 확인한 인터페이스 발췌:

```ts
getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
```

여기서 참고한 점은 에이전트에 보이는 자원과 스킬 목록을 구분한다는 것이다. 이 선언은 가시성 API의 근거이며 실행 권한의 집행을 증명하지는 않는다. 우리 구현에서는 기존 `allowed_tool_names`와 `skill_ids`를 구분하고, 도구 집행은 기존 실행기에 맡긴다. 작업별 본문과 지시는 intent에 남는다. 이 프로필은 Claude Code 보고서 CLI를 호출하지 않는다.

기존 실행 계약의 회귀 검증: [반복 엔진 테스트](../tests/test_engine.py).

## JSON 프로필 작성

`profiles/workers/<id>.json` 파일을 만들면 다음 실행부터 선택할 수 있다. Python 등록은 필요 없다. 기본 프로필은 `profiles/workers/general.json`이다. 독립 계획의 task와 반복 계획의 intent에 선택적 `profile_id`를 지정한다. 생략하면 `general`을 쓴다.

```json
{
  "schema_version": 1,
  "id": "headers",
  "allowed_tools": ["http_request"],
  "skill_paths": ["headers/SKILL.md"]
}
```

`allowed_tools`가 `null`이면 계획 작업이 허용한 도구를 그대로 쓴다. 빈 배열이면 도구를 사용하지 않는다. 목록은 작업의 도구 목록과 교집합을 취하므로 프로필이 권한을 늘릴 수 없다. `skill_paths`는 저장소의 명시적 `skills/` 루트에 대한 상대 경로다. 빈 배열이면 추가 지시가 없다. 파일의 지시문은 나열된 순서대로 기존 작업 지시 뒤에 들어간다.

프로필 파일을 추가하거나 삭제한 결과는 다음 실행에 반영된다. 알 수 없는 ID, 중복 ID, 알 수 없는 필드, 잘못된 형식, 누락된 스킬, 중복된 정규화 경로, `skills/` 밖으로 나가는 심볼릭 링크는 오류가 된다. 누락된 스킬 오류에는 프로필 파일과 `skill_paths` 인덱스 및 경로가 포함된다.

## BOLA/IDOR 전용 프로필

`profiles/workers/bola_idor.json`의 `profile_id="bola_idor"`는 객체 수준 인가 점검에 쓰는 프로필이다. 독립 계획과 반복 계획의 스키마에 자동으로 나타나며, 두 플래너의 지시는 BOLA/IDOR intent에 이 ID를 선택하도록 안내한다. `skills/bola_idor/SKILL.md`에는 두 계정의 객체 소유·위임 근거, 연속된 기준·교차 요청, 도구 사용, REVIEW 판정 한계를 포함한 영어 작업 지시가 있다. 결과 보고와 최종 요약은 한국어로 작성하도록 지시한다.

프로필의 `allowed_tools`는 BOLA 점검에 필요한 도구만 허용하지만 계획에 없는 도구는 추가하지 않는다. HTTP 요청 승인, 호스트 범위, 호출 예산과 `report_finding`의 BOLA REVIEW 제한은 기존 실행 정책이 그대로 집행한다. `bola_plan`, `bola_replay_plan`, `bola_register_inventory`, `bola_verify_case` 등은 인증 저장소 구성 여부에 따라 카탈로그에 없을 수 있다. 프로필 지시는 없는 도구나 승인되지 않은 요청을 실행할 권한이 아니다.
