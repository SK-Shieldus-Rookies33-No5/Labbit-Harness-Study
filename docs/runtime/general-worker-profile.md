# 범용 워커 프로필
수정 일시: 2026-12-05 20:12 KST (UTC+09:00)

[`WorkerProfile.general()`](../../src/base_harness/app.py)은 반복 엔진이 검증한 `IntentTask` 하나를 내장 워커의 실행 설정으로 변환한다. 여기서 ‘범용’은 작업 종류에 관계없이 같은 설정 규칙을 쓴다는 뜻이다. 모든 도구를 기본 제공한다는 뜻은 아니다.

| 설정 | 범용 기본값 |
|---|---|
| 모델 | 하네스가 전달한 워커용 `ModelClient`. 모델 이름이나 제공자를 고정하지 않는다. |
| 도구 | 해당 intent의 `tools`만 사용한다. 빈 목록이면 도구 없이 실행한다. [도구 카탈로그와 실행기](../../src/base_harness/planner/restricted.py)가 목록을 집행한다. |
| 예산 | `max_steps`, `max_tool_calls`는 검증된 intent 값, 나머지는 하네스의 `LoopLimits`를 상속한다. 팩토리 자체가 예산 승인이나 검증을 대신하지 않는다. |
| 스킬 | `skill_ids=()`. 기본으로 로드하는 절차가 없고 도구 권한도 추가하지 않는다. |

### 참고한 설계와 적용 범위

참고본 `artex-ko-plus` (`556495c52ce724f02858b02d0efd61af93dcac1b`)의 `web/src/lib/api.ts`에서 확인한 인터페이스 발췌:

```ts
getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
```

여기서 참고한 점은 에이전트에 보이는 자원과 스킬 목록을 구분한다는 것이다. 이 선언은 가시성 API의 근거이며 실행 권한의 집행을 증명하지는 않는다. 우리 구현에서는 기존 `allowed_tool_names`와 `skill_ids`를 구분하고, 도구 집행은 기존 실행기에 맡긴다. 작업별 본문과 지시는 intent에 남는다. 이 프로필은 Claude Code 보고서 CLI를 호출하지 않는다.

기존 실행 계약의 회귀 검증: [반복 엔진 테스트](../../tests/test_engine.py).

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

`allowed_tools`가 `null`이면 계획 작업이 허용한 공용 도구를 그대로 쓴다. 빈 배열이면 공용 도구를 사용하지 않는다. 목록은 작업의 공용 도구 목록과 교집합을 취한다. `skill_paths`는 저장소의 명시적 `skills/` 루트에 대한 상대 경로다. 빈 배열이면 추가 지시가 없다. 파일의 지시문은 나열된 순서대로 기존 작업 지시 뒤에 들어간다.

## 플래너의 선택과 워커의 실행 권한

단발·반복 플래너는 같은 프로필 목록을 받는다. `selection` 카드가 있는 프로필은 목적(`purpose`), 산출물(`deliverable`), 필요한 입력(`prerequisites`), 부적합한 용도(`not_for`)도 함께 제공한다. 프로필 ID 선택은 필수가 아니며, 생략하면 `general`이다. 카드가 보인다는 것은 선택할 수 있다는 뜻이지 모델이 항상 알맞게 고른다는 보장은 아니다.

| 작업 | 플래너가 워커에게 넘길 입력 | 워커가 사용할 수 있는 것 |
|---|---|---|
| `document_summary` | 요약할 문서 본문 | 제공된 텍스트와 요약 스킬. 공용·전용 도구 없음 |
| `document_comparison` | 이전·이후 본문과 구분 표시 | 공용 도구는 없음. 호출 예산이 양수이면 이 워커만 `text_compare_documents` 사용 가능 |

예를 들어 두 릴리스 노트의 변경표가 필요하면 플래너는 `profile_id: "document_comparison"`, `tools: []`로 위임한다. 여기서 `[]`는 **공용 도구를 요청하지 않는다**는 뜻이다. 비교 도구를 쓰려면 `max_tool_calls`를 1 이상 배정한다. 0이면 워커는 본문만으로 비교한다. 이전 문서가 없다면 도구가 파일을 찾는 것이 아니라 워커가 입력 부족을 보고한다.

하네스는 실행 시작 시 프로필과 도구 정의 JSON을 함께 읽어 스냅샷을 고정한다. 플래너는 카드로 역할을 고르고, 하네스는 선택된 작업에만 전용 호출 스키마를 연결한다. 플래너나 일반 워커가 `text_` 이름을 공용 도구로 요청할 수는 없다. 운영자는 실행 시작 이벤트의 해시로 어떤 설정을 사용했는지 대조할 수 있다. 설정이 달라진 뒤에는 이전 해시가 붙은 계획을 다시 생성한다.

## 전용 텍스트 도구 추가와 출력 한도

1. **새 이름 또는 설정**: `text_tools/`에 manifest JSON을 추가하고 `eligible_profiles`와 문서 프로필의 `private_tools`를 모두 지정한다. `allowed_tools: []`와 선택 카드가 필요하다. [JSON 예시와 실행별 스냅샷 규칙](../../README.md#private-supplied-text-tools)을 참고한다.
2. **새 알고리즘**: `base_harness/text_tools.py`에 순수 함수를 추가하고 코드 검토와 옵션·입출력 한도 테스트를 거친다. JSON에서 코드를 실행할 수 없다.

프로필 파일을 추가하거나 삭제한 결과는 다음 실행에 반영된다. 알 수 없는 ID, 중복 ID, 알 수 없는 필드, 잘못된 형식, 누락된 스킬, 중복된 정규화 경로, `skills/` 밖으로 나가는 심볼릭 링크는 오류가 된다. 누락된 스킬 오류에는 프로필 파일과 `skill_paths` 인덱스 및 경로가 포함된다.

실제 예시는 [도구 정의](../../text_tools/compare_documents.json)와 [워커 프로필](../../profiles/workers/document_comparison.json)을 함께 본다. 기본 `line_diff`는 두 입력을 각각 최대 8,192자까지 받으며, 출력 상한을 따로 지정하지 않으면 전체 diff를 다음 모델 호출의 **입력**으로 보낸다. 컨텍스트가 부족하면 제공자의 오류를 반환하며 자동으로 축약하지 않는다. 공용 도구의 기본 상한과 명시적 출력 제한은 [실행 한도](execution-limits.md)를 따른다.

## BOLA/IDOR 전용 프로필

`profiles/workers/bola_idor.json`의 `profile_id="bola_idor"`는 객체 수준 인가 점검에 쓰는 프로필이다. 독립 계획과 반복 계획의 스키마에 자동으로 나타나며, 두 플래너의 지시는 BOLA/IDOR intent에 이 ID를 선택하도록 안내한다. `skills/bola_idor/SKILL.md`에는 두 계정의 객체 소유·위임 근거, 연속된 기준·교차 요청, 도구 사용, REVIEW 판정 한계를 포함한 영어 작업 지시가 있다. 결과 보고와 최종 요약은 한국어로 작성하도록 지시한다.

프로필의 `allowed_tools`는 BOLA 점검에 필요한 도구만 허용하지만 계획에 없는 도구는 추가하지 않는다. HTTP 요청 승인, 호스트 범위, 호출 예산과 `report_finding`의 BOLA REVIEW 제한은 기존 실행 정책이 그대로 집행한다. `bola_plan`, `bola_replay_plan`, `bola_register_inventory`, `bola_verify_case` 등은 인증 저장소 구성 여부에 따라 카탈로그에 없을 수 있다. `bola_observed_post_case`는 운영자가 별도 코드 경로에서 정확한 원본 POST, 신뢰할 계정·권한 근거, 복구 요청, 일회용 정확 호출 허가를 등록한 실행에서만 카탈로그에 나타난다. 원본을 수집한 HTTP 도구가 비공개 바이트와 인증 snapshot을 보관하고, 전송기와 프록시가 각각 준비 요청·수신 요청 해시 영수증을 만든다. 비공개 검증기는 두 영수증과 소유자 전체 상태를 대조하며, 게시·정산 계층은 같은 리비전의 공개 증거 참조를 사용한다. 프로필 지시는 없는 도구나 승인되지 않은 요청을 실행할 권한이 아니다.

## 호스트 오라클 프로필 `pentest_oracle`

[`profiles/workers/pentest_oracle.json`](../../profiles/workers/pentest_oracle.json)은 이미 관찰한 요청의 파라미터 하나를 호스트 오라클로 확인하는 워커다. 설계는 [상세 설계 7장](../engineering/pentest-ai-detailed-design.md#7-프로필과-기능-번들)에 있다.

| 누가 | 무엇을 하는가 |
|---|---|
| 운영자 | 실험 JSON에 `private_tools.pentest_oracle`과 `llm_admission`을 적고 실행 시작 때 승인한다. `worker_profiles`를 적는다면 `pentest_oracle`을 포함해야 한다 |
| 플래너 | 선택 카드를 보고 `profile_id: "pentest_oracle"`, `tools: []`로 위임한다. 선언한 실행에서는 라운드 페이로드의 `oracle_guidance`가 켠 종류 이름과 후보 전달 형식(기준 호출 ID, 파라미터, 종류)을 알려 준다. 번들이나 도구를 고르지 않는다 |
| 하네스 | 프로필이 `pentest_oracle`이고 `max_tool_calls`가 1 이상인 워커에만 `pentest_oracle` 도구를 등록한다(`HOST_VERIFIER_TOOLS`의 결속). 다른 프로필의 워커와 플래너는 이 도구의 스키마를 보지 않는다 |
| 워커 | 공개 도구는 `http_request` 하나다. 기준 요청을 직접 찍고, 그 호출 ID와 파라미터 이름·위치·종류를 오라클 도구에 넘긴다. URL, 헤더, 페이로드를 쓰지 않고 `report_finding`이 없어 판정 문장도 쓰지 않는다 |
| 검토자 | 보고서의 발견 항목에서 판정, 사유 코드, 인용된 기준 재전송과 오라클 요청 기록을 본다 |

프롬프트 계층 `oracle_live`는 `prompts/worker/system.md` 템플릿 밖에 있고 이 계층을 고른 프로필의 조립문 끝에만 붙는다. 그래서 기본 프롬프트와 다른 프로필의 조립문은 바이트가 그대로다. 프로필 JSON의 `private_tools` 키(전용 텍스트 도구)는 쓰지 않는다. 실험 JSON의 `private_tools`와 이름만 같다.

프로필 카드, 계층, 스킬, 플래너 지침은 스크립트 모델 테스트(`tests/test_oracle_profile.py`)로 조립과 크기만 확인했다. 실제 모델이 이 카드로 프로필을 알맞게 고르는지는 확인하지 않았다.
