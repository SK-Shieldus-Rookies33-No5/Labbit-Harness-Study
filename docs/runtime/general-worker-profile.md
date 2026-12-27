# 범용 워커 프로필
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 워커 프로필 JSON을 쓰거나 도구 권한을 검토하는 운영자와 기여자를 위한 안내입니다. 프로필이 정하는 것과 정하지 않는 것, 플래너가 프로필을 고르는 방식, 특수 프로필의 권한 경계를 설명합니다. 핵심은 프로필이 실행 설정일 뿐 도구 승인 권한 자체가 아니라는 점입니다.

> **먼저 알아 두세요:** 워커 프로필은 쓸 도구와 스킬, 일부 기본 한도를 고르는 실행 설정입니다. 프로필이 허용 목록에 도구를 적어도 승인 권한이 생기지는 않습니다. 그리고 프로필은 모델 이름이나 제공자를 고정하지 않습니다.

## 이 문서에서 쓰는 말

- **워커 프로필**: `profile_id`로 고르는 JSON 실행 설정입니다. 쓸 도구, 스킬, 기본 한도를 정합니다.
- **공용 도구와 전용 텍스트 도구**: 공용 도구는 하네스 레지스트리에 있는 보통 도구이고, 계획 작업의 허용 목록과 교집합을 취해 씁니다. 전용 텍스트 도구는 `text_tools/` 매니페스트에 정의된 순수 함수형 도구로, `eligible_profiles`와 프로필의 `private_tools`가 모두 허용해야 붙습니다.
- **선택 카드(`selection`)**: 플래너가 프로필을 고를 때 보는 설명입니다. 목적, 산출물, 필요한 입력, 부적합한 용도를 담습니다.
- **호스트 검증기**: 모델이 아니라 호스트 코드가 증명을 확인해 판정을 붙이는 도구입니다. `general`의 한 번 호출 검증기와 `pentest_oracle` 호스트 오라클이 여기에 속합니다.
- **인텐트 계보(intent lineage)**: 이전 intent의 결과를 구조화된 기록으로 플래너 입력에 싣는 `context_mode="intent_lineage"` 실행 방식입니다.

[`WorkerProfile.general()`](../../src/base_harness/app.py)은 반복 엔진이 검증한 `IntentTask` 하나를 내장 워커의 실행 설정으로 바꿉니다. 여기서 ‘범용’은 작업 종류에 관계없이 같은 설정 규칙을 쓴다는 뜻입니다. 모든 도구를 기본 제공한다는 뜻은 아닙니다.

| 설정 | 범용 기본값 |
|---|---|
| 모델 | 하네스가 전달한 워커용 `ModelClient`. 모델 이름이나 제공자를 고정하지 않는다. |
| 도구 | 해당 intent의 `tools`만 사용한다. 빈 목록이면 도구 없이 실행한다. [도구 카탈로그와 실행기](../../src/base_harness/planner/restricted.py)가 목록을 집행한다. |
| 예산 | `max_steps`, `max_tool_calls`는 검증된 intent 값, 나머지는 하네스의 `LoopLimits`를 상속한다. 팩토리 자체가 예산 승인이나 검증을 대신하지 않는다. |
| 스킬 | `skill_ids=()`. 기본으로 로드하는 절차가 없고 도구 권한도 추가하지 않는다. |

### 참고한 설계와 적용 범위

참고본 `artex-ko-plus`(`556495c52ce724f02858b02d0efd61af93dcac1b`)의 `web/src/lib/api.ts`에서 확인한 인터페이스 발췌입니다:

```ts
getAgentVisibility: (key: string) => get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
```

여기서 참고한 점은 에이전트에 보이는 자원과 스킬 목록을 구분한다는 것입니다. 이 선언은 가시성 API의 근거이며 실행 권한의 집행을 증명하지는 않습니다. 우리 구현에서는 기존 `allowed_tool_names`와 `skill_ids`를 구분하고, 도구 집행은 기존 실행기에 맡깁니다. 작업별 본문과 지시는 intent에 남습니다. 이 프로필은 Claude Code 보고서 CLI를 호출하지 않습니다.

기존 실행 계약의 회귀 검증: [반복 엔진 테스트](../../tests/test_engine.py).

## JSON 프로필 작성

`profiles/workers/<id>.json` 파일을 만들면 다음 실행부터 선택할 수 있습니다. Python 등록은 필요 없습니다. 기본 프로필은 `profiles/workers/general.json`입니다. 독립 계획의 task와 반복 계획의 intent에 선택적 `profile_id`를 지정합니다. 생략하면 `general`을 씁니다.

```json
{
  "schema_version": 1,
  "id": "headers",
  "allowed_tools": ["http_request"],
  "skill_paths": ["headers/SKILL.md"]
}
```

`allowed_tools`가 `null`이면 계획 작업이 허용한 공용 도구를 그대로 씁니다. 빈 배열이면 공용 도구를 사용하지 않습니다. 목록은 작업의 공용 도구 목록과 교집합을 취합니다. `skill_paths`는 저장소의 명시적 `skills/` 루트에 대한 상대 경로입니다. 빈 배열이면 추가 지시가 없습니다. 파일의 지시문은 나열한 순서대로 기존 작업 지시 뒤에 들어갑니다.

## 플래너의 선택과 워커의 실행 권한

단발 플래너와 반복 플래너는 같은 프로필 목록을 받습니다. `selection` 카드가 있는 프로필은 목적(`purpose`), 산출물(`deliverable`), 필요한 입력(`prerequisites`), 부적합한 용도(`not_for`)도 함께 제공합니다. 프로필 ID 선택은 필수가 아니며, 생략하면 `general`입니다. 카드가 보인다는 것은 선택할 수 있다는 뜻이지, 모델이 항상 알맞게 고른다는 보장은 아닙니다.

| 작업 | 플래너가 워커에게 넘길 입력 | 워커가 사용할 수 있는 것 |
|---|---|---|
| `document_summary` | 요약할 문서 본문 | 제공된 텍스트와 요약 스킬. 공용·전용 도구 없음 |
| `document_comparison` | 이전·이후 본문과 구분 표시 | 공용 도구는 없음. 호출 예산이 양수이면 이 워커만 `text_compare_documents` 사용 가능 |

예를 들어 두 릴리스 노트의 변경표가 필요하면 플래너는 `profile_id: "document_comparison"`, `tools: []`로 위임합니다. 여기서 `[]`는 **공용 도구를 요청하지 않는다**는 뜻입니다. 비교 도구를 쓰려면 `max_tool_calls`를 1 이상 배정합니다. 0이면 워커는 본문만으로 비교합니다. 이전 문서가 없다면 도구가 파일을 찾는 것이 아니라 워커가 입력 부족을 보고합니다.

하네스는 실행 시작 시 프로필과 도구 정의 JSON을 함께 읽어 스냅샷을 고정합니다. 플래너는 카드로 역할을 고르고, 하네스는 선택한 작업에만 전용 호출 스키마를 연결합니다. 플래너나 일반 워커가 `text_` 이름을 공용 도구로 요청할 수는 없습니다. 운영자는 실행 시작 이벤트의 해시로 어떤 설정을 사용했는지 대조할 수 있습니다. 설정이 달라진 뒤에는 이전 해시가 붙은 계획을 다시 생성합니다.

### lineage 실행의 브라우저 E2E 세션 도구

intent-lineage 실행에서만 하네스가 `browser_e2e_session_discover`와 `browser_e2e_session_probe`를 등록하고, `browser_e2e_flow`에 `auth_context_id` 인자를 더합니다. 프로필 JSON은 고치지 않습니다.

하네스는 실행 시작 시 고정한 스냅샷에 오버레이를 덧붙입니다. 그래서 `browser_e2e_discover`와 `browser_e2e_probe`를 이미 허용한 **`bola_idor`·`general`에만** 형제 도구를 줍니다(`lineage_capabilities.SESSION_ELIGIBLE_PROFILES`). 오버레이가 붙으면 스냅샷 다이제스트가 바뀝니다. 다음 경우 기능 전체가 꺼집니다. 무제한(`allowed_tools` 없음) 프로필이 있거나, 프록시·사용자 도구·스캔 선택·플래너 도구가 있으면 꺼집니다.

워커 실행마다 호스트가 `worker_run_id → profile_id`를 묶습니다. 세션 모드 호출은 이 바인딩이 적격 프로필일 때만 진행합니다. 다른 프로필이 같은 스키마를 흉내 내도 "Session reuse is not available to this worker profile"을 받습니다.

## 전용 텍스트 도구 추가와 출력 한도

1. **새 이름 또는 설정**: `text_tools/`에 manifest JSON을 추가하고 `eligible_profiles`와 문서 프로필의 `private_tools`를 모두 지정합니다. `allowed_tools: []`와 선택 카드가 필요합니다. [JSON 예시와 실행별 스냅샷 규칙](../../README.md#private-supplied-text-tools)을 참고합니다.
2. **새 알고리즘**: `base_harness/text_tools.py`에 순수 함수를 추가하고 코드 검토와 옵션·입출력 한도 테스트를 거칩니다. JSON에서 코드를 실행할 수 없습니다.

프로필 파일을 추가하거나 삭제한 결과는 다음 실행에 반영됩니다. 다음은 모두 오류가 됩니다. 알 수 없는 ID, 중복 ID, 알 수 없는 필드, 잘못된 형식, 누락된 스킬, 중복된 정규화 경로, `skills/` 밖으로 나가는 심볼릭 링크입니다. 누락된 스킬 오류에는 프로필 파일과 `skill_paths` 인덱스, 경로가 포함됩니다.

실제 예시는 [도구 정의](../../text_tools/compare_documents.json)와 [워커 프로필](../../profiles/workers/document_comparison.json)을 함께 봅니다. 기본 `line_diff`는 두 입력을 각각 최대 8,192자까지 받습니다. 출력 상한을 따로 지정하지 않으면 전체 diff를 다음 모델 호출의 **입력**으로 보냅니다. 컨텍스트가 부족하면 제공자의 오류를 반환하며 자동으로 축약하지 않습니다. 공용 도구의 기본 상한과 명시적 출력 제한은 [실행 한도](execution-limits.md)를 따릅니다.

## `general`의 한 번 호출 호스트 검증기 (Iter52 Track B)

`profiles/workers/general.json`의 `allowed_tools`에는 판정을 호스트가 내리는 한 번 호출 검증기 세 개가 있습니다. 이 도구들은 실행 레지스트리에 등록된 경우에만 워커에게 보입니다(`effective_tools`가 레지스트리와 교집합을 취함). 등록되지 않은 실행에서는 스키마도 전달하지 않습니다.

| 도구 | 등록 조건 | `general` 서빙 근거 | 판정 증명 |
|---|---|---|---|
| `passive_http_verify` | 실험 `passive_http_verify` + 호스트 GET 바인딩 | `HOST_VERIFIER_TOOLS` 결속 프로필이 `general` | 루프의 `HostVerifierAttestation` |
| `file_download_verify_flow` | 호스트 GET 바인딩이 있고 운영자 다운로드 사례가 없을 때 | 공용 레지스트리 도구. `general`과 `file_download_proof`가 목록에 둔다. 증명 조건(같은 워커의 후보 탐색 실행) 때문에 `file_download_find_candidates`도 함께 둔다 | 루프의 `VerifiedFileDownloadExecution`과 정산의 사슬 재검사 |
| `auth_token_tamper_verify` | 실험 `private_tools.auth_token_tamper_verify` | 결속 프로필은 `auth_tamper`, `HostVerifierBinding.shared_profiles`에 `general` | 루프의 `HostVerifierAttestation` |

`HostVerifierBinding.serves(profile_id)`가 `Coverage Unlock` 검증기를 받을 프로필을 정합니다(`app_worker._task_tooling`). 프로필 목록과 결속이 양쪽 모두 허용해야 워커가 도구를 받습니다. 다른 프로필이 목록에 이 이름을 적어도 받지 못합니다. 판정 등급(`specialist_verifier`)은 프로필이 아니라 검증기 호출의 증명으로 정해지므로 `general`이 부른 결과도 같은 검사를 거칩니다. 이 도구들은 공용 레지스트리 도구라 `text_tools/` 매니페스트의 `eligible_profiles`나 프로필의 `private_tools`(전용 텍스트 도구)와는 관계가 없습니다.

`general`이 `file_download_verify_flow`를 목록에 두더라도 `file_download` 계열의 검증기 요구는 실행이 그 도구를 실제로 등록했을 때만 켜집니다(`verifier_requirements(profiles, registered)`). 반복 엔진의 레지스트리는 호스트 GET 바인딩을 항상 연결하므로 이 도구를 등록합니다. 그래서 `general`이 포함된 프로필 선택 실행에서 `report_finding`은 파일 다운로드 `PASS`/`FAIL`을 받지 않고 `REVIEW`만 받습니다. 고정되는 `assurance_policy.reserved_families`에도 `file_download`가 들어갑니다. 호스트 GET 바인딩이 없는 직접·프록시 실행과 단발 계획은 이 도구를 등록하지 않으므로 이 목록만으로는 요구가 켜지지 않습니다.

여러 단계의 증명 사슬은 전문 프로필에 남습니다: `sqlmap_sqli_scan`·`blind_sqli_verify`(`sqli_proof`), `bola_verify_case`(`bola_idor`), `xss_verify_*`(`xss_proof`), `pentest_oracle`(`pentest_oracle`). 검증은 [`tests/test_general_profile_verifiers.py`](../../tests/test_general_profile_verifiers.py)의 스크립트 시험만 했습니다. 실제 제공자 플래너가 새 카드로 이 작업을 `general`에 배정하는지는 확인하지 않았습니다.

## 숨은 파라미터 탐색 도구 `param_discover` / `param_discover_post`

`general` 프로필의 `allowed_tools`에 두 도구가 있습니다. 하네스(`Harness`의 실행 레지스트리)가 `default_tools(param_discover_authorize_for=...)`로 인가 훅을 넘긴 레지스트리에서만 등록됩니다. 다른 레지스트리와 다른 프로필(`pentest_oracle`, `bola_idor`, `xss_proof` 등)에는 나타나지 않습니다. 플래너 지시문은 바꾸지 않았습니다. 사용 안내는 각 도구 설명(`prompts/tools/param_discover*/description.md`)에만 있습니다.

| 누가 | 무엇을 하는가 |
|---|---|
| 워커 | 기록된 기준 요청의 호출 ID(`baseline_transaction_id`)만 넘긴다. 다른 워커의 기록이면 `source_worker_run_id`, 인증 맥락으로 보낸 기록이면 같은 `auth_context_id`를 함께 준다. URL·헤더·값은 넘기지 않는다 |
| 도구(호스트) | 기준 요청을 다시 보내 스스로 변하는 부분을 학습하고, 무작위 이름 대조 요청을 보낸 뒤 후보 이름을 묶음으로 보내 이분 탐색으로 반응한 이름을 분리한다. 후보는 호출자 이름, 기준 응답 JSON 키에서 유도한 이름, 고정된 공개 범용 단어 목록(`param_wordlist.json`, 출처와 SHA-256 기록) 순서다 |
| Policy Guard | 요청 한 건마다 레지스트리의 실제 `http_request`(GET) 또는 `http_send`(POST) 사양으로 검사·소비한다. 따라서 `max_calls`는 실제로 나간 요청 수와 같고, 새 승인 도구 이름이나 권한 게이트 변경은 없다 |
| 트랜잭션 저장소 | 모든 요청은 `send_recorded`로 이 워커의 기록에 남는다(`producer_call_id`는 탐색 호출 ID). 확인된 이름마다 그 이름 하나만 더한 요청이 `clean_transaction_id`로 남는다. 질의 파라미터와 본문 필드의 기록은 `sqlmap_sqli_scan`·`pentest_oracle`의 기준 요청으로 쓸 수 있고(다른 워커는 출력의 `worker_run_id`를 `source_worker_run_id`로 넘긴다), 헤더 결과(`usable_as_oracle_baseline: false`)는 오라클 기준 요청이 아니다 |
| 검토자 | 도구 출력은 관찰이며 판정이 아니다. 반응한 파라미터는 취약점이 아니고 `report_finding` 근거로 단독 사용하지 않는다 |

승인을 소비하지 않은 요청은 보내지 않습니다. 요청 단위 승인이 없는 실행에서는 아무것도 보내지 않고 `PARAM_DISCOVER_GRANT_REQUIRED`를 반환합니다. 범위 검사와 승인 검사는 HTTP 클라이언트가 실제로 보내는 정규화된 URL(점 세그먼트 해석 후)을 기준으로 합니다. 경로를 바꾸는 라우팅 헤더(`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host` 등)는 기본으로 보내지 않습니다. 반응한 이름을 확정하기 전에 도구는 기준 요청을 다시 보냅니다. 엄격 모드에서는 무작위 이름 하나를 붙인 대조 요청을 함께 보냅니다. 엔드포인트 자체가 바뀌었으면(요청 제한, 세션 만료, 내용 변경) `BASELINE_BLOCKED` 또는 `BASELINE_DRIFT`로 멈추고 그 뒤로는 아무것도 확정하지 않습니다.

`param_discover_post`는 요청마다 기준 POST를 되풀이하므로, 반복해도 안전하다고 판단한 기준 요청에만 씁니다. 호출에 `repeat_safe: true`가 있어야 하고 기록된 기준 응답이 400 미만이어야 합니다. 결과를 모르는 POST(시간 초과, 응답 없음)가 나오면 즉시 멈추고 다시 보내지 않습니다. 권한 관련 키(`role`, `admin`, `permissions` 등)는 `include_privilege_keys: true`일 때만 보내며, 반응해도 `privilege_field`·`REVIEW`로만 표시합니다. 실제 제공자 모델과 실제 대상에서의 동작, 플래너가 안내 없이 이 도구를 고르는지는 검증하지 않았습니다.

## BOLA/IDOR 전용 프로필

`profiles/workers/bola_idor.json`의 `profile_id="bola_idor"`는 객체 수준 인가 점검에 쓰는 프로필입니다. 독립 계획과 반복 계획의 스키마에 자동으로 나타나며, 두 플래너의 지시는 BOLA/IDOR intent에 이 ID를 선택하도록 안내합니다. `skills/bola_idor/SKILL.md`에는 두 계정의 객체 소유·위임 근거, 연속된 기준·교차 요청, 도구 사용, REVIEW 판정 한계를 포함한 영어 작업 지시가 있습니다. 결과 보고와 최종 요약은 한국어로 작성하도록 지시합니다.

프로필의 `allowed_tools`는 BOLA 점검에 필요한 도구만 허용하지만, 계획에 없는 도구는 추가하지 않습니다. HTTP 요청 승인, 호스트 범위, 호출 예산과 `report_finding`의 BOLA REVIEW 제한은 기존 실행 정책이 그대로 집행합니다. `bola_plan`, `bola_replay_plan`, `bola_register_inventory`, `bola_verify_case` 등은 인증 저장소 구성 여부에 따라 카탈로그에 없을 수 있습니다. `bola_observed_post_case`는 운영자가 별도 코드 경로에서 정확한 원본 POST, 신뢰할 계정·권한 근거, 복구 요청, 일회용 정확 호출 허가를 등록한 실행에서만 카탈로그에 나타납니다.

원본을 수집한 HTTP 도구는 비공개 바이트와 인증 스냅샷을 보관합니다. 전송기와 프록시는 각각 준비 요청과 수신 요청의 해시 영수증을 만듭니다. 비공개 검증기는 두 영수증과 소유자의 전체 상태를 대조하고, 게시·정산 계층은 같은 리비전의 공개 증거 참조를 사용합니다. 프로필 지시는 없는 도구나 승인되지 않은 요청을 실행할 권한이 아닙니다.

## 호스트 오라클 프로필 `pentest_oracle`

[`profiles/workers/pentest_oracle.json`](../../profiles/workers/pentest_oracle.json)은 이미 관찰한 요청의 파라미터 하나를 호스트 오라클로 확인하는 워커입니다. 설계는 [상세 설계 7장](../engineering/pentest-ai-detailed-design.md#7-프로필과-기능-번들)에 있습니다.

| 누가 | 무엇을 하는가 |
|---|---|
| 운영자 | 실험 JSON에 `private_tools.pentest_oracle`과 `llm_admission`을 적고 실행 시작 때 승인한다. `worker_profiles`를 적는다면 `pentest_oracle`을 포함해야 한다 |
| 플래너 | 선택 카드를 보고 `profile_id: "pentest_oracle"`, `tools: []`로 위임한다. 선언한 실행에서는 라운드 페이로드의 `oracle_guidance`가 켠 종류 이름과 후보 전달 형식(기준 호출 ID, 파라미터, 종류)을 알려 준다. 번들이나 도구를 고르지 않는다 |
| 하네스 | 프로필이 `pentest_oracle`이고 `max_tool_calls`가 1 이상인 워커에만 `pentest_oracle` 도구를 등록한다(`HOST_VERIFIER_TOOLS`의 결속). 다른 프로필의 워커와 플래너는 이 도구의 스키마를 보지 않는다 |
| 워커 | 공개 도구는 `http_request` 하나다. 기준 요청을 직접 찍고, 그 호출 ID와 파라미터 이름·위치·종류를 오라클 도구에 넘긴다. URL, 헤더, 페이로드를 쓰지 않고 `report_finding`이 없어 판정 문장도 쓰지 않는다 |
| 검토자 | 보고서의 발견 항목에서 판정, 사유 코드, 인용된 기준 재전송과 오라클 요청 기록을 본다 |

프롬프트 계층 `oracle_live`는 `prompts/worker/system.md` 템플릿 밖에 있고, 이 계층을 고른 프로필의 조립문 끝에만 붙습니다. 그래서 기본 프롬프트와 다른 프로필의 조립문은 바이트가 그대로입니다. 프로필 JSON의 `private_tools` 키(전용 텍스트 도구)는 쓰지 않습니다. 실험 JSON의 `private_tools`와 이름만 같습니다.

프로필 카드, 계층, 스킬, 플래너 지침은 스크립트 모델 테스트(`tests/test_oracle_profile.py`)로 조립과 크기만 확인했습니다. 실제 모델이 이 카드로 프로필을 알맞게 고르는지는 확인하지 않았습니다.
