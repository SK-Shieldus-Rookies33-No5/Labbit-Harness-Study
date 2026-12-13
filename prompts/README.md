# prompts/

모델에 전달되는 **정적 지시문의 유일한 원본**이다. 코드는 `base_harness.prompts.load_prompt`로 읽는다.
동적 값(스키마 JSON, 도구 목록, 사용자 목표·제약)은 파일에 넣지 않고 코드가 치환한다.

## 폴더 규칙

- 공통/역할 프롬프트: `prompts/<역할>/` (`worker/`, `planner/`, 필요 시 `common/`).
- 도구 전용: `prompts/tools/<tool-name>/...` — 도구 파일을 루트에 평평하게 두지 않는다.
- 프로필 전용: `prompts/profiles/<profile-name>/...` — 실제로 쓰일 때만 만든다.
- 파일은 UTF-8, 끝의 개행 하나는 로드할 때 제거된다. 빈 파일은 오류다.

## 파일 → 사용처 → 자리표시자

| 파일 | 사용 코드 | 자리표시자 |
|---|---|---|
| `worker/system.md` | `base_harness.prompts.compose_worker_layers` 합성 템플릿 (legacy_full = `DEFAULT_SYSTEM_PROMPT`, 389a2ff 원문과 바이트 동일) | `role` + `worker/layers/` 조각 이름 (순서·단락 경계의 원천) |
| `worker/layers/*.md` | 프로필 `prompt_layers` 레이어 조각 (`base`·`web_common`·`xss`·`file_download`·`sqli_core`·`sqli_source_review`·`sqli_live`; `role_web`=legacy 역할, `role_scoped`=레이어 조립 역할). `sqli_proof`는 블랙박스 우선이라 `base`·`web_common`·`sqli_live`만 쓴다. `sqli_core`는 `sqli_exposure`와 legacy_full에, `sqli_source_review`는 legacy_full에만 남는다 | SQLi 조각만 `sqli_workflow`, `sqli_evidence`, `sqli_verdict`, `blind_sqli_verdict` |
| `tools/sqli/workflow.md` | 위 `sqli_workflow` 값 (소스가 범위에 제공된 경우의 6단계 SQLi 소스 점검 순서. `sqli_proof` 기본 조립에는 들어가지 않는다) | 없음 |
| `tools/sqli/evidence.md` | 위 `sqli_evidence` 값 (허용된 테이블 개수·최소 샘플의 맥락 증거 수집) | 없음 |
| `tools/sqli/verdict.md` | 위 `sqli_verdict` 값 (`sqli_plan` → 계획된 9회 요청 → `sqli_verify` 실행 순서와 판정 해석) | 없음 |
| `tools/sqli/blind_verdict.md` | 위 `blind_sqli_verdict` 값 (`blind_sqli_plan` → 계획된 12회 요청 → `blind_sqli_verify` 실행 순서와 판정 해석) | 없음 |
| `tools/xss_reflection_context/verdict.md` | xss_reflection_context 도구 설명 (저장된 HTML 반사 관찰 해석) | 없음 |
| `tools/xss_discover_inputs/description.md` | xss_discover_inputs 도구 설명 | 없음 |
| `tools/xss_js_discover_inputs/description.md` | xss_js_discover_inputs 도구 설명 | 없음 |
| `tools/file_download_find_candidates/description.md` | 저장된 HTTP 기록에서 다운로드 후보를 찾는 도구 설명 | 없음 |
| `tools/file_download_discover_urls/description.md` | 관찰한 HTML·JSON에서 완전한 다운로드 URL 후보를 추출하는 도구 설명 | 없음 |
| `tools/file_download_plan/description.md` | 기본 등록하는 파일 다운로드 계획 도구 설명 | 없음 |
| `tools/file_download_verify/description.md` | 기본 등록하는 파일 다운로드 판정 도구 설명 | 없음 |
| `tools/file_download_verify_flow/description.md` | 호스트 GET 바인딩이 있고 운영자 제어 파일 사례가 없는 실행에만 등록하는 파일 다운로드 한 번 호출 검증 도구(계획·계획된 GET 전송·판정) 설명. 설정된 대상이 있으면 코드가 요청 수 문장을 덧붙인다 | 없음 |
| `tools/discover_endpoints/description.md` | discover_endpoints 도구 설명 | 없음 |
| `tools/api_inventory/description.md` | 같은 실행의 수집 트래픽을 자동 집계하는 API 인벤토리 도구 설명 | 없음 |
| `tools/api_verify_public_access/description.md` | 무인증 접근 정책 비교 도구 설명 | 없음 |
| `tools/api_verify_field_rule/description.md` | 요청 필드 변조·업무 규칙 검증 도구 설명 | 없음 |
| `tools/api_verify_rate_limit/description.md` | 속도 제한·대량 조회 증거 검증 도구 설명 | 없음 |
| `tools/api_verify_response_fields/description.md` | 응답 필드 허용목록 검증 도구 설명 | 없음 |
| `tools/api_verify_lifecycle/description.md` | 명세·배포·관리·사용 기록 비교 도구 설명 | 없음 |
| `tools/bola_find_candidates/description.md` | bola_find_candidates 도구 설명 | 없음 |
| `tools/bola_scan_plan/description.md` | bola_scan_plan 도구 설명 | 없음 |
| `tools/bola_plan/description.md` | 두 인증 주체의 BOLA 실행 순서 계획 도구 설명 | 없음 |
| `tools/bola_replay_plan/description.md` | 인증 저장소를 구성했을 때 등록하는 BOLA 단일 식별자 재요청 계획 도구 설명 | 없음 |
| `tools/bola_register_inventory/description.md` | 선택 등록하는 BOLA 소유 객체 목록 도구 설명 | 없음 |
| `tools/bola_verify_case/description.md` | 선택 등록하는 BOLA 사례 판정 도구 설명 | 없음 |
| `tools/xss_browser_fixture/description.md` | 명시 등록하는 오프라인 합성 관찰 조회 도구 `xss_browser_fixture`의 설명 | 없음 |
| `tools/xss_browser_observe/description.md` | 명시 등록하는 실제 저장형 XSS 브라우저 관찰 도구 설명 | 없음 |
| `tools/xss_browser_probe/description.md` | 명시 등록하는 반사형·DOM XSS 기준/프로브 브라우저 관찰 도구 설명 | 없음 |
| `tools/xss_verify_reflected/description.md` | 반사형 XSS HTTP·브라우저 증거 판정 도구 설명 | 없음 |
| `tools/xss_verify_dom/description.md` | DOM XSS fragment·브라우저 증거 판정 도구 설명 | 없음 |
| `tools/xss_verify_stored/description.md` | 저장형 XSS HTTP·브라우저 증거 판정 도구 설명 | 없음 |
| `worker/intent_header.md` | `app.py` `_LoopIntentWorker.execute_intent` | `intent_id`, `intent` |
| `worker/intent_target.md` | 위와 동일 (target이 있을 때) | `target` |
| `worker/specialist_task.md` | `app.py` `Harness.run_planned` | `task_id`, `instructions` |
| `worker/run_notes.md` | `run_notes.py` `render_worker_notes_block` (`run_notes: true` 실행에서 비공개가 아닌 워커의 첫 user 메시지 끝, `## Shared Run Notes …` 제목 아래 공유 메모 앞에 넣는 권고 전용 안내. system 프롬프트에는 넣지 않는다) | 없음 |
| `tools/record_run_note/description.md` | `run_notes.py` `record_run_note_spec` (`run_notes: true` 실행에서 도구 호출 예산이 있는 비공개가 아닌 워커에게만 카탈로그 끝에 추가) | 없음 |
| `planner/iterative_system.md` | `planner/iterative.py` `build_decision_messages` | `required_work_terminal`, `required_work_decision`, `domain_procedures`, `permission_tools`, `planner_instruction`, `schema` |
| `planner/required_work_terminal.md` / `required_work_decision.md` | 위 (`spec.required_work` 가 있는 실행에만 `## Terminal reporting`·`## Decision format` 자리에 정적으로 넣음) | 없음 |
| `planner/domain_bola.md` / `domain_file_download.md` / `domain_xss.md` / `domain_sqli.md` | 위 (실행 스냅숏이 그 도메인의 전문 프로필을 배정할 수 있고, `spec`의 `planner_guidance`·`scan_profiles`·구조 설정(커버리지 규칙, 검증 기준, `goal_kind`·`xss_browser`·`file_download` 표지)이 요청한 도메인만 `## Domain procedures` 자리에 실행 고정으로 넣음. 목표 문구는 읽지 않는다. 선언 없는 실행에서는 생략되고 해당 도메인 후보·작업 발생 후 `*_guidance`로 전달) | 없음 |
| `planner/bola_guidance.md` | `planner/iterative.py` `build_decision_messages` (`bola_idor`를 배정할 수 있는 실행에서 `metadata.planner_guidance`에 `bola` 선언·`scan_profiles`·BOLA 커버리지 선언 또는 이전 BOLA 작업·후보·인벤토리 신호 시 `bola_guidance` 키로 전달) | 없음 |
| `planner/xss_guidance.md` | 위 (`xss_proof`를 배정할 수 있는 실행에서 `metadata.planner_guidance`에 `xss` 선언·구조 설정 또는 XSS 입력 후보·평가·이전 XSS 작업 신호 시 `xss_guidance` 키로 전달) | 없음 |
| `planner/file_download_guidance.md` | 위 (`file_download_proof`를 배정할 수 있는 실행에서 `metadata.planner_guidance`에 `file_download` 선언, `metadata.file_download=configured`, 파일 다운로드 검증 기준·작업 신호 시 `file_download_guidance` 키로 전달) | 없음 |
| `planner/login_guidance.md` | `planner/iterative.py` `build_decision_messages` (로그인·E2E 도구 호출/관찰 신호 시 `login_guidance` 키로 전달, `credential_id` 사용 지침 포함) | 없음 |
| `planner/e2e_guidance.md` | `planner/iterative.py` `build_decision_messages` (`transformed` E2E 관찰 시 `e2e_guidance` 키로 전달) | 없음 |
| `planner/sqli_guidance.md` | 반복 플래너: `sqli_proof`를 배정할 수 있는 실행에서 `metadata.planner_guidance`에 `sqli` 선언 또는 이전 SQLi 프로필·도구 작업 시 `sqli_guidance` 키로 전달. 단일 계획 `Planner.plan`: 시스템 프롬프트에 전문 | 없음 |
| `planner/sqli_guidance_lineage.md` | 위 `sqli_guidance` 키의 intent-lineage 모드 변형(`planner/lineage_payload.py` `lineage_prompt_names`). 같은 조건에서 선언된 SQLi 커버리지가 없으면 `sqli_input_queue` 키(`planner/input_queue.py`)와 함께 전달 | 없음 |
| `planner/iterative_instruction_with_tools.md` / `_no_tools.md` | 위 `planner_instruction` 값 | 없음 |
| `planner/iterative_planner_tools.md` | 위 (planner_tools 지정 시 덧붙임) | `planner_tool_schemas` |
| `planner/capture_graph.md` | `planner/iterative.py` `build_decision_messages` (`planner_tool_names`에 `capture_graph`가 있을 때만 덧붙임) | 없음 |
| `planner/finalize_system.md` | `build_finalize_messages` | 없음 |
| `planner/plan_system.md` | `planner/planning.py` `Planner.plan` | `sqli_guidance`, `schema`, `limits`, `tool_schemas` |

코드에 남긴 것: 반복 호출 경고(`loop/agent_loop.py`), 도구 출력 경계/경고 줄, user 메시지의 JSON payload —
런타임 값으로 조립되는 하네스 출력이다.

## 사용법

```python
from base_harness.prompts import load_prompt

text = load_prompt("planner/plan_system.md", schema=..., limits=..., tool_schemas=...)
```

- 자리표시자는 `{{name}}`. 단일 패스 치환이라 JSON 중괄호와 값 속의 `{{...}}`는 그대로 둔다.
- 값 누락·미사용, 파일 없음/비어 있음, 경로 탈출(`..`, 절대 경로, 심볼릭 링크)은 `PromptError`
  (파일명과 자리표시자를 포함). 내장 사본으로의 조용한 대체는 없다.
- 이름은 `prompts/` 기준 `/` 구분 상대 경로이고 하위 폴더를 허용한다.

## 디렉터리 해석과 재정의

1. `load_prompt(..., prompts_dir=Path)` 인자(명시한 경우만, 환경 변수는 쓰지 않는다)
2. 설치된 패키지의 `base_harness/_prompt_files` (wheel 빌드가 루트 `prompts/`를 복사)
3. 소스 체크아웃의 루트 `prompts/` (editable 설치)

작업 디렉터리와 무관하다.

## 패키징

빌드 백엔드는 hatchling이다 (`uv_build`는 module-root 밖 디렉터리를 wheel에 넣을 수 없다).
`pyproject.toml`의 `force-include`가 `prompts` → `base_harness/_prompt_files`로 매핑하므로
복사본을 손으로 관리하지 않는다. sdist에도 `prompts/`가 포함된다.
