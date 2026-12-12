# Iter43 단계 A 검증 기록
작성 일시: 2026-12-12 10:23 KST (UTC+09:00)

기준은 `main`의 `738e023`(단계 0 병합 `e84ea5a` 포함)이고 브랜치는 `ctype-lab/iter43-slice-a`, 구현 커밋은 `cc700af`다.
[RFC 6판](iter43-rfc.md)의 §2.2, §2.3, §5, §8.2와 §9의 A-1부터 A-10까지를 기준으로 구현했다.
환경은 Linux x86_64, Python 3.12.14, uv 0.13.14, pytest 9.2.0, Ruff 0.17.5다.
실서버, 모델 제공자, 대상 서버에는 접속하지 않았다.

## 무엇이 바뀌었나

| 구성요소 | 생성·기록 | 조회·검증 |
|---|---|---|
| `run_api_inventory` 핸들러 | 스냅샷(세대) 하나를 만들어 도구 인스턴스의 LRU 캐시에 보관하고, 압축 JSON 버전 2 페이지를 16,000바이트에 맞춰 반환한다 | 실행기가 마스킹 후 `is_inventory_page_v2`로 형식·닫힌 키를, 규칙 2.1로 재마스킹 안정성과 바이트 수를 확인한다 |
| `api_inventory` 핸들러 | 기존 문서를 그대로 만든다. 실행기가 이를 `internal_content`로 복사한다 | 워커 집계(`capture_tool_result`)는 내부 사본을, 모델과 감사 로그는 `project_api_inventory`가 만든 공개 버전 2를 읽는다 |
| `secret_coverage_unverified` | 두 도구가 같은 함수로 `TransactionStore.run_secret_coverage`와 워커별 조건을 판정한다 | 기존 시험(`test_run_api_inventory.py`, `test_proxy_secret_inventory.py`, `test_api_inventory.py`)이 동작 유지를 보인다 |

커서 `page.next`는 `g`+스냅샷 캐시 키의 SHA-256 앞 12자리와 `:`순번이다. 순번은 마지막으로 보인 행의
다음 행이다(필터가 페이지마다 바뀌어도 건너뛰는 행이 없게). 만료 문서는 알 수 없거나 밀려난 세대, 다른 실행,
다른 워커의 로컬 수집 세대, 세대 끝을 넘는 순번에 대해 같은 바이트다.

## 실행과 결과

```sh
export UV_OFFLINE=1
uv run --locked pytest -q -o addopts= \
  tests/test_run_api_inventory_pages.py tests/test_api_inventory_public.py \
  tests/test_run_api_inventory.py tests/test_executor_output_bound.py \
  tests/test_executor_output_contracts.py
uv run --locked pytest -q -o addopts= \
  tests/test_api_inventory.py tests/test_proxy_secret_inventory.py \
  tests/test_run_secret_coverage_rule.py tests/test_run_secret_coverage.py \
  tests/test_sqlmap_gateway_attestation.py tests/test_prompts.py \
  tests/test_planner_worker_tool_catalog.py tests/test_worker_profiles.py \
  tests/test_builtin_tools.py tests/test_context_compaction.py
uv run --locked ruff check \
  src/base_harness/tools/builtin/common/{run_api_inventory,api_inventory}.py \
  tests/{test_run_api_inventory_pages,test_api_inventory_public,test_api_inventory}.py
```

- 첫 묶음 87건 통과(신규 42건: `test_run_api_inventory_pages.py` 27건, `test_api_inventory_public.py` 15건).
  두 번째 묶음은 434건 통과, 2건 실패다. 실패한 `test_builtin_tools.py::test_default_tools_register`와
  `test_planner_worker_tool_catalog.py::test_wide_registry_system_prompt_size_and_content_ceiling`은
  `738e023`의 분리 워크트리에서도 같은 내용으로 실패한다. 후자는 기준과 수정본 모두 플래너 시스템 문장이
  25,790자로 같아 이 변경이 플래너 요청 크기를 바꾸지 않음을 보인다. Ruff는 통과했다.
- 전체 회귀는 `tests/test_*.py` 파일별 프로세스(8병렬)로 수정본과 `git archive 738e023` 사본을 각각 돌려
  FAILED 집합을 비교했다. 기준 81건, 수정본 79건이다. 수정본에만 있는 3건
  (`test_browser_e2e_session.py::test_l1_e2_l3_flag_off_specs_error_bytes_and_catalog_bytes_equal_the_parent`,
  `test_intent_lineage_integration.py`의 `test_i1_legacy_execution_is_byte_equal_to_the_baseline_tree`와
  `test_not_modified_paths_equal_298520b_in_the_working_tree`)은 git 이력이 필요한 시험이라 사본에서 건너뛰었을
  뿐이고, `git worktree add --detach`로 만든 `738e023` 워크트리에서 세 건 모두 실패했다. 마지막 시험이
  보고한 경로 목록도 기준과 같았다. 기준에만 있는 5건은 git 없는 사본에서 생긴 차이다.
- 기존 시험 한 건을 고쳤다. `tests/test_api_inventory.py::test_large_inventory_reaches_candidates_before_public_truncation`은
  공개 결과가 잘린다(`truncated=True`)는 것을 고정하고 있었다. RFC 2.3에 따라 공개 결과는 버전 2이고 잘리지 않으므로
  `truncated=False`, 16,000바이트 이하, `endpoints_omitted`가 정확함을 확인하도록 바꿨다. 내부 집계 단정은 그대로다.

### 수정 전 실패, 수정 후 통과

같은 입력(A-2, A-7, A-8 (c)의 고정 입력)을 실제 `DefaultToolExecutor`에 넣어 기준 워크트리와 수정본을 비교했다.

| 사례 | `738e023` | 수정본 |
|---|---|---|
| A-2 `run_api_inventory` 첫 호출(엔드포인트 212개, 427,510바이트 번들) | `truncated=True`, 20,033자, JSON 아님 | `truncated=False`, 15,980자, 유효한 버전 2 |
| A-7 `api_inventory` 엔드포인트 500개 | `truncated=True`, 20,033자, JSON 아님 | `truncated=False`, 15,981자, 유효한 버전 2 |
| A-8 (c) 알려진 비밀 `endpoints` | 키가 `[masked]`로 바뀐 행 없는 문서를 그대로 내보냄 | 196바이트 한도 초과 문서 |

### 변이 검사

수정본을 임시 사본에 복사해 한 곳씩 바꾸고 `tests/test_run_api_inventory_pages.py`의 해당 사례를 돌렸다.

- 형식 검사를 끔(`validate=None`): A-8 사례 7건 실패.
- 다른 워커의 로컬 세대 거부 조건 제거: A-5 사례 1건 실패.
- 커서가 받은 순번을 그대로 돌려줌: A-1·A-6 사례 2건 실패.
- 변경하지 않은 사본: 27건 통과.

## RFC와 다르게 하거나 RFC가 정하지 않은 것

- **A-1의 3,000바이트 경로.** 경로는 행이 되기 전에 512자 비밀 색인 조회(`candidate_contains_run_secret`)에서
  공개 불가로 걸러진다. 그래서 크기 초과 행은 4바이트 문자 500개 경로(2,005바이트)와 매개변수 20개로 만들어
  `oversize_rows_omitted`로 세는 것을 확인하고, 3,000바이트 경로는 어느 페이지에도 나오지 않는 것만 확인했다.
  역슬래시가 든 경로와 매개변수 이름은 URL 해석 단계에서 버려져 행에 이르지 못한다.
- **`api_inventory` 범례.** RFC 2.3은 여섯 문장을 설명 문서로 옮기라 하지만, 그대로 옮기면 K2(A-9)의
  400자 상한을 넘는다. 설명 끝에 생략 수의 뜻과 `limitation_codes`가 위 설명의 제한을 가리킨다는 한 문장만
  더했다. 두 도구 스키마 증가는 377자(`run_api_inventory` 146, `api_inventory` 231)다. 여섯 문장의 원문은
  `LIMITATION_CODES`의 키로 코드 옆에 남아 있다. 조정자 판단이 필요하다.
- **스크립트 배열이 없는 페이지의 `scripts_omitted`.** 첫 페이지에서만 의미가 있도록 이후 페이지는 0으로 두었다.
- **스냅샷 전체 크기.** 스크립트 목록을 먼저 계산하고 남은 예산에 행을 넣는다. 덜어 낸 행·스크립트·JS 후보는
  고정 문장 하나와 `analysis_status: partial`로 알린다. 크기 초과 행(2,400바이트)은 별도 수로 세며 `partial`로 만들지 않는다.
- **`api_inventory` 형식 검사.** RFC 2.3이 요구한 최소 조건보다 강하게 키 집합과 순서를 닫았다.
  투영기가 이미 핸들러 키를 이름으로 읽으므로 동작은 같고, 투영 뒤 재마스킹이 키를 바꾸는 경우까지 막는다.

## 검증 범위

- 시험은 모두 스크립트 입력이다. 실제 제공자 모델이 `after`로 다음 페이지를 읽는지, 새 설명 문장을 이해하는지는
  검증하지 않았다. 실제 실행 기록 `27b5430f`는 열지 않았고 A-2 입력은 RFC §1.1의 수치로 만든 합성 입력이다.
- 동시성: 캐시는 잠금 하나로 보호하지만 두 워커가 같은 스냅샷을 동시에 빌드하는 경우의 중복 작업은 막지 않는다.
  병렬 호출 시험은 없다.
- `HARNESS_MAX_TOOL_OUTPUT_CHARS`가 16,000보다 작으면 핸들러는 여전히 16,000바이트에 맞추므로 결과가 항상
  한도 초과 문서가 된다(규칙 2.1). 이 경우는 시험하지 않았다. 아래 S-A3 참조.
- 단계 B-fix(`http_extract`)와 단계 C, `engine/manager.py`, `run_db.py`, `tests/test_run_secret_coverage.py`는
  건드리지 않았다. `docs/reviews/defect-register.md`는 RFC 8.2에 따라 수정하지 않았다.
- 설계 승인과 별도로 이 구현의 독립 검토는 아직 이루어지지 않았다.

## 후속 개선 제안

- **S-A1 선언 하나에서 문서와 검사기 만들기**(RFC S-25의 구체화). 닫힌 키 목록이 `run_api_inventory.py` 상단에
  상수로 있고 A-8 (e)가 핸들러 출력과 맞는지 지킨다. 형식별 `TypedDict`나 JSON Schema 하나에서 직렬화 순서와
  검사기를 함께 만들면 목록이 어긋날 수 없다.
- **S-A2 `run_api_inventory` 설명을 `prompts/`로**(RFC S-17). 이번에 인자 설명을 코드에 더했다. 설명 파일로
  옮기면 변경 기록 규칙 아래에 놓인다.
- **S-A3 핸들러가 실효 한도를 알기.** `run_api_inventory_tool(store)`는 `ToolLimits`를 받지 않아 설정 한도가
  16,000보다 작으면 항상 한도 초과 문서가 된다. 팩토리가 `min(16_000, public_output_chars)`를 받아 맞추면
  작은 한도에서도 페이지를 낼 수 있다(`tools/builtin/__init__.py` 한 줄).
- **S-A4 행 단위 비밀 검사 비용.** 페이지마다 세대 전체 행(최대 5,000)의 경로와 메서드를 색인에 다시 묻는다.
  색인 지문 수(`run_secret_epoch`)가 그대로면 이전 판정을 재사용하는 캐시를 두면 비용이 크게 준다.
- **S-A5 `api_inventory` 공개 문서의 `truncated`.** 핸들러 값을 그대로 옮겨 공개 결과에서 행이 생략돼도
  `false`일 수 있다. 의미는 `endpoints_omitted`가 전하지만, 한 필드로 합치는 것을 다음 출력 버전에서 검토할 만하다.
- **S-A6 스냅샷 빌드 함수 분리.** 빌드 코드가 여전히 도구 팩토리 안의 큰 중첩 함수다. 레코드→행 집계를
  모듈 수준 순수 함수로 빼면 `api_inventory`와 공유하는 후보 추출 규칙을 한곳에서 시험할 수 있다.
