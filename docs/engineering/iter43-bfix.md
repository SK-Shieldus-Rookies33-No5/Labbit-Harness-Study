# Iter43 B-fix 검증 기록
작성 일시: 2026-12-12 10:14 KST (UTC+09:00)

기준은 `main` `738e023`(Iter43 단계 0 병합 포함)이고 브랜치는 `ctype-lab/iter43-bfix-http-extract`다.
[RFC 6판 §5](iter43-rfc.md#5-bounds)의 `http_extract` 항목과 [§9](iter43-rfc.md#9-acceptance-tests)의
B-1부터 B-5까지를 기준으로 구현하고 검증했다. 환경은 Linux x86_64, Python 3.12.14, uv 0.13.14,
pytest 9.2.0, Ruff 0.17.5다. 실서버, 모델 제공자, 외부 대상에는 접속하지 않았다.

## 변경한 동작

수정한 소스는 `src/base_harness/tools/builtin/common/http.py` 하나다. 소유 범위는 RFC §8.2의 B-fix 행이다.

- **`part=json` 성공.** 핸들러는 값을 자르지 않고 직렬화한다. 레코드의 표시용 비밀값으로 마스킹한 뒤
  `label + value`를 반환하고, 결과 자체의 한도 `PublicBound(16_000, JSON_OVERFLOW, fit_json_part(shape))`를 붙인다.
  `shape`는 파싱한 값으로 호스트가 만든 한 줄이며 JSON 형식과, 객체·배열이면 멤버 수를 담는다.
  자르기는 실행기 규칙 2.1의 투영 단계에서만 일어난다. 이 단계는 실행기의 마스킹 뒤에 실행된다.
  값이 8,000자 이하이고 전체가 16,000바이트 이하이면 그대로 둔다. 아니면 두 조건을 만족하는 가장 긴 접두부를
  문자 경계에서 남기고 `[json value cut: K of N chars shown; use a deeper pointer]` 줄과 shape 줄을 붙인다.
  800자를 넘는 참조 머리말은 식별자 없는 고정 첫 절로 바꾼다.
- **추출 오류.** `label + "extract failed: " + message`에 4,800바이트 한도를 붙인다.
  투영은 메시지를 300자로 줄이고 잘렸으면 `…`로 끝낸다. 고정 접두어가 마스킹으로 바뀌었으면 고정 문구를 낸다.
- **조회 실패.** `_stored_record`는 가장 최근에 저장된 로컬 ID 20개를 저장 순서대로 나열한다.
  더 있으면 `; N more not listed`를 붙이고, 해석기 사유는 300자로 줄인다. `http_compare`의 두 호출자도
  같은 메시지를 받는다. `http_extract`는 여기에 투영 없는 4,800바이트 한도를 더해 실행기 마스킹 뒤에 다시 검사한다.
- **고정 문구.** `[json value could not be shown within the output bound; use a deeper pointer]`,
  `[extract failed; the error text could not be shown within the output bound]`. 둘 다 512바이트 미만이다.
  README의 계약 항목(단계 0이 예약)과 같은 문구다.
- 다른 `part`의 성공 결과에는 한도를 붙이지 않는다. 도구 설명과 스키마도 바꾸지 않았다.

## 실행과 결과

```sh
export UV_OFFLINE=1
uv run --locked pytest -q -o addopts= tests/test_http_tools.py -k bfix
uv run --locked pytest -q -o addopts= -p no:cacheprovider <아래 17개 파일을 파일별로>
uv run --locked ruff check src/base_harness/tools/builtin/common/http.py tests/test_http_tools.py
```

- 신규 사례 18건(`tests/test_http_tools.py`의 `test_bfix*`)이 통과했고 Ruff 검사도 통과했다.
  모든 한도 단언은 `DefaultToolExecutor.execute`의 결과를 읽는다.
- **수정 전 실패.** 같은 테스트 파일에 기준 `http.py`를 넣어 실행했다. 상수만 덧붙여 속성 오류를 피한 경우에도
  16건이 실질적인 이유로 실패했다. 마커가 없었고, 1자 비밀값 2,000개를 마스킹한 결과가 16,134바이트,
  4바이트 문자 결과가 24,134바이트였다. 8,000자 경계에 걸친 실행기 전용 비밀값은 앞부분 `ZXC…`가 남았고,
  ID 500개가 모두 나열됐고, 해석기 사유는 1,088자였다. 대조 사례 2건(B-4 마스킹 짝, ID 3개 조회 실패)은 기준에서도 통과했다.
- **회귀.** 파일별로 실행하고 기준 소스(`http.py`와 `tests/test_http_tools.py`를 `738e023`으로 되돌린 트리)의
  실패 집합과 비교했다. 대상은 `test_http_tools`, `test_executor_output_bound`, `test_executor_output_contracts`,
  `test_cross_worker_traffic`, `test_builtin_tools`, `test_report_finding_ergonomics`, `test_context_compaction`,
  `test_planner_worker_tool_catalog`, `test_worker_profiles`, `test_oracle_adapter`, `test_verdict_tiers`,
  `test_auth_context_handoff`, `test_proxy_secret_inventory`, `test_contracts`, `test_executor_resolve_arguments`,
  `test_planner_context_compaction`, `test_cookie_host_scope`다. 실패 집합은 양쪽에서 같았다.
  `test_builtin_tools.py::test_default_tools_register`,
  `test_planner_worker_tool_catalog.py::test_wide_registry_system_prompt_size_and_content_ceiling`,
  `test_planner_context_compaction.py`의 `test_decide_proactive_projection_keeps_required_state_and_denial`과
  `test_decide_with_every_domain_guidance_fits_round_budget`이 기준에서도 실패한다.

## 검증 범위와 남은 위험

- 전체 테스트 모음, HTTP 서버를 띄우는 E2E, 실제 제공자와 워커 루프를 거친 실행은 하지 않았다.
  참조 레코드는 실제 `resolve_reference` 대신 저장된 캡처에 `REFERENCE_KEY`를 붙여 만들었다.
  머리말 생성은 실제 `_reference_label`을 쓴다.
- 잘린 값이 `[masked]` 토큰 중간에서 끝날 수 있다(예: `[mas`). 비밀값 조각은 남지 않지만 표시는 어색하다.
- JSON 값에 짝 없는 서로게이트가 있으면 UTF-8로 인코딩되지 않아 항상 고정 문구가 나온다. 더 깊은 포인터로도 피할 수 없을 수 있다.
- `_stored_record`의 "has no response" 분기의 실행 오류 문구는 자르지 않았다. RFC가 조회 실패 행에서
  해석기 사유만 300자로 정했기 때문이다. `http_extract`에서는 4,800바이트 한도가 막지만 `http_compare`에는 한도가 없다.
- 설계 승인과 별도로 이 구현의 독립 검토는 아직 이루어지지 않았다.
