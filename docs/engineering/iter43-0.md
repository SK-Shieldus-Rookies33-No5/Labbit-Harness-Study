# Iter43 단계 0 검증 기록
작성 일시: 2026-12-12 09:52 KST (UTC+09:00)

기준은 Iter44 병합 `5d197f4`를 포함한 `2e33d75`다. [RFC 6판 §9](iter43-rfc.md#9-acceptance-tests)의
0-1부터 0-6까지를 기준으로 실행기, 루프, 비공개 상태, 저장소의 계약을 검증했다.
환경은 Linux x86_64, Python 3.12.14, uv 0.13.14, pytest 9.2.0, Ruff 0.17.5다.

## 실행과 결과

```sh
export UV_OFFLINE=1
uv run --locked pytest -q -o addopts= \
  tests/test_executor_output_bound.py \
  tests/test_executor_output_contracts.py \
  tests/test_run_secret_coverage_rule.py
uv run --locked pytest -q -o addopts= --tb=short \
  tests/test_executor_resolve_arguments.py \
  tests/test_pre_exit_format_gate.py \
  tests/test_loop.py \
  tests/test_discoveries.py \
  tests/test_run_secret_coverage.py \
  tests/test_api_inventory.py \
  tests/test_run_api_inventory.py \
  tests/test_ui_node_trace.py \
  --deselect=tests/test_ui_node_trace.py::test_http_routes_validate_queries_and_owners \
  tests/test_planner_round_session.py \
  tests/test_intent_lineage_integration.py::test_ae1_3_hostile_content_reaches_the_view_only_as_pattern_valid_tokens \
  tests/test_intent_lineage_integration.py::test_ae3_3_planner_called_without_an_input_fails_closed_before_any_model_call \
  tests/test_intent_lineage_integration.py::test_ae3_3_lineage_engine_without_a_host_dispatches_nothing \
  tests/test_sqli_attestation.py::test_l5_truncated_http_results_still_count_as_evidence \
  tests/test_sqli_attestation.py::test_executor_marks_the_dispatched_spec_on_normal_calls \
  tests/test_sqli_attestation.py::test_executor_dispatched_spec_survives_truncation_and_secret_masking \
  tests/test_sqli_attestation.py::test_executor_marks_nothing_when_the_handler_did_not_produce_output \
  tests/test_sqli_attestation.py::test_executor_marks_nothing_when_not_started_for_lack_of_time \
  tests/test_sqli_attestation.py::test_dispatched_spec_is_internal_only
uv run --locked ruff check src/base_harness/{types,loop/agent_loop,tools/{executor,transactions}}.py \
  tests/{test_executor_output_bound,test_executor_output_contracts,test_run_secret_coverage_rule}.py
```

- 신규 사례 37건과 Ruff 검사가 통과했다. 기존 사례는 280건 통과, 1건 실패, 1건 선택 제외다.
  변경 전후 실패 집합은 동일했다. 두 번 모두 `tests/test_loop.py:589`의
  `test_budget_warnings_channel_four_request_only_and_not_saved`에서 첫 세 요청 중 하나에
  예산 경고가 있었다. 경고 생성 로직과 그 테스트는 수정하지 않았다.
- 기준 코드의 스키마 오류는 두 도구 모두 입력 표식 `PRIVATE`를 인용했다.
  변경 후에는 `value: maxLength`만 사유로 표시하고 일반 도구의 오류는 그대로 유지했다.
  513자 응답을 512자로 자른 호출에서만 루프가 `tool_output_cut`을 한 번 남겼다.
  기준 코드에서는 같은 이벤트가 없었다.
- 루프는 성공한 `record_discovery`의 확인 응답에 기존 `synthetic` 표시를 적용한다.
  워커 요약은 이벤트에서 증거 목록을 다시 만들기 때문에 이 표시가 로그에도 남는다.
  다음 핸들러와 요약 모두 기록 호출을 제외하고 잘린 관찰의 호출 ID는 유지했다.
- 실행기는 마스킹한 전체 사본을 보관한 뒤 공개 텍스트만 검증한다. 임시 소스 사본에서
  `_normalise`의 두 분기가 `output.public_bound` 대신 `None`을 반환하도록 바꾸자
  상태 및 승인 경로 4건과 구조 검사 1건이 실패했다. 실제 구현에서는 모두 통과했다.
- SQLite에 저장된 비참조 캡처가 하나 더 있으면 색인 자체가 완전해도 검증을 거부했다.
  같은 입력에서 그 행이 참조이면 검증했다. 별도 비교에서는 `git archive 2e33d75 src/base_harness`로
  분리한 기준 소스와 수정 소스에 같은 임시 SQLite 입력을 주었다. 정상, 미색인 캡처,
  색인 누락, 건수 조회 예외, 빈 실행 각각에 대해 두 목록 도구가 반환한 `content`를
  UTF-8로 저장하고 `diff -qr`로 대조했다. 10개 파일 총 10,926바이트가 일치했다.

## 검증 범위

실서버와 모델 제공자, HTTP 서버를 시작하는 테스트, 전체 테스트 모음은 실행하지 않았다.
플래너 세션은 이 트리의 `test_planner_round_session.py`로, 계보와 증명은 위의 오프라인 사례로 확인했다.
A-8은 실행기가 마스킹 후 키·숫자 손상을 검사기에 넘기는 경계만 확인했다.
실제 버전 2 목록 문서와 페이지 검사는 A 단계, H1–H7과 규칙 D, 공개 상태 및 추적 화면은 C 단계 소유다.
설계 승인과 별도로 구현의 독립 검토는 아직 이루어지지 않았다.
