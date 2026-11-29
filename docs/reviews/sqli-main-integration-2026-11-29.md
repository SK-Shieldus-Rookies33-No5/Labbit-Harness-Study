# SQLi 변경의 main 통합 검토
작성 일시: 2026-11-29 21:12 KST (UTC+09:00)
수정 일시: 2026-11-29 21:13 KST (UTC+09:00)

## 기준과 인수 기준

- 통합 전 기준: `60054a5` (`origin/main`). 최초 통합 스냅샷: `35bc396`.
- 판정 변경은 일반 HTTP 오류나 입력 반영만으로 DBMS 또는 SQLi를 확정하지 않아야 한다.
- 실험에 적힌 요청 경로와 인증 정보의 사용 범위는 실행 계층에서 확인할 수 있어야 한다.
- 기존 공개 판정 문자열과 SQLi 검증기 계약을 지키고, 관련 테스트와 린트를 통과해야 한다.

## 독립 검토와 반영

- Claude 검토 작업 `ctx_1d526e42d7dc`는 결과를 제출하지 않고 종료했다. 설계 또는 구현 승인을 받은 것으로 기록하지 않는다.
- 사용자 요청에 따라 GPT-6.2 Astra가 `35bc396`을 읽기 전용으로 검토했다. **설계 승인 보류:** EQST 실험의 로그인 경로 제한은 목표 문구에 있지만 `target` 설정은 호스트만 허용한다. 실행 계층의 경로 차단 근거가 없다. **구현 승인 보류:** 경로 밖 요청과 쿠키 전달 차단을 검증하지 않았다. 자동 SQLi 판정 로직은 평가하지 않았다. 실제 제공자와 외부 대상 검증도 하지 않았다.
- 사용자 확인: SQLi 판정 변경은 이전 검토에서 통과했다. 이 작업에서는 그 검토의 기록 ID나 기준 스냅샷을 찾지 못했으므로, 이번 Astra 검토가 판정 코드를 승인한 것으로 표시하지 않는다. 이 확인에 따라 DBMS 오류 지문 판정, 관련 프롬프트와 테스트를 `main`에 다시 적용했다.
- EQST 실험은 경로 강제 근거가 없어 계속 제외한다. sqlmap 변경은 보고서 또는 콘솔의 DBMS 값을 Finding의 범위 문구에 기록하며 판정 결과 자체를 바꾸지 않는다.

## 검증과 한계

- `uv run --locked pytest -q tests/test_sqli.py tests/test_sqli_dbms.py tests/test_sqlmap_tool.py tests/test_prompts.py`: 통과.
- `uv run --locked ruff check src/base_harness/tools/builtin/sqli tests/test_sqli.py tests/test_sqli_dbms.py tests/test_sqlmap_tool.py tests/test_prompts.py`: 통과.
- `git diff --check origin/main...HEAD`: 통과.
- 로컬 스크립트 테스트의 통과는 실제 sqlmap 실행 또는 제공자 검증을 뜻하지 않는다. EQST 실험의 설계·구현 승인은 보류 상태다.
