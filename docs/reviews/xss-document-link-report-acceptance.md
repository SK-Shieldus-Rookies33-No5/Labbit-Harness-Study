# XSS 문서 링크 입력 후보의 공개 보고서 보존 인수 기준

작성 일시: 2026-12-04 15:07 KST (UTC+09:00)
수정 일시: 2026-12-04 18:08 KST (UTC+09:00)

기준: 문서 링크 후보를 보고서에 보존하기 전의 XSS 작업. 한 스캐너 실행의 `xss_spa_inspect` 호출은 원본 도구 결과에 `document_link_input_changes`를 기록했지만, 게시 JSON/Markdown은 240자 preview와 플래너 요약만 담아 입력과 링크의 연결을 잃었다. 아래 URL·키·호출 ID 예시는 합성 값이다.

1. 브라우저 도구가 만든 성공한 비합성 `xss_spa_inspect` 결과만 워커 실행 중 읽는다. 조립 루트의 워커 이벤트 수집기가 보이는 동일 출처 문서 링크와 입력 변경을 검증하고, 원본 href·query 값 없이 안전한 후보를 구조화 요약에 보존한다. 모델의 최종 문장이나 잘린 preview는 후보 근거가 아니다.
2. 공개 후보에는 동일 워커의 `surface_call_id`, queryless `document_url`, `changed_query_key`, `input_index`, `requires_repeat_safe_approval=True`만 노출한다. 보고서에는 실행·워커·intent 식별자를 붙여 해당 도구 호출과 대조할 수 있어야 한다. 승인되지 않은 GET이나 프로브를 이 후보 때문에 자동 시작하지 않는다.
3. 게시 JSON과 Markdown은 후보를 `REVIEW`와 미검증 상태로 별도 표기한다. `vulnerabilities`, Finding `FAIL/PASS/REVIEW` 집계, 정산 판정은 바뀌지 않는다. 후보가 없거나 출력이 변조·잘림·합성·범위 이탈이면 이 새 섹션을 만들지 않는다.
4. query 값, 토큰, 쿠키, 인증 헤더, 원본 href는 새 구조화 요약과 공개 보고서에 남지 않는다. 민감하거나 불투명한 경로 식별자도 후보에서 제외한다.
5. 고정 도구 결과로 수정 전 누락과 수정 후 JSON/Markdown 후보 표시를 대조한다. 거부 사례는 비밀정보·범위·실행 상태를 검증하며 기존 보고서 테스트를 다시 실행한다. 라이브 사이트 요청과 로컬 서버 재시작은 이 코드 수정 범위에 없다.

설계 독립 검토: Claude 검토 대기. 구현 독립 검토: Claude 검토 대기. 추가 Codex 검토는 별도로 기록한다.

## 구현과 자료 흐름

`xss_spa_inspect`가 브라우저의 보이는 링크·국소 입력 변경을 관찰해 공개 필드만 도구 결과로 만든다. 조립 루트의 `_ForwardingEventSink`가 성공한 비합성 도구 결과의 링크 해시·출처·키 일관성을 확인하고 `XssDocumentLinkLead`로 투영한다. 워커 요약은 같은 워커의 성공한 surface call ID와 연결된 후보만 `ExplorationState.summaries`에 보존한다. 게시자가 이 불변 요약에서 JSON의 `xss_document_link_review_candidates`와 Markdown의 별도 REVIEW 후보 절을 만든다. UI와 다운로드 사용자는 게시된 리비전을 읽는다. 원본 도구 결과나 모델의 최종 문장을 게시자가 다시 읽지 않는다.

## 수정 전후 예시

- 수정 전: 게시 JSON에 `xss_document_link_review_candidates` 필드가 없어 원본 워커 이벤트의 입력·링크 연결이 요약에서 빠졌다.
- 수정 후의 합성 예시: 게시 JSON의 별도 후보에는 `status=REVIEW`, `surface_call_id=call_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, queryless `document_url=https://app.example.test/docs/public-1/print`, `changed_query_key=label`, `input_index=0`, `requires_repeat_safe_approval=true`가 기록된다. 실제 오프라인 고정 도구 결과 테스트에서도 같은 필드 계약과 `vulnerabilities=[]`, `confirmed_findings=0`, `review_findings=0`을 확인했고 Markdown에 `취약점 판정 아님`이 표시됐다. 원본 query 값은 없다.

기존 게시 리비전은 수정하지 않는다. 새 코드로 실행한 후속 작업부터 이 후보가 자동 게시된다.

게시 JSON은 top-level REVIEW 후보와 함께 각 작업 요약에 검증된 안전 필드 다섯 개만 보존한다. 공개 리비전을 값 객체로 다시 읽어 보고서를 재작성할 때 후보가 소실되지 않도록 한 것이다. 원본 도구 결과나 href는 작업 요약에 복사하지 않는다.

## 검증 기록

- 로컬 컨테이너의 집중 테스트: `python -m pytest -q tests/test_xss_document_link_report.py tests/test_exports.py tests/test_published_run_exports.py` — 61개 통과.
- 전체 보고서 테스트 첫 시도는 `tests/test_artex_published_report.py`의 기존 읽기 서버 DB 오류 `no such column: r.version`로 실패했다. 이번 변경에서 읽기 서버·DB 쿼리는 수정하지 않았다.
- `tests/test_reporter_workflow.py::test_audit_saturated_writer_and_private_copy_cleanup`은 넓은 동시 실행에서 5초 대기 초과로 1회 실패하고, 단독 재실행에서 통과했다.
- 해당 읽기 서버 파일과 5초 대기 사례를 제외한 report/export/revision/retrospective 관련 회귀 재실행은 종료 코드 0으로 통과했다. 두 제외 사례의 원인은 이 후보 보존 변경의 검증 결과로 대체하지 않는다.
- 이전 실행의 무수정 워커 이벤트를 오프라인으로 새 투영기에 넣자 입력 인덱스와 문서 링크 query 키가 연결된 두 후보가 나왔다. 출력은 queryless 문서 URL, 키, 인덱스, 승인 필요 flag만 포함했고 query 값·원본 href는 포함하지 않았다. 대상 사이트 요청 없음.
- `tests/test_architecture.py`는 기존 6개 실패(도구·플래너·엔진·트래픽 의존, `run_db`의 report 의존, `ui_document_analysis`의 환경 접근)만 재현했다. 새 report 모듈에서 위반은 나오지 않았다.
- 공개 요약 보존 수정 후 `test_xss_document_link_report.py`, `test_exports.py`, `test_published_run_exports.py`, `test_revision_views.py`, `test_revision_exports.py`를 재실행해 모두 통과했다. 새 SQLite 사례는 실제 게시자에서 리비전 0을 쓰고 닫힌 DB를 분리 복사한 뒤 JSON/Markdown 바이트와 안전 후보의 값 객체 복원을 확인했다.

## 독립 검토와 잔여 위험

별도 Codex 검토는 이 변경에서 blocker를 찾지 않았다. 지적된 잔여 위험은 queryless `document_url`의 경로에 길이가 짧은 불투명 식별자나 토큰이 들어가면 현재 민감 이름·길이 검사로 놓칠 수 있다는 점이다. 오프라인 검증의 공개 문서 경로에는 짧은 불투명 토큰이 없었다. 일반 대상에서 경로 값까지 공개하려면 경로 템플릿 승인 또는 식별자 마스킹을 추가 검토해야 한다. 이 독립 Codex 의견은 저장소 규칙의 Claude 설계·구현 검토를 대체하지 않는다.
