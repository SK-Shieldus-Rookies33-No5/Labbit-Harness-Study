# XSS 스캐너 실행 지표

저장된 Harness 실행 기록에서 요청량, 브라우저 관찰 실패율, 근거가 연결된 판정 수와 `REVIEW` 원인을 집계한다. 이 기능은 대상에 새 HTTP 요청을 보내지 않는다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/summarize_xss_performance.py \
  --report-json work/xss-url-checks/실행폴더/run-id.json \
  --transactions work/xss-url-checks/실행폴더/run-id.transactions.jsonl \
  --variant baseline \
  --output work/xss-performance/baseline.json
```

위 명령의 `실행폴더`와 `run-id`는 실제 실행 결과 경로로 바꾼다.

`evidence_linked_fail_count`는 같은 실행의 HTTP 원본, Tool 이벤트, 브라우저 관찰 산출물이 연결된 `FAIL` 수다. 사람이 참이라고 검증한 취약점 수가 아니며, 이 값만으로 precision·recall을 계산하지 않는다. 사람이 확정한 사례와의 비교에는 기존 정확도 평가(`evaluate_accuracy`)를 사용한다.

`evidence_linked_fail_per_100_http_transactions`는 근거가 연결된 고유 `FAIL`을 캡처한 HTTP 트랜잭션 100건당 환산한 값이다. 산출물이 부족하면 `null`로 둔다. 브라우저가 페이지를 표시하면서 보낸 CSS·JS 요청은 분모에 포함하지 않는다. `non_read_method_transactions`는 GET을 제외한 요청 건수일 뿐이며, GET의 상태 변경 가능성은 별도 확인이 필요하다.

`browser_failures`는 브라우저 Tool 호출 후 성공 결과가 없거나 오류로 끝난 건수다. `browser_blocked_request_failures`는 차단 요청이 원인이라고 명시된 오류만 센다. 구형 실행처럼 실패 상세 정보가 없는 기록은 차단 여부를 추정하지 않는다. `review_reason_codes`는 증거 부족과 보고서 연결 실패가 어느 단계에 집중되는지 보여준다.

두 버전을 비교하려면 동일한 범위·계정·입력 후보·요청 예산을 사용하고, `aggregate_xss_runs`로 버전별 요약을 합친다. `unique_evidence_linked_fails`는 동일 점검 유형과 대상 URL을 중복 제거한 수다. 반복 실행의 일관성 및 오탐·미탐은 사람이 판정한 별도 데이터셋으로 검증한다.
