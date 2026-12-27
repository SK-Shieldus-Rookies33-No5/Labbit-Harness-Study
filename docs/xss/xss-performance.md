# XSS 스캐너 실행 지표

수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

이 문서는 저장된 Harness 실행 기록으로 XSS 스캐너의 성능을 분석하는 연구자와 운영자를 위한 안내다. 핵심은 이 지표가 실행 기록을 세는 값일 뿐, 사람이 확인한 취약점 수나 정밀도·재현율이 아니라는 점이다. XSS(크로스 사이트 스크립팅)는 공격자가 넣은 스크립트가 다른 사용자의 브라우저에서 실행되게 하는 취약점입니다.

## 이 문서에서 쓰는 말

- **HTTP 트랜잭션**: 요청·응답·시각·실행 정보를 한 건으로 묶어 저장한 HTTP 기록입니다.
- **근거가 연결된 `FAIL`**: 같은 실행의 HTTP 원본·도구 이벤트·브라우저 관찰이 서로 이어진 `FAIL`입니다. 사람이 확인한 취약점 수는 아닙니다.
- **정밀도·재현율**: 정밀도는 `FAIL` 중 실제 취약점의 비율, 재현율은 실제 취약점 중 찾아낸 비율입니다. 사람이 확정한 데이터가 있어야 계산합니다.
- **지문**: 비밀 입력값을 저장하지 않고 입력을 식별하려고 만든 해시 요약입니다.
- **variant**: 비교하는 실행 버전·설정 묶음입니다. CLI의 `--variant baseline`이 그 이름입니다.

저장된 Harness 실행 기록에서 요청량, 브라우저 관찰 실패율, 근거가 연결된 판정 수와 `REVIEW` 원인을 집계합니다. 이 기능은 대상에 새 HTTP 요청을 보내지 않습니다.

```bash
cd /Users/kevin/Documents/ChatGPT/Labbit/Labbit-Harness-Study-dev-integration
PYTHONPATH=src .venv/bin/python examples/summarize_xss_performance.py \
  --report-json work/xss-url-checks/실행폴더/run-id.json \
  --transactions work/xss-url-checks/실행폴더/run-id.transactions.jsonl \
  --variant baseline \
  --output work/xss-performance/baseline.json
```

위 명령의 `/Users/kevin/...` 경로는 예시입니다. 실제 환경의 경로로 바꿔 실행합니다. `실행폴더`와 `run-id`는 실제 실행 결과 경로로 바꿉니다.

`evidence_linked_fail_count`는 같은 실행의 HTTP 원본, 도구 이벤트, 브라우저 관찰 산출물이 연결된 `FAIL` 수입니다. 사람이 참이라고 검증한 취약점 수가 아니며, 이 값만으로 정밀도(precision)·재현율(recall)을 계산하지 않습니다. 사람이 확정한 사례와의 비교에는 기존 정확도 평가(`evaluate_accuracy`)를 사용합니다.

`evidence_linked_fail_per_100_http_transactions`는 근거가 연결된 고유 `FAIL`을 캡처한 HTTP 트랜잭션 100건당 환산한 값입니다. 산출물이 부족하면 `null`로 둡니다. 브라우저가 페이지를 표시하면서 보낸 CSS·JS 요청은 분모에 포함하지 않습니다.

`non_read_method_transactions`는 GET을 제외한 요청 건수일 뿐입니다. GET의 상태 변경 가능성은 별도 확인이 필요합니다.

`browser_failures`는 브라우저 도구 호출 후 성공 결과가 없거나 오류로 끝난 건수입니다. 반사형 POST 문서 관찰의 `xss_browser_probe_post`도 시도·실패에 포함합니다.

`browser_blocked_request_failures`는 차단 요청이 원인이라고 명시된 오류만 셉니다. 구형 실행처럼 실패 상세 정보가 없는 기록은 차단 여부를 추정하지 않습니다. `review_reason_codes`는 증거 부족과 보고서 연결 실패가 어느 단계에 집중되는지 보여줍니다.

두 버전을 비교하려면 동일한 범위·계정·입력 후보·요청 예산을 사용하고, `aggregate_xss_runs`로 버전별 요약을 합칩니다. `unique_evidence_linked_fails`는 공개 경로와 연결된 검증기·계획 기록에서 확인한 메서드·입력 위치·파라미터별 고유 `FAIL` 수입니다.

지표 생성기는 해당 실행의 검증기 도구 호출·결과와 Finding(점검 하나에 대해 남긴 판정 레코드)의 증거 ID를 대조한 뒤 비밀 입력값 대신 지문만 요약에 기록합니다. 이전 실행처럼 입력 식별 근거가 없거나 모호하면 기존 점검 유형·대상 경로 지문으로 집계하며, 그 기록에서 서로 다른 입력을 추정하지 않습니다.

지표의 `fingerprint_basis`는 입력별 지문(`input-v1`), 기존 경로 지문(`path-v1`), 혼합(`mixed`)을 구분합니다. 호환되지 않는 지문을 한 variant로 합치면 고유 `FAIL` 수와 요청당 비율은 `null`이고 `fingerprint_basis_incompatible` 사유가 기록됩니다.

반복 실행의 일관성 및 오탐(실제 취약점이 아닌데 `FAIL`이라 한 것)·미탐(실제 취약점을 놓친 것)은 사람이 판정한 별도 데이터셋으로 검증합니다.
