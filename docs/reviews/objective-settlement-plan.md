# 실행 종료와 목표 달성 판정 분리 — 수정 계획
작성 일시: 2026-11-24 16:29 KST (UTC+09:00)
수정 일시: 2026-11-24 17:24 KST (UTC+09:00)

**상태: 1차 구현 독립 검토 결과는 REVISE였다. 필수 작업 우선순위·실제 생산자·보고서 실패 및 재시작 경로를 보완하고 단일 DB로 통합했다. 변경분 재검토 대기 중.** 최신 저장 계약·검증·제약은 [공개 실행 DB 안내](../engineering/portable-run-storage.md)에 있다. 아래 1차 인계의 파일 경로 및 시험 수치는 당시 상태다. [사건 기록](defect-register.md).

1. **종료 제안:** 플래너는 더 진행하지 않는다는 결정과 목표 달성 여부를 구분해 제출한다. 서술형 요약에서 특정 단어를 찾아 판정하지 않는다.
2. **엔진 판정:** 성공을 제안하면 어떤 목표 산출물을 어떤 실행 기록이 뒷받침하는지 확인한다. 작업 ID의 정상 종료나 임의의 거래 하나가 존재한다는 사실만으로 산출물 완성을 인정하지 않는다. 확인할 수 없으면 `incomplete`와 부족한 근거를 기록한다. 범용 텍스트 목표에서 인정할 증거의 범위는 설계 검토 사항이다.
3. **저장·조회:** 엔진이 종료 사유와 목표 판정을 함께 확정한다. 이벤트, 결과 객체, 보고서 및 CLI 종료 코드는 같은 결과를 사용하고, 운영자는 미수행과 수행 후 부정 결과를 구별할 수 있어야 한다.
4. **오프라인 인수 조건:** 미완료로 종료한 사례는 `completed/incomplete`, 후속 작업이 필요한 산출물을 완성한 사례는 앞선 예산 중단에도 `achieved`. 필수 산출물이 없는 성공 주장, 정상적인 부정 결과, 취소·실패, 최종 평가가 불가능한 경우도 별도로 검증한다. 기록된 과거 판정은 덮어쓰지 않는다.

## Claude의 반론과 Astra의 수정안

- **누가 성공 기준을 정하는가:** 호출자가 실행 전에 필수·선택 산출물, 검증 규칙과 빈 결과 허용 여부를 선언한다. 엔진은 이를 실행 ID에 묶어 고정하고 기준의 해시를 기록한다. 워커나 플래너가 종료 직전에 기준을 낮출 수 없다. 기준 없는 자유 서술 목표는 공개 상태를 새로 늘리지 않고 `incomplete`와 사유 `criteria_unspecified`로 판정한다. 이는 목표 실패가 아니라 달성 여부를 확인하지 못했다는 뜻이다.
- **무엇을 검증하는가:** 생산자는 산출물 ID, 실행 ID, 시도 ID와 내용 해시를 기록한다. 평가자는 같은 실행의 고정된 기준, 실제 내용 해시, 산출물별 검증 규칙을 확인한다. 해시 일치만으로 내용이 목적에 맞는다고 판단하지 않는다. 결과를 `missing`, `invalid`, `valid`, `valid_empty`로 구분한다. 마지막 값은 빈 결과가 허용되고 실제 검사가 완료된 기록이 있을 때만 쓴다.
- **중복 시도:** 대체 가능한 시도 중 동일 내용은 하나로 취급한다. 서로 다른 유효 결과가 공존하면 실행 전에 지정한 선택 규칙을 적용한다. 규칙이 없으면 마지막 기록을 임의 채택하지 않고 `incomplete / conflicting_results`로 남긴다. 무효이거나 시간 초과된 선행 시도만으로 후속 유효 결과를 거부하지 않는다.
- **취소·실패 우선순위:** 기존 공개 계약의 `cancelled`·`failed`는 유지한다. 유효한 산출물이 이미 있어도 실행 자체가 취소되면 `cancelled`이며 산출물 검증 결과는 별도로 보존한다. 개별 워커의 실패는 실행 전체의 실패와 다르다. 정상 정산에서는 모든 필수 결과가 검증된 경우에만 `achieved`이고 선택 작업은 판정을 바꾸지 않는다.
- **언제 판정이 보이는가:** 스케줄링 중단과 최종 판정 공개를 구분한다. 정산 전에는 목표 결과를 확정하지 않는다. 엔진이 한 번 확정한 판정 기록(실행 ID, 기준 해시, 사용한 산출물과 검증 결과, 종료 사유)을 이벤트·보고서·CLI가 그대로 읽는다. 단순 표시 경로에서 파일 전체를 매번 재검증하는 대신 산출물 재열람 시 내용 해시 불일치를 알린다.

구현 순서는 ① 기준·판정 데이터 계약과 순수 판정 함수 ② 엔진 종료 지점에서 한 번 평가·저장 ③ 이벤트·보고서·CLI 연결 ④ 합성 회귀다. 회귀는 CSV만 생성 / CSV와 요약 모두 생성, 선행 시도 시간 초과 / 후속 시도가 복구, 타 실행 요약 / 동일 실행 요약, 유효한 0건 보고서 / 미수행, 취소 전 산출물 존재 / 정상 종료, 선택 작업 실패 / 필수 작업 실패를 짝으로 검증한다. 외부 서비스 재실행 없이 판정 결과와 각 소비자의 일치를 확인한다.

## 2차 검토: 언제 어떤 결과를 인정하는가

| 차단 사항 | 수정 계약 | 합성 인수 시험 |
|---|---|---|
| 종료와 결과 접수가 경합하면 재평가 시 결론이 바뀐다. | 엔진은 산출물 접수와 종료를 같은 실행의 순번으로 직렬화한다. 종료 기록에 마지막 인정 접수 순번을 고정한다. 이후 접수는 `late_receipt`로 감사 기록에만 남긴다. 생산자 시계나 파일 수정 시각으로 경계를 정하지 않는다. | 같은 요약문이 경계 직전에 접수되면 인정하고 직후면 미인정한다. 재시작 후에도 같은 경계를 쓴다. |
| 여러 소비자나 재시도가 서로 다른 최종 기록을 게시할 수 있다. | 실행 시작 시 평가기 버전을 고정한다. 실행 ID·기준 해시·접수 경계·평가기 버전으로 판정 ID를 만들고, 동일 키에 최초 한 건만 원자적으로 게시한다. 재호출은 기존 정규화된 판정 내용이 같으면 그대로 반환하고, 다르면 덮어쓰지 않고 무결성 오류를 기록한다. 접수 자료는 불변 바이트로 보존한다. | 두 평가기의 동시 종료와 게시 직후 재시작 모두 판정 하나를 반환한다. 같은 키로 다른 내용이 계산되면 경보가 남는다. |
| 산출물을 개별 선택하면 다른 CSV를 요약한 문서까지 성공으로 볼 수 있다. | 의존성이 있는 산출물은 기준에 관계를 선언하고, 요약 생산자는 사용한 CSV의 내용 해시를 기록한다. 평가자는 관계가 맞는 **한 세트**를 먼저 구성한 뒤 선택 규칙을 적용한다. 각각 유효해도 일치하는 조합이 없으면 `incomplete / inconsistent_set`이다. | CSV A와 A의 요약은 인정한다. CSV A와 B의 요약만 있으면 거부한다. 단순히 시도 ID가 다르다는 이유로 내용이 일치하는 후속 작업까지 거부하지 않는다. |

**공개 계약 결정:** 종료 사유와 필수 산출물 판정은 별개로 저장한다. 산출물이 모두 유효한 뒤 실행이 취소되면 운영자는 두 사실을 모두 확인할 수 있고, 기존 API·CLI의 취소 표시는 유지한다. `criteria_unspecified`, `conflicting_results`, `inconsistent_set`은 해당 실행의 확정 사유이지 재실행 지시가 아니다. 정정이 필요하면 기존 기록을 수정하지 않고 이전 판정 ID를 인용하는 별도 정정 기록을 발행한다.

## 정정 경합과 조회 기준

- 정정 작성자는 현재 판정 ID를 부모로 명시한다. 저장소는 실행 ID·부모 ID·정규화한 정정 내용(버전·사유·새 판정 포함)의 해시로 정정 ID를 계산한다. 동일 요청의 재전송은 기존 정정 ID·기록과 조회 시점의 최신 판정 ID를 함께 반환한다. 이후 정정이 있었다면 두 ID는 다르다.
- 저장소는 **부모가 여전히 현재 판정일 때만** 정정 행 추가와 현재 판정 포인터 변경을 한 트랜잭션에서 수행한다. 서로 다른 정정 ID도 경합할 수 있으므로 저장소는 `(실행 ID, 부모 판정 ID)`에 유일성 제약을 둔다. 서로 다른 정정이 경합하면 하나만 게시하고 나머지 작성자에게 충돌과 현재 ID를 돌려준다. 자동으로 새 부모에 재적용하지 않는다. 보고서·API·CLI는 현재 포인터를 읽고 감사 조회만 이전 판정을 따라간다.
- 평가자는 생산자가 기재한 해시를 믿는 대신 보존된 CSV 바이트의 해시를 다시 계산하고, 요약의 주장도 사전에 정의한 검증 규칙과 대조한다. 예를 들어 행 수가 틀리면 해시 참조가 맞아도 그 요약은 유효하지 않다.
- 호환 예: 모든 필수 결과가 유효해도 실행 취소 시 산출물 평가는 `complete`, 기존 `objective_outcome`은 `cancelled`(CLI 130)다. 실행 실패면 같은 조건에서 `failed`(CLI 1)다. 합성 시험은 동일 정정 재전송, 같은 부모의 상이한 동시 정정, 최신 결과 조회와 이전 판정 감사 조회를 구분한다.

## 구현 인계 — 독립 검토용

작성자: GPT-6.2 Astra (`openai/gpt-6.2-astra`). 아래 결과는 현재 작업 트리의 오프라인 시험 결과다. 과거 사건의 실행 디렉터리나 기존 판정은 갱신하지 않았다.

**호출자 → 생산자 → 판정 → 조회:** 호출자가 `ObjectiveSpec.criteria`(실험 JSON·API도 `criteria`)에 예를 들어 다음 계약을 넣는다.

```json
{"rules":[
  {"artifact":"table","kind":"csv","columns":["name"],"allow_empty":true},
  {"artifact":"summary","kind":"summary","source":"table","allow_empty":true},
  {"artifact":"extra","kind":"csv","columns":["tag"],"required":false}
],"selection":"unique"}
```

`RunManager`가 실행 디렉터리의 `settlement.sqlite3`에 계약·해시·평가기 버전을 고정한다. 신뢰된 로컬 생산자는 `SettlementStore.receive(run, artifact, origin=…, attempt=…, sha256=…, completed=…, data=bytes)`로 원본 바이트와 수행 기록을 제출한다. `Rule.attempts`를 주면 인정할 시도 ID도 제한한다. `completed`는 생산자의 수행 기록이며 임의 사용자의 신원을 인증하는 서명이 아니다. 평가기는 CSV의 실제 헤더·행 폭과 SHA-256을 검증한다. 요약은 `{"source_sha256":"…","rows":1}` 형식이며 연결된 CSV에서 센 행 수와 일치해야 한다.

엔진이 `BEGIN IMMEDIATE` 트랜잭션 안에서 경계를 닫고 최초 판정 및 현재 포인터를 기록한다. 엔진 종료 이벤트와 이미 반환된 결과 객체는 당시 판정의 스냅샷이다. 관리자의 새 조회, API, `run-plan status <run_dir>`는 현재 포인터를 따른다. 정정은 로컬 작성자가 `correct(run,parent,reason=…,assessment=…)`로 게시한다. 정정 후 보고서를 요청하면 판정 ID별 파일을 만들며 원래 보고서 경로의 바이트는 원래 정산에 속한다. `read(run,id)`는 감사 조회, `receipt_history(run)`는 늦은 접수 포함 메타데이터 조회, `open_receipt(run,seq)`는 바이트 재검증 조회다.

| 인수 조건 | `tests/test_objective_settlement.py`의 증거 |
|---|---|
| 성공 주장에 기준·요약·동일 실행 근거가 없음 | `free_text_never_infers_success`, `summary_evidence`: `criteria_unspecified`, `missing`, `invalid`, exit 2 |
| 수행 후 0건 / 미수행 / 빈 결과 금지 | `negative_requires_performed_and_allowed`: 같은 헤더 전용 CSV라도 실행 기록·허용 규칙 모두 충족해야 `valid_empty` |
| 선택 실패·필수 선행 예산 소진 후 후속 성공 | `real_final_event_consumers_cas_and_replay`: 첫 워커 `MAX_STEPS`, 무효 선택 CSV, 두 번째 워커의 CSV 및 별도 시도 요약 → `achieved` |
| 의미 관계·동률·중복·시도 제한 | `summary_evidence`, `select_coherent_set_before_tiebreak`, `pinned_criteria_and_duplicate_content`, `attempt_scope`: 잘못된 행 수, 다른 소스, 유일 조합, 충돌 및 사전 지정 `lowest_hash` |
| 접수 경계와 원자 게시 | `cutoff_restart_concurrent_publication_and_divergence`: 동시 종료, DB 재개방, 경계 뒤 접수, 불일치 경보, 재열람 해시 오류 |
| 현재/이전 조회 및 한 부모 한 정정 | `real_final_event_consumers_cas_and_replay`: 두 작성자 중 하나만 성공, 자식의 자식 게시 후 첫 정정 재전송, 별도 감사 조회. 실제 JSONL·보고서·GET 핸들러(소켓 없음)·CLI 비교 |
| 취소·실패·평가 불가 | `engine_cancel_or_abort_after_valid_receipt`, `complete_evidence_independent_of_lifecycle`, `queued_cancel_and_factory_failure_publish_once`; `test_planner_defects.py`에서 최종 종합 실패·미지원도 검증 |

**검증 명령** (저장소 루트, `.venv/bin/` 사용):

- `pytest tests/test_objective_settlement.py tests/test_time_budgets.py tests/test_manager_operations.py tests/test_architecture.py tests/test_planner_defects.py -k 'not http_result' --tb=short` → **142 passed, 2 deselected**. 제외한 두 항목은 소켓 기반 API 시험이다.
- `pytest tests/test_experiment.py -k 'injected_model_and_redacted or run_cli_reports_settled or incomplete_outcome_maps' --tb=short` → **4 passed, 36 deselected**.
- `pytest tests/test_engine.py -k 'iterative_worker_uses_its_model or precancelled_token or worker_failure' --tb=short` → **3 passed, 38 deselected**.
- `ruff check src/base_harness/{settlement.py,app.py,engine/manager.py,engine/runtime.py,types.py,server/api.py,run_plan.py,report/exporter.py,report/reporter.py,planner/iterative.py} tests/{test_architecture.py,test_objective_settlement.py,test_engine.py,test_planner_defects.py}` 및 `git diff --check` 통과.

**변경 파일·호환 영향:** `src/base_harness/settlement.py`(규칙·평가·원장), `types.py`(공유 계약·결과), `engine/{runtime,manager}.py`(종료 및 조회), `app.py`(조립·보고서), `planner/iterative.py`와 `prompts/planner/iterative_system.md`(비권위적 종료 제안), `report/{exporter,reporter}.py`, `server/api.py`, `run_plan.py`(소비자). 시험은 `tests/test_{objective_settlement,architecture,engine,manager_operations,planner_defects,experiment,backend_e2e,xss_candidate_feedback}.py`에 있다. `test_experiment.py`의 기존 시간 한도 수정은 보존했다. `experiments/bank-file-download.json`, `script/labbitauth-fake.py`, `docs/reviews/defect-register.md`의 선행 변경은 이번 구현에 포함되지 않는다.

`completed` 불리언은 목표 달성, `status == "completed"`는 실행 종료다. 기존 자유 텍스트·작업 ID만 있는 실험은 정상 종료여도 더 이상 exit 0이 아니다. 등록할 때 기존 이벤트/원장이 있는 실행 ID를 재사용하지 않는다. 과거 호환용으로 판정이 없는 수동 구성 결과 객체는 기존 표시 규칙을 유지한다. 저수준 `ExplorationEngine.run`에 출력 저장소를 주지 않으면 임시 원장과 결과 스냅샷만 남는다. 지속 조회에는 관리 실행 또는 명시적 `settlement_store`가 필요하다.

**검증 한계:** 전체 테스트 모음, 라이브 대상, 실제 모델, 브라우저, 취약점 재현은 실행하지 않았다. 승인된 검증기는 CSV 및 행 수 요약만 지원한다. 기존 스캐너 도구는 이 형식의 영수증을 자동 발행하지 않는다. 재시작 검증은 독립 SQLite 연결로 원장을 다시 여는 방식이며 관리 서비스 전체 복원이나 전원 장애 주입 시험은 아니다. 운영자 정정은 원래 검증 목록을 보존하고 평가·사유만 변경한다. Claude의 변경분 검토 전에는 사건 해결을 확정하지 않는다.
