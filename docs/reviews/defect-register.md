# 설계 결함과 버그 기록
작성 일시: 2026-11-24 14:15 KST (UTC+09:00)
수정 일시: 2026-11-26 20:34 KST (UTC+09:00)

같은 증상이 다시 나타났을 때 무엇부터 대조할지 찾는 문서다. **주제를 먼저 나누고, 각 주제 안에서 확인 기록이 오래된 것부터** 적었다. 날짜는 최초 발생일이 아니라 실험·검토·커밋으로 확인할 수 있는 시점이다. 같은 날 순서를 확인할 수 없으면 선후를 추정하지 않았다. 운영자와 개발자는 아래 요약에서 해당 사건을 찾고, 연결된 원기록에서 실행 조건과 검증 범위를 확인할 수 있다.

## 1. 플래너와 엔진: 실행이 끝난 것과 목표를 달성한 것은 다르다

| 확인 시점 | 증상과 원인 | 수정 및 확인 범위 |
|---|---|---|
| 11월 17일 통합 검토 · PLAN-001 | 플래너가 남은 예산에 맞춰 작업을 제출해도, 엔진이 플래너 자신의 비용을 뒤늦게 반영하면 계획이 예산을 초과했다. 정상적인 예산 종료 대신 전체 실행이 `planner_error`로 실패했다. | 플래너 비용을 예약한 뒤 실제 비용을 한 번만 반영하고, 들어가지 않는 작업은 미수행으로 기록한다. 오프라인 회귀로 검증했다. |
| 11월 17일 통합 검토 · PLAN-003 | Basalt 실행이 두 라운드 뒤 `completed`로 끝났지만 최종 종합과 요청한 작업이 빠졌다. 호출자는 생명주기 상태를 목표 달성으로 읽었고 종료 코드와도 맞지 않았다. | 엔진이 생명주기, `objective_outcome`, `incomplete_work`를 분리한다. 오프라인에서 결과·종료 코드의 일치를 확인했다. |
| 11월 17일 · PLAN-004 | 워커가 새 증거를 남기고도 예산 한도에서 멈추면 엔진이 그 라운드를 `no_progress`로 셌다. 앞선 문제와 달리 **이미 생긴 진전을 잃는 것**이 원인이었다. | 종료 사유와 신규 증거를 따로 평가한다. 미완료 표시는 유지하면서 신규 증거는 진전으로 세는 회귀가 통과했다. 당시 Basalt 재실행은 하지 않았다. |
| 11월 24일 · `51cfc01`, `7ce692f` | 플래너의 완료 결정만으로는 설정에 선언한 필수 작업이 실제로 끝났다고 보장할 수 없었다. | 엔진이 완료 기록을 대조한 뒤 목표 달성을 판정하고, 플래너도 같은 설정에서 필수 작업 ID를 읽는다. |
| 11월 24일 · 목표 미달성의 성공 오판 | `bank-file-download-ef2a2bd5`에서 15라운드 플래너 요약은 `Exploration is incomplete`였고 다운로드 검증은 수행되지 않았다. 그러나 `engine.events.jsonl`의 최종 이벤트부터 `completed / planner_completed / achieved`였다. `run-report.json`에는 `worker_stopped` 11건이 남았다. | **미해결.** `experiment.effective.json`에 `required_work`가 없었고 최종 재평가는 `not_attempted`였다. 엔진은 이 조건에서 플래너의 종료 선택을 목표 달성으로 해석한다. 워커 중단 횟수만으로 판정하면 후속 작업이 실제로 만회한 경우까지 오판할 수 있다. [교차 검토가 끝난 수정 계획](objective-settlement-plan.md) |

근거: [엔진 결함 원장 PLAN-001~004](iterative-engine-report.md#known-integration-defects) · [실행 한도와 종료 사유](../runtime/execution-limits.md).

### 11월 25일 — 권한 요청 하나의 거부로 독립 작업까지 중단된다

`dev/integration`(`1774f1f`)의 반복 엔진을 검토했다. `--auto-approve-in-scope`에서 플래너가 제출한 권한 요청 하나라도 거부되면 엔진은 해당 라운드의 작업을 모두 `permission_denied`로 건너뛰고 `failed / planner_aborted`로 종료한다. 플래너가 중단을 선택한 것이 아니다. 권한과 무관한 문서 작업도 실행되지 않으며, 플래너가 과도했던 요청을 좁혀 다시 제출할 기회도 없다. 앞선 PLAN-005가 **어떤 입력이 거부되는지**에 관한 결함이라면, 이번 사안은 **거부가 다른 작업과 실행 전체에 미치는 영향**이다.

- **진단 보완:** 기준 커밋의 `permission_decision`에는 거부 여부만으로 원인을 구별할 수 없었다. 로컬 변경에서는 엔진이 실행별 `run.sqlite3`에 거부 사유 `reason_code`와 해당하는 경우 `request_index`를 남긴다. 범위 밖 합성 요청에서 워커가 시작되지 않고 운영자가 DB에서 사유를 조회할 수 있음을 검증했다. 이 변경은 종료 동작을 고치지 않는다.
- **실행 동작은 미해결:** [후속 설계](../engineering/permission-denial-followup-design.md)는 거부된 작업 A, 입력이 이미 있는 독립 문서 작업 B, A의 결과가 필요한 C를 구분한다. 인수 기준은 B만 한 번 수행하고 C는 입력 부족으로 기록하는 것이다. 권한 수정안은 실행 종료 후 운영자가 요청해 검토하는 초안으로 한정한다. Claude가 설계를 검토·승인했으나 구현·동작 검증은 아직 없으며, 같은 실행에서 모델이 자동 재신청하는 경로도 없다.

**후속 구현 대조(사용자 검토, `1774f1f` + 미커밋 변경분):** 설계 승인은 아래 계약의 구현 승인이 아니다.

| 계약 | 현재 변경분에서 확인된 공백 | 결함을 닫기 위한 관찰 |
|---|---|---|
| 거부 후 정산 | 엔진은 여전히 `failed / planner_aborted`로 종료해 필수 작업 검토를 건너뛴다. 기존 거부 테스트도 `failed`를 기대한다. | 정책 거부와 승인기 장애를 구별하고, 필수 A가 남은 정책 거부 사례의 DB에서 `completed / permission_denied`, 목표 `incomplete`, 미완료 필수 작업 ID를 함께 확인한다. |
| 독립 문서 작업 | `ObjectiveSpec`과 `IntentTask`에는 고정 문서 ID·해시와 작업별 입력 참조가 없다. 엔진은 B도 건너뛴다. | 두 입력이 모두 검증되면 B만 1회 실행하고, 하나가 없거나 해시가 다르면 B도 0회여야 한다. |
| 공개 진단 | 정상적인 범위 거부 사유는 기록되지만, 엔진은 예외가 전달한 임의의 `code`와 `request_index`도 이벤트에 복사한다. | 미등록 코드는 `gate_error`로 치환하고, 음수·범위 밖·불리언 인덱스는 기록하지 않는다. 공개 DB에서 비밀 표식 부재와 정상 코드 보존을 함께 검사한다. |
| 취소 우선순위 | 동기 승인 콜백 반환 직후, 예약·배정 전에 취소 토큰을 확인하지 않는다. 워커 내부 검사는 이 경계를 보장하지 않는다. | 콜백 중 취소를 주입해 승인 결정은 기록되더라도 작업 예약·배정·시작 없이 `cancelled`로 끝나는지 확인한다. |
| 수정 신청 검토 | `review_approvals.py`는 승인 항목 원문을 표시하고 출력에도 포함한다. 거부 결정과 연결된 수정 초안이나 마스킹된 별도 검토 영수증은 없다. | 운영자가 DB 밖에서 원본 참조와 축소 판정을 대조할 수 있고, 검토 출력에 민감 원문이 없으며 영수증이 실행 권한 파일로 수락되지 않아야 한다. |

**11월 25일 구현 후속(현재 미커밋 작업 트리):** 요청 번호→작업 ID, 고정 문서 해시·비공개 바이트, 독립 B 실행, 한 번의 모델 수정 신청, 기존 승인기를 거친 A·C 재개, 종료 전 접수 창 닫기와 공개 해시 진단을 추가했다. 종료 뒤의 별도 모델 초안·마스킹 검토 영수증도 공개 DB 밖에 두며 영수증은 승인 파일로 읽히지 않는다. 합성 A/B/C와 실제 SQLite 사본 재개방 시험은 승인 시 B→A→C 각 1회와 작업별 수신 해시·게시 바이트, 무효 후보·누락 입력·수정 한도 0의 미실행, 콜백 뒤 취소 130, 늦은 응답 폐기, 실행 예산 독립성 및 비교 도구의 실제 입력 해시를 확인한다. 전체 저장소 테스트의 다른 영역 실패는 별도로 구분해야 하며, 이 기록은 실환경 모델·운영자 UI의 검증을 주장하지 않는다.

**독립 검토 후 보정:** 최초 승인기의 `gate_error`·`gate_unavailable`·`reviewer_unavailable`에서는 문서 B를 포함해 워커를 시작하지 않는다. 수정 승인 전 대기 중인 권한 불필요 작업도 승인 후 원래 라운드에서 수행한다. 수정 응답이 기한 종료와 교차하면 공개 승인 결정 없이 A를 배정하지 않는다. 대화형 검토는 비공개 터미널에 원본·후보 URL을 표시하고 새 운영자 결정을 받는다. 명시적 `--auto-approve-in-scope`는 원래 작업 연결·같은 호스트와 경로·비확장 호출 한도·배치 전체 범위를 재검증한 뒤 자동 승인할 수 있으며 공개 결정에 승인 모드를 기록한다. CLI `--document ID=PATH`로 고정 문서를 전달할 수 있다.

검증 환경은 현재 작업 트리의 `uv run --no-sync` Python과 `pytest`다. `tests/test_permission_recovery.py`, `tests/test_experiment.py`, `tests/test_engine.py`, `tests/test_manager_operations.py`, `tests/test_objective_settlement.py`, `tests/test_private_text_tools.py`, `tests/test_planner.py`, `tests/test_planner_defects.py`, `tests/test_time_budgets.py`, `tests/test_review_approvals.py`, `tests/test_server.py` 및 `tests/test_architecture.py`의 변경 관련 경우를 함께 실행해 종료 코드 0을 확인했다. 전체 `pytest -q`는 종료 코드 1이었다. `run_db`의 기존 `traffic` 의존 위반, 보고서/원본 보존/트래픽/재검증의 별도 11개 실패가 있으며 해당 파일들은 이번 구현에서 수정하지 않았다. 외부 공급자와 실제 운영자 단말의 상호 작용은 아직 검증하지 않았다.

사용자 보고 명령: `uv run --no-sync pytest -q tests/test_experiment.py -k 'planner_permission or auto_approve_flag' tests/test_review_approvals.py` **6건 통과**. `-k`는 두 파일 모두에 적용된다. 이 결과는 선택된 기존 사례에 대한 것이며, 위 다섯 인수 기준을 통과했다는 근거가 아니다.

### 11월 25일 — 결정 없이 끝난 플래너 라운드의 공개 진단

기준 `054fb7e`에서 합성 실행은 두 번째 라운드가 결정 없이 끝나도 시작 수와 결정 수를 결과에서 구별할 수 없었다. [승인된 보고 계약](../engineering/planner-round-diagnostics.md)에 따라 플래너가 마지막 모델 단계의 도구 호출을 전용 오류로 알리고, 엔진이 시작 이벤트와 실제 기록된 결정을 집계한다. 게시자는 같은 종료 결과에서 공개 종료 이벤트와 rev-0/rev-N JSON·Markdown을 기록한다. 기존 종료 사유, 사용량 정산, 스키마 버전은 유지한다.

- Python 3.12.14: `.venv/bin/python -m pytest tests/test_planner_round_diagnostics.py tests/test_planner.py tests/test_time_budgets.py tests/test_exports.py tests/test_portable_run.py tests/test_objective_settlement.py tests/test_report.py tests/test_permission_recovery.py tests/test_run_db_cli.py` — 209건 통과. 합성 SQLite의 닫힌 사본에서 시작 2·결정 1, 한도 구분, `failed / planner_error`, 종료 코드 1, 게시 바이트를 확인했다. 마지막 단계의 정상 결정, 소진이 아닌 오류, 기존 재시도에서의 소진, 과거 리비전 보존 및 미관측 값 생략도 대조했다.
- `.venv/bin/python -m pytest tests/test_architecture.py` — 24건 통과, `run_db`의 기존 `traffic` 의존 1건 실패. `054fb7e`의 소스·아키텍처 테스트만 분리해 같은 실패를 재현했다. 전체 스위트와 실제 공급자는 검증하지 않았다. 운영 DB·대상에는 접근하지 않았고, 독립 구현 검토는 코디네이터가 별도로 수행한다.

### 11월 26일 — PR #4 플래너 단계 한도 정산

- **설계 검토:** Claude Code는 통합 기준 `44115657`과 PR 원안 `69694a33`을 대조해 변경을 요청했다. 수정 설계는 기존 도구 없는 최종 결정 기회와 호출 수를 유지하고, 실제 사용량과 부분 결과만 정산하며, 운영자 정정으로 불완전 라운드를 완료 처리하지 않는 조건으로 승인받았다. 두 조건을 구현에 반영했다.
- **독립 구현 검토:** Claude Code는 `44115657..bbb64fe`를 검토해 차단 지적 없이 승인했다. 기준 충족과 목표 결과를 구분하고, 정정 거부 뒤 결정·리비전·보고서 바이트가 그대로이며, 분리한 SQLite에서 종료 이벤트, 부분 도구 결과, rev-0/rev-N JSON·Markdown을 복원하는 것을 확인했다. 상태 할당 명시화와 추가 경계 테스트 권고는 비차단 후속이며, 승인받은 구현은 수정하지 않았다.
- **검증:** Python 3.12.14에서 `.venv/bin/python -m pytest -q tests/test_planner_round_diagnostics.py` 실행 시 수정 전 새 기대값과 3건이 불일치했다. 수정 후 `.venv/bin/python -m pytest -ra tests/test_{planner_round_diagnostics,objective_settlement,portable_run,time_budgets,run_db_cli,exports,report}.py`와 같은 파일 목록으로 134건이 통과했다. Claude Code도 분리한 `bbb64fe` 사본에서 별도 로컬 스텁 회귀 190건 통과를 보고했다. 실제 공급자·대상 및 전체 스위트는 검증하지 않았다. 변경 Python 파일의 Ruff 검사에는 통합 기준에도 있던 `capture_failed` 중복 정의(`F811`)가 남아 있다.

### 11월 26일 — BOLA 후보 하나의 오류 뒤 다른 API를 남기고 종료함

기준 `origin/main` `f12c168`의 `bank-idor-bola-8096dbbd`는 `planner_completed`였지만 목표는 `incomplete`였다. `bola_verify_case`는 `browser_login`이 만든 서로 다른 토큰 문맥에 신뢰된 주체 ID가 없다는 사실을 동일 자격 증명 오류로 처리했다. 플래너는 계좌 조회 사례 뒤 관찰된 다른 경로를 남기고 완료를 선택했다. 이 실행에서 취약점 확인은 없었다. 운영자는 테스트 계정을 제공했고, 워커의 HTTP 도구가 원본 거래를 저장했다. `api_inventory`와 요약기는 저장된 JavaScript·HTTP를 후보로 읽으며, 플래너는 요약 후보를 후속 작업에 사용한다. 후보 문자열은 실제 엔드포인트·소유권·요청 승인이 아니다.

- **설계 및 독립 Codex 검토:** 설계 검토는 `distinct()`의 주체 미확인과 플래너의 무조건 `COMPLETE` 수용을 분리했다. 구현 검토는 `bola_plan`의 같은 오류, 부분 인벤토리의 완료 오판, 검증기 인자와 캡처를 연결하지 않는 후보 완료, 단순 JavaScript 패턴의 누락을 지적했다. 후속 재검토의 같은 URL·다른 캡처 합산, 50개 초과 후보의 무표시, 일반 API 인벤토리 실행에 BOLA 미완료를 적용한 회귀도 모두 수정했다. 사용자 요청에 따라 독립 검토는 Claude 대신 Codex 에이전트가 수행했다.
- **반영:** `bola_plan`은 주체를 증명했다고 주장하지 않고 다른 자격 증명으로 비교 순서만 제안한다. 검증기는 주체 미확인을 원본 거래 참조가 있는 `REVIEW/AUTHENTICATION_UNVERIFIED`로 보존한다. 인벤토리 완료는 같은 워커의 실제 JavaScript transaction ID와 완전한 분석 결과에만 연결한다. 51번째 이후 유효 후보 수와 지원하지 않는 동적 GET 경로를 미점검으로 남기며, 선택한 후보는 같은 워커의 정확한 거래·검증기 성공 결과로만 완료 처리한다. BOLA 프로필·도구 또는 명시적인 BOLA/IDOR 목표가 있는 실행에서만 미점검 후보가 종료 및 정산을 제한한다. 최종 병합 HEAD `c5ad32d`에는 `origin/dev/integration` `b2373cb`의 플래너 라운드 예산 정산도 함께 반영됐다.
- **검증과 한계:** 격리 작업 트리에서 `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run pytest -q tests/test_planner_round_diagnostics.py tests/test_objective_settlement.py tests/test_api_inventory.py tests/test_bola_access_plan.py tests/test_bola_case.py tests/test_planner_defects.py -k 'bola or inventory or settlement or round_budget or exhaustion or last_step or defensive_conversation or legacy_report or manager_exception or queued_cancel'` 106건 통과, `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run pytest -q tests/test_prompts.py` 32건 통과, `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run pytest -q tests/test_planner_round_diagnostics.py tests/test_bola_access_plan.py tests/test_bola_case.py tests/test_api_inventory.py tests/test_objective_settlement.py -k 'not http_result_and_snapshot'` 100건 통과했다. 변경 Python 파일의 Ruff와 `git diff --check`도 통과했다. 샌드박스에서 로컬 소켓 바인딩이 막히는 기존 2개 HTTP 결과 테스트는 병합 후 선택 실행에서 제외했다. 실제 대상·모델 제공자와 전체 스위트는 검증하지 않았으며, JavaScript 추출은 지원하는 정적 패턴 범위에 한정된다.

**11월 26일 후속 — 이전 워커 캡처 이후 인벤토리 반복 차단:** 코디네이터가 `bank-idor-bola-056f21d6`을 약 33라운드에서 중단하고 `api_inventory` 호출 26건을 대조했다. 최초 호출 뒤에는 이전 워커의 원본 비밀을 확인할 수 없다는 이유로 매번 `partial`·빈 `endpoints`가 나와 새 워커가 수집한 JavaScript의 안전한 경로도 전달되지 않았다. 당시 기준은 `origin/dev/integration` `b2373cb`를 포함한 병합본 `c5ad32d` 이후의 격리 작업 트리다. 이 실행의 취약점 판정이나 전체 API 점검 완료는 확인되지 않았다.

후속 수정은 원본 캡처를 추가할 때 상위 실행별 비공개 HMAC 키로 구조적으로 식별한 비밀 값의 길이와 지문만 저장한다. 새 워커가 실제로 수집한 경로의 디코딩된 부분 문자열을 지문과 비교해 일치하는 경로를 내보내지 않는다. 영구 저장소의 캡처 수가 인덱스 수와 다르거나 인덱스가 불완전하면 모든 경로를 보류한다. 독립 Codex 검토에서 프록시가 먼저 저장한 실제 인증 헤더가 도구 기록에는 없을 수 있다는 반례를 찾아, 캡처 수가 같아도 프록시 선저장 거래가 있으면 인덱스를 불완전으로 처리했다. BOLA 실행에서 이 차단 상태가 두 연속 라운드 모두 인벤토리만 수행하고 진전이 없으며 다른 미점검 후보도 없으면 `bola_inventory_secret_blocked`와 미완료 판정으로 종료한다. 실행 종료 시 키와 지문을 지운다. 이전 워커의 원본 거래나 비밀 값은 후속 워커에 전달하지 않는다.

합성 회귀에서 이전 워커의 비밀과 두 번째 워커의 JavaScript에 있는 안전 경로·비밀 포함 경로를 함께 넣어 안전 경로만 반환되는지 확인했다. 인덱스에 없는 영구 프록시 캡처와 인증 문맥의 실제 프록시 헤더가 도구 기록에 빠진 사례에서는 모든 경로가 보류됐다. 독립 작업의 새 증거나 다른 관찰 후보가 있으면 차단 인벤토리 때문에 이를 중도 종료하지 않는지 확인했다. `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run pytest -q tests/test_api_inventory.py tests/test_planner_defects.py -k 'inventory or bola or general_api_inventory'`는 35건, 같은 환경의 `tests/test_cross_worker_traffic.py`는 25건 통과했다. `tests/test_traffic_integration.py`의 5건은 샌드박스의 루프백 소켓 바인딩 금지로 실패했으며 대상 API를 호출한 결과가 아니다. 후속 실제 대상 재실행과 전체 스위트는 아직 검증되지 않았다.

**추가 독립 검토의 비밀 출처 보정:** 성공한 HTTP 도구 거래는 실제 전송 헤더를 기록하지만, 인증 문맥·세션 요청에서 전송 오류가 나면 초기 헤더만 남을 수 있었다. 실패 거래는 원본 비밀 포괄성이 확인되지 않은 것으로 표시한다. `browser_login`은 HTTP 거래 저장소 밖의 Playwright에서 로그인하므로 입력 비밀번호와 발급된 bearer 토큰을 상위 실행의 비공개 지문에 직접 넣는다. 관찰한 `Set-Cookie` 값도 지문으로 보관하고 관찰·파싱에 실패하면 실행의 경로 공개를 차단한다. 정적 `experiment_auth`, 운영자 PHP 세션 및 프록시 쿠키 인계는 인증 문맥의 중앙 등록 관찰자가 지문에 반영한다. sqlmap은 실제 요청이 발생해도 HAR가 없거나 정제될 수 있으므로 호출 시작부터 포괄성을 미확인으로 처리한다. 이 출처 정책은 구조적으로 식별·관찰한 비밀에 한정되며 Playwright가 받은 모든 응답 본문 비밀의 수집을 주장하지 않는다.

인증 문맥·세션의 전송 실패, 정적 인증 헤더의 첫 캡처 전 등록, Playwright 로그인 비밀번호·토큰·쿠키, 손상된 쿠키 헤더, HAR가 없는 sqlmap 호출을 각각 합성 회귀로 확인했다. `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run pytest -q tests/test_api_inventory.py tests/test_http_tools.py tests/test_auth_context_store.py tests/test_browser_login.py -k 'not live_'`와 `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run pytest -q tests/test_sqlmap_tool.py -k 'not confirmed_scan and not request_budget and not artifact_ids'`가 통과했다. 실제 대상 재실행, 브라우저 네트워크 이벤트의 실환경 검증과 전체 스위트는 아직 하지 않았다.

**11월 26일 후속 — 함수 호출을 포함한 JavaScript GET 경로 누락:** 독립 Codex 감사는 `bank-idor-bola-a7f5e1c8`의 저장된 JavaScript와 인벤토리 이벤트를 읽기 전용으로 대조했다. 9개의 서로 다른 GET 객체 경로가 단일 인자 함수 호출을 템플릿 보간에 사용했다. `api_inventory`는 단순 식별자 보간만 인식해 해당 객체 경로를 GET 후보로 내보내지 않았고, 5개 인벤토리는 지원하지 않는 동적 GET을 `partial`로 보고했다. JavaScript 출처의 출력 행 410개는 반복 호출을 합산한 수치이며 모두 `UNKNOWN` 또는 `POST`였다. 플래너 후보 추출기는 저장된 동일 출처 JavaScript가 뒷받침하는 GET 객체 경로만 받아들이므로 이 실행의 다른 API 계열은 후보로 승격되지 않았다. 이는 당시 저장된 기록과 `419a68a` 코드의 대조이며 실제 엔드포인트·인가·취약점 확인이 아니다.

수정은 템플릿 안의 단일 인자 식별자 함수 호출을 실행하지 않고 `{object}` 경로 후보로 정규화한다. 복잡한 인자·중첩 호출은 계속 미지원 동적 GET으로 보고하며, 동일 출처 검사·실행별 비밀 지문 필터·저장된 JavaScript 거래 출처 검증은 유지한다. `.venv/bin/python -m pytest -q tests/test_api_inventory.py`에서 37건, `.venv/bin/python -m pytest -q tests/test_planner.py -k bola`에서 1건이 통과했고 변경 Python 파일의 `.venv/bin/ruff check`와 `git diff --check`도 통과했다. 이 회귀는 합성 캡처와 플래너 후보 추출만 검증한다. 함수 본문의 실제 의미, 인증 성공, 후보 실행, 실제 대상 재실행, 전체 API 범위 및 독립 구현 검토는 확인하지 않았다.

**독립 구현 검토 후 보정:** `ee88b0e`는 요청 호출과 무관한 배열의 `"GET"`, 템플릿 경로 쌍도 GET 후보로 승격할 수 있었다. 후보 인식과 미지원 동적 GET 진단을 모두 식별자 함수의 호출 인자 형태로 제한했다. 배열과 쉼표 표현식은 GET 후보나 플래너 후보가 되지 않고, 실제 호출 형태의 함수 보간은 계속 추출되는 합성 회귀를 추가했다. `.venv/bin/python -m pytest -q tests/test_api_inventory.py` 39건과 변경 Python 파일 Ruff가 통과했다. 이는 첫 독립 검토의 차단 지적을 반영한 결과이며 수정본의 독립 재검토나 실제 대상 검증을 뜻하지 않는다.

**두 번째 독립 검토 후 보정:** `8af937e`의 임의 식별자 호출 패턴은 `Array("GET", template)`와 `if ("GET", template)`까지 GET으로 승격했다. 저장된 `bank-idor-bola-a7f5e1c8`의 9개 실제 GET 객체 템플릿 호출은 모두 `Q`를 대상으로 하며, 같은 캡처에서 `Q`는 GET·POST 호출에 사용된다. 따라서 이 캡처에서 관찰한 `Q` 호출 형태에만 GET 승격을 제한했다. 배열 생성과 조건식은 무시하고, 다른 식별자 함수 대상의 GET 문자열은 GET·플래너 BOLA 후보로 승격하지 않고 부분 분석으로 남긴다. 다른 번들에서 `Q`가 다른 의미를 가질 가능성이나 다른 이름의 HTTP 헬퍼는 정적 패턴만으로 판별하지 못한다. 이 규칙은 대상별 실증 패턴의 보수적 범위이며 일반 JavaScript의 HTTP 의미를 증명하지 않는다. 합성 회귀와 저장된 캡처의 읽기 전용 재분석을 검증했으며 실제 대상 재실행과 수정본의 독립 재검토는 남아 있다.

**11월 26일 후속 — 빈 로그인 폼 검사 뒤 관찰된 활성화 버튼을 사용하지 않음:** `bank-idor-bola-8605bbc1`에서 플래너는 `/login`을 `prepare_e2e_body` inspect로 두 번 열었지만 두 번 모두 `form_activation_selector`를 생략했다. 두 결과는 입력칸 0개와 정확히 `로그인`인 버튼 1개를 보여줬다. JavaScript 인벤토리에는 `POST /auth/login/password` 후보가 있었는데 최종 중단 요약은 POST URL도 없다고 서술했다. 브라우저 로그인이나 교차 접근 요청은 실행되지 않았다. 플래너 지시와 BOLA 스킬에 빈 폼 뒤 관찰된 단일 로그인 컨트롤을 정확히 활성화한 재검사, 활성화된 폼의 입력·제출 셀렉터 확인 후 별도 라운드의 로그인, 이미 관찰한 POST URL 근거 보존을 명시했다. `prepare_e2e_body`는 활성화 선택자가 0개 또는 여러 컨트롤에 맞으면 클릭 전에 `form_activation` 오류와 매치 수를 반환한다. `.venv/bin/pytest -q tests/test_e2e_body_tool.py tests/test_prompts.py -k 'not live_local'` 42건과 변경 Python 파일 Ruff가 통과했다. 전체 선택에서 로컬 HTTP 서버를 여는 기존 1건은 샌드박스 포트 바인딩 거부로 실패했다. 실제 대상에서 모델이 정확한 버튼을 선택하는지와 후속 로그인의 성공은 아직 확인하지 않았다.

**11월 26일 후속 — 로그인 화면의 연속된 두 활성화 단계:** 기준 `74646ed`에서 inspect와 login은 서로 새 브라우저 문맥을 열며 활성화 선택자 하나만 받았다. 관찰된 첫 버튼 뒤 별도 탭이 나타나는 UI는 두 번째 inspect에서 첫 클릭을 재현할 수 없어 폼에 도달하지 못한다. 두 도구에 최대 세 개의 관찰된 선택자를 순서대로 전달하는 입력을 추가했다. 다단계 입력의 각 선택자는 표시를 기다린 뒤 유일성·표시·활성 상태를 확인하고, 클릭 뒤 출처를 확인한다. 단일 입력의 기존 오류 진단도 유지했다. `browser_login`은 제출 전 POST를 차단한다. 플래너와 BOLA 워커 지시에는 앞선 선택자 접두열을 다음 inspect와 로그인에 재사용하도록 명시했다. 가짜 브라우저 회귀에서 두 단계 뒤에만 폼이 보이는 경우, 혼합·잘못된 입력, 활성화 중 POST 차단, 출처 이탈 중단 및 기존 단일 선택자 오류를 확인했다. `uv run pytest -q tests/test_e2e_body_tool.py tests/test_browser_login.py tests/test_prompts.py -k 'not live_'` 90건과 변경 Python 파일 Ruff가 통과했다. 실제 대상 인증, 브라우저 비동기 렌더링 및 전체 스위트는 검증하지 않았다.

**11월 26일 후속 — 잘못 지정된 sessionStorage 키:** 실행 `bank-idor-bola-05c79549`의 로그인 POST 두 건은 HTTP 200을 받았지만 두 호출 모두 지정된 저장 키가 없어 인증 문맥을 만들지 못했다. 비공개 호출 인자와 관찰한 프런트엔드 JavaScript를 대조한 결과 `storage_key` 불일치가 확인됐다. `token_field`의 일치와 애플리케이션의 로그인 성공은 확인되지 않았다. `browser_login`은 제출 직전 브라우저의 sessionStorage 항목별 SHA-256 지문을 내부에서 기록하고, 승인된 POST 응답 이벤트와 2xx 상태를 확인한 뒤 지정 키를 우선 확인한다. 키가 없으면 지정한 필드에 비어 있지 않은 문자열이 있는 새로 생성되거나 변경된 JSON 객체가 유일하고 짧은 안정화 간격 뒤에도 그대로 유일할 때만 토큰을 비공개 인증 저장소로 인계한다. 지정 키의 값이 변경되지 않았거나 후보가 없거나 여러 개면 등록하지 않는다. 공개 진단에는 키·토큰·비밀번호 대신 후보 수와 상태만 남긴다. 플래너와 BOLA 스킬에는 키와 필드 둘 다 실제 JavaScript 쓰기 형태에서 확인하고 추측한 값으로 로그인 POST를 반복하지 않도록 추가했다. 이 인계는 계정 주체나 애플리케이션 성공을 독립적으로 증명하지 않는다. `tests/test_browser_login.py`의 합성 브라우저는 실제 SHA-256 대신 값의 동등성을 모사하며, 잘못된 키의 유일 후보, 모호성, 필드 부재, 이전 토큰 재사용, POST 실패, 늦게 생긴 두 번째 후보를 확인한다. `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run pytest -q tests/test_browser_login.py tests/test_prompts.py -k 'not live_'` 82건과 변경 Python 파일 Ruff가 통과했다. 로컬 브라우저 통합 테스트 3건도 별도 권한으로 통과했으며, 실제 대상 재실행과 전체 스위트는 하지 않았다.

**11월 26일 후속 — JavaScript 경로와 실행 경로 불일치:** 중단된 재검증 `bank-idor-bola-ed46a2f0`에서 로그인 두 건은 인증 문맥을 만들었지만 JavaScript 후보 `/accounts/{object}`와 검증기 원본 요청 `/api/accounts/{id}`가 일치하지 않아 후보 완료가 0건으로 남았다. 반복된 `REVIEW`는 진전으로 집계되어 같은 후보를 다시 선택할 수 있었다. 저장된 JavaScript에서 `Q → To → Yy → T0` 호출 연결과 `T0`의 `/api` 접두 처리를 확인했다. 인벤토리 작성기는 이 연결이 있는 **Q GET 템플릿만** 실제 경로 형태로 변환하고 기존 JavaScript 거래 ID를 출처로 유지한다. 검증기 거래 URL과 후보는 여전히 정확히 비교한다. 서로 다른 URL로 성공한 검증이 두 작업에서 반복되면 후보를 미완료 차단 상태로 남기며, 엔진은 같은 후보의 후속 작업을 건너뛴다. 중단 실행 DB와 워커 이벤트를 읽기 전용으로 다시 해석한 결과 9개 템플릿과 15개 성공 검증 중 5개 경로 계열이 정확한 URL·원본 거래 ID로 결합됐다. 이는 새 대상 요청이나 취약점 판정이 아니다. `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run --offline pytest -q tests/test_api_inventory.py tests/test_planner_defects.py`는 루프백 서버를 열 수 있는 환경에서 103건 통과했고, 변경 Python 파일 Ruff도 통과했다. 실제 대상 재실행과 전체 테스트 통과, BOLA 취약점 판정은 확인하지 않았다.

**11월 26일 후속 — 완성된 JSON 뒤 후행 문자로 플래너 중단:** `bank-idor-bola-961bcb84`의 21라운드에서 제공자는 세 차례 모두 HTTP 200과 정상 종료를 반환했지만 각 응답은 완성된 플래너 JSON 객체 뒤에 `]}`가 붙어 있었다. `parse_strict_json`은 `Extra data`로 세 응답을 거부했고, 기존 재시도 안내만으로는 회복되지 않았다. 원본 응답을 잘라서 수용하면 감사를 우회하므로 JSON 파싱·스키마·권한 검증은 그대로 둔다. 기본 OpenAI 공식 Responses 엔드포인트의 플래너에만 별도 클라이언트의 `text.format={"type":"json_object"}`를 요청한다. 워커 클라이언트와 알 수 없는 호환 제공자 및 주입 모델은 기존 방식이다. 플래너 도구를 제공하는 호출에는 어댑터의 기존 정책대로 형식 힌트를 넣지 않으며, 그 경우에도 로컬 엄격 검증이 후행 문자를 거부한다. 거부 재시도 지시에는 단일 JSON 객체와 닫는 중괄호 뒤 문자 금지를 명시한다. 미지정 `max_output_tokens`는 플래너와 워커 모두 요청에서 생략하고, 명시값과 단계 예산은 변경하지 않는다. 이 형식은 [OpenAI Responses 구조화 출력 문서](https://developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses)의 JSON 모드이며, 업무 스키마 충족은 기존 로컬 검증기가 책임진다. 합성 모델·요청 생성 회귀에서 기본 CLI의 매니저 조립 경로, 제공자 범위, 캡처 가능성, 워커 비적용, 후행 `]}` 거부와 재시도를 확인했다. `UV_CACHE_DIR=/private/tmp/uv-bola-fix uv run --offline pytest -q tests/test_model_responses.py tests/test_planner_round_diagnostics.py` 55건과 변경 Python 파일 Ruff가 통과했다. 확장 `tests/test_backend_e2e.py`의 루프백 서버 사례는 샌드박스 소켓 바인딩 금지로 실패했다. 실제 제공자 재실행, 도구를 포함한 호출의 출력 형식 보장, 전체 스위트는 확인하지 않았다.

## 2. 입력 계약: 생성자가 허용한 값을 다음 단계가 거부했다

| 확인 시점 | 증상과 원인 | 수정 및 확인 범위 |
|---|---|---|
| 11월 17일 | 공급자가 JSON을 Markdown 코드 블록으로 감싸 반환해 플래너 파서가 첫 문자에서 거부했다. 진단 실행에서 응답은 비어 있지 않았고 토큰 한도에서 잘리지도 않았다. | 도구 없는 플래너 요청에만 JSON 응답 형식을 지정했다. 이후 관찰한 실행은 3라운드를 완료했다. 파서 자체의 검증을 느슨하게 하지는 않았다. [실행 진단](backend-implementation-review.md#follow-up-diagnosis-live-evidence-and-offline-leak-fix) |
| 11월 20일 · PLAN-005 | 플래너가 쿼리 문자열을 포함한 권한 URL을 생성했다. 결정 스키마는 받았지만 승인 게이트는 거부했고, 실행은 후속 작업 전에 중단됐다. | **원기록상 미해결.** 프롬프트에 URL 형식은 명시했지만, 잘못된 결정을 조기에 검출하고 수정할 기회를 주는지까지 검증한 기록은 없다. [PLAN-005](iterative-engine-report.md#plan-005--planner-emits-a-query-bearing-permission-url-that-the-gate-rejects) |
| 11월 24일 · `84e4d97` | 보고 예제가 저장된 인용 메타데이터 `quote_span`을 `EvidenceSnapshot` 생성자 인자처럼 읽어 복원에 실패했다. | 예제의 읽기 경로를 수정했다. 아래의 증거 연결 회귀와 별개다. [회귀 조사: 영향과 검증 범위](../evidence-management/verification/auth-context-evidence-link-regression.md#영향과-검증-범위) |

## 3. 증거 연결: 같은 거래인지 누가 어떻게 확인하는가

| 확인 시점 | 증상과 원인 | 수정 및 확인 범위 |
|---|---|---|
| 11월 17일 통합 검토 · PLAN-002 | 다음 라운드의 워커가 앞선 거래를 조회하면 워커 로컬 저장소에 없어 `unknown transaction_id`가 났다. Spark 실행 요약에는 23회가 기록됐다. | 같은 실행의 영구 저장소에서 범위를 확인해 읽고, 새 거래가 아닌 참조 사본으로 표시한다. 보고서 작성기가 출처를 재검증한다. 교차 실행 거부까지 오프라인 확인했다. [PLAN-002](iterative-engine-report.md#plan-002--no-cross-worker-transaction-continuity) |
| 11월 23일 검토 → 24일 원인 확인 · `cbeca5a` | 감사 이벤트 기록기만 인증 ID를 마스킹해 보고서가 같은 요청의 거래·브라우저 관찰을 연결하지 못했다. 연결·판정 테스트 9건이 실패했고 일부는 예상 `PASS`·`FAIL` 대신 `REVIEW`였다. | 기록기가 실행 범위가 있는 불투명 참조를 남기고 보고서가 이를 대조한다. `[masked]`끼리 같다는 이유로 승인하지 않는다. **실패한 테스트 9건이 실제 보고서 9건의 오판을 뜻하지 않는다.** |
| 11월 24일 · 첫 수정 후보 | 참조 비교를 고치자 2건만 복구됐다. 나머지 7건은 관찰 도구가 해시한 거래 표현과 보고서가 읽은 공개 거래 표현이 달랐다. 별도 공통 모듈 도입으로 의존성 검사도 5건 실패했다. | 공개 거래 생성과 해시 계산을 기존 `redaction.py`로 모았다. 저장된 공개 레코드를 그대로 검증하며 해시 검사를 생략하지 않는다. |
| 11월 24일 · `b224d6a` → `71ab8e4` | 워커 B의 참조 사본을 저장하며 이미 발급된 `context_ref`가 지워져 정상 사본도 거부됐다. 별도로 저장소 호출 경로에 따라 같은 거래의 범위가 달라지거나 빈 범위가 조용히 받아들여지는 계약 결함이 있었다. | 사본은 A의 참조를 보존하고 `TrafficReporter`가 원본과 정확히 대조한다. 새 거래는 `TransactionStore`가 범위를 명시하며 잘못된 값은 쓰기 전에 거부한다. 후속 계약 변경의 관련 테스트 163개가 독립 재실행에서도 통과했다. |

근거: [첫 검토와 당시 미해결 범위](../evidence-management/verification/evidence-stage1-review-fix-results.md) · [버전별 실패 지점·저장 및 검증 주체·후속 시험](../evidence-management/verification/auth-context-evidence-link-regression.md). 레거시 조회·마이그레이션은 수정 완료가 아니라 사전 알파 범위에서 제외한 항목이다.

### 11월 26일 — blind 평가 결과만으로는 표본 누락 원인을 구별할 수 없다

기준 `d98dd2c`. 사용자와 Claude의 독립 검토를 소스에 대조했다. blind 평가기는 입력 레코드 수가 12가 아니면 `REVIEW`와 `BOOLEAN_BLIND_SQLI_INSUFFICIENT_OR_CONFLICTING_EVIDENCE`를 반환한다. 설명에는 필요한 표본 수가 나오지만 왜 누락됐는지는 나오지 않는다(`src/base_harness/tools/builtin/sqli/blind_sqli.py:240–247,275–281`). `tests/test_blind_sqli.py:247–273`의 누락 사례는 고정 표본 하나를 제거하고 판정값만 검사한다. 이는 일반 SQLi 평가기의 `INCOMPLETE_TEST`와 다른 경로다.

| 미검증 항목 | 확인 기준 |
|---|---|
| 실제로 생략된 호출과 기록된 거래 | 같은 실행에서 시도한 호출을 가드 이벤트 및 거래 기록과 대조한다. 가드로 생략한 호출에 `repeated_call` 이벤트가 있고 해당 거래가 없는지 확인한다. 생략·수집 건수는 아직 관찰하지 않았다. |
| 최종 보고서의 누락 원인 보존 | 워커 루프가 생성한 가드 이벤트, 워커에 전달한 `status=skipped` 사유, 운영자가 읽는 게시 보고서를 대조한다. 평가 결과의 한계만으로 보고서에서도 사유가 사라졌다고 단정하지 않는다. |

짝 사례에서는 **수집과 판정을 따로 검증**한다. 누락 사례의 평가 입력은 실제 기록된 거래와 대조한다. 완전한 고정 사례는 예정된 거래가 모두 기록됐는지 먼저 확인하고, 판정은 표본 수가 아니라 사전에 정한 증거와 대조한다. 두 사례 모두 이번 정적 검토에서 실행하지 않았다.

**독립된 문구 결함:** `src/base_harness/app.py:952–954`는 모든 스캔 과제의 중복 보고 경고에 특정 도구를 지목한다. 필요한 규칙은 같은 `check`·`target`에 이미 기록된 finding을 중복 기록하지 않는 것이다. **미수정.** `prompts/tools/sqli/verdict.md`의 명령형 `Set repeat_call_limit >= 7`은 워커가 변경할 수 없는 실행 설정을 워커에게 지시했다. 11월 26일 `63f6e6b`에서 "run-plan 설정 요구치(워커가 변경 불가) + 가드로 수집이 막힌 경우 워커의 보고 책임"으로 분리했고 회귀 테스트(`test_prompts.py::test_repeat_call_limit_wording_separates_run_plan_owner_from_worker`, 수정 전 실패·수정 후 통과)로 고정했다.

### 11월 26일 오후 — 일반 SQLi 검증에서 전체 시도 이력과 고정 판정 표본의 범위가 충돌함

기준 `3b5c4e6`. 실실행 `bank-sqli-6cc02b90`은 로그인에 성공해 인증 문맥으로 HTTP 요청을 수행했지만, 공개 finding 14건은 모두 `REVIEW`였다. 일반 검증기는 같은 워커·엔드포인트의 **모든** HTTP 시도를 수집 순서대로 요구하고(`src/base_harness/tools/builtin/sqli/__init__.py:60–71`), 평가기는 정확히 계획된 9건만 판정한다(`:150–151`). 사전 탐색 요청과 계획 표본이 한 이력에 섞이면 일부 제출은 거부되고 전체 제출은 `INCOMPLETE_TEST`가 된다. 앞의 blind 표본 누락 항목과 다른 계약 결함이다.

- 모델의 `sqli_verify` 요청 32건 중 11건은 전체 시도 누락·순서 오류, 6건은 유효한 응답 증거 참조 부족으로 거부됐다. 평가에 도달한 13건은 9건 초과 11건과 응답 계약 불일치 2건으로 나뉜다. 마지막 2건(모델 교환 seq 276·277)은 각각 `sqli_notices_keyword`·`sqli_faqs_keyword` 워커의 31번째 도구 요청으로, `max_tool_calls=30` 가드 뒤 `tool_call`·`tool_result` 없이 끝났다. 검증기가 실행됐거나 결과가 모델에게 전달된 호출로 세지 않는다.
- 일반 검증기에는 계획 또는 후보당 finding을 한 번만 기록하는 가드가 없다. `sqli_notices_keyword` 한 워커에서 REVIEW 6건이 기록됐다. 공개 14건은 검증기가 기록한 REVIEW 13건과 `report_finding`이 기록한 REVIEW 1건이며, 취약점 14개가 아니다.
- **미해결·설계 검토만:** Claude가 불변 계획 범위와 발급 시점 커서, 계획 이후 모든 시도·실패 보존, 추가 표본의 별도 REVIEW, 중복 finding 방지, 탐색·증명 워커 분리를 제안했다. 계획 이전의 의심스러운 시도를 임의로 제외하거나 다른 계획으로 같은 후보를 재검사해 모순된 증거를 숨기지 않는 규칙이 필요하다. 기준 커밋과 설계 제안은 구현 승인이나 실환경 재검증이 아니다. 인수 기준은 계획 전 탐색 1건+계획 9건이 정확한 판정 범위에 도달하고, 계획 후 추가·실패 시도는 누락 없이 REVIEW가 되며, 다른 실행 ID·재호출·중복 기록은 거부되는 것이다.

### 11월 26일 오후 — 일반 SQLi 검증기의 응답 계약이 대상 API와 다르다

같은 실행의 `sqli_notices_clean`·`sqli_notices_final`은 각각 정확히 9건을 모았지만, 정상 응답이 `rows`가 아닌 `items` 배열이라 `INCOMPLETE_TEST`/"비어 있지 않은 rows 필요"를 기록했다(`src/base_harness/tools/builtin/sqli/__init__.py:198–200`). 변조 응답은 HTTP 400과 앱 코드 `SQL_QUERY_FAILED`였으며, 이 코드만으로 SQLite 파서 오류나 SQLi를 입증할 수 없다. 현재 프로필의 제한된 응답 형식(`:201–220`)을 이번 응답에 맞춰 느슨하게 바꾸면 FAIL 또는 PASS를 잘못 만들 수 있다.

플래너·워커 문구에는 할당 전 프로필 계약 확인과 불일치 시 동일 프로필 재할당 금지를 추가했다(`fc9d432`; `test_sqli_profile_contract_and_endpoint_sample_rules_present` 통과). **검증기 코드의 적용성 분류와 수정 후 실제 모델 동작은 미검증**이다. 설계 인수 기준은 `items`·앱 오류 사례를 별도 `PROFILE_CONTRACT_MISMATCH` REVIEW로 기록하고, 기존 `rows`+고정 SQLite 오류 사례의 FAIL 및 정상 거부 사례의 제한적 PASS를 보존하는 것이다. 다른 기법의 FAIL은 자체 계획·원본 거래 또는 출처가 검증되는 서버 측 실행 근거로 입증해야 한다.

목표 정산 문제도 독립적이다. 이 실험의 `criteria.rules`는 빈 배열이어서 게시 판정은 `criteria_unspecified`/`incomplete`였다. Claude의 설계 검토는 인증 상태와 결정형 SQLi 검증 결과를 모델 설명이 아닌 실행 증거에서 생산하는 기준 확장을 제안했다. 다만 후보 하나의 PASS/FAIL만으로 전체 인증 범위가 완료됐다고 판정하지 않도록, 관찰된 후보와 미검사 범위의 종료 조건을 먼저 정해야 한다. 공유 생산자·열거형을 바꾸는 구현은 계약 변경 절차와 별도 구현 검토가 필요하다.

### 11월 26일 오후 — `profile_id` 누락이 `general`로 조용히 기본값 처리되어 SQLi 과제에서 스킬과 sqlmap 도구가 빠진다

기준 `3b5c4e6`. 실실행 `bank-sqli-6cc02b90`의 플래너 결정 원문과 워커 요청 본문을 대조했다(`private/model_exchanges.sqlite3`). SQLi 과제 6개 중 3개(keyword·faqs·final)는 `profile_id="sqli_proof"`를 위임해 워커 시스템 프롬프트에 `skills/sqli-prove/SKILL.md`가 첨부되고 `sqlmap_sqli_scan`이 도구로 제시됐다(76 attempts). 나머지 4개(clean·nonempty_baseline·sqlmap·record_review)는 결정 JSON에서 `profile_id`가 빠져 파서 기본값 `general`로 실행됐고(`src/base_harness/planner/iterative.py:846`) 스킬이 첨부되지 않았다.

- `sqli_notices_sqlmap` 과제는 이름이 "SQLi proof via sqlmap_sqli_scan"이고 플래너 자신이 지시에 "You are a sqli_proof-profile worker"라 썼으면서 프로필을 위임하지 않았다. 도구 스냅샷은 `http_request`·`report_finding`뿐이었고, `sqlmap_sqli_scan`은 `sqli_proof` 워커에만 결합되므로(`src/base_harness/app.py:623`) 해당 의도에는 도구 자체가 존재하지 않았다. sqlmap 미호출은 모델 선택이 아니라 도구 부재다. 제시됐던 3개 의도(76 attempts)에서의 0회 호출은 별건 미결이다.
- `blind_sqli_plan`·`blind_sqli_verify`는 375 attempts 어느 도구 목록에도 등장하지 않았다. 프로필 허용 집합에는 있으나(`profiles/workers/sqli_proof.json`) 스냅샷은 플래너가 지정한 도구 이름 ∩ 프로필 허용 집합이고(`worker_profiles.py:43–46`) 플래너가 한 번도 요청하지 않았다. `tools: []` 위임은 이 경로에서 허용 집합 전체를 주지 않는다(빈 목록이 그대로 필터를 통과한다).
- 프롬프트 로드 계약 자체는 유지됐다: 워커 요청 351건 전부에 `tools/sqli` 4블록이 포함됐고, 플래너 결정 23건 전부에 `planner/sqli_guidance.md`가 포함됐다(finalize 미포함은 설계상 고정).

수정 범위: 플래너 SQLi 지침에 "라이브 SQLi 과제는 `profile_id` 위임 + 필요 도구 이름을 함께 지정해야 하며, 누락 시 general로 실행돼 스킬과 sqlmap 결합이 빠진다. Boolean blind 경로는 blind 도구 이름을 tools에 포함한다"를 추가하고 회귀 테스트로 고정했다(`ed30ef5`, `test_prompts.py::test_live_sqli_tasks_delegate_profile_and_name_blind_tools`,Codex 워커 작성·코디네이터 재검증: 수정 전 실패·수정 후 통과, `test_prompts.py` 32건 통과). `profile_id` 누락 기본값 자체를 바꾸는 코드 수정은 계약 변경 절차가 필요하므로 이번 범위가 아니다.

| 미수정·미검증 항목 | 내용 |
|---|---|
| 기본값 general 유지 | 파서가 누락 시 `general`로 기본값 처리하는 동작은 계속된다. 경고·거부 여부는 계약 변경 항목이다. |
| 제시 3건의 sqlmap 0회 원인 | 76 attempts에 제시됐지만 호출 0회. 모델 판단 근거 기록은 없다. |
| blind 도구 미요청 원인 | 플래너가 blind 도구 이름을 지정한 사례가 없다. 프롬프트 지침 부재인지 모델 선택인지 미확인이다. |

## 4. 정보 공개: 내부 진단과 공개 보고서는 독자가 다르다

| 확인 시점 | 증상과 원인 | 수정 및 확인 범위 |
|---|---|---|
| 11월 17일 | 워커 모델이 HTTP 도구 출력의 합성 쿠키 값을 보고서 문장에 옮겼다. 다중 라운드 실행 자체는 성공했지만 출력 보호까지 성공한 것은 아니었다. | 모델에 전달되는 출력과 보고서 경계에서 보호하도록 수정했다. 합성 값의 노출은 실제 관찰했고, 수정은 오프라인에서 확인했다. 실제 사용자 쿠키 유출이나 수정 후 실환경 검증을 의미하지 않는다. [노출 진단 및 검증](backend-implementation-review.md#follow-up-diagnosis-live-evidence-and-offline-leak-fix) |
| 11월 23일 | 공개 출력을 정제하는 과정에서 로컬 스캔 JSON의 `run.log_path`까지 빠졌다. 운영자가 자기 실행의 로그를 찾아야 하는 용도와 외부 독자에게 내부 경로를 숨기는 용도가 충돌했다. | 로컬 보고서에는 경로를 복구하고 공개 JSON에서는 제거되는지 따로 검증했다. 이 수정만으로 브라우저 관찰 연결까지 복구되지는 않았다. [1단계 후속 회귀](../evidence-management/verification/evidence-stage1-review-fix-results.md) |

## 5. 감사 저장소와 내보내기: 읽지 못한 자료를 ‘없음’으로 보고하지 않는다

아래 날짜는 모두 11월 23일 검토 기록이다. 운영 장애 건수가 아니라 합성 저장소로 재현했거나 독립 검토에서 확인한 설계 문제다.

| 확인 시각(KST) | 혼동하거나 놓친 상태 | 수정·검증 |
|---|---|---|
| 11:46 → 13:44 | 감사 조회 중 안정된 SQLite 사본을 얻지 못한 상태는 정상적으로 검색해서 0건인 상태와 다르다. 쓰기 중 저널이 바뀌면 사본의 일관성도 보장할 수 없다. | API는 사용 중이면 503, 읽을 수 없으면 500, 정상 빈 저장소만 0건으로 구분한다. 보고서도 미검색을 표시한다. 포화 쓰기 중 503, 종료 직후 200을 관찰했다. [읽기 상태](../evidence-management/verification/evidence-stage2a-review-fix-results.md) · [저널·포화 시험](../evidence-management/verification/evidence-stage2a-r2-r1-results.md) |
| 14:22 → 14:34 | 리비전 번호가 이력에 등록됐다는 사실과 본문을 열어 읽을 수 있다는 사실을 목록 응답에서 혼동할 수 있었다. | 목록 작성기는 등록 여부만 확인하고 본문 미검사를 `readable=null`로 표시한다. 본문을 쓸 클라이언트는 개별 GET 결과를 확인한다. [조회 계약과 비용 검증](../evidence-management/verification/evidence-stage2b-followup-results.md) |
| 14:54 → 15:04 | 내보내기의 정상 결과만 확인하면 큰 입력을 파싱하기 전의 비용과 게시 도중 중단된 경우가 검증되지 않는다. | 열린 파일 기준으로 읽기 전 크기를 제한하고, 중단 후 복구를 별도로 검증했다. 운영 중 자원 고갈을 관찰했다는 기록은 아니다. [독립 검토](../evidence-management/verification/evidence-implementation-review-stage3.md) · [입력 상한·복구 시험](../evidence-management/verification/evidence-stage3-export-limits-results.md) |

### 11월 24일 — 원래 실행 폴더 없이 게시된 보고서를 확인하기 어려웠다

목표 미달성 실행이 `achieved`로 표시된 원인을 조사할 때, 운영자는 라운드별 이벤트 JSONL의 마지막 결정과 별도 JSON 보고서의 미완료 작업을 직접 대조해야 했다. 트래픽 DB만 복사해서는 어느 리비전이 최신인지, 당시 어떤 보고서가 게시됐는지 확인할 수 없었다. 파일이 실제로 유실됐다는 사례가 아니라 **조사와 재조회가 원래 디렉터리 구성에 의존한 설계 문제**다.

이 때문에 읽기 전용 [`run-db` CLI](../api/run-db-cli.md)를 만들었다(`7806e9f`). 보고서 게시자가 공개 리비전의 JSON·Markdown 바이트를 실행 DB에 저장하면, 운영자는 종료된 DB 또는 일관된 백업 사본 하나로 종료 사유·목표 판정·라운드별 이벤트·리비전을 조회한다. `export`는 현재 코드로 보고서를 다시 생성하지 않고 **당시 게시된 바이트**를 반환한다. 따라서 이 도구는 과거의 잘못된 판정을 조사할 수 있게 하지만, 그 판정 자체를 고치지는 않는다.

커밋 대상만 분리해 합성 DB로 실행한 CLI 테스트 13개가 통과했다. 게시 바이트 일치, 조회 시 무변경, SQLite 보조 파일이 남은 사본의 조회 거부를 확인했다. 이 결과는 실제 엔진의 모든 저장 경로나 재시작 후 API 조회까지 검증했다는 뜻은 아니다.

### 11월 25일 — 복원 직후 보고서 발행과 재검증 이력의 실행 ID 검사

기준 `fc5b7bc`와 플래너 진단 변경이 있는 작업 트리에서 Claude의 독립 원인 분석과 호출 순서 제안을 대조했다. 보고 예제와 Harness의 보고서 갱신 경로는 SQLite 백업을 `DELETE` 모드로 복원한 뒤 읽기 스냅샷을 고정하기 전에 아카이브를 초기화한다. 단독 예제는 수정 전 `TrafficStoreBusy`로 종료했고, HTTP 보고서의 첫 갱신은 200으로 응답하면서 검색 상태를 `busy`로 기록했다. 수정 후 첫 갱신은 `available`을 반환하고, 고정 입력의 거래 `tx-a`, 필드 `/response/status`, 인용 `200`을 게시했다. 쌍을 이룬 거부 사례는 스냅샷 고정 뒤 다른 연결에서 커밋한 거래는 보존하고 새 리비전 없이 `snapshot_unavailable`을 반환했다.

재검증 이력 조회자는 저장된 실행 ID를 요청의 기대값과 대조한다. 실행 ID 불일치를 `RevalidationError`와 `run_id` 문구로 알리고, 아카이브 버전 오류의 `version` 진단을 보존했다. 잘못된 실행의 재검증 기록이 거부되면 DB와 메모리의 이력이 그대로이고, 같은 실행의 기록은 한 건 추가되는 것을 합성 HTTP 응답으로 확인했다. 증거 보존 테스트는 게시된 JSON과 Markdown을 별도 위치의 닫힌 SQLite 백업에서 바이트 단위로 대조했고, 허용된 증거 참조와 변조된 참조의 422 응답을 확인했다.

Linux에서 Python 3.12.14, SQLite 3.53.1, pytest 9.2.0으로 다음 명령을 실행했다. 합성 SQLite, 모의 HTTP 전송 및 루프백 관리 서버를 사용했다.

```sh
uv run --offline python -m pytest -p no:cacheprovider \
  tests/test_architecture.py tests/test_cross_worker_traffic.py \
  tests/test_examples.py::test_reporter_workflow_on_an_existing_run \
  tests/test_evidence_output_boundaries.py tests/test_original_preservation.py \
  tests/test_reporter_workflow.py tests/test_revalidation.py \
  tests/test_traffic_audit_wait_reasons.py \
  tests/test_server.py::test_tampered_export_path_and_secret_error_redaction_and_connection_bounds \
  tests/test_planner_round_diagnostics.py
```

- 177건 통과, 2건 실패. `test_report_busy_raised_mid_read_keeps_reason[journal]`은 계속 200을 기대한다. 별도 합성 확인에서 503 `traffic_store_busy`, `rollback_journal_present`, `consult_store_owner`와 DB·저널 해시 및 이전 리비전 보존을 관찰했다. HTTP 계약 결정이 남아 있다.
- `test_audit_expired_private_copy_budget`은 제거된 `traffic.store.time`을 대체하려다가 실패한다. 분리한 `fc5b7bc` 사본에서 같은 실패를 확인했다. 이번 원인 분석 목록 밖의 사례다.
- 전체 스위트와 실제 공급자·대상은 검증 범위 밖이었다. Claude의 원인 분석과 설계 제안은 구현 검토와 별개이며, 독립 구현 검토가 남아 있다.

**후속 — 사설 WAL 사본의 기한 시험.** SQLite 공용 헬퍼를 추출한 뒤 기한 계산, 복사 중 시각 확인과 재시도 대기가 모두 `sqlite_snapshot.time`을 사용한다. 시험에서 그 모듈의 시계만 대체했다. 위와 같은 환경에서 `uv run --offline python -m pytest -p no:cacheprovider tests/test_reporter_workflow.py::test_audit_expired_private_copy_budget`로 수정 전 `AttributeError` 1건, 수정 후 1건 통과를 확인했다. 복사 도중 기한이 지나면 HTTP 503 `traffic_store_busy`를 반환하고, 재시도 대기 호출 없이 원본 DB와 보조 파일의 바이트를 보존하며 임시 사본을 정리한다.

```sh
uv run --offline python -m pytest -p no:cacheprovider \
  tests/test_reporter_workflow.py tests/test_traffic_page_snapshots.py \
  tests/test_traffic_audit_wait_reasons.py \
  -k 'not (test_report_busy_raised_mid_read_keeps_reason and journal)'
```

합성 저장소와 루프백 관리 서버에서 72건 통과, 계약 결정이 남은 저널 사례 1건 제외. 후속 독립 구현 검토에서 Claude는 보고서·재검증 수정과 기한 시험을 승인했다. 저널 사례는 승인 범위 밖이며 통과로 세지 않는다.

## 6. 테스트 자체의 결함과 재현 조건

- **11월 24일 — 브라우저 격리 테스트의 오탐.** Chrome 실행 실패 후 Chromium으로 대체할 때 테스트가 실패한 시도도 브라우저 한 개로 셌다. 제품에서 로그인 브라우저 두 개가 열린 사건이 아니다. 성공적으로 반환된 인스턴스만 기록하고 로그인용과 캡처용이 서로 다른지 검증하도록 고쳤다. [원인과 재검증](../evidence-management/verification/auth-context-evidence-link-regression.md#마지막-실패-브라우저-실행-시도와-생성된-인스턴스의-혼동)
- **11월 24일 — 작업 트리가 다른 테스트 결과.** 1,614개 통과·12개 실패 보고 이후 확인한 셸은 `0969ad7` 보존 작업 트리였고, 그 셸의 기본 Python은 패키지를 불러오지 못했다. 앞선 pytest가 불러온 소스는 확인되지 않았다. `81c077d`의 `src`와 인터프리터를 지정한 리비전 내보내기 모듈은 10개 모두 통과했다. 따라서 12건을 병합본 결함으로 등록하거나 이 결과만으로 전체 통과라고 쓰지 않는다.
- **11월 25일 — 연결 상한 테스트의 순서 경합.** 서버는 응답 전송 뒤 핸들러가 끝날 때 연결 슬롯을 반환한다. 경로·마스킹 검사는 기본 서버에서 실행하고, 상한 검사는 별도 서버에서 유휴 연결의 슬롯 점유를 확인한 뒤 두 번째 연결을 연다. 수정된 테스트를 `uv run --offline python`에서 매번 새 임시 디렉터리로 직접 200회 호출했다. 실패는 0회였고, 매회 상한 1에서 503 `too_many_connections`, 상한 2에서 200을 확인했다.

새 사건은 해당 주제의 끝에 추가한다. **어떤 버전에서 누가 무엇을 관찰했는지**, 수정 후 **어떤 조건에서 무엇을 다시 확인했는지**를 구분한다. 원인을 아직 모르면 증상만 남기고, 후속 검증이 생기면 원래 기록에 연결한다.
