# 설계 결함과 버그 기록
작성 일시: 2026-11-24 14:15 KST (UTC+09:00)
수정 일시: 2026-12-14 09:27 KST (UTC+09:00)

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


### 12월 2일 — 소유자 사이트 점검이 진척 없이 끝나고 포기한 종료가 `achieved`로 기록됨

근거 기록은 `runs/experiments/bank-file-download/bank-file-download-ef2a2bd5/`(2026-11-24 16:24, 읽기 전용 대조)다. 계획기가 작업마다 `max_tool_calls` 1~10, `max_steps` 2~12를 정해 작업 15개 중 11개가 예산으로 끊겼고, 워커는 8,000자 창의 `http_extract part=body`를 55번 불러 JS 번들을 순서대로 읽었다. 끊긴 워커의 요약이 비어 계획기는 같은 번들 조사를 11라운드 반복한 뒤 "진입점을 찾지 못했다"는 사유로 `complete`했고 보고서는 `planner_completed`/`achieved`였다.

- **원인:** (1) `RunConstraints.min_intent_*` 하한은 결정 검증(`planner/iterative.py`의 intent 재구성)에서 이미 적용되지만 기본값이 0이었다. (2) `http_extract`에는 문맥 없는 `regex`만 있었고 백트래킹 방어가 없었다. (3) 예산 중단 후 도구 없는 마무리 호출은 기준 `e8218bf`에서 엔진 워커에 켜졌지만, 기록 당시에는 꺼져 있었다. 또 `82a198e`가 `run-report.md` 작업별 요약에서 워커 요약 문장을 제거했다. (4) 기록된 실행은 정산 원장 도입(`82a198e`) 전 코드로 만들어져 `settlement`가 없다. 현재 코드에서는 기준이 없으면 `criteria_unspecified`/`incomplete`로 정산한다. 다만 기계 기준이 충족된 뒤 계획기가 `proposed_outcome=incomplete`로 포기해도 정산은 이 값을 읽지 않아 `achieved`가 될 수 있었다.
- **수정(미커밋 작업 트리):** (1) 기본 하한을 8단계·16호출로 올렸다. 실험 설정에서 생략하면 `loop.max_*`로 낮추고, 명시한 값이 루프 한도를 넘을 때만 거부한다. 배정량은 계속 전체 잔여 예산으로 제한한다. (2) `http_extract part=search`를 추가했다. 기본은 부분 문자열이고 `regex=true`로 정규식을 쓴다. 일치 최대 20개, 문맥 최대 400자, 전체 출력 8,000자 이하로 제한하며, 역참조와 중첩 무한 반복은 거부한다. 정규식은 2초 제한의 별도 인터프리터에서 실행하고, 기존 `part=regex`도 같은 경로를 쓴다. (3) 마무리 요청에 남은 일과 다음 단계를 추가하고, `run-report.md` 작업별 요약에 워커 마지막 문장 400자를 다시 표시한다. (4) `SettlementStore.settle(planner_outcome=…)`가 계획기의 명시적 `incomplete`를 받아 완료 판정만 `incomplete`(사유 `planner_reported_incomplete`)로 낮춘다. `achieved`는 판정을 올리지 않는다. `run-report.json`의 `planner_terminal`과 `run-report.md`의 계획기 종료 결정·사유·요약에 계획기 종료 결정을 기록한다.
- **검증:** Linux, Python 3.12, `.venv/bin/python -m pytest -q -p no:cacheprovider`. 수정 전 작업 트리 사본에서는 5,129건 수집, 18건 실패였다. 수정 후에는 5,148건 수집, 17건 실패였으며 실패는 모두 수정 전 사본에서도 실패한 노드다. 추가 테스트는 `tests/test_planner.py`, `tests/test_experiment.py`, `tests/test_http_tools.py`, `tests/test_loop.py`, `tests/test_exports.py`, `tests/test_objective_settlement.py`(실제 SQLite 정산과 엔진·보고서 짝 사례)에 있다. 기본 하한 때문에 기존 가정이 바뀐 `tests/test_engine.py`(총예산 확대)와 `tests/test_planner.py`의 BOLA 목록 최소치 사례(하한 0 명시)를 고쳤다.
- **미검증·미결정:** 실제 제공자·대상 실행은 하지 않았다. 계획기의 `complete`가 `proposed_outcome`을 생략하면 기존처럼 기계 기준만 따른다(12월 3일 사용자 결정 2 로 필수화했다. 아래 `required_work` 항목의 "필수 결과 제안" 참조). 필수 필드로 바꾸면 스크립트 계획기를 쓰는 기존 테스트 약 100건이 깨져 보류했다. 판정 경로 변경에 대한 Claude 독립 설계·구현 검토는 아직 하지 않았다.

### 12월 2일 — capture_graph를 인자만 바꿔 라운드 도구 예산 끝까지 다시 읽음

근거는 읽기 전용 조사(task_f8e4e5379b23)의 스크립트 모델 재현이다. 사용자가 실제로 겪은 실행 기록은 찾지 못했다. `runs/`의 기록은 모두 이 도구가 생기기 전 것이다.

- **원인:** `62e0ca5`(11-25 14:52)가 `capture_graph`를 모든 반복 실행의 기본 플래너 도구로 켰는데, 플래너 루프의 반복 방지는 `max_planner_tool_calls_per_round` 하나뿐이었다. 콜드 DB의 빈 그래프를 같은 인자로 예산 끝까지 다시 읽고 라운드가 `planner_error`로 실패했다. 이후 `fb131ab`(출력에 status), `0112b6e`·`6830089`(종료 규칙 프롬프트), `1d4b035`(도구의 `exhausted_generation`과 루프의 결정 강제), `90fc4d2`(opt-in 전환)가 콜드 스타트 경로를 막았다.
- **남은 구멍(수정 전 HEAD `fff1665`, `Planner.decide`, 단계/호출 100/100):** 반복 판정이 직전 호출 하나의 인자만 비교했고, 소진 표시는 성공한 빈 페이지에만 걸렸다. H1 오류(unavailable)에서 limit 순환, H1c 오류에서 두 인자 번갈아, H2 기록 1건 페이지에서 `{after:0,limit:5}`/`{after:0,limit:4}` 번갈아, H2b `{}`/`{"after":0}` 번갈아는 각각 실제 실행 99회, H2c(30/20 설정)는 20회였다.
- **수정(미커밋 작업 트리):** 사용자 설계 결정에 따라 플래너의 결정을 강제하지 않고 그 도구만 라운드의 남은 단계에서 회수한다(`src/base_harness/planner/iterative.py` `run_planner_conversation`, `_CaptureGraphWithdrawal`). 회수 조건은 성공한 빈 결과 또는 `already_exhausted`(`empty_result`), 이 라운드에서 이미 받은 위치(`after`, 기본 0, `limit` 무시)의 재요청(`already_read`), 실패한 읽기(`tool_error`)다. 회수된 호출은 실행하지 않고 건너뛴 결과로 닫으며, 사유를 한 번 알리고 `guard` 이벤트(`kind=planner_tool_withdrawn`, `name`, `reason`)로 남긴다. 다른 플래너 도구는 계속 제공한다. 남은 도구가 없으면 기존처럼 결정만 받는다. 회수된 도구를 두 번 요청하면 남은 단계를 쓰지 않고 `planner_error`로 끝낸다(독립 검토 뒤 아래 "검토 반영"으로 바뀜). 회수 상태는 라운드 지역이며 다음 라운드에는 도구를 다시 제공한다. 마지막 단계 예약과 도구 호출 예산 처리는 그대로다.
- **`tool_choice=none` 분기:** 남은 도구가 없을 때는 원래 도구 목록과 `tool_choice=none`을 유지해 캐시 접두부를 보존한다. 일부만 회수할 때는 `tool_choice`로 도구 하나만 막을 수 없으므로 목록에서 뺀다. 이 경우 그 라운드의 남은 단계는 도구 목록이 달라져 캐시 접두부가 한 번 갈린다. 다음 라운드 첫 단계는 원래 목록으로 돌아온다.
- **검증:** Linux, Python 3.12, `.venv/bin/python -m pytest -q -p no:cacheprovider -rf`, 5,228건 수집, 17건 실패다. 17건은 모두 수정 전 `iterative.py`와 `capture_graph.md`로 되돌린 상태에서도 같은 노드로 실패했다(구조 의존성·공개 보고서·UI PDF 경계 문자열 등, 이번 변경과 무관). `tests/test_planner.py`에 H1·H1c·H2·H2b·H2c 각각의 실제 실행 1회(도구가 있으면 부르는 모델과 계속 부르는 모델 둘 다), next_after 전진 읽기 유지, 다른 플래너 도구 유지, `tool_choice=none` 목록 처리, 오류 뒤 같은 라운드 미재실행과 다음 라운드 재시도를 추가했다. 새 사례는 수정 전 코드에서 16건 모두 실패했다. `tests/test_engine.py`는 실행 DB에 회수 이벤트가 남는지 확인한다. 결정 강제를 전제로 한 기존 3건(`test_repeated_capture_graph_requires_tool_free_decision_without_extra_budget` → `..._page_withdraws_tool_...`, `test_failed_capture_graph_repeat_is_skipped_and_followed_by_decision`, `test_capture_graph_empty_followup_stray_call_recovers_without_execution`)의 안내 문구·이벤트 기대값을 새 계약에 맞췄다.
- **미해결·미검증:** (1) 결정을 내지 못한 라운드는 여전히 `planner_error`로 실행 전체가 실패한다. (2) `no_progress`는 플래너 도구만 쓴 라운드를 세지 않는다(조사 보고서 남은 구멍 5). (3) 플래너 도구 호출이 실행 전체 도구 예산에도 합산돼 라운드 한도가 큰 설정에서 실행 예산을 크게 쓴다. (4) 오류로 회수하므로 잘못된 `limit` 같은 인자 실수나 일시적 SQLite 잠금도 그 라운드에서는 다시 시도하지 못한다. (5) 실제 상용 모델의 동작과 `tool_choice=none` 실제 제공자 경로는 확인하지 않았다. 플래너 제어 흐름 변경이므로 AGENTS.md의 Claude 독립 설계·구현 검토 대상이다(아래).
- **독립 구현 검토(task_33d195355a46, 2026-12-02 17:45, 읽기 전용):** 기준 스냅샷은 HEAD `fff1665` + 첫 수정 패치(`graph_fix.patch`)다. 판정은 **수정 후 승인**이다. H1·H1c·H2·H2b·H2c는 닫혔다(실제 실행 99회 → 1회). 지적과 반영 여부:
  - 차단-1(회귀, 반영): 도구가 남지 않은 결정 전용 단계에서 `http_request`처럼 플래너 도구가 아닌 이름을 계속 부르면 상한에 걸리지 않았다. 단계 예산을 끝까지 썼다(probe B7: 모델 호출 22회, B7b: steps=8에서 `PlannerRoundBudgetExhausted`). 기준선은 3회 후 `planner_error`였다.
  - 차단-2(사용자 결정, 반영): 다른 도구가 남아 있어도 회수된 도구를 두 번 부르면 실행 전체가 `planner_error`로 실패했다. 회수된 도구와 정상 도구를 함께 부른 생산적인 응답도 셌다(probe B8).
  - 비차단-1(반영): 회수 상태가 라운드가 아니라 결정 시도 단위였다. 결정 검증 재시도 때 초기화돼 같은 페이지를 다시 읽었다(retry_probe).
  - 비차단-2·3(반영): 받은 페이지 범위 안의 `after`를 지어내면 같은 페이지를 다시 읽었다(B1: seq 50 기록 1건에 50회). 한 응답에 서로 다른 `after`를 여러 개 넣어도 같았다(B3).
  - 비차단-4·5·8(문서 반영): `already_read`가 도구 전체를 회수한다는 점과 `tool_choice=none` 모델에서 부분 회수 시 캐시 접두부가 어긋나는 비용이 문서에 없었다. `planner.md`에 홀로 남은 문장 조각도 있었다.
  - 비차단-6(반영): CHANGELOG·결함 원장 기록이 첫 패치에 빠져 있었다.
  - 비차단-7(테스트 반영): 느슨한 `len(model.calls) <= 4` 검사가 있었고, 빠진 사례가 있었다.
- **검토 반영(미커밋 작업 트리, 2026-12-02 18:09):** `src/base_harness/planner/iterative.py`만 고쳤다.
  - 결정 전용 단계에서는 도구 호출이 든 응답을 이름과 관계없이 센다. 2회면 `planner_error`("planner did not return a decision with no tools available")다. 예산 소진·예산 0·강제 결정으로 결정 전용이 된 경우에도 같은 상한이 걸린다. 이 경우들은 기준선에 상한이 없었다.
  - 다른 도구가 남아 있을 때는 회수된 도구만 부르고 제공된 도구는 부르지 않은 응답만 센다. 2회가 되면 실행을 실패시키지 않는다. 대신 그 라운드를 결정 전용 단계로 넘기고("No planner tools remain…" 안내), `guard` 이벤트(`kind=planner_decision_required`, `reason=withdrawn_tool_requests`)를 남긴다. 혼합 응답은 회수된 호출만 건너뛴 결과로 닫고 세지 않는다.
  - `already_read`는 이 라운드에서 받은 페이지의 `[after, next_after)` 범위로 판정한다. 비어 있지 않은데 전진하지 않는 페이지는 `after` 한 점을 기록한다. 한 응답의 여러 호출도 순서대로 같은 규칙을 적용한다. `next_after` 전진은 막지 않는다.
  - 회수 상태(`withdrawn`, 읽은 범위, 강제 결정 여부)는 `PlannerContextRecovery`에 둔다. `Planner.decide`는 이미 이 객체를 라운드당 하나 만들어 모든 시도에 넘기므로 `planning.py`는 바꾸지 않았다. 두 요청 카운터는 시도마다 새로 시작한다.
  - 문서·프롬프트: `docs/runtime/planner.md`에 새 상한, `already_read` 범위와 도구 전체 회수, 캐시 비용, 시도 간 유지를 적고 문장 조각을 원래 문단으로 옮겼다. 모델이 읽는 문장은 강제 결정 안내 한 줄만 늘었다(`prompts/CHANGELOG.md` 같은 항목). `capture_graph.md`는 바꾸지 않았다.
- **검토 반영 검증:** Linux, Python 3.12.
  - 전체 테스트: `.venv/bin/python -m pytest -q -p no:cacheprovider -rf`, 5,292건 수집. 변경 전후 모두 17건 실패이고 노드 목록이 같다. 이 트리에는 로그인·E2E 작업분이 섞여 있다. 실패 파일: test_approval_traffic_read 2, test_architecture 6, test_artex_published_report 5, test_examples 1, test_file_download_goal_settlement 1, test_traffic 1, test_ui_pdf_analysis 1.
  - 검토 probe를 수정 후 트리에서 다시 돌렸다. B7·B7b는 모델 호출 3회 후 `planner_error`, B8은 결정(fake_reader 3회 실행), B1·B3 distinct는 실제 읽기 1회, retry_probe는 실제 읽기 1회다.
  - `tests/test_planner.py` 새 사례 14건 중 12건이 검토 기준 스냅샷에서 실패하고 수정 후 통과한다. 나머지 2건은 수정 전에도 통과하는 보호 사례다(B3 같은 위치, 넓은 페이지의 `next_after` 전진).
  - 기존 `len(model.calls) <= 4`는 `== (3 if error else 4)`로 고정했다.
  - `tests/test_engine.py`에 실제 `TrafficStore`·`record_capture`로 세대가 오른 뒤 다음 라운드에서 실제로 다시 읽는 사례를 추가했다. 이는 기존 동작의 보호 사례다. 검토 스냅샷 사본에서는 환경 문제("unknown worker profile")로 돌지 않아 수정 전 결과는 확인하지 못했다.
- **검토 반영 뒤 미해결·미검증:**
  - 실제 공급자가 목록에서 빠진 도구의 호출 이력과 `tool_choice=none` 요청을 받는지는 확인하지 못했다.
  - 실제 상용 모델이 B7·B8 패턴을 보이는지도 확인하지 못했다.
  - 강제 결정은 회수를 두 번 무시한 모델의 그 라운드에서 다른 플래너 도구도 거둔다.
  - 위 (1)~(4)는 그대로다.
  - 이 반영분에 대한 독립 재검토는 아래와 같다.
- **독립 재검토(task_242671919894, 2026-12-02 18:40, 읽기 전용, 동결 사본 `rereview_snapshot/tree`):** 판정은 **수정 후 승인**이다. 차단-1과 차단-2는 닫혔다(probe B7·B7b 3회, B8 결정, B1·B3·retry 읽기 1회). 지적과 반영 여부:
  - A-1(반영): 결정 전용 상한이 예산 경로의 결과를 바꿨다. 예산이 소진되거나(calls 1) 0인 뒤 계속 도구를 부르면 `planner_error`(실행 FAILED)가 났다. 기준선 `fff1665`에서는 `PlannerRoundBudgetExhausted`, 곧 `planner_round_budget` 미완료였다. 기준선에서 성공하던 "예산 소진 뒤 헛호출 2회, 4번째에 결정"도 실패했다. 사용자 결정은 예산 소진 처리를 기존대로 유지하는 것이다.
  - A-2: A-1 외에는 해당 없음. A-3: 라운드 경계 누수 없음. A-4: `read_range`가 정당한 전진을 막지 않음.
  - A-5(반영): 다음 라운드 재제공 테스트가 새 `Planner` 인스턴스를 썼다. 강제 결정이 검증 재시도 뒤에도 유지되는 사례와 예산 경로의 엔진 수준 정지 분류 테스트가 없었다.
  - A-6(반영): 정지 분류 변화가 문서에 없었다.
- **재검토 반영(미커밋 작업 트리, 2026-12-02 18:40):**
  - `src/base_harness/planner/iterative.py` `run_planner_conversation`: 결정 전용이 된 원인이 예산뿐이면(`max_calls == 0` 또는 `tool_calls_used >= max_calls`, 남은 도구 있음, 강제 결정 아님) 헛호출 3회째 뒤에 `PlannerRoundBudgetExhausted`를 낸다. 메시지는 "planner kept requesting tools after the planner tool-call budget was exhausted"이고, `steps`는 실제로 쓴 단계 수다. 회수·강제 결정에서 생긴 결정 전용은 그대로 2회 뒤 `planner_error`다.
  - 기준선에서 성공하던 "헛호출 2회 후 결정"은 **성공을 유지**한다. 비용 상한은 예산 경로에서 헛호출 3회(모델 호출은 예산을 쓴 단계 + 3)다. probeA 결과: steps 100·calls 1과 steps 8·calls 1은 모델 4회 뒤 `PlannerRoundBudgetExhausted`, calls 0은 3회, 헛호출 1·2회 뒤 결정은 성공이다.
  - `src/base_harness/errors.py` `PlannerRoundBudgetExhausted`: 선택 인자 `message`를 추가했다. 기본 메시지와 기존 호출은 그대로다.
  - `docs/runtime/planner.md`: 결정 전용 상한을 원인별 정지 분류로 나눠 적었다.
- **재검토 반영 검증:** Linux, Python 3.12.
  - `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_planner.py tests/test_engine.py tests/test_capture_graph.py`: 모두 통과했다.
  - 새 사례:
    - `test_tool_free_step_after_budget_exhaustion_keeps_budget_stop` 3건(기존 `..._is_bounded` 대체)
    - `test_stray_tool_requests_after_budget_exhaustion_can_still_decide` 2건
    - `test_forced_decision_survives_validation_retry`(probeR)
    - `tests/test_engine.py` `test_decision_only_tool_requests_keep_stop_classification`(budget → `planner_round_budget`·COMPLETED·`planner_failure`, withdrawal → `planner_error`·FAILED)
  - `test_capture_graph_error_is_not_retried_in_round_but_is_retried_next_round`은 같은 `Planner` 인스턴스로 두 라운드를 돌리도록 고쳤다.
  - 예산 분기를 끈 사본(`budget_decision = False`)에서는 예산 사례 5건(planner 4, engine budget 1)이 실패했다. 나머지 새 사례는 보호 사례라 그 사본에서도 통과했다.
- **재검토 반영 뒤 미해결:**
  - 예산 경로의 헛호출 상한(3)은 회수 경로(2)와 다르다. 기준선의 성공 흐름을 보존하려고 그렇게 정했다.
  - 실제 공급자·상용 모델 확인은 여전히 하지 않았다.

### 12월 2일 — BOLA 발견 단계가 특정 대상의 API 경로에 고정되어 있음

범용 하네스의 BOLA 발견 단계(계정 목록, 계정 상세, 거래 내역, 문의 목록, 문의 상세)가 한 대상 사이트의 경로 `/api/users/me`, `/api/accounts`, `/api/accounts/{id}/transactions`, `/api/inquiries` 를 전제로 한다. 같은 경로가 네 층에 문자열로 들어 있다(기준 `7ad8559`).

| 층 | 위치 | 들어 있는 형태 |
|---|---|---|
| 플래너 시스템 프롬프트 | `prompts/planner/iterative_system.md` L38, L39, L40, L42 (3,176자) | 단계 절차와 승인 횟수를 경로와 함께 상시 서술 |
| 엔진 | `src/base_harness/planner/planning.py` (18곳: 경로 정규식, 승인 URL 구성, 단계별 플래너 메시지, 결정 검증), `src/base_harness/app.py` (10곳), `src/base_harness/bola_operator_cli.py` (2곳) | 단계 성립 판정과 정확 URL 생성 |
| 도구 | `src/base_harness/tools/builtin/bola/{list_receipts,discovery_seed,inquiry_discovery,operator_proof,observed_post,family_receipts}.py`, `src/base_harness/tools/auth.py`, `tools/builtin/common/auth_handoff.py` | 영수증 고정과 신원 확인 URL |
| 워커 스킬 | `skills/bola_idor/SKILL.md` "Worker scope and discovery stages" | 워커용 단계 절차 |

- **상태:** **미해결.** 사용자 결정(12월 2일): 엔진 코드에서는 경로를 제거하고, 도구와 BOLA 스킬에는 당분간 둔다.
- **영향:** 다른 대상에서는 이 발견 단계가 성립하지 않아, 객체 ID 를 고정할 수단 없이 BOLA 후보가 REVIEW 로 남는다. BOLA 와 무관한 실행도 시스템 프롬프트의 해당 3,176자를 매 라운드 읽는다.
- **엔진 경로 분리(12월 3일 `83a4985`, 구현 A):** `planning.py`·`app.py`·`bola_operator_cli.py` 의 경로·정규식·단계별 도구·단계별 승인 URL 규칙을 공유 모듈 `src/base_harness/bola_routes.py` 로 옮겼다. 계층 규칙상 `planner` 가 `tools` 를 가져올 수 없어 공유 계층(`SHARED`)에 두었다. 회귀 고정은 `tests/test_bola_route_neutrality.py` 이며, 최초 목록 수집 라운드의 결정 전 안내문(`_list_collection_brief`) 추가 외에는 플래너 메시지가 바이트 단위로 같았다.
- **남은 일:** 경로 문자열은 이제 `bola_routes.py` 와 BOLA 도구 모듈(`tools/builtin/bola/` 의 `discovery_seed`, `family_receipts`, `inquiry_discovery`, `list_receipts`, `observed_post`, `operator_proof`) 양쪽에 정의되어 있고, `planning.py` 에 `/me` 약칭 한 곳이 남았다. 경로 상수를 공유 계층에 둔 배치가 계층 규칙과 위 사용자 결정의 취지에 맞는지 재검토해야 한다(교차 검토 `83a4985` NB-1, 아직 손대지 않음). 도구와 스킬의 일반화 여부도 정하지 않았다. 시스템 프롬프트의 네 항목(L38, L39, L40, L42)은 12월 3일 `task_9506abb11fe2` 에서 조건부 지침 `prompts/planner/bola_guidance.md` 로 옮겨, BOLA 와 무관한 실행은 더 이상 읽지 않는다. 사용자 결정에 따라 경로 문자열은 그 지침에 그대로 두었다. 엔진 경로 주입이 없어진 뒤 이 지침을 관찰된 목록·상세 경로 패턴 기반의 일반 규칙으로 다시 써야 한다.
- **미검증 범위:** 위 개수는 문자열 검색 결과다. 경로를 간접적으로 전제하는 코드(예: 신원 응답의 `id` 필드, 단일 항목 목록 가정)는 세지 않았다.

### 12월 2일 — 플래너가 승인받은 마커·프로브 GET 이 쿼리 정확 일치 규칙(RUN-GET-EXACT)에 막힘

- **증상:** 플래너가 XSS·파일 다운로드·라이브 SQLi 의 마커·프로브 GET 을 배정하고 운영자가 그 경로의 GET 을 승인해도, 워커의 쿼리 붙은 GET 이 `PERMISSION_EXACT_URL_MISMATCH` 로 막혔다. 같은 플래너 프롬프트 L27 은 쿼리 붙은 GET 이 필요하면 배정하지 말고 REVIEW 로 보고하라고 해, 도메인 지침과 지시가 상충했다.
- **원인:** `app.py` 가 플래너 승인 `http_request` GET 에 `RUN-GET-EXACT-` 접두를 붙이고 `policy/approvals.py` `interactive_permission_url_matches` 가 쿼리를 포함한 전체 URL 을 비교했다. 승인 요청 URL 에는 쿼리를 넣을 수 없게 검증되므로 쿼리 붙은 GET 은 사실상 승인할 수 없었다. 프로브 값은 실행 중 만들어지는 난수라 미리 정확 URL 로 승인받을 수도 없다.
- **수정(`83a4985`, 사용자 결정 12월 2일, `task_10e0d0eda1f3`):** 접두와 정확 비교를 없애 플래너 승인 GET 은 다른 승인처럼 scheme·host·path 일치로 통과한다. 호출마다 승인 1회를 쓰고 돌려주지 않는다. 쿼리 POST(`http_send` `RUN-POST-EXACT-`, `max_calls=1`)의 정확 일치, 승인 요청 URL 검증(쿼리·fragment·와일드카드 거부), 범위, intent 매핑은 그대로다. 사용자는 가드 완화임을 알고 결정했다. 모델 문장 변화는 [프롬프트 변경 기록](../../prompts/CHANGELOG.md) 12월 2일 RUN-GET-EXACT 절에 있다.
- **전제에 기대던 안전장치:** BOLA 발견·영수증 도구(`discovery_seed`, `inquiry_discovery`, `list_receipts`, `family_receipts`), `BolaReadGate`, claim 경로의 `bola_verify_case` 는 각자 쿼리 없는 정확 URL 을 다시 검사해 쿼리 붙은 캡처를 거부한다. claim 없는 범용 `bola_verify_case` 는 URL 을 묶지 않지만 PASS·FAIL 을 항상 REVIEW 로 낮춘다. XSS·파일 다운로드·SQLi 검증기도 자체 URL 대조를 한다.
- **검증:** 엔진 승인 게이트를 거치는 `tests/test_bola_exact_query_permission.py::test_planner_get_proposal_covers_path_with_any_query_and_post_stays_exact` 는 수정 전 실패(`RUN-GET-EXACT-` ref), 수정 후 통과했다. 가드 단위 테스트(`tests/test_policy.py`)는 쿼리가 다른 GET 의 통과·소비, 다른 경로·호스트·메서드와 다른 intent 의 거부를 확인한다. 이때 `PERMISSION_EXACT_URL_MISMATCH` 단언이 저장소에서 모두 빠졌던 것을 12월 3일 교차 검토(NB-2)가 지적해, 같은 테스트에 `RUN-POST-EXACT-` POST 의 다른 쿼리 거부(본인 intent), 다른 intent 승인 비노출(`PERMISSION_NOT_GRANTED`), 짝지은 허용 사례를 넣었다. 같은 검토에서 차단 사유 문구가 "this POST approval …" 로 메서드를 못 박은 것도 지적돼 이전의 메서드 중립 문구로 되돌렸다. 같은 분기가 `bola_send_normal_post_preview` 와 경로 승인만 있는 `http_send` PUT·PATCH·DELETE 의 쿼리 요청에서도 나기 때문이다.
- **미검증 범위:** 실제 모델·대상 실행은 하지 않았다. 플래너가 쿼리가 달라지는 호출 수만큼 `max_calls` 를 잡는지는 실제 모델로 확인해야 한다. 기존 실행 DB 에 남은 `RUN-GET-EXACT-` 승인을 다시 적재하는 경로가 있는지는 확인하지 않았다.

### 12월 2일 — 파일 다운로드 실험의 자동 판정 기준이 인벤토리 기준으로 덮어써짐

- **증상:** `auto_criteria: true` 와 `file_download` 를 함께 둔 실험에서 `experiment.effective.json` 과 공개 보고서의 `criteria_approval` 은 `auto_proposed:file-download-verification-v1` 인데, 실제 실행·정산 기준은 `evidence_inventory` 였다. 파일 다운로드 검증기 정산(`file_download_verified_chain`)이 적용되지 않았다. 교차 검토 보고서 M4 를 기준 `b0148d8` 에서 재현했다. 기준선의 기존 실패 `tests/test_file_download_goal_settlement.py::test_file_download_profile_gets_auto_criteria_without_changing_objective` 가 바로 이 증상이다.
- **원인:** `run_experiment` 가 `apply_auto_criteria` 로 파일 다운로드 기준을 고른 직후 `if auto_criteria: cfg = dataclasses.replace(cfg, criteria=Criteria.parse(_inventory_criteria()))`(기준 `src/base_harness/run_plan.py:962-963`)로 무조건 인벤토리 기준을 다시 넣었다. 이 두 줄은 `7a35200`/`8044edf`(11월 26일, 인벤토리 기준만 있던 시점)에 들어왔고, `525e7fb`(11월 28일)가 파일 다운로드 기준을 추가하면서 지웠다. 이후 PR #21 병합 `ae71a65`(11월 29일)에서 두 번째 부모(`feat/bola-post-observed`)에 남아 있던 줄이 다시 들어왔다(`ae71a65^1` 에는 없음). 의도된 동작이라는 근거는 찾지 못했다.
- **수정:** 해당 두 줄을 지웠다. 이제 `apply_auto_criteria` 가 고른 기준이 그대로 적용되며, 파일 다운로드 실험은 `file_download_verifier`, 그 밖의 자동 기준은 `evidence_inventory` 다. 기록하는 `criteria_approval` 과 적용 기준이 같은 조건(`cfg.file_download`)에서 정해진다.
- **검증:** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_auto_criteria_alignment.py tests/test_file_download_goal_settlement.py tests/test_experiment.py tests/test_criteria_drafting.py` 통과. 신규 `test_auto_criteria_approval_matches_applied_and_settled_criterion[file_download|inventory]` 는 effective 설정의 규칙 `producer`·`artifact`, 보존된 `run.sqlite3` 정산의 `validations` 키, 보고서의 `criteria_approval` 을 대조한다. 두 줄을 일시로 되돌리면 `[file_download]` 가 실패하고 `[inventory]` 는 통과한다.
- **미검증 범위:** 스크립트 모델(`ScriptedClient([])`)로만 실행했으며, 파일 다운로드 검증기가 실제로 FAIL/PASS 를 입증해 `achieved` 에 이르는 실험은 돌리지 않았다.
- **후속(12월 3일, 교차 검토 `83a4985` NB-7):** UI 작업 시작 경로(`ui_jobs.py`)는 같은 기준을 적용하면서도 `criteria_approval` 을 항상 `auto_proposed:evidence-inventory-v1` 로 기록했다. `run_plan.auto_criteria_approval` 을 두 경로가 함께 쓰게 했다. `tests/test_ui_existing_jobs.py::test_ui_file_download_auto_criteria_records_file_download_label` 이 UI 경로의 유효 설정·보고서 메타데이터 라벨과 적용 기준 생산자를 대조하며, 옛 라벨로 되돌리면 실패한다.

### 12월 3일 — 워커 필수 작업 안내가 엔진의 인자 오류 회복 규칙과 달랐음

- **증상:** `required_work` 작업의 워커 안내(`prompts/worker/required_work.md`)는 "invalid-argument 나 unknown-tool 호출 한 번으로도 산출물이 미확정"이라고 했다. 엔진의 정산(`settlement.clean_tool_activities`, `blocking_tool_activities`)과 플래너 프롬프트 L5 는 실행 전에 거부된 `invalid_args`/`unknown_tool` 호출 뒤 같은 도구의 `ok` 호출이 있으면 인정한다. 교차 검토 보고서 M3.
- **영향(추정):** 인자 오타 한 번 뒤 워커가 고쳐 다시 부르면 인정되는 상황인데도, 워커가 안내대로 이미 실패했다고 보고 회복 호출을 포기할 수 있었다. 실제 실행에서 관찰한 사례는 없다.
- **수정:** 워커 안내를 엔진 규칙에 맞췄다. blocked·skipped·timed-out·failed 호출은 예외가 없다는 점은 그대로 둔다.
- **검증:** `tests/test_prompts.py::test_required_work_block_injected_only_for_required_intents` 가 새 문구를 확인한다. 실제 모델 행동은 확인하지 않았다.
- **정정(12월 3일, 교차 검토 `83a4985` NB-4):** 위 수정은 unknown-tool 호출도 같은 워커에서 "같은 도구를 다시 부르면" 회복된다고 썼다. 엔진은 같은 도구 이름의 이후 `ok` 호출만 회복으로 보며, 워커의 도구 목록은 실행 중 고정이라 모르는 이름은 그 워커에서 `ok` 가 될 수 없다(`clean_tool_activities` 에 `http_reqeust` unknown 뒤 `http_request` ok 를 넣으면 `False`). 워커 안내의 예외를 invalid-argument 로 좁히고 unknown-tool 은 이렇게 회복되지 않는다고 적었다. 플래너 쪽 문장(`iterative_system.md` Terminal reporting, `required_work_terminal.md`)은 "같은 도구의 이후 ok 호출" 이라는 엔진 규칙 그대로라 바꾸지 않았다. 같은 테스트가 새 문구와 옛 문구 부재를 확인한다.

### 12월 3일 — 플래너 프롬프트가 BOLA 인벤토리 파서의 범위를 실제보다 넓게 설명함

- **증상:** `iterative_system.md` L44 는 "BOLA 인벤토리 파서가 단순 리터럴과 GET 템플릿 경로를 다룬다"고 했다. 실제 `api_inventory`(`src/base_harness/tools/builtin/common/api_inventory.py`)는 ``Q("GET", `...`)`` 호출 형태의 템플릿만 후보로 올린다. 첫 인자가 `"GET"` 인 다른 호출(다른 요청 함수의 템플릿, 문자열 연결)은 후보로 만들지 않고 `analysis_status=partial`(미지원 동적 GET)로 남긴다. fetch·axios 템플릿은 후보도 아니고 partial 도 만들지 않는다(`_has_unsupported_js_get` 이 보지 않는다). 교차 검토 보고서 M5.
- **영향(추정):** 플래너가 다른 형태의 JavaScript GET 도 후보 장부에 잡힌다고 보고 커버리지를 과대평가할 수 있었다. 같은 줄의 "partial 이면 공백으로 보고" 규칙이 이를 일부 막았다.
- **수정:** 문장을 실제 범위로 고쳐 조건부 지침 `prompts/planner/bola_guidance.md` 로 옮겼다.
- **검증:** `tests/test_planner_conditional_guidance.py::test_bola_guidance_keeps_fixed_rules_and_engine_constraints` 가 새 문구와 옛 문구 부재를 확인한다. 파서 동작은 바꾸지 않았다.
- **정정(12월 3일, 교차 검토 `83a4985` B-4):** 처음 고친 지침 문장·이 항목·[프롬프트 변경 기록](../../prompts/CHANGELOG.md)은 fetch·axios 템플릿도 partial 을 만든다고 적어 파서와 반대였다. 그대로 두면 fetch·axios 만 쓰는 대상에서 `analysis_status=completed` 를 미지원 경로가 없다는 뜻으로 읽게 된다. 지침을 "첫 인자가 `"GET"` 인 다른 호출과 문자열 연결은 partial, fetch·axios 템플릿은 후보도 partial 도 아니다" 로 고치고, 같은 테스트가 새 문장과 옛 문장 부재를 확인하게 했다. 재현: `_has_unsupported_js_get`·`_js_candidates` 에 ``fetch(`/api/items/${id}`)`` 와 ``axios.get(`/api/items/${id}`)`` 를 넣으면 둘 다 `False`·`[]` 다. 도구의 `limitations` 문구는 이 범위를 따로 말하지 않는다.

### 12월 3일 — SQLi·BOLA 실험은 판정 기준을 적을 수단이 없어 항상 기준 미지정으로 끝남

실험 설정의 `criteria` 는 규칙마다 증거의 생산자를 지정하는데, 받는 생산자는 `receipt`, `worker_output`, `evidence_inventory`, `xss_verifier`, `file_download_verifier` 다섯 가지뿐이다(`src/base_harness/settlement.py` `Rule.__post_init__`). SQLi 검증기와 BOLA 검증기에 해당하는 생산자가 없다.

- **상태:** **SQLi 쿼리 입력은 2a단계로 해결(12월 3일, 브랜치 `feat/sqli-coverage-settlement`, 아래 "SQLi 커버리지 정산 2a" 항목). BOLA 는 1b 선언형 장부로 해결.** 출고 실험 파일은 고치지 않았으므로 `bank-sqli.json`, `bank-idor-bola.json` 자체는 여전히 기준 미지정으로 끝난다. 생산자는 지금 여섯 가지(`receipt`, `worker_output`, `evidence_inventory`, `xss_verifier`, `file_download_verifier`, `coverage_ledger`)이고 `coverage_ledger` 는 `18200f8` 에서 도입됐다. SQLi 는 새 생산자 없이 `coverage_ledger` 위의 `coverage_sqli` 장부로 정산한다.
- **원인(당시):** XSS 와 파일 다운로드는 검증기 판정이 워커 루프에서 "검증된 실행" 기록으로 남고(`src/base_harness/loop/agent_loop.py` 의 `verified_xss_executions`, `verified_file_download_executions`), 정산이 그 기록을 워커의 호출 순서·거래 기록과 대조해 행으로 만든다(`settlement.py` `verified_xss_rows`, `verified_file_download_rows`). `sqli_verify`·`blind_sqli_verify`·`bola_verify_case` 에는 이 기록 형식과 대조 함수가 없다.
- **현재 동작:** `experiments/bank-sqli.json`, `bank-idor-bola.json` 에는 `criteria` 도 `auto_criteria` 도 없어 정산 사유가 `criteria_unspecified` 가 되고 결과는 `incomplete` 다(11월 26일 `bank-sqli-6cc02b90` 항목의 "목표 정산 문제"와 같은 현상). `auto_criteria` 를 켜면 `file_download` 블록이 없는 실험에는 인벤토리 기준(`run_plan.py` `_inventory_criteria`)이 붙는데, 이 기준은 실행에 증거 스냅샷 ID 가 하나라도 있으면 충족되므로 점검 수행을 보증하지 않는다. `worker_output` 기준은 작업 ID 를 미리 적어야 해서 `required_work` 와 같은 한계를 가진다.
- **일부를 대신하는 장치:** BOLA 는 후보 장부에 미평가 항목이 남으면 `coverage_unfinished` 로 미완료 처리된다(`src/base_harness/engine/runtime.py` 정산 호출부). 빠뜨린 후보를 막을 뿐 검증된 판정이 있음을 요구하지는 않는다.
- **같은 조사에서 확인한 것:** 파일 다운로드 실험의 `-basalt`, `-spark` 판에는 `file_download` 블록과 `auto_criteria` 가 없어 본판과 달리 검증기 기준이 붙지 않는다(미수정). XSS 는 생산자가 있지만 실험 스키마에 `goal_kind` 가 없어 XSS 목표 처리(`xss_workflow.py` 검사, 검증 후 종료)를 실험 설정으로 켤 수 없다.
- **남은 일:** SQLi·BOLA 용 생산자와 정산 대조, 그리고 "충족"의 정의(건수 하나가 아니라 후보별 판정 또는 미시험 사유)를 설계한다. `required_work` 대체 방향 연구(`task_7afd682cffd4`)와 같은 질문이므로 그 결과와 함께 정한다.
- **미검증 범위:** `criteria` 에 `xss_verifier` 규칙을 직접 적었을 때 `goal_kind` 없이 정산이 도는지 확인하지 않았다. UI 작업 경로(`ui_jobs.py`)의 기준 처리도 보지 않았다.

### 12월 3일 — SQLi 커버리지 정산 2a (`coverage_sqli`) 구현

- **설계·검토:** 설계 `LLM-Scanner/reports/defect-review-4-sqli-bola-settlement-mythos-v2.md`(Mythos 3차 개정, 기준 `main@3dcd473`), 독립 재검토 `…-astra-v2.md`(Codex Astra, 3차 개정에 **APPROVE WITH REVISIONS**, 남은 P1 세 건). 구현 기준 `main@d6ad7fe`, 브랜치 `feat/sqli-coverage-settlement`. 구현 보고서 `LLM-Scanner/reports/defect-4-sqli-settlement-impl-report.md`.
- **반영한 재검토 P1 세 건:** (1) 같은 계열 다시 열기는 루프 증명이 정확히 하나이고 그 파라미터·인용 거래가 요약 기록과 같으며 첫 인용 거래의 origin·경로가 단위와 맞을 때만(`coverage._attributed_review`). (2) 오프라인 판독기는 "가장 늦은 영수증"이 아니라 결정의 `receipts`·`cutoff`·`selected` 로 정산이 검증한 영수증을 찾고, 선택 충돌과 경쟁하는 열린 장부는 일반 미검증 표식으로 낮춘다. (3) UI 작업 GET 은 설정과 `revision` 을 한 파일 스냅샷에서 만든다.
- **설계와 다르게 정한 것:** 경로 문법에서 끝의 `/` 와 루트 `/` 는 받고 그대로 비교한다(설계 4.1 "끝의 `/` 는 정규화하지 않는다"). 자리표시자는 빈 세그먼트에 맞지 않으므로 `/a/` 와 `/a/{x}` 는 겹치지 않는다.
- **보류:** 선언형 짝 실험 파일(`lab-sqli-one-api-coverage.json`, `stage-sqli-coverage.json`, `lab-sqli-branches` 짝)은 운영자가 경로별 쿼리 파라미터 이름을 확정할 때까지 만들지 않는다(설계 13절 U-5, 목표 문장에 이름이 없음). 다운로드 변형(U-4)과 XSS 목표 배선(U-6)도 그대로다.

### 12월 3일 — 장부 규칙 없는 실행의 intent ID 미완료 항목을 오프라인 판독기가 거부할 수 있음 (미확인)

- **증상(코드로만 읽음):** `report/assessment_source.py` 의 레거시 경로는 결정의 `unfinished` 항목이 모두 `required_work` 선언 키이기를 요구한다. 장부 규칙이 없는 실행에서 파일 다운로드 미완료·레거시 BOLA 미완료의 intent ID 가 `unfinished` 에 들어가면 같은 검사에서 거부될 것으로 읽힌다.
- **상태:** 미확인·미수정. SQLi 2a 는 "장부 규칙이 없으면 현행 유지"이므로 이 경로를 바꾸지 않았다(설계 8.2 끝).

### 12월 3일 — `required_work` 는 쓰인 적이 없고 작업 ID 이름 대응이라 판정력이 약함: 입력에서만 막기로 결정

운영자가 필수 작업 ID 와 그것을 끝낼 수 있는 intent ID 목록을 적는 `required_work`(도입 `51cfc01`, `2ed829f`)는 실험 설정 9개와 로컬 `runs/` 기록 5건 어디에서도 값이 채워진 적이 없다. 필수 작업이 무엇인지 설명하는 필드가 없어 플래너는 ID 이름으로 대응을 짐작하고, 엔진은 그 ID 의 워커가 깨끗하게 끝났는지만 본다(`src/base_harness/engine/run_state.py` `unconfirmed_required_work`). 사소한 작업에 필수 ID 가 붙으면 통과하고, 탐색 호출 하나가 막히면 탈락하며, 재시도 횟수는 운영자가 적은 ID 개수로 고정된다.

- **근거:** 연구(Mythos, `task_7afd682cffd4`)와 독립 검토(Antigravity carbon, `task_4ebbea898098`). 사본은 저장소 밖 `LLM-Scanner/reports/` 의 "required_work 제거 연구 (Mythos).md", "required_work 제거 연구 검토 (carbon).md".
- **사용자 결정(12월 3일):**
  1. 제거 범위는 **설정과 UI 입력에서만 막는다.** 내부 타입(`ObjectiveSpec.required_work`), 엔진 검사, 평가·승인 파이프라인의 `required_work` 키는 그대로 둔다. `required_work` 가 든 설정은 경고가 아니라 오류로 거부한다(이 저장소의 "알 수 없는 필드는 오류" 계약).
  2. 플래너의 종료 결정에서 결과 제안(`proposed_outcome`)을 **필수**로 한다.
  3. SQLi·BOLA 등 탐색형 점검의 성공 조건은 **모든 후보에 대해 점검을 수행했는가**이다. 취약 0건이어도 모든 후보에 판정 또는 미시험 사유가 있으면 성공이다.
  4. 파일 다운로드 미완료의 정산 사유는 `required_work_unfinished` 대신 **새 이름**을 쓴다.
  5. 플래너가 받는 "이 워커가 깨끗하게 끝났는가" 신호(`required_work_clean`)는 **남긴다**.
- **상태:** **결정 1·2·4·5 구현됨(미커밋, 독립 검토 반영 중), 결정 3 설계 중.** 구현 기록은 아래 "구현" 항목들에 있다.
- **내부를 남기는 이유와 남는 부담:** 내부까지 지우면 테스트 최소 65개와 저장 형식 호환(`run_db.py` `_decode_public_run_result` 가 저장된 목표 명세를 재구성, `publish_correction` 의 사유 문자열 방어선, `server/api.py` 응답, `context_compaction.py` 고정 키, `engine/manager.py` 예비 정산)을 함께 고쳐야 한다. 입력에서만 막으면 엔진 안에 도달할 수 없는 분기와 조건부 프롬프트 조각(`prompts/planner/required_work_terminal.md`, `required_work_decision.md`, `prompts/worker/required_work.md`)이 남는다. 프로그램 API 로 `ObjectiveSpec` 을 직접 만드는 호출자는 여전히 이 기능을 쓸 수 있다.
- **이 기능과 무관하게 남아 있는 "미완료인데 달성" 경로(검토 3.3절):** (a) 파일 다운로드가 아닌 실험에서 `auto_criteria` 를 켜면 스냅샷 하나로 충족되는 인벤토리 기준이 붙는다. (b) 후보 여러 개 중 하나만 검증돼도 XSS 검증기 기준은 충족된다(미검증 후보가 결과를 낮추는 연결이 BOLA 에만 있다). (c) 느슨한 기준을 API 로 직접 넘기면 요약 본문이 미완료를 시인해도 정산이 낮추지 못한다. 결정 2 가 (a)·(c) 를, 결정 3 의 설계가 (b) 를 다룬다.
- **미검증 범위:** 저장소 밖(다른 기기, 지워진 실행)에서 값이 든 `required_work` 가 쓰였는지는 확인할 수 없다. 실제 모델이 `required_work_clean` 이나 `proposed_outcome` 유무에 따라 얼마나 다르게 행동하는지는 실행으로 확인하지 않았다.
- **구현(12월 3일, `task_ed68b1072de1`, 결정 1·4·5, 미커밋·독립 검토 전):**
  - **막은 것(결정 1):** 실험 JSON(`run_plan.py` `_validate_experiment`, 오류 경로 `$.required_work`), UI 작업 저장(`ui_jobs.py` `save_job`, 400 `invalid_job_config`), HTTP 실행 시작(`server/api.py` `_parse_start_run`, 최상위·`spec` 안 모두 400 `unknown_field`)이 키가 있으면 빈 객체여도 거부한다. 문구는 셋이 같다: `required_work is no longer supported; declare the success condition with criteria instead`(`types.REQUIRED_WORK_UNSUPPORTED`). 설정 층의 `ExperimentConfig.required_work` 필드와 `to_dict` 출력, UI 요약(`public_job_summary`)의 `required_work` 키를 없앴다. `to_dict` 는 원래 빈 값을 내보내지 않았으므로 유효 설정을 다시 읽는 경로에 걸리는 키는 없다. Artex 설정 시트의 입력란과 `harness-jobs.ts` 타입 필드를 지웠고, `task-catalog.mjs` 는 이 키가 든 파일을 오류 행으로 표시해 `list_jobs()`(조용히 제외)와 어긋나지 않는다. 두 목록이 오류 파일을 다르게 보이는 차이(한쪽은 오류 행, 한쪽은 제외)는 이 키에 한정하지 않은 기존 동작이라 그대로다.
  - **남긴 것:** `ObjectiveSpec.required_work`, `run_state.review_required_work`, `manager.py` 예비 정산, 조건부 프롬프트 조각 3개, 압축 고정 키, 평가·승인 파이프라인 키, 저장된 실행 읽기 경로. 프로그램 API 로 만든 `ObjectiveSpec(required_work=...)` 실행은 기존처럼 `required_work_unfinished` 로 정산된다.
  - **새 사유(결정 4):** `file_download_unfinished`. 기존 `<범위>_unfinished` 관례(`required_work_unfinished`, `coverage_unfinished`)를 따르고 실험 블록 `file_download`·생산자 `file_download_verifier` 와 같은 이름을 쓴다. `SettlementStore.settle` 에 `file_download_unfinished` 인자를 추가했고 사유 우선순위는 `required_work_unfinished` > `file_download_unfinished` > `coverage_unfinished` 다. `engine/runtime.py` 는 `file_download_verifier` 기준이 있는 실행의 미완료 작업을 이 인자로 넘긴다. `run_db.publish_correction` 은 보고서 head 의 정산 사유가 `required_work_unfinished` 또는 `file_download_unfinished` 이면 `complete` 정정을 거부한다(옛 문자열은 과거 파일 다운로드 기록도 덮는다). 이전에는 `incomplete_work` 항목 사유만 비교해 파일 다운로드 미완료(`worker_stopped` 등)를 이 2차 방어선이 놓쳤다. 1차 방어선(`SettlementStore.correct` 의 `unfinished` 검사)은 그대로다. 보고서·내보내기·회고(`retrospective_accounting.py` 는 `criteria_unspecified` 계열만 구별)·`web/`·Artex 는 사유를 그대로 표시만 해서 바꿀 곳이 없었다. `finalize_system.md` 는 정산 전에 실행되어 정산 사유를 받지 않으므로 바꾸지 않았다. 계약 변경 절차(`README.md` "계약 변경 절차")는 `types.py` 열거형 값의 문자열 보존을 요구하며, 이번 변경은 정산 사유 값의 추가이고 기존 문자열을 바꾸거나 읽는 쪽에서 지우지 않았다.
  - **클린 완료 신호(결정 5):** 설정 없는 실행의 플래너 시스템 프롬프트에 `required_work_clean` 의 뜻이 없음을 확인하고 `iterative_system.md` `## Terminal reporting` 에 상시 한 문장을 넣었다([프롬프트 변경 기록](../../prompts/CHANGELOG.md) 12월 3일 첫 절). 필드 이름과 `required_work_terminal.md` 의 ID 재시도 규칙은 그대로다.
  - **문서:** `experiments/README.md` 의 "필수 작업 종료 검토" 절을 지원 중단 안내와 새 사유 설명으로 바꿨다. `README.md` 와 `docs/` 사용 안내에는 `required_work` 설정 안내가 없어 바꾸지 않았다(`docs/engineering` 설계 문서의 언급은 내부 계약 설명이라 남김).
  - **검증:** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_required_work_retirement.py`(신규 20개) 통과. 같은 파일을 HEAD `83a4985` 작업 트리에 넣어 돌리면 입력 거부·새 사유·과거 사유 정정 거부 14개가 실패하고 허용 대조군 6개(키 없는 HTTP 시작, 실제 required_work 사유, 커버리지·검증 사유, 비다운로드 실행)는 통과했다. `tests/test_prompts.py` 에 상시 문장 검사를 더했고 `tests/test_ui_existing_jobs.py` 의 CRUD 왕복은 `required_work` 를 빼고 거부 사례를 확인하도록 고쳤다. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 는 실패 16건으로 기준선과 같은 노드다. Artex: `cd artex-web && node --test server.test.mjs src/lib/harness-jobs.test.mjs src/lib/dashboard-read-model.test.mjs` 39개 통과(카탈로그 거부 사례 1개 추가), `npx tsc --noEmit` 통과. 전체 `*.test.mjs` 는 108개 중 3개 실패로, 키 없는 `orcarouter-live` 2개와 저장소에 없는 Go 파일을 읽는 `orcarouter-provider` 로 이 변경과 무관하다(네트워크 요청 전 실패).
  - **미검증 범위:** 실제 모델·대상 실행은 하지 않았다. Artex 화면을 브라우저로 열어 보지 않았다(타입 검사와 단위 테스트만). 값이 든 `required_work` 로 만들어진 외부 과거 아카이브는 없어 읽기 회귀는 빈 선언과 프로그램 API 실행으로만 확인했다.
- **구현(12월 3일, `task_0383731a2b6b`, 결정 2, 미커밋·독립 검토 전):**
  - **검증 규칙:** 새 모델 결정을 검증하는 `planner/iterative.py` `validate_decision_payload` 가 `complete`·`abort` 에 `proposed_outcome` 이 없으면 결정 검증 오류로 거부한다. 문구는 `invalid decision at $: a complete or abort decision requires proposed_outcome: "achieved" or "incomplete"` 이고 기존 결정 재시도(`planning.py`, 최대 3회) 요청에 그대로 실린다. `continue` 에 이 필드를 금지하는 기존 규칙은 그대로다.
  - **스키마:** 같은 규칙을 `decision_schema` 에 `allOf`·`if`/`then` 조건부 `required` 로 적었다. 이 스키마는 플래너 시스템 프롬프트의 `{{schema}}` 와 `Draft202012Validator` 검증에만 쓰이고, 제공자에는 `response_format: json_object` 힌트만 간다(`app.py`). strict 구조화 출력 제약이 걸리지 않아 스키마와 검증 양쪽에 두었다.
  - **재시도 소진:** 새 경로를 만들지 않았다. 마지막 시도도 필드가 없으면 `PlannerError` 가 올라가 기존처럼 `failed`/`planner_error` 로 끝나고, 정산은 `status=failed` 라 `objective_outcome=failed` 다(증거가 기계 기준을 채워도 `achieved` 가 아니다). 새 정산 사유 문자열은 없다.
  - **엔진이 만드는 결정:** `planning.py` 의 BOLA 차단 `complete`(`proposed_outcome="incomplete"`)와 미평가 GET 후보가 남은 종료 결정의 `incomplete` 강제는 이미 값이 있다. `_append_ready_family_reads` 의 `proposed_outcome=None` 은 결정을 `continue` 로 바꾸는 경우라 None 이 맞다(`continue` 는 이 필드를 가질 수 없다). `runtime.py` 의 BOLA 재계획은 `complete` 를 `continue` 로 기록하며 모델이 낸 값을 그대로 남겼다. 종료로 이어지지 않아 정산에는 쓰이지 않지만 `continue` 는 이 필드를 가질 수 없다는 불변식과 어긋나, 독립 검토 NB-2 반영에서 None 으로 지웠다(아래 검토 반영 항목).
  - **정산에 `planner_outcome=None` 이 남는 경로:** (1) 종료 사유가 `planner_completed` 가 아닌 모든 실행(`runtime.py` 가 그 밖에는 None 을 넘김: `planner_aborted`·`planner_error`·취소·예산·`max_rounds` 등). 이 중 `status=completed` 로 끝나는 예산·라운드 소진은 종전처럼 기계 판정만 따른다. (2) 모델 검증을 거치지 않는 플래너 구현(`Planner.decide` 대신 `protocols` 의 `decide` 를 직접 구현한 객체, 테스트의 `FakePlanner`)이 필드 없이 `complete` 한 경우. (3) `engine/manager.py` 의 예비 정산(취소 대기열, 엔진이 정산하지 않은 결과, 정산 누락 복구)은 `planner_outcome` 을 넘기지 않는다. 엔진이 `planner_completed` 로 끝내는 BOLA 경로 불일치 종료(`runtime.py` `blocked_bola_decisions >= 2`: 서로 다른 URL 로 두 번 검증된 후보만 담은 결정이 두 번 연속)도 처음에는 None 을 넘겼으나 독립 검토 NB-1 반영으로 `incomplete` 를 넘기므로 이 목록에 들지 않는다(아래 검토 반영 항목). 저장된 결정을 다시 검증하는 읽기 경로는 없다. 보고서 내보내기는 None 을 `미기재` 로 표시한다.
  - **프롬프트:** `iterative_system.md` 첫 종료 보고 줄에 "`proposed_outcome` is required" 한 구절([프롬프트 변경 기록](../../prompts/CHANGELOG.md) 12월 3일 첫 절). `messages[0]` 은 실행 내내 같다. 플래너 시스템 프롬프트의 골든 해시·길이 테스트는 없었다.
  - **테스트:** 신규 `tests/test_planner_terminal_outcome.py` 13개: 필드 없는 `complete`·`abort` 거부와 문구, 값이 있으면 허용(짝), `continue` 무영향, 시스템 프롬프트·스키마 표기와 `messages[0]` 고정, 재시도 회복, 재시도 소진 시 실제 SQLite 정산이 `failed`(증거는 `complete`), 회복한 값의 정산 반영(`achieved`/`planner_reported_incomplete`), 필드 없는 과거형 종료 결정의 보고서 `미기재`. 검증 규칙을 빼면 이 중 7개가 실패한다. 규칙 때문에 깨진 기존 테스트 133개는 지우지 않고 필드를 넣어 고쳤다: 공용 헬퍼 6곳(`test_engine._decision_json` — `test_portable_run` 등이 가져다 씀, `test_server._decision_json`, `test_traffic_integration._decision_json`, `test_xss_candidate_feedback._decision`, `test_app._decision`, `test_private_text_tools.decision`)이 종료 결정에 `complete→achieved`, `abort→incomplete` 를 넣고, 16개 파일의 인라인 JSON 48곳에 같은 값을 넣었다. `achieved` 는 정산에서 None 과 같게 동작해 기존 기대값이 바뀌지 않는다. 이미 값이 있던 사례와 중복 키 거부 사례(`test_engine`)는 그대로 두었다.
  - **검증:** Linux, `.venv/bin/python -m pytest -q -p no:cacheprovider` 전체 5,501건 중 5,485 통과·16 실패. 실패는 기준선 16건(`test_approval_traffic_read` 2, `test_architecture` 6, `test_artex_published_report` 5, `test_examples` 1, `test_traffic` 1, `test_ui_pdf_analysis` 1)과 같은 노드다. 직전 실행에서는 간헐 실패 `test_proxy.py::test_read_proxy_rejects_wrong_auth_and_duplicate_call_before_upstream` 이 더해져 17건이었고, 단독 재실행에서 통과했다.
  - **미검증 범위:** 실제 모델이 새 문장과 재시도 문구로 필드를 채우는지, 재시도가 늘어 플래너 단계 예산이 얼마나 더 쓰이는지는 실행으로 확인하지 않았다. `README.md`·`experiments/README.md` 에는 이 필드 설명이 없어 바꾸지 않았다.

- **구현(12월 3일, `task_73c2fb2d1c04`, 독립 검토 "구현 검토 83a4985 이후 미커밋 (carbon)" 반영, 미커밋):** 검토 대상은 `83a4985` + 위 두 구현의 미커밋 작업 트리다. 보고서 사본은 저장소 밖 `LLM-Scanner/reports/` 에 있다.
  - **B-1 정정 게시의 2차 방어선:** `run_db.publish_correction` 은 보고서 head 정산의 사유만 비교해, 적법한 `incomplete` 주석 정정 한 번(사유가 주석으로 바뀜) 뒤나 `unfinished` 를 뺀 `incomplete` 결정을 직접 먼저 쓴 뒤에는 미완료 필수 작업이 있는 실행을 `complete`(`achieved`)로 올렸다. 이제 `SettlementStore.correct` 와 같은 기준을 쓴다. 부모 정산이나 새 결정에 `unfinished` 가 있으면 `complete` 정정을 거부하고, 새 결정이 부모의 `unfinished` 를 빠뜨리면 `incomplete` 정정이어도 거부한다(`cannot drop unfinished mandatory work in a correction`). 보존(조용히 채워 넣기) 대신 거부를 고른 이유: `publish_correction` 은 같은 트랜잭션에서 원장에 쓴 결정을 그대로 보고서에 싣는 함수이고, 보고서만 고치면 원장 결정과 공개 정산이 어긋나 `RunDB.outcome` 의 대조 검증이 깨진다. `correct` 는 부모 본문을 복사하므로 정상 경로는 항상 같은 목록을 넘긴다. 사유 검사는 `unfinished` 필드가 없는 과거 기록용으로 남기고 `coverage_unfinished` 를 집합에 더했다(새 사유 문자열은 없다). `coverage_unfinished` 정산은 처음부터 `unfinished` 에 후보 ID 를 담아 이제 목록 검사로도 막힌다.
  - **NB-1:** `engine/runtime.py` 의 BOLA 경로 불일치 2회 누적 종료는 `planner_completed` 로 끝나면서 `planner_terminal_outcome` 을 None 으로 남겼다. 엔진이 남은 작업이 막혀서 끝낸 종료이므로 `incomplete` 를 대입한다. 검토 재현에서는 이 경로의 `bola_candidate_unassessed` 가 `coverage_unfinished` 로 정산돼 결과가 이미 `incomplete` 였다. BOLA 평가가 활성으로 잡히지 않는 실행이라면 기계 판정만 남을 수 있었는데, 그런 실행은 만들어 확인하지 않았다. 마지막 기록 결정은 여전히 `continue` 라 공개 보고서의 `planner_terminal` 은 바뀌지 않는다.
  - **NB-2:** 같은 파일의 BOLA 재계획이 `complete` 를 `continue` 로 기록할 때 `proposed_outcome` 을 None 으로 지운다(`planning.py` `_append_ready_family_reads` 와 같은 불변식).
  - **테스트:** `tests/test_required_work_retirement.py` 에 7개(매개변수 포함): 신규·과거 사유 각각 rev 0 → `incomplete` 주석 → `complete` 시도(원장 경로와 `publish_correction` 직접 호출, 목록 유지·누락 둘 다)가 거부되고 head·`RunDB.outcome`·`RunDB.result` 가 `incomplete` 에 머무름, 직접 2단계 호출(목록 없는 1단계 거부, 목록 있는 1단계 허용 뒤 2단계 거부), `coverage_unfinished`(목록 있음·없음)와 목록 없는 과거 `required_work_unfinished`, 짝으로 미완료 없는 실행의 `complete` 정정과 `incomplete` 주석 두 번이 게시됨. 수정 전 `run_db.py` 로 돌리면 앞의 5개가 실패하고 짝 테스트와 목록 없는 과거 사유 사례는 통과한다. `tests/test_planner_terminal_outcome.py` 에 2개: 재계획으로 바뀐 결정이 `continue`/None 으로 기록됨(NB-2), 경로 불일치 종료가 정산에 `planner_outcome="incomplete"` 를 넘김(NB-1, 실제 `Planner` + `ScriptedClient`). 두 수정을 되돌리면 둘 다 실패한다.
  - **검증:** 검토 재현 스크립트 `verify_second_review.py` 는 거부된 직접 게시를 `with db:` 안에서 잡아 위조 원장 행을 커밋하므로 이제 보고서 대조에서 `ValueError` 로 멈춘다. 실제 기록자처럼 거부 시 되돌리는 두 줄만 고친 사본으로 돌리면 `second_line_blocked_after_note`·`legacy_blocked_after_note` 가 `true`, 정정 후 결과가 `incomplete`·`completed=false` 로 뒤집혔고 나머지 시험 결과는 같다. Linux, `.venv/bin/python -m pytest -q -p no:cacheprovider` 를 두 번(문서 수정 전·후) 돌렸고 두 번 모두 실패 16건으로 기준선과 같은 노드다(`test_approval_traffic_read` 2, `test_architecture` 6, `test_artex_published_report` 5, `test_examples` 1, `test_traffic` 1, `test_ui_pdf_analysis` 1). 수집 5,510건(직전 기록 5,501 + 신규 9). 간헐 실패하는 `test_proxy` 노드는 두 번 다 통과했다. 이 저장소의 pytest 설정(`addopts = "-q"` 와 명령의 `-q`)에서는 통과 개수 요약 줄이 출력되지 않아 통과 수는 수집 수에서 실패 수를 뺀 값으로만 셌다.
  - **미검증 범위:** `unfinished` 필드도 미완료 사유도 없는 과거 기록에 주석 정정이 먼저 쌓인 경우는 보고서만으로 미완료를 알 수 없어 `incomplete_work` 항목 검사에만 기대한다. NB-3(`manager.py` 예비 정산 인자)·NB-4(sqlmap 구조 신호)는 범위 밖으로 남겼다. 실제 모델·대상 실행은 하지 않았다.
- **구현(12월 3일, `task_e46552f5bb78`, 커버리지 정산 1a단계, 결정 3, 미커밋·독립 구현 검토 전):** 근거는 저장소 밖 `LLM-Scanner/reports/` 의 "탐색형 점검 커버리지 정산 설계.md"(2절·4.1절)와 "탐색형 점검 커버리지 정산 설계 3차 검토 (carbon).md"(조건 I-1a-1~4, R3-N1, R3-N2)다. 설계 승인은 받았고 구현 검토는 아직이다.
  - **넣은 것(정산 계약):** `settlement.py` 에 생산자 `coverage_ledger`. 규칙은 생성 시 산출물 4종(`coverage_bola`·`coverage_xss`·`coverage_sqli`·`coverage_file_download`), `csv`, `required`, `allow_empty`, 5개 열, `scope:<sha256>` 시도 이름 하나를 강제한다. 정산의 `evaluate` 는 행마다 `unit_id` 형식(`<점검>_<16hex>`, 공백은 `gap_…`), 중복 `unit_id`, `gap` 상태와 `gap_` ID 의 짝, 닫힌 상태(`pass`·`fail`·`review`·`out_of_scope`), `review` 사유 상수(`coverage_bola` 는 `verifier_review` 하나, 나머지는 없음), `pass`·`fail`·`review` 행의 워커·호출 ID 를 보고, 하나라도 어긋나거나 열린 행(`unassessed`·`gap`)이 있으면 영수증을 `invalid` 로 둔다. 수신 함수는 형식이 깨진 장부의 본문을 저장하지 않고, 열린 행만 있는 장부는 남긴다. `ObjectiveSpec` 은 메타데이터 `coverage_scope`(정규 JSON 문자열)의 해시·점검 키를 규칙과 대조하고 범위 문법은 `{"bola":{"methods":["GET"]}}` 하나만 받는다. `settle` 은 커버리지 규칙의 영수증이 유효·선택되지 않았고 `coverage_unfinished` 에 그 점검의 항목(`bola:` 접두)이 없으면 `coverage:<artifact>:unverified` 를 스스로 더한다. `SettlementStore.correct` 와 `run_db.publish_correction` 은 같은 함수(`unverified_guarded_rules`)로 고정 기준(`runs.criteria`)과 부모 정산을 대조해 `complete` 정정을 거부한다(`cannot mark unverified coverage complete`). 직전에 넣은 `unfinished` 방어선은 그대로 두고 그 뒤에 얹었다. 문자열 목록은 `README.md` "커버리지 정산 계약 (1a단계)" 표에 있다.
  - **아직 없는 것:** 장부를 계산하는 엔진 코드, 실험 설정·UI 의 선언 필드(`coverage_checks`), BOLA 검증기 표식, 플래너 연동(모두 1b). 그래서 지금 이 규칙을 선언한 실행은 항상 `incomplete/coverage_unfinished` 다. 실험 JSON 과 UI 작업 저장은 이 생산자가 든 `criteria` 를 불러올 때 거부한다(`run_plan.py`, 문구 `coverage_ledger criteria cannot be declared in an experiment config`). HTTP 실행 시작은 설계대로 메타데이터와 해시가 맞는 규칙을 받지만 그 실행은 영수증이 없어 미완료로 끝나고 정정도 거부된다. 정정 방어를 `xss_verifier`·`file_download_verifier` 로 넓히는 것은 이때 사용자 결정 전이라 넣지 않았다. 이후 사용자 결정으로 넓혔다(아래 `task_c6c636254df3` 구현 항목).
  - **설계와 다르게 한 곳:** ① 설계는 1a 가 `settlement.py`·`run_db.py`·`types.py` 만 고친다고 했으나 `run_plan.py` 에 위 거부 한 곳을 더했다. 설계는 "실험 설정에 필드가 없다"고 봤지만 기존 `criteria` 필드로 이 생산자가 들어올 수 있었고, 그대로 두면 설정은 읽히고 실행 시작 뒤 `ObjectiveSpec` 생성에서 처리되지 않은 `ValueError` 로 죽는다. ② 결정 본문의 `coverage`·`coverage_unfinished`·`file_download_unfinished` 키는 커버리지 규칙이 있는 실행에만 쓴다. 모든 실행에 쓰면 기존 실행의 결정 바이트가 바뀐다. ③ 스스로 낮추는 조건과 정정 방어는 `validations` 에 더해 `selected` 도 본다. 서로 다른 유효 장부 둘이 들어와 선택되지 않은 경우(`conflicting_results`)도 `unfinished` 가 비지 않게 하려는 것이다. ④ `unit_id` 접두는 설계의 `[a-z]+` 대신 그 규칙의 점검 이름(`bola`, `file_download` 등)으로 고정했다(검토 R3-N2). ⑤ `coverage` 건수의 세부는 `details` 키 하나의 `[이름, 수]` 배열로 뒀다(설계는 키 이름을 정하지 않았다).
  - **검증:** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_coverage_ledger_settlement.py`(신규 126개, 매개변수 포함) 통과. 규칙 불변식·범위 대조·행 검사·위조와 재사용·범위 해시 불일치·빈 장부·영수증 없는 정산·정정 거부마다 허용 사례를 짝지었다. 대상 경로에 `/home/x`, `/private/y`, `?sid=1&token=` 이 있는 단위의 장부는 닫은 `run.sqlite3` 를 다른 폴더로 복사해 열어도 입력 시 보관한 바이트와 같고, 원문 경로를 `unit_id` 로 쓴 장부는 본문이 저장되지 않는다. 커버리지 규칙이 없는 정산 여섯 경우의 결정 본문 SHA-256 은 이 변경 전 작업 트리에서 뽑은 값과 같다. 구현 일곱 곳(자기 하향, 정정 방어 함수, `publish_correction` 쪽 호출, 행 검사, 규칙 불변식, `ObjectiveSpec` 검사, 실험 설정 거부)을 하나씩 끄면 각각 이 파일의 테스트가 실패했다. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 는 실패 16건으로 기준선과 같은 노드다(`test_approval_traffic_read` 2, `test_architecture` 6, `test_artex_published_report` 5, `test_examples` 1, `test_traffic` 1, `test_ui_pdf_analysis` 1). 환경: Linux, Python 가상환경 `.venv`, 네트워크·모델·대상 요청 없음.
  - **미검증 범위:** 실제 엔진이 만든 장부는 없다(1b). 워커 실행 ID 와 검증기 호출 ID 가 가리개에 걸리지 않는다는 것은 대표 형식 세 가지로만 확인했다. `coverage` 건수가 선택된 장부의 행 수와 맞는지는 정산이 대조하지 않는다. 검증기 생산자와 같은 점검의 병용 거부는 현재 범위 문법으로 닿을 수 없어 문법을 늘린 테스트로만 확인했다. Artex 화면과 `artex-web` 테스트는 건드리지 않았고 돌리지 않았다. 스크립트 엔진의 통과는 실제 제공자 검증이 아니다.
- **구현(12월 3일, `task_8bfb460a08cf`, 커버리지 정산 1b단계: BOLA 읽기 장부와 선언, 미커밋·독립 구현 검토 전):** 근거는 저장소 밖 `LLM-Scanner/reports/` 의 "탐색형 점검 커버리지 정산 설계.md" 4판(3절, 4.2·4.3, 5절), "탐색형 점검 커버리지 정산 설계 3차 검토 (carbon).md"(I-1b-1~7), "커버리지 1a 구현 검토와 설계 4판 1b 확인 (carbon).md"(I-1b-Final-1~6, A-N1)다. 설계와 최종 확인 검토가 다른 곳은 검토를 따랐다. 구현 검토는 아직이다.
  - **누가 무엇을 쓰고 읽는가:** 운영자가 실험 설정(파일 또는 Artex 작업)에 `coverage_checks: {"bola": {"methods": ["GET"]}}` 를 적는다. `run_plan.apply_coverage_checks` 가 `coverage_ledger` 규칙과 메타데이터 `coverage_scope` 를 만든다. 검증기 `bola_verify_case` 는 공개 판정·사유 코드를 그대로 두고 finding 의 `collection.chain_evaluation` 에 "사슬을 어디까지 평가했는가"를 적는다. 워커 요약기(`app.py`)가 그 표식, 증거 호출 ID(운영자 정책 참조 제외), 응답 상태, 문맥 참조, 로그인 결과(잘리기 전 도구 결과에서), 관찰·인벤토리한 HTML 문서를 요약에 싣는다. 엔진은 신규 `src/base_harness/coverage.py` 의 `bola_units` 로 장부를 계산하고, 정산할 때 워커 산출물의 마스킹 거래·finding 과 다시 대조한 뒤 영수증(`coverage_bola`)·`coverage_unfinished`(`bola:<unit_id>`)·건수를 정산에 넘긴다. 플래너(`planning.py`·`iterative.py`·`bola_queue.py`)와 압축은 같은 함수의 결과로 "닫힌 경로"를 판단한다. 문자열 목록은 `README.md` "커버리지 정산: BOLA 읽기 장부와 선언 (1b단계)" 표에 있다.
  - **1a 에서 바뀐 것:** ① HTTP 실행 시작(`POST /api/v1/runs`)은 이제 `coverage_ledger` 기준이나 `coverage_scope` 메타데이터가 든 요청을 400 으로 거부한다(1a 는 맞는 선언을 받아 미완료로 끝냈다). 선언 입력면은 실험 설정의 `coverage_checks` 하나이고, HTTP 로는 sqlmap 병용 같은 설정 검사를 할 수 없기 때문이다. 프로그램에서 `ObjectiveSpec` 을 직접 만드는 호출은 그대로다. ② `check_coverage_declaration` 이 규칙 없는 `coverage_scope` 메타데이터도 거부한다(A-N1). ③ 1a 테스트 세 곳을 이 계약에 맞췄다: "선언 필드가 알 수 없는 필드"라던 실험·UI 사례 둘은 뺐고(1b 테스트의 허용 사례가 됐다), HTTP 수락 뒤 미완료 테스트는 "HTTP 거부"와 "선언했지만 아무 일도 하지 않은 엔진 실행은 미완료이고 정정도 거부" 둘로 나눴다. 생산자·단위 ID 접두(`bola_`)·범위 해시·영수증 형식은 그대로다.
  - **설계와 다르게 한 곳:** ① HTML 인벤토리 공백은 4판 3.6절 문구가 아니라 I-1b-Final-1 대로다: 유효한 사례 사슬(읽기·POST 검증)이 인용한 거래는 관찰 HTML 에서 빼고, 같은 origin 에서 본문 해시가 같은 문서는 상대 참조가 없거나 디렉터리가 같으면 인벤토리된 것으로 본다. 상대 참조 여부는 요약기가 `src`·`href`·`action`·`data`·`formaction` 속성과 `<base>` 로 판정한다(검토는 판정 방법을 정하지 않았다). ② 플래너 안내는 `bola_guidance.md` 가 아니라 선언형 실행에만 싣는 새 파일 `prompts/planner/bola_coverage_guidance.md` 에 뒀다. 기존 파일을 고치면 선언하지 않은 실행의 플래너 입력이 바뀐다. ③ 새 기록 필드와 검증기 표식은 플래너 입력에서 뺀다. 요약과 finding 이 플래너 payload 에 통째로 직렬화되므로 그대로 두면 선언하지 않은 실행의 입력이 바뀐다. 플래너는 대신 `coverage_status` 를 읽는다. ④ 선언형 실행의 `_unfinished_selected_get` 에 "후보당 사례 라운드 2회" 한도를 넣었다. 설계는 기존 한도가 반복을 막는다고 했으나 그 한도는 계열 후보 분기에만 있었다. ⑤ 선언형 플래너 입력에서 POST 후보의 상태를 `out_of_scope` 로 적는다(설계 표에 없음). ⑥ 공개 자원 코드만 있는 단위의 열린 사유 `public_resource_only`, 권한 거부 진단에 워커의 `blocked` 도구 활동을 더했다. ⑦ 비밀 차단은 별도 공백이 아니라 부분 분석 공백의 사유(`inventory_secret_blocked`)다. 그런 인벤토리는 이미 부분 분석으로 세어진다. ⑧ 3차 검토 I-1b-4("인벤토리 중 하나는 HTML 이나 JS 를 검사")는 4판과 최종 검토의 문서별 규칙이 대신한다.
  - **검증:** 환경은 Linux, 가상환경 `.venv`(Python 3.12), 네트워크·모델·대상 요청 없음. `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_bola_coverage_ledger.py tests/test_bola_coverage_e2e.py tests/test_coverage_ledger_settlement.py` 는 107 + 19 + 126개(매개변수 포함) 통과. `tests/test_bola_coverage_e2e.py` 는 모의 대상(`tests/support/bola_coverage_bank.py`)에 실제 워커 루프·도구(`http_request`, `api_inventory`, `bola_verify_case`)·이벤트 싱크·요약기·엔진·정산을 돌린다. 모델(스크립트 도구 호출), 플래너(스크립트 결정), 브라우저 로그인(결과 모양만 같은 대역)은 대역이다. 달성 사례: 교차 조회가 읽히는 대상(`BOLA_CASE_READ_CONFIRMED` 1건)과 404 로 막는 대상(`BOLA_CASE_DENIED_IN_SCOPE` 1건), `no-store` 없는 응답, 범위 밖 POST 단서가 있는 실행, 후보 0개의 빈 장부, 본문 해시 방식, 읽기 게이트·목록 영수증·운영자 정책 검토(증거 참조 4개)를 거친 두 단계 사례. 달성 사례의 영수증 바이트는 실행 전에 정한 단위 키·워커·호출 ID 로 만든 기대값과 같고, 닫은 `run.sqlite3` 를 다른 폴더로 복사해 열어 영수증·결정·공개 보고서를 대조했다. 미완료 사례(플래너는 모두 `achieved` 를 제안): 거래 0건 인벤토리, 한 계정의 세 요청, 추측 ID 와 같은 기준 본문(본문 해시), 로그인 실패, 다른 경로의 요청으로 부른 검증기, 사례 전에 멈춘 워커, 권한 거부만 있는 실행(짝: 정확한 승인 셋이면 달성), HTML 만 받고 다른 워커의 JSON 인벤토리로 끝낸 실행(짝: 뒤 워커가 다시 받아 인벤토리하면 달성), 같은 계정을 자격증명 참조와 직접 입력으로 두 번 로그인. 각 미완료 사례는 종료 코드 2, `unfinished` 의 `bola:` 항목, 영수증 닫힘 ⇔ 게이트 항목 없음, `complete` 정정 거부를 본다. 기존 두 E2E(`test_bola_two_stage_e2e`, `test_bola_observed_family_e2e`)에는 픽스처가 만든 검증 결과를 선언형 실행으로 정산해 `achieved` 가 되는 단언을 덧붙였다. `tests/test_bola_coverage_ledger.py` 는 검증기 표식(공개 판정 불변, 표식이 남는 경우 7·남지 않는 경우 7, 본문 해시, 제3 계정), E1~E5 의 거부 17건과 짝이 되는 허용, 쿼리 값·키, 공개 자원, 경로 형태, 정산 시 재대조, 공백(발견·계정·JS·부분 분석·HTML 규칙), 1a 영수증 계약 정합, 플래너·대기열·장부의 일치와 닫힌 경로의 두 번째 계정 후보, 선언하지 않은 실행의 플래너 입력, 선언 입력 검증(실험 JSON 14건 거부, sqlmap, UI), 새 실험 파일과 기존 파일의 바이트(SHA-256 고정)를 본다. 구현 아홉 곳(E1, E2~E5, 본문 해시의 기준 본문 조건, HTML 공백, 정산 시 재대조, 플래너 payload 의 장부, `Planner.decide` 의 장부, 인벤토리 공백, 계정 정규화)을 메모리에서 하나씩 끄면 각각 새 테스트가 실패했다. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 는 두 번 돌려 두 번 모두 실패 16건으로 기준선과 같은 노드다(`test_approval_traffic_read` 2, `test_architecture` 6, `test_artex_published_report` 5, `test_examples` 1, `test_traffic` 1, `test_ui_pdf_analysis` 1). 둘째 실행 뒤에는 테스트 둘(UI 시작 경로, 로그인 계정 정규화)과 이 문서만 더했고 두 테스트 파일을 다시 돌려 통과했다. `artex-web` 은 `node --test server.test.mjs` 14개 통과, `npx tsc --noEmit` 오류 없음.
  - **선언하지 않은 실행:** 엔진·플래너·대기열·압축의 장부 경로를 타지 않는다(선언 여부는 `coverage.bola_scope` 하나로 읽는다). 정산 결과, 레거시 BOLA 게이트, 플래너 입력 문자열은 그대로다. 바뀌는 것은 공개 보고서의 기록이다: 읽기 검증 기록과 워커 요약에 새 필드가, BOLA 읽기 finding 의 `collection` 에 `chain_evaluation` 이 모든 실행에서 실린다(설계 3.2·3.3).
  - **미검증 범위:** 실제 대상(`bank.ctype.cloud`)의 응답 형식·헤더, 실제 모델이 새 안내로 단위를 닫는지, 실제 `browser_login` 결과(테스트는 같은 결과 모양을 내는 대역 도구), 브라우저가 만든 HTML 캡처가 인벤토리 규칙에 어떻게 걸리는지, Artex 화면에서의 체크박스 동작(타입 검사와 서버 테스트만)은 확인하지 않았다. 계열 E2E 의 선언 변형은 픽스처가 실제 도구로 만든 검증 결과를 실제 이벤트 싱크·요약기·엔진으로 정산하지만, 발견(인벤토리) 요약은 손으로 적은 값이다. `coverage` 건수와 장부 행 수의 일치는 여전히 정산이 대조하지 않는다. 두 로그인 계정과 JSON 응답 하나의 인벤토리만으로 후보 0개 달성에 이르는 길은 설계가 받아들인 한계("방문하지 않은 페이지의 경로는 장부에 없다")로 남아 있다. `test_architecture` 의 기존 실패 두 건(`planner`·`engine`)의 위반 목록에 `coverage` 가 더해졌다(`bola_coverage` 와 같은 종류, 새 실패 노드는 없음). 스크립트 모델·플래너의 통과는 실제 제공자 검증이 아니다.
- **구현(12월 3일, `task_7db4c386a5b2`, 독립 검토 "커버리지 1b 구현과 정정 방어선 검토 (carbon)" B-B1·A-N1 반영, 미커밋):** 보고서 사본은 저장소 밖 `LLM-Scanner/reports/` 에 있다.
  - **B-B1 정정 결정의 상태·판정·결과 정합:** `run_db.publish_correction` 의 미완료·미검증 방어선은 `assessment == "complete"` 일 때만 동작하는데 보고서의 `objective_outcome`·`completed`·`exit_code` 는 결정의 `objective_outcome` 을 그대로 옮겼다. 그래서 `assessment="incomplete"`, `objective_outcome="achieved"` 인 결정을 직접 넘기면 미완료 실행이 `achieved`·종료 코드 0 으로 게시됐다. 이제 결정의 `objective_outcome` 이 정산 규칙으로 계산한 값과 다르면 거부한다(`correction objective_outcome does not match its assessment`). 규칙은 새로 만들지 않고 `SettlementStore.settle` 의 계산을 `settlement.settled_objective_outcome(status, assessment, stop_reason)` 으로 옮겨 정산과 게시가 같은 함수를 부른다: 상태가 `completed` 가 아니면 결과는 상태 그대로, `completed` 이면 `complete` 이고 종료 사유가 `planner_round_budget` 이 아닐 때만 `achieved`, 그 밖은 `incomplete`. 상태·판정 값이 정해진 집합 밖이면 같은 함수가 거부한다. 또 `correct` 가 부모 본문을 복사한다는 규칙에 따라 정정의 `status`·`stop_reason` 이 부모와 다르면 거부한다(`correction status differs from its parent` 등). 부모 값은 같은 파일의 원장 행(`decisions`)에서 읽고, 원장 행이 없으면 보고서 head 의 정산·보고서 필드에서 읽으며, 어느 쪽에도 없는 최소 보고서는 결과 규칙만 적용한다. 이 검사가 없으면 상태를 `failed` 에서 `completed` 로 바꾸거나 종료 사유를 `planner_round_budget` 에서 다른 값으로 바꾼 정정이 정합한 결정처럼 보여 다음 리비전에서 `achieved` 로 올라갈 수 있다. 기존 방어선과 오류 문구는 그대로이고 새 검사는 그 뒤에 있다. `correct` 의 결정은 상태·종료 사유를 복사하고 `completed` 일 때 같은 식으로 결과를 정하며 `planner_round_budget` 의 `complete` 를 먼저 거부하므로 모두 통과한다.
  - **다른 게시 경로 조사:** `publish_correction` 의 저장소 안 호출자는 `SettlementStore.correct` 하나다(`correct` 자체는 `src/` 안에서 부르는 곳이 없고 테스트와 프로그램 API 가 부른다). 결정 행을 쓰는 다른 경로: `settle`(엔진 `runtime.py`, `manager.py` 예비 정산 세 곳)은 결과를 같은 함수로 계산한다. 승인 게시(`approval_publication.py` 최초, `approval_correction_publication.py` 정정)는 `report/approval_validation.py` `_validate_decision_outcome` 이 상태·종료 사유·결과·판정의 짝을 이미 검사하고 정정은 `achieved` 에서 `incomplete` 로 내리는 것만 받으므로 같은 구멍이 없다. `RunDB.publish`(보고서 작성기·`app.py`)는 결정 행을 쓰지 않고 보고서의 정산 ID 가 현재 결정과 같을 때만 게시한다. 남는 것: 읽기 쪽 `validate_published_verdict` 와 `RunDB.result`/`outcome` 은 결정 행 자체의 판정·결과 정합을 보지 않는다. 원장 행을 SQL 로 직접 쓴 파일만 해당해 이번에 바꾸지 않았다(읽기 오류가 늘어나는 계약 변경이라 결정이 필요하다).
  - **A-N1 HTML 문서 중복:** `app.py` `_html_documents` 는 이미 본 `(url, body_sha256, relative_references)` 문서도 목록에 더해, 한 페이지를 55번 받은 뒤 다른 페이지를 받으면 목록이 55개가 되고 두 번째 문서가 `gap_inventory_html_overflow` 로 빠졌다. 이제 같은 키는 한 번만 센다. 검토가 함께 권한 "검증 호출이 인용한 거래를 관찰 HTML 입력에서 미리 빼기"는 그대로 넣지 않았다. 정산(`coverage.py` `_html_gaps`)은 유효한 시도(`_valid_attempt`)가 인용한 거래만 면제하는데, 요약기에서 모든 검증 호출의 거래를 빼면 무효 시도의 거래까지 면제되어 정산 규칙이 넓어진다. 대신 검증 호출(읽기·POST)이 인용한 거래는 중복 키에 거래 ID 를 더해 따로 남긴다. 그래서 증명 거래가 같은 페이지의 일반 거래를 대신하지 않고(면제되면 공백이 사라지는 것을 막음), 정산의 면제 판단은 전과 같다.
  - **테스트:** `tests/test_required_work_retirement.py` 에 10개(매개변수 포함): 미완료 목록이 있는 실행과 없는 실행 각각에서 `incomplete` 판정에 결과 `achieved`·`failed`·`cancelled` 를 단 직접 정정이 거부되고 head·`RunDB.outcome`·`RunDB.result`(종료 코드 2)·원장 현재 결정이 그대로임, 짝으로 같은 정정에 계산된 결과(`incomplete`)를 달면 게시됨, 상태·종료 사유를 바꾼 정정 거부, `correct` 로 `complete`·`incomplete` 정정을 두 번 이어 게시하면 결과·종료 코드가 `achieved`/0, `incomplete`/2 임. `tests/test_bola_coverage_ledger.py` 에 2개: 같은 페이지 55번 + 다른 페이지 1번이 문서 2개·누락 0, 서로 다른 문서 51개는 50개·누락 1(짝), 증명 거래와 같은 페이지의 일반 거래가 각각 남아 장부에 그 페이지의 HTML 공백이 남음. 수정 전 코드로 돌리면 거부 사례 8개와 HTML 2개가 실패하고 `correct` 짝 2개는 통과한다.
  - **검증:** 환경은 Linux, `.venv`, 네트워크·모델·대상 요청 없음. 대상 파일 6개(`test_required_work_retirement`, `test_bola_coverage_ledger`, `test_coverage_ledger_settlement`, `test_v2_write_guard`, `test_planner_round_diagnostics`, `test_portable_run`) 통과. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 한 번: 실패 16건으로 기준선과 같은 노드(`test_approval_traffic_read` 2, `test_architecture` 6, `test_artex_published_report` 5, `test_examples` 1, `test_traffic` 1, `test_ui_pdf_analysis` 1). `test_architecture` 의 `run_db` 위반 목록은 기존 `report` 하나 그대로다(`run_db` 는 이미 `settlement` 에서 가져오고 있었다). 간헐 실패하는 `test_proxy` 노드는 통과했다.
  - **미검증 범위:** 실제 엔진 실행에서 같은 HTML 을 50번 넘게 받는 경우는 단위 테스트로만 확인했다. 검토 재현 스크립트는 저장소 밖이라 돌리지 않았고 같은 조건을 테스트로 다시 만들었다. 실패·취소 상태로 끝난 실제 실행에 대한 `correct` 정정은 이번 테스트에 없다(규칙상 결과는 상태 그대로).
- **구현(12월 3일, `task_c6c636254df3`, 정정 방어를 검증기 생산자 기준까지 확대, 설계 Q3, 미커밋):** 근거는 사용자 결정("검증기가 남긴 유효한 기록이 없는 기준이 있는 실행은 정정으로 complete 로 올릴 수 없다")과 저장소 밖 `LLM-Scanner/reports/` 의 "탐색형 점검 커버리지 정산 설계.md" 4판 Q3(권고: 넓힌다, 3차 검토 동의).
  - **바꾼 것:** `settlement.py` `_CORRECTION_GUARDED_PRODUCERS` 에 `xss_verifier`, `file_download_verifier` 를 더했다. `SettlementStore.correct` 와 `run_db.publish_correction` 이 같은 함수 `unverified_guarded_rules` 로 고정 기준(`runs.criteria`)과 부모 정산을 대조하므로 두 경로가 함께 넓어졌다. 거부 문구는 기존 `cannot mark unverified coverage complete` 를 그대로 쓴다(공개 문자열을 늘리지 않음).
  - **"검증됨"의 출처:** 새 규칙은 없다. 정산의 `evaluate` 가 그 기준의 영수증을 `valid`·`valid_empty` 로 판정하고 선택(`selected`)했는지, 커버리지 생산자와 같은 판단이다. 영수증 본문은 기존 `collect_outputs` 가 `verified_xss_rows`(검증기 `FAIL` 판정의 확인된 실행 사슬)와 `verified_file_download_rows`(`FAIL`·`PASS` 판정의 복원된 다운로드 사슬)로 만든다. 두 기준은 생성 시 `required=true`, `allow_empty=false` 가 강제되어, 행 없는 영수증은 `invalid` 이고 그 실행의 첫 정산은 이미 `required_evidence_unverified`/`incomplete` 다. 이번 변경은 그 실행을 운영자가 `complete` 로 올리는 길만 닫는다. 검증기를 실제로 돌려 나온 REVIEW 의 취급은 바꾸지 않았다: BOLA 장부의 `verifier_review` 는 계속 닫힌 단위이고, XSS 검증기의 REVIEW 는 지금도 `verified_xss_rows` 의 행이 아니므로(기존 규칙) REVIEW 만 있는 XSS 실행은 이제 `complete` 정정도 거부된다.
  - **첫 정산 불변:** `settle` 은 `unverified_guarded_rules` 의 결과 중 커버리지 산출물(`COVERAGE_ARTIFACTS`)만 읽고, 그것도 커버리지 규칙이 있는 실행에서만 부른다. 그래서 검증기 기준만 있는 실행과 커버리지·검증기 기준이 함께 있는 실행 모두 결정 본문이 그대로다. 두 검증기 기준은 `required` 라 유효하지 않으면 사유가 이미 정해져 있어, 이미 `complete` 인 정산이 새로 막히는 경우도 없다.
  - **테스트:** 신규 `tests/test_verifier_correction_guard.py` 10개(두 생산자 매개변수): (a) 영수증 없음·머리글만 있는 영수증의 실행에서 `correct` 와 `publish_correction` 직접 호출의 `complete` 정정이 거부되고 head·원장 현재 결정·`RunDB.outcome`(incomplete)·종료 코드 2 가 그대로임, (b) 유효한 검증기 영수증이 있고 다른 기준(`table`)이 빠진 실행은 `correct` 와 직접 게시 모두 `complete`(`achieved`, 종료 코드 0)로 게시됨, (c) 검증되지 않은 실행의 `incomplete` 주석 정정 두 번이 게시되고 그 뒤 `complete` 는 여전히 거부됨. 수정 전 코드에서는 거부 쪽 6개가 `correct` 호출에서 `DID NOT RAISE` 로 실패했고 허용 쪽 4개는 통과했다. 직접 게시 경로의 거부는 수정 전에는 앞의 `correct` 가 먼저 게시해 따로 관찰하지 못했고, 같은 함수를 쓰는 것으로 대신 확인했다.
  - **검증:** 환경은 Linux, `.venv`, 네트워크·모델·대상 요청 없음. `tests/test_verifier_correction_guard.py`, `test_coverage_ledger_settlement.py`, `test_required_work_retirement.py`, `test_xss_goal_settlement.py`, `test_criteria_drafting.py` 통과. 검증기 기준 실행 6종(두 생산자 × 영수증 없음·머리글만·유효)의 첫 정산 결정 본문은 보호 집합을 옛 값으로 되돌린 경우와 정규 직렬화 SHA-256 이 같다. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 한 번: 실패 16건으로 기준선과 같은 노드(`test_approval_traffic_read` 2, `test_architecture` 6, `test_artex_published_report` 5, `test_examples` 1, `test_traffic` 1, `test_ui_pdf_analysis` 1). 간헐 실패하는 `test_proxy` 노드는 통과했다.
  - **미검증 범위:** 실제 엔진이 만든 검증기 영수증(`verified_xss_rows`·`verified_file_download_rows` 의 행)으로 정정까지 이어 본 테스트는 이번에 더하지 않았다(사용자 정의 엔진이 영수증을 직접 넣는 대역). 저장소 밖에 이미 게시된 과거 실행 중 검증기 영수증 없이 `complete` 로 정정할 예정이던 것이 있는지는 확인할 수 없다. 실제 모델·대상 실행은 하지 않았다.
  - **검토 반영(12월 3일, `task_46084be0372f`, 독립 검토 "정정 방어 확대 Q3 검토 (neon)" B-1·NB-1·NB-2):** 보고서 사본은 저장소 밖 `LLM-Scanner/reports/` 에 있다.
  - **B-1 재현:** 검증기 실행은 첫 정산의 `unfinished` 가 비어 있어 영수증 검사가 유일한 방어선이었는데, `publish_correction` 은 그 검사를 보고서 head 의 정산으로만 했고 `incomplete` 정정의 `validations`·`selected` 를 대조하지 않았다. 영수증 없는 실행에서 1단계로 두 값을 `valid`·임의 해시로 바꾼 `incomplete` 정정을 직접 게시하고, 2단계로 `SettlementStore.correct(complete)` 나 직접 `complete` 정정을 하면 `achieved`·종료 코드 0 이 게시됐다(두 생산자 × 두 2단계 방식 모두 재현). `coverage_ledger` 는 첫 정산이 `coverage:<artifact>:unverified` 를 `unfinished` 에 남기고 `unfinished` 보존 검사가 있어 2단계 승격은 막혔지만, 1단계의 위조 판정 게시는 통과했다.
  - **고친 것(`run_db.publish_correction`):** ① 정정은 판정과 무관하게 부모 원장 행의 `validations`·`selected` 를 바꿀 수 없다(`correction validations differs from its parent`, `correction selected differs from its parent`, 기존 `status`·`stop_reason` 검사와 같은 방식). ② `complete` 정정의 보호 기준 검사(`unverified_guarded_rules`)를 head 정산, 부모 원장 행, 첫 정산 셋 모두에 대해 하고 하나라도 미검증이면 거부한다. 첫 정산은 새 함수 `_first_settlement` 가 원장의 `parent` 를 `settle` 이 쓴 뿌리 행(`parent=""`)까지 따라가 읽는다(사슬이 끊기면 None, 나머지 두 본문으로만 판단). 둘을 다 넣은 이유: ① 은 위조 판정이 공개 보고서에 실리는 것 자체를 막고, ② 는 정정이 넘긴 값이 아니라 첫 정산이 기록한 값으로 판단하므로 이 검사 전에 이미 위조 리비전이 쌓인 아카이브에서도 승격을 막는다. 검토의 다른 안(미검증 집합의 단조 보존)은 ② 가 첫 정산 기준으로 같은 결과를 내므로 따로 넣지 않았다. `SettlementStore.correct` 는 부모 본문을 복사하므로 ① 을 항상 만족하고, 첫 정산이 검증한 실행은 ② 를 통과한다. 첫 정산 결과와 정산의 다른 규칙, 정책 가드는 바꾸지 않았다.
  - **테스트:** `tests/test_verifier_correction_guard.py` 에 8개(두 생산자): 1단계 위조(`validations`+`selected`, `selected` 단독) 거부, 3단계 사슬(정상 주석 → 위조 거부 → 정상 직접 주석 → `correct`·직접 `complete` 거부), 위조 리비전이 원장 행과 head 보고서에 이미 있는 아카이브에서 `correct`·직접 `complete` 거부(첫 정산 검사만 남는 경우), 짝으로 유효 영수증 실행의 주석 두 번 뒤 `complete`(3리비전, `achieved`/0)와 주석 뒤 직접 `complete` 게시. 거부 쪽마다 head·원장 현재 결정·`RunDB.outcome`·종료 코드 2 불변을 본다. `tests/test_coverage_ledger_settlement.py` 에 1개: 커버리지 실행의 위조 판정 `incomplete` 정정 거부. 수정 전 `run_db.py`(HEAD)로 돌리면 거부 쪽 7개가 `DID NOT RAISE` 로 실패하고 짝 2개는 통과했다. `_first_settlement` 만 메모리에서 끄면 "이미 있는 위조 리비전" 2개가 실패한다.
  - **NB-1 운영자 영향:** 이 방어선에서 "검증됨"은 기존 영수증 행 규칙을 그대로 따르므로 다음 실행도 `complete` 정정이 거부된다. 기록을 남기려면 `incomplete` 주석 정정을 쓴다. (a) XSS: `verified_xss_rows` 는 `FAIL`(`XSS_BROWSER_EXECUTION`)만 행으로 받으므로 REVIEW 단독 실행뿐 아니라 안전 렌더링이 확인된 `PASS`(`XSS_BROWSER_SAFE_RENDER`) 단독 실행도 거부된다. (b) 파일 다운로드: `verified_file_download_rows` 는 `FAIL`·`PASS` 를 받지만, 실험 설정의 관찰 모드(`ObservedDownloadCase`, `tools/builtin/file_download/observed.py` `evaluate_observed`)는 `FAIL` 아니면 `REVIEW` 만 내고 `PASS` 경로가 없다. 그래서 관찰 모드에서 안전하거나 마커가 부족한 대상은 항상 영수증 0행이고 `complete` 정정이 거부된다. 통제 파일 모드(`TraversalCase`)의 `PASS` 는 계속 유효하다. (c) 이미 게시된 과거 `run.sqlite3` 도 `runs.criteria` 에 두 생산자가 있고 영수증이 미검증이면 이 변경 뒤 같은 거부를 받는다.
  - **NB-2:** `README.md` 커버리지 계약 표의 거부 조건 문구를 "하나라도 유효하지 않거나 선택되지 않은"으로 고치고 새 거부 문구 두 개의 행을 더했다.
  - **검증(반영 후):** 환경은 Linux, `.venv`, 네트워크·모델·대상 요청 없음. 재현 스크립트(저장소 밖 스크래치)를 수정 후 다시 돌려 여섯 경우 모두 1단계에서 거부되고 결과가 `incomplete`/2 로 남음을 확인했다. 관련 파일(`test_verifier_correction_guard`, `test_coverage_ledger_settlement`, `test_required_work_retirement`, `test_v2_write_guard`, `test_planner_round_diagnostics`, `test_portable_run`, `test_xss_goal_settlement`, `test_file_download_goal_settlement`, `test_objective_settlement`) 통과. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 를 두 번 돌렸고 두 번 모두 기준선 16건 노드가 그대로 실패했다. 두 번 모두 같은 작업 트리에서 다른 작업이 `prompts/` 와 프롬프트 테스트를 고치는 중이라 그 시점의 프롬프트 관련 테스트가 추가로 실패했다(1차: `test_planner_conditional_guidance`·`test_planner_terminal_outcome`·`test_prompts`·`test_worker_prompt_layers` 등, 2차: `test_xss_candidate_feedback` 10건). 이 파일들을 바로 다시 돌리면 이 변경이 있을 때와 `run_db.py` 를 HEAD 로 되돌렸을 때 모두 실패 0건이어서 이 변경과 무관한 일시 실패로 봤다. 프롬프트 작업이 끝난 상태의 깨끗한 전체 실행은 하지 못했다. 간헐 실패하는 `test_proxy` 노드는 두 번 다 통과했다.
  - **미검증 범위(반영 후):** 원장 사슬이 끊긴 아카이브(부모 행 누락)는 첫 정산을 찾지 못해 head·부모 두 본문으로만 판단한다. 원장 뿌리 행 자체를 SQL 로 고친 파일은 막지 못한다. 실제 엔진이 만든 검증기 영수증으로 이은 정정 사슬과 실제 모델·대상 실행은 확인하지 않았다.
  - **재검토 반영(12월 3일, `task_03225a8dd432`, "정정 방어 확대 Q3 B-1 재검토 (neon)" B-2):** 위 ① 의 부모 일치 검사가 `sanitize_output` 으로 가린 결정(`public`)과 가리지 않은 원장 부모 행을 비교했다. 산출물 이름에 민감 단어가 든 실행(`auth_check`, `token_table` 등은 `Rule` 이 허용하는 이름이고, 공개 보고서에서 그 판정이 `[masked]` 가 된다)은 `SettlementStore.correct` 의 모든 정정(`incomplete` 주석, `complete` 승격, `complete`→`incomplete` 하향)이 `correction validations differs from its parent` 로 거부됐다(`auth_check` 단독, `xss_verifier`+`auth_check` 로 재현). 이제 원장 부모 행이 있으면 가리기 전 결정과, 원장 행이 없어 head 보고서의 정산(공개 시 가려진 값)으로 대신할 때만 가린 결정과 비교한다(`validations`·`selected`·`status`·`stop_reason` 모두). 마스킹이 우회 통로가 되지 않음: 원장 부모 행이 있는 경우 비교는 원본끼리라 가려지는 산출물의 판정을 바꾸거나 공개된 `[masked]` 를 그대로 넘겨도 거부된다. 원장 행이 없는 파일은 보호 기준 검사에 쓰는 고정 기준도 없어 이 경로의 판단은 이전과 같다. 보호 생산자의 산출물 6종 이름은 민감 단어가 아니어서 `unverified_guarded_rules` 의 판단은 가림의 영향을 받지 않는다. 테스트: `tests/test_verifier_correction_guard.py` 에 10개(보고서는 가리고 원장은 그대로임, `auth_check` 실행의 주석 뒤 `incomplete`·`complete` 정정, 검증된 실행의 하향·재승격, `xss_verifier`+`auth_check` 의 미검증·검증 실행, 같은 실행의 위조 4종(검증기 판정, 민감 산출물 판정, 민감 산출물 `selected`, 공개형 `[masked]` 그대로) 거부). 이 수정만 되돌리면 정당한 정정 5개가 같은 `ValueError` 로 실패하고, `selected` 위조 사례는 `validations` 불일치가 먼저 걸려 문구 단언에서 실패한다. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 한 번: 실패 16건, 기준선과 같은 노드(`test_approval_traffic_read` 2, `test_architecture` 6, `test_artex_published_report` 5, `test_examples` 1, `test_traffic` 1, `test_ui_pdf_analysis` 1), `test_proxy` 통과. 미검증: 실제 엔진이 만든 민감 이름 산출물 실행, 실제 모델·대상 실행.

### 12월 3일 — 조건부 플래너 지침이 첫 증명·라이브 배정 라운드에 꺼져 있고 XSS 게이트가 일부 입력을 영구히 막음

`83a4985` 에서 점검별 플래너 절차를 `user_payload` 의 `*_guidance` 키로 옮긴 뒤, 그 키를 켜는 신호가 실제 설정과 표현을 다 잡지 못했다. 교차 검토 `83a4985`(carbon) B-1~B-3, NB-3 이며 검토 재현 스크립트로 확인했다.

- **증상:** (1) `bank-file-download-basalt.json`·`-spark.json` 은 `file_download` 블록·`auto_criteria` 가 없고 목표에 "file download" 가 없어, 일반 프로필로 탐색·로그인·게시판 조회만 한 뒤 첫 증명 워커를 배정하는 라운드에도 `file_download_guidance` 가 꺼져 있었다. 필수 도구 다섯 개와 동등 표면 병렬 프로브 금지가 그 라운드에 없었다. (2) `goal_kind=xss_execution`·`xss_browser=enabled`·`xss_verifier` 기준·목표의 XSS 가 있어도 1라운드에 `xss_guidance` 가 없었다. 상시 XSS 게이트는 `xss_surface_map` 이 `input_candidates` 에 올린 입력만 프로브하게 했는데, `location.hash` 입력, 스크립트가 만드는 요청·POST 본문, 경로 파라미터, 잘린 출력은 여기에 오르지 않는다. (3) 목표가 "SQL 주입" 이면, 게이트대로 1라운드에 일반 프로필로 소스를 검토한 뒤 2라운드 라이브 `sqli_proof` 배정 때도 `sqli_guidance` 가 꺼져 있었다. (4) 요약이 남지 않은 일반 프로필의 `bola_*` 도구 결정은 `bola_guidance` 를 켜지 못했다.
- **원인:** 신호가 목표 문구의 몇 단어와 이전 작업만 보았다. XSS 신호는 `spec` 을 받지 않았고, BOLA 신호는 `bola_assessment_active` 가 요약의 도구 활동만 본다. XSS 게이트 문장은 83a4985 에서 새로 넣은 것이다.
- **수정(`task_0460d2e6c3fa`, 미커밋):** `planner/iterative.py` 의 신호를 넓혔다. 파일 다운로드는 attachment download, path/directory traversal, 첨부(파일) 다운로드, 경로·디렉터리 조작·순회. XSS 는 위 세 `spec` 값과 목표의 XSS·cross-site scripting·교차/크로스 사이트 스크립팅. SQLi 는 "SQL 주입", "SQL 注入", "SQL インジェクション". BOLA 는 요약 없는 결정의 `bola_*` 도구·`bola_idor` 프로필. "Download the report file" 같은 동사구와 NoSQL·SQLite·mysqli·XSSI 는 계속 끈다. "경로 탐색" 은 발견 단계 표현과 겹쳐 넣지 않았다. SQLi 의 구조 신호는 넣지 않았다. private sqlmap 승인은 하네스 정책과 `Harness(private_sqlmap=…)` 에만 있고 `ObjectiveSpec` 에는 실리지 않는다. XSS 게이트는 "탐색과 프로브를 다른 라운드로 나눈다" 는 뜻만 남기고 `input_candidates` 전제를 뺐으며, 파일 다운로드 게이트에 프로필 이름 `file_download_proof` 를 넣었다. 실험 JSON 은 바꾸지 않았다. 문장 변화는 [프롬프트 변경 기록](../../prompts/CHANGELOG.md) 12월 3일 교차 검토 반영 절에 있다.
- **검증:** `tests/test_planner_conditional_guidance.py` 에 신호 사례(요약 없는 `bola_*` 결정, XSS `spec` 신호 세 가지와 목표 표현 세 가지, SQLi 두 표현, 파일 다운로드 네 표현), 비매칭 사례 세 개, 저장소 실험 JSON 세 개를 그대로 읽어 1라운드와 일반 작업 세 라운드 뒤 4라운드에 지침이 실리는지, "SQL 주입" 목표의 소스 검토 뒤 2라운드, `goal_kind` 실행의 1라운드를 넣었다. 모든 사례에서 `messages[0]` 은 신호 없는 실행과 같다. 수정 전 `iterative.py` 로 돌리면 새 사례 18건이 실패하고(설정 블록이 있는 `bank-file-download.json` 은 수정 전에도 통과), 수정 뒤 모두 통과한다. 같은 파일의 압축 테스트는 실제로 압축이 일어났는지(`compacted`, 글자 수 감소, 생략 항목, 후보 목록 축소)도 확인한다. 전체 스위트 `.venv/bin/python -m pytest -q -p no:cacheprovider` 는 5,488건 수집에 실패 16건으로, 기준선과 같은 노드다.
- **미검증 범위:** 실제 모델·대상 실행은 하지 않았다(스크립트 모델과 단위 테스트만). 넓힌 정규식이 다른 실험 목표에서 지침을 불필요하게 켜는 비용(입력 토큰)은 재지 않았다. `xss_surface_map` 이 위 입력을 후보로 올리지 못하는 것 자체는 고치지 않았다.

### 12월 9일 — lineage 플래너가 접힌 `findings`·`prior_decisions` 표식의 뜻을 듣지 못했고, Iter2 캐시 개선의 원인이 잘못 기록됨 (Iteration 3 S4)

- **증상과 원인:** Iteration 2(`371e601`)가 결정 페이로드에 `findings_folded`와 `...[folded]`를 넣었지만 `prompts/planner/intent_lineage_guidance.md`에는 설명이 없었다. 또 Iter2 보고는 basalt-qwen4의 캐시 적중 개선(13.7% → 31.9%)을 지침 이동 덕으로 적었으나, 실행 `886215f7`의 라운드 첫 요청 40개 중 적중은 2개였고 적중 대부분은 같은 라운드 후속 요청 12개에서 나왔다. gpt-6.2-sol `a81f70ac`의 14.2%도 시스템 프롬프트(라운드마다 4229 토큰)만 적중한 값이다.
- **수정:** 지침 `findings` 항목에 한 문장을 더했다. RFC v6 사본([docs/engineering/intent-context-lineage-rfc-v6.md](../engineering/intent-context-lineage-rfc-v6.md))과 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md)을 저장소에 넣고, 측정 기록과 정정을 수정 기록에 남겼다. [프롬프트 변경 기록](../../prompts/CHANGELOG.md)에 누락된 Iter2 항목과 Iter3 문장을 적었다.
- **검증 명령·환경:** 작업 트리(`371e601` + 미커밋 Iteration 3 병렬 슬라이스 변경), `uv run pytest -q tests/test_intent_lineage_w2b.py tests/test_intent_lineage_integration.py -k "b7 or compaction"`. 결과: 종료 코드 0, 선택된 9개 통과. 처음 쓴 281자 문장에서는 `test_assembled_run_iterative_compaction_reduces_the_model_visible_request`가 실패했다(지침 원본으로 되돌리면 통과). 더한 글자 수 약 213–299자 구간에서만 실패하고 212자 이하·300자 이상은 통과해, 문장을 204자로 줄였다. 이 테스트는 플래너 창 19,200 토큰에 맞춘 길이 민감 테스트이며 여유가 약 8자뿐이다. `git diff --check` 통과, RFC 사본에 절대 홈 경로·비공개 호스트 이름 없음(`grep`).
- **미검증 범위:** 새 문장에 대한 실제 제공자 모델의 반응, 캐시 경계 탐침(S1 0단계)과 실제 실행 재측정, S2·S3 구현의 검증. 전체 테스트 스위트는 실행하지 않았다(작업 지시).

### 12월 9일 — `intent_lineage` R10 `id_excluded` 중단 (`5ce5989c`) 및 Iter1 수정 (`e586a0a`)

- **증상:** 실행 `5ce5989c`(`bank-full-checklist-basalt-qwen4-intent-lineage`)에서 R4·R6·R9의 결정이 `producer_not_clean`으로 세 번 거부됐다(public_events seq 424, 724, 1149). R10에서는 재시도 문장이 `intent #0: id_excluded`뿐이라 모델이 같은 거부를 세 번 반복했고 실행이 `planner_error`로 끝났다(seq 1294–1296).
- **원인:** (1) `sqlmap` 결과가 원본 HAR의 증명 여부와 관계없이 항상 `coverage_incomplete`로 표시됐다. (2) 카드의 공개 자격과 품질 신호가 하나로 묶여, 일부 도구 호출 오류만으로 생산자 전체가 `not_clean`이 되어 참조할 수 없었다(`producer_not_clean`). (3) `prior_decisions[].intent_ids`가 제외된 ID를 걸러내지 않고 플래너에 다시 보였다. (4) 자기 ID·라벨 검사의 진입점이 흩어져 있었다. 재시도 문장은 위치와 코드만 알려 모델이 무엇을 고칠지 알 수 없었다.
- **수정(`e586a0a`, Astra R7 반영):** `sqlmap`은 원본 HAR에서 비밀을 먼저 등록해 증명하고 그 캡처를 `pre_attested`로 표시하며, 증명하지 못한 이유만 `CoverageGap`으로 남긴다. 카드의 `vis`(공개 자격)와 `clean`(품질 신호)을 분리했다. 제외 검사를 `ExclusionState.excluded_identifier`로 모으고 `prior_decisions[].intent_ids`에도 적용했다. 재시도 문장에 고정 안내 문장을 붙이고, 모든 자기 ID가 `id_excluded`인 결정이 두 번 연속 거부되면 `LineageFault(exclusion)`로 멈춘다. 상세는 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 1 절과 [프롬프트 변경 기록](../../prompts/CHANGELOG.md) 12월 8일 Iter1 절에 있다.
- **확인 범위:** Mythos 5.2 아침 준비 감사(저장소 밖)가 이후 실제 실행 6건(합계 220라운드)에서 `id_excluded` 거부 0건을 보고했다. 이 항목을 쓴 작업에서는 실행 DB를 다시 읽지 않았다. **6건 모두 로그인하지 못한 인증 없는 실행이며 정산은 `incomplete`였다.** 따라서 0건은 계정 별칭·인증 컨텍스트 이름·자격 증명 값이 ID에 섞일 수 있는 상황(세션이 있는 실행)을 거치지 않은 결과다.
- **미검증 범위:** 인증된 실제 실행에서의 ID 제외(인증 컨텍스트 이름·자격 증명 값), `pinned_facts.accounts`·`auth_context_handoff` 경로. 아래 HAR 하드닝 항목의 F8과 같다.

### 12월 9일 — `sqlmap.py` HAR 하드닝 (Iter4 `34339ff` + Iter5 F1–F4, Astra Iter5 R1·R2, Mythos R3) 및 잔여 미검증 범위

- **증상과 원인:** `sqlmap`이 쓴 HAR은 외부 도구 산출물이라 형식을 믿을 수 없다. 사전이 아닌 `request`·`response` 구간, 범위를 넘는 JSON 수(`1e400`), 비유한 값이 들어오면 비밀 수집·가림·쓰기 단계가 예외로 끝나거나, 읽지 못한 구간에 든 자격 증명이 다른 곳에 반사된 사본을 가리지 못할 수 있었다(Astra Iter4 R2 #1).
- **수정(Iteration 4, `34339ff`, Astra R4 APPROVE):** 형식 오류 구간은 `{}`로 덮어쓰고 응답을 내보내지 않는다. 그 구간의 텍스트는 `_malformed_section_secrets`가 읽어 자격 증명을 가림 목록에 넣는다. `OverflowError`를 잡고, 비유한 값은 걸러 `allow_nan=False`로 쓴다. 증명(`_attestable_entry`)은 형식 오류 HAR을 증명하지 않는 쪽으로 그대로 둔다.
- **검토 경과(Iteration 5, 기준 `34339ff`, 미커밋):** 모두 저장소 밖 기록이다.
  1. **Mythos 5.2 아침 준비 감사(F1–F9):** F1 증명이 문자열이 아닌 필드를 받음, F2 사전이 아닌 목록 항목을 수집하지 않음, F3 짧은 값·불리언이 가림 목록에 들어감, F4 남은 예외 지점, F6 재시도 문장의 `intent #N` 표기, F7 예산 한도로 멈춘 생산자, F8 인증된 실제 실행 없음, F9 캐시 탐침의 양성 대조·400 처리·`NO_USAGE` 종료 코드. F5는 이 항목의 범위 밖이다.
  2. **Astra Iter5 R1(4건):** #1 `name`·`value`가 문자열이 아닌 필드가 Python repr로 수집되고 산출물에 가려지지 않은 채 남음, #2 형식 오류 최상위 `log`/`entries`가 그대로 공개됨, #3 `_techniques`가 `data=None`·정수·불리언에서 `TypeError`로 `_run_scan`을 끝냄, #4 탐침 오류 본문에서 JSON 이스케이프된 키가 가려지지 않음.
  3. **Astra Iter5 R2:** R1 반영 후 #1 회귀 하나. 목록이 아닌 쿠키 사상(`{"name": "account", "sid": "..."}`)에서 예약어 `"name"`·`"value"`를 필드 객체로만 읽어 다른 쿠키 값을 놓쳤다. 수정 후 1,184개 통과(Astra 보고).
  4. **Mythos 5.2 3·4·5차 검토(R3-1..R3-4, R4 P1+2 P2 → R5 `APPROVE`):** R3-1 `_attestable_entry`·`_sanitize_har`가 함께 쓰는 닫힌 HAR 1.2 필드 허용 목록(`_is_valid_har_field`), R3-2 떨어뜨린 항목의 재귀적 스칼라 잎 수집기(`_dropped_leaf_secrets`, HAR 메타데이터 속성·Python repr 제외), R3-3 240-shape 시드 잎 부재 속성 테스트, R3-4 문서 동기화. 4차 검토에서 발견된 키 기반 인증 스킴(`Basic`/`Token`/`ApiKey`/`Negotiate`/`Proxy-Authorization`) 누락, `_FIELD_LABELS` 값 필터링 및 쉼표/공백 페어 절삭, `_TEXT_PAIR` 2차 시간 정규식(64 KB 6.5 s → 3 ms)을 모두 수정해 5차 검토 `APPROVE`를 받았다.
- **수정(Iteration 5):** `sqlmap.py`는 위 F1–F4·R1 #1–#3·R2 #1·R3-1..R3-3·R4 P1+2 P2를 반영한다(`_is_valid_har_field` 공유 HAR 1.2 허용 목록, `_dropped_leaf_secrets` 키 보존·메타데이터 제외 재귀 수집기, 선형 `_TEXT_PAIR`, 형식 오류 `log`/`entries` 빈 컨테이너 치환, `_techniques` 목록 `data` 검사, 240-shape + 120-shape 시드 잎 부재 속성 테스트). `script/probe_prompt_cache.py`는 `V_POS` 양성 대조, 모양별 HTTP 400·422, `NO_USAGE` 종료 코드 3, 자르기 전 `_secret_pattern` 가림을 더했다(F9, R1 #4). `planner/iterative.py`는 재시도 문장을 `intents[<i>]`로 바꿔 RFC v6 §5.4 a′·e행을 덮어쓴다(F6). 행별 상세는 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 5 절에 있다.
- **검증 명령·환경:** Iteration 4는 커밋 `34339ff`의 `tests/test_sqlmap_characterization.py`와 Astra R4 검토가 근거다. Iteration 5는 Mythos 5.2 Round 5 `APPROVE` 기준 관련 테스트 16개 파일 `pytest` **1,300개 통과, 3개 건너뜀**(119.81 s), 수정 `.py` 9개 `ruff check` 오류 0건, `git diff --check` 통과, 60,000-case 퍼즈 예외 0건, 5,842-case 무작위 누출 탐색 누출 0건, 실제 `sqlmap 1.10.11.91#dev` 루프백 연기 시험(`pre_attested` 유지, 누출 0건)이 근거다.
- **미검증 범위(Iteration 5):** 전체 저장소 테스트 스위트, 인증된 실제 스캔(아래 F8), `V_POS`를 더한 탐침의 실제 제공자 실행(모의 HTTP 클라이언트로만 확인), F6 문장에 대한 실제 제공자 모델의 반응. 연기 시험은 형식이 올바른 실제 HAR 경로만 거치며 형식 오류 HAR은 테스트 입력으로만 확인했다.
- **남은 항목(다음 스프린트):** F7 예산 한도로 멈춘 생산자 처리. F8 인증된 실제 실행: 지금까지의 실제 실행은 모두 로그인 전에 실패해(`browser_login`이 `page_navigation`에서 22 ms, 샌드박스 프록시 CA를 Chromium이 거부) 인증된 `pre_attested` sqlmap HAR을 실제로 만든 적이 없다. `sqlmap.py` 모듈 분할도 다음 스프린트로 미뤘다.

### 12월 11일 — BUG-14 · 예산·시한으로 멈춘 sqlmap 스캔 하나가 실행 전체의 비밀 커버리지와 플래너 lineage를 무력화함

Opus 5.5 실행 `14f39847`에서 sqlmap 스캔 두 건이 요청 예산에 걸려 종료됐다. 종료된 sqlmap은 `traffic.har`를 쓰지 못했고, 기준 `d102236`의 도구는 HAR 증명 실패를 실행 전체의 `producer_unattested` 공백으로 기록했다. 그 뒤 55분 동안 `api_inventory`·`run_api_inventory`는 `secret_coverage_incomplete`로 보류됐고, 플래너 lineage는 `subject`·`check`·`reason_code`·`accounts`를 비웠다. [사후 분석 2.3, P0-1](../engineering/postmortem-14f39847-b179fd4f.md)

- **원인:** sqlmap이 보낸 모든 요청은 도구의 로컬 게이트웨이(`_BoundedGateway`)를 거쳐 대상에 전달되고 응답도 게이트웨이가 읽는다. 그러나 증명은 sqlmap이 정상 종료할 때만 쓰는 HAR에만 의존했다.
- **수정:** 게이트웨이가 전달한 교환을 직접 기록한다(`_GatewayState.settle`). 스캔과 대조 요청이 끝나면 `seal`이 새 요청을 받지 않고 진행 중인 교환을 최대 20초 기다린다. HAR이 없거나 읽을 수 없을 때만 이 기록을 HAR과 같은 `_attest_raw_har` 규칙과 수집기로 증명한다. 응답 본문은 sqlmap이 읽는 형태(gzip·deflate 해제, UTF-8 아니면 base64)로 기록한다. 매니페스트에는 `secret_attestation: "gateway_log"`를 남긴다. 게이트웨이 기록의 값은 모든 산출물 마스킹에도 쓴다.
- **유지한 실패 차단:** 기록되지 않은 교환(본문을 읽기 전 거부, 기록 한도 초과, 기한 내 미종결), 해제할 수 없는 응답 인코딩, UTF-8이 아닌 요청 본문이 있으면 증명하지 않고 기존 공백을 남긴다. 읽었지만 증명하지 못한 HAR(시한 초과 뒤 남은 HAR, 항목 부족)은 자체 레코드를 가져오므로 게이트웨이 기록으로 대신하지 않는다. 기존 HAR 증명 경로와 `CoverageGap` 값은 바꾸지 않았다.
- **수정 전 실패 확인:** 실제 sqlmap(`1.10.11.91`, 로컬 SQLite HTTP 대상, `max_requests=6`, level 3)으로 예산 초과를 재현했다. 기준 소스에서는 `producer_unattested: 1`, 쿠키·토큰 판정 `None`, `run_api_inventory` 보류였다. 수정 후에는 공백 없음, 쿠키·토큰 `True`, 무관한 값 `False`, 보류 없음이었다. 같은 재현에서 기준 소스도 `traffic.txt` 산출물에 대상 응답의 쿠키·토큰 원문을 남겼다. 수정 후 게이트웨이 값으로 마스킹해 산출물에 원문이 없다.
- **검증:** Linux, Python 3.12.14. `uv run --locked pytest -o addopts= -q tests/test_sqlmap_tool.py tests/test_sqlmap_attestation.py tests/test_sqlmap_gateway_attestation.py tests/test_intent_lineage_live_host.py` 358건 통과. 관련 비밀·인벤토리 스위트(`test_sqlmap_characterization`, `test_sqlmap_detection_options`, `test_private_sqlmap_tool`, `test_run_secret_coverage`, `test_api_inventory`, `test_run_api_inventory`, `test_proxy_secret_inventory`, `test_bola_inventory`, `test_oracle_secrets`, `test_har_sanitize`) 950건 통과. 파일별 전체 스위트는 기준 `d102236` 작업 트리와 실패 집합(72건)이 같다. 변경 파일의 `ruff check` 진단은 0건이다. 기존 계약 테스트 `test_p0_9_*` 두 개는 HAR이 없는 경우의 기대를 바꾸고, 게이트웨이 기록이 불완전한 짝 사례로 공백 유지를 계속 확인한다.
- **미검증·후속:** 실제 공급자 실행과 `14f39847` 재실행은 하지 않았다. 증명 불가 공백이 생기면 실행 전체가 막히는 구조(P0-1 b), lineage가 호스트 상수 열거값을 비밀 검사에 넣는 문제(P0-1 c), `secret_coverage_gap` 이벤트(P0-1 d)는 계약 변경이라 이 수정에 포함하지 않았다. 독립 설계·구현 검토는 아직 없다.
- **Astra 6.2 교차 검토(기준 `72f4bb0`, 구현 검토) BLOCK 5건과 반영:** 모두 반영했다. 위 "유지한 실패 차단"과 "HAR이 없거나 읽을 수 없을 때만"은 아래 규칙으로 좁혀졌다.
  1. 증명하지 못한 경로(응답 인코딩 `br`, 기록 한도 초과)의 `traffic.txt`에 응답 본문 토큰이 남았다. 게이트웨이는 이제 읽은 모든 교환에서 값을 수집한다(`_GatewayState.observe`). 기록 한도를 넘어 기록하지 못한 교환과 깨끗하게 읽지 못한 본문도 포함하며, 증명 여부와 관계없이 이 값을 마스킹에 쓴다.
  2. UTF-16 JSON 응답이 토큰을 찾지 못한 채 증명됐다. UTF-8이 아니거나 BOM 또는 NUL이 있는 본문(`_clean_text`)은 `truncated`로 기록해 증명하지 않는다. BOM이 없는 UTF-16도 유효한 UTF-8이므로 NUL로 걸러 낸다. 응답 본문은 BOM, 선언된 charset, UTF-16 순서로 최선의 해독(`_masking_reading`)을 남겨 마스킹에만 쓴다.
  3. 상류 응답을 읽다가 끊긴 교환(상태 줄·헤더·본문 일부, 시간 초과, 리셋)이 빈 502로 증명됐다. 이제는 기록하지 않으므로 증명할 수 없다. 연결 실패나 요청 송신 실패처럼 상류에서 아무것도 읽지 않은 경우만 게이트웨이 502로 기록한다.
  4. 파싱됐지만 객체가 아닌 HAR(`[]`, `"str"`, `123`)을 게이트웨이 기록이 대신 증명했다. UTF-8이 아닌 HAR 바이트에서는 `UnicodeDecodeError`로 도구가 중단됐다. `_read_raw_har`는 HAR이 없거나, UTF-8 텍스트가 JSON이 되기 전에 끊긴 경우에만 게이트웨이 대체를 허용한다. 객체가 아닌 JSON 값, UTF-8이 아닌 바이트, BOM이 있는 HAR은 읽은 HAR로 보고 공백을 남긴다. `_read_json`도 `ValueError`·`RecursionError`를 `None`으로 처리한다.
  5. 읽을 수 있는 HAR이 증명하면 게이트웨이만 본 값이 등록되지 않았다. 이제 HAR 증명값과 게이트웨이 수집값의 합집합을 등록한다(`_run_secrets`). 게이트웨이 기록이 증명할 때는 이전처럼 모든 마스킹 값을 함께 등록한다. HAR 경로에 `traffic.txt`의 값까지 더하는 안은 `test_sqlmap_characterization`이 고정한 등록 목록을 바꾸므로 넣지 않았다.
- **검토 반영 검증(2026-12-11 18:58):** Linux, Python 3.12.14. `tests/test_sqlmap_gateway_attestation.py`에 BLOCK별 회귀 사례 10건을 추가했다. 짝을 이루는 허용 사례도 함께 넣었다: 일반 UTF-8 본문, 중간에 끊긴 HAR, 연결 거부 502. 기준 `72f4bb0` 소스에서는 12건이 실패했고 수정 후 모두 통과한다. 12건은 새 거부 사례 9건, 산출물 전체 마스킹 검사로 강화한 기존 거부 사례 2건(`br`, 한도 초과), 요청 본문에 `truncated`를 기대하도록 바꾼 단위 사례 1건이다. 중간에 끊긴 HAR 사례는 허용 짝이라 기준 소스에서도 통과한다. `uv run --locked pytest tests/test_sqlmap_gateway_attestation.py tests/test_sqlmap_attestation.py tests/test_sqlmap_tool.py` 355건 통과(22+133+200). `test_sqlmap_characterization`(297), `test_sqlmap_detection_options`(245), `test_intent_lineage_live_host`(13), `test_har_sanitize`(251), `test_har_sanitize_framing`(426)도 통과했다. 변경 파일의 `ruff check` 진단은 0건이다. 실제 sqlmap(`1.10.11.91`, 로컬 JSON 대상)에서 예산 초과(`max_requests=3`)는 `gateway_log`로 증명되고, 정상 완료는 HAR로 증명됐다. 두 경우 모두 공백과 산출물 원문 노출이 없었다. 기준 소스와 결과가 같아 회귀는 없다. 이 실제 실행은 BLOCK 사례를 재현하지 않는다.
- **검토 반영 미검증:** 실제 brotli·UTF-16 대상에 대한 실제 sqlmap 실행, 전체 저장소 스위트, 수정 구현에 대한 독립 재검토.
- **Astra 6.2 재검토(기준 `5127c82`) 남은 경계 사례 3건과 반영:** 항목 2·5는 재검토에서 통과했고, 남은 3건을 모두 반영했다.
  1. 게이트웨이가 풀지 못하는 응답 인코딩(`br`)의 본문이 스캐너에 그대로 전달됐다. 실제 sqlmap은 Brotli를 자체 디코더로 풀어 `traffic.txt`에 토큰을 평문으로 남겼고, 게이트웨이는 압축된 바이트만 읽어 마스킹할 값을 찾지 못했다. 게이트웨이는 이제 상류에 보내는 `Accept-Encoding`에서 자신이 푸는 인코딩(`gzip`, `x-gzip`, `deflate`, `identity`)만 남긴다(`_gateway_accept_encoding`, 남는 것이 없으면 `identity`). 그래도 풀 수 없는 본문(알 수 없는 인코딩, 끝이 맞지 않는 스트림, 기록 한도를 넘는 압축 해제)이 오면 스캐너에 전달하지 않고 게이트웨이 502로 답하며, 그 교환은 기록하지 않아 증명할 수 없다. 스캐너가 읽는 본문은 모두 게이트웨이가 먼저 읽은 본문이다. `-r` 요청 파일로 실행하는 sqlmap은 `Accept-Encoding`을 직접 붙이지 않으므로, 이 경로는 작업 헤더에 브라우저식 `Accept-Encoding`이 들어 있을 때 열린다.
  2. 응답 헤더 도중의 EOF가 완전한 200으로 증명됐다. `http.client`는 스트림 끝을 헤더 끝으로 읽는다. 게이트웨이의 상류 연결은 이제 `_WholeHeadResponse`를 쓴다. 상태 줄과 헤더의 모든 줄이 줄바꿈으로 끝나지 않으면 `HTTPException`을 던지고, 기존 "읽다가 끊긴 교환" 경로대로 기록하지 않는다. 헤더가 빈 줄로 끝난 뒤 연결 종료로 본문을 구분하는 응답은 계속 증명된다.
  3. 큰 정수(`int_max_str_digits` 초과)가 든 HAR에서 `ValueError`가 잡히지 않아 도구가 중단됐다. 뒤에 다른 바이트가 붙은 HAR(`{} trailing`)과 BOM 없는 UTF-16 HAR(NUL 포함)은 게이트웨이 대체를 허용했다. `_parse_raw_har`는 이제 NUL이 있거나 `ValueError`·`RecursionError`가 나면 대체를 거부한다. JSON 오류는 텍스트가 어떤 JSON 문서의 진짜 접두사일 때만(`_json_cut_short`: 입력 끝에서 멈춘 오류, 끝까지 이어진 문자열, 시작된 `\uXXXX` 이스케이프·리터럴·부호·소수점·지수) 중간에 끊긴 쓰기로 본다. sqlmap은 HAR을 `json.dump`(ASCII 이스케이프)로 쓰므로 정상 HAR에는 NUL이나 비ASCII 바이트가 없다.
- **경계 사례 반영 검증(2026-12-11 19:30):** Linux, Python 3.12.14. `tests/test_sqlmap_gateway_attestation.py`에 회귀 사례를 추가했다(22건에서 34건). 각 거부 사례에는 허용 짝이 있다: `br`에는 협상된 `gzip`, 잘린 헤더에는 완전한 헤더와 연결 종료로 구분한 본문, 대체 거부 HAR에는 기존 중간 절단 HAR과 sqlmap 형식 HAR의 모든 접두사 검사다. 기존 `br` 거부 사례는 스캐너가 더 이상 `Set-Cookie`를 받지 않으므로 새 사례로 옮겼다. 스크립트 스캐너는 sqlmap처럼 `gzip`을 풀고, `br`은 base64로 대신 표현한 자체 디코더로 푼다. 기준 `5127c82` 소스(새 보조 함수만 기존 동작으로 대체)에서 새 사례 11건이 실패했다(34건 중 23건 통과). 실패 내용은 `br` 토큰의 `traffic.txt` 평문 노출, 잘린 헤더의 증명, `har-bigint`의 `ValueError` 중단, `har-trailing`·`har-utf16`의 대체 허용이었다. 수정 후 `uv run --locked pytest tests/test_sqlmap_gateway_attestation.py tests/test_sqlmap_attestation.py` 167건 통과(34+133). 관련 스위트(`test_sqlmap_tool`, `test_sqlmap_characterization`, `test_sqlmap_detection_options`, `test_private_sqlmap_tool`, `test_sqli_dbms`, `test_har_sanitize`, `test_har_sanitize_framing`, `test_intent_lineage_live_host`) 1449건 통과. `test_sqli_coverage_declaration`의 5건은 이 작업 트리에 없는 `experiments/*.json` 때문에 기준 `5127c82` 작업 트리에서도 같은 `FileNotFoundError`로 실패한다. 변경 파일의 `ruff check` 진단은 0건이다. 실제 sqlmap(`1.10.11.91`, 로컬 SQLite JSON 대상, 제공된 `Accept-Encoding`에 `br`가 있으면 `br`로 답하는 대상)에서 `Accept-Encoding: gzip, deflate, br, zstd`를 준 실행은 대상에 `gzip, deflate`만 도달했고 `gzip` 응답으로 SQLi를 확인했다(49요청, HAR 증명). `max_requests=5` 예산 초과는 `gateway_log`로 증명됐다. 헤더가 없는 실행에서는 대상에 `identity`가 도달했다. 모든 실행에서 공백이 없었고 산출물에 쿠키·토큰 원문이 없었다.
- **경계 사례 미검증·후속:** 실제 Brotli 응답(규격을 어기고 협상 없이 `br`을 보내는 상류)에 대한 실제 sqlmap 실행, 전체 저장소 스위트, 이 수정에 대한 독립 재검토. 협상을 무시하고 `br`을 보내는 상류에서는 sqlmap이 502만 받아 스캔이 진행되지 않는다. 증거 보존을 위해 받아들인 비용이다. 기록 한도(64 MiB)를 넘는 압축 해제 본문도 같은 이유로 전달하지 않는다.

## 2. 입력 계약: 생성자가 허용한 값을 다음 단계가 거부했다

| 확인 시점 | 증상과 원인 | 수정 및 확인 범위 |
|---|---|---|
| 11월 17일 | 공급자가 JSON을 Markdown 코드 블록으로 감싸 반환해 플래너 파서가 첫 문자에서 거부했다. 진단 실행에서 응답은 비어 있지 않았고 토큰 한도에서 잘리지도 않았다. | 도구 없는 플래너 요청에만 JSON 응답 형식을 지정했다. 이후 관찰한 실행은 3라운드를 완료했다. 파서 자체의 검증을 느슨하게 하지는 않았다. [실행 진단](backend-implementation-review.md#follow-up-diagnosis-live-evidence-and-offline-leak-fix) |
| 11월 20일 · PLAN-005 | 플래너가 쿼리 문자열을 포함한 권한 URL을 생성했다. 결정 스키마는 받았지만 승인 게이트는 거부했고, 실행은 후속 작업 전에 중단됐다. | **원기록상 미해결.** 프롬프트에 URL 형식은 명시했지만, 잘못된 결정을 조기에 검출하고 수정할 기회를 주는지까지 검증한 기록은 없다. [PLAN-005](iterative-engine-report.md#plan-005--planner-emits-a-query-bearing-permission-url-that-the-gate-rejects) |
| 11월 24일 · `84e4d97` | 보고 예제가 저장된 인용 메타데이터 `quote_span`을 `EvidenceSnapshot` 생성자 인자처럼 읽어 복원에 실패했다. | 예제의 읽기 경로를 수정했다. 아래의 증거 연결 회귀와 별개다. [회귀 조사: 영향과 검증 범위](../evidence-management/verification/auth-context-evidence-link-regression.md#영향과-검증-범위) |
| 12월 2일 · 정적 검토 | `e2e_encrypt_login_password`(`1ea6038`에서 추가)는 `.env`의 `HARNESS_CREDENTIAL_*`가 있을 때만 등록되고, 모델에는 `test1` 같은 참조 ID만 주고 하네스가 Labbit 로그인 봉투를 만든다. 세 가지를 확인했다. (1) 현재 `.env`에 해당 변수가 없어 도구가 등록되지 않으며 `runs/`에 호출 기록이 없다. (2) 도구가 키 요청 경로를 정확히 `/security/e2e-keys`, 로그인 주소 경로를 정확히 `/auth/login/password`로 검사한다(`tools/builtin/auth/e2e_login.py`). `experiments/bank-idor-bola.json`의 목표는 실제 전송 주소를 `/api/auth/login/password`로 적고 있어, 관찰한 주소를 그대로 넘기면 거부될 수 있다. (3) 플래너 프롬프트, 스킬, 실험 목표 어디에도 이 도구를 언제 쓰는지 안내가 없고 설명은 `README.md`에만 있다. 플래너 프롬프트의 "워커에게 사이트의 암호화를 다시 구현하게 하지 않는다"와의 관계도 적혀 있지 않다. | **대체 구현 반영(2026-12-02, 독립 검토 전).** `browser_login`과 `bola_observe_normal_request`가 `credential_id`(`HARNESS_CREDENTIAL_<ID>` + `_USER`, 선택 `_ORIGIN`)를 직접 지원해 사이트에 묶이지 않는 참조 경로를 제공하며, `e2e_encrypt_login_password`는 `HARNESS_ENABLE_LABBIT_E2E_LOGIN=1`과 `credentials`가 모두 있을 때만 등록되도록 분리했다. `prepare_e2e_body`의 `value_env`도 같은 원문 일치 가리개 목록에 동적 등록된다(장기 통합 여부는 후속 과제). [프롬프트 변경 기록](../../prompts/CHANGELOG.md) |

### 12월 2일 — 로그인 도구 `credential_id` 참조·원문 가리개 및 E2E 재검토 반영 (`task_be528a8eff37`, 검토 지적 반영 `task_1373a265a2b5`)

- **독립 검토 상태:** **수정 후 승인** (검토자: Claude Opus 5.5, 기준 커밋 `8a2f52a`, `credential_ref_impl_review.md` — 차단 3건 C-1·C-2·C-3 및 비차단 N-1~N-9 반영)
- **구현 내용:**
  - 설정(`config.py`): `HARNESS_CREDENTIAL_<ID>` 수집에서 `_USER`/`_ORIGIN` 예약 접미사 제외 및 짝 없는 `_USER`/`_ORIGIN` 경고(ID만), `_USER` 누락·8자 미만 비밀번호 제외(ID만 경고 로그), `<12자` 영문 소문자·숫자 비밀번호 과다 가림 경고(ID만, 제외 안 함), 선택 `_ORIGIN` 호스트 소문자화 및 기본 포트(`:80`/`:443`) 제거 정규화, `HarnessConfig.__post_init__` 에서 `login_credentials` `MappingProxyType` 고정, `HARNESS_ENABLE_LABBIT_E2E_LOGIN=1` 플래그 추가.
  - 도구(`common/credential_refs.py`, `common/browser_login.py`, `bola/normal_capture.py`): `browser_login` 빈 비밀번호 우회 분기 제거(C-1, 항상 `resolve_login_credentials` 호출), 참조 경로 승인 로그인 POST 에서 `route.fetch(max_redirects=0)` 로 3xx 리다이렉트 재전송 차단 및 `session_verification` 실패 보고 / 200+`Set-Cookie` 시 `route.fulfill(response=...)` + 쿠키 전달(C-2), `PASSWORD_INPUT_ONLY_ERROR` 영문 통일(N-1), percent/hex 대소문자 무시 요청 차단(N-2, 원문·base64는 대소문자 구분 유지), `_validated_submit` 이 반환한 동일 password 핸들로 `input[type=password]` 검사·입력(N-6), `args` 불변(B1), `begin_account_login` 이전 선검증(B5), 참조 경로 `session_verification` 실패 시 재시도 차단(N3).
  - 가리개(`redaction.py`, `app.py`, `tools/executor.py`, `tools/transactions.py`, `traffic/store.py`, `model/exchanges.py`, `e2e_body.py`): `expand_literal_secrets` 에 소문자 percent·`html.escape(quote=True/False)`·`&#39;`/`&#x27;`·base64/base64url(패딩 유무) 추가(N-3, 원문 동일·8자 미만 제외), `PrivateTextCatalog` 조기 반환 전 가리개 적용(N-5a), `app.py` custom tools 경로 `_LoopIntentWorker` 에 `extra_secrets` 전달(N-5b), 설정된 참조 비밀번호 및 `prepare_e2e_body` `value_env` 해석 값(8자 이상)을 도구 결과·`_WorkerSecrets`/이벤트·모델 교환 DB·트래픽 DB 투영·보고서에 연결(B2).
  - E2E 판정 재검토 반영(`e2e_verdict.py`, `browser_login.py`, `e2e_body.py`, `types.py`, `tests/`): 최대 3겹 BFS 디코드 및 3상태(`found`/`not_found`/`incomplete`)로 상한 초과 시 안전하게 `unknown`·본문 보류(C-3), 출력 가능 ASCII 층을 한 번 더 풀어 고엔트로피 바이트(≥3.8, ≥16B)면 `transformed` 복구 및 JWE compact 복구(N-8, 평문 검사는 선행 유지), B-2 봉투 키 복구, 귀속 리프 밖 일치 시 `unknown`(본문 보류), 판정 예외 시 `e2e_verdict_error` 기록(N1).
  - 프롬프트·실험·문서: `prompts/planner/login_guidance.md`, `skills/bola_idor/SKILL.md`, 5개 `experiments/bank-*.json`(`{{ENV:BANK_*_PW}}` 제거, `{{ENV:}}` 기능 유지), `.env.example`(SQLI `_USER` 주석·과다 가림 경고), `README.md`(과다 가림·8자 미만 `value_env` 미등록 안내), `prompts/CHANGELOG.md`, `prompts/README.md`.
- **검증 명령 및 환경:** Linux, Python 3.12.14, pytest 9.2.0 (샌드박스, `NO_PROXY=127.0.0.1,localhost`).
  - `ruff check` (수정한 소스·테스트 파일): 오류 0건.
  - 관련 테스트 12개 파일(`tests/test_config.py`, `test_browser_login.py`, `test_e2e_login_tool.py`, `test_e2e_verdict.py`, `test_e2e_body_tool.py`, `test_builtin_tools.py`, `test_capability_consistency.py`, `test_prompts.py`, `test_worker_profiles.py`, `test_bola_normal_capture.py`, `test_experiment.py`, `test_credential_ref_redaction.py`): 전건 통과(실제 Chromium 307 차단·200 `Set-Cookie`·`type=text` 거부·`Harness.run` 되비춤 종단 시험 포함).
  - `tests/test_architecture.py`: 변경 전과 동일한 6건 실패만 유지(신규 위반 0건).
  - `probe_fp.py`: E2E N-8 4종(`rsa_b64_pct_in_json`, `rsa_b64_twice`, `jwe_compact`, `hex_of_b64_rsa`) 각 300/300 `transformed` 복구, 누출 행 신규 열림 0건.
- **미검증 범위:** 전체 스위트(조정자 실행), 실제 대상 사이트(`bank.ctype.cloud`) 로그인·E2E 동작, 실제 상용 LLM 제공사 호출, 사용자 `.env` 마이그레이션, `artex-web` UI 표시.
- **남는 위험:**
  1. 평문 `password` 경로는 여전히 모델 입력·제공사로 전달된다.
  2. `http_send`로 직접 보내는 로그인은 이번 범위 밖이다.
  3. `auto_in_scope` 승인 모드에서는 모델이 고른 범위 내 POST로 값이 한 번 전송될 수 있다(`_ORIGIN` 묶음과 `input[type=password]` 제약으로 줄였을 뿐 완전히 없애지 못함).
  4. 내용 기반 요청 차단은 적대적 페이지 스크립트의 임의 인코딩을 막지 못한다(우연한 유출만 줄임).
  5. 가리개는 나열한 변형만 가린다(이중 인코딩·전체 `\uXXXX` 미처리).
  6. 실행 중 가리개 목록이 커지면 같은 거래의 DB 투영과 내보내기 사본이 달라질 수 있다(미확인).
  7. DNS prefetch·WebRTC 는 Playwright `route` 를 거치지 않는다(미확인).

### 12월 13일 — BUG-31 · `multipart/form-data` 쓰기가 `WRITE_POLICY_BODY_DENIED`로 전송 전 거부됨

실행 `bank-full-checklist-basalt-qwen4-c1-coverage-0acb0156`에서 워커 `xss-inquiries-stored-r10`·`xss-stored-write-contract-r19`가 `http_send POST /api/inquiries`에 대상이 요구하는 multipart 본문을 보냈지만 모두 `write body cannot be checked`로 막혔다. 뒤이은 `xss-stored-planned-write-r20b`는 이 거부를 근거로 계획 도구 경로를 택했지만 `xss_send_planned_post`가 multipart를 받지 않았다. `events.jsonl`의 `tool_call` 인자를 보면 `Content-Type: multipart/form-data; boundary=XSSR19BOUNDARY`는 정상이고, 본문 줄바꿈이 LF뿐이었다. 재시도에서는 실제 줄바꿈 대신 `\r\n` 네 글자를 넣었다. W4의 엄격한 판독기 `_multipart_names`는 `body.startswith(delimiter + "\r\n")` 검사에서 두 형태를 모두 `None`으로 돌려주었고, 거부 사유는 원인과 무관한 일반 문구 하나뿐이어서 워커가 고칠 방법을 알 수 없었다.

이제 쓰기 정책이 활성인 실행에서 `http_send`의 `resolve_arguments`(`_resolve_policy_write`)가 CR이 하나도 없는 multipart/form-data 본문의 LF를 CRLF로 바꾼다(`canonical_multipart_body`). 실행기는 이 결과를 가드와 핸들러에 똑같이 넘기므로 W4가 검사한 바이트가 그대로 전송되고, `max_body_bytes`와 지연 페이로드 검사도 변환 후 바이트에 적용된다. CR이 하나라도 있는 본문은 바꾸지 않는다. 그중 구분선·파트 머리글 같은 틀 줄에 맨 LF가 섞인 본문(혼합 틀)은 거부하고, CRLF로 짜인 본문의 일반 값 안에 든 맨 LF나 `\r\n` 네 글자는 값의 일부로 보고 허용한다. 실제 줄바꿈 없이 틀 전체를 이스케이프 문자열 `\r\n`으로 쓴 본문과 Content-Type이 둘 이상인 호출도 바꾸지 않고 거부한다. 판독기는 JSON·`+json`·form·XML 파트의 내부 필드 이름과, 형식이 없는 파트 값이 JSON 객체·배열이면 그 키도 자격증명 필드 검사에 넣는다. 거부 사유는 boundary 누락, 이스케이프 줄바꿈, LF 줄바꿈, 앞뒤 군더더기, 파트 머리글 오류, `name*`, 중첩 multipart, 파트 형식 오류별 고정 문구이며 URL·머리글·본문 값은 넣지 않는다. 쓰기 정책이 없는 `http_send`는 본문을 바꾸지 않는다.

Linux, Python 3.12.14, pytest 9.2.0에서 `0acb0156`의 두 본문을 실제 `http_send` 인자 해석 후 `screen_write`에 넣으면 수정 전 `write_policy.py`·`http.py`에서는 일반 사유로 거부, 수정 후에는 허용 항목 0으로 판정됐다. `uv run pytest tests/test_write_policy*.py tests/test_coverage_unlock_integration.py tests/test_http*.py -o addopts="" -q`는 288건 통과했다(신규 `tests/test_write_policy_multipart.py` 포함). Ruff 0.17.5는 변경 파일에서 통과했다. MockTransport와 스크립트 인자로 확인했으며 실제 대상 서버로의 전송, 전체 pytest 스위트, 쓰기 정책이 없는 승인 경로의 multipart 전송은 검증하지 않았다.

`2ddc875`에 대한 Codex 독립 검토(FAIL, P1 네 건)를 반영해 판독기를 더 좁혔다. ① Content-Type의 `boundary*`·`boundary*0` 같은 RFC 2231 확장 매개변수는 `boundary`와 함께 있든 없든 거부한다. ② 파트의 `Content-Transfer-Encoding`은 없거나 `7bit`·`8bit`·`binary`일 때만 받고, base64·quoted-printable·알 수 없는 값은 값을 숨길 수 있어 거부한다. ③ JSON은 `object_pairs_hook`로 중복 키를 모두 남겨 읽고 반복문으로 순회하며, 고정 상한 `_JSON_MAX_DEPTH`(256단계)를 넘거나 디코더가 `RecursionError`를 내면 거부한다. 형식 없는 파트 값이 JSON처럼 보이지만 너무 깊을 때도 거부한다. ④ XML(파트와 본문 전체 모두)은 expat로 엄격하게 파싱해 형식 오류, DOCTYPE, 엔티티 선언을 거부하고, 모든 요소·속성 이름과 접두사를 뗀 로컬 이름을 검사한다. 정규식 판독은 없앴다. 그래서 형식이 잘못된 XML 본문 전체도 이제 거부된다. 같은 환경에서 새 음성 사례 19건은 `2ddc875`의 `write_policy.py`로는 실패하고 수정 후 통과했다. 위 범위의 집중 테스트는 312건 통과했다.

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

### 11월 28일 — SQLi 노출 평가의 표본 기준과 워커 간 증거 인계가 일치하지 않는다

기준 `2881597`. 플래너와 공통 워커 프롬프트는 정확한 행 수와 최대 30행을, 노출 스킬은 칼럼 수와 최대 10행을 지시했다. 기존 캡처의 출처를 인계하는 필드와 읽기 전용 참조가 보장하는 범위도 명시되지 않았다.

- **인수 기준:** 승인된 메타데이터의 칼럼 수와 대표 테이블 하나의 선택 표본(운영자가 비민감 자료로 승인해 제공한 최대 10행)을 테이블 맥락으로 보고한다. 전체 행 수는 필수 항목이 아니다. SQL 구성 판정, HTTP 프로필 판정, 직접 노출, 간접 신호, 미확인 범위를 구분한다. [OWASP 예방 지침](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html#primary-defenses)과 [NIST SP 800-115 §7.3–7.4, §8.2](https://doi.org/10.6028/NIST.SP.800-115)는 각각 소스 검토와 평가 데이터 취급 근거이며, 표본 상한은 내부 기준이다.
- **증거 인계:** 원본은 수집 워커의 실행 트래픽 저장소에 남는다. 플래너는 이전 워커 요약에서 출처 intent·워커·트랜잭션 ID를 골라 후속 작업 지시에 쓰고, 후속 워커는 배정된 읽기 전용 도구가 반환한 마스킹 사본의 출처를 대조한다. 요약 인용은 신규 캡처나 기존 Finding의 증거 갱신을 뜻하지 않는다.
- **독립 검토:** Claude 설계 검토의 지적(직접 노출과 간접 신호 분리, 미확인 기준, 운영자 표본 승인)을 반영했다. 이후 변경분의 별도 구현 검토에서 확인한 플래너·README 표본 기준 누락과 양쪽 스킬의 참조 필드·신호 귀속 불일치를 수정했고, Claude가 최종 문구를 승인했다.
- **검증:** Linux, Python 3.12.14에서 `.venv/bin/python -m pytest -o addopts='' -q tests/test_prompts.py tests/test_cross_worker_traffic.py` 58건 통과. 프롬프트 로드·문구 계약과 모의 HTTP 환경에서의 참조·출처 검증을 확인했다. 실제 모델의 SQLi 과제 위임과 실대상 실행은 미검증이다.

### 11월 28일 — SQLi 응답 차이의 원인과 직접 노출 판정 기준 보완

기준 `6e22867`. Codex GPT-6.2 Sol이 [OWASP의 이벤트 상관관계 지침](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#event-attributes), [NIST SP 800-115 §7.3–7.4, §8.2](https://csrc.nist.gov/pubs/sp/800/115/final), [MITRE CWE-89](https://cwe.mitre.org/data/definitions/89.html)를 하네스의 증거 계약과 대조했다. 기존 자료를 검토하는 워커가 HTTP 관찰, SQL 실행 원인, 직접 노출을 각각 어떤 근거로 보고할 수 있는지 [Boolean 판정 프롬프트](../../prompts/tools/sqli/blind_verdict.md)와 [증거 프롬프트](../../prompts/tools/sqli/evidence.md)에 명시했다.

- **독립 검토:** Claude가 같은 기준에서 설계와 구현을 별도로 검토했다. 설계는 승인했고, 구현에는 비교 캡처·결함 경로 연결 누락 시 `미확인` 처리, DB 호출 결과와 응답 간 연결이 없을 때의 원인 미확인 처리, 읽기 전용 인용이 새 HTTP 캡처가 아니라는 표현을 요청했다. Codex가 세 항목을 반영했고 Claude가 수정본을 승인했다.
- **검증:** Linux에서 Codex가 `git diff --check`와 `.venv/bin/python -m pytest -o addopts='' -q tests/test_prompts.py tests/test_cross_worker_traffic.py`를 실행해 통과했다(58건, 모의 HTTP). Claude의 첫 검토에서 `uv run --offline pytest -q tests/test_prompts.py`도 통과했다(33건). 실대상 원인 확인과 실제 모델이 영문 프롬프트와 한국어 스킬을 일관되게 해석하는지는 미검증이다.

### 11월 28일 — SQLi HTTP 관측과 결함 확정을 Markdown에서 구분

기준 `6b6830d`. Markdown의 `확정 취약점 (FAIL)`은 Finding의 `FAIL`을 전부 세므로 HTTP 차이만 기록된 SQLi 결과도 소스 결함이나 직접 노출이 확정된 것처럼 읽힐 수 있었다. 인수 기준은 기존 JSON 집계·판정값을 보존하면서, Markdown에서 `FAIL` 건수와 기록된 재검증 상태를 함께 표시하고, 증거의 종류와 미수행 사유는 구조화된 기록으로 연결할 수 있는 범위까지만 설명하는 것이다.

- **표시 근거:** 수집 워커가 남긴 HTTP 응답은 Finding에 연결된 트랜잭션이나 증거 스냅샷을 통해 렌더러가 확인한다. 링크가 없거나 응답이 저장되지 않았으면 HTTP 여부를 미확인으로 표시한다. 미완료 작업의 SQLi 표시는 같은 라운드의 `sqli_proof` 작업과 `permission_denied` 기록이 확인되고 해당 작업에 SQLi Finding이 없는 경우에만 기존 행에 붙인다.
- **독립 검토:** Antigravity의 초안에 대해 Claude는 공통 집계의 검증기 귀속, HTTP가 아닌 참조의 분류, 보조 도구 차단의 SQLi 오분류를 지적했다. Codex GPT-6 Astra가 중립적인 집계명과 구조화된 근거 확인으로 범위를 축소하고 로그 재파싱을 제거했다. Claude는 `6b6830d` 대비 수정본의 설계와 구현을 각각 승인했다. 정확히 일치하는 `sqli` 및 출처를 요구하므로 별칭이나 마스킹된 대상 차이의 경우 새 표시가 생략될 수 있다.
- **검증:** Linux에서 `.venv/bin/python -m pytest -q -o addopts='' tests/test_auth_incomplete.py tests/test_report.py tests/test_scan.py tests/test_exports.py tests/test_reporter.py tests/test_reporter_workflow.py tests/test_revalidation.py tests/test_revision_exports.py tests/test_revision_export_limits.py tests/test_retrospective_review.py` 196건 통과. Claude의 별도 오프라인 검토 81건 통과. 합성 자료의 JSON 4종(`export-1`, `report-v2`, `rev-1`, `scan-v1`)은 기준본과 바이트 단위로 일치했다. 전체 아키텍처 검사에서 실패한 두 모듈 경계 검사는 격리한 기준본에서도 동일하게 실패했다. 전체 테스트와 실대상 실행은 미검증이다.

### 12월 2일 — 반사형 HTML 폼 POST XSS 를 검증기가 입증해도 `xss_verifier` 정산에서 탈락함

- **증상:** 플래너 절차와 `skills/xss-prove/SKILL.md` 대로 `xss_send_marker_post`(또는 원시 `http_send`) → `xss_probe_plan` → `xss_send_planned_post` → `xss_browser_probe_post` 2회(기준·프로브) → `xss_verify_reflected`(`input_location=form_body`)를 수행하고 `AgentLoop` 가 `VerifiedXssExecution` 을 붙여도, `goal_kind=xss_execution` 실행은 `incomplete`(`required_evidence_unverified`)로 정산됐다. 교차 검토 보고서 M2 의 주장을 기준 `b0148d8` 에서 재현했다.
- **원인:** 검증기 `_verify_post_reflected`(`src/base_harness/tools/builtin/xss/reflected_dom.py:1223-1233`)는 증거를 `(기준 POST, 프로브 POST, 기준 브라우저 관찰, 프로브 브라우저 관찰)` 4개로 기록하고, `AgentLoop._verified_xss_execution`(`src/base_harness/loop/agent_loop.py:845-880`)도 그 형태를 증명한다. 그러나 정산 `verified_xss_rows` 는 `_XSS_BROWSER_NAMES`(`src/base_harness/settlement.py:30-32`)에 `xss_browser_probe_post` 가 없고, 브라우저 관찰을 정확히 1개만 받으며(`settlement.py:395`), HTTP 근거를 `http_request`/`http_send` 로만 인정했다(`settlement.py:400`).
- **수정:** `verified_xss_rows` 가 증거에 `xss_browser_probe_post` 호출이 있으면 POST 경로로만 검사한다. 검증 도구가 `xss_verify_reflected` 이고, 증거가 정확히 4개이며 위치별 도구가 기준 `{http_send, xss_send_marker_post}`, 프로브 `{http_send, xss_send_planned_post}`, 관찰 2개 `xss_browser_probe_post` 이고, 같은 워커의 성공 호출 순서가 기준 → 프로브 → 기준 관찰 → 프로브 관찰 → 검증기일 때만 받는다. 두 전송 호출은 기존 경로와 같이 같은 워커 실행의 마스킹 거래 기록(`run_id`, `transaction_id`)과 연결되어야 하고 요청 메서드가 `POST` 여야 한다. 스냅샷 대조는 4개 모두에 그대로 적용한다. GET 반사형·DOM·저장형 경로는 관찰 1개와 `http_request`/`http_send` 요구를 그대로 둔다. 저장형 POST(`xss_verify_stored_generic`)는 증거가 `(GET, http_send 쓰기, GET, 관찰 1개)`(`stored_generic.py:443-448`)라 기존 규칙으로 이미 정산되므로 바꾸지 않았다.
- **검증:** `.venv/bin/python -m pytest -q -p no:cacheprovider tests/test_xss_post_goal_settlement.py` (Linux, Python 3.12.14). 같은 사례를 기준 `settlement.py` 로 돌리면 `test_reflected_form_post_chain_settles[form-marker|raw-http-send|raw-both-http-send]` 와 실제 레지스트리·`AgentLoop`·거래 저장소로 만든 증거를 정산하는 `test_real_agent_loop_form_post_proof_settles` 4건이 실패하고, 수정 후 통과한다. 음성 사례 `test_malformed_post_proof_stays_incomplete`(관찰 1개, 역할·순서 뒤바뀜, 관찰이 프로브 전송보다 먼저, 검증기가 증거보다 먼저, 마커·계획 도구 역할 교환, GET 도구 대체, DOM·저장형 검증기 이름, 다른 워커의 거래·스냅샷, 거래 기록 누락 15건)는 수정 전후 모두 `incomplete` 이다. `test_get_reflected_chain_still_needs_exactly_one_get_observation`, `test_stored_generic_post_chain_settles_unchanged` 로 기존 경로가 느슨해지지 않았음을 확인했다. 관련 파일 `tests/test_xss_goal_settlement.py`, `tests/test_xss_post_harness_integration.py`, `tests/test_xss_post_reflected.py`, `tests/test_objective_settlement.py` 도 통과했다.
- **미검증 범위:** 실제 대상·실제 브라우저·상용 모델로 끝까지 실행한 정산은 확인하지 않았다. JSON 본문 POST 는 검증기가 FAIL 을 내지 않으므로(브라우저 원문서 관찰 누락) 정산 경로도 없다. 플래너 프롬프트·스킬 문구는 바꾸지 않았다.

### 12월 3일 — XSS 워커 스킬·레이어가 저장형 POST 계획 단계와 몇몇 도구 계약을 빠뜨림

- **증상:** `skills/xss-prove/SKILL.md`(`xss_proof` 프로필)와 `prompts/worker/layers/xss.md`(`general` 프로필)의 저장형 POST 순서에 `xss_probe_plan` 단계가 없었고, 스킬은 관찰된 본문 템플릿(`stored_write_body`)·쿼리 없는 기준 조회 요건을 적지 않았다. `expanded` 계획은 `request_arguments` 를 주지 않는데 두 문서 모두 그것을 그대로 쓰라고만 했다. DOM 모드에서 `input_location` 을 생략하면 `fragment_query` 가 되는 점이 스킬에 없었다. "POST 응답에 마커가 없다는 이유만으로 DOM XSS 로 분류하지 않는다"는 두 문서 모두에 없었다. 스킬은 숨은 보조 필드를 모델이 보는 인자에 옮기지 말라는 금지문과, 원시 마커 POST 가 "별도로 승인된" 것이어야 한다는 조건을 약하게 옮겼다. XSS 교차 검토 보고서 3-1 M2·M3·M6, 3-2.
- **원인:** 플래너 프롬프트 L50~L54 의 영문 절차를 스킬·레이어로 옮기는 과정에서 일부가 빠지거나 약해졌다. `xss_proof` 는 `xss.md` 레이어를 읽지 않아 두 문서가 따로 어긋났다.
- **수정:** 두 문서에 빠진 단계와 금지문을 넣었다(CHANGELOG 12월 3일 절). 플래너 쪽 같은 내용은 `prompts/planner/xss_guidance.md` 에 있다.
- **검증:** `tests/test_worker_prompt_layers.py` 의 레이어 해시·길이를 갱신했다. `xss_proof` 정적 프롬프트가 5,608 → 5,995 토큰이 되어 상한을 5,900 → 6,100 으로 올렸다. `general` 은 9,042 토큰으로 기존 상한 9,120 안이다. 실제 브라우저·대상 실행은 하지 않았다.
- **남은 일:** 스킬의 "`expanded` 는 작업에 지정될 때만"은 플래너 원문보다 엄격하지만 안전 쪽이라 그대로 뒀다. 저장형 POST 의 원상 복구 호출 예산(엔진 최소 7단계·6회에 복구 호출이 없음, 보고서 M4)과 원시 POST 기준선의 호출 수 불일치(M5)는 고치지 않았다.

### 12월 5일 — `pentest_oracle` 호스트 오라클 통합(Phase 1·2) 검증 기록

브랜치 `ctype-lab/pentest-ai-oracle`(`main@70f56db`에서 분기, 병합 전)에 [상세 설계](../engineering/pentest-ai-detailed-design.md) 14절의 1~9단계를 구현했다. 결함 수정이 아니라 새 기능의 검증 범위 기록이다. 커밋별 내용, 인수 기준별 근거, 설계와 다르게 구현한 곳은 그 문서의 16.2절에 있다.

- **누가 무엇을 만들고 누가 읽는가:** 워커(모델)는 기록된 요청의 호출 ID와 파라미터, 종류만 준다. 호스트 어댑터가 요청을 다시 만들어 게이트웨이로 보내고, 게이트웨이가 워커의 `TransactionStore`에 기록하며, `oracle/verdict.py`가 그 기록으로 판정한다. 루프가 신뢰한 도구 객체의 결과에 증명을 발급하고 엔진이 최종화 때 다시 확인해 `specialist_verifier`로 게시한다. 검토자는 공개 보고서를, 운영자는 `<run_dir>/oracle/`의 비공개 산출물을 읽는다.
- **실행 명령·환경:** Linux, Python 3.12. `PYTHONPATH=<작업 트리>/src <base-harness>/.venv/bin/pytest -p no:cacheprovider -n auto tests` (12월 5일, `72eb81f` 기준).
- **관찰 결과:** 전체 8582 통과, 20 실패, 21 건너뜀. 실패 20건은 작업 시작 때 측정한 기준 실패와 이름이 같고 새 실패는 없다. `tests/test_oracle_*.py` 12개 파일 432건 통과. `tests/test_architecture.py`는 37 통과, 6 실패(기준과 같음)이고 허용 밖 의존 간선 28개에 추가 0건, `config.py` 밖 환경 읽기 모듈은 그대로 `ui_document_analysis.py` 하나다.
- **실제 SQLite로 본 것:** 오라클 `FAIL`이 있는 실행을 하네스·프록시·최종화까지 돌린 뒤 닫힌 `run.sqlite3`를 다른 폴더로 복사해 열었다. 게시된 JSON 바이트가 결과에서 만든 보고서와 같고, 체크리스트를 묶은 실행은 해당 항목 행이 `FAIL` / `specialist_verifier`로 복원된다(`tests/test_oracle_wiring.py`, `tests/test_oracle_checklist.py`). `assurance-2` 정책의 저장·복원은 `tests/test_strict_mode.py`에 있다.
- **읽기 측 호환 변화(2단계 구현 검토 P2-4):** `validate_public_assurance`는 전에는 비어 있지 않은 임의의 `policy_version`을 받았고 지금은 `assurance-1`과 `assurance-2`만 받는다. 기록기는 `assurance-1`만 써 왔으므로 하네스가 만든 기존 아카이브는 그대로 읽힌다. 다른 값을 손으로 넣은 문서는 조회 오류가 된다.
- **기존 실행에서 달라지는 것:** 체크리스트를 묶었고 `sqlmap_sqli_scan`의 `FAIL`이 있는 실행은 SQL Injection 항목이 `REVIEW`에서 `FAIL`로 바뀐다(`checklist-binding-v2`, 의도한 변화). 이미 게시된 리비전의 바이트는 바뀌지 않고, 복원한 결과에서 매트릭스를 다시 계산할 때 달라진다. 선언하지 않은 실행의 공개 바이트와 플래너·워커 메시지는 그대로다. 다만 플래너 `messages[0]`에는 `pentest_oracle` 선택 카드 한 장이 모든 실행에 더해진다(`worker_profiles`로 줄인 실행 제외).
- **관찰했고 고치지 않은 것:** 엔진 최종화가 호스트 검증기 발견 항목의 `derived_scope`를 비워, 체크리스트 관련 증거에 `verifier: GET …` 범위 문장이 없다(`sqlmap_sqli_scan`도 같다). 발견 항목 ID와 스냅샷 참조는 남는다. 최종화의 증거 규칙을 바꾸는 일이라 따로 설계해야 한다.
- **미검증 범위:** 설치된 `ptai` 1.6.2(인터프리터와 러너의 판단은 테스트 대역이다), 실제 모델 제공자(프롬프트·카드·지침은 스크립트 모델만 읽었다), 실제 대상과 WAF, 프록시의 `permission_reviewer` 경로, 휠 빌드, Artex 화면. 거부 뒤 워커가 다른 후보를 이어 처리하는 흐름도 테스트하지 않았다.
- **검토 상태:** 구현 검토는 2단계(`0a09bba`, Claude Opus 5.5, `task_2f8ed59135df`, APPROVE)만 받았다. 나머지 단계와 승인 감사 기록의 해결 방식(`ToolOutput.approval_ref`, `approval_remaining`, `policy_blocked`)은 **구현 검토 전**이다.
- **가끔 실패하는 테스트(미해결):** `tests/test_proxy.py::test_read_proxy_rejects_wrong_auth_and_duplicate_call_before_upstream[None]`이 `409`를 기대한 자리에서 `403`을 받는다. 단독 12회씩에서 손대지 않은 `main@70f56db` 작업 트리 1회, 이 브랜치 2회 실패했다. 전체 실행에서 걸리면 실패 수가 21건으로 보인다. 이 구현이 건드리지 않은 테스트이고 원인은 조사하지 않았다.

### 12월 5일 — 오라클 공격 요청의 상태 변화가 깨끗한 음성으로 판정됨 (전체 구현 검토 P1-1)

- **증상과 원인:** `oracle/verdict.py`가 기준 재현 뒤의 자식 요청 상태를 403/406/429와 502~504만 봤다. 실행 중 세션이 만료돼 공격 요청이 401이나 로그인으로 가는 302를 받거나 500을 받아도 `reflection`, `ssti`, `open_redirect`가 `PASS` / `NO_ORACLE_SIGNAL_IN_SCOPE`가 됐고, 호스트 증명된 `specialist_verifier` `PASS`로 게시될 수 있었다. 설계 6.3절의 "차단이나 오류 없이"를 구현이 빠뜨렸다. 검토자(Claude Opus 5.5, `task_8cb6b7ecf760`)가 순수 함수 `decide`로 18개 조합을 재현했다. 병합 전 브랜치에서 발견됐고 실제 실행에서 관찰된 적은 없다.
- **수정:** 판정표에 15a(`NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED`)와 15b(`UNVERIFIED_CANDIDATE:ORACLE_ERROR_RESPONSE`)를 추가했다. 400/404는 애플리케이션의 응답으로 본다(설계 6.3절). 같은 커밋에서 P2-1~P2-6도 반영했다. 내용과 테스트는 [상세 설계 16.4절](../engineering/pentest-ai-detailed-design.md)에 있다.
- **수정 전 실패·수정 후 통과:** 새 테스트의 판정 분기를 원래대로 되돌린 변이에서 `tests/test_oracle_verdict.py`와 `tests/test_oracle_adapter.py`의 해당 사례가 실패하고, 수정한 코드에서 통과한다.
- **미검증 범위:** 실제 대상의 세션 만료, 설치된 `ptai` 1.6.2, 실제 WAF. 반영분은 다시 검토받지 않았다.
- **부하에서 가끔 실패하는 테스트 하나 더:** 검토자가 두 트리를 동시에 돌릴 때 `tests/test_reporter.py::test_report_history_run_id_validation_query_masking_and_concurrent_revisions`가 1회 실패했다(단독 8회 통과). 이 브랜치가 건드리지 않은 코드이고 원인은 조사하지 않았다.

### 12월 14일 — Judge가 부모 도구 호출에 기록된 HTTP 자식 거래를 누락함

실행 `173cc225`에서 자식 HTTP 인용 24건이 `unaccepted_activity`로 제외됐다는 보고를 받았다. 기준 커밋 `1d793e1`에서 SQLite 고정 입력으로 확인한 결과, 같은 워커의 부모 활동이 한 건이고 상태가 `ok`여도 `.http.0001`과 `.http.6` 인용이 각각 누락되어 모의 제공자 호출이 0회였다. Judge가 워커 요약을 축소할 때 직접 인용한 ID만 남겼고, 패킷을 구성할 때도 그 ID로만 활동을 찾았다.

인수 기준은 스냅샷·트래픽·대상을 검증한 자식 ID를 그대로 패킷에 싣고, 직접 활동이 없을 때만 같은 워커의 직계 부모 한 건에서 성공 상태를 확인하는 것이다. `judge-selection-8`은 보관된 요약과 공개 사본 양쪽에서 선택한 ID의 활동 한 건과 `ok` 상태를 확인한다. 거부 사례에서는 패킷의 빈 항목 목록, 누락 사유, 제공자 호출 0회를 검사했다.

Linux, Python 3.12.14, pytest 9.2.0에서 `uv run pytest -o addopts='' -q tests/test_judge.py tests/test_judge_snapshot_binding.py tests/test_judge_selection.py` 791건이 통과했다. `uv run ruff check src/base_harness/judge_cli.py tests/test_judge.py tests/test_judge_snapshot_binding.py`도 통과했다. 원 실험 보관본 재판정과 Claude 독립 설계·구현 검토는 미수행이다.

## 4. 정보 공개: 내부 진단과 공개 보고서는 독자가 다르다

| 확인 시점 | 증상과 원인 | 수정 및 확인 범위 |
|---|---|---|
| 11월 17일 | 워커 모델이 HTTP 도구 출력의 합성 쿠키 값을 보고서 문장에 옮겼다. 다중 라운드 실행 자체는 성공했지만 출력 보호까지 성공한 것은 아니었다. | 모델에 전달되는 출력과 보고서 경계에서 보호하도록 수정했다. 합성 값의 노출은 실제 관찰했고, 수정은 오프라인에서 확인했다. 실제 사용자 쿠키 유출이나 수정 후 실환경 검증을 의미하지 않는다. [노출 진단 및 검증](backend-implementation-review.md#follow-up-diagnosis-live-evidence-and-offline-leak-fix) |
| 11월 23일 | 공개 출력을 정제하는 과정에서 로컬 스캔 JSON의 `run.log_path`까지 빠졌다. 운영자가 자기 실행의 로그를 찾아야 하는 용도와 외부 독자에게 내부 경로를 숨기는 용도가 충돌했다. | 로컬 보고서에는 경로를 복구하고 공개 JSON에서는 제거되는지 따로 검증했다. 이 수정만으로 브라우저 관찰 연결까지 복구되지는 않았다. [1단계 후속 회귀](../evidence-management/verification/evidence-stage1-review-fix-results.md) |

### 12월 9일 — 브라우저 E2E 도구가 호출마다 다시 로그인함, Iteration 17 세션 재사용(미커밋)

`browser_e2e_discover`·`browser_e2e_probe`·`browser_e2e_flow`는 호출마다 로그인 폼을 다시 제출한다. 그래서 같은 계정이 이미 `browser_login`과 `auth_context_handoff`로 검증된 lineage 실행에서도 로그인 POST 승인이 매번 필요하고 서버에는 세션이 새로 생긴다. 실행 기록으로 재현하지는 않았다. 기준 `91c5f50` 위의 미커밋 작업 트리가 Mythos 5.2 Design v5와 Astra 6.2 필수 수정 4건을 구현한다(Orca `task_25db27479594`). 행별 설계 변경과 설계 대비 차이는 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 17 절에 있다.

- **정보 흐름:** `auth_context_handoff`가 `AuthContextStore`에 검증된 문맥을 게시한다. 세션 도구는 그 스냅샷을 잠금 안에서 읽고, Chromium 페이지에는 가짜 토큰만 둔다. 호스트(`SessionGate`)가 요청마다 실제 bearer와 쿠키를 넣고 응답의 되비침을 검사한다. 도구 출력과 카탈로그 행은 반환·저장 전에 `Seal`이 가리고 검증한다. 대상 서버는 실제 자격 증명을, 루프백 동반 프로세스(`companion_status_url`)는 자격 증명 없는 요청을 받는다.
- **검증(Python 3.12, `intent-context-lineage/.venv`, Playwright 1.65.2 chromium-1255, 로컬 루프백 서버):** `PYTHONPATH=src python -m pytest -q tests/test_browser_e2e*.py tests/test_e2e_body_tool.py tests/test_intent_lineage_w2a.py`와 `tests/test_browser_session.py tests/test_lineage_capabilities.py tests/test_browser_permissions.py tests/test_worker_profiles.py tests/test_intent_lineage_w2b.py`가 모두 통과했다. 실제 Chromium 시험은 서버 요청 기록을 기대값으로 쓴다. 인증 API 요청은 모두 실제 bearer를 실었고, 외부 출처 B에 도달한 요청과 로그인 POST는 0건이었다. 무효화 신호 뒤 자격 증명을 실은 요청도 0건이었다. 동반 엔드포인트는 `Authorization`·`Cookie` 없이 요청을 받았다. 이 래퍼를 빼면 같은 시험이 가짜 토큰 `Authorization` 헤더를 잡아 실패한다(변이 확인). 가드레일 1은 `seal.apply`를 바깥 try 밖으로 옮기는 변이로, T-B5는 생존 검사 앞에서 소비하는 변이로 실패를 확인했다. 변경·추가 `.py` 14개의 `ruff check`와 `git diff --check`도 통과했다.
- **기존 실패(이번 변경과 무관):** `tests/test_intent_lineage_integration.py`의 `test_not_modified_paths_equal_298520b_in_the_working_tree`와 `test_i1_legacy_execution_is_byte_equal_to_the_baseline_tree`는 `91c5f50`을 분리한 작업 트리에서도 같은 차이(`redaction.py`, `run_db_cli.py`, `prompts/README.md`)로 실패한다. 같은 파일의 조립 압축 시험은 lineage 프롬프트 문장 때문에 창을 19,400 토큰으로 올렸다([프롬프트 변경 기록](../../prompts/CHANGELOG.md)).
- **독립 구현 검토(Astra 6.2 1차, 판정 `REQUEST_CHANGES`, 저장소 밖 보고):** High 6건(렌더러로 나간 미선별 응답 꼬리, 동반 요청의 쿠키 저장소 공유, 생존 검사와 전송 사이의 브라우저 I/O, `authorize` 밖의 동반 승인 소비, 탭 문서의 실적 승계, 봉인 뒤 덧붙인 원시 대상 URL)과 Medium 2건(민감 폼 값의 송신 검사 누락, 세션 손실·보류 응답의 완료 기록)을 모두 반영했다(R2, Orca `task_f6e6fe26332f`). 행별 반영은 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 17 절에 있다.
- **R2 검증(같은 환경):** `PYTHONPATH=src python -m pytest -q tests/test_browser_session.py tests/test_browser_e2e_session.py tests/test_browser_e2e_session_live.py tests/test_lineage_capabilities.py tests/test_browser_e2e_discover.py tests/test_browser_e2e_flow.py tests/test_e2e_body_tool.py tests/test_intent_lineage_w2a.py`에서 243개가 통과했다. 변경 `.py` 8개의 `ruff check`와 `git diff --check`도 통과했다. 수정 전 소스는 미추적 파일이라 남아 있지 않다. 그래서 지적마다 수정을 되돌리는 변이를 넣어 해당 회귀 시험 8묶음이 모두 실패하는 것을 확인했다.
- **독립 구현 검토 2차(Astra 6.2, 저장소 밖 보고):** High 3건(재진입 라우트가 지우는 공유 전송 플래그, 입력값 제외에 같이 빠지는 세션 자격 증명, 봉인 예외 시 정리되지 않는 카탈로그 상태)과 Medium 2건(전송 뒤 시간 초과의 `session`·`not_delivered` 오분류, 짧은 민감 입력값의 길이 하한 누락)을 모두 반영했다(R3, Orca `task_b65c1d79d82b`). 행별 반영과 새 열거형 문자열(`unsealed`, `response_lost`, `timeout`, `target_response`)은 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 17 R3 절에 있다.
- **R3 검증(같은 환경):** 위 R2 명령의 8개 파일에서 252개가 통과했다. 변경 `.py` 8개의 `ruff check`와 `git diff --check`도 통과했다. `src`를 임시 폴더에 복사해 지적별 수정을 되돌린 소스로 새 회귀 시험을 돌려 단위 5개와 실제 Chromium 4개가 모두 실패하는 것을 확인했다.
- **R3 변경분 검증(Astra 6.2, `REQUEST_CHANGES`, 저장소 밖 보고):** High 4건(짧은 세션 쿠키의 봉인 누락, 퍼센트 인코딩 유니코드에서 출력 가림기와 다른 선별, 키까지 바꾸는 가림, 전송 전 기록)과 Medium 2건(렌더러 전달 전 `finished`, 삽입 봉인 예외의 탐색 중단)을 모두 반영했다(R4, Orca `task_44f0491cb313`). 행별 반영은 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 17 R4 절에 있다.
- **R4 검증(같은 환경):** 위 8개 파일에서 261개가 통과했다. 변경 `.py` 5개의 `ruff check`와 `git diff --check`도 통과했다. 수정을 되돌린 `src` 사본에서 새 시험 9개 중 7개가 실패했다(나머지 2개는 새 API 계약 시험과 시간 초과 대조 사례).
- **R4에서 관찰한 결함(R5에서 수정):** 라우트 핸들러 안에서 페이지가 닫히면 Chromium이 대상 POST를 라우트 없이 다시 보낼 수 있었다. 사본은 sentinel만 싣고 자격 증명은 없지만 승인되지 않은 두 번째 쓰기 시도였다.
- **R4 검토(Astra 6.2, `REQUEST_CHANGES`, 저장소 밖 보고):** 6건 중 1·2·4·6을 확인하고 3건(페이지 닫힘·정리 때의 POST 1건 불변식, 실제 닫힘·충돌의 응답 집계, 봉인 출처와 짧은 민감 값의 키 검사)을 되돌려 보냈다. 모두 반영했다(R5, Orca `task_a2b558e5261e`). 행별 반영은 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 17 R5 절에 있다.
- **R5 검증(같은 환경, 작업 트리 `.venv`의 `uv run`):** `uv run pytest tests/test_browser_session.py tests/test_browser_e2e_discover.py tests/test_browser_e2e_flow.py tests/test_browser_e2e_session_live.py`에서 140개가 통과했다. 여기에는 서버 관찰 POST가 정확히 1건인지 네 경우 × 5회 확인하는 실제 Chromium 시험 20개가 들어 있다. `tests/test_browser_e2e_session.py tests/test_lineage_capabilities.py tests/test_intent_lineage_w2a.py tests/test_e2e_body_tool.py`에서도 145개가 통과했다. 변경 `.py` 6개의 `uv run ruff check`와 `git diff --check`도 통과했다. 수정을 되돌린 `src` 사본에서는 새 시험이 단위 5개 모두, 실제 Chromium 20개 중 15개 실패했다. 나머지 5개는 페이지를 닫지 않는 대조 사례다.
- **남은 위험:** 사이트가 스스로 `window.close()`를 부르는 경우, 로그인 모드 핸들러가 남긴 라우트.
- **R5 검토 반영(R6, Orca `task_7123d44d6a3c`):** 중단에 실패한 라우트가 있으면 `close_page`가 페이지를 닫지 않고 `RouteUnresolved`를 던진다. 묶인 출처 필드(`session_ref` 등)가 빠진 행은 거절한다. `uv run pytest tests/test_browser_session.py tests/test_browser_e2e_discover.py tests/test_browser_e2e_flow.py`에서 107개가 통과했다. 실제 Chromium·세션·lineage 묶음(`test_browser_e2e_session_live.py`, `test_browser_e2e_session.py`, `test_lineage_capabilities.py`, `test_intent_lineage_w2a.py`, `test_e2e_body_tool.py`)에서도 180개가 통과했다. `uv run ruff check`와 `git diff --check`도 통과했고, 수정을 되돌린 사본에서는 새 시험 2개가 실패했다.
- **R6 검토 반영(R7, Orca `task_e0a618f2f8fb`):** 처리 중 라우트는 해결이 확인된 뒤에만 등록에서 지운다. 그래서 `fulfill`과 `abort`가 모두 실패한 라우트가 있으면, 핸들러가 돌아간 뒤에도 `close_page`가 페이지를 닫지 않는다. `uv run pytest tests/test_browser_session.py tests/test_browser_e2e_discover.py tests/test_browser_e2e_flow.py`에서 107개가 통과했다. 실제 Chromium·세션·lineage 묶음에서도 180개가 통과했다. `uv run ruff check`와 `git diff --check`도 통과했고, 수정을 되돌린 사본에서는 확장한 `test_r6_1`이 실패했다.
- **미검증:** 실제 제공자 모델, 실제 대상 앱, 전체 저장소 테스트, R2~R7 반영의 독립 재검토.

### 12월 13일 — Iter54 공유 메모의 권한·출처와 노드 트레이스

`b64f362..7184e6f`를 단독 검토했다. 인수 기준은 도구 목록이 닫힌 워커의 메모 쓰기 거부, 두 번 복원해도 같은 ID가 다른 사실을 가리키지 않을 것, 신뢰 경계를 포함한 전달 블록의 4096바이트·32개 상한, 거부된 인자의 공개 차단, 기본 실행의 바이트 호환이다.

- **권한과 저장.** 수정 전에는 닫힌 체인에 메모 도구가 추가됐고, 두 메모를 제외하고 `N2`만 복원한 뒤 새 기록도 `N2`가 됐다. 워커가 제한 목록과 도구 없는 프로필을 존중하도록 하고 마지막 발급 번호를 체크포인트에 보관했다. 이전 체크포인트는 원래 기록들의 번호에서 시작한다.
- **크기와 입력.** 구분자를 이스케이프한 전달 블록이 4558바이트여도 저장되던 사례를 재현했다. 저장·복원에서 실제 전달 형식의 UTF-8 크기를 검사한다. 단독 서로게이트는 잘못된 입력으로 거부한다.
- **공개 경계.** 영구 캡처 수가 비밀 색인의 캡처 수를 넘으면 쓰기·전달·복원에서 메모를 보류한다. 노드 트레이스가 워커 로그와 비공개 모델 응답에서 거부된 메모 인자를 각각 다시 공개하던 사례를 재현했다. 워커 로그의 호출을 기록할 때 인자를 축소하고, UI는 호출 ID로 가려야 할 인자를 대조한다.
- **검증.** Python 3.12.14에서 `.venv/bin/python -m pytest -q tests/test_run_notes.py tests/test_worker_profiles.py tests/test_iter52_compact_schema.py tests/test_pi_compaction.py` 241개, `tests/test_ui_node_trace.py tests/test_enh06_checkpoint_contract.py` 43개가 통과했다. 변경 Python 파일의 `ruff check`와 `git diff --check`는 통과했다. 저장소 전체 `ruff check`에는 변경 파일 밖의 진단 209개가 남았다.
- **기본값 대조.** 동일한 스크립트 모델·UUID·시각으로 세 문맥 모드의 두 라운드를 실행했다. 선언하지 않은 도구 이름으로 호출하는 사례도 포함했다. 기준 리비전, 새 리비전의 기본값, 명시적 `false` 사이에서 설정·호환 문서, 모델 요청, 워커 로그, 노드 트레이스, 결과·보고서를 포함한 SQLite 논리 덤프 등 32개 산출물의 바이트를 대조했다.
- **범위.** 운영 재개 시 비밀 색인이 불완전하다고 표시되므로 해당 메모는 복원에서 제외된다. 정상 자료의 왕복은 별도 SQLite 사본과 판정 가능한 비밀 색인으로 검증했다. 실제 제공자와 별도의 Claude 설계·구현 검토는 이번 작업 범위에서 수행하지 않았다.

### 12월 13일 — Iter57b 워커 종료 후 반사 입력 판정과 비밀 보존

`5ecaa3a`에서 트레이스 표식이 있는 요청은 종료 요약에 본문·URL 전체를 남겼다. 또한 실행 중인 워커의 프록시 전용 행, 마스킹된 캡처, URL 누락을 근거로 트레이스 노출을 확정할 수 있었다. 전체 행 수를 읽은 뒤 다른 워커가 한 행을 기록하면 기존 미상 워커의 행과 집계가 상쇄되는 경우도 SQLite로 재현했다.

워커 종료 시 저장소는 출처와 트레이스 후보의 키 기반 지문을 남긴다. 검증기는 같은 출처의 지문으로 반사를 판별하고, 저장소는 하나의 SQLite 시퀀스에서 영구 행과 원본 캡처를 대조한다. Python 3.12.14에서 `.venv/bin/python -m pytest tests/test_passive_http_verify.py` 178건과 `tests/test_cross_worker_traffic.py tests/test_run_secret_coverage.py tests/test_run_secret_coverage_rule.py` 45건이 통과했다. 새 사례를 원래 코드에 실행한 선택 검증은 15건 실패·3건 통과였다. 변경 Python 파일의 Ruff 검사는 통과했다. 저장소 전체 Ruff에는 변경 파일 밖에 기존 진단 209개가 남았다. 검증에는 MockTransport와 실제 SQLite를 사용했다. 실대상 실행 및 별도 Claude 설계·구현 검토는 수행하지 않았다.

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

### 11월 26일 — 호출자 트랜잭션에서 거래 스키마 준비

설계 `3d81594`와 구현 기준 `e5126c9`를 사용했다. 거래 저장 계층의 `prepare_traffic_schema()`는 호출자가 쓰기 잠금을 잡은 연결에 기존 거래 DDL과 두 버전 값을 기록한다. `TrafficStore`는 기존 방식으로 연결과 저널을 설정하고, `BEGIN IMMEDIATE`로 잠금을 잡은 다음 호환성 검사와 스키마 준비를 실행한다. 다음 단위에서 이 루틴을 사용할 게시 호출자가 커밋과 롤백을 결정한다. [공통 게시 설계](../engineering/settlement-publication-design.md#승인-공개-거래-스키마)

[테스트 전략](../engineering/test-strategy.md)과 [기존 계약 조사](../engineering/test-contract-audit.md)를 대조했다. 기존 거래 시험은 버전 및 손상 거부, 재시작 후 조회, 복합 키 유일성을 다룬다. 기존 백업 시험은 고정 보고서 바이트와 거래 ID를 분리한 SQLite에서 읽는다. 이번에는 별도 연결에서 커밋 전의 거래 스키마와 실행 행이 보이지 않는지 확인했다. 마지막 `user_version` 기록을 SQLite authorizer로 거부한 경우와 정상 준비 후 롤백한 경우 모두 분리한 DB에서 DDL과 실행 행이 사라졌다. 커밋한 DB에서는 고정 실행 행, 두 버전 값과 빈 거래 표를 읽었다. 보고서 전용 v2 DB는 `TrafficNotConfigured`와 첫 추가까지의 무변경을 보였으며, 첫 추가 후 닫힌 DB를 옮겨 고정 거래 키·내용, 리비전 0의 JSON·Markdown 바이트와 증거 참조를 대조했다. 스키마 거부 변형과 분리 조회에서 DB 바이트 보존도 확인했다. [거래 시험](../../tests/test_traffic.py) · [아카이브 시험](../../tests/test_run_db_snapshot.py)

구현 작업자가 Linux x86_64에서 Python 3.12.14, SQLite 3.53.1, pytest 9.2.0으로 합성 저장소 시험을 실행했다.

```sh
uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_traffic.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py
```

39건 통과. 구현 전 같은 옵션으로 처음 두 모듈을 실행했을 때는 새 루틴이 없어 4건 실패, 기존 호환 사례를 포함해 22건 통과했다. 별도 시험 프로세스에서 루틴 반환 직전에 커밋을 주입했을 때 트랜잭션 경계 시험의 정상 준비 두 사례가 `in_transaction` 단언에서 실패했고, 거부 사례는 통과했다. Ruff는 기준 커밋에도 있는 `tests/test_traffic.py`의 기존 E501 한 건을 보고했다. 승인 초기화 호출자와 재개·게시 검증, 실제 네트워크 및 전체 스위트는 이번 단위의 검증 범위 밖이다. 독립 Claude 구현 검토(task_832579378b17)는 72f68f0을 승인했고 같은 명령으로 39건 통과를 재현했다. 비차단 관찰로 다른 연결이 쓰기 잠금을 보유한 user_version=42 DB에서는 기존의 즉시 미지원 버전 오류 대신 약 5초 후 잠금 오류가 발생했다(같은 TrafficSchemaError). TEMP traffic_meta가 main 테이블을 가리는 연결에서는 main의 버전 행이 비는 사례가 있었다. 호출자의 BEGIN IMMEDIATE 보장과 main 스키마 귀속은 후속 검증 대상이다.

**후속 — 거래 스키마의 `main` 귀속.** 기준은 Claude가 검토한 구현 `72f68f0`과 그 관찰을 남긴 `5998d20`이다. 저장 계층의 인수 기준은 다음과 같다.

- 실제 SQLite 연결에서 TEMP 및 ATTACH에 동명 객체가 있어도 호출자의 `main`에만 거래 테이블·인덱스와 버전 값을 준비한다. `main`의 잘못된 버전은 TEMP의 정상 버전으로 가릴 수 없다.
- 별도 연결로 커밋 전의 비가시성을 검사한다. 호출자가 커밋하면 닫힌 DB를 별도 위치에서 다시 열어 고정 행과 버전을 읽고, 롤백하면 선행 실행 행과 거래 스키마가 함께 사라진다. 두 경우 모두 TEMP와 ATTACH의 스키마·행·버전 값을 대조한다.
- 잠금은 호출자가 `BEGIN IMMEDIATE`로 얻는다. 기존 쓰기 열기가 잠금 경합을 `TrafficSchemaError`로 전달하고, 기존 v2 보고서 및 거래를 분리한 DB에서 읽는 계약을 검증한다.

`prepare_traffic_schema()`의 카탈로그·버전·필수 열 검사와 테이블·인덱스 DDL, 메타 행 기록을 `main`으로 지정했다. SQLite에서는 인덱스 이름에 붙인 스키마가 대상 테이블의 스키마도 정한다. 현행 호출자인 `TrafficStore._init_and_verify_schema()`는 저널 설정 뒤 `BEGIN IMMEDIATE`로 들어가 준비와 커밋·롤백을 맡는다. 지연 쓰기의 첫 `append()`도 쓰기 연결을 열면서 이 경로를 거치며, 거래 행을 추가할 때 별도 `BEGIN IMMEDIATE`를 얻는다. [저장 계층](../../src/base_harness/traffic/store.py) · [거래 시험](../../tests/test_traffic.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 로컬 DB로 검증했다. `72f68f0`의 소스를 별도 임시 디렉터리에 풀어 `PYTHONPATH`로 지정하고 현재 `tests/test_traffic.py`를 `-k 'schema_preparation or writable_open_requires_lock'`로 실행했다. 7건이 실패하고 5건이 통과했다. TEMP 메타만 있으면 `main`의 버전 행이 비었고, TEMP 거래 표까지 있으면 필수 열 검사에 실패했다. 잘못된 `main` 메타와 정상 TEMP 메타를 함께 둔 경우 거부가 누락됐다.

```sh
uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_traffic.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py
```

수정 후 47건이 통과했다. 별도 연결에서 커밋 전 실행 행과 DDL이 보이지 않았고, SQLite authorizer로 마지막 버전 기록을 거부한 경우를 포함해 롤백 뒤 닫힌 DB를 옮겨 선행 실행 행과 거래 스키마가 사라진 것을 확인했다. 커밋 뒤에는 같은 방식으로 고정 행과 버전을 확인했다. TEMP와 ATTACH의 카탈로그·데이터·버전 및 닫힌 ATTACH 파일 바이트가 같았다. 다른 연결이 `BEGIN IMMEDIATE`를 보유하면 쓰기 열기는 SQLite `SQLITE_BUSY`를 원인으로 갖는 `TrafficSchemaError`를 반환했다. 잠금 해제 뒤에는 미지원 `user_version=42`를 거부했고 두 거부 뒤 DB 바이트를 보존했다. 버전을 복구한 DB는 다시 열렸다. 기존 v2 시험에서 분리한 DB의 보고서 바이트와 거래 증거를 대조했다. Ruff는 저장 모듈 검사에 통과했고 테스트 모듈에서는 기준에도 있던 E501 한 건을 보고했다. 전체 스위트와 후속 승인 호출자·재개·게시 경로는 실행 범위 밖이다. 이 수정의 독립 구현 검토는 Claude가 맡는다.

Claude 독립 구현 검토(task_de6e5c554250)는 b246d79를 승인했다. 별도 작업 트리에서 47건 통과와 이전 소스의 관련 사례 7건 실패를 재현했다. 신뢰하지 않는 TEMP 트리거가 있는 연결에서 메타 값이 다시 바뀔 수 있고, main의 동명 뷰는 직접 호출에서 SQLite 오류로 거부된다. 새 초기화 호출자의 연결 소유권과 오류 매핑은 후속 단위에서 검증한다.

### 11월 29일 — 게시되지 않은 평가와 손상된 정산을 실행 중으로 조회

기준 `1f235ce`의 실제 v1 초기화 API로 승인된 평가 DB를 만든 후, 독립 폴더에 SQLite 백업을 열었다. 최초 게시 결정이 없는데도 `RunDB.summary()`가 실행 중이라고 반환했다. v2에서 결정 행 삭제, 정산된 현재 포인터 삭제, 본문의 결정 ID 교체도 일반 조회로 처리됐다. 구현 전 같은 검사에서 네 사례가 실패했고 JSON 문법 오류 거부 대조군은 통과했다.

인수 기준은 v1 게시 전 조회 오류, 정상 v2 게시 전 호환, 게시된 v2 결정 손상 시 오류, 유효한 승인 워크플로 리비전·v2 바이트 보존이다. 요약과 목표 결과는 하나의 SQLite 읽기 스냅샷에서 결정 소유자·ID·본문과 게시 헤드를 대조한다. v2는 기존 게시 판정 검사기를, 승인 워크플로는 기존 리비전 검증기를 사용한다. CLI 요약은 이 결과를 그대로 반환한다. 현재 상세 조회기가 지원하지 않는 v1 게시물을 우회해 판정을 노출하지 않는다.

소스 디렉터리를 `PYTHONPATH`로 지정한 프로젝트 Python 3.12에서 `python -m pytest -q tests/test_{assessment_initialization,assessment_cancellation,assessment_input_audit,assessment_projection,assessment_source,assessment_source_store,run_db_cli,objective_settlement,revision_settlement,revision_exports,approval_revision_cli,portable_run}.py`를 실행했다. 정상 원본과 분리한 백업에서 입력 당시 JSON·Markdown 바이트, 손상된 결정 거부, 실제 승인 워크플로 교정 결과를 확인했다. 초기화·투영 시험은 고정된 증거 사본·해시, 비밀 거부와 필수 작업의 원본 종료 사실 보존을 검증한다. 기존 v2 예산 종료 방어가 있으며 v1의 네 단계 수신증 정산, 예산 종료 보증, 첫 평가 게시물 및 이후 교정의 종단 간 성공은 입증되지 않았다. 실제 제공자는 실행하지 않았다. Claude 설계 검토는 거절 후 결과가 없고 별도 구현 검토도 진행하지 못했다.

### 12월 6일 — 증거가 256행을 넘는 실행에서 Layer 3 judge 가 모든 항목을 잃음

`judge_cli._project()` 가 선택한 리비전의 증거 전체를 `project_selected_evidence()` 한 번에 넘겼다. 공개 사본 수가 `assessment_projection._COPY_COUNT`(256)을 넘으면 투영기가 사본을 모두 비우므로, judge 는 워커 요약을 읽지 못한 상태를 판정할 항목이 없는 상태로 보고했다. 실제 전체 사이트 실행 `bank-full-checklist-basalt-qwen4-oracle-bf53cf25`(traffic 252 + snapshot 242 + worker_summary 32 = 526행)에서 `eligible_items: 0`, 요약 32건 전부 `summary_unavailable_after_public_projection` 으로 나왔다.

- **상태:** **수정됨. 독립 설계·구현 검토는 받지 않았다.**
- **수정:** judge 가 실행 전체에서 비밀 값을 한 번 수집하고(`harvest_selected_secrets`), 워커 요약은 한 행씩, REVIEW 항목은 그 항목이 인용한 스냅샷·해당 거래·같은 소유자의 같은 대상 거래만 골라 투영한다. 조각마다 실행 전체의 비밀 값을 `observed_secrets` 로 넘기므로 다른 워커의 거래에서만 드러난 자격 증명도 가려진다. `_COPY_COUNT` 와 `project_selected_evidence()` 의 기존 호출 계약은 그대로다. 요약은 자기 행의 투영이 실패했을 때만 `unavailable_worker_summaries` 에 오른다.
- **검증 환경·명령·관찰:** Linux, 프로젝트 `.venv` Python, `PYTHONPATH=<작업 트리>/src`. `python -m pytest -q -p no:cacheprovider tests/test_judge.py tests/test_judge_post_run.py tests/test_judge_provider_config.py tests/test_architecture.py tests/test_assessment_projection.py` 는 254건 중 248건 통과, 6건 실패했다. 실패 6건은 모두 `tests/test_architecture.py` 이고 수정 전 같은 명령에서도 같은 6건이 실패했다(`tools`·`planner`·`engine`·`traffic` 모듈 의존, `run_db` 공유 계약, `ui_document_analysis.py` 의 `os.environ`). 새 회귀 시험 `test_run_larger_than_one_projection_is_judged_item_by_item`(실제 SQLite, 621행)은 수정 전 소스에서 요약 21건 전부 조회 불가로 실패하고 수정 후 통과한다. 조각 투영에서 실행 전체 비밀 값을 빼면 같은 시험이 실패하는 것도 확인했다.
- **실제 아카이브 대조:** 위 실행의 `run.sqlite3`(SHA-256 `972170101fdd…`) 사본을 판독기로 열어 `_project`·`_packets` 만 실행했다. 수정 전 패킷 0건·요약 조회 불가 32건, 수정 후 패킷 18건·조회 불가 0건이다. 18건 중 인용 가능한 거래가 있는 패킷은 2건(거래 3건)이고, 나머지는 `target_mismatch` 26, `missing_anchor` 20, `snapshot_mismatch` 5, `partial_item_traffic` 1 사유로 근거가 빠졌다. 수정 전 코드에서 상한만 해제해 만든 패킷과 전체 필드가 일치했다.
- **미검증 범위:** 실제 judge 제공자는 호출하지 않았다. 패킷 18건의 판정 결과, 256행을 넘는 승인 워크플로 아카이브, 한 항목이 수백 건을 인용하는 경우는 확인하지 않았다. 전체 pytest 스위트는 실행하지 않았다.

### 12월 9일 — Layer 3 Judge 유효 근거 오강등 (`9f3928dc`) 및 Iteration 6 수정

- **증상:** 실행 `9f3928dc`에서 근거가 유효한 Layer 3 판정 9건이 `REVIEW`로 강등됐다. 예: `public_catalog_debug_info_exposure`는 `FAIL`이었으나 응답에 `missing_evidence` 키가 없어 `JUDGE_INVALID_FORMAT`, `stored_keyword_echo_surface`는 `FAIL`이었으나 `E1` 한 항목의 여러 필드를 인용해 `JUDGE_UNGROUNDED_CITATION`이 됐다. 원인이 귀속된 것은 8건(`UNGROUNDED` 3, `INVALID_FORMAT` 5)이고 9번째(여섯째 `INVALID_FORMAT`)는 원인을 밝히지 못했다.
- **원인(`b105561` 기준):** (1) `judge.py:508`이 인용 핸들의 중복을 금지해(`len(set(handles)) != len(handles)`), 같은 항목의 서로 다른 필드 인용을 근거 없는 인용으로 거부했다. 프롬프트도 "each handle ... at most once"라고 적어 모델이 필드를 접게 만들었을 가능성이 있다. (2) `judge.py:352`가 키 집합의 완전 일치를 요구해, 빠진 것이 없는 `PASS`/`FAIL`이 `missing_evidence`를 생략해도 형식 오류로 처리했다.
- **수정(Iteration 6 6C, 미커밋, 사용자 승인으로 RFC 비목표 개정):** 인용마다 항목을 대조하고 같은 `(handle, field, quote)` 반복만 거부한다(1차는 `(handle, field)`, Round 2에서 `quote` 포함). `PASS`/`FAIL`의 생략된 `missing_evidence`는 `""`로 읽고 `REVIEW`는 키를 요구한다. `judge-prompt-4` / `judge-policy-3`으로 올렸다. RFC v6가 보호하는 `judge.py`를 고치므로 브랜치 보호 테스트에 이름 붙은 예외 `PROTECTED_ITER6_EXCEPTIONS`를 둔다. 행별 상세는 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 6 절, 문장 변화는 [프롬프트 변경 기록](../../prompts/CHANGELOG.md)에 있다.
- **독립 검토(Mythos 5.2 Iter6 R1, 기준 `b105561` + 미커밋 Iteration 6 diff, 판정 `REQUEST_CHANGES`, 저장소 밖 보고):** 같은 반복의 6A(`sqlmap.py`)·6B(탐침·salvage) 변경도 함께 검토했다.

  | 지적 | 내용 | 반영 |
  |---|---|---|
  | P1-1 | 6C가 브랜치 보호 테스트(`tests/test_intent_lineage_integration.py:762-787`)와 RFC v6(`:95`, `:1409`)가 막은 `judge.py`를 고쳐 지정 스위트가 실패한다 | 반영(Round 2 6C·6D). 검토자의 첫 권고인 별도 브랜치 대신, 사용자 승인에 따라 RFC 비목표를 수정 기록에서 개정하고 이유를 단 `PROTECTED_ITER6_EXCEPTIONS`를 둔다. 다른 보호 경로는 그대로 검사한다 |
  | P1-2 | `sqlmap.py` `_list_frames`가 키 아래 `[name, value]` 쌍을 읽지 않아 `headers={"jar": [["Authorization", "Custom T"]]}` 등 세 모양에서 맨 토큰 `T`가 `traffic.har`에 남고 `"Authorization"`이 가림 목록에 들어간다 | 반영(Round 2 6A). 키 아래에서 두 해석의 합집합을 읽고 세 모양을 짝 회귀로 고정한다 |
  | P2-1 | `postData`·`content`가 멤버 이름으로만 닫혀 `compression={"sid": T}` 등이 증명되고 쓰인다 | 반영(Round 2 6A). `mimeType`·`comment`는 문자열·null, `size`·`compression`은 불리언 아닌 정수·null만 허용한다 |
  | P2-2 | `request`·`response`·`entry`·`log` 수준의 외부 멤버도 열려 있다(Iteration 6 이전부터의 결함) | 미반영. 다음 스프린트에서 선언적 HAR 스키마 하나와 단일 순회기로 증명·수집·삭제가 같은 표를 읽게 하는 방안을 검토한다 |
  | P2-3 | `(handle, field)` 유일성 때문에 한 응답 본문의 서로 다른 두 구절 인용이 여전히 강등된다 | 반영(Round 2 6C). `(handle, field, quote)`로 바꾸고 프롬프트 문장을 맞춘다 |
  | P2-4 | "abstention must still say what is missing" 주석이 실제 동작(키만 필수, `""`은 `JUDGE_ABSTAINED`)과 다르다 | 반영(Round 2 6C). 주석과 테스트 이름을 "키 필수"로 고친다 |
  | P2-5 | 판정 변경의 기록, `9f3928dc` 원장 항목, 프롬프트 버전 기록, 실제 sqlmap 연기 시험 기록이 저장소에 없다 | 반영(Round 2 6D). 이 항목, 수정 기록 Iteration 6 절, 프롬프트 변경 기록 |

- **검증 명령·환경:** 로컬 작업 트리, 프록시 환경 변수를 비우고 `NO_PROXY=127.0.0.1,localhost .venv/bin/pytest -q ...`. 6C 1차: `tests/test_judge.py`, `tests/test_judge_post_run.py`, `tests/test_judge_provider_config.py`, `tests/test_prompts.py` 328개 통과(스크립트 모델), 새·수정 테스트 10개가 `b105561`의 `judge.py`로 바꿔 돌리면 실패. 6A 1차: 실제 `sqlmap 1.10.11.91` 루프백 연기 시험(GET `Authorization`+`Cookie` 49 entries, POST `X-Auth-Token` 48 entries)에서 `pre_attested` 유지, 외부 멤버 0, 누출 0. Mythos R1: 19개 파일 1개 실패(P1-1)·1,670개 통과·3개 건너뜀, `ruff check` 8개 파일 오류 0건, `git diff --check` 통과. 이 항목을 쓴 작업(6D)은 테스트를 실행하지 않았다.
- **미검증 범위:** `9f3928dc` judge 교환의 오프라인 재생과 실제 judge 제공자 호출이 없어, 실제 9건 중 몇 건이 회복되는지는 모른다. 9번째 강등의 원인, `judge-prompt-4`에 대한 실제 모델의 반응, Round 2 반영 뒤의 테스트·재검토·실제 sqlmap 재시험, 전체 저장소 스위트는 이 기록 시점에 없다. `judge-policy-2`로 만든 기존 사이드카와 같은 증거라도 패킷 다이제스트가 달라진다(버전 문자열을 고정해 읽는 소비자는 찾지 못했다).
- **후속 제안:** `JUDGE_INVALID_FORMAT`·`JUDGE_UNGROUNDED_CITATION`은 여러 원인을 하나로 묶어, 이번 강등도 수동 재구성이 필요했다. 공개 열거형(호환성 계약)은 그대로 두고 비공개 교환 기록에 진단 하위 코드(`missing_key`, `extra_key`, `json_syntax`, `duplicate_citation` 등)를 남기면 다음 실제 실행의 원인 귀속이 조회로 끝난다. 판정 참조(`decisive_evidence_refs`)에 `handle`을 실어 인용과 1:1로 묶는 것은 계약 변경 절차를 따른다.

### 12월 9일 — Layer 3 Judge `FAIL` 강등 (`2cf46676`) 및 Iteration 9 슬라이스 9A (생략 어휘 폐쇄, 중복·형식 오류 앵커)

- **증상:** 실행 `2cf46676`에서 `FAIL` 4건이 `REVIEW`로 강등됐다. Mythos 5.2 설계 검토(저장소 밖, 판독 전용)가 기록된 judge 응답을 오프라인으로 재생해 현재 코드가 모델 응답 30건의 사유 코드를 모두 재현함을 확인했다. 3건(transfer-channels, `security_headers_cors`, `internal_error_information_disclosure`)은 `target_mismatch`가 `FAIL`도 막는 정책 때문이고, `error_disclosure_r11`은 `judge_cli.py`의 앵커 결함 때문이다.
- **원인(`e82eed1` 기준):** (1) `judge_cli._packets`가 참조마다 스냅샷이 정확히 하나이길 요구했다(`len(matches) == 1`). 워커가 같은 호출을 `field`·`quote`·`note`만 바꿔 2–4번 인용하면 엔진이 인용마다 스냅샷을 남기므로 모든 참조가 `missing_anchor`가 됐다. 이 실행의 `missing_anchor` 18건 중 8건(발견 3개)이 이 경우이고, `error_disclosure_r11`에서는 대상 안의 `GET /api/catalog/search`가 버려졌다. 나머지 10건(발견 5개)은 스냅샷의 거래가 traffic에 없었고 원인은 조사하지 않았다. (2) `_summary_slice`·`_packets`가 `call_id`를 검사하지 않고 집합에 넣어, 목록·객체 `call_id`는 `TypeError`로 실행을 멈췄다(Astra P2). (3) `validate_judge_proposal`의 생략 사유는 열린 문자열이어서, 알 수 없는 사유는 `PASS`만 막고 유효한 본문 인용의 `FAIL`은 `JUDGE_ASSESSED`로 받아들였다(Astra P2, 기존 결함).
- **설계 검토와 반영:** Mythos 설계는 `target_mismatch`를 `PASS`만 막도록 옮기고 상태 코드만 인용한 `FAIL` 차단 규칙과 `judge-prompt-5`를 더하자고 했다. Astra 적대적 설계 검증(`REQUEST_DESIGN_CHANGES`, 저장소 밖)은 이를 받아들이지 않았다.

  | 지적 | 내용 | 반영 |
  |---|---|---|
  | Astra P1 | 인용 출처 확인은 `FAIL` 주장의 참을 입증하지 않는다. 생략된 대조 응답이 주장을 뒤집을 수 있고, `target_mismatch`는 해석할 수 없는 URL·빈 바인딩에도 붙는다 | 반영. `target_mismatch`는 사슬 결함으로 남아 `PASS`·`FAIL` 모두 막는다. `judge-prompt-4`와 상태 코드 차단 규칙은 바꾸거나 더하지 않았다 |
  | Astra P2(헤더 컨테이너·가드·프롬프트) | 제안된 가드와 프롬프트가 서로 어긋난다 | 해당 없음. 가드와 프롬프트 변경을 이번 슬라이스에서 뺐다 |
  | Astra P2(열린 어휘) | 알 수 없는 사유가 `FAIL`을 통과시킨다 | 반영. `judge.py`에 `_BENIGN_OMISSIONS`·`_COVERAGE_OMISSIONS`·`_CHAIN_FAULTS`를 두고, 두 허용 집합 밖의 사유는 모든 판정을 막는다. `partial_*`는 `partial_traffic`·`partial_snapshot`·`partial_worker_summary`만 고정했다. `judge-policy-4` |
  | Astra P2(형식 오류 ID) | 집합에 넣기 전 `call_id`를 검증하고 손실을 지우지 말 것 | 반영. 비어 있지 않은 문자열이 아닌 `call_id`와 객체가 아닌 참조는 `missing_anchor`로 남는다 |
  | Mythos 변경 3 + Astra P2 | 같은 호출의 반복 인용은 하나로 들이고, 그 호출의 스냅샷을 모두 검사한다 | 반영. 첫 인용만 들이고, 스냅샷이 하나라도 거래 없음이면 `missing_anchor`, 하나라도 소유자·거래 ID·가린 바이트가 다르면 참조 전체가 `snapshot_mismatch` |
  | Astra(상한 시험) | `omitted_reasons=["capped"]`로는 실제 상한 경로를 시험하지 못한다 | 반영. 실제 `max_transactions` 초과로 `capped_count == 2`를 만들어 시험한다. `"capped"` 문자열은 이제 알 수 없는 사유로 모든 판정을 막는다 |

- **수정(미커밋, 사용자 승인으로 RFC 비목표 개정):** `src/base_harness/judge.py`, `src/base_harness/judge_cli.py`, `tests/test_judge.py`, `tests/test_intent_lineage_integration.py`(주석만). 행별 내용은 [반복별 수정 기록](../engineering/intent-context-lineage-amendments.md) Iteration 9 절에 있다.
- **검증 명령·환경:** Linux, 프로젝트 `.venv` Python 3.12.14, 작업 트리(`ab4ae4c` + 슬라이스 9A). 프록시 환경 변수를 비우고 `NO_PROXY=127.0.0.1,localhost`.
  - `.venv/bin/pytest -q -p no:cacheprovider tests/test_judge.py tests/test_intent_lineage_integration.py`: **313개 통과, 1개 실패.** `tests/test_judge.py`만은 266개 모두 통과(새 시험 95개).
  - 실패한 1개는 `test_i1_legacy_execution_is_byte_equal_to_the_baseline_tree`(보고서 `md` 바이트가 기준 트리와 다름)이다. `judge.py`·`judge_cli.py`를 `e82eed1` 판으로 되돌려도 같은 단언에서 실패하므로 9A 때문이 아니다. 원인은 조사하지 않았다. 작업 트리에 다른 슬라이스의 미커밋 변경이 함께 있어 원인 커밋도 가리지 못했다.
  - 수정 전 실패 확인: `judge_cli.py`만 `e82eed1` 판으로 바꾸고 새 CLI·앵커 시험을 돌리면 반복 인용 3건, 충돌 스냅샷 3건, 거래 없는 스냅샷 2건, 목록·객체 `call_id` 4건, 유효 항목 옆 목록·객체 참조 8건, `_summary_slice` 7건이 실패했다. `None`·`""`·`3` `call_id`는 수정 전에도 `missing_anchor`였다(Astra 관찰과 같음). 생략 어휘 행렬은 새 상수를 참조하므로 수정 전 `judge.py`에서 따로 돌리지 않았다. 알 수 없는 사유의 `FAIL`이 수정 전 `JUDGE_ASSESSED`였다는 것은 Astra가 확인한 관찰이다.
  - `.venv/bin/ruff check src/base_harness/judge.py src/base_harness/judge_cli.py tests/test_judge.py` 오류 0건, `git diff --check`(위 파일과 이 문서·수정 기록) 통과.
- **미검증 범위:** 실제 judge 제공자 호출과 `2cf46676`의 재심사는 하지 않았다. Mythos 5.2 구현 리뷰 오프라인 패킷 재구성에서 `error_disclosure_r11`은 `missing_anchor`가 해소되어 `GET /api/catalog/search`(`call_960e48b7`, 400)가 포함되지만 `target_mismatch` 2건이 남아 있어 `judge-policy-4` 하에서는 결정론적으로 `REVIEW`를 유지한다(정책성 강등 3건 포함 이 실행에서 9A로 회복되는 `FAIL`은 0건). 스냅샷의 `run_id`·`worker_run_id`가 다른 아카이브는 검증된 판독기가 먼저 `AssessmentSourceError`로 거부하므로, `_packets`의 해당 검사는 단위 시험(`test_snapshot_conflict_predicate`)으로만 확인했다. 전체 저장소 스위트는 이 기록 시점에 실행하지 않았다. `judge-policy-4`로 같은 증거의 패킷 다이제스트가 바뀐다.
- **후속 제안:** (1) `build_judge_packet`이 어휘 밖 사유를 받으면 거부하거나 경고를 남기기(현재는 검증 단계에서 막기만 한다). (2) 강등을 일으킨 조항(예: `omitted:target_mismatch`)을 평가 결과에 남기기(`judge-assessment-3` 스키마 변경). (3) judge 교환 DB를 현재 정책으로 재생하는 오프라인 도구. (4) 거래가 traffic에 없는 스냅샷 10건과 `unaccepted_activity`(패킷 38개 중 15개)의 원인 조사. (5) `target_mismatch`를 "다른 대상으로 확인됨"과 "바인딩 불가"로 나누면 Astra P1이 요구한 호스트 검증 가능한 계약의 첫 단계가 된다(사유 문자열 추가는 계약 변경 절차를 따른다).

### 12월 11일 — BUG-12 · 플래너 중단과 정상 종료 뒤 UI 보고서에서 Layer 3 판정 누락

기준 `11ad865`에서 UI는 선택한 Judge 모델을 로드한 뒤 엔진 종료 시 호출하지 않았다. CLI는 제공자가 선택되면 종료 사유와 무관하게 호출했다. 회귀 사례에서 워커가 HTTP 응답과 `REVIEW`를 기록하고 다음 라운드에서 플래너가 중단했을 때, 수정 전 UI의 Judge 호출은 0회였다.

`164dbb0`의 UI는 증거가 있는 `planner_aborted` 실행이 끝나면 시작 시 선택한 모델로 닫힌 SQLite를 심사했다. 헤더 누락을 인용한 모의 응답에서 UI 판정 요약과 `report.md`의 Layer 3 절에 `llm_assessed / FAIL` 1건이 나타났다. SQLite의 정산은 `failed / planner_aborted`였다. 당시 정상 종료와 라운드·작업 예산 소진은 CLI에서만 대조했다.

Linux, Python 3.12.14에서 `uv run --locked pytest -o addopts= -q tests/test_judge_post_run.py` 84건 통과. 테스트는 로컬 HTTP와 모의 제공자를 사용했다. 실제 제공자와 실행 `150a7e11` 재심사는 미검증이다.

관련 스위트 `uv run --locked pytest -o addopts= -q -rs tests/test_*retrospective*.py tests/test_*judge*.py tests/test_app.py tests/test_app_entrypoint.py tests/test_ui_*.py tests/test_oracle_ui_jobs.py tests/test_experiment.py tests/test_manager_operations.py --tb=short` 결과는 1,775건 통과, 1건 건너뜀, 2건 실패였다. 승인 회고 보고서의 크기 초과 사례 두 건은 기준 커밋에서도 기대한 413 대신 422를 반환했다. 변경한 Python 파일에 대한 `uv run --locked ruff check` 결과는 기준 커밋과 동일한 E501 49건, SIM105 1건이었다.

교차 검토에서 지적한 정상 종료 누락을 `164dbb0`에서 재현했다. 같은 워커 증거와 Judge 설정으로 UI 실행을 `planner_completed`, `max_rounds`, `max_total_intents`로 끝내면 세 경우 모두 Judge 호출이 0회였다. 별도 CLI 사례에서는 보고서 게시 실패를 매니저가 `failed / planner_aborted`로 기록하면서 앞선 워커 증거만으로 Judge가 호출됐다.

후속 수정에서 CLI와 UI는 같은 함수로 심사 대상을 결정한다. Judge를 선택하고 보고서 게시가 성공했으면 정상 종료와 워커 증거가 있는 플래너 중단을 심사한다. 위 세 UI 정상 종료 사례에서 각각 모의 Judge 호출 1회와 공개 요약의 `FAIL` 1건을 확인했다. 증거 없는 중단, Judge 미선택, 증거 수집 뒤 취소, 보고서 게시 실패는 모두 건너뛰었다. Linux, Python 3.12.14에서 `uv run --locked pytest tests/test_judge_post_run.py` 90건, `uv run --locked pytest tests/test_ui_run_attachments.py` 19건이 통과했다. `uv run --locked ruff check`에서 변경 줄의 진단은 0건이었고 변경 파일 전체의 기존 진단 50건은 그대로였다. 실제 제공자 검증과 후속 수정의 독립 재검토는 미실시다.

### 12월 13일 — Iter56 닫힌 아카이브의 Judge 근거 생략

기준 `65eee98`. 인수 기준은 명시된 URL의 같은 워커 캡처를 복원하고, 원본 참조와 공개 사본의 연결을 증명할 수 없는 항목은 모델 호출 0회로 남기며, 운영자가 각 판정과 전체 요약에서 생략 사유별 횟수를 읽을 수 있는 것이다.

| 단계 | 근거가 빠지는 조건 |
|---|---|
| 아카이브 판독·대상 선정 | 리비전·해시·소유권 검증 오류는 심사 전에 실패한다. 계약 실행, 적격 워커 요약 없음, 판정·전문 점검 필터는 대상 수에 반영된다. 요약 자체가 공개 투영에서 빠지면 `unavailable_worker_summaries`에 기록한다. |
| 발견의 참조 조회 | 인용 없음, 잘못된 호출 ID, 해당 워커·인텐트·점검·대상·호출의 스냅샷이나 해당 거래의 공개 사본이 없으면 `missing_anchor`. 같은 호출의 스냅샷 하나라도 캡처와 충돌하면 `snapshot_mismatch`. 원본·공개 URL이 발견의 대상에 함께 속하지 않으면 `target_mismatch`. 같은 호출 ID의 성공 활동이 정확히 한 건이라는 조건이 깨지면 `unaccepted_activity`. |
| 거래를 패킷에 편입 | 실행·워커·인텐트·거래 식별자 불일치(`foreign`), 폐기 또는 도구 외 출처(`discarded`, `source_not_tool`), 비어 있거나 모호한 식별자(`ambiguous_id`), 전달 실패·유효하지 않은 HTTP 상태나 요청(`delivery`), 인용 가능한 응답 부재(`empty_response`), 잘못된 레코드(`invalid_record`)를 제외한다. 모든 후보가 빠지면 호스트가 `JUDGE_NO_ADMISSIBLE_EVIDENCE`를 기록한다. |
| 함께 기록되는 생략 | 아카이브가 일부만 있으면 `partial_<kind>`, 같은 대상 거래의 공개 투영 손실은 `partial_item_traffic`가 붙는다. `duplicate_capture`는 앞선 거래가 이미 채택됐을 때만 생긴다. 거래 수 상한은 최소 1이고 넘친 수는 `capped_count`에만 기록한다. 빈 패킷은 항목 수 상한과 시간 예산을 소모하지 않는다. |

`judge-selection-6`에서 원본 스냅샷 ID를 공개 사본과 대조한다. 이전에는 URL의 자격증명 매개변수를 제거한 뒤 대상이 같아진 다른 스냅샷이 인용을 대신하거나, 같은 인용의 충돌 스냅샷이 투영되지 않아도 남은 사본만으로 모델을 호출했다. 두 SQLite 회귀 사례에서 수정 전 모의 제공자 요청 1회, 수정 후 `missing_anchor`와 요청 0회를 확인했다. 대상이 원본에서도 일치하고 양쪽에서 동일하게 가려지면 정상 채택한다.

`judge-binding-3`은 독립된 HTTP(S) URL 안의 숫자 포트를 구분한다. 기준 코드에서는 첫 URL의 `api-gw:8443`을 헤더 이름과 값으로 읽어 같은 줄의 다음 명시적 URL까지 숨겼다. 정상 캡처가 이 두 번째 URL에 있을 때 모의 요청이 0회에서 1회가 되었다. 실제 헤더 값에만 있는 URL, 여러 출처 옆의 맨 경로, 다른 출처의 같은 경로는 계속 거부한다.

호스트는 선택된 각 패킷의 `omitted_reasons` 발생 횟수를 판정 행의 `omission_reasons`에, 그 합을 JSON `summary.omission_reasons`에 쓴다. 항목 상한으로 제외된 패킷은 이 합계에 들어가지 않는다. 운영자는 분리된 Markdown, 실행 보고서의 Layer 3 절, Judge 요약 API에서 사유 코드와 횟수를 확인한다. 이전 JSON의 개별 사유는 `packet_manifests[].omitted_reasons`에 있다.

Linux, Python 3.12.14에서 `PYTHONPATH=src .venv/bin/pytest -o addopts= -q tests/test_judge*.py tests/test_replay_judge_policy.py tests/test_ui_node_trace.py` 1,036건 통과. `node --test artex-web/src/lib/harness-report.test.mjs` 16건 통과. 새 생략 목록을 포함한 실제 렌더링을 기존 Markdown 판독기에 입력해 3개 행과 빈 패킷 2개의 사유 코드를 복원했다. 수정한 Python 파일 전체에 대한 `ruff check`와 `git diff --check`가 통과했다.

예시 실행 `5ec01854`의 사본은 이 작업에서 확보하지 못해 11개 항목의 원인 분포는 미확인이다. 실제 제공자는 호출하지 않았다. 이번 단독 작업에서 Claude의 독립 설계 검토와 구현 검토는 모두 미실시다.

## 6. 테스트 자체의 결함과 재현 조건

- **11월 24일 — 브라우저 격리 테스트의 오탐.** Chrome 실행 실패 후 Chromium으로 대체할 때 테스트가 실패한 시도도 브라우저 한 개로 셌다. 제품에서 로그인 브라우저 두 개가 열린 사건이 아니다. 성공적으로 반환된 인스턴스만 기록하고 로그인용과 캡처용이 서로 다른지 검증하도록 고쳤다. [원인과 재검증](../evidence-management/verification/auth-context-evidence-link-regression.md#마지막-실패-브라우저-실행-시도와-생성된-인스턴스의-혼동)
- **11월 24일 — 작업 트리가 다른 테스트 결과.** 1,614개 통과·12개 실패 보고 이후 확인한 셸은 `0969ad7` 보존 작업 트리였고, 그 셸의 기본 Python은 패키지를 불러오지 못했다. 앞선 pytest가 불러온 소스는 확인되지 않았다. `81c077d`의 `src`와 인터프리터를 지정한 리비전 내보내기 모듈은 10개 모두 통과했다. 따라서 12건을 병합본 결함으로 등록하거나 이 결과만으로 전체 통과라고 쓰지 않는다.
- **11월 25일 — 연결 상한 테스트의 순서 경합.** 서버는 응답 전송 뒤 핸들러가 끝날 때 연결 슬롯을 반환한다. 경로·마스킹 검사는 기본 서버에서 실행하고, 상한 검사는 별도 서버에서 유휴 연결의 슬롯 점유를 확인한 뒤 두 번째 연결을 연다. 수정된 테스트를 `uv run --offline python`에서 매번 새 임시 디렉터리로 직접 200회 호출했다. 실패는 0회였고, 매회 상한 1에서 503 `too_many_connections`, 상한 2에서 200을 확인했다.
- **11월 26일 — 제어 서버 합성 수명주기 사례의 기존 실패.** `test_server_full_lifecycle_events_artifacts_and_exports`는 Artex 조회 작업 기준 `b3ab2f3`을 별도 디렉터리로 추출해 실행했을 때와 조회 변경본 모두에서 터미널 수명주기가 `failed`였다. 테스트가 기대한 값은 `completed`다. 원인은 이번 검증에서 확정하지 않았고, 나머지 회귀 결과와 분리했다. [Artex 1단계 검증 명령과 범위](../engineering/artex-readonly-stage1.md#구현-검증)

새 사건은 해당 주제의 끝에 추가한다. **어떤 버전에서 누가 무엇을 관찰했는지**, 수정 후 **어떤 조건에서 무엇을 다시 확인했는지**를 구분한다. 원인을 아직 모르면 증상만 남기고, 후속 검증이 생기면 원래 기록에 연결한다.

### 11월 26일 — 닫힌 승인 공개 아카이브의 거래 스키마 읽기 검증

설계 `3d81594`와 `6ae6359`, 구현 기준 `4f101e3`를 적용한다. 공개 저장 계층은 동일한 읽기 스냅샷의 `main.archive.run`에 귀속되는 `main.runs.version`으로 승인 DB를 식별한다. 인수 기준은 다음과 같다. [공개 거래 설계](../engineering/settlement-publication-design.md#승인-공개-거래-스키마)

- 정상 빈 승인 거래 표는 0건으로 읽는다. 닫힌 DB를 원래 폴더와 분리한 뒤 고정한 보고서 원문과 공개 거래 참조·행을 대조한다.
- 승인 DB의 거래 버전, 필수 표·열, 순번 기본키, 거래 키의 `NOT NULL` 및 비부분 복합 고유 키가 잘못되면 직접 조회는 `TrafficSchemaError`, 도구는 `unavailable`, 구조 조회는 `revision_unreadable`을 반환한다. 거래가 없을 때도 검사를 실행한다.
- 허용·거부 뒤 원본 DB와 사이드카의 바이트 및 디렉터리 내용을 대조한다. 명시 v2, 버전 열 없는 DB와 보고서 전용 DB의 기존 읽기 결과와 오류를 대조한다. [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md)

거래 저장 계층의 기존 버전·필수 열 검사를 공유하고 승인 모드에서만 구조 검사를 확장했다. 거래 검색과 단건 조회, 공개 그래프 및 아카이브 도구가 결과를 내기 전에 같은 연결의 스냅샷에서 검사한다. 상세·회고·결과·게시 헤드 요약은 스키마 오류를 `revision_unreadable`로 전달한다. 원문 내보내기는 기존 BLOB 읽기를 사용한다. 닫힌 DB를 조회하는 캡처 도구는 분리 아카이브의 기존 연결 경로에서 사이드카 생성 없이 읽었다. [거래 저장 계층](../../src/base_harness/traffic/store.py) · [공개 아카이브](../../src/base_harness/run_db.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite를 닫고 원래 디렉터리에서 옮겨 검증했다. 정상 빈 거래의 단건 조회와 검색, 고정 거래 키·공개 행·보고서 원문·공급 참조, 스키마 손상 거부, 기존 롤백 저널의 바이트 보존을 관찰했다. TEMP·ATTACH의 동명 객체는 `main` 판별을 바꾸지 않았다. HTTP 매핑은 소켓을 열지 않고 처리기를 호출해 정상 200과 손상 500 `traffic_store_unreadable`을 확인했다. 승인 규칙셋의 식별과 거래 검증을 시험하도록 리비전 본문에는 기존 조회기가 해석하는 형식을 사용했다. [합성 조회 시험](../../tests/test_approval_traffic_read.py)

```sh
uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py tests/test_traffic.py tests/test_run_db_snapshot.py \
  tests/test_run_archive_tools.py tests/test_capture_graph.py tests/test_retrospective_review.py \
  tests/test_retrospective_accounting.py tests/test_retrospective_cli.py tests/test_portable_run.py \
  tests/test_traffic_audit_wait_reasons.py tests/test_traffic_snapshot_copy.py \
  tests/test_traffic_page_snapshots.py
```

새 사례 29건이 통과했다. 기준 소스를 별도 디렉터리에 풀어 새 검증 함수의 직접 시험 두 건을 제외하고 실행했을 때 23건 실패, 4건 통과였다. 위 명령은 200건 통과와 기존 실패 한 건을 기록했다. `test_report_busy_raised_mid_read_keeps_reason[journal]`은 기준에서도 기대한 200 대신 동일한 503 응답을 재현했다. 그 사례만 제외한 재실행에서 200건이 통과했다. 변경 파일의 Ruff 검사에는 `retrospective_accounting.py`에서 기준과 동일한 기존 지적 아홉 건이 남았다. `git diff --check`는 통과했다. 승인 게시·재개·평가 가져오기, 승인 모드의 리비전 본문 계약과 전체 스위트는 후속 검증 범위다. 독립 구현 검토를 기다린다.

**후속 — 실행 중과 분리 아카이브의 연결 선택.** Claude 독립 구현 검토(task_3c37270ec80c)는 `0c2badc`를 차단했다. 기준 `4f101e3`에서 실행 중 캡처 조회 도구는 `RunDB(live=True)`로 SQLite의 WAL 읽기 잠금을 사용했다. `0c2badc`는 거래 도구를 별도 `RunDB`로 열어 사이드카가 부재할 때 불변 스냅샷을 택했고, 읽기 중 체크포인트가 본체를 바꾸면 정상 조회를 `unavailable`로 반환할 수 있었다.

- 실행 중 호출자는 기존 라이브 연결을 사용한다. 읽기 스냅샷을 연 뒤 독립 SQLite 연결에서 쓰기를 커밋하고 체크포인트를 시도해도 거래 목록과 그래프가 고정 입력의 결과를 반환한다.
- 닫힌 DB의 호출자는 읽기 모드를 명시한다. 원래 위치와 분리한 DB에서 정상·거부 결과를 확인하고 기존 사이드카의 바이트와 디렉터리 내용도 대조한다.

도구 등록의 기본값은 `live=True`다. 실행 중 플래너와 워커의 기존 등록은 같은 라이브 연결을 사용한다. 분리 DB의 호출자가 등록 시 `live=False`를 지정하면 거래 목록·그래프·리비전 목록은 기존 사설 스냅샷 연결에서 읽는다. 연결 모드는 호출자가 정한다. [도구 등록](../../src/base_harness/tools/builtin/run_archive.py) · [아카이브 연결](../../src/base_harness/run_db.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 로컬 합성 DB로 확인했다. 동기화한 두 사례에서 읽기 연결이 실행 ID를 조회한 직후 쓰기 연결이 변경을 커밋하고 `wal_checkpoint(TRUNCATE)`를 시도했다. 기준 `4f101e3`에서는 두 도구가 고정 거래를 반환했다. 수정 전 `0c2badc`에서는 두 도구가 `unavailable`을 반환했다. 수정 후 두 도구 모두 고정 거래를 반환했고, 조회 종료 후 커밋 내용과 체크포인트 완료를 확인했다. 분리한 정상 DB는 0건을 반환했고, 손상 DB는 `unavailable`을 반환했다. 읽기 전후 본체와 합성 잔여 WAL·SHM의 바이트, 디렉터리 항목이 같았다. [라이브 경합 시험](../../tests/test_run_archive_tools.py) · [분리 DB 시험](../../tests/test_approval_traffic_read.py)

```sh
uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py tests/test_run_archive_tools.py tests/test_capture_graph.py \
  tests/test_capture_graph_review.py tests/test_traffic.py tests/test_run_db_snapshot.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_retrospective_cli.py tests/test_portable_run.py tests/test_traffic_snapshot_copy.py \
  tests/test_traffic_page_snapshots.py
```

200건 통과. 변경한 Python 파일의 Ruff 검사와 `git diff --check`도 통과했다. 전체 스위트와 실제 네트워크는 검증 범위 밖이다. Claude 독립 재검토(task_8c0184a5e61c)는 b786239를 승인했다. 관련 시험 206건 통과·기존 journal 503 실패 1건을 확인했다. 실제 SQLite 경합의 capture/graph 조회가 성공했고, 닫힌 DB의 미체크포인트 WAL도 live=False에서 원본과 사이드카 변경 없이 읽었다. 운영 코드의 닫힌 DB 호출자는 이 모드를 명시해야 한다.

### 11월 26일 — 승인 공개 SQLite의 백업 검증

구현 기준은 `53ca652`이며 설계 승인 기준은 `3d81594`다. 백업은 `RunDB`가 소유하고 기존 보고 CLI는 그 백업 연산을 호출한다. 승인 모드의 거래 스키마 정의는 거래 저장 계층이 소유한다. [공개 거래 설계](../engineering/settlement-publication-design.md#승인-공개-거래-스키마) · [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md)

- 백업을 생성하는 `RunDB`는 복사에 사용하는 SQLite 읽기 스냅샷에서 승인 DB의 거래 스키마를 검사한다. 별도 연결의 커밋으로 원본 상태가 바뀌어도 검사 결과와 사본은 같은 시점에 속한다.
- 운영자는 정상 빈 승인 DB, 거래가 있는 승인 DB, 기존 v2의 닫힌 백업만 빈 디렉터리에서 연다. 리비전별 JSON·Markdown 원문, 거래 키와 공개 참조를 게시 입력과 함께 별도로 보관한 값과 대조한다.
- 손상된 승인 스키마와 미등록 테이블은 백업을 거부한다. 백업 오류 뒤 새 대상 및 임시 파일은 없고, 기존 대상의 바이트는 유지된다.

`RunDB.backup()`은 기존 SQLite 읽기 트랜잭션에서 실행 ID와 테이블 허용 목록을 확인한 뒤 거래 저장 계층의 승인 스키마 검사를 호출한다. 같은 연결을 SQLite 백업의 원본으로 사용한다. 정상 사본은 `DELETE` 저널 모드로 닫은 뒤 하드 링크로 설치한다. 대상 디렉터리는 설치 전에 열고, 설치 뒤 `fsync`가 실패하면 새 링크를 제거한다. 보고 예제의 CLI 백업은 이 검사를 거친다. [`RunDB.backup()`](../../src/base_harness/run_db.py#L1285) · [보고 CLI](../../examples/04_reporting/reporter_workflow.py#L146)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 실행했다. `git archive 53ca652 src prompts`로 기준 소스를 별도 디렉터리에 풀고 그 `src`를 `PYTHONPATH`에 지정해 아래 명령의 첫 테스트 모듈을 `-k backup --tb=line`으로 실행했다. 기준은 5건 실패·5건 통과였다. 승인 스키마 결손·버전 오류 세 사례는 백업이 성공했고, 보고 CLI는 오류를 반환했지만 대상 DB를 남겼으며, 디렉터리 동기화 오류도 대상 DB를 남겼다. 미등록 테이블 거부와 정상 사본 네 사례는 기준에서도 통과했다.

```sh
uv run --offline python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_traffic.py
uv run --offline ruff check src/base_harness/run_db.py tests/test_approval_traffic_read.py
git diff --check
```

수정 후 88건 통과. 정상 승인 및 v2 파일에서 실행 ID 조회 직후 별도 쓰기 연결이 DB 버전과 리비전 1의 본문을 커밋했다. 운영자용 `run-db export`와 `RunDB`는 원래 폴더를 제거한 뒤 단독 사본에서 두 리비전의 보고서 원문을 게시 입력과 일치하게 읽었다. 공개 공급 참조와 거래 키를 대조했고, 보고서 전용 v2에서는 `TrafficNotConfigured`를 확인했다. 잘못된 승인 스키마, 미등록 테이블, 동기화 실패는 대상에 파일을 남기지 않았다. 보고 CLI의 손상 DB 거부 뒤 출력 폴더가 비었다. `RunDB.backup()`은 같은 대상에 대한 재요청을 `FileExistsError`로 거부하고 기존 백업의 바이트를 보존했다. Ruff와 `git diff --check`도 통과했다. 합성 로컬 SQLite 경로를 검증했다. 전체 스위트, 라이브 자동화, 플래너·캡처 실행 및 대상 검증은 범위 밖이다. [백업 시험](../../tests/test_approval_traffic_read.py)

Claude 독립 구현 검토(`task_181d256d1626`)는 `53ca652` 위의 미커밋 소스·테스트 차이 `ee2e00c143daceed3ae96591d6d25ac3db4ed519`를 승인했다. 위 명령의 88건 통과와 기준의 5건 실패·5건 통과를 재현했다. 검증기만 별도 연결에서 실행하는 변이에서는 승인 백업 스냅샷 시험 두 건이 실패했다. 검토 의견에 따라 보고 CLI 링크와 `FileExistsError` 설명을 고쳤다. `fsync` 오류 뒤 링크 제거도 실패하면 링크 제거 오류가 먼저 전달된다. 이중 오류는 이번 검증 범위 밖이다. 거래를 포함한 명시 v2 사례는 부수 테이블이 없는 변형이다. 전체 거래 스키마를 가진 기존 아카이브의 복원은 별도 스냅샷 테스트에서 확인했다. [기존 스냅샷 시험](../../tests/test_run_db_snapshot.py)

### 11월 27일 — 승인 공개 초기화의 아카이브·정산 DDL 선행 단위

구현 기준은 `12dff13`, 공통 설계 승인 기준은 `3d81594`다. 공개 파일 생성에는 비공개 `approval_runs`의 내구성 있는 초기화 사건·소유 기록과 단일 생성 권한, 기존 정산·게시·거래 쓰기 차단이 필요하다. 기준에는 이 경계가 없다. 이번 단위에서 RunDB는 호출자 연결에 공개 아카이브 및 정산 DDL을 준비한다. 생성 호출자는 배포 관리 디렉터리의 정규 경로에서 배타적 생성을 수행하고, SQLite 접근 전 초기화 사건·경로·장치·inode 귀속과 사이드카를 검사해야 한다. 승인 실행기는 실행 ID, `approval-workflow-v1`, 마스킹한 공개 `objective`의 정규 UTF-8 바이트와 그 SHA-256을 비공개에 고정한다. 공개 저장은 그 값으로만 실행 행을 만들고 헤드·현재 결정·마감은 SQL `NULL`로 둔다. [공개 파일 생성과 WAL](../engineering/settlement-publication-design.md#승인-공개-db-생성과-wal) · [승인 실행 생성](../engineering/settlement-approval-design.md#승인-실행-생성과-게시-호출)

인수 기준은 호출자가 WAL을 확인하고 `BEGIN IMMEDIATE`를 연 하나의 연결에서 빈 `main`에 아카이브·정산 DDL을 거래 DDL 및 기준 행과 함께 커밋하거나 함께 롤백할 수 있는 것이다. 호출 전후에 다른 연결로 커밋 가시성을 확인한다. 기존 카탈로그 또는 0이 아닌 SQLite 버전, 트랜잭션 없는 호출은 DDL을 준비하기 전에 거부한다. 새 DDL 경계는 파일을 직접 열지 않으며 거래·실행 행과 공개 헤드를 기록하지 않는다. 초기화만 커밋한 닫힌 파일과 백업에서 고정 기준과 미게시 상태를 대조한다. 기존 기본 v2의 닫힌 DB와 백업은 보고서 BLOB·거래 키를 입력에 대조하고, 지연 거래 준비도 검증한다. [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md)

`RunDB.prepare_public_schema()`는 기존 아카이브·정산 DDL 정의를 재사용해 한 문장씩 `main`에 실행한다. `Connection.in_transaction`은 트랜잭션의 존재를 확인한다. `BEGIN IMMEDIATE` 획득과 WAL 확인은 호출자의 책임이다. 합성 테스트가 승인 실행 행을 직접 준비한 뒤 거래 저장 계층의 `prepare_traffic_schema()`를 호출했다. 다른 연결은 커밋 전 카탈로그와 버전을 초기값으로 읽었고, 커밋 뒤에는 실행 ID와 거래 버전을 읽었다. 마지막 거래 버전 쓰기를 SQLite authorizer로 거부했을 때, 닫힌 DB를 옮겨 읽어 공개 및 거래 DDL과 버전이 롤백됐고 파일 헤더의 WAL 설정은 남았음을 확인했다. 기존 v2 카탈로그, 뷰만 있는 DB, 버전만 기록된 DB를 거부한 뒤 파일과 사이드카 바이트가 같았다. [준비 연산](../../src/base_harness/run_db.py#L855) · [합성 SQLite 테스트](../../tests/test_public_run_schema.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 실행했다. 구현 전 동일한 신규 모듈 6건은 준비 연산 부재로 실패했다. 구현 후 아래 172건과 Ruff, `git diff --check`가 통과했다. 추가로 `git archive 12dff13 src`와 변경 소스를 각각 `PYTHONPATH`로 지정한 별도 Python 프로세스에서 같은 실행 ID, 빈 v2 기준, 리비전 0 메타데이터와 두 보고서 바이트를 저장했다. 두 닫힌 SQLite 파일 전체가 같았으며 SHA-256은 `deeb6d69bbcdb3c9326f50afa7efe7b48041bbafafa6dbbf98ebb911d3bfbb11`이었다.

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_public_run_schema.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_traffic.py \
  tests/test_objective_settlement.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/run_db.py src/base_harness/settlement.py tests/test_public_run_schema.py
git diff --check
```

이 검증은 합성 로컬 SQLite에 한정한다. 후속 단위는 비공개 초기화 사건과 파일 소유 기록, 일반 쓰기 차단, 실제 승인 생성·재개를 구현하고 검증해야 한다. 전체 스위트와 독립 구현 검토는 이번 기록에 포함되지 않는다.

Claude 구현 검토(task_fddf3a8f90a3)는 ed1b3b4의 DDL 준비에 차단 사항이 없다고 판정하고 172건 통과를 재현했다. 빈 DB에서 사용자 정의 row_factory가 버전 조회 결과의 형식을 바꾸면 거부되는 사례를 발견했다. sqlite3.Row와 사전 반환 팩토리로 수정 전 실패 2건을 재현했다. 내부 검사 커서에만 기본 튜플 형식을 적용한 뒤 연결 설정 및 트랜잭션 보존을 확인했고, 같은 관련 시험 174건과 변경 Python 파일의 Ruff 검사가 통과했다.

Claude 최종 검토(task_6141cdd590df)는 d5e1903의 DDL 준비 단위를 승인했다. 관련 시험 174건과 수정 전 실패 2건을 재현했고, 별도 연결에서 미커밋 DDL이 보이지 않고 사용자 정의 행·텍스트 팩토리와 트랜잭션이 유지되는 것을 확인했다. 새 연결의 소유와 WAL·BEGIN IMMEDIATE 보장은 생성 호출자의 후속 계약이다.

### 11월 27일 — 승인 공개 SQLite의 일반 거래 쓰기 차단

인수 기준은 `3d81594`와 `6ae6359`의 승인 공개 거래 쓰기 계약이다. 거래 저장 계층은 공개 아카이브의 실행 ID와 연결된 규칙셋을 확인한다. 승인 아카이브에서 일반 쓰기 열기와 지연 추가는 `TrafficSchemaError("revision_schema_unsupported")`를 반환하고 원본 파일 바이트, 디렉터리 항목, 스키마, 거래·부수 행, 헤드와 공개 감사 행을 보존한다. 이미 열린 연결은 추가 트랜잭션의 쓰기 잠금에서 규칙셋을 다시 읽는다. 명시 v2와 버전 없는 기존 저장소에서는 같은 고정 거래가 저장되고, 읽기 전용 거래 조회는 계속 동작한다. [승인 공개 거래 쓰기 소유권](../engineering/settlement-publication-design.md#승인-공개-거래의-쓰기-소유권)

구현 기준은 `871effe`다. `TrafficStore`는 쓰기 연결을 열기 전에 기존 읽기 경로로 규칙셋을 확인한다. 닫힌 DB는 원본을 읽고 활성 WAL은 비공개 사본에서 읽는다. 롤백 저널 DB의 WAL 전환에는 SQLite 배타 잠금을 사용한다. 스키마 준비와 거래 추가는 각각의 쓰기 트랜잭션에서 규칙셋을 다시 검사한다. 지연 쓰기가 거부되면 지연 실행 전의 읽기 뷰를 보존한다. [거래 저장소](../../src/base_harness/traffic/store.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 실제 SQLite를 고정 입력으로 검사했다. 기준 소스와 프롬프트에 신규 회귀만 실행했을 때 거부와 잠금 시험 8건이 실패했고 기존 쓰기 대조 2건은 통과했다. 수정 후 아래 시험 184건이 통과했다. 초기화 직후와 게시 이후의 닫힌 DB는 거부 전후 스키마·행·원본 파일이 같았고, 활성 WAL에만 승인 전환이 커밋된 DB는 사이드카까지 바이트가 같았다. 별도 연결이 쓰기 잠금 직전 승인 전환을 커밋하면 일반 쓰기가 거부됐다. WAL 전환 중 별도 연결의 쓰기 시도는 `SQLITE_BUSY`였고 명시 v2 및 버전 없는 DB에서는 고정 거래와 부수 행이 저장됐다. 승인 규칙셋에서 v2로 돌아온 합성 입력은 지연 연결과 기존 연결에서 재시도가 성공했다. [회귀 코드](../../tests/test_approval_traffic_read.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_public_run_schema.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_traffic.py \
  tests/test_objective_settlement.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/traffic/store.py tests/test_approval_traffic_read.py
git diff --check
```

파일 소유 기록과 새 승인 파일 초기화, 실제 승인 게시·재개·마감 연동, 네트워크 캡처, 플래너·권한 실행, 전체 테스트 스위트와 다른 플랫폼의 SQLite 잠금은 이번 검증 범위 밖이다. 고정 커밋의 Claude 독립 구현 검토는 코디네이터가 진행한다.

Claude 독립 구현 검토(task_b33e300c3258)는 5fe59e9를 승인했다. 184건 통과, 기준에서 거부·잠금 8건 실패 및 v2 대조 2건 통과를 재현했다. 승인 전환 경합의 거부, 배타 잠금 해제와 재시도, 닫힌 승인 WAL의 바이트 보존을 합성 DB에서 확인했다. 비차단 관찰로 간격 없는 v2 WAL 연속 쓰기 중 직접 쓰기 열기는 60회 중 0회 성공(기준 60회 성공), 5 ms 간격에서는 60회 성공했다. 롤백 저널 경합에서는 대기 중 다른 작성자의 커밋이 지연됐다. BUSY 분류와 전체 WAL 복사 비용, 다중 프로세스·다른 파일시스템 검증은 남는다.

### 11월 27일 — 승인 공개 DB의 비공개 초기화 사건과 파일 소유 기록

구현 기준은 `e390a84`, 설계 기준은 `3d81594`와 `6ae6359`다. 초기화 생성기는 공개 경로를 보기 전에 비공개 DB에 고정 입력과 작업 키·세대·사건 ID를 커밋한다. 한 공개 경로의 배타 생성은 비공개 쓰기 경계에서 이루어지고, 배타적으로 만든 파일의 장치·inode를 원 생성 사건에 귀속한다. 동일 입력과 작업 키는 저장된 사건을 이어 쓴다. 상이한 입력은 기존 귀속을 유지하며, 확정 거부의 재전송은 공개 파일을 다시 검사하지 않는다. 출처 불명 파일과 안전하지 않은 경로·사이드카는 기존 바이트와 디렉터리 항목을 보존하고 같은 사건에 거부 감사 한 건만 남긴다. 일시 저장 오류는 미결 사건을 보존하고 파일 소유 커밋 전 중단은 남은 파일을 재사용하지 않는다. [공개 파일 생성과 WAL](../engineering/settlement-publication-design.md#승인-공개-db-생성과-wal) · [초기화 사건](../engineering/settlement-approval-design.md#초기화재개-감사-사건)

운영 경계가 발급한 작업 키와 실행 입력을 `ApprovalInitializationStore`가 접근 제한 디렉터리의 `approval-workflow.sqlite3`에 고정한다. 같은 실행의 초기화 작업은 `approval_runs`의 입력을 공유하고, `approval_db_operations`는 세대·사건 ID와 원 소유 사건을 연결한다. 재시도는 장치·inode와 배타 생성 시 파일에 붙인 임의 확장 속성 토큰을 비공개 기록에 대조한다. 토큰은 파일 삭제 뒤 같은 inode를 재할당받은 파일의 소유권 오인을 막는다. 바이트가 있는 소유 파일은 기존 WAL 사본과 `RunDB.identity()` 경로를 사용해 빈 SQLite인지 초기화 행 검증으로 넘길 파일인지 읽는다. 확정 거부 결과와 `approval_audit`는 같은 비공개 트랜잭션에서 커밋한다. [저장 계층](../../src/base_harness/approval_initialization.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 신규 32건을 포함한 관련 216건이 통과했다. 닫힌 비공개 DB를 원래 경로에서 옮겨 고정 입력과 파일 식별값을 대조했다. 합성 공개 SQLite의 바이트와 디렉터리 목록을 보존하며 활성 WAL의 초기화 행을 검사했다. 두 프로세스가 같은 경로의 배타 생성에 동시에 진입했을 때 소유 기록 한 건과 거부 감사 한 건이 남았다. 파일 생성과 비공개 소유 행 쓰기 직후 프로세스를 종료했을 때 미커밋 소유 기록이 사라졌고, 재시도는 최초 사건을 사용해 남은 파일을 거부했다. 결과 갱신 실패는 감사 삽입도 롤백했으며 같은 사건의 재시도로 거부 결과와 감사 한 건을 함께 확정했다. [합성 저장 시험](../../tests/test_approval_initialization.py) · [테스트 전략](../engineering/test-strategy.md)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_traffic.py tests/test_objective_settlement.py \
  tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

이 단위는 운영자 관리 로컬 디렉터리와 사용자 확장 속성을 지원하는 Linux 파일시스템에서 시험했다. 다른 플랫폼·파일시스템, 전원 손실과 배포 디렉터리 트리의 동시 이동은 미검증이다. 후속 공개 초기화는 비공개 쓰기 경계 안에서 소유권을 다시 대조하고 WAL 설정·공개 DDL·기준 행 커밋 및 등록 완료를 맡는다. 전체 공개 거래 스키마 검증과 재개, 실제 승인·접수·게시 연동, 권한 및 플래너 실행, 네트워크·캡처, 전체 테스트 스위트, Claude 구현 검토는 별도 단계다.

Claude 독립 검토(task_51c358bb8bdb)는 ffb0f72를 승인했다. 관련 216건과 다중 프로세스 경합, 강제 종료, 토큰 교체·제거, 심링크, 동시 재시도의 거부 감사 한 건을 확인했다. 현 구현의 소유 토큰 경로는 사용자 확장 속성을 지원하는 Linux 전용이다. 디렉터리 부재가 영구 거부로 확정되는 문제와 xattr 미지원 시 생성 파일이 남는 문제는 후속 보완 대상으로 기록한다. 미결 성공 사건의 등록 완료 전이, 소유 파일 삭제 정책 및 비공개 DB 하드 링크 검사도 별도 확인이 필요하다.

### 11월 27일 — 초기화 저장소 전제 실패와 같은 키 복구

구현 기준은 `9f6c7e7`이며, `ffb0f72` 독립 검토의 재시도 지적을 다룬다. 초기화 저장소는 경로 구성요소의 부재·디렉터리 미준비, 소유 확장 속성의 읽기·쓰기 실패를 저장 오류로 호출자에게 전달한다. 공개 이름에 새 파일을 연결하기 전 오류는 기존 공개 파일과 사이드카를 보존하고 비공개 사건을 미결로 유지한다. 운영자가 저장소 전제를 복구하면 같은 작업 키·세대·사건 ID로 이어갈 수 있어야 한다. 심링크, 출처 미확인 파일과 사이드카, 커밋된 소유 토큰의 누락·불일치는 확정 거부이며, 원본을 보존하고 사건당 감사 한 건을 기록한다. 생성 경합의 승자는 한 명이어야 하며 공개 이름 연결 뒤 소유 기록을 커밋하기 전에 중단되면 미확인 파일을 보존하고 거부한다. [초기화 사건](../engineering/settlement-approval-design.md#초기화재개-감사-사건) · [공개 파일 생성과 WAL](../engineering/settlement-publication-design.md#승인-공개-db-생성과-wal)

`ApprovalInitializationStore`는 공개 경로를 구성요소별로 열고, `ENOTDIR` 또는 `ELOOP`에서 심링크를 확인할 때만 경로 거부를 확정한다. `ENOENT`와 심링크가 확인되지 않은 `ENOTDIR`는 원래 저장 오류로 전달한다. 새 파일 예약은 사용자 확장 속성 및 `O_TMPFILE`을 지원하는 Linux 파일시스템과 `/proc/self/fd`가 필요하다. 저장소는 공개 디렉터리의 이름 없는 inode에 소유 토큰을 쓰고 동기화한 뒤 기존 대상을 덮어쓸 수 없는 링크를 만든다. 링크 전 실패는 파일 디스크립터를 닫으면 정리된다. 링크 뒤 디렉터리 동기화 또는 비공개 커밋에 실패해 파일이 남으면 후속 조회에서 커밋된 소유권을 증명할 수 없어 원본을 보존하고 거부한다. 기존 소유 파일에서 `ENODATA`는 토큰 누락으로 거부하고, `EOPNOTSUPP`나 `EIO`는 감사와 결과를 확정하지 않은 채 전달한다. 운영자는 비공개 DB의 미결 작업을 원래 키로 재시도한다. [저장 계층](../../src/base_harness/approval_initialization.py)

Linux 7.3.6 x86_64의 `/tmp` tmpfs, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 검증했다. 변경된 테스트를 `9f6c7e7`의 모듈에 적용했을 때 디렉터리 부재·일반 파일 가로막힘 4건은 확정 거부로, 속성 쓰기 오류 2건은 빈 공개 파일을 남겨 실패했다. 속성 읽기 오류 2건과 디렉터리 심링크 거부 대조군은 기준에서도 통과했다. 수정 후 관련 226건이 통과했다. 실제 임시 경로와 합성 SQLite로 원본 inode·바이트, 속성 값, 비공개 사건과 감사 행을 대조했다. 링크 직전 강제 종료 뒤 같은 사건으로 예약했고, 소유 커밋 직전 강제 종료 뒤에는 남은 파일을 보존하며 거부했다. 프로세스 두 개가 같은 공개 이름을 연결하는 경합에서는 한 건만 소유를 커밋했다. 링크 시점에 외부 심링크가 생긴 시험에서는 링크와 대상 바이트가 보존되고 거부 감사가 한 건이었다. [합성 저장 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -c 'import subprocess,pytest; import base_harness.approval_initialization as m; source=subprocess.check_output(["git","show","9f6c7e7:src/base_harness/approval_initialization.py"]); exec(compile(source,"9f6c7e7:approval_initialization.py","exec"),m.__dict__); raise SystemExit(pytest.main(["-o","addopts=","-q","-p","no:cacheprovider","tests/test_approval_initialization.py","-k","unavailable_public_directory or failed_owner_attribute or symlink_in_directory_chain"]))'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_traffic.py tests/test_objective_settlement.py \
  tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

확장 속성 미지원과 I/O 오류는 주입으로 검증했다. 다른 파일시스템, 전원 손실 및 배포 디렉터리 트리의 동시 이동은 미검증이다. 공개 DB 등록 완료와 WAL 연동은 후속 단위다. 독립 설계·구현 검토는 코디네이터가 배정한다.

Claude 독립 검토(task_e86c2791787f)는 d6755e3의 설계와 구현을 각각 승인했다. 기준 6건 실패·3건 통과와 수정 후 226건 통과를 재현했다. tmpfs·btrfs의 합성 시험에서 공개 이름 연결 전 실패는 같은 키로 복구했고, 연결 후 동기화 실패·소유 커밋 전 강제 종료는 잔여 파일 보존과 거부로 끝났다. procfs 부재는 링크 오류 주입으로만 시험했다. 실제 미지원 파일시스템, 원격 파일시스템과 전원 손실은 미검증이다.

### 11월 27일 — 소유 파일의 공개 초기화 저장 연산

구현 기준은 `2722a6d`이고 선행 소유 예약의 승인 기준은 `d6755e3`이다. 인수 기준은 비공개 저장소가 같은 작업 키와 고정 입력, 사건, 경로, 열린 파일과 경로의 장치·inode, 토큰 및 사이드카를 다시 확인한 경우에만 공개 쓰기를 시작하는 것이다. WAL 확인 뒤 하나의 `BEGIN IMMEDIATE`에서 공개 아카이브·정산·거래 스키마와 기준 행을 커밋한다. 독자는 다른 연결에서 커밋 전에는 초기화 행을 볼 수 없고, 커밋 뒤 닫힌 공개 DB를 원래 폴더와 분리해 실행·규칙셋·공개 기준 바이트 및 해시, 비어 있는 헤드·현재 결정·마감과 거래 표를 확인할 수 있어야 한다. 경로와 소유 거부는 공개 파일·사이드카를 보존하며 비공개 감사 한 건을 남긴다. 저장 장애 뒤에는 같은 사건을 재시도할 수 있고, 이미 커밋된 공개 DB는 DDL을 다시 실행하지 않은 채 재개 검증으로 넘긴다. [공개 파일 생성과 WAL](../engineering/settlement-publication-design.md#승인-공개-db-생성과-wal) · [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md)

저장소 전용 `ApprovalInitializationStore._initialize_public()`은 `acquire()`가 커밋한 소유 예약을 사용한다. 비공개 쓰기 경계 안에서 소유와 고정 입력을 검증하고, 빈 공개 파일의 WAL을 확인한 뒤 기존 `RunDB.prepare_public_schema()`와 `prepare_traffic_schema()`에 같은 쓰기 연결을 넘긴다. 공개 기준 행은 비공개에 고정한 공개 UTF-8 바이트와 해시에서 생성한다. 초기화 커밋 직후와 재전송 모두 `resume_validation_required`를 반환하고 비공개 상태는 `pre_registration`이다. 재전송은 기존 읽기 전용 스냅샷과 원본 파일 헤더로 공개 기준 및 WAL을 확인한다. 확정 거부와 감사는 같은 비공개 트랜잭션에 기록한다. 예약 누락이나 상이한 호출 입력은 공개 파일 접근 전에 저장소 호출 오류로 반환한다. [저장 코드](../../src/base_harness/approval_initialization.py) · [합성 저장 시험](../../tests/test_approval_initialization.py)

Linux 7.3.6 x86_64의 `/tmp` tmpfs, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 아래 시험 245건이 통과했다. 기준 소스를 테스트 프로세스에 로드하면 새 사례 19건은 저장 연산 부재로 실패한다. 수정 후 별도 연결에서 커밋 전 사용자 카탈로그와 SQLite 버전이 비어 있었고, 닫힌 공개 파일을 원래 디렉터리 및 비공개 자료와 분리해 고정 기준 바이트·해시와 빈 포인터·거래를 대조했다. 초기화에는 보고 리비전이 없어 분리 조회에서 미게시를 확인했다. 교체된 inode·토큰·사이드카·스키마 및 커밋된 비WAL DB 거부에서는 보호 파일과 감사 행을 대조했다. 교체가 SQLite 연결 직전에 일어난 경우 두 파일 바이트가 같았다. WAL 확인 거부, SQLite DDL·COMMIT 거부, 다른 프로세스의 쓰기 잠금, WAL 확인 직후와 공개 커밋 전후의 강제 종료를 주입했다. 미커밋 상태의 동일 사건 재시도는 초기화를 커밋했고, 커밋된 WAL의 재전송은 공개 쓰기 연결 없이 DB와 사이드카 바이트를 보존했다.

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_traffic.py tests/test_objective_settlement.py \
  tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

별도 Python 프로세스에서 `git archive 2722a6d src`와 변경 `src`를 각각 `PYTHONPATH`에 지정해 같은 `fixed-v2-run`, 빈 규칙, 고정 리비전 0 메타데이터와 두 보고서 바이트를 저장했다. 두 닫힌 v2 SQLite 파일과 보고서 바이트가 같았고 파일 SHA-256은 `e9b2d64dde0e11f415923c365d773e1ed4e93578da78460a58e7377052da1ad1`이었다.

운영 전제는 저장소에서 관리하는 로컬 경로와 생성 중 외부 노출을 막는 호출자다. Python SQLite 연결은 파일 이름을 사용하므로 경로·fd·토큰 재검사는 동시 경로 이동이나 저장소 경계 밖 작성자에 대한 배타적 보호를 보장하지 않는다. 전체 재개 검증과 일반 정산·게시 쓰기 가드가 남아 외부 런타임 연결 및 등록 완료 전이는 보류했다. 전원 손실과 다른 파일시스템, 전체 스위트, 실제 승인 실행·접수·게시 및 독립 Claude 검토는 미검증이다.

### 11월 27일 — WAL 전환 도중 중단된 공개 초기화의 재시도

Claude는 `ef44103`에서 SQLite 진행 콜백이 `PRAGMA journal_mode=WAL` 도중 프로세스를 종료하면 0바이트 본체와 512바이트 롤백 저널이 남고, 동일 키가 `publication_projection_mismatch`로 확정되는 것을 확인했다. 인수 기준은 전환 중단 뒤 같은 사건으로 초기화를 재시도하고 이전 사건이 확정 거부된 실행의 다음 세대에서도 복구하는 것이다. 소유 본체에 남은 일반 비어 있지 않은 저널은 0바이트·4096바이트 본체 모두 대기로 분류하고, 교체되거나 연결된 사이드카는 원본을 보존한다. 확정 거부와 대기 뒤 비공개 감사·사건 상태를 각각 대조한다. [공개 파일 생성과 WAL](../engineering/settlement-publication-design.md#승인-공개-db-생성과-wal) · [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md)

초기화 저장소는 소유·경로·장치·inode·토큰·사이드카를 대조한 0바이트 파일의 WAL 전환에 연결 로컬 `journal_mode=MEMORY`를 사용한다. 메모리 모드 반환 뒤 소유와 경로가 그대로인지 다시 확인하고 WAL 모드가 확인된 뒤에만 기존 `BEGIN IMMEDIATE`와 스키마·공개 기준 트랜잭션을 실행한다. 이미 페이지가 있는 파일의 WAL 전환은 기존 모드를 사용한다. 소유가 확인된 본체에 일반 비어 있지 않은 롤백 저널이 있으면 초기화·예약 조회 모두 기존 `rollback_journal_present` 대기를 반환하며, 감사와 사건을 미결로 유지한다. 소유 증명이 없는 저널의 처리는 저장소 소유자가 맡는다. 파일·사이드카가 사전에 검증한 상태와 달라지면 공개 쓰기 전에 중단한다. 심링크·하드 링크와 확인된 손상은 기존 거부를 따르고, 기존 확정 거부의 재전송에는 같은 사건을 반환한다. 공개 초기화가 이미 커밋된 WAL은 기존 읽기 전용 사본으로 재생한다. [저장 코드](../../src/base_harness/approval_initialization.py) · [합성 저장 시험](../../tests/test_approval_initialization.py)

Linux 7.3.6 x86_64의 `/tmp` tmpfs, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 검증했다. `ef44103` 모듈로 새 사례를 실행해 5건 실패·5건 통과를 확인했다. 진행 콜백의 세 번째 호출에서 종료한 두 세대 모두 0바이트 본체와 512바이트 저널을 남기고 확정 거부됐다. 수정 후 같은 콜백에서 두 세대 모두 0바이트 본체만 남겼으며, 여섯 번째 콜백에서는 4096바이트 WAL 본체가 남았다. 각 재시도는 동일 키·사건·본체 inode·토큰으로 기준 바이트와 해시를 커밋했다. 기존 모드에서 남긴 0바이트 본체와 512바이트 저널, 4096바이트 본체와 4616바이트 저널은 원본 보존, 대기, 감사 추가 0건을 확인했다. 시험이 생성한 저널을 소유자 역할로 별도 경로에 보존한 뒤 같은 키로 진행했다. 교체품·심링크·하드 링크와 메모리 모드 직후 도착한 저널도 바이트를 보존했다. 관련 255건, Ruff와 `git diff --check`가 통과했다.

```sh
.venv/bin/python -c 'import subprocess, pytest; import base_harness.approval_initialization as m; source = subprocess.check_output(["git", "show", "ef44103:src/base_harness/approval_initialization.py"]); exec(compile(source, "ef44103:approval_initialization.py", "exec"), m.__dict__); raise SystemExit(pytest.main(["-o", "addopts=", "-q", "-p", "no:cacheprovider", "--tb=short", "tests/test_approval_initialization.py", "-k", "wal_pragma_process_exit or owned_rollback_residue or replaced_or_linked_journal or rechecks_sidecars_after_memory_mode"]))'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_traffic.py tests/test_objective_settlement.py \
  tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

전원 손실, 다른 SQLite 빌드와 파일시스템, 경로 교체가 모든 재검사 사이에서 동시에 일어나는 경우, 전체 스위트와 수정본의 독립 Claude 검토는 미검증이다. 기존 운영 저널의 출처 판정과 제거는 저장소 소유자의 영역이다. 전체 재개 검증과 등록 완료 및 외부 런타임 연동은 후속 단위다.

Claude의 9번째 독립 검토는 `60fb226`을 비차단 승인했다. 진행 콜백 1902개 중단점에서 재시도를 확인하고 관련 255건 통과를 재현했다. 0바이트 본체 옆의 빈 `-journal`은 기존대로 확정 거부되며 비차단 관찰 사항이다.

### 11월 27일 — 승인·평가 공개 SQLite의 일반 v2 쓰기 제한

아카이브·정산 저장 계층은 SQLite의 쓰기 잠금에서 저장한 실행과 규칙셋을 대조한다. 인수 기준은 초기화만 된 파일과 게시된 두 새 모드 파일에서 v2 초기화·수신·정산·정정·일반/요약/후속 보고 및 터미널 게시 묶음을 `revision_schema_unsupported`로 거부하는 것이다. 보호 대상은 기존 경로와 사이드카 바이트, SQLite 카탈로그, 기준·감사·수신증·결정·종료 이벤트, 헤드와 두 보고서 BLOB이다. 허용 대조군은 무정산 첫 보고서, 명시 v2의 정산·정정과 분리한 과거 DB의 조회다. 기존 정산 시험은 정정의 원본 보존과 독립 복원을 다루며, 기존 승인 거래 시험의 모드 판별·쓰기 잠금 대조를 재사용한다. [공개 게시 설계의 v2 쓰기 제한](../engineering/settlement-publication-design.md#초기화와-규칙셋별-쓰기-제한) · [기존 계약 조사](../engineering/test-contract-audit.md) · [테스트 전략](../engineering/test-strategy.md)

구현 기준은 `60fb226`이며 독립 승인 문서 커밋은 `3133791`이다. 승인 거래 가드의 `main.archive`와 `main.runs` 판별을 재사용한다. `SettlementStore`는 시작·수신·정산·정정의 같은 쓰기 잠금에서 판별하고 시작 DDL도 그 트랜잭션에서 실행한다. `_write_engine_reports()`와 `TrafficReporter` 후속 보고는 `RunDB.initialize()`를 통해 모드 전환·DDL 전에 차단된다. `RunDB.publish()`·`publish_summary()`·직접 `publish_correction()`은 헤드·요약 이력·정정 부모의 조기 반환보다 먼저 판별한다. 매니저의 큐 취소·완료·실패 폴백이 사용하는 `publication()`은 쓰기 묶음에 들어가기 전에 거부를 전달한다. 쓰기 연결 전에 기존 읽기 전용 아카이브 경로로 미체크포인트 WAL을 검사하며 실제 쓰기 잠금 안에서 다시 확인한다. v2의 DELETE→WAL 전환은 잠금을 유지하면서 진행한다. 저장된 새 규칙셋을 식별하는 범위의 계약이며, 알려진 규칙셋이 손실된 새 모드의 재개 검증과 정식 새 모드 게시기는 별도 단위다. [아카이브](../../src/base_harness/run_db.py) · [정산](../../src/base_harness/settlement.py) · [공유 판별](../../src/base_harness/traffic/store.py) · [오프라인 저장 시험](../../tests/test_v2_write_guard.py)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 실행했다. `git archive 60fb226 src prompts`를 임시 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 첫 명령의 `tests/test_v2_write_guard.py`만 실행하면 50건 실패·3건 통과다. 수정 후 관련 333건 및 Ruff와 `git diff --check`가 통과했다. 두 새 모드와 두 게시 상태에서 보호 파일 전체를 대조하고, 감사·종료 이벤트 증가 0과 기존 보고서 원문을 확인했다. 별도 연결이 쓰기 잠금 직전에 새 규칙셋을 커밋하면 거부됐고 잠금 뒤 WAL 전환 순간의 경쟁 쓰기는 `SQLITE_BUSY`였다. 이미 종료된 작성자의 미체크포인트 WAL에만 저장된 새 규칙셋은 원본 DB·WAL·SHM의 변경 없이 차단됐다. 허용 대조군은 정상 v2 무정산·요약·후속 보고와 명시 v2 정산·정정 및 닫힌 분리 파일의 조회를 검증했다. 기존 승인 거래 조회 픽스처는 승인 게시가 완료된 합성 행을 SQL로 준비한다. [거부와 허용 대조](../../tests/test_v2_write_guard.py) · [기존 승인 조회 픽스처](../../tests/test_approval_traffic_read.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_v2_write_guard.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_traffic.py \
  tests/test_objective_settlement.py tests/test_retrospective_accounting.py \
  tests/test_portable_run.py tests/test_planner_round_diagnostics.py
.venv/bin/ruff check src/base_harness/run_db.py src/base_harness/settlement.py \
  src/base_harness/traffic/store.py tests/test_v2_write_guard.py tests/test_approval_traffic_read.py
git diff --check
```

별도 Python 프로세스의 `PYTHONPATH`에 기준과 수정 소스를 각각 지정해 같은 `fixed-v2-run`, CSV, 고정 시계, 최초 보고서와 정정을 저장했다. 조회한 리비전 0·1의 메타데이터·JSON·Markdown 및 결정 행을 바이트 단위로 대조했고 두 결과의 직렬화 SHA-256이 `9ec8762e7200e1876b95afd2de3954b815e71c585c002d6acfca416cf2880c07`로 같았다. 두 프로세스에서 새로 쓴 SQLite 컨테이너의 전체 해시는 달랐다. 저장 경계가 기존 아카이브의 미해결 롤백 저널을 만나면 기존 읽기 경계의 대기를 반환한다. 이 단위의 합성 시험은 로컬 SQLite와 기존 스크립트 대조에 한정했다. 실제 대상·제공자, 다른 파일시스템, 전체 스위트, 수정본의 독립 Claude 검토는 미검증이다.

Claude는 `2ef5007`을 비차단 승인했다. 직접 `RunDB.append_events()`와 `append_revalidation()`이 `approval-workflow-v1`·`reviewed-evidence-v1`의 원본을 변경하는 사례를 재현했고 아래 단위에서 다룬다.

### 11월 27일 — 공개 이벤트와 재검증의 v2 직접 쓰기 제한

인수 기준은 두 새 모드의 초기화·게시 상태에서 직접 및 `publication()` 묶음 호출이 저장된 실행·규칙셋으로 판별돼 `revision_schema_unsupported`를 반환하는 것이다. SQLite 쓰기 잠금보다 앞서 별도 연결이 새 규칙셋을 커밋한 경우도 거부한다. 보호 대상은 DB·사이드카 바이트와 `public_events`, `archive.ended_at`, `public_revalidation`이다. v2의 직접 호출과 게시 묶음은 입력 이벤트·재검증 기록을 저장하고, 종료 묶음이 실패하면 같은 트랜잭션의 행과 종료 시각을 함께 롤백한다. 허용 사례의 닫힌 파일은 원래 디렉터리와 분리한 뒤 미리 정한 종료 이벤트·시각·재검증 바이트와 대조한다. [규칙셋별 쓰기 제한](../engineering/settlement-publication-design.md#초기화와-규칙셋별-쓰기-제한) · [기존 계약 조사](../engineering/test-contract-audit.md) · [테스트 전략](../engineering/test-strategy.md)

구현 기준은 `2ef5007`이다. 앱 이벤트 콜백과 `RunManager.record_events()`는 `append_events()`에 공개 이벤트를 전달한다. 정상 종료·취소·실패 경로는 `publication()`의 연결을 빌려 종료 이벤트와 결정·보고서를 함께 저장한다. 기존 재검증기의 `_record_entry()`는 DB 초기화 후 `append_revalidation()`으로 기록하고 저장이 성공하면 메모리 이력에 추가한다. 두 메서드는 기존 `_v2_write()`에서 저장된 규칙셋을 확인한 뒤 같은 SQL로 기록한다. v2의 독립 호출은 자체 트랜잭션을 사용하고, 묶음 호출은 바깥 트랜잭션에서 끝난다. 설계상 두 새 모드의 전용 쓰기는 각 게시 경계가 소유한다. [앱 이벤트 경로](../../src/base_harness/app.py#L1071) · [매니저](../../src/base_harness/engine/manager.py#L183) · [재검증 기록](../../src/base_harness/report/revalidation.py#L1317) · [저장 코드](../../src/base_harness/run_db.py)

호출자가 `live=True`를 사용해도 쓰기 사전 판별은 기존 비공개 읽기 경로를 사용한다. 쓰기 사전 조회 뒤 경쟁자가 WAL에 새 규칙셋을 커밋하면 쓰기 잠금에서 다시 판별한다. 이때 새 쓰기 연결을 닫으면서 경쟁자의 커밋을 체크포인트하지 않도록 잠금 획득과 판별 동안 종료 체크포인트를 끄고, 허용된 쓰기에서는 원래 동작으로 복귀한다. 사전 조회로 거부한 WAL 파일과 실제 v2 잠금 경합에서 본체·WAL·SHM 바이트를 보존했다. 사전 조회 뒤 새 규칙셋이 WAL에 커밋된 경합에서는 본체와 WAL 바이트 및 보호 행을 보존했다. 이 경합에서 SQLite는 WAL 잠금 획득 중 SHM 읽기 표시를 바꿀 수 있다.

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 비교했다. `git archive 2ef5007 src prompts`를 임시 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 아래 첫 명령을 실행하면 20건 실패·14건 통과였다. 메서드만 가드에 연결했을 때는 사전 조회의 SHM 변경 4건과 경쟁 WAL의 종료 체크포인트 2건이 남았다. 수정 후 회귀 34건을 포함해 관련 234건과 Ruff, `git diff --check`가 통과했다. 초기화·게시 상태의 두 새 모드에서 직접·묶음 쓰기를 거부한 뒤 보호 파일과 원본 행을 대조했다. 이미 빌린 연결 안에서도 모드를 다시 검사하고 바깥 쓰기를 함께 롤백했다. 명시적 v2 및 무정산 v2에서 직접·묶음 쓰기가 성공했으며 원래 디렉터리에서 분리한 닫힌 DB에서 고정 종료 이벤트·시각과 재검증 바이트를 읽었다. 게시 묶음에서 오류를 주입하면 이벤트·시각·재검증·보고서가 함께 롤백됐다. [합성 회귀 시험](../../tests/test_v2_write_guard.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_v2_write_guard.py -k public_entry
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_v2_write_guard.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_run_db_cli.py tests/test_run_db_snapshot.py \
  tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/run_db.py tests/test_v2_write_guard.py
git diff --check
```

다른 SQLite 빌드·파일시스템, 지속적으로 갱신되는 대형 WAL에서 이벤트마다 사전 조회하는 비용, 전체 스위트, 실제 실행기·대상·제공자 연동, 수정본의 독립 Claude 검토는 미검증이다.

Claude는 `272880f`를 비차단 승인했다. 쓰기 사전 조회를 통과한 뒤 경쟁자가 새 모드를 커밋하면 실제 WAL 쓰기 잠금 검사 중 SQLite가 기존 SHM의 읽기 표시를 갱신할 수 있다. 경쟁자가 새 모드 커밋을 체크포인트하고 연결을 닫아 사이드카가 사라진 경우, 뒤이어 열린 거부 쓰기 연결이 빈 WAL과 새 SHM을 만들어 남길 수 있다. 이 경합에서 종료 체크포인트 억제는 경쟁자의 커밋을 보존한다. 공개 초기화 재개에는 원본에서 쓰기 연결을 열지 않는 별도 보존 계약이 적용된다.

### 11월 27일 — 등록 전 공개 초기화 커밋의 읽기 전용 재개 검증

인수 기준은 같은 초기화 사건에 귀속된 공개 파일을 재개할 때 비공개 고정 입력, 경로·장치·inode·토큰, 원본 헤더의 WAL 값과 공개 초기화 행·스키마를 단일 안정 공개 스냅샷으로 대조하는 것이다. 등록 전에는 헤드·현재 결정·마감이 SQL `NULL`이며 공개 거래 두 표, 결정·리비전 및 기존 일반 기록은 비어 있어야 한다. 결손·불일치는 `publication_projection_mismatch`, 헤드 없는 미연결 리비전은 `publication_metadata_invalid`이고 같은 초기화 사건에 감사 한 건이 남는다. 일시 경합은 저장 오류로 반환해 같은 사건을 미결로 보존한다. 재전송과 안정된 거부·대기는 원본 DB와 기존 사이드카 바이트를 보존한다. 성공 뒤 등록 전 상태와 실행 비노출을 유지한다. 선행 합성 시험의 커밋 전후 중단과 분리 사본 확인, 승인 거래 스키마의 읽기 검증기를 대조했다. [승인 재개와 감사](../engineering/settlement-approval-design.md#재개와-서로-다른-백업-시점) · [공통 게시 인수 설계](../engineering/settlement-publication-design.md#실제-sqlite-시험-설계) · [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md)

구현 기준은 `272880f`다. `ApprovalInitializationStore.acquire()`와 `_initialize_public()`의 재전송은 같은 검사 경로를 사용한다. 저장소는 비공개 초기화 입력·소유 레코드와 연결한 원본 fd에서 헤더를 읽고, 기존 불변 읽기 또는 비공개 WAL 사본에서 하나의 SQLite 읽기 트랜잭션을 연다. 아카이브·정산 스키마의 기대 정의는 기존 DDL 준비에서 가져오며 거래 스키마는 공통 승인 거래 검증기를 호출한다. 스냅샷 검증 직후 경로·토큰·본체·WAL 상태를 다시 확인한다. 읽는 중 같은 inode의 WAL 프레임이 달라지면 그 스냅샷의 성공·거부를 확정하지 않는다. 안정된 거부는 공개 읽기 연결을 닫은 뒤 미결 초기화 사건에 한 건의 비공개 감사를 남기고 확정한다. `resume_validation_required` 결과 문자열과 등록 전 상태 및 기존 재생 진입점을 유지한다. [저장소 검증](../../src/base_harness/approval_initialization.py) · [공통 거래 검증기](../../src/base_harness/traffic/store.py)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 검증했다. `git archive 272880f src prompts`를 임시 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 첫 명령을 실행했을 때 39건 실패·15건 통과였다. 수정 후 회귀 54건이 포함된 관련 339건이 통과했다. 닫힌 초기화 커밋과 WAL에만 남은 초기화 커밋의 재전송, WAL에만 커밋된 부수 행 거부, 원본 비WAL 헤더, 스키마·기준 결손, 미연결 결정과 리비전의 오류 우선순위를 확인했다. 사본을 읽기 직전 다른 연결이 같은 WAL inode에 복구 프레임을 커밋하면 검사는 대기를 반환하고 동일 키 재시도는 성공했다. 파일 항목·바이트와 비공개 상태를 대조했다. 성공·대기는 비공개 파일 전체가 같았고 거부는 같은 사건의 결과와 감사 한 건만 남겼다. 별도 합성 SQLite에서 직전 검토의 경합도 재현했다. 경쟁자가 모드 변경을 커밋하고 마지막 연결을 닫은 뒤 거부 쓰기 연결은 빈 WAL과 32768바이트 SHM을 남겼다. [로컬 SQLite 재개 회귀](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k test_resume_
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

등록 완료·경로 공개·이미 게시된 실행의 재개는 후속 단위다. 현재 공개 파일에 초기화 흔적이 전혀 없으면 기존 미완료 생성 경계를 사용한다. 독립 Claude 검토, 전원 손실, 다른 파일시스템·SQLite 빌드, 경로 전체의 동시 교체와 전체 스위트는 미검증이다.

Claude는 `911bb41`을 비차단 승인했다. 호환되는 추가 인덱스는 허용된다. WAL과 아카이브 귀속을 통과한 뒤 미연결 리비전은 기준·결정·거래 검사의 불일치보다 먼저 `publication_metadata_invalid`가 된다. 등록 전 공개 커밋을 관찰했다는 비공개 표식이 없어 초기화 흔적이 전부 소실된 동일 소유 파일은 아직 공개 초기화를 하지 않은 파일과 구분할 수 없다. 세 관찰의 기존 판별 동작을 유지한다.

### 11월 27일 — 공개 초기화 검증 뒤 비공개 등록 완료

인수 기준은 현재 작업 키의 고정 입력과 예약 사건, 소유 경로·장치·inode·토큰 및 공개 초기화 스냅샷을 다시 대조한 뒤에만 비공개 등록 상태와 완료 사건을 같은 커밋에 기록하는 것이다. 공개 커밋이 아직 없으면 미결 상태를 보존한다. 안정된 불일치는 같은 사건에 거부 결과와 감사 한 건을 기록하고 일시 경합은 결과를 확정하지 않는다. 동일 키 재전송은 거부나 등록 완료 결과를 공개에 다시 접근하지 않고 읽으며, 동시 호출이 등록을 중복 커밋하지 않는다. 두 DB의 커밋 전후 중단에서 공개 원본 바이트와 비공개 상태·감사를 대조한다. 등록은 저장소 내부 결과이며 운영 실행과 경로 노출은 별도다. 기존 초기화·재개·감사 중단 시험을 확인했다. [승인 생성 및 감사 계약](../engineering/settlement-approval-design.md#승인-실행-생성과-게시-호출) · [기존 계약 조사](../engineering/test-contract-audit.md) · [테스트 전략](../engineering/test-strategy.md)

구현 기준은 `911bb41`이다. 신규 저장 진입점 `ApprovalInitializationStore.complete_registration()`은 이미 예약한 초기화 작업 키와 그 입력을 받는다. 공개 초기화 커밋이 없으면 `empty`이며, 공개 초기화 호출을 이어갈 수 있다. 커밋이 있으면 기존 읽기 전용 스냅샷을 사용하고 비공개 쓰기 잠금에서 `registered`와 `registration_event_id`를 같은 행에 조건부로 기록한다. 공개 경로·토큰·본체·WAL을 비공개 갱신 직후 다시 대조한다. 마지막 귀속 검사가 실패하면 세이브포인트로 등록 갱신을 되돌린 뒤 원래 사건의 거부와 감사를 커밋한다. 경합이면 비공개 트랜잭션 전체를 롤백한다. 성공 뒤에는 같은 키가 비공개 결과를 읽고 다른 키로 새 초기화를 시작할 수 없다. 원 소유 사건과 최초 사건은 유지된다. 기존 비공개 SQLite v1은 잠금에서 nullable 완료 사건 열을 추가해 v2로 갱신한다. 공개 SQLite 스키마와 바이트는 재등록으로 바뀌지 않는다. [등록 코드](../../src/base_harness/approval_initialization.py) · [승인 등록 설계](../engineering/settlement-approval-design.md#승인-실행-생성과-게시-호출)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 실행했다. `git archive 911bb41 src prompts`를 임시 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 첫 명령을 실행하면 새 진입점 부재로 13건이 실패했다. 수정 후 관련 349건과 Ruff, `git diff --check`가 통과했다. 공개 커밋 전·후와 비공개 커밋 전·후에 자식 프로세스를 종료했고, 올바른 등록 재전송의 공개 파일·WAL·SHM과 감사 부재를 대조했다. 완료 뒤 비공개 파일을 분리하고 원 공개 경로를 옮겨도 같은 키의 확정 결과가 같았다. 동시 호출 두 건은 공개를 한 번 검사하고 같은 사건의 결과를 반환했다. 등록 갱신 직후의 본체 교체는 거부 감사 한 건을 남겼고, 같은 inode의 WAL 변경은 비공개 전체 바이트를 보존하며 미결로 남겨 동일 키로 복구했다. 두 번째 세대가 완료되면 첫 사건의 거부·감사와 원 소유 기록이 함께 보존됐다. [합성 등록 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py \
  -k 'test_registration or test_public_initializer_retries_same_event_after_process_exit'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

등록 저장소의 비공개 잠금은 같은 접근 경계를 이용하는 호출을 직렬화한다. 최종 공개 파일 검사와 비공개 커밋 사이에서 저장소 경계를 우회하는 작성자의 동시 변경까지 두 DB에 걸쳐 원자적으로 막지는 않는다. 다른 파일시스템·SQLite 빌드, 전원 손실, 전체 스위트와 수정본의 독립 Claude 검토는 미검증이다. 실제 실행기·대상·제공자 연결과 경로 노출은 이 단위에서 다루지 않았다.

Claude는 `25904b4`를 비차단 승인했다. 최종 공개 이름 대조를 토큰·WAL·롤백 저널 확인 뒤로 옮기면 이름 교체를 확인하는 구간을 줄일 수 있다는 비차단 의견을 남겼다. 저장소 밖 변경과 비공개 커밋 사이의 두 DB 원자성은 이 순서로 보장할 수 없다.

### 11월 27일 — 등록 뒤 최초 게시 전의 별도 읽기 전용 재개

인수 기준은 초기화 완료의 과거 결과 재전송과 별도로, 현재 등록 사건·세대·고정 입력·파일 소유를 확인한 뒤 새 재개 작업을 비공개에 커밋하는 것이다. 작업별 재개 사건은 `resume` 종류의 세대를 사용한다. 등록 전 비공개 사본이나 등록 이후 더 오래된 공개 사본은 빈 정상 재개로 통과할 수 없다. 현재 파일의 원본 WAL·공개 초기화 값·아카이브와 거래 스키마·미게시 포인터와 행은 한 공개 읽기 스냅샷에서 대조한다. 미연결 리비전과 결정은 기존 오류를 유지한다. 기존 리비전을 가리키는 헤드는 게시 상태의 별도 검증이 필요함을 반환하며 미게시 성공이나 확정 손상 감사로 기록하지 않는다. 일시 경합은 같은 작업을 미결로 유지하고 안정된 거부만 재개 사건에 한 번 감사한다. 원본 DB·사이드카 및 비공개 실행·등록·초기화 이력을 보존한다. 기존 강제 중단·감사·WAL 바이트·분리 복원 시험을 대조했다. [승인 재개 계약](../engineering/settlement-approval-design.md#재개와-서로-다른-백업-시점) · [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md)

구현 기준은 `25904b4`다. `resume_before_publication()`은 현재 등록을 참조하는 별도 작업 키의 `resume` 사건을 먼저 저장한다. 두 번째 비공개 쓰기 경계에서 등록과 예약을 다시 대조하고 기존 공개 읽기 스냅샷을 사용한다. `unpublished_validated`는 미게시 스키마·포인터·행 검증을 마친 경우다. 귀속·기준·WAL을 통과한 헤드가 리비전 행을 가리키면 `published_validation_required`다. 이 결과에는 게시된 결정·후보·보고서에 대한 판정이 포함되지 않는다. 과거 확정 결과는 같은 키로 재전송하고, 현재 검사는 새 키로 시작한다. 비공개 SQLite v3에는 재개 사건이 참조한 등록과 재개 결과를 담는 두 열이 추가되며 v1과 v2를 잠금 안에서 갱신한다. 최종 토큰 검사 도중 파일 이름이 교체되는 시험에서 경로 확인을 마지막에 수행하면 등록을 롤백하는 것을 확인했다. [저장소](../../src/base_harness/approval_initialization.py) · [저장 경계](../engineering/settlement-publication-design.md#승인-공개-db-생성과-wal)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 실행했다. `git archive 25904b4 src prompts`를 임시 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 첫 명령을 실행하면 16건 실패였다. 수정 후 관련 365건과 Ruff·`git diff --check`가 통과했다. 등록 전 비공개 SQLite 백업과 현재 공개 커밋의 조합은 공개 검사 전에 중단됐다. 현재 비공개 등록 옆에 동일 inode로 되돌린 초기화 전 공개 파일은 미게시 성공 대신 재개 사건 한 건으로 거부됐다. 두 번째 초기화 세대를 등록하고 이전 사건이나 다른 고정 입력으로 호출하면 새 재개 사건이 생기지 않았다. WAL 경합 뒤 동일 재개 키가 성공했고, 정상·일시 대기·게시 분기에서 공개 파일과 기존 감사가 보존됐다. 지속적 손상은 재개 사건의 감사 한 건에 귀속됐다. 등록 완료 재전송의 이벤트와 결과는 동일했다. [합성 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py \
  -k 'test_registered_resume or test_registration_rechecks_public_name'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

이미 게시된 결과의 정합성 대조와 예약 복구, 바이트가 같은 백업 사이의 시간순서 추론, 최종 이름 검사 뒤 저장소 밖 변경, 전원 손실 및 다른 SQLite 빌드·파일시스템과 전체 스위트는 미검증이다. 실행기·대상·제공자 연동과 경로 노출은 별개이고, 수정본의 독립 Claude 검토가 남아 있다.

Claude는 `ba331e3`을 비차단 승인했다. 기존 `published_validation_required`는 헤드에 해당하는 행의 존재를 확인한 뒤 반환하므로, 게시 쪽 스키마·거래·현재 결정 연결의 이상까지 걸러내는 결과로 사용할 수 없다는 후속 지적을 남겼다.

### 11월 27일 — 게시된 승인 공개 아카이브의 구조와 참조 검사

인수 기준은 새 재개 사건이 같은 안정 공개 스냅샷에서 허용 테이블과 아카이브·거래 스키마, 뷰·트리거 부재, 현재 헤드의 메타데이터·JSON 결정 ID와 `runs.current`·실행에 귀속된 결정 행을 대조하는 것이다. 공개 거래는 같은 실행의 공급 참조가 가리키는 행 및 정규 해시와 일치하며 부수 스크립트 표는 비어 있어야 한다. 메타데이터와 내장 결정 ID의 불일치는 결정 행 및 거래의 투영 불일치보다 먼저 거부한다. 일시 경합은 같은 사건을 미결로 남기고 확정 거부가 재개 감사에 한 번 기록된다. 정상 게시에서도 `published_validation_required`를 유지한다. 결정 본문·부모 이력, 보고서 전체 해시, 기타 증거 및 비공개 후보·예약 대조는 별도 검증이다. 기존 `RunDB` 스키마·읽기 대조와 분리 사본·재개 시험을 확인했다. [게시 검증 순서](../engineering/settlement-publication-design.md#검증쓰기커밋-확인-순서) · [조회 계약](../engineering/settlement-lookup-design.md) · [테스트 전략](../engineering/test-strategy.md)

구현 기준은 `ba331e3`이다. 게시 헤드의 제한된 메타데이터와 JSON을 기존 구조 조회의 JSON 디코더로 읽고, 실행 ID·리비전 번호·본문 표식과 메타데이터/내장 결정 ID 및 해시 필드의 형식을 대조한다. 이어 기존 `RunDB` 허용 표 및 아카이브·정산과 승인 거래 스키마 검사를 적용하고 트리거·뷰를 거부한다. 헤드의 ID가 가리키는 같은 실행의 결정 행과 `runs.current`, 전체 공개 거래 키와 선택 리비전의 참조·정규 해시, 부수 표의 빈 상태를 확인한다. 이 경계에서 기존 작업의 재전송은 여전히 저장된 결과를 반환하며, 새 키만 현재 파일을 검사한다. 호환되는 추가 인덱스는 허용한다. [저장 검증](../../src/base_harness/approval_initialization.py) · [승인 재개 계약](../engineering/settlement-approval-design.md#재개와-서로-다른-백업-시점)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 검증했다. `git archive ba331e3 src prompts`를 임시 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 첫 명령을 실행하면 22건 실패·3건 통과였다. 기준에서 결손 거래 표·메타, 추가 표·뷰·트리거, 다른 실행 소속 거래·헤드 결정, 스크립트 행과 결손·과거 `runs.current`가 게시 분기에 통과했다. 수정 후 관련 389건과 Ruff·`git diff --check`가 통과했다. 빈 거래와 거래가 있는 최초 게시, 정정 헤드를 허용 대조했고 보고서 원문과 원본 파일을 비교했다. 메타데이터 오류와 투영 오류를 함께 넣으면 메타데이터 코드가 먼저 반환되었다. 원본 DB·사이드카와 비공개 등록을 보존했고, 안정된 거부에는 기존 사건의 감사 한 건을 확인했다. 손상된 WAL 사본을 취한 직후 다른 연결이 결정을 고친 경우 일시 대기가 되었고 같은 사건으로 재시도했다. [합성 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py \
  -k 'existing_publication or invalid_published_structure or published_validation_uses_one_wal_snapshot or published_head_rejects_current'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

두 보고서 전체 바이트 해시, 결정 본문·마감·과거 리비전의 부모 이력, 기타 증거 및 비공개 후보·예약 대조가 남아 있다. 다른 SQLite 빌드·파일시스템, 전체 스위트, 실제 실행기·대상·제공자 연결, 수정본의 독립 Claude 검토는 미검증이다.

Claude는 `d0e5ef8`을 비차단 승인했다. 결정의 실행 귀속 검사 대상은 선택한 헤드 결정 행이었다. 검토에서 확인한 비헤드 타 실행 결정과 `alerts`, `public_events`, `receipts`, `public_revalidation`의 행은 이 게시 분기의 검사 범위 밖이었다. 허용 목록은 그 표의 존재를 허용하며 행의 허용 여부는 승인 쓰기 계약이 정한다.

### 11월 27일 — 게시 헤드의 두 보고서 BLOB 해시 대조

인수 기준은 기존 읽기 전용 공개 스냅샷에서 같은 헤드 행의 JSON·Markdown을 두 SQLite BLOB으로 읽고, 입력 시 보관한 기대 원문에서 계산한 메타데이터 SHA-256과 각 저장 바이트를 대조하는 것이다. 형식이 맞는 잘못된 기대 해시, 한쪽 바이트 변조, 결손·올바르지 않은 저장 타입은 `publication_metadata_invalid`다. 결정·거래 투영 불일치가 함께 있어도 이 코드를 먼저 적용한다. 안정된 거부는 재개 사건에 감사 한 건을 남기며, WAL 경합은 사건을 미결로 두고 같은 키로 재시도한다. 정상 최초·정정의 저장 원문과 분리한 SQLite 사본의 판독을 입력 바이트와 대조한다. 결과는 `published_validation_required`를 유지한다. 결정 본문·부모 이력·부수 표의 허용 검사·비공개 후보 대조는 이 단위와 별개다. 기존 헤드 검증, 승인 백업과 원문 복원, WAL 경합 시험을 대조했다. [게시 오류 우선순위](../engineering/settlement-publication-design.md#거부와-실패-감사) · [조회 원문 계약](../engineering/settlement-lookup-design.md) · [테스트 전략](../engineering/test-strategy.md)

구현 기준은 `d0e5ef8`이다. 기존 헤드 검증기가 같은 SQL 행에서 두 BLOB을 형식별 기존 크기 한도 안으로 읽고, 두 바이트 배열을 각각 해시해 메타데이터 값에 대조한다. JSON을 다시 직렬화하거나 Markdown의 줄바꿈을 바꾸지 않는다. 기존 메타데이터 오류를 유지하며 현재 결정·거래 참조를 검사하기 전에 실행한다. 기존 동일 키 재전송은 확정 기록을 반환한다. 승인 실패 감사와 접수는 비공개에 남으므로 공개 `alerts`와 v2 `receipts`에 쓰지 않는다. 일반 이벤트·공개 재검증 쓰기는 승인 모드에서 차단되며, 승인 종료 이벤트를 전달할 경우 커밋된 게시 결정을 따른다. 이번 검증은 비헤드 결정 및 해당 부수 표의 행을 변경하거나 판정하지 않는다. [헤드 검증기](../../src/base_harness/approval_initialization.py) · [승인 부수 표 경계](../engineering/settlement-approval-design.md#재개와-서로-다른-백업-시점)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 실행했다. `git archive d0e5ef8 src prompts`를 별도 디렉터리에 풀고 해당 `src`를 `PYTHONPATH`에 지정해 첫 명령을 실행하면 13건 실패·7건 통과다. 수정 후 관련 409건과 Ruff 및 `git diff --check`가 통과했다. 최초·정정 BLOB을 입력 시 UTF-8 원문과 CRLF가 포함된 바이트로 고정하고, 닫힌 파일을 빈 디렉터리에 복사한 뒤 원래 공개 경로 없이 같은 해시 판독을 수행했다. 한쪽 바이트에 공백만 더한 경우와 기대 해시만 바꾼 경우를 각각 거부했고 다른 BLOB은 고정값과 같았다. NULL과 같은 내용을 가진 TEXT 저장을 거부했다. Markdown 해시와 결정·거래가 함께 어긋나면 메타데이터 오류가 먼저였고, 안정된 거부의 재전송에서 감사 한 건과 기존 원본 바이트를 유지했다. WAL 사본 생성 뒤 다른 연결이 바이트를 복구한 경우 같은 키가 미결에서 정상 분기로 재시도되었고 감사 추가는 없었다. [회귀 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k test_head_blob
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

선택한 헤드의 두 BLOB 원문이 메타데이터의 해시와 일치하는지 확인했다. 결정 본문·마감·부모 이력·비헤드 리비전 및 기타 공개 증거, 비공개 확정 후보와의 대조, 예약·게시 쓰기·실행기·대상 연동은 후속이다. 다른 환경과 라이브 백업을 통한 복원, 전체 스위트, 수정본의 독립 Claude 검토는 미검증이다.

Claude는 `7ff39a5`를 비차단 승인했다. 같은 DB에서 메타데이터의 해시와 BLOB을 함께 바꿔 내부 해시를 맞출 수 있다. 비헤드 이력이 손상되어도 선택한 헤드의 해시 검사는 통과할 수 있다. 헤드의 자체 해시는 독립 원본 또는 비공개 확정 후보의 대조를 대신하지 않는다.

### 11월 27일 — 게시 헤드 결정 본문과 승인 마감의 대조

인수 기준은 기존 읽기 전용 재개 스냅샷에서 선택 결정 행의 실행 귀속·규칙셋·기준 해시를 대조하고, 보고서에 내장된 결정과 저장 본문을 중첩 키·배열 순서·JSON 타입과 값까지 비교하는 것이다. 공개 종료·판정의 관계와 최초·정정 ID 식을 적용하고, 헤드의 마감을 `runs.cutoff` 및 정정일 때 최초 결정의 마감과 대조한다. 승인 마감을 공개 수신증 순번에 연결하지 않는다. 헤드의 메타데이터·해시 오류가 결정과 마감 투영 오류보다 우선한다. 합성 SQLite의 정상 최초·정정 및 분리 복원본에서는 보관한 바이트와 대조한다. 안정된 거부는 같은 키에서 감사 한 건으로 확정하며, WAL 변경은 같은 키로 재시도한다. 두 경로에서 공개 원본·사이드카와 비공개 등록을 보존한다. 관련 기존 헤드 해시·WAL·회고 본문 대조 시험과 저장 테스트 전략을 확인했다. 이 단계에서도 `published_validation_required`를 유지한다. 전체 부모 이력, 항목 및 비공개 후보 검증과 실행기 연결은 후속이다. [조회 계약](../engineering/settlement-lookup-design.md#게시-경계와-읽기-스냅샷) · [승인 결정 식](../engineering/settlement-approval-design.md#결정-id와-운영자-정정)

구현은 기준 `7ff39a5`의 헤드 메타데이터·두 BLOB 해시 검사 뒤 같은 공개 읽기 트랜잭션에서 실행된다. 기존 회고와 엄격한 JSON 동등성 비교를 공유한다. 조회한 결정 본문의 JSON을 다시 쓰지 않으며 원본 BLOB의 직렬화도 바꾸지 않는다. 정상 최초·정정의 결정 식과 정정의 공개 참조를 확인한다. 최초 리비전에서 읽는 과거 값은 실행에 귀속된 최초 결정의 마감 연결에 한정한다. 과거 리비전의 Markdown만 바꾼 사례는 부분 검증을 통과했고, 그 최초 결정의 마감도 다르게 바꾸면 새 재개 키에서 거부했다. [저장 검증](../../src/base_harness/approval_initialization.py) · [승인 재개 계약](../engineering/settlement-approval-design.md#재개와-서로-다른-백업-시점)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 검증했다. `git archive 7ff39a5 src prompts`를 임시 디렉터리에 풀고 해당 `src`를 `PYTHONPATH`에 지정해 첫 명령을 실행하면 31건 실패·11건 통과다. 수정본의 같은 선택 42건과 관련 저장·조회 회귀 449건이 통과했다. 최초·정정에서 중복 키, 배열 순서·타입, 결정 규칙셋·기준·판정·ID나 마감이 달라도 헤드 해시만 맞추면 기준 구현은 일부 손상을 통과시켰다. 두 형식의 원문과 본문은 등록된 원본 및 원래 경로를 치운 닫힌 SQLite 사본에서 고정 입력과 일치했다. 최초·정정 거부에서 메타데이터 오류 우선순위, 비공개 등록과 공개 원본 바이트 보존, 동일 키 확정 결과 재전송과 단일 감사를 확인했다. 복제 직후 경쟁자가 마감을 고친 WAL에서는 미결 사건을 보존했고, 같은 키 재시도의 감사 증가는 없었다. [회귀 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k 'test_head_decision or test_head_blob_hashes_preserve'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/report/revision_view.py tests/test_approval_initialization.py
.venv/bin/ruff check --ignore E501 src/base_harness/report/retrospective_accounting.py
git diff --check
```

회고 파일 Ruff 실행에서는 기존 줄 길이 지적을 제외했다. 직전 리비전에 대한 실제 부모 연결과 전체 부모 이력, 비헤드 BLOB과 결정의 전체 내용, 항목별 판정 근거와 공개 증거 투영, 비공개 후보·예약 및 실행기·대상·제공자 연결은 미검증이다. 라이브 백업 복원, 다른 SQLite 빌드·파일시스템, 전체 스위트와 수정본의 독립 Claude 검토도 미검증이다.

Claude는 `6912b59`를 비차단 승인했다. 그 단계는 정정 ID 식과 최초 마감만 확인하므로 직전 결정에 실제로 연결되지 않은 부모 ID를 사용해 정정 ID를 다시 계산하거나, 비달성 부모에 정정을 이어 붙여도 통과할 수 있었다. 비헤드의 보고서 원문과 결정 본문 전체도 검사하지 않았다.

### 11월 27일 — 승인 정정의 부모 연결과 공개 리비전 이력

인수 기준은 같은 읽기 전용 재개 스냅샷에서 헤드부터 리비전 0까지 연속된 보고서의 메타데이터·두 BLOB 해시와 같은 실행의 결정 본문을 기존 경계로 확인하는 것이다. 최초의 부모는 빈 문자열이며 각 정정은 직전 리비전에서 실제 게시한 달성 결정만 강등할 수 있다. 정정 단계에서는 부모의 종료 사실·마감·사유·항목 결정과 고정 공급을 보존한다. 승인 최초와 한 번의 정정은 허용하며, 강등한 부모에는 재정정할 수 없다. v2 조회 및 바이트 호환을 보존한다. 결손 리비전과 보고서 해시 오류는 메타데이터 오류, 결손 결정·부모 연결·비달성 부모·불변 투영 위반은 투영 오류를 따른다. 허용 원문과 손상 대조군, 분리 복원, 동일 키 재전송과 단일 감사, WAL 경합 후 재시도, 원본 파일 보존을 실제 합성 SQLite에서 비교한다. 관련 헤드·비헤드·WAL 시험과 기존 저장 테스트 전략을 확인했다. 일부 공개 정합성 검사를 통과한 뒤에도 `published_validation_required`를 유지한다. [승인 정정 계약](../engineering/settlement-approval-design.md#결정-id와-운영자-정정) · [이력 계약](../engineering/settlement-lookup-design.md#게시-경계와-읽기-스냅샷)

기준은 `6912b59`다. 이전 최초 마감 전용 조회를 리비전별 보고서·본문 검증으로 대체했다. 정정 식이 맞아도 바로 앞에 실제 게시된 결정과 부모 ID가 다르거나 그 부모가 이미 미달성이면 거부한다. 결정·공급에 기록된 보존 필드를 대조하며 이력에 연결되지 않은 결정도 거부한다. 헤드 메타데이터에 적용하던 우선순위를 보존하고, 각 연결에서는 필요한 보고서의 메타데이터·해시 오류가 결정 투영 오류보다 우선한다. 앞선 연결이 이미 결정 투영 오류로 확정되면 더 오래된 본문을 읽지 않는다. [저장 검증](../../src/base_harness/approval_initialization.py)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 검증했다. `git archive 6912b59 src prompts`를 임시 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 집중 시험을 실행하면 14건 실패·6건 통과였다. 수정 뒤 집중 시험 20건과 관련 회귀 467건이 통과했다. 정상 최초와 최초 뒤 한 번의 정정은 각각 분리한 닫힌 파일에서도 등록할 때 보관한 두 형식과 결정 본문을 유지했다. 결손·가짜 부모, 비달성 부모, 두 번째 강등, 리비전 공백·추가 행, 과거 해시·본문 및 변경한 바이트에 맞춰 해시를 다시 기록한 보존 필드 위반을 거부했다. 고정 거부는 같은 키에서 원본을 보존하고 감사 한 건에 결속했다. WAL 사본 생성 뒤 경쟁 연결이 과거 보고서를 복구한 경우에는 미결 사건을 남겼고 같은 키 재시도에서 감사 추가 없이 부분 검증을 통과했다. [합성 SQLite 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k published_history
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

정정 권한·메모 원문, 항목별 투영의 유효성, 비공개 후보·게시 예약, 승인 원본 대조와 실행기·대상·제공자 연결은 미검증이다. 라이브 백업 복원, 다른 SQLite 빌드·파일시스템, 전체 스위트와 수정본의 독립 Claude 검토도 미검증이다.

Claude는 `21e799a`를 비차단 승인했다. 직전 리비전의 실제 부모는 확인했으나 보존 비교에 명시된 필드만 넣어, 다른 결정 필드에 있는 근거의 `flag`를 뒤집거나 새 `basis`를 추가한 정정이 통과할 수 있었다.

### 11월 27일 — 승인 정정의 결정 필드 보존

인수 기준은 정정으로 달라지는 새 결정 ID, 부모 참조, `assessment`, `objective_outcome`, 명세에 정한 `correction` 정보만 기존 전이 검증에서 허용하는 것이다. 그 밖의 결정 필드는 이름을 미리 열거하지 않고 중첩 키·배열 순서·값·JSON 타입을 대조한다. 이미 공개된 확장 필드는 그대로 보존할 수 있고 필드의 존재만으로 거부하지 않는다. 보고서의 생성 시각·리비전 번호처럼 결정 본문 밖에서 합법적으로 달라지는 값과 v2 정정기의 기존 사유 변경은 종전 계약을 따른다. 승인 공개 명세의 사유·판단 근거·참조 보존 요구와 모드 구분, 기존 v2 생산자와 승인 이력 시험을 확인했다. 고정 부모·정정에 대해 허용과 거부를 짝짓고, BLOB 해시를 다시 맞춘 손상도 투영 오류와 단일 감사가 되며 원본은 보존되는지 검증한다. [승인 정정 필드](../engineering/settlement-approval-design.md#결정-id와-운영자-정정) · [v2 정정 생산자](../../src/base_harness/settlement.py)

기준 `21e799a`의 보존 필드 열거를 정정이 바꿀 수 있는 필드만 제외하는 비교로 바꿨다. 정정의 부모·식별자와 두 판정 값은 기존 리비전 및 전이 검사를 적용하며, `correction`에는 명세의 `kind`, `request_id`, `note_sha256` 세 키를 요구한다. 공개 근거를 담은 나머지 본문의 확장 필드는 그대로 읽고, 정정의 두 BLOB을 재직렬화하거나 원본에 기록하지 않는다. 저장소에는 별도의 승인 정정 생산자가 아직 없으며 실제 v2 정정기를 확인해 사유 변경을 허용하는 규칙셋과 구분했다. [저장 검증](../../src/base_harness/approval_initialization.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 `git archive 21e799a src prompts`를 별도 디렉터리에 풀고 그 `src`를 `PYTHONPATH`로 지정해 집중 시험을 실행했다. 확장 필드를 보존한 정상 정정 한 건은 통과했고, 플래그 반전·근거 추가·삭제·중첩 정수의 실수 변환·정정 객체의 근거 추가 다섯 건은 실패했다. 수정 후 집중 시험 6건과 관련 저장·조회 회귀 473건, Ruff 및 `git diff --check`가 통과했다. 저장 결정과 보고서 내장 결정을 동일하게 바꾸고 해시를 다시 계산한 경우도 `publication_projection_mismatch`로 거부됐다. 안정된 거부는 동일 키에서 감사 한 건을 남겼고 공개 원본·비공개 등록을 보존했다. 정상 정정의 보관 원문과 부분 검증 상태가 유지됐다. [합성 SQLite 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k correction_preserves_decision_fields
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

항목별 투영의 유효성, 정정 권한과 메모 원문, 비공개 후보·예약 대조 및 실행기·대상·제공자 연동은 후속이다. 전체 스위트, 다른 SQLite 빌드·파일시스템 및 수정본의 독립 Claude 검토는 미검증이다.

Claude는 `cf4e716`을 비차단 승인했다. 후속 승인 정정 생산자는 최초 산출 결정의 `reason`을 보존해야 한다는 검토 의견을 남겼다. 정정의 `incomplete`에 맞춰 최초의 `verified`를 다시 산출하거나 v2처럼 사유를 교체하지 않는다.

### 11월 27일 — 승인 게시의 항목별 공개 투영 검증

인수 기준은 같은 공개 SQLite 읽기 스냅샷에서 고정 기준의 공개 `required_work`, 결정의 정렬된 항목, 보고서의 작업 레코드 키를 일치시키는 것이다. 작업 레코드의 실행·리비전·승인 요청과 참조의 타입·상태·값, 참조 봉투의 해시와 귀속 및 범위·완료·평가·검토의 공개 연결, 증거 사본 귀속·해시·인용을 대조한다. 공개된 기계적 충족과 평가·검토 값으로 `unfinished` 및 최초 결정의 판정·사유를 확인한다. 정정은 부모의 항목 근거와 최초 사유를 보존하고 작업 레코드의 리비전 번호만 바뀔 수 있다. 빈 선언과 실제 항목이 있는 정상 최초·정정, 손상된 공개 투영, 분리 복원, 오류 우선순위, 같은 키 재시도·감사·원본 보존을 SQLite로 대조한다. 공개 바이트의 일관성에서 도출할 수 없는 실제 승인·수락 시점, 평가자의 독립성 및 원본 증거 의미는 비공개 검증에 남긴다. 기존 승인 이력·복원 시험과 저장 테스트 전략을 확인했다. [승인 항목 계약](../engineering/settlement-approval-design.md#항목별-공개-결정) · [조회 계약](../engineering/settlement-lookup-design.md)

기준 `cf4e716`의 재개 진입점에서 연결된 리비전의 메타데이터·해시 및 결정 본문 검사 뒤 항목 투영을 검증한다. 공개 기준 정규 바이트와 참조·증거 해시 및 귀속을 대조한다. 스코프와 완료의 공개 작업 집합, 인용의 포함 관계, 기계적 충족과 공개 평가·검토에서 확인할 수 있는 판정과 사유를 검사한다. 결손·불일치는 `publication_projection_mismatch`이며 먼저 확인한 보고서 메타데이터·해시 오류는 기존 코드를 유지한다. 정정의 최초 사유 보존을 후속 생산자 계약에 명시했다. 결과는 `published_validation_required`다. [공개 항목 검증](../../src/base_harness/report/approval_work_projection.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 검증했다. `git archive cf4e716 src prompts`의 `src`를 임시 `PYTHONPATH`로 삼으면 집중 시험 17건 실패·7건 통과다. 수정본에서는 집중 시험 24건과 관련 저장·조회 회귀 497건이 통과했다. 정상 최초·정정 및 미완료를 분리 복원해 고정 보고서·결정 원문과 대조했다. 미승인 평가와 기계적 충족 뒤 검토 불일치를 허용했다. 바뀐 보고서 해시까지 다시 계산한 참조·범위·근거 손상 및 허위 판정을 거부했고, 복합 오류는 메타데이터 우선순위를 지켰다. 동일 키의 확정 거부 감사 한 건, 원본·사이드카 보존, WAL 변경 후 동일 사건 재시도의 감사 미추가를 확인했다. [합성 SQLite 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k test_approval_work_projection
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/report/approval_work_projection.py tests/test_approval_initialization.py
git diff --check
```

비공개 권한·접수 시점·근거 원본·평가자 독립성 및 비공개 후보·예약 대조, 부수 표의 행 검증, 공개 서비스·실행 연동과 다른 환경의 전체 시험은 미검증이다. 수정본의 독립 Claude 검토는 대기한다.

Claude는 `615fb03`을 비차단 승인했다. 필수 사유를 포함하는지만 검사해 충족된 `approved` 항목에 `approval_denied`가 붙어도 통과할 수 있었다. `denied`·`expired`처럼 승인되지 않은 요청을 선택할 때 작업 레코드의 공개 요청 ID와 평가 봉투의 귀속 ID가 같은 개념인지도 구분이 필요했다.

### 11월 27일 — 승인 항목 사유와 요청 식별자

인수 기준은 공개 상태에서 필수이거나 모순으로 판별되는 사유만 양방향으로 대조하는 것이다. 요청 상태는 `approval_denied`와 항목의 요청 기한 `deadline_expired`, 기계적 충족 여부는 `required_work_incomplete`, 검토 상태는 `review_disagreement`와 일치해야 한다. `insufficient_evidence`는 명세의 필수 조건에서 요구하고 모든 공개 충족 조건을 만족한 경우 거부한다. 비공개 입력을 확인해야 하는 공표된 증거 오류 사유는 기존 범위에서 허용한다. 기존 승인 범위 증거와 평가·검토 봉투의 귀속을 별도로 설명하고, 미승인 작업 레코드의 새 식별자 정책은 명세와 기존 생산자가 확정한 범위를 넘겨 선택하지 않는다. 합성 최초·정정에서 정상·모순·공개 판정 불가 사유, 미승인 요청 식별자와 봉투의 경계, 동일 키 감사와 원본 보존을 대조한다. [승인 항목 및 봉투](../engineering/settlement-approval-design.md#항목별-공개-결정) · [공개 사유 계약](approval-settlement-workflow.md#공개-사유-계약)

기준은 `615fb03`이다. 공개 상태가 결정하는 사유는 조건의 성립과 목록 포함을 함께 검사한다. 사본에 남은 해시가 모두 일치해도 접수되지 않은 원본의 해시 불일치나 인용 누락은 공개 조회가 판정할 수 없다. 공개 명세의 증거 오류 코드는 그 한도에서 허용한다. 현재 구현에는 승인 공개 결정 생산자가 없고 v2 정산기는 이 투영을 쓰지 않는다. 합성 호환 입력과 설계의 평가 봉투 `null` 계약을 확인해 미승인 요청 ID와 승인 범위의 수용 조건을 유지했다. 선택한 미승인 요청을 공개할 경우 상태만 남기는 현재 양식, 별도 마스킹 ID, 기존 필드의 재정의에 따른 귀속·노출·호환 영향은 승인 설계에 적었다. [검증기](../../src/base_harness/report/approval_work_projection.py) · [식별자 경계](../engineering/settlement-approval-design.md#항목별-공개-결정)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 검증했다. `git archive 615fb03 src prompts`의 `src`를 임시 `PYTHONPATH`로 쓰면 집중 시험 6건 실패·15건 통과다. 수정본의 집중 시험 21건과 관련 저장·조회 회귀 518건이 통과했다. 최초·정정에서 충족된 `approved`에 반려가 붙은 사례를 거부했고, 공개 입력만으로 판정할 수 없는 해시·인용 사유가 포함된 정상 이력을 허용했다. 반려·만료·취소의 작업 레코드 및 미승인 상태에서 수락한 평가 봉투의 귀속을 대조했다. 확정 거부의 동일 키 재전송과 감사 한 건, 공개 원본 바이트 보존을 확인했다. [합성 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k 'test_approval_item_reasons or test_approval_item_request_ids'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/report/approval_work_projection.py tests/test_approval_initialization.py
git diff --check
```

미승인 요청 ID의 새 공개 정책, 사유를 입증할 비공개 기록과 실제 승인 생산자·런타임 연결, 다른 SQLite 환경 및 전체 스위트는 미검증이다. 재개 결과는 `published_validation_required`를 유지하고 수정본의 독립 Claude 검토를 기다린다.

Claude는 `866aabb`를 비차단 승인했다. 미승인 요청의 마스킹 ID 정책은 미결이다. `work_records`의 키 호환은 현재 명세가 정한 고정 레코드 모양과 향후 필드 확장을 구분해야 한다. 항목 사유의 종료·사건 계열 코드는 기존 관용 범위가 남아 있으며 직전 변경은 공개 데이터가 직접 판별하는 조건만 강화했다.

### 11월 27일 — 승인 게시 재개의 부수 표 검증

인수 기준은 기존 공개 읽기 스냅샷에서 승인 감사·수락을 위한 공개 `alerts`·`receipts` 행과 별도 승인 쓰기 계약이 없는 `public_revalidation` 행을 거부하는 것이다. `public_events`는 비어 있거나 기존 공개 이벤트 저장·조회 계약에 맞는 한 건의 `engine_run_finished`를 가질 수 있다. 종료 이벤트가 있으면 종류·순번·실행 귀속과 공개 상태·종료 사유·판정·내장 결정이 실제 커밋된 결정에 연결되는지 확인한다. 최초 종료 이벤트가 있는 정정 이력을 보존한다. 승인 전용 이벤트 생산자가 아직 없으므로 특정 전달 시점, `archive.ended_at`과 이벤트 시각의 등식, 승인 이벤트의 추가 진단 필드 범위는 이 검사에서 고정하지 않는다. 일반 이벤트·재검증 v2 쓰기가 승인 모드에서 차단된다는 기존 저장 계약과 합성 복원 시험을 확인했다. 정상 최초·정정과 부수 행 손상에서 기존 메타데이터 오류 우선순위, 원본 보존, 안정된 거부의 감사 한 건과 동일 키 재전송, 일시 WAL 변경 후 재시도를 대조한다. [승인 게시](../engineering/settlement-approval-design.md#재개와-서로-다른-백업-시점) · [공개 쓰기 가드](../engineering/settlement-publication-design.md#초기화와-규칙셋별-쓰기-제한)

기준은 `866aabb`다. 승인 게시 재개의 보고서·이력·거래 검사 뒤 같은 읽기 트랜잭션에서 세 표의 빈 상태와 종료 이벤트를 확인한다. 이벤트 JSON에 현재 문서화된 공통 공개 형태와 크기 한도를 적용하며 내장 결정은 같은 스냅샷에서 검증한 최초 또는 현재 결정에 결속한다. 이 범위는 기존 v2 저장·조회와 승인 모드 쓰기 가드를 변경하지 않는다. `work_records`의 명세상 키와 항목 사유의 종료·사건 코드 관용은 후속에 검토한다. [저장 검증](../../src/base_harness/approval_initialization.py) · [승인 재개 설계](../engineering/settlement-approval-design.md#재개와-서로-다른-백업-시점)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 검증했다. `git archive 866aabb src prompts`의 `src`를 임시 `PYTHONPATH`로 지정하면 집중 시험 14건 실패·7건 통과였다. 수정본에서 집중 시험 21건, 관련 저장·조회 회귀 539건, Ruff와 `git diff --check`가 통과했다. 정상 최초·정정에서 빈 이벤트 표와 정상 종료 이벤트를 허용했고, 닫힌 정정 파일을 분리한 뒤 최초 종료 이벤트와 보고서의 고정 바이트를 확인했다. 부수 표 혼입, 비종료·중복·타 실행 이벤트, 잘못된 본문·결정·판정 및 크기 초과를 거부했다. 메타데이터 오류 우선순위, 동일 키의 단일 감사, 공개 원본 보존과 WAL 수리 뒤 동일 사건 재시도를 확인했다. [합성 SQLite 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k published_auxiliary
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py
.venv/bin/ruff check src/base_harness/approval_initialization.py tests/test_approval_initialization.py
git diff --check
```

승인 전용 생산자의 전달 시점·이벤트 진단 필드 공개 계약, 비공개 후보·예약 대조, 운영 실행 및 다른 SQLite 환경·전체 스위트는 미검증이다. 결과는 `published_validation_required`를 유지하고 수정본은 독립 Claude 검토를 기다린다.

Claude는 `81efe17`을 비차단 승인했다. 종료 이벤트의 JSON 본문은 저장·조회 호환상 SQLite TEXT와 JSON 바이트 BLOB을 모두 읽는다. 보고서의 두 BLOB에 적용하는 저장 타입 계약을 이벤트에 그대로 적용하지 않는다.

### 11월 27일 — 승인 게시 재개의 Markdown 결정 앵커

인수 기준은 보고서 해시와 공개 결정·투영 검사 뒤 동일 스냅샷에 있는 Markdown에서 첫 `## ` 제목 앞의 목표 결과·판정 행과 정정 제목을 확인하는 것이다. 기존 점 목록·표 표식을 재사용하고 목표 결과와 결정 ID·평가·사유를 커밋된 결정과 대조한다. 정정의 리비전 제목은 한 번만 나타나야 하며 명세가 요구한 종류·메모 해시 표시를 그 섹션에서 확인한다. 근거·진단 본문에 있는 유사 행은 결정 헤더로 집계하지 않는다. 앵커 결손·중복 및 표시값 불일치는 `publication_markdown_invalid`다. 메타데이터·해시와 결정·투영 오류는 먼저 적용한다. 최초·정정의 정상 원문, 해시까지 맞춘 Markdown 변조, 같은 키 재전송·감사와 원본 보존 및 분리 복원을 합성 SQLite로 대조한다. 기존 v2 정정과 원문 조회의 호환을 보존한다. [공통 게시 오류 순서](../engineering/settlement-publication-design.md#거부와-실패-감사) · [Markdown 조회 계약](../engineering/settlement-lookup-design.md)

기준은 `81efe17`이다. 기존 v2 정정기의 결정 헤더 범위·앵커·행 형식을 공유하고, 승인 재개에서만 반드시 존재해야 할 두 앵커의 수와 공개 결정을 대조한다. 기존 v2 저장과 원문 조회는 종전 경로를 사용한다. 정정의 종류·해시를 섹션 안에서 확인하되 명세가 정하지 않은 별도 라벨은 요구하지 않는다. 재개는 선택한 헤드와 최초의 저장 BLOB을 같은 스냅샷의 기존 크기·해시 검사에서 받아 사용한다. 원문을 저장하거나 줄바꿈을 바꾸지 않는다. [공통 표식](../../src/base_harness/report/publication_markdown.py) · [재개 경계](../../src/base_harness/approval_initialization.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite로 검증했다. `git archive 81efe17 src prompts`의 `src`를 임시 `PYTHONPATH`로 쓰면 집중 시험 14건 실패·5건 통과다. 수정본의 집중 시험 19건과 관련 저장·조회·보고서 회귀 604건이 통과했다. 기존 JSON을 유지하며 Markdown 해시까지 다시 기록한 목표 결과·결정·정정 정보 손상을 거부했다. 앵커 결손·중복과 최초 원문의 손상, 헤더 밖 진단 행과 코드 블록 양성 대조, 복합 오류 우선순위, 원본과 분리 사본의 CRLF 원문 및 동일 키 안정 거부의 감사 한 건을 확인했다. [합성 SQLite 시험](../../tests/test_approval_initialization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py -k approval_markdown
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_initialization.py src/base_harness/run_db.py \
  src/base_harness/report/publication_markdown.py tests/test_approval_initialization.py
git diff --check
```

승인 생산자의 전체 렌더링, 범용 Markdown 구조 검증, 비공개 후보·예약 대조, 운영 실행과 이번 수정본의 독립 Claude 검토는 미검증이다. 재개 결과는 `published_validation_required`를 유지한다.

Claude는 `4617228`을 비차단 승인했다. 정정이 아닌 보고서의 불필요한 정정 제목 또는 필요한 번호 외의 제목에 대해 별도 거부 규칙을 정하려면 생산자 계약의 확인이 필요하다는 비차단 의견을 기록했다. 이번 후보 검증은 기존 Markdown 검사 범위를 사용한다.

### 11월 27일 — 승인 불변 후보의 저장 전 교차 검증

인수 기준은 SQLite 연결 없이 최초와 정정 후보의 실제 두 보고서 바이트·인코딩 메타데이터·정규 결정 바이트·고정 실행 입력·인용 공급·선택 거래 목록을 서로 대조하는 것이다. 다음 번호, 보고서 크기, 메타데이터와 해시, 결정·투영, Markdown 순서를 적용한다. 기준과 마감, 실행·규칙셋·후보 ID 및 준비 시 전달한 부모를 확인하고 공급의 세 종류, 선택 행의 귀속과 정규 해시를 별개로 대조한다. DB의 현재 헤드·부모·실제 기존 행은 이 검사에서 조회하지 않는다. 고정 정상·거부 쌍, 한쪽만 또는 여러 표현을 함께 바꾼 입력, 오류 우선순위와 거부의 저장 부작용 0건을 합성 입력으로 확인한다. 성공은 입력 정합성을 뜻하며 후보의 부재는 승인으로 해석하지 않는다. 기존 후보 자체 검사·조회·보존 규칙을 확인했다. [공통 후보 계약](../engineering/settlement-publication-design.md#쓰기-전-독립-후보-검증) · [승인 내부 확정](../engineering/settlement-approval-design.md#내부-후보-확정과-공개-게시)

기준 `4617228`에는 승인 재개에 사용하는 공개 검증만 있었다. 이번에는 읽기 전용 `validate_approval_publication_candidate()`를 추가하고, 기존 보고서 식별·해시, 결정, 항목·거래 및 Markdown 검사를 재사용했다. 다음 번호의 오프셋 불일치는 투영 오류로 분류하고 상한 초과는 기존 번호 초과 코드를 적용한다. 고정 공급은 최종 JSON과 엄격한 JSON 동등성으로 비교한다. 선택 거래의 키와 `record_json` 정규 해시는 공급 참조로 확인한다. 독립 비교값이 없는 기타 공개 열은 저장 가능 타입을 검사한다. 고정 입력 자체의 출처·실제 마감·공개 DB와의 일치는 후속 저장 경계의 책임이다. [후보 경계](../../src/base_harness/approval_candidate.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 집중 시험 32건이 통과했다. 정상 최초·정정과 빈 공급을 허용했고, 후보 부재, 형식 초과, 메타데이터·정규 본문·공급과 선택 행 손상을 거부했다. JSON과 그 해시 및 둘 이상의 후보 값을 같이 바꾼 사례도 독립 기준·마감·참조와 맞지 않으면 거부했다. 합성 비공개·공개 SQLite에 센티널을 둔 뒤 연결을 차단하고도 검사 결과와 원본 파일 바이트가 유지되는지 확인했다. 관련 회귀 첫 실행은 635건 통과와 기존 v2 보고서 동시성 시험의 `TrafficStoreBusy` 한 건이었고, 재실행에서는 636건이 통과했다. 해당 동시성 시험을 `git archive 4617228 src prompts`에서 따로 실행한 3회는 통과했다. Ruff와 `git diff --check`도 통과했다. [후보 시험](../../tests/test_approval_candidate.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider tests/test_approval_candidate.py
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_candidate.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_approval_traffic_read.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_reporter.py::test_report_history_run_id_validation_query_masking_and_concurrent_revisions
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/approval_candidate.py tests/test_approval_candidate.py
git diff --check
```

비공개 후보 레코드 확정·실패 감사·예약, 담당 생산자가 고정한 입력과 승인 원본의 대조, 공개 쓰기 및 운영 실행 연동은 미검증이다. 기존 게시 재개는 `published_validation_required`를 유지한다. 다른 SQLite 환경·전체 스위트와 수정본의 독립 Claude 검토는 미검증이다.

Claude는 `5e487e7`을 비차단 승인했다. 후보 검증은 JSON 생성 시각과 메타데이터를 대조하며 Markdown 생성 시각의 표시를 별도로 대조하지 않는다. 승인 렌더러·생산자 연결에서 확인할 경계로 남긴다.

### 11월 27일 — v2 동시 보고서의 쓰기 전 WAL 경합

Claude의 독립 반복에서 `test_report_history_run_id_validation_query_masking_and_concurrent_revisions`는 `3133791` 0/80, `2ef5007` 4/80, `4617228` 5/80 실패였다. 두 v2 작성자가 SQLite 쓰기 잠금에서 직렬화되기 전에 `_check_v2_write_destination()`의 비공개 WAL 스냅샷이 불안정하면 `TrafficStoreBusy`로 종료했다.

인수 기준은 같은 v2 파일의 일시적인 스냅샷 경합과 실제 쓰기 잠금을 기존 잠금 대기 한도 안에서 처리하고, 경쟁자가 게시한 리비전 순서와 두 보고서의 바이트를 보존하는 것이다. 지속 경합은 유한한 대기 오류로 끝난다. WAL에만 커밋된 두 새 모드 및 검사 뒤 모드 전이는 기존 가드로 거부하고, 확인 전 쓰기 연결로 원본이나 사이드카를 바꾸지 않는다. 검사 뒤 전이의 SQLite 잠금 효과는 기존 SHM 관찰 범위 안에서 확인한다. 지속 롤백 저널과 파일 교체를 정상 경합의 성공으로 처리하지 않는다. 결정적으로 동기화한 SQLite 경합과 실제 다중 작성 반복에서 시험을 재시도 없이 실행한다. [기존 공개 쓰기 계약](../engineering/settlement-publication-design.md#초기화와-규칙셋별-쓰기-제한) · [회귀 시험](../../tests/test_reporter.py)

구현 기준은 `5e487e7`이다. v2 쓰기 전 조회만 같은 파일에서 일시적인 비공개 스냅샷 실패를 재시도한다. 원래 5초 한도를 사본과 SQLite 쓰기 대기에 나눠 적용하며 SQLite 획득 후의 기존 가드를 유지한다. 파일 교체 및 롤백 저널은 쓰기 경합 재시도에서 제외했다. 쓰기 사전 검사 뒤 모드가 바뀌는 경우의 종료 체크포인트 억제를 초기화와 독립 정산 쓰기에도 적용했다. WAL 사본의 일반 조회 한도와 보고서 게시 순서는 종전 계약을 따른다. [쓰기 경계](../../src/base_harness/run_db.py) · [WAL 복제](../../src/base_harness/sqlite_snapshot.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 검증했다. `git archive 5e487e7 src prompts`를 임시 디렉터리에 풀고 `src`를 `PYTHONPATH`로 지정하면 집중 시험 8건 실패·3건 통과였다. 수정본의 집중 시험 11건과 관련 회귀 645건이 통과했다. 첫 사본 시도 전체에서 경쟁자가 실제 WAL을 바꾼 뒤 다음 스냅샷으로 리비전 1을 저장했다. v2 리비전 순서와 JSON·Markdown 기대 바이트, 지속 경합의 유한 대기, 롤백 저널·교체 파일, WAL에만 커밋된 두 새 모드와 초기화·정산 포함 늦은 전이 거부를 확인했다. 원본 DB·WAL을 보존했으며 늦은 전이에서는 기존과 같이 SQLite가 SHM 읽기 표시를 갱신할 수 있다. 기존 보고서의 4개 스레드·6개 작성 시험을 개별 프로세스로 80회 실행해 80건 통과·0건 실패였다. 실패한 시험을 반복해 통과로 세지 않았다. [합성 경합 시험](../../tests/test_v2_write_guard.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_v2_write_guard.py -k 'preflight or late_wal_transition'
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_v2_write_guard.py tests/test_reporter.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py
for attempt in $(seq 1 80); do
  .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider --tb=short \
    tests/test_reporter.py::test_report_history_run_id_validation_query_masking_and_concurrent_revisions
done
.venv/bin/ruff check src/base_harness/run_db.py src/base_harness/settlement.py \
  src/base_harness/sqlite_snapshot.py tests/test_v2_write_guard.py
git diff --check
```

다른 SQLite 빌드·파일시스템, 여러 OS 프로세스 사이의 실제 동시 보고서 생성, 전체 스위트, 운영 실행과 이번 수정본의 독립 Claude 재검토는 미검증이다.

Claude는 `3860b93`을 승인했다. 독립 검토는 기존 4스레드 보고서 시험을 120회 실행하고 다중 프로세스 합성 게시 600건과 읽기 경로의 일시 오류 4건을 관찰했다. 게시의 완료 결과와 동시 조회의 일시 오류는 별도의 관찰이다.

### 11월 27일 — 승인 불변 최초 후보의 비공개 저장과 복원

인수 기준은 현재 완료된 등록과 고정 공개 기준을 확인하고, 호출자가 활성 비공개 쓰기 트랜잭션에서 확보한 사건·상태 버전·입력 해시·렌더러·마감·공급과 검증된 최초 후보를 한 행에 결속하는 것이다. 같은 사건·입력·바이트의 재전송은 보관된 후보를 반환하고, 다른 사건이나 입력은 기존 후보를 바꾸지 않는다. 검증 거부나 커밋 전 중단은 후보 행을 남기지 않는다. 닫힌 사본이나 일관 백업을 분리한 뒤 보고서·결정·메타데이터·참조·거래 원문을 외부 고정 입력과 대조한다. 현재 비공개 DB는 등록까지만 기록하므로 최종 검토·마감 권위를 호출자가 같은 쓰기 경계에서 확보해야 한다. 저장 연산은 상태 전이·감사·예약·공개 쓰기를 생성하지 않는다. 기존 비공개 스키마 버전과 후보 검증 및 초기화 복원 시험을 확인했다. [내부 후보 확정](../engineering/settlement-approval-design.md#내부-후보-확정과-공개-게시)

기준 `3860b93`에 비공개 스키마 4와 최초 후보 저장·복원 연산을 추가했다. 기존 스키마 1–3은 저장소의 비공개 쓰기 트랜잭션에서 마이그레이션한다. 최초 후보 검증과 삽입은 호출자가 연 같은 트랜잭션에 참여하며 커밋은 호출자가 한다. 사건 권위와 실제 최종 검토·접수 이력은 현재 스키마에 없으므로 호출자가 쓰기 잠금을 얻고 고정한 값을 전달하는 것이 전제다. 준비 ID는 설계식으로 파생하며 체크섬과 기존 검증기로 복원 바이트 및 등록 귀속을 확인한다. 체크섬은 비공개 파일의 진위를 증명하는 서명이 아니다. [후보 저장](../../src/base_harness/approval_candidate_store.py) · [비공개 스키마](../../src/base_harness/approval_initialization.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 후보 검증·저장 시험 51건과 관련 회귀 664건이 통과했다. 합성 로컬 SQLite에서 같은 사건과 바이트의 재전송, 사건·버전·렌더러·입력·바이트 충돌, 검증 오류, 등록 불일치, 호출자 롤백과 강제 프로세스 종료를 비교했다. 커밋 전 종료는 후보 0건이며 커밋 후는 동일 후보 한 건을 복원했다. 닫힌 비공개 DB를 분리하고 원래 공개·비공개 경로를 치운 뒤 고정 JSON·Markdown·메타데이터·결정·공급과 비정규 JSON 표기를 포함한 거래 원문을 대조했다. 공개 DB 바이트, 비공개 등록, 기존 감사·등록 사건이 바뀌지 않았다. 손상된 사본은 거부했고 Ruff와 `git diff --check`가 통과했다. [합성 저장 시험](../../tests/test_approval_candidate.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider tests/test_approval_candidate.py
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_candidate.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/approval_candidate_store.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py
git diff --check
```

실제 최종 검토·승인 원본과 권위 있는 마감 상태, 실패 감사와 상태 전이 연결, 정정 후보, 공개 게시·예약·운영 실행 및 라이브 비공개 백업은 후속이다. 다른 SQLite 환경·전체 스위트와 이번 변경의 독립 Claude 검토는 미검증이다.

Claude는 `ee19fcb`를 비차단 승인했다. 후보 체크섬은 저장 중 바이트 손상을 발견하기 위한 일관성 검사다. 원문과 체크섬을 함께 바꿀 수 있는 작성자에 대한 인증이나 최종 사건의 권위를 제공하지 않는다.

### 11월 27일 — 후보 준비 롤백 이후의 비공개 실패 감사

인수 기준은 실패한 준비 트랜잭션을 닫은 뒤 기존 보호된 비공개 쓰기 경계에서 승인 등록·세대와 고정 기준 해시를 대조하고 실행·준비 ID·최종 사건 ID·고정 오류만 기록하는 것이다. 저장과 같은 준비 ID 식을 재사용하며 같은 `(run, preparation_id, code)`는 한 행이다. 고정 입력·사건 또는 코드가 다르면 계약의 별도 행으로 남긴다. 일시적 저장 오류는 확정 감사로 바꾸지 않는다. 감사 커밋 전 강제 종료 뒤에는 같은 키로 기록할 수 있고, 커밋 후 종료 뒤에는 원 행을 재사용한다. 준비가 실패한 원 트랜잭션, 확정 후보·등록·기존 감사·공개 파일의 보존을 합성 SQLite에서 대조한다. 호출자가 실제 사건과 고정 입력을 확인하고 이미 롤백했다는 전제를 적용하며 최종 검토·전이·예약은 이 저장 경계에 포함되지 않는다. [내부 후보 확정 계약](../engineering/settlement-approval-design.md#내부-후보-확정과-공개-게시)

기준 `ee19fcb`의 후보 저장은 호출자의 롤백 이후 감사가 없었다. 스키마 5는 준비 실패 행을 별도 표에 기록한다. 기존 초기화·재개 감사는 공개 DB 작업 사건만 참조하므로 해당 표에 최종 검토 사건이나 준비 사건을 만들어 넣지 않는다. 같은 보호된 비공개 쓰기 트랜잭션·등록 확인·준비 ID 식을 재사용한다. 호출자는 실패한 트랜잭션을 종료한 뒤 확인된 맥락과 고정 `ApprovalCandidateError`를 전달한다. 이미 열린 관리 트랜잭션의 재진입은 거부한다. 저장 중의 잠금·다른 SQLite 오류는 호출자에게 전달한다. [저장 경계](../../src/base_harness/approval_candidate_store.py) · [비공개 스키마](../../src/base_harness/approval_initialization.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 집중 시험 6건과 관련 회귀 670건이 통과했다. 실제 Markdown 검증 실패로 준비 트랜잭션을 롤백한 뒤 별도 감사가 한 건만 남는지 확인했다. 입력·사건·오류가 달라지면 분리되며, 별도 프로세스가 잡은 쓰기 잠금은 `SQLITE_BUSY`로 전달되어 행이 생기지 않았다. 잠금 해제 후 같은 키로 한 건을 기록했다. 감사 커밋 전 강제 종료에서는 행이 없었고, 커밋 직후 응답 없이 종료한 경우에는 원 행을 재사용했다. 후보·등록·기존 감사와 공개 DB 바이트를 보존했으며, 없는 비공개 DB에 감사 파일을 생성하지 않았다. Ruff와 `git diff --check`가 통과했다. [합성 SQLite 시험](../../tests/test_approval_candidate.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_candidate.py -k preparation_failure
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_candidate.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/approval_candidate_store.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py
git diff --check
```

권위 있는 최종 검토·마감과 상태 전이, 준비 실패의 운영 재개 경로, 공개 예약·게시 및 운영 실행은 후속이다. 저장 장치 I/O 장애 주입, 다른 SQLite 환경·전체 스위트와 이번 변경의 독립 Claude 검토는 미검증이다.

Claude는 `2ff157e`를 비차단 승인했다. 저수준 감사 함수는 호출자의 주장으로 동작해 이미 저장된 준비 ID에도 주장된 실패를 추가할 수 있었다. 자체적으로 준비 상태나 오류의 발생 출처를 입증하는 함수는 아니었다.

### 11월 27일 — 후보 준비와 실패 감사의 호출 트랜잭션

인수 기준은 비공개 쓰기 잠금 안에서 호출자의 고정 입력과 후보를 한 번 받고, 그 준비 저장에서 나온 고정 오류와 확인된 롤백에만 별도 실패 감사를 연결하는 것이다. 기존 등록 확인·준비 ID·후보 검증·감사 중복 제거를 재사용한다. 성공 재전송과 준비 트랜잭션 획득·커밋·정리 실패는 기존 저장 결과 또는 저장 오류를 따른다. 감사 저장도 실패하면 그 오류를 전달하면서 원래 준비 실패를 원인으로 보존한다. 합성 SQLite로 정상·거부·재전송·커밋 경계 중단·감사 잠금과 보호된 바이트를 대조한다. 호출자는 같은 비공개 잠금에서 준비 입력의 권위를 확인하고, 로컬 연결 함수는 최종 검토·마감·승인 상태를 생성하지 않는다. [승인 준비와 실패 감사](../engineering/settlement-approval-design.md#내부-후보-확정과-공개-게시)

기준 `2ff157e`에 `prepare_initial_approval_candidate()`를 추가했다. 호출자가 확인한 입력을 한 번 받아 실제 저장 연산에 전달한다. 입력 확정 콜백, 기존 후보 조회, 커밋 또는 연결 정리에서 나온 오류는 고정 오류와 같은 타입이어도 준비 실패로 기록하지 않는다. 확인된 준비 롤백만 기존 저수준 감사 경계에 연결한다. 감사 실패는 원래 준비 오류를 원인으로 갖는 저장 오류를 전달한다. 호출자가 별도로 사용하는 저수준 감사 API의 오류 출처 검증 한계는 그대로이며 연결 함수의 보장은 이 경계를 거친 호출에 적용된다. [로컬 트랜잭션 경계](../../src/base_harness/approval_candidate_store.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 집중 8건과 관련 회귀 678건이 통과했다. 정상 저장·성공 재전송에는 감사가 없었고, 실제 Markdown 검증 실패 후 별도 감사의 같은 키가 한 행으로 유지됐다. 확정 콜백의 주장된 오류와 완료되지 않은 롤백은 감사가 없었다. SQLite 커밋 전후의 결과 유실을 주입하고 두 지점에서 별도 프로세스를 강제 종료했다. 같은 고정 입력의 재전송에서 필요한 경우만 후보를 저장했고 이미 커밋된 후보는 원 기록을 반환했다. 감사 단계의 실제 SQLite 쓰기 잠금은 `SQLITE_BUSY`와 원 준비 오류를 전달했다. 잠금 해제 후 재전송, 비공개 등록과 공개 원본 보존을 확인했다. Ruff와 `git diff --check`가 통과했다. [합성 경계 시험](../../tests/test_approval_candidate.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_candidate.py -k prepare_boundary
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_candidate.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_candidate_store.py tests/test_approval_candidate.py
git diff --check
```

실제 최종 검토·권위 있는 마감·승인 상태 및 운영 호출, 디스크 I/O 장애, 다른 SQLite 환경과 전체 스위트, 이번 변경의 독립 Claude 검토는 미검증이다.

Claude는 `62d49c2`를 비차단 승인했다. 독립 검토에서 준비 호출이 겹치는 경우와 커밋 경계의 경합을 대조해 이미 저장된 후보의 재전송과 실제 준비 실패의 별도 감사를 확인했다.

### 11월 27일 — 비공개 최초 게시 시도 예약

인수 기준은 호출자가 같은 비공개 쓰기 잠금에서 권위 있는 정산 상태를 확인한 뒤 등록과 저장 후보에 결속된 최초 게시 예약을 한 건 기록하는 것이다. 실행·준비/결정 ID·리비전 0, 시도와 감사 ID, 실행별 증가 세대, 프로세스·호스트 부팅 ID와 단조 시각의 30초 만료를 보존한다. 동일 요청은 원래 저장값을 재사용한다. 다른 호출이 기존 미결 예약을 발견하면 대기 또는 복구 필요를 반환하며 만료나 부팅 변경만으로 인수·게시 완료를 선언하지 않는다. 정상·거부·동시 호출·커밋 전후 중단과 분리 복원에서 후보·등록·공개 바이트를 대조한다. 정산 권위를 저장할 생산자와 공개 쓰기·실행 권한 발급은 이 연산 밖에 있다. [예약과 복구 계약](../engineering/settlement-approval-design.md#게시-시도-예약과-감사-복구)

기준은 `62d49c2`다. 비공개 스키마 6과 활성 트랜잭션에 참여하는 최초 게시 예약·조회 연산을 추가했다. 실행별 미결 예약 한 건을 SQLite 부분 고유 인덱스로 제한한다. 호출자가 제공한 고정 요청 키의 재전송은 이미 저장한 시도·감사 쌍을 재사용한다. 할당 시 남아 있는 최대 쓰기 세대를 사용하고, 시도·감사 ID는 별도 불투명 값으로 발급한다. 소유자·부팅·단조 시계 값은 호출자가 확보한 값을 받아 보존한다. 만료된 기록과 이전 부팅의 기록은 인수 없이 복구 필요로 반환된다. 저장된 후보만으로 예약의 정산 권위를 입증할 수 없다. [저장 연산](../../src/base_harness/approval_publication_reservation.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 집중 시험 17건과 관련 회귀 695건이 통과했다. 후보·ID 불일치, 잘못된 시계 입력과 손상된 기록을 거부했다. 같은 요청과 경쟁 요청을 별도 SQLite 연결로 대조하고 미결 예약 한 건을 확인했다. 합성 종료 이력에서 증가 세대를 확인했으며, 실제 복구를 흉내 낸 저장 코드는 추가하지 않았다. 별도 프로세스에서 커밋 전후를 끊어 미커밋 부재와 커밋된 원 ID 재전송을 확인했다. 옮긴 닫힌 비공개 사본에서 예약과 후보를 복원하고 등록·기존 감사·공개 파일 바이트를 보존했다. Ruff와 `git diff --check`도 통과했다. [합성 저장 시험](../../tests/test_approval_publication_reservation.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_reservation.py
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/approval_publication_reservation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py
git diff --check
```

권위 있는 정산 상태의 실제 확인, 프로세스 생존과 부팅 식별자 생산자, 미결 인수·결과 확정·공개 쓰기와 감사 발행, 운영 연동은 후속이다. 실제 호스트 재부팅·라이브 백업·다른 SQLite 환경과 전체 스위트, 이번 변경의 독립 Claude 검토는 미검증이다.

Claude는 `7df7c35`를 비차단 승인했다. 현 `resolved` 표식에는 공개 성공과 미커밋 중단을 구분하는 값이 없으므로, 해소된 행 뒤 새 최초 예약이 가능한 것은 현재 저장 단위의 범위다. 결과 확정 단계는 검증된 게시 성공 뒤 새로운 최초 예약을 차단해야 한다.

### 11월 27일 — 미결 최초 예약의 비공개 인수

인수 기준은 같은 부팅에서 유효한 예약을 유지하고, 만료 또는 부팅 변경과 이전 소유자의 쓰기 불가 확인이 모두 충족될 때만 같은 시도·감사 ID에 새 실행별 세대와 소유자·30초 만료를 기록하는 것이다. 호출자는 같은 비공개 쓰기 잠금 안에서 프로세스·호스트의 권위 있는 확인을 제공한다. 인수 뒤 예약은 공개 결과 확인 대기로 남으며 공개 성공 또는 미커밋을 확정하지 않는다. 같은 입력 재전송은 동일 기록이고, 경쟁 호출·낡은 세대·변경된 입력은 기존 소유를 교체하지 못한다. 합성 SQLite에서 커밋 전후 중단, 분리 복원과 후보·등록·공개 파일 보존을 확인한다. 공개 결과 확인, 해소 결과 기록, 실제 재시도의 새 ID 쌍 및 게시 성공 뒤 최초 예약 차단은 후속이다. [예약 복구 계약](../engineering/settlement-approval-design.md#게시-시도-예약과-감사-복구)

기준 `7df7c35`에 비공개 스키마 7과 인수 연산을 추가했다. 인수는 잠금 안에서 예약의 후보·시도·감사·이전 세대를 확인한다. 유효한 예약에는 쓰기 불가 확인을 요청하지 않는다. 확인 못한 소유는 유지한다. 실제 인수에서는 확인 직후 시각으로 만료를 정하고, 새 소유자·세대와 인수 이력을 같은 저장점에서 기록한다. 이후 같은 키 재전송에도 공개 확인 대기가 드러난다. 공개 상태를 조사하거나 결과를 확정하는 동작은 이 연산에 없다. [비공개 저장 경계](../../src/base_harness/approval_publication_reservation.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0의 합성 SQLite에서 예약·인수 시험 29건과 관련 회귀 707건이 통과했다. 만료 직전과 정확한 만료 시각, 부팅 변경, 이전 소유자의 쓰기 불가 확인 여부, 두 작성자의 동일 키·별도 키 경합과 이전 세대 재사용을 대조했다. 인수 이력 저장 실패를 주입해 기존 소유·세대가 복원되는지 확인했다. 커밋 전후 별도 프로세스 중단 및 분리 복원에서 시도·감사 ID와 공개 확인 대기가 유지됐고 후보·등록·공개 DB는 보존됐다. 내부 저장점 롤백 뒤 외부 트랜잭션을 커밋한 시험에서는 SQLite 헤더의 변경 카운터가 증가할 수 있다. 보호 대상의 논리 행과 공개 파일 원문을 비교했다. Ruff와 `git diff --check`가 통과했다. [합성 시험](../../tests/test_approval_publication_reservation.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_reservation.py
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/approval_publication_reservation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py
git diff --check
```

권위 있는 소유자 생존 판별과 실제 호스트 복원, 공개 결과 확인·해소, 게시 성공 이후 최초 예약 차단, 새 쓰기 시도·권한·운영 연동은 후속이다. 전체 스위트, 다른 SQLite 환경과 이번 변경의 독립 Claude 검토는 미검증이다.

Claude는 `2e12557`을 비차단 승인했다. 인수에서 이전 소유자가 실제로 쓰지 못하는 상태인지 확인하는 책임은 호출자에게 있다. 저장된 새 세대는 그 확인을 대신하지 않는다.

### 11월 27일 — 인수 예약의 공개 최초 게시 결과 확인

인수 기준은 미결 공개 확인 대기의 같은 시도·감사 쌍·소유자·현재 세대와 만료를 확인하고, 같은 안정 스냅샷에서 등록된 공개 파일과 최초 후보를 대조하는 것이다. 빈 기준이 완전하면 미게시, 실제 종료 기록 리비전 0의 메타데이터·두 BLOB·정규 결정·마감·선택 거래가 후보와 같으면 일치로 반환한다. 정상 정정이 이어진 경우에도 최초 번호를 비교한다. 정상으로 검증된 다른 최초 결정은 경합, 손상은 기존 메타데이터·투영·Markdown 순서의 오류에 따르며 WAL 변경은 기존 일시 오류다. 읽기 종료 전 만료를 재확인하고, 비공개 쓰기 경계를 유지해 경쟁 인수가 검사 사이에 세대를 바꾸지 못하도록 한다. 분리 복원·동시 요청에서 공개 원본·예약·감사를 대조한다. 읽기의 결과는 이후 확정에 사용할 관찰값이며 예약 해소·감사·권한·공개 쓰기는 후속이다. [공개 복구 계약](../engineering/settlement-approval-design.md#게시-시도-예약과-감사-복구) · [공통 오류 순서](../engineering/settlement-publication-design.md#거부와-실패-감사)

기준은 `2e12557`이다. `confirm_initial_approval_publication()`은 기존 비공개 등록·후보 복원 및 소유 파일의 원본 WAL과 안정 스냅샷 검사를 재사용한다. 같은 최초 결정의 보고서·메타데이터 바이트 차이는 메타데이터 오류이고 결정 본문·마감·거래의 공개 열 및 바이트 차이는 투영 오류다. 다른 최초 결정에는 공개 자체 검사를 통과한 뒤 경합을 적용한다. 공개 확인 결과는 저장하지 않으며 비공개 잠금이 해제된 뒤의 권위를 보증하지 않는다. 분리한 공개 사본에서는 동일한 스냅샷 검증을 수행할 수 있고, 운영 소유 경계에서는 다른 inode의 대체 사본을 거부한다. [공개 스냅샷](../../src/base_harness/approval_initialization.py) · [확인 연산](../../src/base_harness/approval_publication_reservation.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 합성 SQLite 집중 시험 21건과 관련 회귀 728건이 통과했다. 같은 최초, 정상 정정 뒤 같은 최초, 다른 유효 최초, 빈 기준과 미연결 행을 대조했다. 자체 해시를 맞춘 보고서·메타데이터와 같은 의미의 재인코딩 거래·결정도 후보와 달라 거부했다. 검사 도중 WAL 변경과 만료·대기 중 인수를 주입해 낡은 판정이 반환되지 않는지 확인했다. 동시 조회, 닫힌 비공개 분리 사본, 공개 원문 분리 복원과 대체 inode 거부 및 등록·예약·기존 감사·공개 바이트 보존을 확인했다. Ruff와 `git diff --check`가 통과했다. [합성 복구 시험](../../tests/test_approval_publication_confirmation.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_confirmation.py
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_confirmation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/approval_publication_reservation.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_candidate.py
git diff --check
```

예약 해소·감사 저장, 정정의 비공개 요청 대응, 게시 성공 뒤 새 최초 예약 차단, 실제 쓰기 권한과 운영 연동은 후속이다. 전체 스위트, 다른 SQLite 환경과 이번 변경의 독립 Claude 검토는 미검증이다.

Claude는 `515aaf6`을 비차단 승인했다. 만료된 임대로 같은 `expected`를 다시 제출해도 임대는 회복되지 않으며, 호출자는 소유 확인을 거쳐 재인수한 뒤 새 세대로 확인해야 한다.

### 11월 27일 — 검증된 최초 게시 성공의 비공개 확정

인수 기준은 현재 미결 확인 대기의 후보·시도/감사 ID·세대·소유자·부팅·기한과 같은 트랜잭션에서 새로 검증한 공개 리비전 0이 일치할 때만 성공을 저장하는 것이다. 기존 성공의 동일 재전송은 보관된 결과를 반환하고 새 최초 예약을 차단한다. 미게시·불일치·일시 경합·기한 또는 세대 변경은 성공을 남기지 않는다. 성공 기록에는 실패 감사가 추가되지 않으며 기존 감사와 등록·후보·공개 원문을 보존한다. 합성 SQLite로 경쟁 확정, 커밋 전후 중단, 분리 복원과 재전송을 확인한다. 실제 정산 상태 및 공개 쓰기 권한은 이 단계에서 생성하지 않는다. [예약 복구와 감사](../engineering/settlement-approval-design.md#게시-시도-예약과-감사-복구)

기준은 `515aaf6`이다. 기존 비공개 잠금, 예약·후보 복원, 공개 파일 검증과 기한 확인을 재사용했다. 확정 함수는 호출자의 이전 공개 관찰을 입력으로 받지 않는다. 공개 파일의 최종 검사까지 같은 비공개 트랜잭션을 유지하고, 기한 재확인 뒤에만 변경을 커밋한다. 스키마 8은 검증된 최초 성공과 기존 해소 상태를 구분한다. 같은 요청의 확정 재전송은 기존 성공을 반환한다. SQLite 부분 고유 인덱스로 실행당 성공 한 건을 제한하고 예약 진입점에서 새 최초를 차단한다. [비공개 확정 경계](../../src/base_harness/approval_publication_reservation.py)

Linux x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 집중 시험 11건과 관련 회귀 739건이 통과했다. 정상 최초·정정 후 최초, 미게시·공개 손상·다른 정상 최초, 만료와 이전 세대를 대조했다. 비공개 성공을 쓰는 중 경쟁자가 공개 WAL 또는 inode를 바꿨을 때 성공이 롤백됐다. 두 작성자의 동시 확정, 커밋 전후 별도 프로세스 중단, 분리 사본의 동일 결과와 새 최초 차단을 확인했다. 기존 감사·등록·후보·공개 파일 바이트를 보존했다. Ruff와 `git diff --check`가 통과했다. [합성 SQLite 시험](../../tests/test_approval_publication_finalization.py)

```sh
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_finalization.py
.venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_initialization.py \
  src/base_harness/approval_publication_reservation.py tests/test_approval_publication_finalization.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py
git diff --check
```

권위 있는 정산 상태 전이, 미게시·실패 결과 확정, 공개 쓰기와 권한·운영 연결은 후속이다. 정상 쓰기 상대는 기존 비공개 잠금 순서를 준수해야 하며 두 DB의 커밋 원자성은 보장하지 않는다. 다른 SQLite 환경, 전체 스위트와 이번 변경의 독립 Claude 검토는 미검증이다.

Claude는 `343e742`를 비차단 승인했다. 동일 성공 요청에서 반환하는 값은 당시 확인 후 커밋한 과거 결과다. 현재 공개 파일을 다시 검증한 응답이라는 의미는 없다.

### 11월 27일 — 인수 예약의 미게시·안정 실패 확정

인수 기준은 같은 비공개 잠금의 현재 소유자·부팅·세대·기한과 새 안정 공개 스냅샷으로 확정 결과를 결정하는 것이다. 유효한 빈 기준은 미커밋 중단으로 확정해 같은 고정 후보의 명시적 새 요청에만 다음 세대와 새 시도·감사 쌍을 할당할 수 있다. 안정된 경합·손상의 고정 코드는 예약된 시도·감사 쌍에 한 건 저장하고 새 최초 쓰기를 차단한다. 기존 감사와 모순되는 재기록은 원 감사와 예약을 보존한다. 일시 잠금·WAL 변화·소유 확인 불가·만료·낡은 세대 및 검사 뒤 바뀐 공개 파일에는 결과를 확정하지 않는다. 과거 실패 관찰만으로 새 성공을 덮을 수 없다. 합성 SQLite로 재전송·경쟁·커밋 전후 중단·분리 복원과 후보·등록·공개 원본 보존을 확인한다. [예약 복구 명세](../engineering/settlement-approval-design.md#게시-시도-예약과-감사-복구)

스키마 9에서 미게시 확정과 안정 실패를 구분한다. 게시 실패는 기존 비공개 `approval_audit`에 예약의 실행·시도·감사 ID를 연결해 기록한다. 이전 초기화·재개 감사 행과 사건 외래 키를 이행 시 보존한다. 기존 코드와 모순되는 감사 재기록은 충돌을 반환한다. 같은 입력의 확정 재전송은 당시 결과를 반환하며 공개 스냅샷을 다시 보지 않는다. 결과를 알 수 없는 구 스키마의 종료 예약은 새 최초 시도의 근거로 사용하지 않는다.

기준 `343e742` 소스에 새 분리 복원 시험을 실행하면 기존 거부가 저장되지 않아 분리된 공개 경로를 다시 열다 실패한다. 수정 후 동시 호출과 분리 복원에서 같은 오류와 감사 한 건을 재전송한다. 커밋 직전 강제 종료에서는 예약 변경과 감사가 함께 롤백됐고 직후에는 둘 다 복원됐다. 빈 기준 확인 뒤 정상 커밋이 생긴 경우에는 성공으로 확정했고, 검사 도중 WAL에 정상 커밋이 추가되면 일시 오류로 롤백한 뒤 같은 세대의 재시도에서 성공했다. 고정 코드 네 가지, 기존 감사 보존, 미게시 뒤 신세대, 만료·구세대·외부 SQLite 잠금, 원본 DB·사이드카 바이트 및 고정 후보·등록 보존도 확인했다. Python 3.12.14 및 SQLite 3.53.1의 로컬 합성 입력에서 관련 시험 758건 통과.

```sh
baseline_dir=$(mktemp -d)
git archive 343e742 src | tar -x -C "$baseline_dir"
PYTHONPATH="$baseline_dir/src" .venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  'tests/test_approval_publication_finalization.py::test_initial_finalization_serializes_and_replays_from_detached_private_db[rejected]'
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/approval_{initialization,publication_reservation}.py \
  tests/test_approval_{initialization,candidate,publication_reservation,publication_finalization}.py
git diff --check
```

권위 있는 정산 상태 전이, 실제 게시기·정정기의 공개 쓰기와 감사 연결, 호출자의 이전 소유자 쓰기 차단, 두 DB 사이 원자성, 다른 SQLite 환경과 전체 테스트 스위트는 이번 검증 범위 밖이다. 이 변경의 독립 Claude 검토는 대기 중이다.

Claude는 `1761d44`를 비차단 승인했다. 최초 결과 확정에서 `rejected` 반환과 함께 `reservation.state == "pending"`이면 귀속 검사를 통과하지 못했거나 스냅샷이 더 이상 유효하지 않아 결과와 실패 감사를 확정하지 않은 것이다. 저장된 안정 실패의 재전송은 `resolved`와 함께 반환된다.

### 11월 27일 — 승인 최초 후보의 공개 트랜잭션

인수 기준은 기존 등록과 저장 후보, 이미 커밋한 최초 예약, 실제 소유자·부팅·현재 세대·기한을 같은 비공개 쓰기 잠금에서 확인하는 것이다. 아직 구현되지 않은 권위 있는 정산 확정은 잠금 안에서 호출자가 확인할 전제로 둔다. 공개 잠금은 비공개 잠금 다음에 획득하며 합계 1초 대기 한도를 공유한다. 공개 쓰기 잠금에서 원본 귀속·WAL·초기화 입력 및 빈 헤드·결정·규정 표를 다시 확인한다. 같은 후보의 기게시 결과는 최초 원문과 선택 거래를 대조해 반환하고 다른 유효 결정은 충돌로, 손상은 기존 우선순위의 고정 코드로 처리한다. 복구 확인 대기인 예약으로 미게시 파일을 쓰지 않는다. 미게시 확정 뒤 새 시도도 공개 상태를 다시 읽는다. 결정·마감·선택 거래·메타데이터와 두 보고서·헤드는 고정 입력을 저장하고 직전 대조를 거쳐 원자적으로 커밋한다. 실패와 중단에는 공개 부분 쓰기가 없으며 커밋 후 재전송에서 보호된 원문·거래의 분리 복원을 검증한다. 비공개 결과·실패 감사 확정과 운영 실행은 이 공개 쓰기 트랜잭션의 호출자 경계에 남긴다. [공통 게시 검사 순서](../engineering/settlement-publication-design.md#검증쓰기커밋-확인-순서)

합성 공개 쓰기는 `approval_publication.py`의 내부 연산과 비공개 쓰기 경계에 추가했다. `approval_initialization.py`의 파일 귀속·공개 스냅샷 검증을 재사용하고, `approval_publication_reservation.py`의 현재 예약·후보를 대조한다. `run_db.py`는 검증한 보고서 원문의 저장과 실행·기대 헤드를 조건으로 한 포인터 갱신을 맡는다. 기존 v2 쓰기 진입점은 기존 계약을 따른다.

고정 빈 선택과 두 선택 거래의 최초 게시, 최초 결과 재전송, 분리한 닫힌 SQLite의 메타데이터·두 보고서·결정·마감·거래 바이트와 참조 순서를 확인했다. 미게시 확정 뒤 새 예약의 공개 상태가 빈 기준이면 최초 게시했고, 그 사이 같은 게시가 있으면 재전송했으며, 미연결 리비전이면 거부했다. 소유자·부팅·세대·기한·파일 교체와 사이드카를 검증했다. 비공개와 공개 잠금이 하나의 1초 대기 한도를 공유하는지 확인했다. 공개 커밋 직전 실패·강제 종료는 공개 부분 행을 남기지 않았고, 커밋 직후 중단은 같은 예약으로 기존 게시를 확인했다. 동시 동일 요청도 한 호출만 새로 커밋했다. 비공개 후보·등록·기존 감사와 거부 대상 파일 바이트를 보존했다.

Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 26건을 포함한 관련 시험 784건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication.py tests/test_approval_publication_finalization.py \
  tests/test_approval_publication_confirmation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_initialization,approval_publication,approval_publication_reservation,run_db}.py \
  tests/test_approval_publication.py
git diff --check
```

권위 있는 정산 확정 연결, 성공·실패 이후의 비공개 상태 및 감사 연동, 정정·종료 이벤트 게시, 운영 권한·대상·제공자 연결, 두 DB 사이의 원자성, 다른 SQLite 환경과 전체 스위트는 미검증이다. 구현은 독립 Claude 검토 대기 상태다.

Claude는 `3a0c41c`를 비차단 승인했다. 독립 검토는 다중 프로세스 호출, 커밋 경계 중단 및 원래 저장소와 분리한 복원을 합성 SQLite에서 확인했다.

### 11월 27일 — 현재 소유자의 최초 게시 성공 확정

인수 기준은 공개 게시 또는 같은 후보 재전송 뒤 별도 비공개 쓰기 트랜잭션에서 등록·고정 후보·시도와 감사 ID·현재 소유자·부팅·세대·기한을 확인하는 것이다. 공개 반환 객체 대신 새 안정 스냅샷을 확인해 같은 최초 후보만 성공으로 확정한다. 미게시·손상·파일 변경·WAL 경합·만료·인수에는 새 성공·실패 감사가 없어야 한다. 이미 완료한 같은 사건은 과거 저장 결과를 재전송한다. 현재 소유자의 성공 전용 처리와 인수자의 복구 결과 확정을 각각 확인한다. 공개 응답 유실과 비공개 커밋 전후 강제 중단, 동시 재전송에서 같은 예약·공개 원문과 감사 보존을 합성 SQLite로 대조한다. [예약과 감사 복구](../engineering/settlement-approval-design.md#게시-시도-예약과-감사-복구)

현재 소유자 확정은 기존 공개 트랜잭션 범위가 끝난 뒤 새로운 비공개 쓰기 트랜잭션에 들어간다. 기존 확정기와 같은 공개 읽기 검증 및 조건부 상태 저장을 사용하고, 예약의 인수 이력으로 현재 소유자와 인수자 경계를 구분한다. 비공개 스키마 9의 `resolved/published`를 재사용했다. 실패 확정과 실패 감사 추가는 인수 복구 경계에 유지했다.

새 최초 게시와 공개 재전송 뒤의 동시 호출, 동일 사건의 과거 결과 반환, 공개 커밋 직후 응답 유실, 비공개 커밋 전후 강제 종료와 분리 복원을 확인했다. 임대 만료·세대 인수·다른 식별자·SQLite 잠금·파일 교체·메타데이터 불일치·검사 중 WAL 변경에서는 성공이나 실패 감사가 추가되지 않았다. 공개 결정·보고서·거래 바이트와 비공개 후보·등록·기존 감사를 보존했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 11건을 포함한 관련 시험 795건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_completion.py tests/test_approval_publication.py \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_publication,approval_publication_reservation}.py \
  tests/test_approval_publication_completion.py
git diff --check
```

권위 있는 정산 전이, 실제 프로세스·호스트의 소유 확인, 정정·종료 이벤트 및 운영 실행 연결, 두 DB의 커밋 원자성, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `2ddcfe0`를 비차단 승인했다. 현재 소유자 확인에서 `rejected` 또는 `unpublished`와 `reservation.state == "pending"`을 받으면 미확정이다. 이 반환으로 실패 감사를 생성하거나 새 시도를 예약할 수 없다.

### 11월 27일 — 최초 공개 게시 롤백과 실패 감사 연결

인수 기준은 예약된 실제 공개 쓰기 진입에서 검증한 고정 오류와 확인된 SQLite 롤백으로만 감사를 시작하는 것이다. 공개와 비공개 쓰기 잠금을 해제한 뒤 별도 비공개 트랜잭션에서 현재 소유자·시도·세대·기한 및 새 공개 스냅샷을 대조한다. 같은 후보의 성공이 있으면 기존 성공 확정을 재사용한다. 불명확한 커밋·임대 변경·경합·파일 귀속 변경에는 새 실패 감사를 남기지 않는다. 감사 한 건을 예약 쌍에 남기되 실패 예약 해소는 기존 인수 복구가 맡는다. 실제 실패·성공·재전송·동시 기록·커밋 전후 중단·감사 잠금과 원본 보존을 합성 SQLite로 대조한다.

실패 감사는 실제 공개 쓰기 잠금 안에서 나온 고정 오류와 완료된 롤백을 내부에서 전달받는다. 쓰기 전 검증 실패는 같은 오류가 다시 관찰돼야 하며, 쓰기 단계 실패는 유효한 미게시 상태가 복구돼야 한다. 기존 감사 삽입 및 단일성 검사와 성공 확정을 재사용했다. 같은 사건의 실패 재전송은 기록된 코드를 반환하며 예약 해소는 인수자가 맡는다.

공개 DML 후 검증 실패의 전체 롤백, 미연결 리비전과 다른 유효 게시의 고정 코드, 두 공개 롤백 뒤 동시에 요청한 감사 한 건, 인수 후의 감사 재사용을 확인했다. 감사 커밋 전후 강제 중단, 감사 잠금과 원래 오류 연결, 공개 커밋 응답 및 롤백 응답 유실, 잠금 경합, 감사 직전의 소유권·파일 교체와 동일 후보 커밋을 대조했다. 보호된 공개 원본과 비공개 후보·등록·기존 감사를 보존했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 13건을 포함한 관련 시험 808건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_failure_audit.py tests/test_approval_publication_completion.py \
  tests/test_approval_publication.py tests/test_approval_publication_finalization.py \
  tests/test_approval_publication_confirmation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_approval_traffic_read.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_publication,approval_publication_reservation}.py \
  tests/test_approval_publication_failure_audit.py
git diff --check
```

권위 있는 정산 확인의 실제 구현, 운영 대상·실행기·권한 연동, 정정과 종료 이벤트, 합성 시험에 포함하지 않은 시스템·I/O 장애, 두 DB 커밋의 원자성, 다른 SQLite 환경과 전체 스위트는 미검증이다. 독립 Claude 검토 대기 상태다.

Claude는 `f9426da`를 독립 승인했다. 공개 롤백 또는 커밋과 비공개 감사 커밋은 서로 다른 SQLite 경계다. 공개 오류가 확인돼도 비공개 감사 기록은 실패하거나 유실될 수 있으며, 사이에 동일 후보가 커밋되면 새 공개 관찰을 근거로 성공을 확정한다.

### 11월 27일 — 정정 후보의 비공개 저장과 복원

인수 기준은 인증 주체·정산 원본 확인을 호출자 전제로 두고 이미 등록된 승인 실행의 소유 공개 DB에서 안정된 현재 부모를 읽는 것이다. 요청 ID·주체·정규 요청 바이트, 고정 nonce와 메모 해시, 부모·결정 ID·대상 리비전 및 두 보고서 원문과 선택 거래를 결속한다. 공개 부모가 달성 상태이고 보존 대상 판단 근거·참조가 그대로인 하향 정정만 준비한다. 같은 요청과 고정 후보는 원 준비를 반환하며 상이 입력은 `decision_conflict`다. 호출자 롤백·거부는 후보나 공개 행에 영향을 주지 않는다. 분리 비공개 복원에서 고정 원문·참조와 부모를 대조하고 기존 최초 후보와 v2 경로를 유지한다. 공개 정정 쓰기와 첫 정정 게시 예약의 연결은 별도다.

비공개 스키마 10은 최초 후보와 예약·감사를 보존하며 정정 요청별 준비 결과를 추가한다. 공개 부모 이력·거래 검증과 공통 후보 검증을 재사용했다. 준비 중 쓰는 행은 비공개 요청과 후보에 한정된다. 저장된 체크섬은 손상 탐지에 사용하며 별도 원본 인증이나 두 DB 사이의 원자성을 제공하지 않는다.

합성 SQLite에서 빈 선택과 고정 거래가 있는 정정, 공개 헤드가 이동한 뒤의 동일 요청 재전송, 상이 주체·메모·nonce·후보·등록의 충돌을 확인했다. 다른 부모·리비전·강등된 부모, 변형된 판단 근거와 거래 열, 메모 해시와 요청 식별자 불일치는 거부했다. 스키마 9 이행과 호출자 롤백, 경쟁 WAL 변경의 미저장 및 재시도, 닫힌 비공개 파일의 분리 복원에서 부모 JSON·결정·두 보고서·메타데이터·거래 원문을 고정값에 대조했다. 공개 바이트와 최초 후보를 보존했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 22건을 포함한 관련 시험 830건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_store.py tests/test_approval_publication_failure_audit.py \
  tests/test_approval_publication_completion.py tests/test_approval_publication.py \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_initialization,approval_candidate_store,approval_correction_store}.py \
  tests/test_approval_{correction_store,candidate,initialization,publication_finalization,publication_reservation}.py
git diff --check
```

실제 운영자의 인증·권한, 권위 있는 정산 원본, 정정의 첫 예약·요청 감사 및 공개 쓰기, 대상·실행기 연결, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `55cceb9`를 조건부 승인했다. 동일 고정 비공개 메모를 JSON의 새 필드, Markdown 본문, 메타데이터에 추가하고 해당 해시를 갱신해도 비공개 저장과 복원에서 통과했다.

### 11월 27일 — 정정 후보의 비공개 메모 투영 차단

인수 기준은 실제 공개 부모의 JSON·Markdown·메타데이터로부터 정정의 허용 변경만 대조하는 것이다. 결정과 승인된 정정 정보, 리비전·생성 시각·파생 판정 필드를 갱신하고, 나머지 내용은 부모의 공개 값을 보존한다. 새 Markdown 정정 영역에는 정해진 공개 필드만 둔다. 해시가 일치해도 새 임의 내용은 거부하고, 부모에 이미 공개된 같은 문자열 및 정상 인코딩은 허용한다. 저장·복원·동일 요청 재전송으로 수락되지 않은 후보가 넘어가지 않아야 한다. 과거 후보의 검증 근거가 부족하면 원 행을 보존하고 안전한 부모 증거로 재검증한다. 공개 쓰기·예약은 후속이다.

부모의 실제 세 공개 원문을 보관하고 저장·복원·재전송에서 허용 변경을 검증한다. JSON과 메타데이터는 구조를 대조하며 Markdown은 상속 본문과 지정 헤더 및 공개 정정 필드를 대조한다. 이 방식은 부모의 기존 공개 확장, UTF-8과 JSON 이스케이프, Markdown의 CRLF와 LF를 유지한다. 비공개 스키마 10에서 만든 후보는 원래 행을 유지하며 실제 공개 부모를 다시 대조한 같은 요청만 검증 근거를 보강할 수 있다. 이미 새 스키마에 있는 행도 후보·부모 투영을 다시 검사한다.

기준 `55cceb9`에서는 고정 메모를 넣고 해시를 다시 계산한 거부 시험 6건이 모두 실패했다. 수정 후 JSON UTF-8·이스케이프, Markdown 본문·문자 참조, 메타데이터 확장·시각 구분자 유출을 거부했다. 짧은 메모와 기존 공개 문구 대조군은 허용했다. 구 행의 거부·정상 재검증, 해시를 다시 계산한 신 스키마 행의 복원·재전송 거부 및 원본 바이트 보존도 확인했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 13건을 포함한 관련 시험 843건과 Ruff를 통과했다.

```sh
baseline_dir=$(mktemp -d)
git archive 55cceb9 src | tar -x -C "$baseline_dir"
PYTHONPATH="$baseline_dir/src" .venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_projection.py -k rehashed_leak
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_projection.py tests/test_approval_correction_store.py \
  tests/test_approval_publication_failure_audit.py tests/test_approval_publication_completion.py \
  tests/test_approval_publication.py tests/test_approval_publication_finalization.py \
  tests/test_approval_publication_confirmation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_v2_write_guard.py tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_retrospective_accounting.py tests/test_objective_settlement.py \
  tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_correction_store,approval_initialization,report/publication_markdown}.py \
  tests/test_approval_{correction_projection,correction_store,candidate,initialization,publication_finalization,publication_reservation}.py
git diff --check
```

이미 공개된 과거 리비전의 수정, 모든 가능한 바이트 은닉 기법, 공개 정정 쓰기·예약, 운영 연동, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 변경의 Claude 독립 재검토는 대기 중이다.

Claude는 `693530f`를 재검토해 저장 경계의 메모 유입 지적이 해소됐다고 확인했다. 부모 공개 값이 이미 포함한 같은 문구는 보존하며 Markdown의 LF·CRLF를 허용한다. 이 비교는 정상 공백과 줄바꿈을 보존하는 계약으로, 모든 바이트 은닉 가능성을 판정하지 않는다.

### 11월 27일 — 정정 준비·요청 감사·첫 예약의 단일 비공개 커밋

인수 기준은 먼저 등록된 실행·인증 주체·요청 ID·부모와 대상 리비전을 검증된 저장 후보에 결속하는 것이다. 첫 예약은 같은 비공개 쓰기 잠금에서 검증된 복원과 현재 공개 헤드 확인을 통과해야 한다. 요청 본문·해시·nonce의 비공개 감사와 새 세대·시도·실패 감사 ID를 후보와 함께 커밋한다. 같은 요청은 동일한 예약을 반환하고 상이 입력은 충돌로 거부한다. 실행당 최초·정정 미결 예약은 한 건이며, 만료된 예약을 새 요청이 대체할 수 없다. 준비·감사·예약 중 실패하거나 호출자가 롤백하면 부분 저장이 없다. 커밋 전후 중단, 경합 및 분리 복원에서 고정 원문과 공개 DB 불변을 확인한다. 실제 인증·역할은 호출자의 전제이며 공개 정정 쓰기와 인수·해소는 후속이다.

정정 요청 감사 이벤트는 이미 비공개에 있는 주체·정규 요청 본문·해시·nonce를 참조한다. 첫 예약은 검증된 후보 지문·부모·대상 리비전을 담고 두 종류의 미결 예약을 같은 잠금에서 확인한다. 기존 최초 예약의 최대 세대를 이어 사용한다. 정정 후보의 고정 원문은 복원에서 다시 검사된다. 첫 예약과 감사 삽입에 실패하면 준비도 저장점으로 롤백된다. 호출자가 오류를 처리해 바깥 트랜잭션을 커밋할 때 SQLite 비공개 헤더의 변경 카운터가 움직일 수 있다. 보호한 계약은 비공개 부분 행이 남지 않고 공개 파일이 바뀌지 않는 것이다.

합성 시험에서 같은 요청의 분리 복원·재전송, 다른 주체의 충돌, 동시 요청 한 건, 만료·부팅 변경 및 최초 미결 예약의 차단을 확인했다. 저장 후보 없이 공통 검증만 통과한 입력과 부모 근거 없는 구 후보는 예약되지 않았다. 이미 저장한 후보도 현재 헤드가 이동하면 거부됐다. 준비 뒤 예약·감사 삽입 장애 및 호출자 롤백, 비공개 커밋 전후 강제 중단에서 세 행이 함께 복구됐다. 메모·주체·nonce는 비공개에 남았고 공개 DB 바이트는 보존됐다. Python 3.12.14 및 SQLite 3.53.1의 신규 시험 12건을 포함한 관련 시험 855건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_reservation.py tests/test_approval_correction_projection.py \
  tests/test_approval_correction_store.py tests/test_approval_publication_failure_audit.py \
  tests/test_approval_publication_completion.py tests/test_approval_publication.py \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_initialization,approval_publication_reservation,approval_correction_reservation}.py \
  tests/test_approval_{candidate,initialization,publication_reservation,publication_finalization,correction_store,correction_projection,correction_reservation}.py
git diff --check
```

실제 운영자 인증·권한, 정정 거부 감사와 예약 인수·해소, 공개 정정 쓰기와 운영 실행, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `9bdd621`을 승인했다. `UNIQUE(run)`이 보호하는 미결 정정 예약은 해소되기 전까지 같은 실행의 다른 정정 요청을 대기시킨다. 만료나 부팅 변경만으로 새 요청이 예약되지는 않는다.

### 11월 27일 — 만료·이전 부팅의 정정 예약 인수

인수 기준은 기존 미결 예약과 검증된 후보·요청 감사가 일치하고, 같은 부팅의 유효 임대를 보호하며, 이전 소유자가 쓸 수 없음을 호출자가 확인하는 것이다. 인수는 같은 요청·부모·후보·시도 및 감사 ID를 보존하고 새로운 소유자·세대·임대와 공개 확인 대기만 기록한다. 인수 키 재전송은 같은 입력과 아직 현재인 인수 세대로 제한한다. 오래된 세대·다른 요청은 예약을 덮지 않는다. 동시 인수, 커밋 전후 중단과 분리 복원에서 기록 원자성·공개 원본·기존 감사를 확인한다. 공개 상태 확인·해소 및 실제 권한은 별도 단계다.

비공개 스키마 13은 소유 이전과 인수 이력·공개 확인 대기 표식을 한 저장점으로 기록한다. 최초 예약과 같은 임대 및 세대 계산을 재사용했다. 인수 키에는 원 예약 입력의 지문이 연결되며 대기 표식은 현재 세대의 인수 이력과 함께 검증된다. 미결 행은 유지하므로 `UNIQUE(run)`의 대기 계약이 계속 적용된다.

같은 부팅 만료 직전·정확한 만료 시각·다른 부팅, 이전 소유 확인 실패, 다중 요청의 동일·상이 인수 키와 오래된 세대, 인수 이력 누락을 대조했다. 인수 이력 저장 실패는 소유 변경을 롤백했고 커밋 전후 강제 종료와 분리 복원에서는 한 세대만 남았다. 비공개 후보·등록·요청 감사와 공개 DB 바이트는 보존됐다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 12건을 포함한 관련 시험 867건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_recovery.py tests/test_approval_correction_reservation.py \
  tests/test_approval_correction_projection.py tests/test_approval_correction_store.py \
  tests/test_approval_publication_failure_audit.py tests/test_approval_publication_completion.py \
  tests/test_approval_publication.py tests/test_approval_publication_finalization.py \
  tests/test_approval_publication_confirmation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_v2_write_guard.py tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_initialization,approval_publication_reservation,approval_correction_reservation}.py \
  tests/test_approval_{candidate,initialization,publication_reservation,publication_finalization,correction_store,correction_projection,correction_recovery}.py
git diff --check
```

실제 이전 소유자의 쓰기 불가 검증과 권한, 성공·미게시·실패 해소 뒤의 새 요청, 공개 쓰기와 운영 실행, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `65790c4`를 독립 승인했다.

### 11월 27일 — 인수한 정정 예약의 공개 결과 확인

인수 기준은 확인 대기인 현재 세대·소유자·부팅·요청·시도/감사 ID와 검증된 정정 후보를 같은 비공개 잠금에서 먼저 대조하는 것이다. 하나의 안정 공개 스냅샷에서 부모 이력과 고정 부모 원문, 대상 리비전의 두 보고서·메타데이터·결정·선택 거래를 확인한다. 부모만 유효하면 미게시, 같은 정정이면 일치, 다른 유효 정정은 충돌로 반환한다. 공개 내용 손상, 파일 귀속을 확인할 수 없는 경우, WAL 변경·만료와 오래된 소유자는 각각 기존 오류 계약을 따른다. 구 후보의 부모 검증 우회는 허용하지 않는다. 분리 복원과 원본·감사 보존을 확인하며 이 관찰에서 예약을 해소하지 않는다.

최초 공개 확인과 같은 파일 귀속·WAL 검사를 재사용했다. 공개 부모 이력과 후보의 고정 부모 원문을 같은 스냅샷에서 대조하며, 일치한 정정은 실제 메타데이터·두 BLOB·정규 결정·마감·거래 열 및 바이트를 검사한다. 미게시 반환은 유효한 부모만 남아 있다는 뜻이다. 소유 파일 미확인은 안정된 공개 손상과 구별한다.

합성 SQLite에서 일치·미게시·경합·손상, 메타데이터와 결정·거래의 별도 변형, 메모가 유입된 공개 사본, 구 후보 체크섬 재계산, 검사 중 WAL·inode 변경과 만료를 대조했다. 분리 비공개 복원은 등록된 공개 파일에서 동작했고 그 파일을 복제본으로 바꾸면 미확정이었다. 공개 원본과 비공개 후보·예약·감사는 보존됐다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 17건을 포함한 관련 시험 884건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_confirmation.py tests/test_approval_correction_recovery.py \
  tests/test_approval_correction_reservation.py tests/test_approval_correction_projection.py \
  tests/test_approval_correction_store.py tests/test_approval_publication_failure_audit.py \
  tests/test_approval_publication_completion.py tests/test_approval_publication.py \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_initialization,approval_publication_reservation,approval_correction_reservation,approval_correction_store}.py \
  tests/test_approval_correction_confirmation.py
git diff --check
```

예약 해소와 감사 커밋, 실제 운영자 권한·파일 재등록, 공개 쓰기·운영 실행, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `6898226`을 비차단 승인했다. 부모 결정 테이블 행은 기존 공개 이력의 JSON 의미 비교를 적용한다. 고정 부모 바이트 계약은 저장 당시 공개 부모의 JSON·Markdown·메타데이터 원문이며 부모 결정 행의 직렬화 공백은 별도의 고정 입력이 아니다. 대상 정정 결정 행은 후보의 정규 결정 바이트와 일치해야 한다. 따라서 부모 결정의 공백만 바뀌는 경우 기존 의미 비교를 유지한다.

### 11월 27일 — 인수한 정정 예약의 비공개 결과 확정

인수 기준은 현재 소유자·부팅·세대·예약 식별자와 새 안정 공개 스냅샷으로 결과를 다시 확인하는 것이다. 동일 게시의 성공은 기존 리비전을 기록하고, 유효한 부모만 남은 미게시 결과는 같은 고정 후보의 명시적 새 시도에만 재사용한다. 다른 유효 정정이나 안정된 손상은 예약 감사 ID의 단일 감사와 함께 거부를 커밋한다. 미확인·WAL 변경·만료·오래된 세대에서는 확정하지 않는다. 확정 뒤 다른 요청은 현재 부모의 정상 검증과 기존 권한 전제를 통과해야 한다. 동시 호출·중단·분리 복원과 공개 원본 및 비공개 후보 보존을 검증한다.

스키마 14는 미결 시도만 실행당 한 건으로 제한하고 확정 시도와 감사 이력을 보존한다. 같은 고정 후보의 명시적 미게시 재시도는 새 시도/감사 쌍과 세대를 받는다. 정정 거부 뒤에는 같은 부모의 고정 원문과 거래를 다시 확인하므로 기존 손상을 새 후보의 기준으로 삼을 수 없다. 기존 최초 실패 감사의 코드·단일성 저장기를 재사용했고, 같은 정정 성공·거부 재전송에는 과거 결과를 반환한다.

합성 SQLite에서 부모 결정 행 공백 허용, 공개 원문의 변경 거부, 새 공개 관찰로 이전 미게시 결과 갱신, 다른 정정·손상의 고정 오류와 감사 한 건을 확인했다. 동시 확정·임대 만료·세대 인수·WAL/소유 변경·강제 중단 전후 및 분리 복원을 대조했고 공개 원본과 후보·등록·기존 감사를 보존했다. `git archive 6898226 src tests`로 분리한 기존 코드가 만든 스키마 13의 인수 예약 및 초기화 감사도 새 저장기로 이행 후 외래 키와 미게시 확정을 확인했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 16건을 포함해 관련 시험 900건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_finalization.py tests/test_approval_correction_confirmation.py \
  tests/test_approval_correction_recovery.py tests/test_approval_correction_reservation.py \
  tests/test_approval_correction_projection.py tests/test_approval_correction_store.py \
  tests/test_approval_publication_failure_audit.py tests/test_approval_publication_completion.py \
  tests/test_approval_publication.py tests/test_approval_publication_finalization.py \
  tests/test_approval_publication_confirmation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_v2_write_guard.py tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_initialization,approval_publication_reservation,approval_correction_reservation}.py \
  tests/test_approval_{candidate,initialization,publication_reservation,publication_finalization,correction_store,correction_recovery,correction_finalization}.py
git diff --check
```

실제 권한과 운영 연동, 공개 정정 쓰기, 두 저장소 사이의 원자성, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `7856a80`을 비차단 승인했다. 미게시 확정 뒤 이전 소유자가 합의한 잠금 순서를 위반해 늦게 공개 커밋하면 새 준비의 현재 헤드 검사는 충돌을 반환한다. 저장소의 잠금 전제를 우회한 외부 작성 자체를 막는 보장은 없다.

### 11월 27일 — 내부 공개 정정 쓰기

인수 기준은 비공개→공개 잠금 순서와 합계 1초 대기 예산을 사용해 이미 커밋된 현재 정정 예약·소유자·세대·시도/감사와 부모에 결속된 후보를 검증하는 것이다. 공개 쓰기 잠금 안에서 기대 헤드를 확인하고 새 결정, 두 보고서·메타데이터, 헤드와 현재 결정을 한 번에 커밋한다. 최초 원문·거래·마감은 고정하며 같은 정정은 바이트 대조 뒤 재전송하고 다른 정정은 충돌로 거부한다. 만료·인수·미검증 후보·WAL 변경·중간 쓰기 실패와 커밋 전후 중단·동시 작성·분리 복원을 합성 SQLite에서 검증한다. 권한과 정산 확인은 호출 전제이며 운영 연결이나 비공개 결과 확정은 이번 단위에 포함하지 않는다.

최초 게시에서 파일 귀속 검사·잠금 순서·대기 예산과 보고서 삽입을 공통으로 사용했다. 정정은 비공개 쓰기 경계에서 검증된 미결 예약을 복원하고 공개 `BEGIN IMMEDIATE`로 들어간다. 인수 확인 대기나 오래된 세대는 쓰지 않는다. 정정 커밋 전 선택 거래·두 보고서·결정·마감과 부모 원문을 다시 대조하고, WAL 버전 변경을 확인한다.

합성 SQLite에서 새 정정과 동일 바이트 재전송, 다른 정정·부모 변조·정정 BLOB 변조 거부, 메모·nonce·주체 비공개, 최초 원문·거래·마감 보존을 확인했다. 동시 두 프로세스는 한 번 커밋하고 한 번 재전송했다. 공개 커밋 전후 강제 종료, 잠금 대기와 WAL 파일 시각 변경, 임대 만료 및 쓰기/검증 오류의 롤백, 명시적 미게시 재시도, 큰 보고서와 분리 복원도 대조했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 17건을 포함한 관련 시험 917건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_publication.py tests/test_approval_correction_finalization.py \
  tests/test_approval_correction_confirmation.py tests/test_approval_correction_recovery.py \
  tests/test_approval_correction_reservation.py tests/test_approval_correction_projection.py \
  tests/test_approval_correction_store.py tests/test_approval_publication_failure_audit.py \
  tests/test_approval_publication_completion.py tests/test_approval_publication.py \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_publication,approval_correction_publication}.py \
  tests/test_approval_correction_publication.py
git diff --check
```

실제 역할·정산 확인과 운영 연동, 현재 소유자의 정정 성공 확정 및 실패 감사 연결, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `082ea99`를 비차단 승인했다. 독립 검토는 다중 프로세스 정정, 공개 커밋 경계 중단 및 비공개·공개 잠금의 공유 대기 예산을 합성 SQLite에서 확인했다.

### 11월 27일 — 현재 소유자의 정정 성공 확정

인수 기준은 공개 커밋 또는 동일 정정 재전송 뒤 새 비공개 쓰기 트랜잭션에서 현재 예약·소유자·부팅·세대·요청·부모·임대 기한을 확인하는 것이다. 새 공개 스냅샷과 고정 비공개 후보가 일치할 때만 성공을 기록한다. 미게시·충돌·손상·파일 귀속 미확인·일시 경합에는 예약을 미결로 두고 실패 감사를 추가하지 않는다. 인수한 예약은 별도 복구 경계를 사용한다. 동일 성공의 재전송, 공개 응답 유실, 동시 확정, 임대 만료·재인수, 비공개 커밋 전후 중단과 분리 복원을 합성 SQLite로 검증한다.

현재 소유자 성공 확정은 최초 게시와 같은 별도 비공개 경계를 사용한다. 기존 정정 확인기의 파일 귀속·WAL 검사와 고정 후보 대조를 재사용하며 인수 이력이 없는 현재 세대에서 성공만 쓴다. 인수자의 경우에는 기존 복구 확정에서 결과를 처리한다. 현재 소유자 성공은 기존 스키마 14의 `published`를 사용하며 실패 감사 추가 시점과 운영 권한은 별도다.

공개 신규 커밋과 동일 후보 재전송, 두 커밋 사이의 응답 유실, 비공개 커밋 전후 강제 종료, 동시 확정과 분리 복원을 합성 SQLite로 검증했다. 오래된 소유·세대·요청 및 부모, 미게시와 다른 정정·손상·파일 교체, WAL 변경·비공개 작성 경합·임대 만료에서 미결 예약과 기존 감사를 보존했다. 공개 원본·사이드카 바이트를 확인한 뒤 별도 읽기 사본에서 고정 원문과 거래를 재검증했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 12건을 포함한 관련 시험 929건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_completion.py tests/test_approval_correction_publication.py \
  tests/test_approval_correction_finalization.py tests/test_approval_correction_confirmation.py \
  tests/test_approval_correction_recovery.py tests/test_approval_correction_reservation.py \
  tests/test_approval_correction_projection.py tests/test_approval_correction_store.py \
  tests/test_approval_publication_failure_audit.py tests/test_approval_publication_completion.py \
  tests/test_approval_publication.py tests/test_approval_publication_finalization.py \
  tests/test_approval_publication_confirmation.py tests/test_approval_publication_reservation.py \
  tests/test_approval_candidate.py tests/test_approval_initialization.py tests/test_public_run_schema.py \
  tests/test_v2_write_guard.py tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_retrospective_accounting.py \
  tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_correction_publication,approval_correction_reservation}.py \
  tests/test_approval_correction_completion.py
git diff --check
```

실제 권한·정산·운영 연결, 정정 실패 감사 호출 경계, 두 DB 사이 원자성, 다른 SQLite 환경과 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `185a262`를 독립 승인했다. 현재 소유자는 새 스냅샷에서 성공만 확정하며, 인수자는 별도 복구 경계에서 미게시와 안정 실패도 해소한다.

### 11월 27일 — 공개 정정 롤백의 비공개 실패 감사

인수 기준은 실제 공개 쓰기 경계에서 나온 고정 오류와 확인된 롤백에만 감사 시도를 여는 것이다. 공개·비공개 게시 잠금을 푼 뒤 현재 소유자·세대·요청·부모·예약 식별자를 새 안정 공개 스냅샷에 대조한다. 같은 정정이 이미 커밋됐으면 성공을 확정한다. 불분명한 커밋·롤백, 임대 만료·인수·경합에는 거짓 실패 감사를 남기지 않는다. 실패 감사의 에러 코드와 예약 쌍을 보존하고 동시 재전송에도 한 건만 기록한다. 감사 저장 장애는 원래 공개 오류와 함께 전달한다. 강제 종료 전후, 분리 복원, 메모 비공개와 기존 원본 보존을 합성 SQLite로 확인한다.

최초 게시의 고정 오류·롤백 확인과 비공개 감사 저장기를 재사용한다. 명확한 정정 롤백은 새 스냅샷에서 같은 고정 오류 또는 유효한 미게시 부모와 대조한다. 동일 정정이 커밋됐으면 기존 성공 확정으로 처리하고 이미 확정된 같은 성공은 과거 결과를 재전송한다. 안정 실패 감사만 기록한 예약은 인수 복구 전까지 미결이다. 잠금 대기 시간 초과만으로 실패를 확정하지 않는다.

실제 정정 DML 뒤 검증 실패의 롤백, 고정 손상과 다른 정정의 오류, 같은 쌍에 대한 두 롤백의 동시 기록, 인수 후 감사 재사용을 확인했다. 커밋·롤백 응답 유실, 감사 잠금·원래 오류 연결, 감사 기록 도중 WAL 변경, 만료·인수·동일 정정 커밋, 강제 종료 전후와 분리 복원을 대조했다. 공개 원본과 선택 거래, 비공개 후보·등록·기존 감사를 보존했으며 공개 바이트에 메모 원문과 nonce가 없음을 확인했다. Python 3.12.14 및 SQLite 3.53.1에서 신규 시험 14건을 포함한 관련 시험 943건과 Ruff를 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_correction_failure_audit.py tests/test_approval_correction_completion.py \
  tests/test_approval_correction_publication.py tests/test_approval_correction_finalization.py \
  tests/test_approval_correction_confirmation.py tests/test_approval_correction_recovery.py \
  tests/test_approval_correction_reservation.py tests/test_approval_correction_projection.py \
  tests/test_approval_correction_store.py tests/test_approval_publication_failure_audit.py \
  tests/test_approval_publication_completion.py tests/test_approval_publication.py \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_correction_publication,approval_correction_reservation}.py \
  tests/test_approval_correction_failure_audit.py
git diff --check
```

실제 권한·정산·운영 연결, 운영 잠금 대기 감사, 두 DB 사이 원자성, 합성 시험에 없는 I/O 장애와 다른 SQLite 환경, 전체 스위트는 미검증이다. 이번 구현의 독립 Claude 검토는 대기 중이다.

Claude는 `18b5ccb`를 독립 검토해 비차단 승인했다. 관련 943건 및 Ruff와 diff 검사를 재현하고, 여섯 프로세스의 같은 예약 감사가 한 건으로 수렴하며 감사 커밋 전후 중단·분리 복원 뒤에도 이를 유지함을 확인했다. 실제 파일을 바꾸지 않은 무변경 UPDATE는 파일 변화 검사에 잡히지 않았고, 같은 실험에서 내용이 바뀐 경우는 거부됐다. 이 관찰에 따른 동작 변경은 없다.

### 11월 27일 — 최초 게시부터 정정 확정까지의 오프라인 저장·복원

인수 기준은 같은 합성 실행에서 실제 저장 진입점으로 등록·최초 후보 저장·예약·공개 게시·비공개 확정에 이어 정정 요청 및 예약·공개 정정·비공개 확정을 수행하는 것이다. SQLite 행을 시험에서 직접 게시하지 않는다. 최초 헤드를 읽는 연결이 열린 동안 정정을 게시해 WAL에 있는 최신 상태를 `RunDB.backup()`으로 보관하고, 연결 종료 뒤 체크포인트한 공개 본체도 따로 보관한다. 두 원본 폴더를 옮긴 뒤 각 사본에서 최초와 정정의 JSON·Markdown·결정·메타데이터 및 공개 인용과 거래를 게시 전 보관한 입력에 대조한다. 공개 사본에 비공개 메모·nonce가 없고 조회가 사본 바이트를 바꾸지 않아야 한다.

기존 최초·정정 게시 시험은 단계별 분리 복원과 재전송을 다루고, 확정·감사 시험은 롤백·경합·응답 유실을 다룬다. 거래 조회 시험은 일관 백업과 CLI export의 별도 사례를 다룬다. 이번 시험은 두 실제 게시·확정 경로와 두 유형의 공개 사본을 같은 실행으로 연결한다. 권한·정산 원본의 확인은 저장 호출자의 전제이며 합성 입력은 그 전이의 구현 증거가 아니다.

두 공개 커밋 뒤 비공개 예약을 다시 열어 확정 상태를 확인했다. 정정 커밋 뒤에도 고정 읽기 연결과 공개 본체는 최초 상태를 유지했으며, 별도 백업에는 WAL의 정정까지 포함됐다. 닫힌 본체 단독 사본과 일관 백업에서 각각 리비전 0·1의 두 보고서 BLOB, 결정 행 및 메타데이터 원문, 거래·스냅샷·워커 요약 인용과 선택 거래 원문이 고정 입력과 일치했다. 공개 허용 목록과 메모·nonce·주체 표식 부재를 확인했고 조회 전후 사본의 모든 파일 바이트가 같았다. Python 3.12.14·SQLite 3.53.1에서 새 통합 시험 1건과 관련 회귀를 포함한 944건 및 Ruff가 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_publication_roundtrip.py \
  tests/test_approval_correction_failure_audit.py tests/test_approval_correction_completion.py \
  tests/test_approval_correction_publication.py tests/test_approval_correction_finalization.py \
  tests/test_approval_correction_confirmation.py tests/test_approval_correction_recovery.py \
  tests/test_approval_correction_reservation.py tests/test_approval_correction_projection.py \
  tests/test_approval_correction_store.py tests/test_approval_publication_failure_audit.py \
  tests/test_approval_publication_completion.py tests/test_approval_publication.py \
  tests/test_approval_publication_finalization.py tests/test_approval_publication_confirmation.py \
  tests/test_approval_publication_reservation.py tests/test_approval_candidate.py \
  tests/test_approval_initialization.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_approval_traffic_read.py tests/test_run_db_snapshot.py tests/test_run_db_cli.py \
  tests/test_retrospective_accounting.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/ruff check tests/test_approval_publication_roundtrip.py
git diff --check
```

같은 통합 시험을 별도 `--basetemp`로 실행한 뒤 사본의 `load_revision_view(directory, "fixed-run", revision, None, True)`를 Python에서 호출했다. 실제 승인 보고서 봉투는 리비전 0·1 모두 HTTP 상태에 대응하는 오류 `422 / revision_schema_unsupported`로 거부됐다. 원문 저장 조회를 통과한 사본이며 구조화 상세 조회는 남은 계약이었다. 평가 가져오기는 별개 계약이며 당시 활성 구현이나 이 버전 검사와의 공유 관계가 확인되지 않았다.

승인 설계 대비 남은 계약과 의존 순서

1. 인증 주체·현재 정책과 스냅샷을 권위 있는 비공개 사건에 결속하고, 승인 요청·완료와 증거 접수·평가와 독립 검토·마감의 버전 및 감사 전이를 내구성 있게 저장한다. 이 기록이 있어야 최종 검토 수락·정산 확정·고정 후보를 한 비공개 커밋으로 검증할 수 있다.
2. 권위 있는 후보·요청 기록을 전제로 통합 재개에서 서로 다른 백업 시점과 이전 소유자의 쓰기 불가를 확인하고, 유실된 게시 확인만 복구한다. 정정의 운영 잠금 대기 초과에 대한 `publication_busy` 감사와 정책 재확인 호출도 남아 있다.
3. 공개 읽기 쪽은 원문 조회와 별도로 실제 승인 봉투·리비전·참조를 구조화 상세 조회와 평가 가져오기에 연결한다. 이 작업은 비공개 권위 저장과 병행할 수 있다. 운영 게시와 종료 연결은 비공개 권위와 복구 계약에 의존한다. [승인 설계](../engineering/settlement-approval-design.md)

실제 권한·정산·실행 및 제공자 호출, 서로 다른 백업 시점의 통합 복구, 다른 SQLite 환경과 전체 스위트는 이번 시험 범위 밖이다. 독립 Claude 검토는 대기 중이다.

Claude는 `15880b5`를 비차단 승인했다. 닫힌 본체와 WAL 백업을 원본 경로 없이 열어 두 리비전의 보고서 BLOB과 거래·스냅샷·워커 요약 인용의 SHA-256을 독립 재계산했다. 메모 원문·이스케이프, nonce 원시 바이트·hex 및 주체 표식 부재도 확인했다. 기존 시험의 공급 값 비교에는 해시 재계산이 빠져 있었으며, 두 사본의 구조화 상세 조회는 422로 재현됐다. 내부 게시 함수와 합성 정산 전제의 범위는 유지한다.

### 11월 27일 — 승인 이력 스키마 2와 구조화 리비전 조회

기준 `15880b5`에서 두 분리 사본의 리비전 0과 1을 각각 `load_revision_view`로 열어 모두 `422 revision_schema_unsupported`를 재현했다. 인수 기준은 등록 규칙셋으로 승인 봉투와 이력 스키마 2를 선택하는 것이다. 목록은 등록 메타데이터와 헤드를 검증한다. 상세·항목은 한 읽기 스냅샷에서 선택 번호의 두 보고서, 실행·결정·기준·마감 및 공개 참조를 검증하고 정정이면 최초 부모와 연결을 확인한다. 이전 리비전의 판정에는 현재 결정 포인터를 사용하지 않는다. 두 분리 사본의 허용 사례와 봉투·해시·결정·참조·부모 손상을 대조하고 입력에서 인용 해시를 독립 계산한다. v2 원문·구조화·회고 계약과 원본을 보존한다. 평가 가져오기와 운영 경로는 별도 단위다.

`load_revision_view`의 SQLite 분기는 등록 규칙셋으로 승인 경로를 선택한다. 목록 응답은 이력 스키마 2와 등록 행의 결정 ID·두 해시를 내며 BLOB을 읽지 않는다. 상세는 읽기 스냅샷에서 선택 행의 봉투, 원문 두 해시와 표시, 결정·마감, 항목·인용 공급, 선택 거래, 직전 부모를 대조한다. 현재 결정 포인터는 선택 번호가 헤드일 때 사용한다. 등록된 결정 ID 중복은 거부하고, 정정에만 속하는 해시·본문·포인터·행 결손이 있어도 독립적으로 유효한 최초 번호는 읽을 수 있다.

닫힌 본체와 WAL 백업의 리비전 0·1에서 목록·상세와 기존 원문 바이트를 확인했다. 입력 보관본의 거래와 내장 사본을 정규 JSON으로 별도 인코딩해 세 종류의 인용 해시를 검산했다. 빈 이력·항목 조회, 재해시한 손상 봉투·Markdown, 등록 소유·기준·마감, 결정·부모 결손, 중복 ID와 거래 스키마 오류를 확인했다. 별도 쓰기의 WAL 변경과 비어 있지 않은 롤백 저널을 대조했으며 조회는 공개 사본·사이드카를 변경하지 않았다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval*.py tests/test_revision_views.py tests/test_revision_exports.py \
  tests/test_revision_export_limits.py tests/test_retrospective_review.py \
  tests/test_retrospective_accounting.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_objective_settlement.py \
  tests/test_reporter.py
.venv/bin/ruff check src/base_harness/{approval_revision_read,run_db,approval_candidate,approval_initialization}.py \
  src/base_harness/report/revision_view.py \
  tests/test_{approval_revision_view,approval_publication_roundtrip,approval_traffic_read}.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 관련 회귀 1,029건과 Ruff가 통과했다. 위 pytest에 `tests/test_architecture.py`를 추가한 실행에서는 1,057건 통과와 기존 실패 2건을 관찰했다. `git archive 15880b5 src tests/test_architecture.py`를 임시 디렉터리에 풀고 같은 pytest 옵션으로 기준 시험을 실행해 두 실패를 재현했다. 기존 `tools/builtin/run_archive.py → traffic`과 `run_db.py → traffic, report` 의존 검사다.

이 단위는 승인 구조화 목록·상세·항목 및 기존 v2 회귀를 다뤘다. 평가 가져오기와 승인 회고·추적 내보내기·CLI 목록 전환, 실제 권한과 운영 실행, 다른 SQLite 환경 및 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `875721d`를 비차단 승인했다. Python 3.12.14·SQLite 3.53.1에서 관련 1,029건과 Ruff·diff 검사를 재현했다. 두 분리 사본에서 이전 422와 새 목록·상세·항목 오류를 비교하고, 정정의 부모·두 원문 해시·과거 리비전 독립성·오류 우선순위·WAL 일관성·저널 대기·파일 불변을 독립 확인했다. 결정 행 공백 변화는 허용됐고 기존 v2 구조화·회고·내보내기 시험 100건도 통과했다. 검토는 작업 항목이 든 상세의 독립 기대값과 새 상대 import를 후속으로 지목했다. `run_db`의 승인 리더 의존은 기존 아키텍처 실패 두 건과 별개이며 기존 검사가 상대 import를 세지 않아 드러나지 않았다.

### 11월 27일 — 승인 조회 선택과 공개 저장소 의존 분리

인수 기준은 `RunDB`에서 승인 리더를 가져오지 않고 기존 구조화 진입점에서 규칙셋을 읽고 리더를 선택하는 것이다. 승인 분기는 모드 선택과 본문 검증에 동일한 기존 읽기 연결을 사용한다. 공개 호출 시그니처와 과거 리비전 선택, 고정 오류의 우선순위 및 v2 동작을 보존한다. 승인 쓰기·후보·조회에 공통인 공개 검증은 한 구현을 사용한다. 두 리비전의 상세에서 비어 있지 않은 항목과 그 결정 귀속을 고정 입력에 대조하고 원본 불변을 확인한다. 아키텍처 검증은 상대·절대 import를 모두 검사하며 기준에 있던 별개 위반을 구분한다.

`load_revision_view`가 기존 `RunDB.connect(private_read=True)` 연결에서 규칙셋을 읽고 같은 연결로 승인 리더를 호출한다. 리더와 양쪽 게시·조회가 재사용하는 공개 검증을 보고서 패키지에 두고 공유 저장소의 승인 리더 import를 제거했다. v2 및 과거 파일 조회는 기존 분기를 사용하며 호환 공개 호출 시그니처와 오류 분류를 유지했다.

두 합성 작업 항목의 정규 입력과 결정·증거 해시를 게시 전에 고정했다. 실제 로컬 저장 경계를 거쳐 최초·정정을 게시한 뒤 닫힌 본체와 일관 WAL 백업을 각각 분리해 조회했다. 두 리비전의 상세가 같은 고정 항목 두 개를 각자의 결정 ID·부모·판정과 반환하고, 항목 지정은 `review-beta`만 같은 리비전에서 반환했다. 조회 전후 두 사본의 파일 바이트는 같았다. 기존 시험의 WAL 경합, 오류 우선순위, 과거 리비전 독립성 및 v2 원문·구조화·회고 대조군도 통과했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval*.py tests/test_revision_views.py tests/test_revision_exports.py \
  tests/test_revision_export_limits.py tests/test_retrospective_review.py \
  tests/test_retrospective_accounting.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_objective_settlement.py \
  tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/{approval_candidate,approval_initialization,run_db}.py \
  src/base_harness/report/{approval_revision_read,approval_validation,revision_view}.py \
  tests/test_{approval_initialization,approval_revision_view,approval_publication_roundtrip,architecture}.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 저장·조회 회귀 1,030건과 Ruff가 통과했다. 아키텍처 검사는 상대와 절대 경로를 같은 모듈 이름으로 해석한다. `git archive <commit> src`를 임시 디렉터리에 풀어 새 `tests/test_architecture.py`를 복사하고 위 아키텍처 명령을 실행했다. `15880b5`는 기존 두 실패와 29건 통과, `875721d`는 여기에 `run_db → approval_revision_read`가 더해져 세 실패와 28건 통과였다. 이번 변경은 신규 의존 전용 시험이 통과하고 기존 `tools/builtin/run_archive → traffic`, `run_db → traffic·report` 두 실패와 29건 통과가 재현됐다.

승인 회고·추적 내보내기·CLI 전환, 평가 가져오기, 실제 정산 권위·권한·운영 실행 및 다른 SQLite 환경과 전체 스위트는 이번 검증 범위 밖이다. 독립 Claude 검토는 대기 중이다.

Claude는 `a2861de`를 비차단 승인했다. 관련 회귀 1,030건과 Ruff·diff 검사를 재현했고, 승인 분기의 동일 SQLite 연결, 독립 계산한 두 리비전의 결정과 증거 해시, 두 분리 사본의 응답·파일 보존, 이전 리더와 손상·경합 27사례의 응답 일치를 확인했다. 아키텍처 검사에는 기준의 `tools/builtin/run_archive → traffic`, `run_db → traffic·report` 실패 두 건이 남았다. 상대·절대 import 네 형태의 승인 의존은 검사에서 거부됐으며 동적 import는 검사 범위 밖이다.

### 11월 27일 — CLI 승인 리비전 목록

인수 기준은 기존 `run-db revisions DB`가 구조화 조회와 같은 읽기 스냅샷 및 승인 메타데이터 검증을 사용해 최상위 이력 스키마 2, `archive.head`와 리비전 번호순 메타데이터를 반환하는 것이다. 닫힌 본체와 WAL 백업에서 번호·결정 ID·두 해시를 게시 전 고정 바이트와 대조한다. 정상 빈 승인 목록은 `current_revision: null`과 빈 배열이다. 손상 목록은 stdout 0바이트, 고정 코드 stderr, 종료 1로 관찰하고 BLOB·결정 본문 손상만으로 목록이 거부되지 않는지 짝지어 검증한다. 기존 v2 목록 및 원문 export의 바이트와 기존 사이드카 거부를 보존한다. 공유 `RunDB`는 승인 리더에 의존하지 않는다.

기준 `a2861de`에서 기존 왕복 시험을 별도 `--basetemp`로 실행한 뒤 `python -m base_harness.run_db_cli revisions`로 닫힌 본체와 WAL 백업을 조회했다. 둘 다 리비전 0·1과 현재 번호 1을 반환했지만 최상위 `schema_version`이 없었다. 이번 CLI는 상위 구조화 조회의 읽기 연결과 승인 등록 행 검사를 공유하고 승인 목록의 현재 번호를 그 연결의 헤드에서 가져온다. HTTP 목록 투영과 기존 v2 CLI의 메타데이터 직렬화는 유지했다.

두 분리 사본의 실제 CLI 결과에서 최초·정정의 번호·결정 ID·JSON 및 Markdown 해시를 고정 입력과 대조했다. 두 형식의 원문 export, 정상 빈 목록, 등록 결손·헤드 불일치·중복 결정·잘못된 해시와 식별자·미지원 규칙셋의 종료 1과 stderr를 확인했다. 보고서와 결정 본문을 훼손한 뒤에도 등록이 유효하면 목록이 같았다. 승인 사이드카 거부와 기존 v2 및 규칙셋 없는 아카이브의 기존 stdout 바이트를 확인했다. 읽기 전후 사본의 파일 바이트와 수정 시각은 같았다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval*.py tests/test_revision_views.py tests/test_revision_exports.py \
  tests/test_revision_export_limits.py tests/test_retrospective_review.py \
  tests/test_retrospective_accounting.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_objective_settlement.py \
  tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/{approval_revision_read,revision_view}.py \
  src/base_harness/run_db_cli.py tests/{test_approval_revision_cli,test_run_db_cli}.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 저장·조회 회귀 1,059건과 Ruff가 통과했다. 아키텍처 검사는 29건 통과했고 위에 기록한 기준 실패 두 건을 재현했다. 승인 회고·추적 내보내기·평가 가져오기, 실제 권한·운영 실행, 다른 SQLite 환경 및 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `a0bacef`를 비차단 승인했다. 회귀 1,059건과 기존 아키텍처 실패 두 건을 재현했고 두 분리 사본의 CLI 이력과 두 원문·파일 불변을 독립 보관값에 대조했다. 목록은 등록 메타·헤드를 검사하며 BLOB·결정 본문 손상과 거래 삭제를 상세 검증에 맡긴다. 명시적 미지원 규칙셋의 v2형 자료는 명세대로 목록에서 거부되며, 같은 자료의 원문·요약 계약과 CLI 메타데이터 직렬화는 유지된다는 메모가 있었다.

### 11월 27일 — 승인 리비전의 오프라인 회고 정산 읽기

인수 기준은 기존 `retrospective DB --run-id ID --revision R`에서 승인 규칙셋을 판별하고 같은 오프라인 읽기 스냅샷의 선택 리비전 및 검증된 기준선 0으로 회고 v5를 반환하는 것이다. 최초·정정의 선택 결정, 출처와 두 BLOB 해시, 작업 항목 및 공개 증거 인용을 게시 전 고정값과 대조한다. 유효한 미완료 판정과 부분 공급은 정상으로 읽는다. 승인 자료 손상은 `RevisionReadError` 상태·코드와 CLI 종료 1·빈 stdout으로 전달한다. 회고용 HTTP 경로는 없으며 기존 조회 오류의 HTTP 상태 계약을 라이브러리에서 확인한다. v2의 정상·부분 `completeness` 계산과 결정 손상의 `settlement_integrity_error`·종료 0을 보존한다. 본체와 백업을 분리해 원본 보존 및 비공개 메모·주체·nonce 비노출을 검증한다.

기준 `a0bacef`로 기존 왕복 시험을 별도 `--basetemp`에서 실행한 뒤 두 분리 사본의 리비전 0·1에 실제 회고 CLI를 호출했다. 네 호출 모두 `revision_schema_unsupported`였다. 현재는 기존 오프라인 연결에서 승인 리더가 검증한 선택 문서와 같은 연결에서 확인한 최초 기준선을 사용한다. 조회 통과 후 선택 결정의 공개 투영과 두 원문 해시를 v5에 담는다. v2 회고의 부분·정상·무결성 상태 계산과 출력은 기존 경로에 유지했다.

닫힌 본체와 WAL 백업에서 최초 `achieved`, 정정 `incomplete` 및 부분 인용 공급을 읽었다. 각 리비전의 결정 ID·부모·두 작업 항목의 인용 및 증거 해시·두 원문 해시를 게시 전 입력에 대조했다. 원시·이스케이프 메모, 주체, 원시·hex nonce가 출력에 없고 읽기 전후 파일 바이트와 수정 시각이 같았다. 기준선·결정·공개 거래·해시 손상과 모드·식별자 오류, 과거 번호 독립성, 32 MiB 초과, 사이드카·심링크를 확인했다. 공유 승인 읽기 경계는 선택 또는 필요한 최초 보고서 형식의 크기 초과를 `413 export_too_large`로 분류한다. 등록 v2와 버전 열 없는 v2의 정상·부분·결정 결손 CLI는 각 대조군에서 바이트와 종료 코드가 같았다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval*.py tests/test_revision_views.py tests/test_revision_exports.py \
  tests/test_revision_export_limits.py tests/test_retrospective_review.py \
  tests/test_retrospective_accounting.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_objective_settlement.py \
  tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/{approval_validation,approval_revision_read}.py \
  tests/{test_approval_retrospective,test_approval_revision_view}.py
.venv/bin/ruff check --ignore E501 src/base_harness/report/retrospective_accounting.py \
  tests/test_retrospective_accounting.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 저장·조회 회귀 1,081건이 통과했다. Ruff는 위 명령으로 통과했고 기존 회고 파일의 긴 줄은 기존 형식을 유지했다. 아키텍처 검사는 29건 통과했으며 기준 실패 두 건을 재현했다. HTTP 상태·코드는 라이브러리에서 검사했고 별도 회고 HTTP 경로는 없다. 승인 추적 내보내기·평가 가져오기·실제 운영 실행, 다른 SQLite 환경과 전체 스위트는 이번 검증 범위 밖이다. 독립 Claude 검토는 대기 중이다.

Claude는 `bcfbac0`를 비차단 승인했다. 회귀 1,081건과 기준 아키텍처 실패 두 건을 재현했고 두 분리 사본의 선택 결정·기준선·인용과 비공개 표식 부재를 독립 대조했다. 공유 승인 리더에서 상세의 32 MiB 초과가 `422`에서 명세의 `413 export_too_large`로 바뀌었으며 쓰기 기본 동작은 유지됐다. 규칙셋 없는/등록 v2 회고의 정상·부분·결정 결손과 두 리비전 출력은 기준과 바이트가 같았다. 명시적 미지원 규칙셋은 승인 조회 명세대로 거부된다.

### 11월 27일 — 승인 리비전 추적 내보내기

인수 기준은 기존 JSON·증거 ZIP 진입점이 한 읽기 스냅샷에서 승인 선택 리비전과 정정 부모를 검증하고 추적 스키마 2를 반환하는 것이다. 선택 결정과 전체 항목·참조·공개 작업 증거 및 부분 공급 표시를 게시 전 입력과 대조한다. ZIP은 동일한 `trace.json`과 항목 ID·증거 키 순으로 번호를 붙인 정규 공개 증거 사본을 포함해야 한다. 닫힌 본체와 일관 WAL 백업을 분리해 결과를 비교하고 마운트 사본에 파일이 생기지 않으며 메모·nonce·주체가 노출되지 않는지 확인한다. 선택 입력·최종 출력·ZIP 비압축 합계의 한도 및 미등록·손상·크기 오류 순서를 검사하고, v2의 출력·형식·경로·원문 계약을 보존한다. 평가 가져오기와 새 런타임 연결은 별도다.

기준 `bcfbac0`에서 기존 왕복 시험을 별도 `--basetemp`로 실행한 뒤 두 분리 사본의 리비전 0·1을 `export_report_revision`에 전달했다. JSON 네 호출은 추적 스키마 1을 반환했고 ZIP 네 호출은 `422 revision_unreadable`이었다. 현재 승인 내보내기는 기존 구조화 리더에서 검증한 선택 문서의 작업 기록·참조 및 인용 공급을 사용한다. 정규 공개 증거 사본은 저장 해시를 보존하도록 바꾸지 않고 ZIP에 담는다. 마운트는 메모리로 반환하고 마운트하지 않은 기존 내보내기는 같은 첨부 경로에 저장한다.

실제 마운트한 닫힌 본체와 WAL 백업의 최초·정정에서 결정 ID·부모 ID·항목·공개 증거 세 건과 부분 공급을 고정값과 대조했다. ZIP의 `trace.json`은 단독 JSON 출력과 같고 세 증거 멤버의 정규 바이트·순서·SHA-256을 독립 계산했다. 비공개 메모·주체·nonce 표식이 없고 마운트 사본의 파일과 수정 시각은 같았다. WAL에 선택 읽기 뒤 부모 손상을 커밋한 시험에서는 진행 중 호출이 기존 스냅샷으로 성공했고 재조회는 손상을 거부했다. 선택 입력과 최종 JSON, 비압축 ZIP 합계의 경계값과 1바이트 초과, 32 MiB 초과 BLOB 및 미등록·손상 복합 오류를 확인했다. 정정 검증용 부모에는 저장 한도를 적용한다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval*.py tests/test_revision_views.py tests/test_revision_exports.py \
  tests/test_revision_export_limits.py tests/test_retrospective_review.py \
  tests/test_retrospective_accounting.py tests/test_public_run_schema.py tests/test_v2_write_guard.py \
  tests/test_run_db_snapshot.py tests/test_run_db_cli.py tests/test_objective_settlement.py \
  tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/{approval_validation,approval_revision_read,revision_view,revision_export}.py \
  tests/test_approval_revision_export.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 v2 추적 ZIP·원문을 포함한 저장·조회 회귀 1,093건과 Ruff가 통과했다. 아키텍처 검사는 29건 통과했고 기존 실패 두 건을 재현했다. ZIP 압축 파일 전체 한도는 두 모드가 공유하는 검사로 적용하며, 이번 승인 고정 자료에서 압축 파일 크기만 비압축 합계를 앞서는 조건은 검증하지 않았다. 평가 가져오기, 새 서비스·실행기 및 실제 대상 연결, 다른 SQLite 환경과 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `d9856c1`을 비차단 승인했다. 회귀 1,093건, 기준 아키텍처 실패 두 건, 분리 사본의 추적·정규 증거 해시와 비공개 표식 부재를 재현했다. 실제 DEFLATE 자료는 비압축 합계보다 작아 압축 파일만 한도를 넘는 경계에 이르지 않았다. 별도 프로세스 내에서 STORED로 바꾼 시험은 최종 ZIP 한도보다 1바이트 작을 때 413, 같은 한도에서 성공함을 확인했다.

### 11월 27일 — 평가 입력의 공개 선택 리비전 검증

인수 기준은 호출자가 고정한 닫힌 본체 또는 일관 백업을 읽기 전용으로 열고, 기대 파일 해시·실행 ID·명시 번호와 정본을 대조하는 것이다. 등록된 v2 전체·축약 및 승인 v1만 지원하고 선택 판정과 종료 사실, 필수 작업, 공개 사본의 귀속·해시와 부분 공급을 확인한다. 과거 번호에 현재 결정 포인터를 적용하지 않는다. 미지원·다른 실행·미게시·변경·손상·과대한 응답은 `assessment_source_invalid`로 처리하고, 유효한 부분 공급의 검증된 사본은 유지한다. 시험은 고정 입력과 분리 SQLite에 한정한다. 평가용 비공개 복사·권위 있는 승인·범위 교집합·마스킹·감사·평가 생성 및 운영 연결은 이 읽기 단위 밖이다.

`read_assessment_source`는 호출자가 보관한 파일의 EOF까지 SHA-256을 읽기 전후 대조하고, 기존 오프라인 읽기 연결에서 선택 리비전만 확인한다. 승인 분기는 선택 리비전 검증기와 공개 거래 조회를 재사용한다. v2 입력은 선택 보고서와 등록된 결정 및 종료 사실을 대조하며, 완료는 사전 선언 대안의 확인된 기록으로 계산한다. v2 과거 리비전의 거래 전체 범위를 확인할 수 없을 때와 선택 거래를 얻을 수 없을 때는 `traffic`을 누락 종류로 표시한다. 승인 공급의 부분 상태는 확인된 사본과 함께 전달한다. 반환값에는 선택 출처·종료 사실·필수 작업 키와 정규 공개 입력 후보만 있으며, 후속 범위·마스킹은 별도 경계다.

닫힌 본체와 일관 백업에서 선택 결정 ID·실행·리비전·전체 파일 해시와 증거의 정규 바이트·소유·해시를 고정값에 대조했다. 현재 결정과 후속 정정을 손상시킨 사본에서도 독립적으로 유효한 과거 번호를 읽었다. 데이터 손상 후 파일 해시가 맞아도 입력 검사는 거부했다. 파일 교체·사이드카·심링크, 등록 없는 규칙셋과 평가 DB 재입력, 다른 실행·귀속·과대 BLOB을 고정 오류로 처리했다. v2 두 전체 표식, 기존 게시기가 만든 실패 축약, 완료 축약의 선언 유무, 미완료 대안과 부분 거래 공급을 확인했다. 공개 파일 및 분리 보관한 비공개 파일은 바이트·수정 시각이 같았고 합성 승인 아카이브의 메모·nonce·주체 표식은 반환 사본에 없었다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_source.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/{assessment_source,approval_revision_read}.py \
  tests/test_assessment_source.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 회귀 1,128건과 Ruff가 통과했다. 아키텍처 검사는 기준 실패 두 건과 29건 통과를 재현했다. 운영자 승인 해시의 권위 확인, 비공개 후보 복사·감사, 평가 범위 및 마스킹·매니페스트, 평가 실행과 서비스 연결, 다른 SQLite 환경 및 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `2c5e397`을 비차단 승인했다. 회귀 1,128건, 기준 아키텍처 실패 두 건, 분리 사본의 고정 해시·선택 결정·부분 공급·파일 불변을 재현했다. 하향 정정에서도 원본 종료 사실은 `completed`와 빈 `unfinished`일 수 있어 종료 사실만으로 선택 리비전의 목표 달성을 알 수 없다. 읽기 경계는 일시적인 `TrafficStoreBusy`도 고정 `assessment_source_invalid`로 전달한다. 이 분류만으로 운영 실패나 승인 거부를 확정할 근거는 없다.

### 11월 27일 — 평가 입력의 비공개 원본 고정

인수 기준은 평가 전용 호출자 소유 디렉터리에서 닫힌 SQLite 또는 완성된 백업의 바이트를 쓰기 제한 사본으로 설치하는 것이다. 기대 전체 해시·실행·선택 리비전을 임시 사본과 설치 사본에서 기존 읽기 검증기로 대조한다. 중단·교체·충돌에서 미완성 사본을 반환하지 않으며 동일 키·동일 입력 재전송은 기존 검증 사본을 사용한다. 다른 입력이나 기존 파일·부적합 접근 권한은 거부하고 원본·기존 사본을 보존한다. 닫힌 본체와 백업을 원본 경로에서 분리해 검증한다. 호출자 기대 해시는 바이트 결속이며 운영자 승인 권위·감사·평가 생성은 별개다. 선택 결정의 판정은 종료 사실과 분리해 보존하고 후속 소비자의 귀속 규칙을 원장에 명시한다.

`freeze_assessment_source`는 접근 제한된 기존 디렉터리에서 소유자 전용 임시 사본을 만든다. 원본 이름과 열린 파일의 귀속을 대조하면서 전체 바이트를 복사하고 SHA-256을 확인한다. 기존 읽기 검증기로 사본의 전체 해시·실행·리비전을 확인한 뒤 복사본과 결속 파일을 읽기 전용으로 동기화하고 한 디렉터리로 설치한다. 디렉터리 동기화 후 설치본을 재검증한다. 같은 키는 바이트 해시·실행·리비전이 일치할 때만 재사용한다. 선택 결정의 `objective_outcome`는 읽기 결과에 포함하며, 원본 종료 사실과 별개로 보존한다. [평가 상세의 원본 고정 계약](../engineering/settlement-assessment-design.md#입력-자격과-원본-고정)

닫힌 본체와 WAL 백업에서 보관 파일의 전체 바이트·해시, 최초·정정 결정과 종료 사실을 확인했다. 같은 종료 사실에서도 최초 `achieved`와 정정 `incomplete`가 유지됐다. 원본 경로를 제거하고 고정 자료를 다른 디렉터리에 옮긴 뒤 같은 키로 읽었다. 원본과 비공개 저장 디렉터리 교체, 쓰기 모드와 심링크·하드 링크, 다른 결속·기존 슬롯·파일 손상 및 동일/상이 입력 경합을 대조했다. 복사 도중과 설치 직전·직후의 프로세스 강제 종료, 설치 뒤 응답 오류에서 불완전 사본은 반환되지 않았으며 설치본이 있으면 동일 입력의 재시도에서 보존됐다. 처리한 오류는 고정 입력 오류이며 재시도 가능 여부나 승인 상태를 영속화하지 않는다. 강제 종료가 남긴 비공개 임시 사본은 고정 경로에서 읽지 않는다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_source.py tests/test_assessment_source_store.py tests/test_approval*.py \
  tests/test_revision_views.py tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/{assessment_source,assessment_source_store}.py \
  tests/test_assessment_source_store.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 회귀 1,151건과 Ruff가 통과했다. 아키텍처 검사에서는 기준 실패 두 건과 29건 통과를 재현했다. 충돌 시험은 소유자 전용 디렉터리와 잠금을 따르는 호출을 대상으로 한다. 전원 장애, 권한이 있는 프로세스의 잠금 밖 개입, 남은 임시 자료의 운영 정리, 실제 승인 권위·감사·범위·마스킹·평가 실행과 제공자 연결, 다른 SQLite 환경 및 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `02b4a91`을 비차단 승인했다. 회귀 1,151건, 기준 아키텍처 실패 두 건, 고정 바이트와 하향 정정 판정, 분리 재전송을 재현했다. 여섯 프로세스의 같은 입력은 한 슬롯에 수렴했고 서로 다른 입력은 하나만 설치됐다. 강제 종료 뒤 소유자 전용 `.assessment-*` 임시 디렉터리가 남을 수 있다. 이름 변경은 협력 잠금 안에서 수행하며 잠금 밖 동일 소유자가 만든 빈 디렉터리에는 원자적 무교체를 보장하지 않는다. 전원 장애 내구성과 임시 자료의 운영 정리는 별도다.

### 11월 27일 — 평가 입력의 비공개 감사

인수 기준은 고정 직후와 봉투 확정 직전의 두 읽기 관찰에 대해, 실제 설치 사본의 파일 전체 해시·원본 실행·선택 리비전·결정과 함께 승인 주체·권위 기록 참조·범위 결속을 접근 제한 SQLite에 기록하는 것이다. 두 번째 관찰은 같은 결속의 첫 관찰을 요구한다. 실행 ID 없는 입력 키로 재전송을 멱등 처리하고 결속 변경과 선행 기록 결손은 거부한다. 운영자 권위를 재확인할 수 있는 내부 호출자만 기록할 수 있다. 해시만 일치한 오류·거부 입력에는 성공 관찰을 쓰지 않으며 감사 저장 장애를 독립 오류로 전달한다. 기존 감사와 공개 파일을 보존하고 동시 기록·커밋 전후 중단·분리 복원으로 재현한다. 실제 운영자 인증·설정 거부 및 취소의 상위 감사·봉투 확정·평가 생성은 후속 호출 경계다.

내부 감사 연산은 `source_fixed`와 `before_envelope`의 각각에 대해 설치된 사본을 실제로 열어 전체 해시·원본 실행·리비전·결정 ID를 확인한다. 운영자 주체·독립 권위 기록 참조·범위 해시는 호출자의 권위 대조를 거쳐 비공개 행에 기록한다. 앞 관찰 없이 뒤 관찰을 기록하거나 같은 입력 키의 결속을 바꾸면 거부한다. 사본 및 결속 파일의 귀속은 감사 커밋 직전에도 확인한다. 운영자 권위 확인 의존성이나 저장 호출이 실패하면 `plan_unavailable`, 검증 불일치·결속 충돌·권위 거부는 `assessment_source_invalid`다. 권위 확인 콜백의 실제 인증 연결은 후속이다.

닫힌 본체와 WAL 백업을 각각 고정해 원장의 해시·결정을 고정 입력과 대조했다. 두 단계의 동시 재전송은 단계마다 한 행에 수렴했다. 기존 행과 사본을 분리 복원하고 원본 경로 없이 같은 감사 키로 재기록했다. 두 단계 각각에서 SQLite 커밋 전후 프로세스를 종료한 뒤 실제 저장 연산으로 재시도했다. 커밋 직후 종료에서는 최초 기록 시각이 보존됐으며 직전 종료에서는 이전 행을 보존하고 새 행을 한 번 기록했다. 저장 경합·권위 확인 실패·손상 거부 및 행 삽입 뒤 결속 파일 교체의 대조에서 공개 원본과 기존 감사가 보존됐다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/{assessment_input_audit,assessment_source_store}.py \
  tests/test_assessment_input_audit.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 회귀 1,165건과 Ruff가 통과했다. 아키텍처 검사에서는 29건 통과와 기준 실패 두 건을 재현했다. 실제 정책·운영자 인증, 고정 전 설정 실패·취소의 상위 감사, 봉투·평가 생성과 운영 실행, 권한 있는 프로세스의 잠금 밖 개입, 전원 장애, 다른 SQLite 환경과 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `af21778`을 비차단 승인했다. 회귀 1,165건과 기준 아키텍처 실패 두 건을 재현했다. 비차단 관찰은 네 가지였다. 손상 사본과 권위 확인 의존성 장애가 함께 있으면 기존 호출 순서가 `plan_unavailable`을 반환했다. 감사 디렉터리 권한 이상은 DB 파일 권한 오류와 달리 `assessment_source_invalid`였다. 디렉터리 flock은 무기한 대기했고 SQLite는 기존 5초 대기를 적용했다. 호출 사이 동일 바이트로 교체된 `binding.json`은 내용 기준으로 수용됐다.

### 11월 27일 — 평가 입력 감사의 오류 우선순위와 잠금

인수 기준은 검증 가능한 손상 사본에서 권위 콜백을 호출하기 전에 `assessment_source_invalid`를 반환하는 것이다. 감사 디렉터리와 DB의 접근·잠금 장애는 `plan_unavailable`로 통일하고 내부 원인을 보존한다. 기존 SQLite 저장의 5초를 디렉터리와 SQLite의 단조 시계 잠금 예산으로 공유한다. 별도 프로세스가 잠금을 유지하면 대기 만료를 확인하고 해제 후 같은 입력을 재시도한다. 잠금 부족과 권위 거부는 새 감사 행을 만들지 않는다. 단계별 선행 조건, 원 기록 시각, 원본과 기존 감사, 호출 사이 동일 바이트 파일 교체의 수용은 유지한다.

기준 `af21778`에서 복합 오류와 루트·감사 하위 디렉터리 모드 오류 대조 세 건이 모두 실패했다. 별도 프로세스가 루트 flock 또는 감사 DB의 SQLite 쓰기 잠금을 유지했을 때도 읽기·기록 대조 세 건이 2초 시험 제한을 넘겼다. 수정 후 검증 가능한 손상은 권위 콜백을 호출하지 않고 고정 오류를 냈다. 감사 저장 장애와 잠금 만료는 `plan_unavailable`을 냈고, 잠금 원인인 `BlockingIOError` 또는 `sqlite3.OperationalError`를 내부 예외에 유지했다. 잠금 시험은 실제 프로세스 사이에서 대기 예산을 0.2초로 줄여 검증했다. 해제 후 같은 입력은 앞 관찰의 행과 시각을 보존하고 뒷 관찰을 한 번 기록했다. 권위 거부는 고정 오류로 반환됐고 감사 DB를 만들지 않았다. 호출 사이 같은 바이트의 새 inode를 수용했고 기록 도중 바뀐 결속은 롤백했다. 공개 원본, 고정 사본 및 거부 시 기존 감사의 바이트를 대조했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_input_audit.py \
  -k 'source_invalid_precedes or unsafe_audit_directories or separate_process_lock' --tb=short
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_input_audit.py \
  tests/test_assessment_source_store.py tests/test_approval_publication.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/{approval_initialization,sqlite_snapshot}.py \
  src/base_harness/report/{assessment_input_audit,assessment_source_store}.py \
  tests/test_assessment_input_audit.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 집중 시험 70건, 회귀 1,172건, Ruff와 공백 검사가 통과했다. 아키텍처 검사는 29건 통과 및 기존 실패 두 건을 재현했다. 실제 운영자 인증·정책·평가 봉투 및 운영 실행, 잠금에 협력하지 않는 권한 있는 프로세스의 개입, 전원 장애, 다른 SQLite 환경과 전체 스위트는 미검증이다. 사본 고정 연산의 잠금 계약은 별개다. 이 수정의 독립 Claude 검토는 대기 중이다.

Claude는 `bce9834`를 비차단 승인했다. 집중 70건과 회귀 1,172건, 기준 아키텍처 실패 두 건을 재현했다. 실제 프로세스의 flock과 SQLite 경합이 단독 또는 합산 5초에서 종료하고 예산 내에 풀리면 진행함을 확인했다. 승인 저장의 기존 오류 매핑, 감사의 원 기록 시각과 원본, 동일 바이트 결속 교체도 확인했다. 사본 고정의 무기한 flock은 이 검토의 수정 범위 밖이었다.

### 11월 27일 — 평가 원본 사본 고정의 잠금 대기

인수 기준은 소유자 전용 루트 잠금 획득에만 유한한 단조 시계 예산을 쓰고, 초과 시 원인을 보존한 `plan_unavailable`로 같은 입력의 재시도를 허용하는 것이다. 기존 고정 설계에는 대기 수치가 없었다. 같은 비공개 루트를 공유하는 감사의 잠금과 일반 로컬 저장 대기의 5초를 이번 고정 정책의 근거로 택했다. 평가 계획·모델의 예산과 복사·해시·검증에는 적용하지 않는다. 명세의 시간 초과와 원본 검증 오류 구분에 따라 잠금 경합만 일시 오류로 전달하고 기존 원본·접근 제한·결속 오류를 유지한다. 장기 점유 중에는 임시/최종 사본과 감사가 생기지 않으며 기존 슬롯·감사의 바이트·수정 시각과 접근 제한을 보존한다. 단기 점유와 해제 뒤 같은 결속은 정상 설치 또는 재전송을 완료한다.

수정 전 `bce9834`에 새 경합 시험을 실행했다. 별도 프로세스가 잠금을 유지한 빈 루트와 기존 슬롯·실제 감사가 있는 루트 모두에서 고정 호출이 2초 시험 제한을 넘겼다. 단기 점유 해제 대조군은 통과했다. 수정 후 0.2초 시험 예산의 두 장기 경합은 `BlockingIOError`를 원인으로 보존한 `plan_unavailable`로 종료했다. 별도 수동 대조에서도 실제 닫힌 SQLite와 기본값으로 5.00초를 관찰했다. 해제 뒤 같은 입력을 재시도해 선택 결정과 원본 바이트를 대조했다. 짧은 점유에서는 기다리던 호출이 한 슬롯을 설치했다. 복사 지연이 잠금 예산을 넘겨도 해시 대조와 설치가 완료됐다. 경합 전후에 원본, 사본과 기존 감사의 바이트·수정 시각 및 디렉터리·파일 모드가 유지됐다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_source_store.py \
  -k 'lock_timeout or short_directory' --tb=short
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_source_store.py \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/assessment_source_store.py \
  tests/test_assessment_source_store.py
git diff --check
```

기본값 수동 대조는 `PYTHONPATH=tests .venv/bin/python`에서 고정 시험의 `_directory_holder`와 닫힌 DB 픽스처로 실행했다. Python 3.12.14·SQLite 3.53.1에서 집중 83건, 회귀 1,176건, Ruff와 공백 검사가 통과했다. 아키텍처는 29건 통과와 기준 실패 두 건을 재현했다. 운영 실행·실제 승인 및 상위 평가 설정의 오류 처리, 잠금 비협력 프로세스, 전원 장애, 다른 운영체제·파일시스템의 flock 동작과 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `da3f6f3`을 비차단 승인했다. 집중 83건과 회귀 1,176건 및 기준 아키텍처 실패 두 건을 재현했다. 기본 경합 만료 5.00초, 단기 점유 뒤 설치, 잠금 획득 뒤 긴 복사·검증의 완료, 원본과 기존 감사 보존을 확인했다. 잘못된 기대 해시도 flock 경합 중에는 `plan_unavailable`이 먼저 관찰되고 잠금이 풀린 재시도에서 `assessment_source_invalid`를 확인한다. 같은 비공개 루트의 0755 모드 오류는 고정의 입력 접근 조건에서 `assessment_source_invalid`, 감사의 저장 접근 조건에서 `plan_unavailable`이다.

### 11월 27일 — 사본 고정 전 평가 설정 실패·취소 감사

인수 기준은 설계의 설정 실패 우선순위를 확인된 사유에 적용하고 고정 전 확정 취소를 별도 결과로 보관하는 것이다. 명세는 이 단계의 ID 형식과 최소 감사 필드를 정하지 않았다. 내부 호출자가 최초 기록 전에 생성하고 재사용하는 16바이트 불투명 사건 ID와 고정 결과·사유·최초 기록 시각만 저장한다. 계획 검토 단계의 `plan_rejected`는 고정 전 사건에서 제외한다. `plan_unavailable`은 상위 호출자가 이 시도의 최종 설정 실패로 확정한 경우에만 기록하며, 재시도 가능한 입력 잠금·감사 저장·권위 확인 장애는 그 자체로 행을 만들지 않는다. 호출자는 실제 설정 사실과 취소를 확정하고 이 사건의 감사 기록 권위를 독립적으로 확인해야 한다. 같은 사건과 고정 결과의 재전송은 첫 기록을 보존하고 다른 결과는 충돌한다. 사건 감사는 평가 ID, 봉투, 공개 결과와 사본을 생성하는 동작에 참여하지 않는다. 기존 성공 감사의 두 단계와 데이터를 보존하고 같은 저장 잠금·트랜잭션을 재사용하며, 경합·커밋 중단·분리 복원에서 원본과 기존 기록을 대조한다.

기준 `da3f6f3`에는 이 사건의 저장 진입점이 없었다. 구현 후 실패 우선순위 인접 쌍, 확정한 의존성 불능 및 취소를 실제 SQLite에서 대조했다. 자유 형식 입력, 취소와 실패를 함께 주장한 사건, 권위 거부·불능은 새 감사에 손대지 않았다. 별도 프로세스가 SQLite 쓰기를 잠갔을 때 기록이 없었고 해제 뒤 같은 사건이 성공했다. 동시 동일 사건은 한 결과로 수렴했고 충돌과 권위 거부는 이미 기록된 바이트와 최초 시각을 보존했다. 기존 버전 1 감사에 첫 사건을 기록하다 프로세스를 종료한 분리 사본에서 커밋 직전에는 버전·표 추가가 롤백됐고 직후에는 버전 2와 사건 행이 함께 남았다. 재시도와 별도 폴더 복원에서 설정 사건과 성공 감사 두 단계를 읽었고 공개 원본과 고정 사본도 보존했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_input_audit.py \
  tests/test_assessment_source_store.py tests/test_assessment_source.py --tb=short
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/assessment_input_audit.py \
  tests/test_assessment_input_audit.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 집중 94건, 회귀 1,187건, Ruff와 공백 검사가 통과했다. 아키텍처는 기준 실패 두 건과 29건 통과를 재현했다. 구 코드로 버전 2 감사 DB를 여는 하위 호환은 제공하지 않는다. 상위 설정 처리기의 사실 확정·사건 ID 보관·취소 종료 코드 적용·실제 권위 확인과 평가 실행은 미연결이다. 전원 장애, 외부 잠금 비협력 쓰기, 다른 SQLite 환경과 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

Claude는 `7a372b6`을 비차단 승인했다. 집중 94건, 회귀 1,187건과 기준 아키텍처 실패 두 건을 재현했다. 설정 감사는 사건 ID·결과·사유·시각만 저장하며 주체와 권위 참조는 남기지 않는다. 콜백의 명시적 `True`가 저장 경계의 권위 확인이며 사실 확정·무작위 사건 ID·취소 종료 코드 130은 호출자 전제다. 계획 검토 결과인 `plan_rejected`는 이 단계에서 제외된다. 커밋 직전 종료가 핫 저널을 남기면 다음 쓰기가 복구할 때까지 읽기 전용 감사자는 `plan_unavailable`을 받는다.

### 11월 27일 — 고정 평가 원본의 범위 교집합

인수 기준은 고정 파일 해시·실행·선택 리비전을 먼저 검증하고, 같은 결속의 독립 원본 범위 기록과 요청 범위에서 명시한 구체 자원의 교집합만 선택하는 것이다. 공개 기록의 정합성은 원본 범위의 권위를 증명할 수 없으므로 호출자가 권위 있는 기록과 치환 결과 및 증거의 자원 귀속을 제공해야 한다. 자원 귀속은 선택 리비전의 종류·ID·워커·정규 해시에 결속한다. 범위 기록 결손·잘못된 결속·귀속 충돌은 `assessment_source_invalid`다. 범위 밖 또는 범위가 섞인 사본은 선택하지 않는다. 귀속이 없는 증거는 인용할 수 없고 해당 종류는 누락으로 남기며, 원본의 부분 공급 표시는 보존한다. 명세에 별도 거부가 없는 명시적 빈 교집합은 빈 선택으로 기록하고 평가 가능성이나 권한을 선언하지 않는다. 고정된 데이터의 선택만 수행하고 원본과 기존 감사 보존을 검증한다.

닫힌 승인 본체와 일관 백업을 각각 고정해 별도 폴더에서 리비전 0과 1을 선택했다. 합성 원본 범위와 요청 범위는 요청 경로·파일에만 교차했다. 원본에만 있는 거래와 요청에만 있는 자원이 섞인 요약을 제외했고 나머지 바이트·해시·결정 ID를 게시 시 보관한 값과 대조했다. 서로소 또는 명시적 빈 범위는 빈 선택을 반환했다. 귀속 결손은 기존 부분 공급과 함께 표시됐고, 종류·ID·워커·해시의 충돌과 결속 불일치, 범위 자체의 결손 및 선택 리비전 손상은 빈 요청에서도 거부됐다. v2 과거 리비전의 검증과 부분 공급도 확인했다. 공개 원본, 고정 사본과 기존 비공개 감사의 바이트 및 수정 시각을 보존했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_assessment_input_audit.py --tb=short
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/assessment_scope.py tests/test_assessment_source.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 집중 107건, 회귀 1,200건, Ruff와 공백 검사가 통과했다. 아키텍처 검사는 기준 실패 두 건과 29건 통과를 재현했다. 실제 운영자의 승인·원본 권위 검증, 사본 전체에 대한 자원 귀속 제공, 치환·패턴 해석, 비밀 마스킹 및 공개 투영, 평가 실행과 다른 SQLite 환경 및 전체 스위트는 미검증이다. 이 변경의 독립 Claude 검토가 남았다.

Claude는 `fb39a5c`를 비차단 승인했다. 집중 107건, 회귀 1,200건과 기준 아키텍처 실패 두 건을 재현했다. 범위 밖·혼합 사본 제외는 공급 누락으로 표시하지 않으므로 반환 사본만으로 범위 제외와 원본의 빈 집합을 구분할 수 없다. 원본 승인 범위 밖 요청 점은 교집합에 남지 않는다. 범위 권위·치환 해석과 사본 전체의 자원 귀속은 호출자 전제이며, 선택기는 키·해시 결속과 교집합 포함을 검사한다.

### 11월 27일 — 범위 선택 이후의 평가 증거 마스킹과 공개 사본

인수 기준은 선택된 증거만 수집·투영하고 원본 및 기존 감사를 보존하는 것이다. 공개 사본에는 기존 인용 키와 안전한 근거 데이터 및 그 최종 정규 바이트의 SHA-256을 둔다. 거래 검색용 필드는 같은 마스킹 기록에서 도출한다. 호출자가 확인한 최소 8자 선언값과 선택한 거래에서 구조적으로 수집한 최소 4자 값을 비공개로 검사한다. 구조화 자격증명은 길이와 무관하게 제거하고 원값·명세의 인코딩 변형은 파싱 키·값과 최종 직렬화 및 거래 검색값에서 검사한다. 안전한 투영이 불가능하거나 한도를 넘긴 사본은 제외하며 기존 부분 공급을 보존한다. 입력 등록 오류는 고정 코드로 거부하고 원값이나 경로를 응답에 넣지 않는다. 반복 투영에서 같은 키·사본 바이트·해시를 확인한다.

기준 `fb39a5c`에는 이 메모리 투영 연산이 없었다. v2 합성 SQLite를 고정해 비공개 감사와 함께 별도 폴더로 복사한 뒤 기존 범위 선택 진입점으로 읽었다. 선택 밖 거래와 양쪽 범위에 걸친 요약은 추가하지 않았다. 짧은 구조화 자격증명, 네 글자 구조화 수집값, 선언값과 Basic 합성값을 넣고 보관한 정규 마스킹 바이트·SHA-256·검색값에 대조했다. Base64·퍼센트 인코딩·폼 쿼리 공백·JSON 이스케이프 및 키에 남은 값은 해당 사본과 함께 제외됐다. URL 경로와 일반 문자열의 리터럴 `+`는 유지됐다. 사본 크기 초과와 256/257건 분기, 기존 부분 공급 및 선언 오류의 고정 코드를 확인했다. 반복 투영은 같은 결과를 반환했고 공개 원본·고정 사본·기존 감사의 바이트와 수정 시각이 유지됐다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_projection.py \
  tests/test_assessment_source.py tests/test_assessment_source_store.py \
  tests/test_assessment_input_audit.py --tb=short
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_projection.py \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/assessment_projection.py \
  tests/test_assessment_projection.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 집중 122건, 회귀 1,215건, Ruff와 공백 검사가 통과했다. 아키텍처는 기준 실패 두 건과 29건 통과를 재현했다. 미등록 자유 텍스트, 명세 밖 인코딩 및 구조화 필드 밖 1~3자 값의 비노출은 보증 범위 밖이다. 실제 승인과 자격증명, 등록부 영속화, 평가 DB·공개 봉투·수신증·보고서, 운영 실행, 다른 SQLite 환경과 전체 스위트는 미검증이다. 독립 Claude 검토는 대기 중이다.

### 11월 27일 — Basic 자격증명 구성요소의 평가 사본 노출

Claude는 `c28f22b`의 집중 122건, 회귀 1,215건과 기준 아키텍처 실패 두 건을 재현했다. 합성 Basic 비밀번호가 HTML 응답에 단독 반복되면 공개 사본에 남는 차단 결함을 보고했다. 기존 코드는 Basic 토큰과 복호화한 합성값 전체만 수집했고, URL userinfo는 사용자명과 비밀번호를 각각 수집했다.

인수 기준은 선택 자료의 Authorization·Proxy-Authorization Basic에서 첫 콜론으로 구분한 구성요소를 URL userinfo와 같은 최소 4자 기준으로 수집하고, 기존 합성값 보존·마스킹·변형 검사 경로를 그대로 쓰는 것이다. 비밀번호의 뒤쪽 콜론, 중복 및 대소문자 헤더를 지원한다. 복호 불능, 구분자 없는 값, 빈 값·마스킹 표식·짧은 구성요소는 별도 구성요소로 수집하지 않으며 구조화 헤더는 제거한다. 수정 전후 같은 합성 SQLite 사례에서 HTML 본문·거래 검색값·정규 바이트 및 지원 변형, 해시·결정성·누락 상태와 원본 보존을 대조한다.

`c28f22b`에 새 시험만 적용했을 때 본문 원문과 인코딩 잔류 사례 10건이 실패했고 잘못된 입력과 짧은 값의 대조 1건은 통과했다. 수정 후 같은 11건이 통과했다. 콜론을 포함한 비밀번호는 본문과 URL 검색값에서 한 값으로 마스킹됐고, 대소문자·중복 헤더에서 별도 사용자명과 비밀번호도 보호됐다. 잔류 Base64 표준 및 URL 변형·퍼센트·JSON 이스케이프는 해당 사본만 누락시켰다. 기존 부분 공급, 반복 결과, 마스킹된 정규 바이트의 해시 및 원본 파일의 바이트와 수정 시각을 대조했다.

```sh
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_projection.py \
  -k basic --tb=short
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_projection.py \
  tests/test_assessment_source.py tests/test_assessment_source_store.py \
  tests/test_assessment_input_audit.py --tb=short
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_assessment_projection.py \
  tests/test_assessment_input_audit.py tests/test_assessment_source.py \
  tests/test_assessment_source_store.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py
.venv/bin/pytest -o addopts='' -q -p no:cacheprovider tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/report/assessment_projection.py \
  tests/test_assessment_projection.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1에서 집중 133건, 회귀 1,226건, Ruff와 공백 검사가 통과했다. 아키텍처 검사는 29건 통과와 기준 실패 두 건을 재현했다. UTF-8 복호화가 불가능한 값에서 별도 구성요소를 추정하지 않으며 미등록 자유 텍스트, 계약 밖 인코딩, 실제 자격증명·네트워크, 공개 DB 쓰기와 운영 실행 및 전체 스위트는 미검증이다. 같은 Claude의 독립 재검토가 남았다.

### 평가 DB에 대한 일반 거래 쓰기

`1394fab`에서 평가 규칙셋을 가진 합성 SQLite를 일반 `TrafficStore`로 열거나, 열린 연결이 평가 버전으로 전환된 뒤 거래를 추가해도 거부되지 않았다. 인수 기준은 평가 아카이브의 거래·스크립트 행과 파일 바이트 보존 및 기존 v2 거래 쓰기 허용이다. 저장된 규칙셋을 확인하는 기존 쓰기 검사에 `reviewed-evidence-v1`을 포함했다.

Python 3.12.14·SQLite 3.53.1에서 `.venv/bin/pytest -q -o addopts='' tests/test_approval_traffic_read.py tests/test_v2_write_guard.py tests/test_traffic.py --tb=short` 결과 183건 통과. 즉시 열기·지연 추가, 쓰기 잠금 대기 중 버전 전환, WAL에만 반영된 전환을 검사했다. Claude 구현 검토(`1394fab` + `store.py` 및 해당 테스트 변경분)에서 추가 지적은 없었다. 실제 평가 생성·게시·복원 및 전체 스위트는 이 검증에 포함되지 않는다.

**Antigravity 후속 인수 기준 (`e1de346`).** 일반 `TrafficStore`의 사전 검사 뒤 별도 SQLite 연결이 평가 버전을 WAL에만 커밋하면, 즉시 열기와 지연 추가 모두 `revision_schema_unsupported`로 거부한다. 이미 열린 작성기가 다른 작성자의 잠금으로 경합하면 SQLite의 사용 중 오류를 반환하며, 잠금 해제 뒤 같은 추가 요청은 커밋한 규칙셋을 확인해 거부한다. 각 경로에서 거부된 작성기가 마지막 연결을 닫아도 본체와 WAL의 파일 바이트 및 파일 목록을 보존한다. 별도 읽기 스냅샷에서 전환 커밋과 빈 거래·스크립트 표를 확인하며 캡처 세대도 유지한다. 명시적 v2와 레거시 보고서 전용 DB는 거래·스크립트를 커밋하고 정상 종료 시 WAL을 정리한다. 저장된 평가 표시가 손상된 경우는 기존 실행 귀속과 레거시 계약에 대조한다.

`e1de346`에서 쓰기 거부 회귀 세 건은 파일 보존 비교에서 실패했고 허용 대조군 세 건은 통과했다. 즉시 열기와 지연 추가에서는 사전 검사 직후 별도 프로세스가 평가 버전을 WAL에 커밋하고 SQLite 종료 처리 없이 잠금을 해제했다. 열린 작성기에서는 별도 연결이 쓰기 잠금을 갖고 있을 때 `SQLITE_BUSY`가 발생했고, 커밋·연결 종료 뒤 추가 재시도는 평가 버전을 읽어 거부됐다. 세 건에서 거부된 마지막 연결을 닫자 WAL·SHM이 사라졌다. 닫힌 본체만 불변 연결로 열어 경쟁자가 커밋한 평가 버전을 읽었다.

일반 `TrafficStore`의 디스크 쓰기 연결에서 WAL 종료 체크포인트를 끈 뒤 쓰기 잠금과 규칙셋을 검사한다. 초기화나 거래 쓰기가 허용되면 정상 종료 체크포인트를 다시 켠다. 회귀 시험에서 거부 뒤 파일 목록과 본체·WAL 바이트가 같았고, 비공개 읽기에서 평가 버전과 빈 두 표를 확인했다. 거부로 인한 캡처 세대 증가는 없었다. SQLite가 WAL 잠금 검사 중 갱신할 수 있는 SHM 읽기 표시는 바이트 비교 대상에서 제외했다. [거래 저장소](../../src/base_harness/traffic/store.py) · [합성 회귀 시험](../../tests/test_approval_traffic_read.py)

표시 손상은 합성 평가 DB를 따로 만들어 확인했다. `DROP TABLE runs`, `ALTER TABLE runs DROP COLUMN version`, `UPDATE runs SET version=NULL`, 버전 문자열 오타, `CAST(version AS BLOB)`, `UPDATE runs SET run='other'`에서 일반 추가가 성공해 본체가 바뀌었다. 일치하는 평가 버전이 있는 DB는 정상 스키마와 스크립트 표 결손 양쪽에서 거부됐고 본체가 유지됐다. 이 가드의 계약은 같은 아카이브 ID에 귀속된 알려진 저장 문자열을 보호한다. `runs` 또는 버전 열이 없는 과거 파일과 다른 실행의 버전 행을 허용하는 대조군을 유지했다. 식별 정보가 손실된 아카이브의 진위 검증에는 별도 계약이 필요하다. [공개 거래와 v2 호환 설계](../engineering/settlement-publication-design.md#승인-공개-거래-스키마)

Linux 7.3.6 x86_64, Python 3.12.14, SQLite 3.53.1, pytest 9.2.0에서 실행했다. 작업 트리의 `src`와 `base-harness` 기본 체크아웃의 가상환경 실행 파일을 사용했다. 기준 재현은 `git archive e1de346 src prompts`를 임시 디렉터리에 풀고 `PYTHONPATH`를 그 `src`로 바꿔 아래 첫 명령을 실행했다. 수정 후 동일 선택 6건과 관련 187건, Ruff와 공백 검사가 통과했다. 기존 체크포인트와 경합해 뒤늦게 빈 사이드카가 생성되는 경우, 기타 SQLite 빌드·파일시스템, 전체 스위트와 실제 평가 실행은 미검증 범위다. 독립 Claude 구현 검토는 코디네이터가 배정한다.

```sh
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py \
  -k 'late_wal_transition or busy_then_denied or still_writes_fixed_record' --tb=short
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py tests/test_traffic.py --tb=short
.venv/bin/ruff check src/base_harness/traffic/store.py tests/test_approval_traffic_read.py
git diff --check
```

**후속 — 경쟁자가 체크포인트한 아카이브와 사용 중 오류의 종료 처리 (`6437b1c`).** 인수 기준은 이미 체크포인트된 경쟁 커밋의 본체 바이트와 규칙셋, 빈 거래·스크립트 표, 캡처 세대를 보존하고 즉시·지연 쓰기 거부를 같은 코드로 전달하는 것이다. 쓰기 잠금 경합 뒤 재시도 없이 닫을 때 v2는 정상 종료 체크포인트를 하고 보호 규칙셋이면 본체와 미체크포인트 WAL을 유지한다. 초기 쓰기 연결과 거래를 이미 저장한 열린 작성기에서 양쪽 규칙셋을 대조한다.

`6437b1c`를 별도 디렉터리에 풀어 실행했다. 사전 조회 직후 경쟁 연결에서 평가 버전을 커밋했을 때 본체는 그대로였고 WAL은 4,152바이트였다. 경쟁 연결의 `PRAGMA wal_checkpoint(TRUNCATE)`가 본체를 바꾸고 WAL을 0바이트로 줄였다. 그 연결이 닫힌 뒤 본체만 남았다. 거부될 작성기는 이후 `PRAGMA main.journal_mode` 조회에서 0바이트 WAL과 32,768바이트 SHM을 만들었고 종료 뒤에도 두 파일이 남았다. 본체 바이트는 경쟁 연결이 닫은 직후와 같았고 거래·스크립트 행과 캡처 세대는 그대로였다. 사전 조회에서 이미 평가 버전이 보이는 대조군은 사이드카도 만들지 않았다. 빈 사이드카 잔존은 원래 쓰기 경합 설계에 기록된 동작이다. [공개 저장의 쓰기 경합](../engineering/settlement-publication-design.md#초기화와-규칙셋별-쓰기-제한)

같은 재현의 지연 경로에서 `append()`가 반환한 `revision_schema_unsupported`를 컨텍스트 종료의 스냅샷 변경 검사에서 `TrafficStoreBusy`로 덮었다. 확인된 쓰기 거부를 내부 예외 유형으로 식별해 컨텍스트 밖에서도 같은 `TrafficSchemaError` 코드가 전달되도록 수정했다. 별도로 Claude의 `e1de346`·`6437b1c` 비교는 정상 v2의 잠금 실패 뒤 마지막 작성기가 WAL·SHM을 남기는 회귀를 지적했다. 체크포인트가 꺼진 작성기의 종료 시 대기 없이 배타 잠금을 얻어 현재 규칙셋이 쓰기를 허용하는 경우에만 정상 종료 체크포인트를 다시 켠다. 잠금을 얻지 못하거나 평가 규칙셋이면 이미 꺼진 설정으로 닫는다. 별도 SQLite 탐침에서 이 종료 판별의 배타 잠금을 보유하는 동안 경쟁 `UPDATE`가 `SQLITE_BUSY`였고, 허용된 연결의 마지막 종료 뒤 본체만 남았다. [종료 처리](../../src/base_harness/traffic/store.py) · [합성 회귀 시험](../../tests/test_approval_traffic_read.py)

Python 3.12.14·SQLite 3.53.1에서 `git archive 6437b1c src prompts`로 고정한 소스를 `PYTHONPATH`에 놓고 아래 첫 명령을 실행하면 5건 실패·5건 통과였다. 지연 거부 오류가 바뀐 1건과 v2 사이드카가 남은 4건이 실패했다. v2 네 사례는 `e1de346`을 같은 방식으로 분리해 다시 실행했을 때 모두 통과했다. 수정 후 새 회귀와 앞선 보호·호환 사례 16건, 관련 217건 및 Ruff와 공백 검사가 통과했다. 별도 파일 관찰의 즉시·지연, 안정된 평가 거부와 v2 허용 대조군 6건을 기준과 수정본 양쪽에서 비교했다. 종료 순간까지 배타 잠금 경합이 이어지는 경우에는 보수적으로 체크포인트를 억제한다. 독립 재검토와 기타 SQLite 빌드·파일시스템, 전체 스위트는 후속 검증 범위다.

```sh
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py \
  -k 'rejection_survives_late_checkpoint or close_after_busy_without_retry or close_after_initial_write_lock_is_busy' --tb=short
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py tests/test_traffic.py \
  tests/test_run_db_snapshot.py tests/test_traffic_snapshot_copy.py \
  tests/test_traffic_page_snapshots.py --tb=short
.venv/bin/ruff check src/base_harness/traffic/store.py tests/test_approval_traffic_read.py
git diff --check
```

**후속 — 성공 이력과 무관한 일반 거래 작성기의 마지막 종료.** Astra 설계 `e759678`을 `git show`로 읽고 `144ac8f`를 구현 기준으로 삼았다. 즉시 초기화 또는 지연 첫 추가가 성공한 일반 `TrafficStore`에서도 종료 전 경쟁자의 평가 커밋을 체크포인트하면 안 된다. 같은 경합에서 v2가 유지되면 마지막 종료 때 정리하고, 유휴 경쟁 연결이 남으면 그 연결의 종료가 정리한다. K1에서는 첫 경쟁자가 `SQLITE_BUSY`를 유발해 v2로 커밋하고, 두 번째 경쟁자가 별도 연결에서 고유 표식과 최종 규칙셋을 커밋한다. 정상 종료 및 K1의 각 평가 경로에서 마지막 종료 전후의 본체·WAL 바이트와 파일 목록을 비교한다. 별도 디렉터리에 옮긴 본체와 필요한 WAL로 규칙셋·경쟁자 표식·거래·스크립트를 복원하고 캡처 세대와 대조한다.

`144ac8f`에서 집중 사례 16건 가운데 정상 초기화 또는 지연 첫 추가 뒤 평가 전환을 한 2건은 WAL과 SHM이 사라졌다. v2 정상 종료, 유휴 경쟁 연결, K1의 두 규칙셋 대조군을 포함한 13건은 통과했다. 나머지 1건은 지연 첫 쓰기가 busy로 실패한 뒤 경쟁자의 v2 커밋을 쓰기 연결 종료에서 체크포인트했을 때, 복구한 읽기 스냅샷의 변경 검사가 바깥 호출자의 쓰기 오류를 `TrafficStoreBusy`로 바꿨다. 이 순서는 설계의 기존 바깥 busy 탐침과 달리 컨텍스트가 닫히기 전에 실제로 본체를 체크포인트한다.

디스크 작성기의 SQLite 종료 체크포인트는 연결을 열 때부터 계속 끈다. 마지막 종료에 필요한 배타 잠금을 즉시 얻고 같은 스냅샷의 규칙셋이 일반 쓰기를 허용한 경우에만, 잠금을 유지한 채 SQLite 정상 종료를 허용한다. 지연 컨텍스트 밖의 첫 쓰기 busy는 기존 `TrafficSchemaError('invalid or corrupted traffic database: database is locked')`와 SQLite 원인 코드 `SQLITE_BUSY`를 전달한다. 확정된 규칙셋 거부는 `revision_schema_unsupported`를 유지한다. [거래 저장소](../../src/base_harness/traffic/store.py) · [합성 회귀 시험](../../tests/test_approval_traffic_read.py)

Linux, Python 3.12.14, SQLite 3.53.1에서 기준 소스를 `git archive 144ac8f src prompts`로 격리하고 그 `src`를 `PYTHONPATH`에 지정해 아래 첫 명령을 실행했다. 수정 후 집중 16건과 관련 223건, Ruff와 공백 검사가 통과했다. 검증 범위는 일반 `TrafficStore`다. 종료 배타 잠금 중 프로세스 강제 종료, 다른 SQLite 빌드·파일시스템, 전체 스위트와 실제 평가 실행은 미검증이다. 독립 구현 검토는 별도로 배정한다.

```sh
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py \
  -k 'last_close_after_success or close_after_busy_without_retry or close_after_initial_write_lock or rejection_survives_late_checkpoint' --tb=short
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_approval_traffic_read.py tests/test_v2_write_guard.py tests/test_traffic.py \
  tests/test_run_db_snapshot.py tests/test_traffic_snapshot_copy.py \
  tests/test_traffic_page_snapshots.py --tb=short
.venv/bin/ruff check src/base_harness/traffic/store.py tests/test_approval_traffic_read.py
git diff --check
```

### 11월 27일 — 오프라인 평가의 공개 초기화와 재전송

`e1de346`에서 검증된 입력은 메모리에서 마스킹할 수 있었고, 평가의 초기 공개 상태를 만드는 저장 경계가 필요했다. Claude 설계 검토의 B1–B6은 `0095b90`에서 반영했고 해당 스냅샷의 조건부 승인 C1–C4는 `86a0955`와 구현 변경에서 반영했다. 구현의 독립 검토는 별도 진행한다. [초기화 인수 기준과 검토 이력](../engineering/settlement-assessment-design.md#초기화-예약과-공개-경계)

내부 호출자는 승인된 계획 원문·HMAC 키·참조, 원본 당시 치환값·범위 귀속 및 운영자 승인 권위를 비공개 기록으로 확보한다. 초기화기는 두 입력 관측과 고정 파일을 확인하고 작업 키·평가 ID·경로·봉투·매니페스트 제출 ID를 비공개 SQLite에 결속한다. 공개 SQLite의 한 트랜잭션은 사본과 거래, 원본 종료 사실, 평가 상태, 첫 수신증을 함께 커밋한다. 공개 이름 설치 전의 별도 읽기 연결에는 초기화 행이 보이지 않았고, 설치 후 닫힌 파일과 백업에서 고정 합성 입력으로 계산한 거래 열과 정규 사본·매니페스트 해시를 확인했다.

각 자료군 쓰기 후 실패, 사본·거래·매니페스트 불일치, 예약 중·공개 커밋 뒤 설치 전·설치 뒤 프로세스 중단, 응답 유실과 경합을 주입했다. 같은 요청은 기존 ID와 첫 수신증을 복원했고, 다른 예약·봉투·등록값 및 손상은 기존 DB에 쓰지 않았다. 재시도는 활성 WAL에 있던 취소 상태와 수락 이력을 보존했다. 공개 토큰 누출과 등록부 구성 실패는 비공개 설정 감사만 남겼다. 원본 교체 검사는 이름 설치 전 거부했고 생산자가 만든 원본은 보존했다.

예약 전 승인 취소는 이미 커밋된 `setup_audit`을 판정의 근거로 사용한다. 고정 사본 없는 합성 대조군에서 내부 초기화 호출은 종료 코드 130을 전달하고 예약과 공개 경로는 비었다. 반대 순서는 승인 예약 뒤 원 프로세스를 종료한 다음 같은 사건으로 설정 취소를 기록하려 시도했다. 설정 감사 저장기는 예약을 보존했고, 고정 입력을 가진 권한 있는 호출자로 초기화를 재개하면 기존 ID와 첫 수신증 한 건을 얻었다. 설치 뒤 확정된 취소·호출 단계의 보존은 별도 SQLite 재전송 시험으로 확인했다.

`9a0c8b4`의 새 D1 절차에서 취소 호출자는 같은 고정 입력과 작업 키로 설치를 복구하고, 이후 평가 취소 처리기가 공개 쓰기 잠금에서 상태·헤드를 판정한다. 초기화 복구는 구현했다. 취소 진입점의 고정 입력 복원 및 호출 연결, 취소 상태 쓰기·종료 코드·늦은 감사까지 이어지는 흐름은 후속 단위다. 기존 파일 점유는 초기화의 충돌과 파일 보존으로 검증했다. 영구 점유에서 취소의 상위 결과와 취소 진입점 전체의 모델 호출 수는 검증 범위 밖이다.

D2의 신규 렌더 검사에 봉투 비밀과 첫 수신증 메타데이터 비밀을 각각 주입했다. 예약 커밋 전 롤백 후 같은 사건의 설정 감사 한 건과 기존 두 입력 관측, 공개 경로 부재를 확인했다. 예약 이후 재검사 실패는 예약별 `publication_projection_mismatch` 감사로 남겼다. 별도 디렉터리 잠금과 SQLite 연결의 실패 대조군에서 비공개 예약 잠금 해제 뒤 공개 잠금을 얻고, 공개 잠금 해제 뒤 비공개 실패 감사를 시작했다. 합성 호출자가 별도 키와 원문으로 계획 커밋먼트를 대조하는 정상군과 빈 매니페스트 정상군도 확인했다.

Antigravity의 이스케이프된 인라인 URL의 폼 플러스, 미등록 워커·인텐트 스냅샷, 빈 참조 거래는 합성 회귀로 재현했다. `e1de346`의 해당 두 함수를 프로세스 안에서 치환하면 해당 세 시험이 실패했다. 수정 후 마스킹과 입력 귀속 검사를 통과했다. 중괄호로 시작하는 비JSON 응답은 해당 거래 종류의 누락을 보수적으로 남겼다. `token_budget`의 민감 이름 분류와 null Authorization의 `None` 오수집은 각각 기존 일반 마스킹 정책의 과잉 필터링과 수집 정밀도 문제로 재현했다. 이 단위는 기존 공통 분류 및 수집 의미를 유지한다.

```sh
PYTHONPATH="$PWD/src" .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment*.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py \
  tests/test_portable_run.py --tb=short
PYTHONPATH="$PWD/src" .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_architecture.py --tb=short
.venv/bin/ruff check src/base_harness/assessment_initialization.py \
  src/base_harness/report/assessment_{input_audit,projection,source}.py \
  src/base_harness/{settlement,run_db}.py tests/test_assessment_{initialization,projection,source}.py
git diff --check
```

Python 3.12.14·SQLite 3.53.1, 로컬 Linux의 합성 검증 1,284건과 Ruff·공백 검사가 통과했다. 아키텍처는 기준의 `run_archive.py`와 `run_db.py` 의존 실패 두 건과 29건 통과를 재현했다. 실제 승인·계획 생산기·모델, 후속 평가 접수·정산 및 공개 리비전 복원, 배포 파일시스템의 전원 손실과 저장소 전부 삭제, 전체 스위트는 검증 범위 밖이다. K1의 일반 트래픽 작성기 종료는 별도 변경이 소유한다.

### 11월 27일 — 평가 초기화 검토의 순번·감사 권위·예약 복구

`6f155ea`에 대한 독립 검토와 `7c6235f` 설계의 승인 범위 F1·F3·F4를 `4d25bc4`에서 구현했다. F2 취소 호출자의 복구·종결 설계는 별도 재검토 중이다. 승인 후 구현의 독립 재검토는 별도로 기록한다.

| 계약 | 수정 전 반례와 수정 후 대조 |
| --- | --- |
| F1 · 공개 거래 조회 순번 | 거래 순번을 1에서 42로 바꾸거나 두 건의 순번만 서로 바꿔도 이전 재개 검사가 성공했다. 단건은 기준 진입점에서, 두 건은 `6f155ea`의 재개 검사를 프로세스에 다시 넣어 각각 재현했다. 준비 DB 검사와 재개가 매니페스트의 거래 순서대로 1부터 매긴 전체 행을 비교하도록 수정했다. 합성 정상군에서 거래 두 건과 다른 종류의 사본을 함께 기록했다. 변조군은 고정 오류와 비공개 실패 감사를 반환하며 공개 본체·활성 WAL·파일 목록, 기존 예약과 첫 제출 ID를 보존했다. |
| F3 · C1 설정 감사 권위 | 준비 권위만 주면 이전 초기화기가 사건 ID를 비교해 설정 감사를 기록했다. 호출자가 독립 기록으로 요청과 사건의 주체·결과·사유를 대조하는 검증기를 제공하고 그 권위를 비공개 감사 커밋까지 유지하도록 했다. 초기화 준비 권위만으로는 설정 감사를 만들 수 없다. 별도 잠금 탐침과 합성 검증기로 주체·요청·결과·사유 불일치, 준비 뒤 권위 철회, 확인기 불능 및 성공한 사건의 재전송을 검사했다. 거부는 기존 관측·감사 행을 보존하며 새 평가를 만들지 않고, 정상 재전송은 같은 사건의 최초 시각을 반환했다. |
| F4 · 내구화한 예약과 준비 사이의 중단 | 기존 시험은 예약 커밋 전과 준비 DB 커밋 후를 각각 끊었다. 새 시험은 비공개 커밋이 반환된 직후 공개 디렉터리 잠금 전에 자식에게 SIGKILL을 주고 부모의 별도 연결로 예약과 준비 파일 부재를 확인했다. 새 프로세스는 같은 예약의 평가 ID, 봉투 해시, 매니페스트 해시와 제출 ID로 첫 수신증 한 건을 복구했다. |

```sh
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment*.py tests/test_approval_initialization.py \
  tests/test_v2_write_guard.py tests/test_portable_run.py --tb=short
.venv/bin/ruff check src/base_harness/assessment_initialization.py \
  tests/test_assessment_initialization.py
git diff --check
```

Linux, Python 3.12.14·SQLite 3.53.1에서 합성 시험 639건과 Ruff 및 공백 검사가 통과했다. 운영 권위 제공자의 철회와 별도 승인 시스템, 실제 전원 손실, F2 취소 호출자, 후속 최초 게시와 정정은 검증 범위 밖이다.

### 11월 27일 — 고정 평가 예약의 취소 복구와 호출 시작 확인

독립 검토에서 `6f155ea`의 F2 취소 호출자는 미완료였다. 예약 커밋 뒤 원 초기화기가 멈추면 설정 사건 취소는 예약과 충돌했고, 고정 입력을 읽어 같은 공개 DB에서 취소를 확정하는 진입점이 없었다. Astra의 보강 설계 `e9540a2`와 `f04371c`를 기준으로 취소와 호출 시작 확인 진입점을 추가했다. 독립 구현 검토는 후속 기록으로 남긴다. [평가 취소·재개 설계](../engineering/settlement-assessment-design.md#초기화-구현-독립-검토의-후속-결정)

권한 있는 호출자는 승인된 고정 입력과 대상 경로를 소유자 전용 저장소에 먼저 기록한다. 취소 호출자는 입력·작업 키로 그 기록을 복원하고 예약에 대한 초기화 권위와 현재 취소 사건의 권위를 따로 확인한다. 평가별 취소 호출자 잠금은 비공개 루트의 `.assessment-cancel-<입력·작업 키 해시>` 파일을 사용한다. 이 잠금 안에서 설치·검증을 마친 뒤 비공개 의도를 커밋하고 공개 SQLite 쓰기 잠금에서 상태와 헤드를 다시 확인한다. 공개 잠금을 해제한 다음 비공개 사건을 확정한다. 비공개 감사 DB의 `cancellation_audit`은 사건 ID와 증가하는 시도 번호로 직전 미적용 시도를 보존하며 평가마다 활성 의도 한 건을 제한한다.

| 계약 | 실제 SQLite 대조 |
| --- | --- |
| 예약 전후의 취소와 소유 검증 | 자식 초기화기를 비공개 예약 커밋 직후 종료했다. 입력·작업 키와 사건을 받은 다른 프로세스가 소유자 전용 합성 기록을 읽어 같은 ID·수신증으로 설치하고 130을 반환했다. 예약 전 확정 취소는 설정 감사 한 건을 유지했고 확정 설정 실패는 기존 결과를 보존했다. 다른 예약이 설치한 취소 상태의 본체·활성 WAL·파일 목록, 기존 예약 및 기존 미완료 의도가 보존됐다. |
| 확정 순서와 실패 재시도 | 두 취소 호출자 중 한 사건만 취소 확정자로 내구화됐다. 쓰기 실패 때 공개 상태는 롤백되고 직전 시도는 재개에서 미적용으로 남았다. 공개 커밋 뒤 감사 장애를 주입하고 합성 게시 상태를 기록했다. 같은 확정 사건을 재전송하면 130을 먼저 반환했고 새 사건은 게시 코드·헤드·두 BLOB을 보존해 늦은 감사 한 건을 남겼다. 합성 실패 선행 상태와 늦은 감사 장애도 재시도로 복구했다. |
| 평가·검토 시작과 늦은 결과 | 첫 검사 전 취소는 호출 0건이었다. 평가 수신증 수락 후 검토 검사 전 취소는 `(ok,cancelled)`와 원래 인용을 보존했고 검토 호출 0건이었다. 각 검사 직후 취소를 끼운 합성 호출은 통과한 호출 한 건까지 진행했고, 마감 전 결과 재전송은 `receipt_after_evaluation_end` 감사 한 건만 만들었다. 취소 없는 대조군은 두 호출을 시작했다. |

```sh
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_cancellation.py --tb=short
PYTHONPATH="$PWD/src" .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment*.py tests/test_approval*.py tests/test_revision_views.py \
  tests/test_revision_exports.py tests/test_revision_export_limits.py \
  tests/test_retrospective_review.py tests/test_retrospective_accounting.py \
  tests/test_public_run_schema.py tests/test_v2_write_guard.py tests/test_run_db_snapshot.py \
  tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_reporter.py \
  tests/test_portable_run.py tests/test_traffic.py tests/test_traffic_snapshot_copy.py \
  tests/test_traffic_page_snapshots.py --tb=short
```

로컬 Linux, Python 3.12.14·SQLite 3.53.1에서 F2 합성 17건과 통합 회귀 1,383건, Ruff·공백 검사를 통과했다. 아키텍처는 기존 의존 실패 2건을 재현했다. 운영 승인 및 입력 저장소와 실제 모델 호출·일반 평가 수신증 작성기 연결, 최초 게시기와의 실제 경합·정정·분리 리비전 조회 및 전원 손실은 검증 범위 밖이다.

### 11월 27일 — 최초 취소 사건의 귀속과 구버전 감사 보존

`c2dd3fa`에서 A가 먼저 취소한 뒤 B의 비공개 감사 커밋을 중단했다. 미게시 DB와 취소 상태로 게시된 DB의 두 회귀에서 같은 B를 재전송하자 두 번째 `cancelled` 확정이 생성됐다. Claude가 승인한 Astra 설계 `e10650d`, P1–P4의 `ea39648`, 문서 보정 `1551857`을 통합 커밋 `9d98ec6`에 고정했다. 독립 구현 검토는 별도다.

신규 전이 시도와 비공개 v5 전이 근거는 같은 트랜잭션에서 커밋한다. 근거는 평가·사건·요청 해시·시도·관찰한 시작 상태를 담는다. 복구는 공개 상태와 해당 평가의 확정자 수를 확인한다. 전이 근거가 있는 유일한 미결 A는 공개 취소가 확인되면 확정한다. B는 미게시에서 `already_cancelled`와 130을, 게시 후에는 `late(0)`와 저장 코드·JSON·Markdown을 돌려준다. 신규 B의 늦은 결과는 공개 쓰기 연결과 전이 의도 없이 확정한다. 동일 A와 B의 재전송은 각각 원래 응답을 유지하며, 공개 또는 감사 무결성 오류는 재전송보다 먼저 반환한다.

실제 SQLite에서 A의 공개 커밋 뒤 비공개 종결 유실, B의 감사 커밋 직전 장애와 커밋 직후 응답 유실, 공개 전이 롤백, 게시·실패 선행, v5 전환 중단을 대조했다. 기존 v4의 A 정상 중단과 의도 뒤 잠금 밖 공개 상태 변조를 별개로 만들었다. 증거가 같은 두 경우는 `assessment_source_invalid`로 끝나며 원본 미결 행을 보존한다. 기존 이중 확정 행을 그대로 둔 채 같은 감사 DB의 다른 평가가 v5로 전환하고 취소를 확정했다. 권한 있는 감사자가 증거 부족으로 남은 v4 건을 인계받는다.

종결된 사건의 읽기와 게시 선행 읽기는 공개 본체 및 존재하는 보조 파일의 이름과 바이트를 보존했다. 게시자가 마지막 연결을 닫은 뒤 취소자가 쓰기 재검사를 수행한 경우, 빈 트랜잭션의 커밋과 롤백 양쪽에서 빈 WAL·SHM이 남지 않았다. 활성 WAL에 게시가 먼저 커밋되고 쓰기 재검사가 뒤따른 대조군에서는 본체·WAL 바이트와 파일 목록을 보존했고 SQLite의 SHM 읽기 표시는 바뀔 수 있었다. 그 결과의 재전송은 SHM도 바꾸지 않았다.

```sh
PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q -p no:cacheprovider \
  tests/test_assessment_cancellation.py tests/test_assessment_initialization.py \
  tests/test_assessment_input_audit.py --tb=short
.venv/bin/ruff check src/base_harness/assessment_cancellation.py \
  src/base_harness/report/assessment_input_audit.py tests/test_assessment_cancellation.py
git diff --check
```

로컬 Linux·Python 3.12.14·SQLite 3.53.1에서 통합 회귀 1,404건과 최종 집중 회귀 123건, Ruff·공백 검사를 통과했다. 게시 선행은 고정 합성 보고서로 검증했으며 실제 게시기, 운영 감사 인계, 다른 SQLite 빌드와 전원 손실은 검증 범위 밖이다.

### 11월 27일 — Artex 조회 서버의 승인 게시 사본 호환성

Artex `27af911`과 통합 브랜치 `ec89fcd`의 병합 작업 트리에서 확인했다. Linux, Python 3.12.14, Node 26.13.1에서 [승인 게시 왕복 시험](../../tests/test_approval_publication_roundtrip.py)의 `_build_public_copies`가 만든 닫힌 SQLite 사본을 사용했다. 최초 게시와 정정 리비전이 모두 있는 합성 사본이다.

- 빈 출력 루트에 `run-read-server --out-dir ROOT --mount COPY`를 실행하면 시작 중 `run-read-server: 'state'`로 종료된다. 실행 결과를 복원하는 [RunDB.result](../../src/base_harness/run_db.py)는 보고서에서 `state` 필드를 직접 읽는다.
- 같은 사본을 `ROOT/<run_id>/run.sqlite3`에 놓고 마운트 옵션 없이 서버를 시작했다. Next 게이트웨이의 `GET /api/runs/<run_id>`는 500 `internal_error`를 반환했다. 해당 실행의 `report/revisions`와 리비전 0·1의 구조화 상세는 모두 200이었다. `0/published/json`과 `1/published/markdown`은 각각 500 `invalid_export`였다. 조회 전후 출력 루트의 파일 목록과 DB 해시·수정 시각이 일치했다.
- `NEXT_TELEMETRY_DISABLED=1 npm --prefix web run build`, `node --test web/test/*.test.mjs`(21건), `PYTHONPATH=src .venv/bin/python -m pytest -o addopts='' -q tests/test_artex*.py tests/test_read_runs.py`(20건)는 통과했다. 이 사례는 승인 게시 사본을 별도로 조회하면서 발견했다. 실제 운영 실행 사본과 전체 하네스 테스트는 미검증이다.

**후속 — 승인 게시 원문의 공개 필드 검증.** 기준 `27af911`과 통합 입력 `ec89fcd`의 작업 트리에서 Claude가 설계와 구현을 별도로 검토했다. 최초 검토에서 리비전 0의 JSON에 비공개 필드를 추가하고 해시를 재계산하면 원문 요청이 200으로 해당 필드를 노출했다. 조회 서버의 공개 필드 검사와 회귀 사례를 반영한 뒤 독립 재검토했다. 검토 대상 SHA-256 접두사는 `read_runs.py`의 `bf84e84e`, `test_artex_approval_exports.py`의 `16e79591`이다.

- 원래 노출 사례는 500으로 거부됐고 응답에 비공개 값이 없었다. 중첩 필드 주입 14건은 모두 422였고 집중 회귀 74건이 통과했다. 중첩 14건은 독립 검토의 추가 실험이다.
- Artex의 원문 조회는 선택한 리비전과 그 조상에 대해 검증한다. 최신 리비전이 손상됐어도 독립적으로 검증되는 이전 리비전의 원문은 조회할 수 있다.
- 게시기는 등록되지 않은 최상위 확장 필드를 보존할 수 있지만 Artex 조회기는 해당 필드가 있는 게시 원문을 거부한다. 현재 생산자가 이런 필드를 쓴 사례는 검토에서 발견되지 않았다. 검토는 이 읽기 계약을 기록하는 조건으로 차단 사항 없이 종료됐다.

### 11월 29일 — 공유 저장 의존 경계와 합성 회귀 다섯 건

기준 `8382c6a`에서 지정 다섯 건이 실패했고 정상·체크포인트 경합 대조 두 건이 통과했다. 거래 스키마·게시 Markdown 판정 행·엄격 개정 JSON을 공유 계층으로 옮겼다. 호출자의 연결과 트랜잭션에서 같은 SQL과 오류를 사용한다. `traffic.store`와 `revision_view`는 기존 함수 객체를 공유 구현에서 가져오며 `revision_view`의 디코딩 호출은 모듈 전역 이름을 유지한다. 기본 등록 순서에서 이름 하나를 보완했고 서버 수명주기 픽스처에서 합성 모델 교환 캡처를 껐다.

열린 거래 리더에서 지속 저널을 주입하면 보고서 요청이 `503 traffic_store_busy / rollback_journal_present / consult_store_owner`를 반환한다. DB·저널·부속 파일의 집합과 바이트를 보존했고 독립 사본의 헤드 0과 리비전 목록, 이전 JSON·Markdown 원문이 같았다. 정상 대조와 두 일시 경합 대조는 200과 개정 1을 반환했다. 일시 저널은 `verify_snapshot`의 실제 저널 예외를 받은 뒤 픽스처 소유자가 한 번 제거한다. 체크포인트 경합과 일시 저널은 거부된 바인딩 및 각 대기 사유를 공개 JSON과 Markdown에 기록했다.

```sh
bash /tmp/sol-five-CWsBQiNA/run_focused.sh /tmp/sol-five-CWsBQiNA/baseline before-focused-final five-and-controls
bash /tmp/sol-five-CWsBQiNA/run_focused.sh "$PWD" after-five-final five
bash /tmp/sol-five-CWsBQiNA/run_focused.sh "$PWD" after-regressions regressions
PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src \
  .venv/bin/python -B -m pytest --collect-only -q -o addopts='' -p no:cacheprovider
unshare -Ucn --keep-caps bash -c 'ip link set lo up && \
  PYTHONDONTWRITEBYTECODE=1 PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:/tmp/sol-five-CWsBQiNA \
  .venv/bin/python -B -m pytest -o addopts="" -q -r s -p no:cacheprovider -p scope_plugin \
  --basetemp=/tmp/sol-five-CWsBQiNA/after-broad-final --tb=short'
git diff --check
```

Linux, Python 3.12.14, pytest 9.2.0, SQLite 3.53.1에서 지정 5건과 집중 45건이 통과했다. 독립 백업·복원, 공개 오류와 캡처를 포함한 관련 회귀는 수정 전후 403건씩 통과했다. 변경 파일의 Ruff에서는 기준과 같은 `E501` 세 건이 남았고 신규 공유 파일과 저널 회귀는 통과했다.

수정 후 4,119건을 수집했다. 선별 실행에서 3,158건 통과, 실패 0건, 기존 권한 검사 1건 skip을 관찰했다. 해당 노드는 capability를 내린 별도 루프백 격리 실행에서 통과했다. 고유 통과 수는 3,159건이다. 실제 스캐너 호출·대상 탐색·취약점 재현·공격 흐름 범위의 960건은 수집만 했다. 처음 UID 0 매핑에서 실패한 페이지 캐시 네 건은 기준에서도 재현됐고 일반 사용자 UID를 유지한 최종 실행에서는 통과했다. 상세 명령·환경·제외 노드는 `/tmp/sol-five-CWsBQiNA/report.md`와 `excluded.tsv`에 기록했다. 실제 대상·외부 제공자 및 별도 JS 전체 스위트는 미검증이다.

## 7. UI 조회: 예시 수치와 실제 현황을 구분한다

### 11월 29일 — 대시보드와 탐색이 데모 자료를 실제 목록처럼 표시함

기준 `9816fd4`의 대시보드는 하네스 작업·제공자·실행과 별개인 브라우저 예시 데이터로 수치를 만들었다. UI 서버가 읽은 파일 카탈로그, 작업 서버가 검증한 설정과 현재 소유자의 등록 실행, 운영자가 마운트한 게시 보관본을 서로 다른 출처로 표시한다. 운영자는 기존 조회 화면에서 각 목록과 고정 게시 리비전을 확인한다. 실제 목록을 발행하는 기존 인터페이스가 없는 메뉴는 그 한계를 표시하며, 이전 브라우저 기록은 읽기 전용 북마크에서 조회한다.

- **독립 설계 검토:** Claude는 기준 `9816fd4`에서 예시 설정의 중복 해석, 인증·연결 실패, 일부 조회, 브라우저 원문 보존, 메뉴 및 검증 범위의 구체화를 요구했다. 기본 설계 개정과 시스템 메뉴 개정은 각각 재검토를 통과했다. Offensive의 마지막 지적은 리뷰어가 제시한 방법에 따라 현재 서버 확인 범위를 Tasks 진입 링크의 확인으로 한정해 반영했다. 별도 게시 보관본의 판정과 트래픽 계약은 계속 검증했다.
- **독립 구현 검토:** Claude가 기준 `9816fd4` 대비 제품 파일 30개의 SHA-256 매니페스트 `156dee97268b71ce3e09a7b571f68f3e55790c27eb9bfc44894a9a5e8ce0368c`를 확인하고 승인했다. 별도 Node 회귀 12건이 통과했다. 제공자 삭제 실패 안내가 이후 성공한 재조회에서도 남는 문제는 비차단 지적으로 기록하고 이번에는 수정하지 않았다. 한국어 통합 브라우저 외의 화면 및 슬롯별 검증은 별도로 구분했다.
- **통합 검증:** Linux, Node 26.13.1, Python 3.12.14, Chromium 159.0.8154.6의 격리 사본에서 `npm --prefix artex-web run build:static` 및 `npm --prefix artex-web run build`가 통과했다. `node --test artex-web/src/lib/{dashboard-read-model,dashboard-navigation,local-tracking,harness-jobs}.test.mjs web/test/traffic-view.test.mjs`의 26건과 `pytest -q tests/test_ui_existing_jobs.py::test_provider_edit_preserves_validated_environment_name tests/test_ui_existing_jobs.py::test_provider_and_full_experiment_crud_roundtrip`의 2건이 통과했다.
- **관찰 범위:** Chromium에서 전환된 조회 경로 8곳의 직접 진입·새로고침·키보드 탐색과 마운트 중 API·데모 호출 부재를 확인했다. 대조용 기존 데모 경로는 호출 계수가 증가했고 콘텐츠는 비활성 상태였다. 분리 SQLite 사본의 Findings 리비전 0·1은 입력 시 보관한 JSON·Markdown 바이트 및 기대 판정과 일치했다. Traffic의 범위 내 0건과 미설정, 뷰어 빌드 누락 503과 읽기 서버 단절 502를 각각 구분했고 사본 바이트는 유지됐다. 슬롯 검증에서 대시보드의 네 GET 상태, 구형 브라우저 저장 원문 무변경, 합성 제공자 설정 왕복을 확인했다. 실제 모델 제공자·대상·작업 실행 및 전체 테스트 스위트는 검증하지 않았다.

### 12월 1일 — `./start-server.sh` 실행 시 UI가 로딩 상태에 멈추고 버튼이 반응하지 않음

기준 `ef64132`에서 `./start-server.sh`로 로컬 UI(`127.0.0.1:3000`, `node server.mjs --dev`)와 작업 서버(`127.0.0.1:8766`)를 실행하면 `/dashboard/`의 4개 API(`/api/task-catalog`, `/api/harness/{jobs,providers,runs}`)는 직접 호출 시 모두 HTTP 200 JSON을 반환하지만, 브라우저 화면은 `"불러오는 중…"`에 멈추고 `/api/*` 요청이 0건이며 버튼 클릭도 반응하지 않았다. 커밋 `a402a58`에서 Next.js가 `16.2.9`에서 `16.4.6`으로 올라간 뒤 개발 클라이언트는 기본 활성화된 `reactDebugChannel`을 위해 `/_next/hmr?id=<htmlRequestId>`로 WebSocket을 연다. 반면 [artex-web/server.mjs](../../artex-web/server.mjs)의 `upgrade` 가드는 구경로 `/_next/webpack-hmr`만 허용하고 나머지를 즉시 `socket.destroy()`해 React Flight 초기 응답과 `hydrateRoot`가 완료되지 않았다.

- **독립 설계 검토 (Claude Code, 기준 `ef64132`):** Next 16.4.6 및 React Flight 개발 클라이언트 코드 경로에서 `/_next/hmr` 소켓 파괴가 `hydrateRoot` 미호출로 이어지는 인과를 검증했다. 또한 Next `getRequestHandler()`가 첫 HTTP 요청 시 자체 `upgrade` 리스너를 자동 등록하므로 `server.mjs`가 `app.getUpgradeHandler()`를 함께 호출하면 동일 소켓에 `handleUpgrade()`가 중복 실행돼 소켓이 다시 끊어지는 함정을 지적했다. 이에 따라 `server.mjs`의 `upgrade` 리스너를 순수 동기 보안 게이트로만 두고 허용 요청은 Next 자체 리스너에 위임하는 설계로 확정했다.
- **반영 (`4c5cb3f`):** [artex-web/hmr-upgrade.mjs](../../artex-web/hmr-upgrade.mjs)에 순수 판별 함수를 추가하고 [artex-web/server.mjs](../../artex-web/server.mjs)의 `upgrade` 리스너가 개발 모드·Next 리스너 등록 여부(`server.listenerCount("upgrade") > 1`)·단일 루프백 `Host`(`req.headersDistinct.host`)·없거나 동일 출처인 `Origin`(`req.headersDistinct.origin`)·정확한 경로 `/_next/hmr` 조건을 만족하지 않는 모든 업그레이드를 동기 `socket.destroy()`로 차단하도록 변경했다. [artex-web/server.test.mjs](../../artex-web/server.test.mjs)에 허용/거부 페어, HTTP `Host` 403, 프로덕션 모드 거부, Next 16.4.6 설치본 HMR 경로 드리프트 회귀 테스트를 추가했다.
- **독립 구현 검토 (Claude Code, 커밋 `4c5cb3f`, 승인):** 수정 파일 SHA-256(`server.mjs` `93fe8fe99abff7178fda379f891de8811b2187a63d88617a4c90f4efcace1ebe`, `hmr-upgrade.mjs` `28ae2dad90e28b52daf5d3945ecd13a131033c12deccb230f49786eb69d48a42`, `server.test.mjs` `33d5c4e848a40c8130a652b08acf544284a489d260cb7e0bf4bfc517f2fc7d37`) 기준으로 차단 지적 없이 승인했다. 비차단 참고로 `server.mjs`의 기존 Biome 서식/import 경고 유지, Next 자체가 거부하는 일부 음성 케이스 외 `/_next/hmr/`·`/_next/hmrx` 전용 게이트 케이스 추가 여지, `SIGKILL` 시 테스트 임시 디렉터리 잔류 가능성을 기록했다.
- **검증 환경·명령·관찰:** macOS, Node `v26.13.1`, Next.js `16.4.6`. `node --test artex-web/server.test.mjs`는 수정 전 유효 HMR 핸드셰이크에서 실패했고 수정 후 9/9 통과했다(유효 `Origin` 포함·생략 2건 모두 101 및 200ms 유지, `localhost`·중복 `Host`·타 출처/중복 `Origin`·`/_next/webpack-hmr`·`/foo`·초기 요청 전 업그레이드 모두 즉시 종료, HTTP `localhost` 403 유지, 기존 `artex-web/.next` 변경 없음). `(cd artex-web && node_modules/.bin/biome check hmr-upgrade.mjs server.test.mjs)`와 `git diff --check`가 통과했다. 격리 포트(`ARTEX_UI_PORT=3123 HARNESS_JOBS_PORT=8766 node server.mjs --dev`)를 Orca 브라우저로 열어 `새로고침` 버튼의 `__reactFiber$*`/`__reactProps$*` 부착, 초기 4개 API 200 응답 및 로딩 해소(`일반 파일 8건`, `일반 작업 7건`, `유효한 구성 5건`, `빈 목록 · 활성 0건`), 클릭 시 4개 API 재요청 200, `/_next/hmr?id=...` 60초 연결 유지 및 재로딩·중복 `handleUpgrade` 오류 부재를 확인했다.
- **미검증 범위:** 프로덕션 빌드(`.next/BUILD_ID`) 기반 실제 프로세스의 `upgrade` 거부는 단위 테스트로만 확인했으며, `artex-web/src/lib/*.test.mjs` 중 외부 키·별도 Go 소스가 필요한 기존 3건과 전체 Python 테스트 스위트는 실행하지 않았다.

### 12월 2일 — E2E 사이트의 로그인 이후 본문 변조 점검은 인증된 본문 준비 도구가 없어 REVIEW 로 남음

`prepare_e2e_body`와 `browser_login`이 필드별 클라이언트 측 변환 판정(`transformed` / `plain` / `not_sent` / `unknown`)을 `e2e_observations`로 보고하고 `transformed` 관찰 시 `e2e_guidance`가 활성화되더라도, `prepare_e2e_body`는 항상 비인증 브라우저 컨텍스트만 열어 인증 후 페이지에서 `page_gate`로 실패하며 `sqli_proof`·`xss_proof`·`file_download_proof` 프로필은 이 도구를 허용하지 않는다. 또한 `http_send`로 수동 본문을 작성해도 워커가 클라이언트 암호화/변환 값을 재현할 수 없다.

- **상태:** **미해결.**
- **현재 동작:** `e2e_guidance`는 `e2e_observations`에 기록된 `transformed` 필드에 대해 `http_send` 수동 본문 전송을 금지하고, 해당 필드의 값을 변경해야 하는 점검 후보는 `transformed` 필드를 사유로 명시해 `REVIEW`로 기록하도록 안내한다.
- **범위 밖:** 인증된 상태에서 앱의 클라이언트 변환을 거쳐 본문을 준비하는 신규 도구나 `prepare_e2e_body`의 인증 컨텍스트 지원은 아직 구현되지 않았다.

### 12월 2일 — 민감 필드가 `not_sent` 로 판정되면 `prepare_e2e_body` 가 본문을 그대로 반환함

`prepare_e2e_body` 는 가로챈 요청 본문을 도구 결과의 `body` 로 돌려준다. 민감 필드의 판정이 `plain` 또는 `unknown` 이면 본문을 보류하지만, `not_sent`(본문에서 입력값을 찾지 못함)이면 `transformed` 와 같이 반환한다(`tools/builtin/common/e2e_verdict.py` 의 보류 조건, `tools/builtin/common/e2e_body.py` 의 반환부). `not_sent` 에는 값이 정말 본문에 없는 경우(헤더 전송, 비밀을 쓰지 않는 요청)와 도구가 모르는 인코딩으로 본문에 들어 있는데 찾지 못한 경우가 섞여 있다. 뒤의 경우에는 되돌릴 수 있는 형태의 비밀이 든 본문이 모델, 이벤트, 실행 DB, 보고서로 나간다.

- **상태:** **미해결, 사용자 결정으로 현재 동작 유지(12월 2일).** 지금은 본문을 반환한다.
- **근거:** Claude Opus 독립 구현 검토(`task_ab71462755b2`) C-1 의 4번 항목. 검토자는 민감 필드가 `not_sent` 이고 어느 필드에도 귀속되지 않은 비어 있지 않은 값이 본문에 있으면 보류하는 방안을 제안했다. 이 방안은 값이 정말 없는 경우에도 워커가 본문을 받지 못하게 한다.
- **같은 검토에서 고치는 것:** 본문 전체 부분 문자열 검사, JSON 중복 키와 키 문자열, `=` 없는 form 조각, 각 값의 base64·hex·percent 디코드 뒤 평문 검사는 별도 수정으로 반영 중이다. 이 수정이 들어가면 `not_sent` 로 새는 경우는 도구가 디코드하지 못하는 인코딩으로 좁혀진다.
- **관련된 한계:** 민감 여부는 모델이 붙인 `sensitive`, `value_env` 사용, 선택자 문자열의 키워드(`password|passwd|secret|token|pin`)로만 정한다. 입력 칸의 `type="password"` 는 보지 않으므로, 선택자가 키워드를 피하고 모델이 표시하지 않은 비밀번호 칸은 보류 대상에서 빠진다.
- **미검증 범위:** 실제 대상에서 `not_sent` 가 나오는 빈도와 그때의 본문 내용은 확인하지 않았다. 판정 함수를 직접 호출한 탐침으로만 확인했다.

### 12월 11일 — BUG-04 UI 편집·PDF 격리 회귀

기준 커밋 `bb05094`에서 UI 테스트 8건이 실패했다. 작업 편집 6건은 삭제된 프리셋 두 개를 읽다가 실패해 편집 요청까지 도달하지 못했다. 두 구성을 임시 디렉터리에 만들고 마스킹된 값의 쓰기 거부, 리비전 충돌 시 원본 보존, 명시적 교체와 삭제를 검증했다. PDF 격리 테스트의 차이는 워커 시스템 프롬프트의 실행별 `trust_boundary`였다. 정해진 형식의 헤더가 한 번 나타나는지 확인하고 그 값만 정규화해 기존 호출 비교를 유지했다.

제공자 테스트에는 `auth_mode`와 `access_programs` 픽스처가 빠져 있었다. OAuth 제공자의 모델명만 수정하는 회귀 사례를 추가하자 두 설정이 디스크에서 사라졌다. UI 저장 시 기존 파일에서 두 값을 보존하고 클라이언트가 직접 보내거나 OAuth 주소를 바꾸면 원본 바이트를 유지하는지 확인했다.

Linux, CPython 3.12.14에서 `uv run --locked pytest tests/test_ui_job_edit_guards.py tests/test_ui_pdf_analysis.py tests/test_ui_provider_config.py` 결과가 8건 실패·84건 통과·1건 건너뜀에서 93건 통과·1건 건너뜀으로 바뀌었다. `uv run --locked pytest tests/test_ui_provider_models.py tests/test_ui_provider_runtime_keys.py`는 20건 통과했다. 변경한 Python 파일에 대한 Ruff 0.17.5 검사에서 기준 커밋과 동일한 `ui_jobs.py`의 E501 47건을 확인했다. 검증 범위는 로컬 테스트이며 실제 제공자 호출과 전체 스위트는 실행하지 않았다.

### 12월 12일 — BUG-16 · 게시 보고서를 열어 둔 동안 끝난 사후 Judge 판정이 보이지 않음

`8d60948`에서 보고서 요약은 실행별 `judge-summary`를 한 번만 조회했다. 사후 Judge가 실행 폴더에 결과를 게시하기 전과 Judge를 선택하지 않은 실행 모두 서버가 `absent`를 반환하므로, 사용자가 보고서를 다시 열어야 나중에 나온 판정을 볼 수 있었다.

요약 화면은 같은 실행의 결과를 3초 뒤 다시 조회하고 간격을 최대 15초까지 늘린다. Judge 실행 예산 15분과 게시 여유 1분을 기준으로 재시도 기간을 제한했다. 대기 중에는 Markdown에서 읽은 기존 표시를 유지하고 결과나 실패가 확인되면 조회를 멈춘다. 실행을 바꾸거나 화면을 닫으면 예약한 조회와 진행 중인 요청을 취소한다.

Linux, Node.js 26.15.0, `artex-web/`에서 단일 조회를 분리한 뒤 `node --test src/lib/published-report.test.mjs`로 5건의 실패를 재현했다. 수정 후 `node --test src/lib/published-report.test.mjs src/lib/harness-report.test.mjs src/lib/harness-read/report-view.test.mjs` 34건과 `node_modules/.bin/tsc --noEmit --incremental false`가 통과했다. 오프라인 Chromium 159에서 모의 응답으로 판정 7건 자동 표시, 완료 후 조회 중단, 실행 전환과 화면 종료 시 정리를 확인했다. 실제 서버·제공자 연동과 Python 판정 경로는 검증 범위에서 제외했다.

### 12월 12일 — BUG-16 · `report_finding`이 기록한 PASS/FAIL이 공개 시 조용히 REVIEW로 내려감

`97e0918`까지 `report_finding`은 모델이 제안한 FAIL을 `finding recorded: ...`로만 돌려주었다. `AgentLoop._execute`는 같은 호출에서 `assess_finding`으로 등급과 사유 코드(`WITNESS_NOT_ADMISSIBLE`, `EVIDENCE_NOT_LINKED`, `VERIFIER_REQUIRED` 등)를 이미 계산했지만, 그 결과는 이벤트·정산·보고서에만 남았다. 워커는 ENH-07 종료 전 점검에서 고칠 수 있는 코드에 한해 종료 직전에야 알았고, `VERIFIER_REQUIRED`·Strict Mode처럼 고칠 수 없는 코드는 끝까지 알지 못했다.

이제 등급 평가 실행(`assurance_policy`와 `evidence_lookup`이 모두 있는 루프)에서 `AgentLoop._admission_note`가 모델 보고 도구(`report_finding`·`report_review`)의 PASS/FAIL마다 한 줄을 만든다. 같은 호출의 tool 메시지 머리글 바로 아래, 비신뢰 출력 경계 밖에 `[host admission]`으로 기록되고, 워커 모델이 다음 요청에서 읽는다. 승인된 항목은 등급과 `EVIDENCE_ADMITTED`를, 강등될 항목은 사유 코드와 안내를 적는다. 안내는 고칠 수 있는 코드면 ENH-07의 `_defect_hints`(증거 위치·캡처 순번·고정 필드 문구)를, `VERIFIER_REQUIRED`면 계열 이름과 `VERIFIER_GATES`의 검증기 도구 이름을, 나머지 정책 코드면 고정 문구를 쓴다. 모델이 쓴 call ID·인용·check·target과 응답 내용은 넣지 않는다. 도구 결과 `content`, `TOOL_RESULT`·`FINDING` 이벤트, 저장된 finding과 assessment는 바뀌지 않으므로 공개 보고서 바이트도 그대로다. REVIEW, 검증기·규칙 도구의 결과, 등급 평가를 하지 않는 기존 루프에는 줄을 붙이지 않는다. 엔진 최종화는 승인을 유지하거나 낮출 수만 있어 승인 안내에도 그렇게 적었다.

Linux, Python 3.12.14, pytest 9.2.0에서 `uv run --locked pytest tests/test_report_finding_admission.py`를 수정 전 `agent_loop.py`로 돌리면 11건 실패·3건 통과(안내가 없어야 하는 대조 사례), 수정 후 14건 통과했다. `report_finding`·`verdict_tiers`·`pre_exit_format_gate`를 참조하는 Python 테스트 51개 파일은 수정 전후 모두 같은 19건이 실패했다(`test_architecture.py`의 기존 의존 위반, `test_intent_lineage_*`의 기준 트리 비교, `test_scan.py`의 파생 증거 링크 등, 이번 변경과 무관). Ruff 0.17.5 검사는 변경한 두 Python 파일에서 통과했다. 스크립트 모델과 가짜 실행기로 확인했으며 실제 `report_finding` 핸들러·트랜잭션 저장소·엔진 최종화를 거치는 실행과 실제 제공자 호출은 검증하지 않았다.

### 12월 12일 — BUG-26 · UI 작업 편집 시 검증 설정 유실

`7ff123b`에서 작업 편집 API로 목표만 바꾸면 저장된 실험 JSON의 `passive_http_verify` 설정이 사라졌다. 이제 편집 API는 해당 값을 원본 JSON에서 복사한다. 회귀 테스트는 활성화·명시적 비활성화·미선언을 구분하고, 기존 `frontier_coverage_gate` 및 `private_tools.auth_token_tamper_verify` 선언도 저장과 재로딩을 거쳐 보존되는지 확인한다. 작업 시작 API의 HTTP 400 `write_policy_unsupported` 응답과 실행 디렉터리가 생성되지 않는 것도 검증했다. BUG-26의 UI 실행 옵션 전달과 CLI·UI 실행 인자 비교는 아래 후속 커밋에서 마쳤다.

Linux, Python 3.12.14, pytest 9.2.0에서 신규 편집 테스트는 수정 전 활성화·비활성화 두 사례에서 실패했고 미선언 사례는 통과했다. 수정 후 `.venv/bin/python -m pytest -o addopts='' -q tests/test_ui_jobs*.py tests/test_run_plan*.py tests/test_server*.py tests/test_ui_job_edit_guards.py`는 106건 통과, 1건 건너뜀, 1건 실패였다. 실패한 CLI 설정 검사는 `docs/Labbit점검기준표.pdf`가 없어 `checklist_pdf_invalid_path`를 반환했고, `7ff123b`의 아카이브에서도 동일하게 실패했다. `.venv/bin/ruff check src/base_harness/ui_job_config.py tests/test_ui_jobs_verification_config.py`는 Ruff 0.17.5에서 통과했다.

후속 커밋에서 작업 서버(`UiJobService._prepare_run`)가 만드는 `Harness`에 `frontier_coverage_gate`, `passive_http_verify`, `auth_token_tamper`를 `run-plan`과 같은 값으로 넘긴다. 이전에는 실험 파일에 선언해도 UI 시작·복구 실행에 플래너 게이트와 두 검증 도구가 빠졌다. 두 검증 도구의 산출물 폴더는 `Harness`가 실행 폴더 아래에 정하므로 별도 인자는 없다. 새 회귀 테스트는 실제 시작 API로 실행한 뒤 같은 실행의 `experiment.effective.json`으로 복구 재구성(`_rebuild_for_recovery`)을 거쳐, 두 경로의 전달 인자와 생성된 `Harness` 보유값이 실험 파일을 읽은 값과 같은지 확인한다(선언·미선언 대조). 또 `run_plan.py`와 `ui_jobs.py`의 `Harness(...)`·`PolicyConfig(...)` 키워드를 AST로 비교해, CLI 키워드는 UI가 전달하거나 사유가 적힌 미지원 목록(CLI 전용 플래그, `contract_checks_unsupported`, `checklist_pdf_unsupported`, 정책의 `write_policy_unsupported`)에 있어야 한다. `write_policy` 거부는 바꾸지 않았다.

같은 환경에서 신규 테스트 3건은 `ui_jobs.py` 수정 전 실패, 수정 후 통과했다. `.venv/bin/python -m pytest -o addopts='' -q tests/test_ui_jobs*.py tests/test_run_plan*.py tests/test_server*.py tests/test_ui_job_edit_guards.py tests/test_oracle_ui_jobs.py tests/test_ui_recovery.py tests/test_enh06_recovery.py`는 169건 통과, 1건 건너뜀, 1건 실패(위와 같은 `checklist_pdf_invalid_path`)였다. Ruff는 테스트 파일에서 통과했고 `ui_jobs.py`의 E501 26건은 수정 전과 같으며 변경 줄에는 없다. 스크립트 모델로 확인했으며 실제 제공자 호출과, 검증 도구가 대상에 실제 요청을 보내는 실행은 검증하지 않았다.

### 12월 13일 — Iter57a · 관찰된 POST 경로가 `write_policy.allow` 쓰기를 막고, 단계 전용 BOLA 도구가 일반 워커에 노출됨

실행 `3d8b3180`(R37–R39)·`ac1ed2ac`(R19)에서 `write_policy.allow` 경로(`/api/inquiries`, `/api/document-center/consultations`)로 보낸 `http_send` POST가 `BOLA_POST_EXACT_GRANT_REQUIRED`로 끝났다. 원인: 어느 워커든 식별자가 든 POST가 성공하면 `app_summary`가 `observed_post` 후보를 만들고, `app_worker`가 그 URL을 실행 전체의 `BolaPostGate`에 `guard_url`로 영구 등록했다. 이후 그 경로의 POST는 워커의 프로필과 상관없이 정확 승인(`ExactPostGrant`)을 요구했다. 정책 가드는 이미 W1–W9 검사를 통과시키고 쓰기 예산 1건을 차감한 뒤였으므로, 요청은 보내지 않고 예산만 소모했다(수정 전 재현: `approval_ref=WRITE-POLICY-0`, 전송 0건, 차감 1건).

수정: 관찰로 생긴 경로는 `guard_observed_url`로 따로 등록한다. 사례 경로(생성자·`guard_url`)는 지금처럼 항상 정확 승인을 요구한다. `app_worker`는 BOLA가 아닌 intent(`bola_idor` 프로필이 아니고 `bola_candidate_id`도 없는 경우)의 워커만 `bind_policy_writer`로 등록하고, 워커가 끝나면 해제한다. 관찰된 경로에서 승인이 없는 호출은 실행의 `WritePolicyLedger.holds_ticket`이 같은 워커·호출·메서드·정규화 URL의 유효한 티켓을 확인한 경우에만 통과한다. 이 조회는 티켓을 소비하지 않는다. 통과한 호출은 `_used`에 기록되고, 프록시는 같은 준비 요청 다이제스트를 한 번만 받아들인다. BOLA 워커, 사례 경로, 티켓이 없는 호출, 정책이 거부한 쓰기(본문·거부 목록·`allow` 밖 경로)는 그대로 거부된다. 대화형 `http_send` 승인만 있고 쓰기 정책 티켓이 없는 POST(W7 계정이 아닌 문맥 등)도 계속 정확 승인을 요구한다.

실행 `35442604`(R17)·`ac1ed2ac`(R7)에서는 교차 계정 GET 200을 본 일반 `bola_idor` 워커가 `bola_seed_inquiry_list`·`bola_pin_account_list` 등을 호출해 `stage_not_open`·`candidate_not_selected`로 끝났다. 원인: 플래너는 도구를 고르지 않으므로(`tools: []`) 워커 도구가 프로필 전체에서 파생되었다. 플래너가 연 단계에서 후보 intent에 찍어 줄 때만 성공하는 핀·시드 도구 6개도 함께 노출되었다. 이제 `WorkerProfileDefinition.resolve_tools`는 파생 집합에서 `STAGE_STAMPED_TOOLS`를 뺀다. 하네스가 찍은 단계 집합(`_DISCOVERY_STAGE_TOOLS`, `_LIST_COLLECTION_TOOLS`)에는 그대로 남는다. 일반 워커는 `bola_verify_case`를 그대로 받으므로 시드 영수증 없이 읽기 사례를 검증할 수 있다. 단계 검토·후보 선택·이중 주체 검사 자체는 바꾸지 않았다.

Linux, Python 3.12.14, pytest 9.2.0에서 신규 `tests/test_bola_post_gate_write_policy.py`(9건)와 `tests/test_bola_stage_tool_scope.py`(4건)가 통과했다. 신규 기호에 의존하므로 수정 전 트리에서는 수집 단계에서 실패하며, 같은 시나리오를 수정 전 코드에서 스크립트로 재현했다. BOLA·쓰기 정책·프로필·플래너·앱 관련 36개 파일, 1077건 중 2건이 실패했다(`test_bola_route_ownership.py::test_completed_stage_without_receipt_does_not_reissue_or_widen_access`, `test_intent_lineage_live_host.py::test_worker_acquires_reference_login_by_planner_alias_without_username`). 두 건은 수정 전 트리에서도 같은 이유로 실패한다. 변경 파일은 Ruff 0.17.5 검사를 통과했다. 스크립트 모델과 모의 전송으로만 확인했으며, 실제 프록시를 거친 `bank.ctype.cloud` 실행과 실제 제공자 호출은 검증하지 않았다.

**Iter57a 권한 경계 재검토 (기준 `bc049b8`).** 인수 기준은 원장 조회 중 워커 바인딩이 해제·교체되거나 경로가 정확 승인 사례로 승격되면 해당 요청의 전송이 0건이어야 한다는 것이다. 새 바인딩은 이전 바인딩의 미사용 프록시 통과권을 사용할 수 없다. 같은 사례 경로의 동등한 URL 표기도 정확 승인이 필요하며, 원장 티켓은 사용자 정보가 포함된 URL에 사용할 수 없다.

조회 후 가드가 바인딩과 사례 경로를 다시 대조하지 않아 전송을 허용했고, 바인딩 교체 뒤에도 이전 프록시 통과권이 유효했다(P1). 바인딩마다 통과권을 보관하고 조회 결과를 적용하는 잠금 안에서 바인딩과 경로를 다시 검사하도록 수정했다. 경로 키가 원문 표기를 사용해 동등한 관찰 경로에 일반 쓰기를 허용한 문제(P1)도 수정했다. 경로 분류에는 HTTPX 전송 표기와 퍼센트 인코딩 정규화를 적용한다. 정확 승인은 계속 원래 URL과 준비 요청 다이제스트를 대조한다. 티켓 조회에서 URL 사용자 정보가 정규화 과정에 빠져 다른 URL과 일치하던 문제도 차단했다.

Linux, Python 3.12.14, pytest 9.2.0에서 바인딩·승격 4건과 경로 표기 3건, 티켓의 사용자 정보 거부 단언은 각 수정 전 실패했다. 수정 후 `.venv/bin/python -m pytest -o addopts='' -q tests/test_bola_post_gate_write_policy.py tests/test_bola_stage_tool_scope.py tests/test_worker_profiles.py` 80건이 통과했다. 같은 명령으로 `tests/test_bola_post_gate.py`, `tests/test_proxy_default_port.py`, `tests/test_proxy.py`, `tests/test_write_policy.py`, `tests/test_write_policy_multipart.py`, `tests/test_bola_post_review_book.py` 276건이 통과했다. Ruff 0.17.5는 검토 대상 Python 파일에서 통과했고 저장소 전체 검사에서는 해당 파일 밖에 209건이 남았다. 검증 범위는 로컬 테스트까지다. 실제 제공자·외부 대상 실행과 Claude의 독립 설계·구현 검토는 수행하지 않았다.

### 12월 14일 — Iter58b · 요청 본문 `bytes` 표현 차이로 Judge가 정상 인용을 `snapshot_mismatch`로 제외함

실행 `758938ff`에서 내용이 같은 인용 2건이 `snapshot_mismatch`로 제외되었다. 원인: 도구 HTTP 클라이언트(`tools/builtin/common/http.py`)는 요청 본문을 `state: captured`로 기록하면서 `bytes`를 남기지 않는다. 트래픽 저장소(`TrafficStore.append` → `public_transaction`, 본문 상한 있음)는 `redact_traffic_record`에서 남긴 텍스트의 UTF-8 길이를 `bytes`로 채운다. 반면 워커가 스냅샷용으로 만드는 사본(`TransactionStore.records` → `public_transaction`, 상한 없음)에는 숫자가 없었다. Judge(`judge_cli._section_conflicts`)는 크기 예외를 적용할 때 스냅샷 쪽에도 정수 `bytes`를 요구하므로 두 정상 사본을 서로 다른 캡처로 판정했다.

수정: `public_transaction`이 `bytes`가 없는 `captured` 본문에 남긴 텍스트의 UTF-8 길이를 채운다. 이 함수는 두 사본이 공유하는 투영이므로, 새 실행에서는 두 사본의 값이 같다. 이미 기록된 값(응답 본문의 캡처 크기)은 바꾸지 않는다. `mask_record`는 바꾸지 않았으므로 보관된 행을 다시 투영해도 저장된 표현과 공개 사본 해시가 그대로다. 보관된 이전 스냅샷에는 Judge가 `bytes` 키가 아예 없는 경우를 기존 조건(저장 캡처의 값이 저장 텍스트 크기이고 양쪽 모두 잘리지 않음)에서만 허용한다. 값이 있는데 정수가 아니거나 음수이면 계속 충돌이다. 본문 텍스트·상태·잘림 표시·헤더·상태 코드·URL·메서드·`execution`·소유자 식별자 차이도 계속 `snapshot_mismatch`이다. 선택 규칙이 바뀌었으므로 `SELECTION_POLICY`를 `judge-selection-7`로 올렸다.

Linux, Python 3.12.14, pytest 9.2.0에서 `tests/test_judge_snapshot_binding.py`의 신규 사례는 수정 전 트리에서 17건 실패했다(정렬된 사본 비교, 레거시 사본 허용, 정책 문자열). 수정 후 `.venv/bin/python -m pytest -o addopts='' -q tests/test_judge.py tests/test_judge_snapshot_binding.py tests/test_redaction*.py`는 1921건 통과했다. 전체 `tests`는 92건 실패했으며, 실패한 파일들을 수정 전 트리에서 다시 실행해 같은 92건이 실패함을 확인했다(신규 실패 0건). 변경 파일은 Ruff 0.17.5 검사를 통과했다. 실행 `758938ff`의 보관 DB로 Judge를 다시 돌리는 확인과 실제 제공자 호출, Claude의 독립 설계·구현 검토는 수행하지 않았다.

### 12월 14일 — Iter58b 교차 검토 · 본문 크기의 자료형 오류를 놓침 (P2)

`3f5b3c2`의 인수 기준은 Judge가 스냅샷과 공개 트래픽 사본의 `bytes`가 있으면 음이 아닌 정수만 허용하고, 구형 스냅샷의 키 누락에는 기존 크기·잘림 조건을 적용하는 것이다. Python 딕셔너리 비교에서 `False`와 `0`, `True`와 `1`, `3.0`과 `3`은 같아 자료형 검사를 건너뛰었다. 두 사본에 같은 음수나 null이 있어도 통과했다. `_section_conflicts`가 동등성 비교 전에 양쪽의 크기와 잘림 표시를 검사하게 고쳤다. 구형 스냅샷과 대조할 때도 공개 사본의 잘못된 크기를 거부한다. `judge-selection-7`의 허용 조건을 그대로 적용한다.

Linux, Python 3.12.14에서 `.venv/bin/python -m pytest -o addopts='' -q tests/test_judge_snapshot_binding.py --tb=line`으로 수정 전 7건 실패를 확인했다. 수정 후 `.venv/bin/python -m pytest -o addopts='' -q tests/test_judge_snapshot_binding.py tests/test_redaction*.py tests/test_judge.py`는 1,928건 통과했다. 고정 입력의 원래 JSON 해시와 `mask_record`를 거친 사본의 해시도 대조했다. Ruff 0.17.5로 `.venv/bin/ruff check src/base_harness/judge_cli.py src/base_harness/redaction.py tests/test_judge_snapshot_binding.py`가 통과했다. 전체 테스트, 실제 보관 DB 재실행, 실제 제공자 호출, Claude의 독립 설계·구현 검토는 수행하지 않았다.

### 12월 14일 — Iter58a · 전송 전 인증 문맥 거부 1건이 실행 전체의 비밀 범위를 닫음

실행 `758938ff`(R4, 트래픽 순번 25)에서 자격 증명 요청이 `AuthContextStore.inject`의 `identity revalidation is unavailable`로 거부되었다. 요청은 만들어지지도 전송되지도 않았다(`response` 없음, `prepared_request_sha256` 없음). 그런데 `send_recorded`는 "자격 증명 요청이고 응답이 없음"만 보고 이 기록을 `unattested`로 저장했고, `TransactionStore.add`가 `capture_unattested` 공백을 열었다. 공백은 실행 단위로 해제되지 않으므로 R4–R25 동안 `run_notes` 전달 71건 중 56건 보류, 메모 쓰기 21건 거부, 발견 5건 보류, `run_api_inventory` 차단(`secret_coverage_incomplete`)이 이어졌다.

수정: `_exchange`가 `_WireProgress`에 자격 증명 주입(문맥·변형 주입 성공, 쿠키 세션 부착)과 클라이언트 진입을 표시한다. `send_recorded`는 넷 다 없고 `prepared_request_sha256`과 응답도 없는 오류 기록만 전송 전 거부로 보고 `raw`로 저장한다. 이 기록에는 호출자가 넘긴 요청만 있으므로 원본 그대로 색인된다. 주입 뒤 예산 거부, 전송 시도 뒤 오류, 준비 요청이나 응답이 있는 미증명 기록은 그대로 `capture_unattested`다. 또한 실행의 비밀 색인이 처음 불완전해질 때 엔진 이벤트 `secret_coverage_first_gap`을 한 번 남긴다(`gap`, `producer`, `capture_seq`, `traffic_seq`; 값·다이제스트·URL 없음).

Linux, Python 3.12, pytest 9.2.0에서 신규 `tests/test_presend_secret_coverage.py` 13건이 통과했고, 그중 전송 전 거부 2건은 `http.py` 판정만 되돌린 트리에서 실패했다. `uv run pytest tests/test_presend_secret_coverage.py tests/test_run_secret_coverage.py tests/test_run_secret_coverage_rule.py tests/test_run_notes.py tests/test_run_api_inventory.py tests/test_run_api_inventory_pages.py tests/test_auth_context_handoff.py tests/test_browser_login_secret_coverage.py tests/test_sqlmap_attestation.py tests/test_http_tools.py tests/test_enh06_checkpoint_contract.py tests/test_recovery_discovery_handoff.py tests/test_api_inventory.py tests/test_coverage_unlock_seam.py`는 588건 통과했다. 전체 스위트의 실패 92건은 수정 전 트리(`d3ff0b2`)에서도 같은 92건이 실패한다. 변경 파일은 Ruff 검사를 통과했다. 모의 전송과 스크립트 모델로만 확인했으며 실제 대상 재실행과 Claude의 독립 설계·구현 검토는 수행하지 않았다.

#### 교차 검토와 직접 수정

기준 커밋 `f41af17`. 인수 기준은 자격 증명 준비 중 오류 시 공개 보류, 사전 검증 거부 시 공개 유지, 첫 공백의 생산자·순번 보존, 재개 전후 이벤트 한 건이다. 수정 전 쿠키 헤더 준비 후 오류와 파생값 등록 후 오류가 모두 `raw`로 처리됐다. 동시 수집과 재진입에서는 첫 공백의 생산자가 `tool_capture`에서 `secret_registration`으로, 두 순번이 모두 1에서 2로 바뀌었다. 이벤트 콜백이 수집 스레드를 기다리면 해당 스레드도 이벤트 잠금을 기다렸다. 강제 종료된 실행의 복사본에 첫 공백이 있으면 복구가 두 번째 이벤트를 추가했다.

인증 저장소가 자격 증명을 준비하기 전의 검증 거부만 명시적으로 확인한다. 트랜잭션 저장소는 최초 전환과 같은 잠금 구간에서 이벤트 필드를 확정한다. 엔진은 시작 전 공백을 인계받고, 이벤트 잠금 경합 시 전달을 대기시키며, 실행 종료 시 리스너를 해제한다. 복구 계획은 공개 SQLite 이벤트에서 기존 첫 공백 유무를 읽고, 복구 실행의 비밀 범위는 계속 불완전으로 표시한다.

Linux, Python 3.12.14, pytest 9.2.0. 위 집중 테스트 명령의 14개 파일과 `tests/test_enh06_recovery.py`, `tests/test_auth_context_store.py`를 `.venv/bin/python -m pytest -o addopts='' -q`로 실행해 722건이 통과했다. Ruff 0.17.5로 원 변경과 직접 수정에 포함된 Python 파일을 확인했다. 검증 범위는 로컬 모의 전송, 스크립트 모델, 실제 SQLite 강제 종료·복구까지다. 별도 Claude 설계·구현 검토와 실제 대상 재실행은 미수행이다.

## 나중에 고칠 항목

### 12월 3일 — 전체 pytest 스위트가 5분 30초가량 걸린다 (미해결)

`.venv/bin/python -m pytest -q -p no:cacheprovider` 한 번이 이 장비에서 약 328초다(12월 3일 세 차례 측정, 테스트 파일 255개). 작은 수정마다 워커와 코디네이터가 한 번씩 돌리므로 수정 한 건의 확인에 10분 이상이 든다. 같은 작업 트리에서 두 워커가 동시에 돌리면 서로의 중간 상태가 섞여 프롬프트 테스트가 일시 실패한 사례도 있었다(`task_46084be0372f` 보고). 원인(느린 테스트의 분포, 실제 브라우저·프록시 테스트의 비중, 병렬 실행 가능 여부)은 조사하지 않았다. 사용자 지시로 나중에 고칠 항목에 올린다.
