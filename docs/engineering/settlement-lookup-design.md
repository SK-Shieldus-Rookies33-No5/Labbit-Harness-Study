# 정산 공개 리비전 조회와 SQLite 분리 복원 설계
작성 일시: 2026-11-26 19:18 KST (UTC+09:00)
수정 일시: 2026-11-27 09:09 KST (UTC+09:00)

기준은 `fb3584e`의 코드와 통합 제안이다. 승인 실행과 오프라인 평가의 공개 리비전 저장·조회 계약을 구체화한다. 게시된 결정이 목표 판정의 정본이다. 정상 종료한 메모리 결과에 정산이 없으면 `incomplete`이고, 이미 게시된 판정의 결손·손상은 해당 조회 계약에 따라 처리한다. [통합 제안](../reviews/settlement-refactoring.md) · [승인 실행 설계](../reviews/approval-settlement-workflow.md) · [오프라인 평가 명세](../reviews/reviewed-evidence-settlement.md)

## 인수 기준

- 운영자는 두 v1의 게시된 판정과 각 리비전의 증거를 분리 SQLite에서 조회한다. 평가의 실행 상태와 원본 종료 사실은 결과·목록·스냅샷·회고에서 각각 식별할 수 있다.
- 구조 조회는 한 읽기 스냅샷에서 식별자·결정·마감·저장 바이트·공개 증거를 검증한다. 실패는 진입점별 고정 코드로 관찰하고, CLI 원문과 v2의 기존 조회 동작은 기준선과 대조한다.
- 최초 및 정정의 복원은 DB 외부에 보관한 바이트, 결정 ID와 증거 기대값에 대조한다. 손상·경합 대조군은 조회 전후 DB 및 폴더 불변으로 확인한다.

## 현행 호출자와 관찰되는 동작

| 소유자와 진입점 | `fb3584e`에서 확인한 입력·출력과 제약 |
|---|---|
| `RunDB.publish()`, `publish_summary()`, 정정 저장 경로 | 보고서 행의 메타데이터와 JSON·Markdown BLOB, `archive.head`를 기록한다. `publish()`는 기대 헤드와 현재 결정이 있으면 내장 결정 ID를 검사한다. `RunDB.history()`는 `public_reports.meta`를 순서대로 읽는다. 이력 스키마는 1이다. [저장소](../../src/base_harness/run_db.py) |
| `RunDB.result(run, revision=…)`, `RunManager.get_result()` | DB 결과 복원은 한 읽기 트랜잭션에서 보고서와 결정을 선택한다. 현재 리비전은 `runs.current`, 이전 리비전은 내장 `settlement.id`로 결정 행을 찾으며, 공개 값 객체인 `EngineRunResult`를 반환한다. 결정 부재는 `ValueError("published decision missing")`다. 현재 리비전은 내장 정산이 없어도 행이 있으면 복원한다. 매니저는 등록된 실행의 메모리 결과 또는 아카이브 결과를 반환한다. HTTP `GET /runs/{id}/result`와 `/results`가 이를 소비하고, 복원된 스냅샷·상태·산출물도 이 경로에 의존한다. [저장소](../../src/base_harness/run_db.py) · [매니저](../../src/base_harness/engine/manager.py) · [HTTP](../../src/base_harness/server/api.py) |
| `RunDB.summary()`, CLI `summary` | 라이브러리는 현재 결정의 `validations`에서 `missing` 이름을 정렬하고 결정이 없으면 `null`을 반환한다. CLI는 `summary()` 뒤 `outcome()`을 다시 호출해 `missing_criteria`를 덮어쓴다. 두 호출의 스냅샷은 다를 수 있다. [저장소](../../src/base_harness/run_db.py) · [CLI](../../src/base_harness/run_db_cli.py) |
| `load_revision_view()`, 매니저의 `read_report_revision()` | HTTP `GET /runs/{id}/report/revisions`는 메타데이터 목록을 내고 `/{n}`과 `/{n}/items/{item_id}`는 선택 본문·항목을 투영한다. 목록은 각 행의 `registered=true`, `readable=null`을 표시한다. 본문 조회는 결정 행을 요구하지 않는다. SQLite가 없는 과거 파일 아카이브의 등록된 이력도 읽는다. CLI `revisions`는 SQLite 메타데이터 목록과 마지막 행 번호를 반환한다. [리비전 조회기](../../src/base_harness/report/revision_view.py) · [HTTP](../../src/base_harness/server/api.py) · [CLI](../../src/base_harness/run_db_cli.py) |
| `load_retrospective_accounting()`, CLI `retrospective` | 분리 DB 경로와 명시한 실행 ID·리비전을 받는다. 선택 JSON, 존재하는 리비전 0, 공개 결정으로부터 `retrospective_accounting_view`를 만든다. 결정 행 결손·불일치는 `completeness_and_accounting_status=settlement_integrity_error`와 종료 0으로 드러난다. 스키마·식별자·입출력 등의 구조 오류는 stderr에 코드를 기록하고 종료 1이다. [회고 조회기](../../src/base_harness/report/retrospective_accounting.py) · [회고 CLI](../api/retrospective-cli.md) |
| CLI `export`, HTTP 공개본·추적 내보내기 | CLI는 DB 경로와 형식, 선택 리비전으로 `RunDB.report()`를 호출하고 저장 BLOB을 stdout에 쓴다. 기본 HTTP JSON·Markdown 내보내기(`GET /runs/{id}/export?format=…`, `GET /runs/{id}/exports/{format}`, `POST /runs/{id}/exports`)와 명시 리비전 `GET /runs/{id}/report/revisions/{n}/published/{format}`은 `_send_published()`를 거친다. 이 경로는 결과 복원과 공개 투영 검사를 거쳐 저장 바이트를 첨부한다. `…/{n}/exports/{json 또는 evidence_zip}`은 선택 리비전의 상세 투영을 `base-harness-revision-trace-1` JSON 또는 증거 ZIP으로 생성한다. 등록한 분리 DB의 추적 내보내기는 파일을 쓰지 않는다. [HTTP](../../src/base_harness/server/api.py) · [추적 내보내기](../../src/base_harness/report/revision_export.py) · [CLI 안내](../api/run-db-cli.md) |

## 제안하는 저장 식별자와 공개 본문

| 모드 | 생성 선택자와 저장 규칙셋 | 최초·후속 JSON 표식과 보고서 이력 |
|---|---|---|
| 기존 v2 | 기존 선택 규칙, `runs.version=csv-summary-v2` | 리비전 0은 `base-harness-export-1`이다. 내장 결정에 부모가 있고 기존 export 형식을 보존한 정정도 같은 표식을 쓴다. 그 외 후속 보고서는 `base-harness-report-rev-1`이다. 리비전 0의 본문 `revision` 생략 호환, 이력 스키마 1, 기존 결정 ID와 저장 바이트를 보존한다. |
| 승인 실행 v1 | `execution.mode=approval_workflow_v1`, `runs.version=approval-workflow-v1` | 최초·정정 모두 `base-harness-approval-workflow-rev-1`, 이력 스키마 2. |
| 오프라인 평가 v1 | `assessment.mode=reviewed_evidence_v1`, `runs.version=reviewed-evidence-v1` | 최초·정정 모두 `base-harness-reviewed-evidence-rev-1`, 이력 스키마 2. 수신증의 `version`도 `reviewed-evidence-v1`이다. |

`archive.version=1`은 세 경로가 공유하는 SQLite 컨테이너 형식이다. 정산·정정 결정 ID 파생, 게시, 결과 복원, 리비전·회고·요약의 규칙셋은 `runs.version`에서 선택한다. `runs` 테이블 또는 `runs.version` 열이 없는 과거 DB는 종전 조회 경로를 사용한다. 명시된 미지원 규칙셋은 구조 검증에서 거부한다. 독립 모드 열을 추가하거나 과거 DB를 갱신하지 않는다. 기존 v2의 정산 없는 보고서 리비전과 자체 커밋 게시 호출도 유지한다. 평가 가져오기 자격은 별도로 검사하며 명시된 `csv-summary-v2`와 `approval-workflow-v1`만 허용한다. 버전 없는 DB의 종전 조회가 성공해도 평가 입력은 `assessment_source_invalid`다. v2 결정의 `unfinished` 생략은 선택 리비전의 선언이 비었거나 사전에 선언한 작업의 충족을 기계적 기록으로 모두 입증한 경우에만 빈 배열로 수용한다. 그 밖에는 평가 ID·DB 생성 전 거부한다. [평가 상세의 필수 작업 매핑](settlement-assessment-design.md#필수-작업-매핑)

### 공개 JSON과 이력의 저장 위치

- **공통 v1 게시 투영.** 보고기는 정산기에서 받은 공개 결정과 확정된 증거 참조를 입력으로 삼아 JSON과 Markdown을 만든다. 최초 번호는 0이고 운영자 정정이 다음 번호를 하나씩 사용한다. 최초와 정정이 두 v1의 게시 종류다. JSON에 `schema_version`, `run_id`, 정수 `revision`, `settlement`와 모드별 공개 증거를 넣는다. `public_reports.meta`에는 `run_id`, `revision`과 기존 메타데이터에 더해 `decision_id`, `json_sha256`, `markdown_sha256`을 기록한다. `created_at`은 해당 보고서의 `generated_at`과 같다. 두 해시는 **실제 저장 BLOB 전체**에 대한 소문자 16진 SHA-256이다. 직렬화가 끝난 최종 바이트를 재인코딩 없이 해시한다. 공유 `ReportRevisionMetadata`에는 기본값이 있는 선택 필드로 추가하고 v1에서 필수화한다. 두 v1의 JSON과 Markdown에는 현재 리비전의 메타데이터·전체 BLOB 해시·내장 보고서 이력을 두지 않는다. 정정기도 같은 규칙으로 두 형식을 렌더링한다. 게시기는 최종 바이트를 먼저 확정하고 해시를 이력 행에 기록한다. 정산 내부의 증거·원본 파일 해시는 각각의 참조에 그대로 둔다. [공통 게시의 쓰기 순서](settlement-publication-design.md#검증쓰기커밋-확인-순서)
- **승인 실행 공개 투영.** 생산자가 승인 범위의 원본을 기록하면 공개 사본 작성기가 마스킹한 사본과 공개 해시를 만든다. 게시기는 `objective.required_work` 선언 맵, 해당 리비전의 결정 `work_items`, `unfinished`, 종료 사실, 공개 검증에 필요한 사본을 같은 리비전에 고정한다. 재신청이 승인됐다면 유효한 자식 요청의 공개 ID, 범위·완료 참조, 증거 키·공개 해시를 항목과 연결한다. 요청이 0건인 항목도 항목 기록에 한 번 나타나며 기계적 미승인·미완료 집합은 `unfinished`와 일치한다. 정산기의 기존 단일 문자열 `reason`을 보존하고, 마감 때 해결되지 않은 항목과 종료 사유만 정렬·중복 제거한 `reasons`에 담는다. 운영자는 해당 리비전의 판정·범위·증거를 읽고 평가 가져오기는 같은 실행·항목·범위·리비전으로 귀속을 대조한다. 공개 근거는 JSON과 결정의 허용 필드에 보관한다. 승인 정책, 인증 주체 ID, 내부 상태와 감사 원본은 접근 제한 저장소에 둔다. [승인 설계](../reviews/approval-settlement-workflow.md) · [통합 제안](../reviews/settlement-refactoring.md)
- **평가 공개 투영.** 가져오기가 고정한 원본 실행 ID·선택 리비전·파일 해시는 `runs.criteria`의 봉투에 귀속시키고 `reviewed_evidence_copies.run`과 `traffic_entries.run_id` 열에는 평가 ID를 저장한다. 거래 JSON의 `run_id`는 봉투의 원본 실행 ID와 일치한다. `record_json`의 UTF-8 바이트와 사본 BLOB은 같은 정규 바이트이며 매니페스트 해시를 계산할 때 사용한다. 공개 투영기는 거래·스냅샷·워커 요약을 마스킹해 `reviewed_evidence_copies`와 매니페스트를 기록한다. 제품 `RunDB.initialize()`와 `RunDB.backup()`이 공통으로 호출하는 `_check_tables()`의 공개 허용 목록에 평가 증거 테이블 `reviewed_evidence_copies`를 등록한다. 평가 상태는 기존 `runs` 테이블의 `evaluation_status` 열을 사용한다. 정산기와 조회기는 선택 리비전의 JSON 사본을 정규화해 사본 BLOB, 매니페스트 및 인용 키·해시와 비교하고, 거래는 `traffic_entries.record_json`에서도 다시 대조한다. 단계 인용은 `kind, id, worker_run_id`에 귀속되고 실행 단위 스냅샷만 명시적 `null` 귀속을 허용한다. 결정의 `status`·`stop_reason`·`unfinished`는 원본의 종료 사실이며, `evaluation_status`와 종료 수신증의 `phases`는 평가기의 사실이다. JSON과 Markdown은 두 종료 상태, 판정·보증·인용·사본 해시, 증거가 부분적으로 제공된 범위와 평가 보증의 한계를 전달한다. 단일 `reason`은 명세의 우선순위를 따른다. 정정에는 공개 `correction.kind`와 `note_sha256`을 사용하며 운영자 메모·신원·nonce와 모델 교환 원문은 접근 제한 감사에 둔다. 공개 검증은 봉투의 `runs.criteria_hash`, 수신증 체인과 커밋먼트의 형식·결합을 확인한다. 승인한 원본 파일 및 비공개 커밋먼트 원문은 권한 있는 감사자가 별도로 확인한다. [오프라인 평가 명세](../reviews/reviewed-evidence-settlement.md)

| 규칙셋 | JSON 최상위 필수 키와 의미 |
| --- | --- |
| 두 v1 | `schema_version`, `run_id`, `revision`, `generated_at`, `settlement`. 생성 시각은 게시 후보에서 고정한 UTC 시각이다. 정정 정보의 출처는 `settlement.correction`이다. |
| 승인 v1 추가 | `reviewed_evidence_supply`는 아래 인용 공급 규칙을 따른다. `objective`는 공개 기준 투영이며 `required_work` 선언 맵을 포함한다. `work_records`는 공개 항목 ID를 키로 하며 각 값은 `{run_id, revision, approval_request_id, scope_ref, completion_ref, assessment_ref, review_ref, evidence}`다. 보고기는 각 항목의 같은 실행·리비전·승인 요청에 귀속된 마스킹 참조와 증거를 기록한다. 참조 값은 결정의 해당 필드와 같고 증거는 `{key, sha256, data}`로 보관하며 `H(C(data))`를 대조한다. 같은 JSON의 `work_record_refs`에는 참조 해시별 마스킹 범위·완료·평가·검토 기록을 넣는다. 조회기는 두 맵과 결정의 참조 집합·귀속·해시를 승인 상세 계약에 따라 대조한다. 증거가 없는 항목도 빈 배열과 해당하는 `null` 참조를 보관한다. 선언·결정·기록의 항목 키 집합이 같다. 공개 요청 ID와 범위·완료·증거 검증은 승인 상세의 항목 계약을 따른다. |
| 평가 v1 추가 | `evaluation_status`, `phases`, `reviewed_evidence_copies`. 정정에는 `settlement.correction`과 일치하는 최상위 `correction`도 둔다. `evaluation_status`는 `runs.evaluation_status`, `cutoff`의 종료 수신증 및 결정과 대조한다. `phases`는 `runs.evaluation_phases`와 같은 수신증의 공개 값에 대조한다. 사본 배열의 각 항목은 `{kind, id, worker_run_id, sha256, data}`이며 매니페스트에서 선택한 사본과 일대일이다. 공개 봉투는 `runs.criteria`, 매니페스트는 수락 수신증에서 읽는다. 원본 종료 사실은 `settlement`의 세 필드에 고정한다. |
| 기존 v2 및 과거 DB | 기존 표식과 본문 키·시각·정정 이력 직렬화를 적용한다. |

두 v1의 복원은 위 모드별 키를 사용한다. `state`, 취약점 배열과 v2 스냅샷 배열은 v1 필수 키에 속하지 않는다. 평가의 자연어 목표와 성공 조건은 접근 제한 저장소에 둔다. [승인 상세의 항목 계약](settlement-approval-design.md#항목별-공개-결정) · [평가 상세의 공개 투영](settlement-assessment-design.md#공개-투영과-보관-책임)

목록 조회기는 `runs.version`에서 SQLite 이력 스키마 번호를 도출해 v1 목록 응답의 최상위 `schema_version`에 둔다. 승인·평가 v1은 2, v2와 과거 경로는 1이다. `RunDB.history()`의 행 배열 반환형을 유지한다. v1의 이 메서드와 HTTP·CLI 목록 어댑터는 같은 메타데이터 전용 조회를 사용한다. 이 조회는 한 읽기 트랜잭션에서 실행·규칙셋·헤드·정렬한 행을 확인한다. 파일 아카이브의 `report.history.json`은 기록된 스키마 1을 검사한다. SQLite에서는 미지원 `runs.version`, 파일에서는 미지원 이력 스키마가 `revision_schema_unsupported`다. v1 목록은 각 메타 행의 실행 ID·번호·필수 세 필드의 타입과 해시 형식을 확인하고 헤드가 등록된 마지막 리비전인지와 v1의 등록 결정 ID가 중복되지 않는지 검사한다. 필수 키 결손이나 등록 구조 손상은 `revision_unreadable`이다. HTTP v1은 기존 행 필드와 `registered=true`, `readable=null`에 세 필드를 추가한다. CLI v1의 `revisions`는 리비전 번호순 메타데이터 행 배열이며 세 필드를 포함한다. CLI v1의 `current_revision`은 `archive.head`, v2는 기존 마지막 행의 번호 또는 `null`이다. 목록은 BLOB이나 결정 본문을 검증하지 않는다. v2 HTTP와 CLI는 내부에서 이력 스키마 1을 사용하고 응답 필드와 직렬화는 기존과 같다.

두 v1의 게시기는 각 형식 32 MiB, 인코딩된 메타데이터 1 MiB, 리비전 0–9999를 적용한다. Markdown의 첫 `## ` 앞에 목표 결과 행 하나와 판정 행을 쓰고 선택 결정과 대조한다. 직전 리비전이 정정이면 해당 번호의 표식을 정확히 한 번 찾아 교체한다. 정정기는 `## 운영자 정정 · N`을 정확히 한 번 출력한다. `publication_projection_mismatch`, `publication_report_too_large`, `publication_metadata_invalid`, `publication_conflict`, `publication_markdown_invalid`, `publication_revision_limit`의 판정과 롤백은 공통 게시 계약을 적용한다. [승인 정정과 Markdown](settlement-approval-design.md#결정-id와-운영자-정정) · [공통 게시](settlement-publication-design.md) · [평가 게시](../reviews/reviewed-evidence-settlement.md#게시와-닫힌-db-복원-d3-x5-g1-g6)

### 승인 원본의 평가 인용 공급

이 절은 제안 계약이다. 승인 게시기는 운영자가 승인한 범위에서 이미 수집하고 마스킹한 공개 사본만 공급한다. 승인 실행기의 마감 스냅샷이 선택한 증거를 보고기가 선택 리비전 JSON의 최상위 `reviewed_evidence_supply`에 고정한다. 공통 초기화가 빈 거래 스키마를 준비한다. 최초 헤드가 SQL `NULL`이면 승인 재개와 신규 최초 쓰기는 각 경계에서 `traffic_entries`와 `capture_script_elements` 전체가 각각 0행인지 확인한다. 최초 게시기는 빈 거래 표에 인용한 행을 고정 목록 순서로 삽입하고 리비전 0과 함께 커밋한다. 커밋된 최초 게시 재전송과 정정만 기존 거래 행을 검증하며, 정정은 최초 공급 상태·항목·원본 해시를 보존한다. 조회기와 평가 가져오기는 같은 읽기 스냅샷의 선택 보고서와 그 보고서가 지정한 거래만 검증한다. 이후 혼입된 미참조 거래나 다른 리비전의 자료는 선택 공급에 포함되지 않는다. 구조 검증 조회와 평가 가져오기는 빈 공급에서도 같은 스냅샷의 승인 거래 스키마를 확인한다. 최초 리비전 부재에는 기존 미게시 조회 규칙을 적용한다. [승인 거래 스키마와 오류](settlement-publication-design.md#승인-공개-거래-스키마) [승인 상세의 오프라인 평가 인용 공급](settlement-approval-design.md#오프라인-평가-인용-공급) · [평가 상세의 공개 투영](settlement-assessment-design.md#공개-투영과-보관-책임)

`reviewed_evidence_supply`의 키 집합은 `traffic`, `snapshot`, `worker_summary`다. 각 값은 `{status, items}`다. 항목은 종류별 `(id, worker_run_id)`로 고유하며 ID·워커 ID 순으로 정렬한다. 실행 단위 스냅샷의 `null` 워커는 문자열보다 앞선다. 조회기는 사본별 16 KiB와 전체 256건의 승인 공급 한도도 확인한다. 해시는 마스킹한 **원본 공개 사본**의 정규 JSON UTF-8 바이트에 대한 소문자 16진 SHA-256이다. `C`의 중복 키·비유한 수 거부와 `H`의 SHA-256 표현은 평가 상세의 정규화를 따른다.

| 종류 | 승인 게시기가 고정하는 항목 | 조회기·가져오기의 귀속 및 바이트 대조 |
| --- | --- | --- |
| `traffic` | `{id, worker_run_id, sha256}` | `id`는 `traffic_entries.transaction_id`의 공개 거래 ID다. 선택 JSON에 등록된 동일 원본 실행·거래·워커의 마감 내 참조로 `traffic_entries` 행 한 건을 골라 `record_json`을 파싱한다. 행과 공개 거래에 기록된 식별자를 대조하고 `H(C(record_json의 파싱 값))`를 참조의 해시와 비교한다. 공개 컷오프는 승인 접수 순번이므로 공개 거래 행의 순번과 직접 비교하지 않는다. 게시기가 접수 기록의 마감 귀속을 보증하고, 권한 있는 감사자는 고정 접수 기록을 대조한다. 공개 순번은 공개 DB의 페이지와 캡처 그래프의 앞선 공개 응답 선택에 사용한다. |
| `snapshot` | `{id, worker_run_id, sha256, data}` | `id`는 공개 스냅샷 ID다. 선택 본문의 사본을 사용하고 사본의 스냅샷·워커 귀속과 `H(C(data))`를 대조한다. 워커가 없는 경우는 원본이 실행 단위로 명시한 스냅샷으로 한정하고 `worker_run_id=null`을 사용한다. |
| `worker_summary` | `{id, worker_run_id, sha256, data}` | 선택 본문의 공개 워커 요약을 사용한다. `id`, `worker_run_id`, 사본에 기록한 워커 ID가 같고 `H(C(data))`가 참조의 해시와 같아야 한다. |

| 공급 상태 | 조회·가져오기가 해석하는 범위 |
| --- | --- |
| `complete` | 승인 게시기가 공급 범위의 전체를 확인하고 공개했다. `items=[]`는 확인한 관측 건수 0이다. |
| `partial` | 승인 게시기가 범위 전체를 확인하거나 공급하지 못했다. 가져오기는 검증한 항목을 보존하고 종류를 `omitted_kinds`에 기록한다. |
| `unavailable` | 미공급이다. `items=[]`이며 가져오기는 종류를 `omitted_kinds`에 기록한다. 승인 원본에서 작업 검증용 `work_records`·`work_record_refs`만 자료로 제공할 수 있으면 공급 객체의 세 상태 모두 `unavailable`이다. |

광고된 사본·거래 행의 누락·중복, 타 실행·워커·리비전 혼입, 필수 공급 객체의 결손·구조·해시 불일치, 정정에서 최초 공급 객체가 변경된 경우는 게시 손상이다. 구조 조회는 `422 revision_unreadable`, 평가 가져오기는 평가 ID·DB 생성 전에 `assessment_source_invalid`로 거부하고 접근 제한 감사에 남긴다. 미공급이나 선언한 부분 공급 자체는 입력 손상으로 처리하지 않는다. 가져오기가 원본에서 검증한 키와 해시는 원본 귀속 검증의 입력이다. 평가 DB의 공개 투영기는 평가용 마스킹·한도 적용 뒤 생성한 정규 바이트로 사본과 매니페스트 및 인용 해시를 기록한다. 필수 단계가 누락 종류를 요구할 때에는 평가 명세의 우선순위에 따라 `insufficient_evidence`가 될 수 있다. 전체 공급은 평가·검토와 다른 정산 조건의 전제가 된다. [평가 상세의 공급 인수 사례](settlement-assessment-design.md#복원과-인수-시험)

### 초기화와 제품 백업

평가기와 게시기는 평가 DB의 기존 `runs` 테이블에 있는 평가 실행 행을 공유한다. 평가 v1 스키마는 `runs.evaluation_status`와 함께 원본 종료 사실을 담는 `runs.source_terminal_facts`, 호출 상태를 담는 `runs.evaluation_phases`를 정의한다. 최초 헤드가 없는 동안 `evaluation_status`의 SQL `NULL`은 진행 중을 뜻하며 상태 전이는 평가 상세가 소유한다. 게시된 종료 값은 `completed`, `cancelled`, `failed` 중 하나다. 공개 테이블에는 이 상태 문자열과 승인·평가 명세가 허용한 공개 자료만 기록하며 비공개 감사는 별도 저장소에 둔다. [평가 상세의 취소 확정과 최초 게시](settlement-assessment-design.md#취소-확정-최초-게시와-재시도)

평가 v1의 생성기는 초기화 때 위 `runs` 열과 `reviewed_evidence_copies`를 갖춘다. 같은 실행을 제품 `RunDB.initialize()`로 재확인하거나 `RunDB.backup()`으로 복사할 때 `_check_tables()`는 정상 테이블 조합을 허용한다. 등록되지 않은 테이블은 기존 `ValueError("unexpected table in public run database")`다. 초기화 거부는 기존 DB의 보호 행을 유지하고 백업 거부는 목적지 파일을 설치하기 전에 발생한다. 테이블 허용 여부와 게시 내용 무결성은 독립 검사다. 제품 백업의 읽기 스냅샷은 도중에 커밋된 쓰기와 섞이지 않는다. [RunDB 저장소](../../src/base_harness/run_db.py)

`csv-summary-v2`와 `runs` 테이블 또는 `runs.version`이 없는 과거 DB에 평가 열과 사본 테이블을 요구하지 않는다. 이 자료의 조회·분리 백업에는 평가 상태 스키마 설치가 필요하지 않다. 이미 `reviewed-evidence-v1`을 명시하고 리비전을 게시한 DB에서 평가 v1 필수 열 또는 사본 테이블이 결손되면 구조 조회는 `422 revision_unreadable`이다. 조회는 누락된 열의 값을 원본 종료나 수신증에서 역으로 채우지 않는다.

## 게시 경계와 읽기 스냅샷

1. 승인 실행기는 내부 첫 트랜잭션에서 `approval_candidates`에 결정 ID·정규 결정 바이트·`cutoff_seq`·리비전 0의 두 BLOB·해시·인코딩된 메타데이터를 고정한다. 취소·실패 폴백은 같은 경계에서 조건부 전이한다. 게시기는 고정 후보의 바이트로 공개 두 번째 트랜잭션을 커밋하고 `runs.cutoff=cutoff_seq`를 함께 기록한다. 조회자는 공개 커밋을 읽는다. 응답 유실 뒤 같은 최초 후보 ID가 게시됐으면 귀속·정규 결정 바이트·마감·두 BLOB·메타데이터를 대조해 후속 정정 뒤에도 원 리비전 0을 반환한다. [승인 상세](settlement-approval-design.md#내부-후보-확정과-공개-게시)
2. 평가기는 같은 평가 SQLite의 쓰기 잠금에서 `runs.evaluation_status`와 최초 게시를 다시 읽는다. 취소·실패 처리기는 헤드가 비어 있을 때 같은 평가 행의 상태를 조건부 갱신한다. 취소가 먼저면 수락된 단계·인용을 유지해 종료 수신증·결정·보고서를 재생성한다. 게시기는 확정 `runs.evaluation_status`, 종료 수신증, 해당 순번의 `cutoff`와 마감, 결정·두 BLOB·메타데이터·헤드를 함께 커밋한다. 모델 재호출은 0건이며 뒤늦은 취소는 접근 제한 감사에 남는다. 평가 ID가 최초 게시의 논리 멱등 키다. 같은 ID와 고정 `runs.criteria` 봉투·해시의 재전송은 시도 ID, 후속 정정 또는 프로세스의 현재 상태와 무관하게 저장된 리비전 0과 최초 결정, 고정된 `runs.evaluation_status` 및 그 `cutoff`의 `reviewed_terminal_facts`, 두 BLOB을 검증하고 반환한다. 봉투가 바뀐 재전송은 게시기의 `publication_conflict`다. 롤백 뒤 미게시이면 잠금 안에서 현재 상태로 후보를 다시 검증한다. 동일 렌더의 수신증 제출 ID를 재사용하고 바이트가 바뀌면 새 제출 ID를 쓴다. [공통 게시의 최초 재전송](settlement-publication-design.md#모드-호출자의-커밋과-재시도)
3. 공통 저장 연산은 호출자의 활성 쓰기 연결에서 기존 커밋과 기대 헤드·부모를 확인하고, 메모리 후보를 검증한 뒤 소유 행을 쓰고 커밋 직전에 다시 대조한다. 호출자가 커밋과 롤백·실패 감사를 맡는다. 승인 실패는 비공개 `approval_audit`에 실행·결정·시도 ID와 고정 코드를 기록한다. 평가 실패의 시도 및 이벤트 ID는 접근 제한 감사에 두고 공개 `alerts(run, decision, detail)`는 평가 ID·후보 ID 또는 SQL `NULL`·고정 코드만 담는다. 평가 공개 실패는 같은 튜플 한 건, 접근 제한 감사에서는 같은 이벤트 재기록 한 건을 유지한다. 경합 패자는 승자의 커밋을 보존한다. 파일 사본은 커밋된 BLOB에서 복구한다. 게시기의 오류 코드와 아래 조회 오류 코드는 각각의 진입점에서 적용한다. [게시 실패 감사](settlement-publication-design.md#거부와-실패-감사)
4. 두 v1의 구조 조회는 내부 `RunDB.read_verified_revision(run_id, revision=None, ...)` 한 번으로 실행한다. 명시적 읽기 트랜잭션의 첫 조회부터 DB 식별자·규칙셋·헤드·선택 리비전 메타데이터·두 BLOB·해당 결정·필요한 공개 증거를 읽는다. 별도 번호가 없으면 그 트랜잭션의 헤드를 고정한다. 선택 번호를 식별한 뒤 제한된 메타데이터와 BLOB 크기, 본문 표식·식별자, 두 해시와 결정 결합·공개 증거를 차례로 검사한다. 선택 번호의 결정 키는 `public_reports.meta.decision_id`다. 결과·요약·회고·리비전 상세·HTTP 내보내기는 검증된 값을 전달받아 투영한다. 회고 기준선 등 같은 응답에 필요한 리비전 0도 그 연결에서 읽는다. 어떤 투영도 검증한 바이트를 다시 읽어 첨부하지 않는다.
5. 선택 번호마다 `meta.decision_id == JSON.settlement.id == decisions.id`이고 선택 결정의 `decisions.run`, `settlement.run`과 요청 실행 ID가 같아야 한다. 헤드를 선택한 경우 네 번째 값인 `runs.current`도 같은 ID여야 한다. 과거 번호는 정정 뒤에도 옛 결정에 귀속된다. 결정의 `version`과 `criteria_hash`는 실행 행과, `cutoff`는 `runs.cutoff` 및 최초 결정의 경계와 대조한다. 승인 경계는 공개에 기록한 `cutoff_seq`, 평가 경계는 같은 실행의 마지막 수락 종료 수신증 순번이다. 평가의 늦은 미수락 기록은 경계를 전진시키지 않는다. 최초 게시와 정정 모두 `runs.evaluation_status == reviewed_terminal_facts.payload.evaluation_status == settlement.evaluation_status == JSON.evaluation_status`를 확인한다. 늦은 취소나 정정 뒤에도 네 값이 같다. `runs.source_terminal_facts`의 `status`·`stop_reason`·`required_work`도 종료 수신증과 결정의 `status`·`stop_reason`·`unfinished`에 대조한다. `runs.evaluation_phases`, 종료 수신증과 JSON의 `phases`는 모두 같은 확정 상태를 담는다. `decision_revision`은 같은 실행의 등록 메타데이터를 0–9999 범위에서 대조해 해당 결정 ID가 게시된 유일한 번호를 반환한다. 따라서 유효한 두 v1에서 `decision_revision == revision`이다. 이 값은 v1 검증 응답의 최상위에 둔다. 결정과 보고서 BLOB 및 메타데이터 목록에는 저장하거나 내장하지 않는다.
6. 최초 결정의 부모는 빈 문자열이다. 각 정정은 직전 게시 결정에 직접 연결된 새 결정이어야 하며 조회기는 리비전 0까지 같은 실행의 부모 순서·결정·불변 필드를 확인한다. 다음 번호에 같은 결정 ID를 등록했거나 정정 없이 후속 보고서를 추가한 두 v1은 `422 revision_unreadable`이다. 동일 요청의 재전송은 원 등록을 반환한다. 승인 최초·정정 ID는 승인 상세의 공개 입력 공식으로 검산한다. 승인 실행기가 마스킹한 공개 기준은 `C(objective)`의 UTF-8 텍스트 그대로 `runs.criteria`에 저장한다. 조회기는 선택 JSON의 `objective`를 정규화해 저장 텍스트의 UTF-8 바이트와 대조하고, `H(C(objective))`와 `runs.criteria_hash` 및 결정의 `criteria_hash`를 대조한다. 평가 최초는 `H(C([run, criteria_hash, cutoff, version]))`, 정정은 `H(C([run, parent, version, kind, note_sha256]))`다. 판정은 확인한 결정에서 읽는다. v2에는 새 ID 등식과 마감·메타데이터 불변식을 적용하지 않는다. 기존 헤드는 `runs.current`, 과거 번호는 본문 결정 ID를 사용하고 결정 없는 v2 이력·원문 조회도 기존 경로다. [승인 결정 ID](settlement-approval-design.md#결정-id와-운영자-정정) · [평가 결정과 정정](../reviews/reviewed-evidence-settlement.md#운영자-정정-d5-x6-g4-g6)

본문 `settlement`와 `decisions.body`는 중첩 키 집합, 배열의 순서, 값과 JSON 타입까지 대조한다. `true`와 `1`, `1`과 `1.0`을 구분하며 중복 키를 거부한다. 해시가 일치해도 잘못된 결합은 거부한다. 평가 v1은 봉투·수신증의 부모·마감 및 인용 사본, 승인 v1은 필수 항목 투영과 공개 참조를 검증한다. 선택 행과 본문의 식별자 오류는 아래 표를 적용하며 결정 행의 실행 귀속이나 마감·결정 ID 등식 위반은 `revision_unreadable`이다. 이 검증은 공개 아카이브의 일관성을 확인한다. 권한 있는 감사자는 독립 보관한 승인 원본과 접근 제한 감사로 원본 해시·비공개 커밋먼트 원문을 대조한다.

## 마운트 결과와 공개 응답

### 결과·상태 반환형

`RunDB.result(run, revision=…)`는 v2에서 `EngineRunResult`를 반환한다. 두 v1은 공개 게시 값 객체인 `ApprovalRunResult`와 `AssessmentRunResult`를 각기 반환한다. 공통 필드는 `run_id`, `revision`, `decision_revision`, `generated_at`, `status`, `objective_outcome`, `settlement`다. `objective_outcome=settlement.objective_outcome`이며 상태와 판정은 각 공개 명세의 문자열 값역으로 검사한다. v1을 v2의 `ObjectiveSpec`, `ExplorationState` 또는 `EngineStopReason`에 역직렬화하는 경로는 사용하지 않는다.

| 모드 | 결과 객체의 추가 필드와 상태 매핑 |
| --- | --- |
| 승인 v1 | `status=settlement.status`, `stop_reason=settlement.stop_reason`에 승인 상세의 종료 매핑을 적용한다. `deadline_exceeded`와 `settlement.deadline_phase`를 보존한다. `objective`와 `work_records`는 선택 JSON의 공개 투영이다. |
| 평가 v1 | 최상위 `status=evaluation_status=settlement.evaluation_status`. `phases`는 선택 결정의 `cutoff`에 해당하는 종료 수신증에서 읽는다. `source`는 `{run_id, revision, snapshot_sha256, status, stop_reason, unfinished}`다. 앞 세 값은 봉투, 뒤 세 값은 선택 결정의 원본 종료 사실이다. `reviewed_evidence_copies`는 검증된 선택 JSON의 사본 배열이다. 원본 종료 사유는 `source.stop_reason`과 결정에서 제공한다. |

마운트한 v1의 `RunManager.get_result()`는 이 값 객체를 반환한다. HTTP `/runs/{id}/result`와 별칭 `/runs/{id}/results`는 그 공개 필드를 직렬화한다. 마운트한 v1의 Python 조회 값 객체와 HTTP 투영은 다음과 같다.

| 매니저 호출과 반환형 | HTTP 필드 |
| --- | --- |
| `get_snapshot() → PublishedRunSnapshot`, `list_runs()`의 v1 원소도 `PublishedRunSnapshot` | `GET /runs/{id}`와 `GET /runs`의 v1 원소는 결과 공통 필드에서 `settlement`를 빼고 `decision_id=settlement.id`를 더한다. 승인은 `stop_reason`과 `deadline_phase`, 평가는 `evaluation_status`, `phases`, `source`를 제공한다. |
| `get_state() → PublishedRunState` | `/state`는 스냅샷 필드와 모드별 `items`를 제공한다. |
| `get_artifacts() → PublishedRunArtifacts` | `/artifacts`는 스냅샷 필드와 승인 `work_records` 또는 평가 `reviewed_evidence_copies`를 제공한다. `available_export_formats`는 `json`, `markdown`이다. 추적 JSON·ZIP은 별도 리비전 경로에서 조회한다. |

Python 값 객체의 최상위 `status`는 `RunLifecycleStatus`다. 승인 공개 종료 상태 또는 평가 `evaluation_status`를 검증한 뒤 이 열거형으로 변환하며, HTTP에서는 기존 문자열 값으로 직렬화한다. `list_runs(status=…)`는 이 열거형 값에 기존 필터를 적용한다. 승인 `stop_reason`과 평가 `source.stop_reason`은 각 모드의 공개 문자열이다. 기존 `RunSnapshot`·`ExplorationState`와 매니저의 v2 호출 계약을 유지한다.

HTTP 결과·상태·산출물·스냅샷은 헤드 전용이다. 과거 번호는 `RunDB.result(revision=…)`, 리비전 HTTP 및 각 CLI의 명시 리비전 기능에서 읽는다. v1의 구조 오류는 저장 조회기가 `RevisionReadError(status, code)`로 발생시키고 매니저가 전달하며 HTTP가 같은 상태·코드를 직렬화한다. 목록에서 읽은 v1 항목에 이 오류가 발생하면 목록 요청에도 같은 오류를 반환한다. 정상 v2 및 등록 실행의 기존 응답을 보존한다. 구형 DB에서 `runs` 테이블이 없어 헤드의 결정을 찾을 수 없으면 `RunDB.result()`는 `ValueError("published decision missing")`을 발생시킨다.

### 상세·항목·추적·회고

| v1 투영 | 공개 필드와 출처 |
| --- | --- |
| 리비전 상세 `…/{R}` 및 항목 `…/{R}/items/{item_id}` | 공통 `run_id`, `revision`, `decision_revision`, `metadata`, `settlement`, `items`. `metadata`는 선택 행이다. 승인 `items`는 `settlement.work_items`를 `id`로 식별한다. 평가 `items`는 `settlement.steps`를 `step_id`로 식별하고, 각 항목의 인용을 결정의 키·해시와 연결한다. 평가에는 `source`, `evaluation_status`, `phases`도 포함한다. 항목 엔드포인트는 같은 봉투에서 일치 항목 하나만 `items`에 둔다. 리비전 전체 검증이 성공한 뒤 ID가 없으면 `404 revision_item_not_found`다. |
| 리비전 추적 `…/{R}/exports/{json 또는 evidence_zip}` | v1 추적 JSON은 상세의 모든 항목·결정·참조와 승인 `work_records` 또는 평가 `reviewed_evidence_copies`를 포함하고 `schema_version=base-harness-revision-trace-2`를 쓴다. ZIP에는 같은 JSON 바이트를 `trace.json`으로 담고, 검증한 각 증거 사본의 정규 JSON을 `evidence/0000.json`부터 결정적 순서로 담는다. 승인 순서는 항목 ID와 증거 키, 평가 순서는 정규 인용 키의 바이트 순서다. 마운트한 분리 DB에서 두 형식은 메모리에서 반환한다. v2 추적 표식과 ZIP 구조는 기존대로 유지한다. |
| 회고 CLI 정상 stdout | UTF-8 JSON 객체 한 건과 마지막 줄바꿈, 빈 stderr, 종료 0. `schema_version=retrospective_accounting_view.v5`, `run_id`, `revision`, `decision_revision`, `settlement`, `decision_provenance`, `baseline`을 제공한다. `decision_provenance`는 `{decision_id, embedded_decision_id, matches_embedded_settlement, json_sha256, markdown_sha256}`다. 첫 ID와 두 해시는 선택 행에서, 내장 ID는 선택 JSON에서 읽으며 검증 성공 시 양쪽 ID가 같고 일치 표시는 `true`다. `baseline={revision, decision_id, objective_outcome}`은 검증한 리비전 0의 값이다. 승인 작업·증거는 `settlement.work_items[].evidence[]`, 평가의 인용 키·해시는 `settlement.citations[]`, 보증은 `settlement.assurance`와 `settlement.steps[].assurance`에 있다. 평가는 `source`, `evaluation_status`, `phases`도 반환한다. |
| 회고 CLI 실패 및 v2 stdout | v1의 결합 오류에는 회고 JSON을 생성하지 않는다. 구조 오류는 stdout 0바이트, stderr `run-db: <code>\n`, 종료 1이다. v2는 기존 `retrospective_accounting_view.v4_erratum` 필드·출처 도출과 출력 형식을 유지한다. 결정 결손·불일치는 `completeness_and_accounting_status=settlement_integrity_error`와 종료 0이다. |

두 v1의 `_send_published()`는 단일 검증 진입점에서 선택한 BLOB을 그대로 첨부한다. JSON은 저장 버전의 v1 표식, Markdown은 해당 모드의 공개 결정 헤더와 정정 제목을 검사한다. 다운로드 검증에 v2 전용 제목·필드 검사를 적용하는 경로는 v2에 한한다. v1의 미게시 현재본은 HTTP 다운로드에서만 `409 run_not_finished`, 명시한 미게시 번호는 `404 revision_not_found`다. 나머지 구조 오류는 `RevisionReadError`를 그대로 HTTP로 전달한다. 마운트한 v1에서는 요청 형식을 확인한 뒤 JSON·Markdown을 기본 공개본 검증 경로로 보낸다. `GET /runs/{id}/export?format=…`, `GET /runs/{id}/exports/{format}`, `POST /runs/{id}/exports`의 다른 형식은 `400 invalid_export_format`이다. 이 분기는 확장 내보내기 호출 및 임시 파일 생성보다 앞선다. 등록된 확장에 v1 값 객체를 넘기거나 `result.reports`를 읽는 경로는 사용하지 않는다. v2 확장 호출에서 후보 바이트와 저장 BLOB의 불일치는 기존 `500 invalid_export`다. 첨부 시 검증한 저장 바이트를 다시 마스킹하거나 직렬화하지 않는다.

## 조회 기대값 매트릭스

`R`은 요청한 번호 또는 그 요청의 스냅샷에서 고정한 헤드다. 두 v1의 라이브러리 구조 오류는 `RevisionReadError`로 전달한다. 회고와 v1 요약·목록 CLI의 구조 오류는 stdout 0바이트, stderr `run-db: <code>\n`, 종료 1이다.

| 진입점 | 기존 v2·과거 경로 | 두 v1 |
| --- | --- | --- |
| `RunDB.result(run, revision=R)`, 마운트 결과·스냅샷·상태·산출물·실행 목록 | 기존 반환형을 사용한다. 결정 결손은 라이브러리 `ValueError("published decision missing")` 및 HTTP `400 validation_error`다. | 위 모드별 반환형과 단일 스냅샷을 사용한다. 평가의 생명주기와 원본 종료 사실을 별도로 제공한다. 검증 실패는 구조 오류다. |
| HTTP 리비전 상세·항목 | v2 표식과 기존 투영·항목 오류를 보존한다. 결정 행만 삭제해도 선택 본문을 읽는다. | 선택 결정·참조를 검증하고 모드별 항목을 찾는다. |
| HTTP 목록 `…/revisions`, CLI `revisions DB` | 메타데이터 목록과 기존 CLI `current_revision`을 반환한다. | 행의 필수 메타데이터·등록 헤드를 확인하며 스키마 2를 노출한다. 두 BLOB과 결정 본문을 읽는 상세 검증은 별도 요청이다. |
| `retrospective DB --run-id ID --revision R` | 기존 stdout과 리비전 0 비교를 보존한다. 결정 결손·불일치는 `settlement_integrity_error`와 종료 0이다. | 선택 리비전과 검증한 리비전 0을 같은 스냅샷에서 읽고 v5 회고를 반환한다. |
| `RunDB.summary(run)`, CLI `summary DB` | `missing_criteria`는 `missing` 검증 이름의 정렬 배열 또는 결정 부재 시 `null`이다. | 헤드의 검증된 결정으로 요약하며 `missing_criteria=[]`다. 승인 미완료는 `work_items`·`unfinished`·`reasons`, 평가 수신증 상태는 `validations`에 있다. |
| CLI `export DB --revision R --format {json,md}`, `RunDB.report()` | 선택 형식의 저장 BLOB을 그대로 반환한다. | 동일 원문 계약을 적용한다. 읽을 수 있는 저장 BLOB에는 본문 표식·결정·다른 형식 검증을 수행하지 않는다. |
| HTTP 현재·명시 리비전 JSON·Markdown 공개본 다운로드 | 기존 복원·공개 투영 검사와 첨부 바이트·코드를 유지한다. 번호를 먼저 고정하고 이후 조회에 명시 번호를 넘긴다. | 한 검증 호출에서 번호를 고정하고 검증 및 첨부 바이트를 함께 확보한다. |
| HTTP 리비전 추적 JSON·증거 ZIP | 기존 상세 투영·추적 형식·한도·출력 위치 규칙을 보존한다. | 같은 스냅샷에서 검증한 선택 리비전의 투영과 사본으로 추적 v2를 생성한다. |

CLI 요약은 별도 `outcome()` 재조회를 제거하고 라이브러리 요약과 같은 스냅샷의 값을 사용한다. 두 v1에서 헤드가 미게시이면 `revision_not_found`, 게시 헤드의 결정이 결손되면 `revision_unreadable`이다. 빈 `missing_criteria`는 달성 여부를 나타내지 않는다.

| 구조 검증 입력 | 코드와 경계 |
| --- | --- |
| 최초 게시가 없거나 요청 번호가 미게시 | `404 revision_not_found`. 현재본 HTTP 다운로드에만 `409 run_not_finished`를 적용한다. 선택된 헤드가 없는 행을 가리키거나 빈 헤드에 게시 포인터 또는 보고서 행이 남은 두 v1은 `422 revision_unreadable`이다. 손상된 헤드와 독립적으로 검증할 수 있는 이전 번호는 계속 읽을 수 있다. 게시 헤드가 있는데 리비전 0이 결손된 회고는 `422 revision_unreadable`이다. |
| 저장 버전·컨테이너·본문 표식 또는 파일 이력 스키마가 미지원 | 두 v1 구조 검증의 `422 revision_schema_unsupported`다. v2·과거 조회에는 진입점의 기존 표식·컨테이너 오류를 적용한다. v1에서 표식 누락이나 교차 모드 표식, 과거 경로의 v1 전용 표식도 포함한다. SQLite의 이력 스키마 판정 입력은 `runs.version`이다. |
| 본문·메타데이터의 실행 ID 또는 리비전 번호가 요청·등록 행과 불일치 | `409 revision_identity_mismatch`. 기존 v2 리비전 0의 본문 번호 생략은 허용한다. v1의 필수 ID·번호 키가 빠졌거나 타입이 틀리면 `422 revision_unreadable`이다. |
| 게시가 가리키는 결정·메타데이터·사본 결손, 해시·투영·결정 ID·마감·체인 손상, 인코딩 메타데이터의 1 MiB 초과 | 두 v1 구조 조회의 `422 revision_unreadable`. 해시 검사만 통과한 경우에도 결합 검사를 수행한다. 정상 판정과 첨부는 검사가 끝난 뒤 제공한다. |
| 분리 DB의 사이드카·경로 | 회고는 사이드카 하나라도 있으면 `409 archive_not_offline`과 CLI 종료 1, DB 자체 심링크는 `403 unsafe_revision_path`다. 일반 CLI의 현행 사이드카 메시지 `run-db: use a standalone snapshot without SQLite sidecars`와 종료 1을 유지한다. 직접 `RunDB.connect()`의 심링크 `ValueError`, 비어 있지 않은 저널의 `TrafficStoreBusy`, WAL이 있는 `private_read`의 임시 사본 경로도 유지한다. 이는 닫힌 분리 복원 픽스처의 정상 조건과 구별한다. |

### 크기 판정

한도는 바이트에 적용하고 값과 정확히 같으면 허용한다. 조회기는 SQLite의 `length()`로 바이트 한도를 확인한 뒤 그 이하의 BLOB만 가져온다. v1은 저장 타입도 BLOB인지 검사하며 잘못된 타입은 `revision_unreadable`이다. 아래 판정은 선택 행을 식별하고 BLOB을 읽는 경계에서 수행하며, 크기 초과를 디코딩 실패나 해시 손상으로 바꾸지 않는다.

| 진입점 | 한도와 초과 동작 |
| --- | --- |
| `RunDB.report()`와 CLI 원문 | 기본 선택 형식 32 MiB 또는 호출자가 지정한 한도. 라이브러리는 `ValueError("report exceeds read limit")`를 발생시킨다. CLI는 기존 stderr `run-db: cannot read public archive`와 종료 1, stdout 없음. |
| v2 SQLite 리비전 상세·항목 | 기존 JSON 읽기 한도 32 MiB, 초과 시 `422 revision_unreadable`. v2 파일 이력 경로의 기존 크기 분기도 유지한다. |
| v2 회고·HTTP 추적·공개본 | 회고는 기존 저장 JSON 한도에서 `413 export_too_large`. 추적은 기존 입력·출력 한도와 오류 전파를 유지한다. 현행 SQLite 상세 로더의 입력 초과에서 온 `422 revision_unreadable`과 추적의 출력 초과 `413 export_too_large`를 구별한다. 기본 SQLite HTTP 공개본의 내보내기 입력이 `max_export_bytes`를 넘으면 현행 `ValueError`가 `400 validation_error`로 전달된다. |
| v1 구조 조회의 공통 저장 한도 | JSON과 Markdown 각각 32 MiB를 한 읽기 스냅샷에서 확인한다. 어느 하나라도 초과하면 `413 export_too_large`다. 회고의 선택 번호와 기준선 0에 각각 적용한다. 목록은 BLOB을 읽지 않는다. |
| v1 HTTP 공개본 및 추적 추가 한도 | `max_export_bytes` 기본 10 MiB. 공개본은 첨부 형식에 32 MiB와 API 한도 중 작은 값을 적용하고, 검증만 하는 짝 BLOB에는 저장 한도를 적용한다. 추적은 입력 JSON에 두 한도 중 작은 값, 최종 추적 JSON 또는 ZIP에 API 한도를 적용한다. ZIP은 압축 전 멤버의 합계에도 같은 한도를 적용한다. 추가 한도 초과도 `413 export_too_large`다. 일반 상세·항목에는 이 내보내기 한도를 적용하지 않는다. |

## 실제 SQLite 분리 복원 인수 설계

인수 검증자는 통합 전 v2 기준과 오프라인 합성 픽스처를 준비한다. 고정 입력으로 실행 ID·기준 또는 계획 해시·원본 ID와 선택 리비전·항목 및 증거 키·정규 사본 해시·예상 판정을 명세에서 산출해 DB 밖에 보관한다. 정산 결정 ID의 기대값은 각 버전의 계약식과 고정 입력에서 얻는다. 게시 시 최초·정정의 결정 ID·부모와 JSON·Markdown 원문 및 각각의 SHA-256을 별도 기대값 파일에 보관한다. 구조 기대값을 시험 대상의 복원 함수로 생성하지 않는다. v2는 변경 전 픽스처를 보관해 바이트와 공개 판정 문자열의 호환 기대값으로 사용한다.

1. 실제 쓰기 연결로 게시하고 모두 닫은 DB 사본과 제품 `RunDB.backup()`으로 만든 SQLite 일관 백업의 두 경우를 준비한다. 제품 `initialize()`의 허용 목록 검사는 조회용 분리 사본과 다른 쓰기 가능한 복제본에서 점검한다. WAL 쓰기와 백업이 겹치는 대조군은 미커밋 변경을 빼고 마지막 커밋의 헤드를 담아야 한다. 원본 폴더를 새 프로세스에서 접근할 수 없게 하고, 빈 별도 디렉터리에 DB만 임의 이름으로 둔다. 원본 코드 실행 문맥, 보고서 파일, 설정·자격증명, 감사 저장소는 분리한다. `-wal`, `-shm`, `-journal`에 의존하는 파일의 단순 복사는 정상 픽스처로 쓰지 않는다.
2. 독자는 새 프로세스에서 읽기 전용으로 DB를 열고, 별도의 서비스 매니저에는 `mount_archive()`로 등록한다. 최초·정정·기본 헤드를 조회하고 각 HTTP 호출은 응답 한 건·상태·코드 또는 결정 ID·실행 ID까지 단언한다. CLI는 stdout 바이트·stderr·종료 코드를 각각 수집한다. `export` 두 형식의 본문을 리비전별 보관 바이트와 대조하고 복원·리비전 조회·회고의 증거 참조 및 해시 집합을 고정 입력과 대조한다. 항목과 인용 기대 건수를 먼저 검사해 빈 투영이 통과하는 문제를 막는다.
3. 조회 전후 분리 DB 전체 SHA-256과 디렉터리 파일 목록이 같아야 한다. 모델 호출과 네트워크 연결 시도는 각각 0건이다. HTTP 핸들러를 메모리에서 호출하는 경우에도 실제 저장 파일 및 매니저 경로를 사용한다. 마운트한 DB의 추적 내보내기가 파일을 만들지 않는지도 확인한다. 손상 시험은 정상 사본을 닫은 뒤 만든 각각의 별도 사본에만 적용한다. 음성 대조군의 읽기 전후 해시는 변형 이후의 파일을 기준으로 비교한다.

| 시나리오와 소유자 | 독립 기대값과 관찰 결과 |
|---|---|
| 정상 v2 및 과거 스키마 / 게시·조회기 | 리비전 0, 일반 후속, export 표식을 보존한 정정을 각각 읽는다. 이력 스키마 1, `reviewed_evidence_copies` 부재, 별도 사본의 `runs` 테이블 부재 및 `runs.version` 열 부재를 시험한다. 조회 가능한 과거 자료의 형식·판정·누락 기준 배열 또는 `null`을 사전 보관값과 대조한다. legacy 조회가 허용되는 버전 없는 사본도 평가 가져오기에서는 거부되고 평가 ID·DB가 없으며 비공개 감사에 `assessment_source_invalid`가 남는다. |
| 정상 두 v1 최초·정정 / 게시기, 복원 조회기 | 서로 다른 결정 ID와 보관 바이트를 가진 0과 정정을 순서대로 요청한다. 승인 실행은 필수 항목별 요청 상태·범위·완료·증거를 확인한다. 평가에서는 세 가지 인용 종류를 포함하고 정정의 판정·보증 변화와 인용·원본 종료 사실 보존을 확인한다. 기본 헤드와 두 요약 진입점은 현재 결정만 사용한다. 과거 번호는 정정 전의 바이트·판정을 반환한다. |
| 결정 행 결손·본문 불일치 / 버전별 조회기 | 같은 정상 사본에서 결정 행을 제거한다. v2 회고는 종료 0과 `settlement_integrity_error`, 복원은 기존 오류, 상세와 CLI `export`는 보관된 보고서를 반환한다. 두 v1은 구조 조회에서 `revision_unreadable`, 헤드 결정 결손의 두 요약 경로도 오류를 반환한다. CLI 원문은 저장된 BLOB을 반환한다. 결정 값만 바꾼 사본도 v2 회고 무결성 상태와 두 v1 구조 오류를 대조한다. 해시를 유지한 메타 ID 교체, 해시를 다시 계산한 내장 ID 교체, 결정 행 ID·실행 귀속·마감·부모·종료 수신증만 각각 변형한 v1 사본은 결합 오류다. |
| 해시·타입·표식·식별자 변형 / 구조 검증기 | 각 변형에서 정상 대조군과 같은 요청을 보낸다. JSON·Markdown BLOB 또는 메타데이터 해시만 바꾼 경우, `settlement`의 중첩 타입을 바꾸고 BLOB 해시는 재계산한 경우, 타 리비전 본문 혼입, 미지원 표식과 식별자 불일치를 별개 사례로 둔다. 각 오류를 따로 주입해 해시·투영 손상과 표식·식별자 오류의 기대 코드를 확인한다. 정상 최초와 정정 보고서에는 현재 BLOB 해시 및 내장 이력이 없고 두 최종 해시는 이력 행과 같다. v1 본문 표식을 v2 사본에도 넣어 구조 조회가 거부하는지 본다. |
| 증거 귀속과 누락 / 모드별 게시·조회기 | 승인 v1의 항목별 범위·참조 결손과 평가 v1의 사본 행·거래 재정규화·매니페스트·체인 손상을 따로 주입한다. 지원되는 인용 종류의 정상 대조군과 함께 확인한다. 요청 0건·거부·만료·완료 항목을 가진 승인 원본은 미완료가 선명히 보이는 평가를 만들 수 있다. `unfinished`가 항목별 기록과 어긋난 변조본은 평가 생성 전 감사와 함께 거부한다. 승인 원본의 파일 해시·게시 바이트는 가져오기 전후마다 보존한다. |
| 게시 거부 및 조회 한도 / 게시기와 읽기 경계 | 크기 경계의 허용 대조군, 후보 형식 중 하나의 32 MiB 초과, 한도를 넘는 저장 BLOB 사본을 준비한다. 평가 게시 실패는 공개 `alerts.detail`과 접근 제한 감사의 시도 ID, 승인 게시 실패는 비공개 `approval_audit`로 관찰한다. 두 v1에서 리비전·결정·마감·헤드가 보존된다. 읽기 오류는 경로별 코드와 파일 불변을 확인한다. 정정 후보의 메타데이터·Markdown 오류도 기존 게시를 보존해야 한다. |
| 승인 실행 후보 확정 후 취소·실패·재시도 / 승인 실행기·게시기 | 서로 다른 SQLite 연결과 명시적 동기화 지점으로 후보 고정 뒤 첫 게시 실패, 취소·실패 폴백, 재시도를 순서대로 관찰한다. 거부 감사와 고정 후보를 검사한다. 미게시 시 공개 헤드가 없고, 재개방 후 동일 결정·리비전 한 건만 보이고 후속 정정 이후 최초 후보 재전송은 리비전 0의 보관 바이트를 반환한다. 첫 커밋 직후의 내부 후보만 공개 결과에 노출되지 않아야 한다. |
| 평가 취소·게시 경합, 공통 정정 경합 / 평가기·게시기 | 두 연결에서 쓰기 잠금 획득 순서를 고정해 양쪽 순서를 시험한다. 원본 `completed`의 평가에서 취소가 먼저면 원본 종료 세 값과 수락 인용을 보존하고 평가 종료가 `cancelled`, 판정이 `incomplete`다. 게시가 먼저면 늦은 취소 감사만 추가된다. 응답 유실 후 같은 평가 ID·봉투는 새 시도 ID와 후속 정정에도 리비전 0의 `cutoff`·종료 수신증·결정·메타데이터·바이트를 반환한다. 다른 봉투는 `publication_conflict`이며 저장 연결 결손은 게시 오류다. 같은 부모에 대한 두 정정은 승자 한 건과 패자 `publication_conflict` 및 감사 한 건을 남긴다. |
| 커밋 전후 중단 및 동시 읽기 / 저장소·조회기 | 최초 게시와 정정 각각에서 커밋 직전·직후 중단을 주입하고 연결을 닫거나 작성 프로세스를 끝낸 뒤 재개방한다. 직전 중단은 이전 헤드 또는 최초 미게시, 직후 중단은 새 결정·보고서·헤드 전부를 드러낸다. 번호 고정 직후와 검증 직후·HTTP 첨부 직전의 동기화 지점에서 정정을 커밋한다. 응답의 ID·해시·본문이 같은 리비전에 귀속되고, 별도의 새 요청만 새 헤드를 관찰해야 한다. |
| 마운트 반환형·종료 축 / 매니저·HTTP 직렬화기 | 원본 `completed/planner_completed`의 평가 취소·게시 우선 사본을 비교한다. 취소 우선은 결과 최상위 `status=evaluation_status=cancelled`, `source.status=completed`, 판정 `incomplete`, 사유 `evaluation_cancelled`다. 게시 우선은 `completed`와 확정 `phases`다. 승인 정상·미완료 및 기한 만료는 승인 종료 매핑대로 복원한다. v1의 필수 키 또는 현재 포인터를 각각 없애거나 바꾼 사본에서 결과·결과 별칭·목록·스냅샷·상태·산출물이 422를 전달하는지 확인한다. 평가 본문에 v2용 `state`·`objective`가 없는 정상군도 성공해야 한다. |
| 등록 이력·선택 헤드 / 조회기 | 정상 v1 HTTP·CLI 목록의 도출 스키마·필수 세 키·헤드를 대조한다. 빈 DB, 헤드가 없는 행을 가리키는 DB, 세 키 각각의 누락, 다른 실행 ID, 미지원 `runs.version`, 미지원 `archive.version`, 별도 파일 매니페스트의 `schema_version=9`를 검사한다. 결정만 삭제한 변형은 목록의 `registered=true`, `readable=null`을 유지하며 상세에서만 결손이 드러난다. |
| 회고·항목·추적·첨부 / 투영기 | 정정된 두 v1 아카이브에서 회고 stdout의 스키마·선택 출처·기준선·원본과 평가 상태, 상세 항목 키·인용·증거 해시, 추적 JSON과 ZIP 내부 경로·각 파일 바이트 및 HTTP 두 형식의 첨부 바이트를 비교한다. 정상 ID와 미등록 ID, 잘못된 결정 결합과 미등록 ID를 각각 짝지어 200·404·422의 우선순위를 확인한다. 구조 오류에서 stdout은 비고 stderr·종료 1이 일치한다. 현재와 명시 번호의 미게시 다운로드는 각각 409·404다. |
| 한도와 형식 독립성 / 조회기·HTTP | 10 MiB보다 크고 32 MiB 이하인 BLOB을 두 버전에서 읽어 상세·회고·CLI 원문이 정상이고 v1 HTTP 공개본·추적의 해당 입력 한도에서는 413임을 확인한다. 같은 입력의 기본 SQLite v2 HTTP 공개본은 400, v2 추적은 상세 입력 한도에서 422다. 32 MiB 직전·정확·초과에서 형식별 BLOB을 번갈아 변형한다. v2 SQLite 상세는 큰 JSON에서 422, 두 v1은 JSON 또는 Markdown 초과에 구조 조회 413이다. 원문은 요청하지 않은 형식이 초과해도 요청 형식이 한도 이하면 성공한다. 추적은 유효한 입력에서 출력 한도만 넘기는 사례를 별도로 둔다. |
| 사이드카·심링크 및 v2 입력 / 조회기·가져오기 | 정상 단독 DB와 각 사이드카 사본, DB 심링크를 따로 준비한다. 회고·일반 CLI·직접 라이브러리의 경계와 파일 불변을 확인한다. 승인 원본 가져오기 외에도 선언 없음·기계적 완료·미완료의 v2 `unfinished` 생략을 대조하고, 허용된 경우만 빈 집합을 사용한다. 거부는 평가 ID·DB가 없고 `assessment_source_invalid`가 비공개 감사에 남는다. |
| 승인 공개 인용 공급 / 승인 게시기·조회기·평가 가져오기 | 같은 승인 실행의 최초·정정 사본에서 세 종류의 정상 공급과 확인된 빈 공급, `partial`, `unavailable`을 대조한다. 사본 크기·건수의 경계와 고정 정렬을 검증한다. 거래와 각 인라인 사본의 원본 ID·워커·정규 바이트 해시를 DB 외부 기대값으로 비교하고 평가 매니페스트의 사본과 누락 표시를 점검한다. 늦은 미등록 거래는 인용 0건이며 과거 선택 결과를 보존한다. 빈 공급의 거래 스키마 결손, 광고한 거래·사본 누락, 다른 실행·워커 귀속, 중복 키 및 정규 해시 불일치 사본은 구조 조회 422 `revision_unreadable`이며 가져오기에 평가 ID·DB가 없고 고정 감사 코드가 남는다. |
| 평가 종료와 새 모델 제출 / 평가기·구조 조회기 | 동기화 지점에서 마감 전 취소·실패 확정과 새 모델 결과 도착의 순서를 바꾼다. 먼저 수락한 결과는 정상 체인에 보존한다. 취소·실패가 먼저면 새 모델 결과는 비공개 `receipt_after_evaluation_end` 감사에 남고 공개 수신증·마감 산출·`validations`에 영향을 주지 않는다. 완료 원본에서 선행 사유가 없으면 게시·복원 사유는 각각 `evaluation_cancelled`·`evaluation_failed`다. 먼저 도착해 실제로 `rejected`된 제출은 `invalid`와 `receipt_invalid`를 유지한다. |

기존 `test_portable_standalone_and_live_backup`, `test_correct_copied_archive_after_restart`, `test_exact_decision_binding_and_masking` 및 리비전 내보내기 한도 사례를 v2 대조군으로 사용한다. 새 사례의 결손·혼입 변형은 정상군과 동일한 진입점에서 실행한다. 원래 경로 제거, 응답 건수 단언, 기대값 바이트 보관을 독립적으로 확인한다. 수정 전 재현이 가능한 기존 결함은 같은 사례의 수정 전 실패·후속 통과를 기록한다. [분리 복원 시험](../../tests/test_portable_run.py) · [회고 시험](../../tests/test_retrospective_accounting.py) · [내보내기 시험](../../tests/test_revision_export_limits.py) · [테스트 전략](test-strategy.md) · [기존 계약 조사](test-contract-audit.md)

## 독립 검토 반영 기록

Pi·Claude·Antigravity가 모두 `148f2b3:docs/engineering/settlement-lookup-design.md`를 검토했다. 기준 문서의 SHA-256은 `1ad4d16e0917fa8614b033aa45dd1fa28c9efd77b09b757c6ac893ad29f0edbf`다. 반영 판단은 승인 개정 `eb044f1`과 게시 개정 `d3c6b6d`를 따른다. 후속 승인 문서 `f9e7c8e`의 공개 호출 입력과 커밋 직전 대조 문구도 확인했다. 아래 판정은 각 검토의 지적에 대한 문서 반영 여부다. 각 행의 허용·거부 조건은 위 분리 복원 절차와 함께 검증한다.

| 검토 의견 | 판정과 반영 위치 | 짝지은 인수 조건 |
| --- | --- | --- |
| Pi B1 · Claude A1 · Antigravity B1 — 차단, 본문과 마운트 복원 | 채택. v1 필수 키와 별도 모드별 값 객체, 원본·평가 상태, 매니저·HTTP 타입과 예외를 고정했다. | 승인 정상·미완료와 평가 취소·완료의 결과·실행 목록·상태·산출물은 마운트 기대값과 같다. 해당 모드 필수 키 결손은 422이며 v2 결정 결손은 기존 400이다. |
| Claude A2 — 비차단, 승인 중단 사유 | 채택. `eb044f1`의 종료 매핑을 사용하고 v2 열거형 변환을 피한다. | 정상 마감은 `planner_completed`, 기한 만료는 `deadline_exceeded`와 고정 `deadline_phase`. 매핑 밖 승인 사유는 422다. |
| Pi B2 · Claude B1 · Antigravity B2 중 이력 — 차단, 스키마와 목록 | 지적 채택. 스키마의 권위는 `runs.version`이다. Claude의 행별 중복 표식은 채택하지 않았다. HTTP·CLI v1 목록의 필수 세 키와 노출 위치를 확정했다. | 정상 v1은 2와 필수 세 키, v2는 기존 응답 바이트. 키 결손은 422 `revision_unreadable`, 미지원 SQLite 규칙셋·파일 이력 버전은 422 `revision_schema_unsupported`. |
| Pi B3 — 차단, 조회 한도 | 채택. 저장 한도와 HTTP 내보내기 한도 및 진입점별 기존 예외를 고정했다. | 10 MiB와 32 MiB의 각각 직전·정확·초과와 최종 추적 출력 한도를 대조한다. v1은 지정된 경계에서 413이며 v2 SQLite 상세의 입력 초과는 422다. |
| Pi B4 · Antigravity B2 중 회고 — 차단, stdout과 결정 출처 | 채택. v1 v5의 결정·기준선·출처·인용·보증 키 및 CLI 오류 형식을 정했다. | 정상 v1의 두 결정 ID와 기준선 0이 보관값과 일치한다. 내장 ID 불일치 v1은 stdout 없이 종료 1, v2는 기존 무결성 JSON과 종료 0이다. |
| Claude B2 · Pi N5 · Antigravity B2 중 공개본 — 비차단 및 차단, HTTP 스냅샷 | 부분 채택. v2가 번호를 고정한 뒤 정정 때문에 판정·바이트가 섞인다는 반례는 기각했다. 두 v1을 단일 검증 호출로 연결하고 HTTP 오류도 확정했다. | 커밋 경계 양쪽에서 응답의 리비전·결정·해시·저장 바이트가 일치한다. 현재 미게시 409와 명시 번호 미게시 404를 대조하고 v1 손상은 구조 오류로 전달한다. |
| Claude B3 · Antigravity B2 중 항목·추적 — 비차단 및 차단, 공개 투영 | 채택. 승인 `work_items[].id`, 평가 `steps[].step_id`, 항목 부재 코드와 추적 스키마·ZIP 내용을 고정했다. | 각 모드의 상세·항목·추적의 항목 및 증거 건수가 보관값과 일치한다. 없는 항목은 404, 손상 리비전의 항목 요청은 422, 마운트 추적 출력 파일은 0건이다. |
| Antigravity B2 중 승인 게시 — 차단, 공통 유효성 | 채택. 두 v1 게시 한도·Markdown 앵커와 공통 거부 코드를 참조했다. | 허용 경계에서 게시하고 각 위반에서 고정 코드와 감사 및 기존 결정·마감·리비전·헤드 보존을 확인한다. |
| Claude C1 · Antigravity B3 중 해시 — 비차단 및 차단, 자기 참조 | 부분 채택. 메타데이터만 해시를 보관한다는 원칙을 유지한다. v2 정정의 내장 메타데이터 복사에 따른 순환을 막기 위해 두 v1은 내장 이력 자체를 두지 않는다. | 정상 최초·정정 BLOB에 자체 해시나 내장 이력이 없고 최종 전체 바이트의 해시가 행과 같다. 각각 한 바이트만 바꾼 사본은 구조 조회에서 거부되며 원문 조회는 변형 저장 바이트를 낸다. |
| Claude C2 · Antigravity B3 중 등식 — 차단, 결정 귀속 | 채택. 선택 리비전의 세 ID·헤드의 네 ID, 실행 귀속·부모·마감·모드별 ID 공식과 v2 예외를 고정했다. 승인 ID 공식은 `eb044f1`에 있다. | 정상 ID는 DB 외부 고정 입력과 같다. 메타·내장·행 ID·현재 포인터·마감·부모를 각각 변형한 사본은 해당 결합 검사에서 422다. 정정을 게시한 뒤 리비전 0은 최초 ID를 보존한다. |
| Pi N1 · Antigravity NB1 — 비차단, 경로 경계 | 채택. 사이드카·심링크에서 회고·일반 CLI·라이브러리 동작을 명시했다. | 닫힌 사본과 일관 백업은 성공한다. 각 사이드카 사본 및 심링크는 진입점별 관찰값과 DB·파일 목록 불변을 확인한다. |
| Pi N2 — 비차단, 과거 번호 | 채택. 마운트 결과·스냅샷 HTTP는 헤드 전용이다. | 정정 DB에서 마운트 결과는 현재 ID, `RunDB.result(revision=0)` 및 명시 번호 리비전 HTTP·CLI는 최초 ID 또는 최초 바이트를 반환한다. |
| Pi N3 — 비차단, CLI 최신 번호 | 채택. v1은 `archive.head`, v2는 마지막 메타데이터 행에서 도출한다. | 미게시 v1 목록은 빈 배열과 `null`, 정상 v1은 실제 헤드, 없는 행을 가리키는 v1은 422다. v2의 `current_revision`은 사전 보관값과 같다. |
| Pi N4 — 비차단, 실행 목록과 상태 | 채택. 상태 필터 및 목록·상태·산출물의 오류 전달을 고정했다. | 취소 평가가 취소 필터에 포함되고 원본 완료는 `source`에 남는다. 구조 오류가 있는 마운트 항목을 읽는 목록 요청은 같은 422다. |
| Pi N6 — 비차단, 버전 이름 | 채택. `archive.version`과 `runs.version`을 구별했다. | `runs.version` 열이 없는 과거 사본은 호환 경로, 명시 미지원 규칙셋과 컨테이너 버전은 각각 해당 구조 오류다. |
| Pi N7 — 비차단, 최초 등록 위치 | 채택. `decision_revision`의 도출과 검증 응답 최상위 노출을 고정했다. | 선택 결정의 게시 번호를 확인하고 정정 후 과거 응답도 보존한다. 두 v1의 같은 결정 ID 반복 등록은 손상으로 거부한다. 본문·결정·목록에 계산 필드가 들어가지 않았는지 확인한다. |
| Antigravity NB2 — 비차단, 구형 DB 결과 예외 | 채택. `runs`가 없어서 결정을 찾지 못할 때 공개 `ValueError`로 고정했다. | 구형 사본의 가능한 원문·이력·요약·회고는 기존 값, 헤드 결과는 `published decision missing`이다. |
| Antigravity NB3 — 비차단, 시도 감사 위치 | 채택. 공개 `alerts`와 접근 제한 시도 기록의 필드·중복 단위를 구별했다. | 평가의 같은 공개 오류를 여러 실제 시도에서 내면 공개 한 건과 비공개 시도별 기록이 남는다. 승인 오류는 비공개에 기록하고 정상군은 실패 행을 추가하지 않는다. |
| Antigravity NB4 — 비차단, v2의 생략된 `unfinished` | 채택. 평가 가져오기에서 원본 항목의 기계적 증거를 대조한다. | 선언이 없거나 전부 기계적 충족인 v2는 생략을 빈 배열로 수용한다. 미완료를 숨긴 사본 및 버전 없는 DB는 공개 평가를 만들기 전에 거부하고 비공개 감사에 코드를 남긴다. |
| Claude v2 보존 승인 · 세 검토의 공통 확인 | 수용. 기존 v2의 원문·표식·예외·출력 및 독립 기대값 절차를 보존한다. | 변경 전 v2의 최초·후속·export 표식 정정과 정산 없는 자료를 정상군으로 실행하고 손상군과 함께 출력을 비교한다. |

## Claude 재검토 반영 기록

Claude는 `225073a:docs/engineering/settlement-lookup-design.md`를 정적으로 재검토했다. 기준 문서의 SHA-256은 `8af6e300033e70f3d254b7ffb08bdd619c0ef0f0651b95647e86554ff85555e8`다. v2와 승인 v1 조회는 승인했고 이전 지적 A1·A2·B1–B3·C1·C2의 종결을 확인했다. 평가 v1의 교차 문서 차단 1건과 새 비차단 5건은 아래와 같이 반영한다.

| 지적 | 반영 판정 | 짝지은 인수 조건 |
| --- | --- | --- |
| R1 — 차단, 평가 상태 저장과 공개 DB 허용 목록 | 채택. 평가 종료의 내구성 있는 열은 기존 `runs` 테이블의 `evaluation_status`다. 공개 허용 목록에는 평가 증거 사본 테이블을 새로 등록한다. 두 v1의 상태 복원은 각 모드의 선언을 따르며 과거 DB는 평가 스키마 없이 읽는다. | 취소가 먼저 확정된 정상 평가 DB는 제품 `initialize()` 재호출 및 `backup()`을 통과한다. 별도 폴더에 옮긴 제품 백업에는 미등록 테이블이 없고 게시 종료 값은 고정 열거값이다. 마운트 결과는 `status=cancelled`, `source.status=completed`이며 증거·원문은 보관값과 일치한다. 게시가 먼저면 뒤늦은 취소 후에도 `completed`와 최초 바이트가 같다. 미등록 상태 테이블을 추가한 사본은 초기화 및 백업이 고정 오류를 반환하며 기존 공개 행과 목적지 파일 부재를 확인한다. 허용된 테이블만 가진 사본에서 열 결손·열거값 위반·종료 수신증과의 상태 불일치는 구조 조회 422다. 정상 v2·과거 DB는 평가 열 없이 같은 제품 백업 및 종전 조회 결과를 유지한다. |
| N1 — 비차단, 확장 내보내기 | 채택. 마운트 v1은 파일이나 확장 호출 전에 공개본 형식을 검사한다. | 확장 등록이 있어도 JSON·Markdown은 보관된 BLOB을 첨부하고 별도 추적 경로의 정상 조회도 성공한다. 동일 마운트의 `POST /runs/{id}/exports`에 공개본 외 형식을 주면 `400 invalid_export_format`, 확장 호출 및 새 파일 0건이다. |
| N2 — 비차단, Python 반환형과 필터 | 채택. 스냅샷·상태·산출물의 타입과 `RunLifecycleStatus`를 등록한다. | 마운트한 평가의 Python 스냅샷·상태·산출물은 지정 타입을 반환한다. `RunLifecycleStatus.CANCELLED` 필터는 평가가 취소된 항목을 포함하고 원본만 취소된 정상 완료 평가 및 완료 대조군은 제외한다. HTTP 문자열과 v2 기존 반환형도 대조한다. |
| N3 — 비차단, 승인 공개 기준의 SQLite 표현 | 채택. `runs.criteria`의 정규 텍스트 및 SHA-256을 선택 본문과 대조한다. | 고정 `C(objective)` 텍스트와 해시를 쓰는 최초·정정은 보관 판정과 바이트를 반환한다. 같은 JSON 값의 비정규 텍스트만 저장한 사본과 공개 기준·해시 불일치 사본은 구조 조회 422다. |
| N4 — 비차단, 비정정 후속 보고와 반복 등록 | 채택. 두 v1의 최초·정정에 결정 ID를 한 번씩 등록한다. | 정상 정정은 새 결정과 새 번호를 만들고 동일 요청 재전송은 보관한 원 번호와 바이트를 반환한다. 같은 결정 ID를 다음 번호에 덧붙인 사본과 정정 없이 새 보고서를 붙인 사본은 구조 조회 422다. v2 후속 보고서는 기준선과 같다. |
| N5 — 비차단, 승인 증거 키 명칭 | 채택. 승인 상세의 `work_records`와 `work_record_refs`를 승인 보고기·조회기·평가 가져오기가 공유한다. | 같은 실행·항목·범위에 귀속된 정상 사본의 키·해시는 일치한다. 필드를 다른 이름으로 바꾼 사본 및 타 항목 증거를 섞은 사본은 조회 422, 평가 가져오기는 `assessment_source_invalid`와 공개 평가 생성 0건이다. |

## 평가 상세 재검토의 인용 공급 대응

Claude의 `ec5251a` 고정 평가 상세 재검토에서, 승인 원본의 작업 증거만으로는 평가가 세 인용 종류를 검증할 수 없다는 차단을 채택했다. 위 공급 규칙과 인수 표는 누락·혼입·해시 손상과 정상·부분·미공급을 분리한다. 조회 문서와 README의 등록은 설계 상태다. 승인 게시기 및 가져오기의 구현, 개정 설계 검토와 독립 인수 시험은 남아 있다.

## 통합 등록과 미검증 범위

- 조회 문서에서 정한 공개 키와 상태 매핑은 후속 구현에서 본문 JSON 스키마, 두 v1 결과와 `PublishedRunSnapshot`·`PublishedRunState`·`PublishedRunArtifacts`의 `RunLifecycleStatus` 필드 및 HTTP 리비전·이력 계약, 회고 v5, 추적 v2와 정정·오류·보증 문자열로 등록한다. README의 공통 JSON 계약 표와 회고·RunDB CLI 및 HTTP 안내를 갱신한다. `schemas/reviewed-evidence-report-rev-1.schema.json`과 승인 보고서 스키마는 해당 모드의 필수 구조를 고정한다. 조회 타입과 소비자 호환은 계약 변경 절차에 따라 공용 진입점에서 검증한다. [계약 변경 절차](../../README.md#계약-변경-절차)
- 평가 상세와 공통 게시가 고정한 최초 재전송 계약을 통합 제안에도 반영한다. 평가 v1의 `runs` 필수 열과 공개 테이블 허용 목록, 승인 공개 기준 해시 및 항목 레코드의 스키마 등록, v1 회고·추적·HTTP 버전의 소비자 검토, 게시 호출자별 잠금·I/O·감사 저장 실패의 외부 매핑과 비공개 보관 운영은 통합에 남아 있다.
- 이번 개정은 설계 문서와 근거의 정적 대조이며 실행 검증을 포함하지 않는다. 두 반영 표는 최초 3자 검토와 Claude의 재검토에 대한 대응이며 수정본의 독립 설계 검토, 신규 경로 구현, 독립 구현 검토, 실제 SQLite 분리 복원·HTTP·경합 인수 시험은 별도로 수행한다. 실행 환경·명령·독립 기대값·관찰 결과·미검증 범위를 구현 PR 또는 결함 원장에 기록한다. [결함 원장](../reviews/defect-register.md)

### `39c8e4d` 거래 계약 검토 반영

Claude `task_91452c539a29`와 `task_d30c7bc6d029`의 최초 게시 재사용 지적을 반영했다. 조회기는 커밋된 선택 리비전과 그 공급만 대조한다. 신규 최초 쓰기의 전체 거래 표 검사와 경로별 감사는 공통 게시와 승인 실행기가 소유한다. [공통 게시 검토 반영](settlement-publication-design.md#39c8e4d-claude-검토-두-건의-반영)
