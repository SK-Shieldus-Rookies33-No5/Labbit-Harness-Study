# 정산 공개 리비전 조회와 SQLite 분리 복원 설계
작성 일시: 2026-11-26 19:18 KST (UTC+09:00)

기준은 `fb3584e`의 코드와 통합 제안이다. 승인 실행과 오프라인 평가의 공개 리비전 저장·조회 계약을 구체화한다. 게시된 결정이 목표 판정의 정본이다. 정상 종료한 메모리 결과에 정산이 없으면 `incomplete`이고, 이미 게시된 판정의 결손·손상은 해당 조회 계약에 따라 처리한다. [통합 제안](../reviews/settlement-refactoring.md) · [승인 실행 설계](../reviews/approval-settlement-workflow.md) · [오프라인 평가 명세](../reviews/reviewed-evidence-settlement.md)

## 현행 호출자와 관찰되는 동작

| 소유자와 진입점 | `fb3584e`에서 확인한 입력·출력과 제약 |
|---|---|
| `RunDB.publish()`, `publish_summary()`, 정정 저장 경로 | 보고서 행의 메타데이터와 JSON·Markdown BLOB, `archive.head`를 기록한다. `publish()`는 기대 헤드와 현재 결정이 있으면 내장 결정 ID를 검사한다. `RunDB.history()`는 `public_reports.meta`를 순서대로 읽는다. 이력 스키마는 1이다. [저장소](../../src/base_harness/run_db.py) |
| `RunDB.result(run, revision=…)`, `RunManager.get_result()` | DB 결과 복원은 한 읽기 트랜잭션에서 보고서와 결정을 선택한다. 현재 리비전은 `runs.current`, 이전 리비전은 내장 `settlement.id`로 결정 행을 찾으며, 공개 값 객체인 `EngineRunResult`를 반환한다. 결정 부재는 `ValueError("published decision missing")`다. 현재 리비전은 내장 정산이 없어도 행이 있으면 복원한다. 매니저는 등록된 실행의 메모리 결과 또는 아카이브 결과를 반환한다. HTTP `GET /runs/{id}/result`와 `/results`가 이를 소비하고, 복원된 스냅샷·상태·산출물도 이 경로에 의존한다. [저장소](../../src/base_harness/run_db.py) · [매니저](../../src/base_harness/engine/manager.py) · [HTTP](../../src/base_harness/server/api.py) |
| `RunDB.summary()`, CLI `summary` | 라이브러리는 현재 결정의 `validations`에서 `missing` 이름을 정렬하고 결정이 없으면 `null`을 반환한다. CLI는 `summary()` 뒤 `outcome()`을 다시 호출해 `missing_criteria`를 덮어쓴다. 두 호출의 스냅샷은 다를 수 있다. [저장소](../../src/base_harness/run_db.py) · [CLI](../../src/base_harness/run_db_cli.py) |
| `load_revision_view()`, 매니저의 `read_report_revision()` | HTTP `GET /runs/{id}/report/revisions`는 메타데이터 목록을 내고 `/{n}`과 `/{n}/items/{item_id}`는 선택 본문·항목을 투영한다. 목록은 각 행의 `registered=true`, `readable=null`을 표시한다. 본문 조회는 결정 행을 요구하지 않는다. SQLite가 없는 과거 파일 아카이브의 등록된 이력도 읽는다. CLI `revisions`는 SQLite 메타데이터 목록과 최신 번호를 반환한다. [리비전 조회기](../../src/base_harness/report/revision_view.py) · [HTTP](../../src/base_harness/server/api.py) · [CLI](../../src/base_harness/run_db_cli.py) |
| `load_retrospective_accounting()`, CLI `retrospective` | 분리 DB 경로와 명시한 실행 ID·리비전을 받는다. 선택 JSON, 존재하는 리비전 0, 공개 결정으로부터 `retrospective_accounting_view`를 만든다. 결정 행 결손·불일치는 `completeness_and_accounting_status=settlement_integrity_error`와 종료 0으로 드러난다. 스키마·식별자·입출력 등의 구조 오류는 stderr에 코드를 기록하고 종료 1이다. [회고 조회기](../../src/base_harness/report/retrospective_accounting.py) · [회고 CLI](../api/retrospective-cli.md) |
| CLI `export`, HTTP 공개본·추적 내보내기 | CLI는 DB 경로와 형식, 선택 리비전으로 `RunDB.report()`를 호출하고 저장 BLOB을 stdout에 쓴다. 기본 HTTP JSON·Markdown 내보내기(`GET /runs/{id}/export?format=…`, `GET /runs/{id}/exports/{format}`, `POST /runs/{id}/exports`)와 명시 리비전 `GET /runs/{id}/report/revisions/{n}/published/{format}`은 `_send_published()`를 거친다. 이 경로는 결과 복원과 공개 투영 검사를 거쳐 저장 바이트를 첨부한다. `…/{n}/exports/{json 또는 evidence_zip}`은 선택 리비전의 상세 투영을 `base-harness-revision-trace-1` JSON 또는 증거 ZIP으로 생성한다. 등록한 분리 DB의 추적 내보내기는 파일을 쓰지 않는다. [HTTP](../../src/base_harness/server/api.py) · [추적 내보내기](../../src/base_harness/report/revision_export.py) · [CLI 안내](../api/run-db-cli.md) |

## 제안하는 저장 식별자와 공개 본문

| 모드 | 생성 선택자와 저장 규칙셋 | 최초·후속 JSON 표식과 보고서 이력 |
|---|---|---|
| 기존 v2 | 기존 선택 규칙, `runs.version=csv-summary-v2` | 리비전 0은 `base-harness-export-1`이다. 내장 결정에 부모가 있고 기존 export 형식을 보존한 정정도 같은 표식을 쓴다. 그 외 후속 보고서는 `base-harness-report-rev-1`이다. 리비전 0의 본문 `revision` 생략 호환, 이력 스키마 1, 기존 결정 ID와 저장 바이트를 보존한다. |
| 승인 실행 v1 | `execution.mode=approval_workflow_v1`, `runs.version=approval-workflow-v1` | 최초·정정 모두 `base-harness-approval-workflow-rev-1`, 이력 스키마 2. |
| 오프라인 평가 v1 | `assessment.mode=reviewed_evidence_v1`, `runs.version=reviewed-evidence-v1` | 최초·정정 모두 `base-harness-reviewed-evidence-rev-1`, 이력 스키마 2. 수신증의 `version`도 `reviewed-evidence-v1`이다. |

`archive.version=1`은 세 경로가 공유하는 SQLite 컨테이너 형식이다. 정산·정정 결정 ID 파생, 게시, 결과 복원, 리비전·회고·요약의 규칙셋은 `runs.version`에서 선택한다. `runs` 테이블 또는 `version` 열이 없는 과거 DB는 종전 조회 경로를 사용한다. 명시된 미지원 규칙셋은 구조 검증에서 거부한다. 독립 모드 열을 추가하거나 과거 DB를 갱신하지 않는다. 기존 v2의 정산 없는 보고서 리비전과 자체 커밋 게시 호출도 유지한다. 평가 가져오기 자격은 별도로 검사하며 명시된 `csv-summary-v2`와 `approval-workflow-v1`만 허용한다. 버전 없는 DB의 종전 조회가 성공해도 평가 입력은 `assessment_source_invalid`다.

- **공통 v1 게시 투영.** 보고기는 정산기에서 받은 공개 결정과 확정된 증거 참조를 입력으로 삼아 JSON과 Markdown을 만든다. 최초 번호는 0이고 후속 번호는 1씩 증가한다. JSON에 `schema_version`, `run_id`, 정수 `revision`, `settlement`와 모드별 공개 증거를 넣는다. `public_reports.meta`에는 `run_id`, `revision`과 기존 메타데이터에 더해 `decision_id`, `json_sha256`, `markdown_sha256`을 기록한다. 두 해시는 **실제 저장 BLOB 전체**에 대한 소문자 16진 SHA-256이다. 직렬화가 끝난 최종 바이트를 재인코딩 없이 해시한다. 공유 `ReportRevisionMetadata`에는 기본값이 있는 선택 필드로 추가하고 v1에서 필수화한다. 이력 스키마 1과 2를 구별해 읽으며, 결정이 여러 리비전에 쓰였다면 공개 `decision_revision`은 그 결정 ID가 게시된 가장 이른 번호다. 이 값은 결정 본문에 저장하지 않는다.
- **승인 실행 공개 투영.** 생산자가 승인 범위의 원본을 기록하면 공개 사본 작성기가 마스킹한 사본과 공개 해시를 만든다. 게시기는 `objective.required_work` 선언 맵, 해당 리비전의 결정 `work_items`, `unfinished`, 종료 사실, 공개 검증에 필요한 사본을 같은 리비전에 고정한다. 재신청이 승인됐다면 유효한 자식 요청의 공개 ID, 범위·완료 참조, 증거 키·공개 해시를 항목과 연결한다. 요청이 0건인 항목도 항목 기록에 한 번 나타나며 기계적 미승인·미완료 집합은 `unfinished`와 일치한다. 정산기의 기존 단일 문자열 `reason`을 보존하고, 마감 때 해결되지 않은 항목과 종료 사유만 정렬·중복 제거한 `reasons`에 담는다. 운영자는 해당 리비전의 판정·범위·증거를 읽고 평가 가져오기는 같은 실행·항목·범위·리비전으로 귀속을 대조한다. 공개 근거는 JSON과 결정의 허용 필드에 보관한다. 승인 정책, 인증 주체 ID, 내부 상태와 감사 원본은 접근 제한 저장소에 둔다. [승인 설계](../reviews/approval-settlement-workflow.md) · [통합 제안](../reviews/settlement-refactoring.md)
- **평가 공개 투영.** 가져오기가 고정한 원본 실행 ID·선택 리비전·파일 해시는 `runs.criteria`의 봉투에 귀속시키고 사본의 `run_id`는 평가 ID로 저장한다. 공개 투영기는 거래·스냅샷·워커 요약을 마스킹해 `reviewed_evidence_copies`와 매니페스트를 기록한다. 공개 허용 목록에 이 테이블을 추가한다. 정산기와 조회기는 선택 리비전의 JSON 사본을 정규화해 사본 BLOB, 매니페스트 및 인용 키·해시와 비교하고, 거래는 `traffic_entries.record_json`에서도 다시 대조한다. 단계 인용은 `kind, id, worker_run_id`에 귀속되고 실행 단위 스냅샷만 명시적 `null` 귀속을 허용한다. 결정의 `status`·`stop_reason`·`unfinished`는 원본의 종료 사실이고, `evaluation_status`와 종료 수신증의 `phases`는 평가기의 사실이다. JSON과 Markdown은 두 종료 상태, 판정·보증·인용·사본 해시, 증거가 부분적으로 제공된 범위와 평가 보증의 한계를 전달한다. 단일 `reason`은 명세의 우선순위를 따른다. 정정에는 공개 `correction.kind`와 `note_sha256`을 사용하며 운영자 메모·신원·nonce와 모델 교환 원문은 접근 제한 감사에 둔다. 공개 검증은 봉투와 수신증 체인 및 커밋먼트의 형식·결합을 확인한다. 승인한 원본 파일 및 비공개 커밋먼트 원문은 권한 있는 감사자가 별도로 확인한다. [오프라인 평가 명세](../reviews/reviewed-evidence-settlement.md)

평가 게시기는 형식별 32 MiB 한도, 리비전 번호 상한 9999, 메타데이터 한도와 Markdown 헤더를 커밋 전에 검사한다. 첫 `## ` 제목 앞에 목표 결과 행 하나와 판정 행을 두며, 정정은 헤더와 `## 운영자 정정 · N` 제목을 검사·갱신한다. 이 경우의 게시 거부 코드는 오프라인 명세의 `publication_projection_mismatch`, `publication_report_too_large`, `publication_metadata_invalid`, `publication_conflict`, `publication_markdown_invalid`, `publication_revision_limit`을 사용한다. [게시와 닫힌 DB 복원](../reviews/reviewed-evidence-settlement.md#게시와-닫힌-db-복원-d3-x5-g1-g6)

## 게시 경계와 읽기 스냅샷

1. 승인 실행기는 내부 저장소의 첫 트랜잭션에서 실행 상태와 결정 ID·입력 경계·정산 바이트를 고정한다. 취소·실패 폴백은 이 상태를 조건부 갱신으로 확인한다. 게시기는 고정 후보를 입력으로 받아 공개 DB의 두 번째 트랜잭션에서 결정, `runs.current`, 보고서와 `archive.head`를 커밋한다. 공개 독자는 두 번째 커밋만 읽는다. 응답 유실 뒤 같은 결정 ID가 이미 게시됐으면 기존 리비전을 반환하고, 미게시이면 고정 후보로 재시도한다.
2. 평가기는 동일 평가 SQLite의 쓰기 잠금 안에서 최초 헤드와 평가 상태를 다시 읽는다. 취소가 이기면 이미 수락된 단계·인용을 보존하고 현재 상태로 종료 수신증·결정·두 보고서를 다시 생성해 검증한다. 모델 호출 횟수는 늘지 않는다. 게시기는 종료 수신증, `cutoff` 및 마감, 결정, 최초 리비전 0과 헤드를 함께 커밋한다. 게시 뒤 도착한 취소는 비공개 감사에 기록한다. 롤백 뒤 같은 게시 시도 ID로 재시도하며 응답 유실 후에는 이미 커밋된 동일 시도의 결과를 반환한다.
3. 공통 저장 연산은 호출자의 활성 쓰기 트랜잭션에서 기대 부모·헤드를 검증하고 BLOB·메타데이터·헤드를 기록한다. 커밋과 실패 분류는 호출자가 소유한다. 실패하면 게시 트랜잭션을 롤백하고 고정 오류와 시도 ID를 별도 감사 트랜잭션에 남긴다. 평가 게시 오류 기록에는 평가 ID와 계산된 후보 결정 ID 또는 `NULL`을 담는다. 경합 패자는 승자의 커밋을 보존한다. 복구용 파일 사본을 출력하는 경우 커밋된 BLOB을 원본으로 삼는다.
4. 새 모드의 구조 검증 독자는 같은 읽기 트랜잭션에서 DB 식별자, 저장 버전, 헤드, 요청 리비전의 메타데이터·두 BLOB·해당 결정과 필요한 공개 증거를 읽는다. 번호 생략 시 헤드를 고정한다. 과거 번호의 결정 키는 해당 리비전의 메타데이터에서 얻으며, 현재 번호는 그 결정과 `runs.current`의 일치까지 본다. 선택 리비전의 결정 부모와 그 앞 이력을 검증한다. 회고가 리비전 0을 비교에 사용하면 원래와 선택 리비전 각각의 출처를 유지한다. 검증은 저장된 규칙셋의 고정 자료로 수행하고, 응답의 판정은 확인한 결정에서 투영한다.

본문과 결정의 `settlement`는 중첩 객체의 키 집합, 배열의 순서, 각 값과 JSON 타입까지 대조한다. `true`와 `1`, `1`과 `1.0`의 차이를 보호하며 파싱 시 중복 키를 거부한다. 해시가 맞아도 잘못된 본문·정산 결합은 거부한다. 평가 v1은 봉투·수신증의 부모·마감과 인용 사본을 검증한다. 승인 v1은 필수 항목 투영과 해당 리비전의 공개 참조를 검증한다. 이 검증은 공개 아카이브 안의 일관성을 보장한다. 원본 승인 사실이나 파일 전체의 재작성 여부는 독립적으로 보관한 승인본 및 감사 기록과 대조한다.

## 조회 기대값 매트릭스

`R`은 요청한 게시 번호 또는 그 요청의 스냅샷에서 고정한 헤드다. 구조 검증 오류 코드는 HTTP 상태와 함께 표기한다. 라이브러리에서 같은 구조 오류를 전달하고 CLI 경계에서 메시지와 종료 코드를 정한다. 기존 진입점의 오류 형식은 아래와 같이 보존한다.

| 호출자와 입력 | 기존 v2 | 승인 실행 v1 | 오프라인 평가 v1 |
|---|---|---|---|
| `RunDB.result(run, revision=R)`, 분리 DB를 마운트한 HTTP 결과·스냅샷 | 현재·이전 결정 선택과 공개 값 객체 복원을 보존한다. 필요한 결정 결손은 라이브러리 `ValueError`와 현행 HTTP `400 validation_error`다. | 해당 리비전의 검증된 승인 결정, 항목과 증거를 복원한다. 결정·해시·공개 투영 손상은 422 `revision_unreadable`. | 해당 리비전의 평가 결정, 보증와 인용을 복원한다. 원본 종료 사실과 평가 종료 상태를 구별한다. 결정·해시·수신증·사본 손상은 422 `revision_unreadable`. |
| HTTP 리비전 상세·항목 `…/{R}`, `…/{R}/items/{item_id}` | 저장된 v2 표식 및 리비전별 기존 투영을 적용한다. 결정 행만 삭제해도 동일 리비전 상세를 읽는다. | 200과 선택 결정·공개 증거 투영 또는 구조 오류. 항목 필터 전에 리비전 결합을 확인한다. | 200과 선택 결정·인용 키·해시 투영 또는 구조 오류. 인용은 선택 평가 리비전의 공개 사본에 귀속된다. |
| 리비전 목록 HTTP `…/revisions`, CLI `revisions DB` | 현행 메타데이터 목록을 보존한다. CLI는 번호 목록과 `current_revision` 또는 `null`을 반환한다. | 이력 스키마 2 및 게시 등록 메타데이터를 읽는다. 상세 무결성 확인 여부는 목록의 메타데이터 표시와 구별한다. | 승인 v1과 같은 목록 계약을 사용한다. |
| CLI `retrospective DB --run-id ID --revision R` | 정상·결정 불일치·결손의 기존 stdout 회고 JSON과 종료 0을 보존한다. 결손·불일치는 `settlement_integrity_error`다. | 정상은 종료 0과 선택 결정·인용을 포함한 회고 JSON. 구조 오류는 stdout 없이 stderr에 코드, 종료 1. | 정상은 종료 0과 선택 결정·인용·보증을 포함한 회고 JSON. 구조 오류 전달은 승인 v1과 같다. |
| `RunDB.summary(run)`, CLI `summary DB` | `missing_criteria`는 `missing` 검증 이름의 정렬 배열 또는 결정 부재 시 `null`. | 헤드와 검증된 현재 결정을 함께 읽는다. 유효하면 `missing_criteria=[]`, 미완료는 결정의 `work_items`·`unfinished`·`reasons`에서 확인한다. | 유효하면 `missing_criteria=[]`. 수신증 누락·오류는 결정의 `validations`에 있으며 평가 종료와 판정은 게시 결정이 공급한다. |
| CLI `export DB --revision R --format {json,md}` 및 `RunDB.report()` | 선택 형식 BLOB 그대로 읽는다. 결정 결손이 출력에 영향을 주지 않는다. | 동일 바이트 계약. 읽기 가능한 저장 BLOB은 본문 표식·결정 검증 없이 출력된다. | 승인 v1과 같은 원문 계약. |
| HTTP 현재 또는 명시 리비전의 JSON·Markdown 공개본 다운로드 | `_send_published()`의 기존 복원·공개 투영 검사와 첨부 바이트를 보존한다. 명시하지 않은 미게시 응답은 `run_not_finished`, 명시 번호 미게시 응답은 `revision_not_found`다. | 선택 리비전을 한 스냅샷에서 검증한 뒤 저장 바이트를 첨부하는 방향으로 연결한다. 형식별 오류 전달은 아래 미결 사항을 따른다. | 승인 v1과 같은 연결. 평가 사본은 평가 리비전의 공개 투영을 검사한다. |
| HTTP 리비전 추적 내보내기 `…/{R}/exports/{json 또는 evidence_zip}` | 기존 상세 투영과 추적 형식, 크기 한도, 출력 위치 규칙을 보존한다. | 검증한 선택 리비전을 상세 투영으로 넘긴다. 응답은 추적 형식이며 출력 크기와 공개 증거 범위를 함께 검사한다. | 같은 경로로 선택 평가 리비전을 투영한다. 평가 인용과 사이드카 없는 복원 조건을 적용한다. |

새 모드의 요약은 미게시 헤드에 `revision_not_found`, 게시 헤드의 결정 결손에 `revision_unreadable`을 반환한다. CLI 요약은 이 두 오류에서 stdout 없이 stderr에 코드를 써서 1로 끝내는 방식으로 매핑한다. CLI의 별도 `outcome()` 덮어쓰기를 공통 요약 도출로 대체하고, v2의 기대값을 양쪽에서 고정한다. 빈 `missing_criteria`와 목표 달성은 독립 값이다.

| 구조 검증 입력 조건 | 기대 오류와 적용 범위 |
|---|---|
| 최초 헤드가 없거나 요청 번호가 미게시 | `404 revision_not_found`. 존재하는 이전 리비전은 계속 조회한다. 선택된 헤드가 존재하지 않는 행을 가리키면 게시 구조 손상으로 처리한다. |
| 저장 버전과 본문 표식 불일치, 미지원·누락 표식 또는 과거 경로의 v1 전용 표식 | `422 revision_schema_unsupported`. 이력 스키마의 미지원 값도 구조 오류다. 지원되는 v1 이력의 필수 메타데이터 결손은 아래 손상으로 처리한다. |
| 본문·메타데이터의 실행 ID 또는 본문 요청 리비전 불일치 | `409 revision_identity_mismatch`. 과거 스키마에서 허용된 리비전 0 번호 생략을 보존한다. |
| 게시가 가리키는 결정·메타데이터·사본 결손, 해시·정산 투영·체인 손상 | 두 v1의 구조 검증 조회는 `422 revision_unreadable`이다. 정상 판정·첨부가 전달되기 전에 검증한다. |
| 저장된 보고서가 조회 한도 초과 | `RunDB.report()`는 `report exceeds read limit`, v1 회고·리비전 구조 조회는 `413 export_too_large`. API에 별도 응답 한도가 있을 때는 그 경계의 기존 한도를 함께 확인한다. |

## 실제 SQLite 분리 복원 인수 설계

인수 검증자는 통합 전 v2 기준과 오프라인 합성 픽스처를 준비한다. 고정 입력으로 실행 ID·기준 또는 계획 해시·원본 ID와 선택 리비전·항목 및 증거 키·정규 사본 해시·예상 판정을 명세에서 산출해 DB 밖에 보관한다. 정산 결정 ID의 기대값은 각 버전의 계약식과 고정 입력에서 얻는다. 게시 시 최초·정정의 결정 ID·부모와 JSON·Markdown 원문 및 각각의 SHA-256을 별도 기대값 파일에 보관한다. 구조 기대값을 시험 대상의 복원 함수로 생성하지 않는다. v2는 변경 전 픽스처를 보관해 바이트와 공개 판정 문자열의 호환 기대값으로 사용한다.

1. 실제 쓰기 연결로 게시하고 모두 닫은 DB 사본과 SQLite 일관 백업의 두 경우를 준비한다. WAL 쓰기와 백업이 겹치는 대조군은 미커밋 변경을 빼고 마지막 커밋의 헤드를 담아야 한다. 원본 폴더를 새 프로세스에서 접근할 수 없게 하고, 빈 별도 디렉터리에 DB만 임의 이름으로 둔다. 원본 코드 실행 문맥, 보고서 파일, 설정·자격증명, 감사 저장소는 분리한다. `-wal`, `-shm`, `-journal`에 의존하는 파일의 단순 복사는 정상 픽스처로 쓰지 않는다.
2. 독자는 새 프로세스에서 읽기 전용으로 DB를 열고, 별도의 서비스 매니저에는 `mount_archive()`로 등록한다. 최초·정정·기본 헤드를 조회하고 각 HTTP 호출은 응답 한 건·상태·코드 또는 결정 ID·실행 ID까지 단언한다. CLI는 stdout 바이트·stderr·종료 코드를 각각 수집한다. `export` 두 형식의 본문을 리비전별 보관 바이트와 대조하고 복원·리비전 조회·회고의 증거 참조 및 해시 집합을 고정 입력과 대조한다. 항목과 인용 기대 건수를 먼저 검사해 빈 투영이 통과하는 문제를 막는다.
3. 조회 전후 분리 DB 전체 SHA-256과 디렉터리 파일 목록이 같아야 한다. 모델 호출과 네트워크 연결 시도는 각각 0건이다. HTTP 핸들러를 메모리에서 호출하는 경우에도 실제 저장 파일 및 매니저 경로를 사용한다. 마운트한 DB의 추적 내보내기가 파일을 만들지 않는지도 확인한다. 손상 시험은 정상 사본을 닫은 뒤 만든 각각의 별도 사본에만 적용한다. 음성 대조군의 읽기 전후 해시는 변형 이후의 파일을 기준으로 비교한다.

| 시나리오와 소유자 | 독립 기대값과 관찰 결과 |
|---|---|
| 정상 v2 및 과거 스키마 / 게시·조회기 | 리비전 0, 일반 후속, export 표식을 보존한 정정을 각각 읽는다. 이력 스키마 1, `reviewed_evidence_copies` 부재, 별도 사본의 `runs` 부재 및 `version` 열 부재를 시험한다. 조회 가능한 과거 자료의 형식·판정·누락 기준 배열 또는 `null`을 사전 보관값과 대조한다. legacy 조회가 허용되는 버전 없는 사본도 평가 가져오기에서는 거부되고 평가 ID·DB가 없으며 비공개 감사에 `assessment_source_invalid`가 남는다. |
| 정상 두 v1 최초·정정 / 게시기, 복원 조회기 | 서로 다른 결정 ID와 보관 바이트를 가진 0과 정정을 순서대로 요청한다. 승인 실행은 필수 항목별 요청 상태·범위·완료·증거를 확인한다. 평가에서는 세 가지 인용 종류를 포함하고 정정의 판정·보증 변화와 인용·원본 종료 사실 보존을 확인한다. 기본 헤드와 두 요약 진입점은 현재 결정만 사용한다. 과거 번호는 정정 전의 바이트·판정을 반환한다. |
| 결정 행 결손·본문 불일치 / 버전별 조회기 | 같은 정상 사본에서 결정 행을 제거한다. v2 회고는 종료 0과 `settlement_integrity_error`, 복원은 기존 오류, 상세와 CLI `export`는 보관된 보고서를 반환한다. 두 v1은 구조 조회에서 `revision_unreadable`, 헤드 결정 결손의 두 요약 경로도 오류를 반환한다. CLI 원문은 저장된 BLOB을 반환한다. 결정 값만 바꾼 사본도 v2 회고 무결성 상태와 두 v1 구조 오류를 대조한다. |
| 해시·타입·표식·식별자 변형 / 구조 검증기 | 각 변형에서 정상 대조군과 같은 요청을 보낸다. JSON·Markdown BLOB 또는 메타데이터 해시만 바꾼 경우, `settlement`의 중첩 타입을 바꾸고 BLOB 해시는 재계산한 경우, 타 리비전 본문 혼입, 미지원 표식과 식별자 불일치를 별개 사례로 둔다. 해시·투영 손상과 표식·식별자 오류가 각 기대 코드로 관찰돼야 한다. v1 본문 표식을 v2 사본에도 넣어 구조 조회가 거부하는지 본다. |
| 증거 귀속과 누락 / 모드별 게시·조회기 | 승인 v1의 항목별 범위·참조 결손과 평가 v1의 사본 행·거래 재정규화·매니페스트·체인 손상을 따로 주입한다. 지원되는 인용 종류의 정상 대조군과 함께 확인한다. 요청 0건·거부·만료·완료 항목을 가진 승인 원본은 미완료가 선명히 보이는 평가를 만들 수 있다. `unfinished`가 항목별 기록과 어긋난 변조본은 평가 생성 전 감사와 함께 거부한다. 승인 원본의 파일 해시·게시 바이트는 가져오기 전후마다 보존한다. |
| 게시 거부 및 조회 한도 / 게시기와 읽기 경계 | 크기 경계의 허용 대조군, 후보 형식 중 하나의 32 MiB 초과, 한도를 넘는 저장 BLOB 사본을 준비한다. 평가 게시 실패는 고정 `alerts.detail`과 시도 ID를 남기고 리비전·결정·마감·헤드를 보존한다. 읽기 오류는 경로별 코드와 파일 불변을 확인한다. 정정 후보의 메타데이터·Markdown 오류도 기존 게시를 보존해야 한다. |
| 승인 실행 후보 확정 후 취소·실패·재시도 / 승인 실행기·게시기 | 서로 다른 SQLite 연결과 명시적 동기화 지점으로 후보 고정 뒤 첫 게시 실패, 취소·실패 폴백, 재시도를 순서대로 관찰한다. 거부 감사와 고정 후보를 검사한다. 미게시 시 공개 헤드가 없고, 재개방 후 동일 결정·리비전 한 건만 보인다. 첫 커밋 직후의 내부 후보만 공개 결과에 노출되지 않아야 한다. |
| 평가 취소·게시 경합, 공통 정정 경합 / 평가기·게시기 | 두 연결에서 쓰기 잠금 획득 순서를 고정해 양쪽 순서를 시험한다. 원본 `completed`의 평가에서 취소가 먼저면 원본 종료 세 값과 수락 인용을 보존하고 평가 종료가 `cancelled`, 판정이 `incomplete`다. 게시가 먼저면 늦은 취소 감사만 추가된다. 응답 유실 후 같은 시도 ID는 같은 리비전·`cutoff`와 한 건의 종료 수신증에 귀속된다. 같은 부모에 대한 두 정정은 승자 한 건과 패자 `publication_conflict` 및 감사 한 건을 남긴다. |
| 커밋 전후 중단 및 동시 읽기 / 저장소·조회기 | 최초 게시와 정정 각각에서 커밋 직전·직후 중단을 주입하고 연결을 닫거나 작성 프로세스를 끝낸 뒤 재개방한다. 직전 중단은 이전 헤드 또는 최초 미게시, 직후 중단은 새 결정·보고서·헤드 전부를 드러낸다. 이전 헤드를 고정한 독자 뒤에서 정정을 커밋해도 판정과 보고서가 섞이지 않아야 한다. |

기존 `test_portable_standalone_and_live_backup`, `test_correct_copied_archive_after_restart`, `test_exact_decision_binding_and_masking` 및 리비전 내보내기 한도 사례를 v2 대조군으로 사용한다. 새 사례의 결손·혼입 변형은 정상군과 동일한 진입점에서 실행한다. 원래 경로 제거, 응답 건수 단언, 기대값 바이트 보관을 독립적으로 확인한다. 수정 전 재현이 가능한 기존 결함은 같은 사례의 수정 전 실패·후속 통과를 기록한다. [분리 복원 시험](../../tests/test_portable_run.py) · [회고 시험](../../tests/test_retrospective_accounting.py) · [내보내기 시험](../../tests/test_revision_export_limits.py) · [테스트 전략](test-strategy.md) · [기존 계약 조사](test-contract-audit.md)

## 미결 사항과 검토 기준

- **공개 HTTP 오류와 투영 범위.** 현행 `_send_published()`는 복원 실패 일부를 `500 invalid_export`로 내고 현재 번호를 별도 `summary()`로 선택한다. v1 구조 오류 전달과 같은 스냅샷 검증을 공용 호출로 결합하는 변경은 통합 시 확정한다. 새 모드에서 미게시 현재 HTTP 공개본을 기존 `409 run_not_finished`로 매핑할지, 구조 조회의 `404 revision_not_found`를 그대로 내보낼지와 추적 JSON·ZIP의 추가 필드 범위를 API 계약 소유자가 확정해야 한다. 회고·상세·복원에 정해진 v1 오류와 CLI 원문 계약은 이 결정과 독립적이다.
- **이력 인코딩과 승인 메타데이터.** 현행 SQLite 조회기는 이력 스키마 1 상수를 붙여 목록을 구성한다. v1 이력 스키마 2의 직렬화 위치와 승인 실행의 공개 항목별 하위 필드·Markdown 검증 범위를 통합 구현 전에 고정해야 한다. 결정·두 BLOB·메타데이터·헤드의 커밋 경계는 통합 제안을 적용한다. 오프라인 평가 명세의 형식별 한도와 오류 코드를 승인 실행에 그대로 재사용하는 범위는 별도 검토한다.
- **충돌 해석.** 승인 설계의 ‘게시 판정 누락·손상은 조회 오류’와 오프라인 R6의 422는 각 v1의 구조 조회에 적용한다. v2는 회고의 무결성 상태, 결정 행을 요구하지 않는 상세 조회, 기존 결과 복원 오류를 유지한다. 평가 명세의 ‘최초 게시 결정이 없는 v1’은 통합 제안에 따라 헤드 부재와 게시 결정 결손으로 구분한다. v2 정산이 없는 반면 보고서가 게시된 경로도 회귀 대상으로 고정한다.
- **계약 등록과 검증 상태.** 구현 변경에서 `schemas/reviewed-evidence-report-rev-1.schema.json`, 승인 실행 본문 표식과 필수 구조, 공개 오류·사유·보증, README의 JSON 계약 표를 등록한다. 설계 검토와 이후 구현 검토는 Claude의 독립 평가로 각각 수행하고 기준 커밋 또는 문서 해시, 지적과 반영 여부를 남긴다. 이 문서는 설계 단계다. 신규 경로 구현, 실제 SQLite 인수 사례 실행, 독립 검토는 미실행 상태다. 구현 인수 결과에는 명령, 환경, 독립 기대값, 관찰 결과와 남은 미검증 범위를 기록한다. [계약 변경 절차](../../README.md#계약-변경-절차) · [결함 원장](../reviews/defect-register.md)
