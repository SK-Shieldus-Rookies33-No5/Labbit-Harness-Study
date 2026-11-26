# 이미 수집된 증거의 오프라인 평가·복원·보고
작성 일시: 2026-11-26 17:10 KST (UTC+09:00)

수정 일시: 2026-11-26 20:25 KST (UTC+09:00)

## 범위와 기준 상태

`dev/integration` 기준 `386057e574a3a84110578ad7fad3f31f834e737d`의 `csv-summary-v2` 정산은 고정 기준과 수신증을 사용한다. `RunDB`는 게시 JSON과 Markdown 바이트를 SQLite에 저장한다. 게시 정산이 있어야 목표 달성을 조회할 수 있다. 아래 내용은 독립 설계 검토를 위한 제안이다.

운영자는 평가 요청의 `assessment` 객체에 `mode: "reviewed_evidence_v1"`과 `assessment_budget_s`를 지정하고 승인한 **이미 닫힌 원본 실행 DB 또는 일관된 백업**을 제공한다. 평가기는 원본 실행 한 건을 읽기 전용으로 고정하고 별도 평가 아카이브를 발행한다. 대상 접속, 증거 재수집, 취약점 재현, 도구·플러그인 호출 및 자율 실행은 범위 밖이다. 모델 호출은 외부 통신과 도구가 차단된 로컬 평가 환경에서만 가능하다. 복원에서는 모델도 호출하지 않는다. v2 아카이브 및 명시적 기준과 자동 증거 목록 계약은 각자의 기존 경로에서 처리한다. 평가 요청에 기존 기준을 함께 지정하면 설정 단계에서 거부한다. R1의 외부 통신은 대상 호스트를 포함한 모든 원격 연결 시도를 센다. 외부로 중계하지 않는 로컬 IPC와 루프백 모델 호출은 별도로 기록한다. 대상 요청과 도구·플러그인 호출은 전송 전 차단된 시도까지 각각 센다.

## 인수 기준

| ID | 계약 소유자 | 확인할 결과 |
| --- | --- | --- |
| R1 | 오프라인 평가기 | 고정 템플릿에 없는 목표도 저장된 증거로 평가한다. 실행·도구·외부 통신은 0건이며 원본 DB 바이트가 보존된다. |
| R2 | 계획 작성기와 독립 검토기 | 필수 조건 누락, 범위 확장, 캡처 비활성화, 검토 불능을 거부한다. 거부 시 평가 ID와 평가 DB가 없고 비공개 감사에 결과가 남는다. 승인 사례에서는 계획이 첫 수신증보다 먼저 고정된다. |
| R3 | 수신증 저장소와 정산기 | 타 실행 인용, 없는 키, 변경된 바이트, 중복 수신증, 부모 해시 불일치, 단계 판단 불일치를 검사한다. 마감 후 제출과 취소 확정 뒤 마감 전 제출이 판정을 바꾸지 않는지 대조한다. 같은 원본 실행의 유효한 인용과 일치하는 검토가 달성되는 대조군을 둔다. |
| R4 | 정산기와 보고기 | 합의와 출처 검사를 통과한 달성은 `model_reviewed`로 표시한다. 증거 내용의 진실성과 적대적 문구에 대한 모델 오류 가능성을 보고서에 기록한다. |
| R5 | 원본 사실 가져오기와 정산기 | 원본 실패·취소·기한·미완료 작업과 평가 실패·취소를 구분한다. 원본 `completed`에서 평가를 취소해도 원본 종료 세 필드는 그대로이며 게시된 평가 판정은 `incomplete`다. 사전 기록된 대안 완료, v2 축약·생략, 종료 사실 불일치, 모델 접수와 취소의 양방향 경합 및 호출 시간 초과를 검사한다. |
| R6 | 게시기와 복원 조회기 | 닫힌 SQLite를 원래 폴더와 분리해 모델과 네트워크 없이 조회한다. 최초 리비전 0과 정정 리비전의 `export` 바이트, 회고·리비전 조회의 결정과 인용, 과거 v2 호환 및 거부 사례는 [R6 복원 기대값](#r6-복원-기대값)에 대조한다. |
| R7 | 공개 투영기와 비공개 감사 저장소 | 등록된 원값 및 지원 변형이 별도로 발행한 **평가 아카이브**의 모든 공개 테이블과 게시 리비전에 없어야 한다. 승인된 입력 DB는 원래 바이트를 보존한다. 모델이 비밀을 반복하는 사례와 정상 사본이 남는 사례를 대조한다. 비공개 캡처가 꺼져 있으면 설정 단계에서 거부한다. |
| R8 | 정정기와 게시기 | 하향 정정 및 허용되는 재확인이 새 리비전을 남긴다. 하향 이후 승격, 오래된 부모, 일치하지 않는 공개 투영은 거부한다. 정정문 원문과 감사 키는 공개 아카이브에서 발견되지 않는다. |

## 원본, 공개 사본과 감사 기록 (D1, G1, G5, G7, G10)

| 작성자 | 기록 위치와 내용 | 조회자와 검증 |
| --- | --- | --- |
| 원본 기록 생산자와 운영자 | 워커·거래 기록기가 만든 증거, 원본 실행 ID, 게시 리비전과 종료 사실을 포함한 닫힌 DB 또는 일관된 백업. 운영자는 이 입력과 목표·승인 범위를 확정한다. | 가져오기 구성요소가 실행 ID, 선택 리비전, 각 레코드의 출처 및 기계적으로 기록한 필수 작업을 확인한다. 승인되지 않은 출처나 읽을 수 없는 종료 기록은 설정 단계에서 거부한다. |
| 오프라인 평가기의 공개 투영기 | 별도 평가 `run.sqlite3`에 원본 실행의 공개 식별자 `source_run_id`, 원본 리비전과 입력 스냅샷 SHA-256을 고정한다. 공개용 `traffic_entries`, `reviewed_evidence_copies`, `receipts`에 허용된 바이트를 쓴다. 원본은 읽기 전용이다. | 평가·검토 모델은 동일한 공개 증거 사본을 받는다. 정산기와 복원 조회기는 평가 ID, 원본 실행 귀속, 사본 키, 해시 및 게시 투영을 검사한다. |
| 계획 작성기와 모델 호출기 | 접근을 제한한 비공개 감사 저장소에 운영자 승인과 선택한 입력의 신원, 원 목표, 계획, 모델 요청·응답 원문, 비밀 등록 정보, 커밋먼트 키를 기록한다. | 권한 있는 감사자는 선택 입력과 공개 식별자 및 커밋먼트를 대조한다. 공개 복원은 공개 사본의 저장 일관성을 검증한다. 원본의 진정성은 승인 기록과 별도로 보관한 신뢰 기준에 의존한다. |
| 정산기·보고기·정정 담당 운영자 | 정산기는 결정, 보고기는 같은 결정의 공개 리비전, 정정기는 감사 저장소의 운영자 메모와 새 결정·리비전을 기록한다. | 운영자는 게시 판정과 인용을 조회한다. 독립 검토자와 복원 조회기는 선택된 리비전, 결정 ID 및 증거 바이트를 대조한다. 각 리비전을 별도로 조회할 수 있다. |

입력은 원본 실행 한 건의 선택 리비전으로 한정한다. 가져오기는 레코드의 원본 실행 ID와 소유 워커를 확인하고, 공개 조회에서 볼 수 있었다는 사실과 원본에 전체 레코드가 있었다는 사실을 구분한다. 복사본의 `run_id`는 새 평가 ID다. 평가 ID와 원본 ID의 귀속은 `runs.criteria`와 가져오기 감사 기록에 고정한다. 범위는 원본에 기록된 승인 범위와 운영자가 지정한 평가 범위의 교집합이다. 확인할 수 없는 증거 귀속·범위는 유효한 인용이 될 수 없다. 해시와 체인은 기록 간 일관성을 확인한다. 공개 DB 전체를 바꾸고 해시도 다시 계산한 경우를 판별하려면 독립 보관한 스냅샷이나 비공개 감사 대조가 필요하다.

`source_snapshot_sha256`는 가져오기가 실제 읽는 단일 SQLite 파일의 첫 바이트부터 EOF까지의 SHA-256이다. 운영자가 제공한 닫힌 DB 또는 일관된 백업을 평가 전용 비공개 위치에 바이트 그대로 고정한다. 백업을 새로 만들었다면 완성하고 닫은 백업 파일 바이트를 사용한다. 가져오기는 별도 WAL·저널에 의존하는 입력을 거부한다. 파일을 고정한 직후 해시를 계산해 비공개 가져오기 감사에 기록하고, 같은 파일을 읽기 전용으로 사용한 뒤 봉투를 확정하기 직전에 다시 계산해 일치 여부를 검사한다. 감사자는 별도 보관한 승인 사본의 해시, 원본 실행 ID와 리비전을 감사 기록 및 공개 봉투와 대조할 수 있다. 공개 복원 조회기는 64자리 소문자 16진 형식과 봉투·수신증 체인 결합을 검사한다. 원본 파일 바이트를 재검증하려면 별도 승인 사본이 필요하다. `runs.version=reviewed-evidence-v1`인 평가 아카이브는 새 평가의 입력에서 거부한다.

공개 목표와 `allowed_hosts`·`allowed_paths`에는 비밀 치환 전의 토큰을 사용한다. 승인 범위의 부분집합 및 각 사본의 범위 포함 여부는 권위 있는 범위 기록과 치환한 값으로 비공개 검사한다. 현재 실험 JSON의 `auth_header.value_env`는 환경 변수 **이름**이며, 평가기는 운영자가 승인한 원본 실행 당시 값을 비공개 입력으로 받는다. 선언된 값은 최소 8자여야 한다. 원본 실행에 사용한 다른 자리표시자의 치환값도 비공개 입력에서 등록한다. 현재 환경의 값은 운영자가 원본 실행 때의 값과 동일하다고 확인한 경우에만 사용한다. 필요한 값이 누락됐거나 선언된 값이 최소 길이를 충족하지 못하면 설정 단계에서 거부한다. 실험 JSON에는 비밀 원값을 넣지 않는다. `secret_env`는 현재 설정 필드가 아니므로 이 모드의 입력 계약에서 사용하지 않는다.

가져오기 구성요소는 승인 범위 내 원본 거래를 공개 투영하기 전에 `harvest_record_secrets(records, min_length=4)`로 비공개 스캔한다. 헤더·쿠키, URL 자격증명과 민감 쿼리, 구조화 본문의 민감 필드에 남아 있는 4자 이상 값을 수집한다. 기존 마스킹 표식과 빈 값은 등록에서 제외한다. 운영자가 확인한 치환값과 구조화 수집값으로 평가 전용 등록부를 만든다. 출처와 원값은 접근 제한 감사 저장소에 기록한다. 공개 투영기는 등록부를 사용해 전체 사본·봉투와 모델 응답의 공개 필드를 검사한다. 구조화된 자격증명 필드는 길이와 출처에 관계없이 제거한다. R7에서 4자 값의 구조화 수집·자유 텍스트 마스킹과 1~3자 값의 구조화 필드 제거를 함께 검사한다. 1~3자 값은 이 함수의 수집 범위 밖이며 자유 텍스트에서 해당 값의 제거를 보증할 수 없다.

공개 투영기는 등록된 원값 외에 지원하는 Base64 표준·URL 변형(패딩 포함·미포함), URL 인코딩(`%HH`의 대·소문자 및 혼합 대소문자, URL 구성요소에서 공백 `%20`, 폼 쿼리에서 공백 `%20` 또는 `+`, 리터럴 `+`는 `%2B`), JSON 이스케이프 및 `\u` 표현을 검사한다. Basic 인증처럼 여러 필드를 인코딩한 자격증명은 구조화된 헤더 전체를 제거하고 알려진 합성값도 등록한다. 문자열 값과 키를 파싱한 형태 및 직렬화 바이트 양쪽에서 확인한다. URL의 퍼센트 인코딩은 대·소문자를 구분하지 않고 검사하고, `+`의 공백 해석은 폼 쿼리에만 적용한다. URL을 정화한 뒤 파생 검색 컬럼과 보고서에도 같은 검사를 적용한다. `mask_known_secrets`와 구조화된 필드 제거는 평가 DB의 `traffic_entries` 기록 **전**에 수행한다. `record_json`과 검색용 `url`·`method`·`status_code`·`created_at`은 같은 공개 투영에서 만들고 함께 검사한다. 스냅샷과 워커 요약에도 적용한다. 마스킹 후 등록값이 남거나 안전한 투영을 만들 수 없는 사본은 제외하고 아래 `omitted_kinds`에 기록한다. 제한된 공개 봉투·수신증에 등록값이 남거나 정규화 이외의 공개 정화가 필요한 경우 해당 투영을 거부한다. 공개 이벤트, 보고서와 오류 응답은 검증된 바이트 및 고정 코드만 사용한다. 이 검사는 등록되지 않은 임의의 인코딩이나 모델이 새로 만들어낸 비밀을 일반적으로 식별할 수 없다.

## 승인 계획과 독립 문맥 (D2, G5, G7, G8, G9)

1. 계획 초안 모델은 운영자가 제공한 목표, 승인 범위, 이미 관측 가능한 증거 종류, 기계적으로 기록한 필수 작업을 입력으로 받는다. 유한한 단계마다 필수 여부, 관찰 가능한 성공 조건, 허용 증거 종류와 작업 매핑을 제안한다. 계획 단계에는 증거 본문을 제공하지 않는다.
2. 계획 검토 모델은 새 문맥에서 동일한 권위 입력과 초안을 독립적으로 비교한다. 필수 목표의 누락·완화, 범위 확장, 관측 불가능한 조건을 거부한다. 호출 간 대화 기록, 모델 상태와 도구 권한은 공유하지 않는다. 서로 다른 모델 가중치가 독립성의 요건은 아니다. 평가기는 스키마·크기·부분집합·필수 작업 매핑을 별도로 검사한다. 승인 모델은 범위를 허가할 권한이 없다.
3. 두 호출에는 각각 최대 60초를 적용한다. 실행 ID 없는 접근 제한 임시 감사 공간에 먼저 기록하고, 감사 저장과 승인 검사가 끝난 뒤 평가 ID를 만들고 고정 봉투를 `runs.criteria`에 기록한다. 설정 실패는 `assessment_setup_failed`와 아래의 고정 사유를 반환한다. 취소는 종료 코드 130이다. 승인 전 실패에는 평가 ID나 DB가 생기지 않는다.

설정 실패가 여러 건이면 다음 순서의 첫 사유를 반환한다. 기존 기준 병기는 `assessment_config_conflict`, `HARNESS_CAPTURE_MODEL_EXCHANGES=0`은 `assessment_capture_disabled`, 입력 출처·종료 기록을 확인할 수 없거나 스냅샷 검증에 실패하면 `assessment_source_invalid`, 비밀 등록부 입력이 불충분하면 `assessment_secret_registry_invalid`, 사후 평가 예산이 누락되거나 유효하지 않으면 `assessment_budget_invalid`, 승인 조건 위반은 `plan_rejected`, 감사·제공자 불능이나 시간 초과는 `plan_unavailable`이다.

모드와 `criteria_approval`은 `reviewed_evidence_v1`, `runs.version` 및 수신증 `version`은 `reviewed-evidence-v1`로 고정한다. 정산·수신·복원·정정은 저장된 `runs.version`으로 분기한다. v1 봉투는 v2 `Criteria.parse`에 전달하지 않는다.

공개 봉투의 키는 `{mode, source_run_id, source_revision, source_snapshot_sha256, plan_id, plan_sha256, approved, policy_version, allowed_hosts, allowed_paths, steps, private_commitment}`다. `plan_id`는 무작위 ID, `approved`는 항상 `true`, `policy_version`은 `1`이다. 단계의 키는 `{step_id, required, evidence_kinds, required_work_ids}`다. 평가기가 계획 순으로 `s1`부터 ID를 부여한다. 최대 64단계이며 한 단계 이상이 필수다. `required`는 boolean이다. `required_work_ids`는 선택한 원본 게시 JSON의 `objective.required_work` 선언 맵의 작업 키만 사용하며, 선언된 모든 작업 키를 적어도 한 필수 단계에 연결한다. 증거 종류는 다음 절의 세 열거값을 쓴다. 고정 문법과 길이 제한을 통과한 ID와 범위 토큰만 공개한다. 자연어 목표·성공 조건·검토 이유·자격증명·목표의 단순 해시는 봉투에 포함하지 않는다.

`C(x)`는 기존 `settlement.canonical`의 UTF-8 바이트다. 키 정렬, ASCII 이스케이프, 공백 없는 구분자, 비유한 수 금지를 적용하고 입력 파싱에서 중복 키를 거부한다. `H(b)`는 바이트의 소문자 16진 SHA-256이다. `plan_sha256 = H(C(plan_sha256 필드만 뺀 봉투))`, `runs.criteria_hash = H(C(전체 봉투))`다. 첫 수신증의 부모는 `runs.criteria_hash`다.

`private_commitment`는 비공개 계획의 `C(...)`에 대한 HMAC-SHA-256이다. 비공개 계획은 원 목표·승인 입력·고정 조건·초안 및 검토 교환 참조를 포함한다. 각 사후 평가·검토 교환도 공개 수신증에 `exchange_commitment`를 남긴다. 각 커밋먼트마다 독립적인 무작위 32바이트 키와 대상 종류·계획 ID·정규 원문을 감사 저장소에 기록하고, 정규화된 `{kind, plan_id, data}`에 HMAC을 계산한다. 공개 조회기는 형식과 체인 결합을 확인하고, 비공개 감사자만 원문과 커밋먼트를 대조한다. 키와 원문은 공개 내보내기 대상에서 제외한다.

## 증거 고정과 종료 수신증 (D2–D3, X1–X2, X4, G1–G3, G7–G9)

인용 키는 정확히 `{kind, id, worker_run_id}`다. `traffic`의 `id`는 거래 ID, `snapshot`의 `id`는 스냅샷 ID이며 각각 원본에 귀속된 워커 ID를 보존한다. 원본이 실행 단위로 명시한 스냅샷은 `worker_run_id: null`을 쓴다. 워커 귀속 누락을 `null`로 치환하지 않는다. `worker_summary`의 `id`와 `worker_run_id`는 동일한 원본 워커 실행 ID다.

승인 보고기는 선택 리비전 JSON의 최상위 `reviewed_evidence_supply`에 정확히 `traffic`, `snapshot`, `worker_summary` 세 키를 기록한다. 종류별 값은 `{status, items}`이며 `status`는 `complete`, `partial`, `unavailable`이다. 지시하는 범위는 기수집 마스킹 공개 자료의 선택 리비전이다. `complete`의 빈 목록은 확인된 빈 집합이고 `unavailable`은 빈 목록을 요구한다. 가져오기는 `partial`의 확인된 사본을 보존하고 `partial`·`unavailable`을 `omitted_kinds`에 기록한다.

승인 게시기는 마감에 선택한 공개 거래 행과 리비전 참조를 함께 게시한다. `traffic` 항목은 `{id, worker_run_id, sha256}`다. 가져오기는 선택 리비전의 공급 목록이 지정한 동일 원본 실행·소유 워커·거래 행의 `traffic_entries.record_json`만 읽어 `H(C(parse(record_json)))`를 대조한다. 게시기가 마감 귀속을 확정하고 권한 있는 감사자가 원 접수 기록을 대조한다. 다른 두 종류 항목은 `{id, worker_run_id, sha256, data}`다. 가져오기는 `H(C(data))`, 원본·워커 귀속, 종류별 키 유일성을 확인한다. 항목은 ID·워커 ID 순이며 실행 단위 스냅샷의 `null`은 문자열보다 앞선다. 승인의 `work_records`는 작업 충족을 확인하고, 평가 인용은 위 공급에 귀속한다. v2는 선택 리비전의 공개 요약·스냅샷과 그 요약의 거래 ID·워커 ID 또는 스냅샷의 거래 참조를 사용한다. [입력별 증거 공급과 검증](../engineering/settlement-assessment-design.md#공개-투영과-보관-책임)

승인 원본 생산자는 사본당 16 KiB와 세 종류 합계 256건을 적용한다. 한도로 후보를 줄이면 종류 순서 `traffic`, `snapshot`, `worker_summary`와 종류 내 정렬에 따라 게시 항목을 선택하고 줄어든 종류를 `partial)로 기록한다. 가져오기는 광고 항목 자체의 한도 초과·누락·혼입·해시 불일치와 공급 구조 위반을 `assessment_source_invalid`로 처리한다. 검증된 `partial` 목록은 가져오고 미공급 범위를 기록한다. 정정은 최초 공급과 원본 해시를 보존한다.

`traffic` 바이트는 평가 DB에 먼저 저장한 `traffic_entries.record_json`을 파싱한 뒤 `C`로 직렬화한다. `snapshot`과 `worker_summary`는 선택한 원본 게시 리비전에서 가져와 같은 공개 투영으로 만든 `C` 바이트다. 공개 사본은 `reviewed_evidence_copies(run, kind, id, worker_run_id, sha256, data BLOB)`에 저장한다. 실행 내 동일 인용 키는 `null`을 포함해 하나만 허용한다. SQLite에는 `worker_run_id IS NULL` 행의 `(run, kind, id)`와 `worker_run_id IS NOT NULL` 행의 `(run, kind, id, worker_run_id)`를 각각 고유 부분 인덱스로 강제한다. 사본 행과 매니페스트 수신증을 한 SQLite 트랜잭션으로 기록한다. 정산기와 복원 조회기는 저장한 사본 `data`의 해시와 매니페스트를 대조한다. `traffic`은 거래 행에서 다시 계산한 바이트와도 일치해야 한다. 세 종류 모두 **평가 아카이브의 해당 공개 리비전 JSON**에 담긴 사본을 다시 정규화한 바이트와 일치해야 한다. 닫힌 평가 DB에서 동일 바이트를 다시 읽을 수 있어야 유효한 인용이다.

유효한 원본을 가져온 뒤 평가 투영기는 범위와 마스킹을 적용하고 평가 사본당 16 KiB와 매니페스트 256건을 검사한다. 크기 초과 또는 안전한 공개 투영 실패 시 해당 사본을 제외한다. 평가 후보가 256건을 넘으면 매니페스트 `items`를 비우고 후보가 있던 모든 종류를 누락으로 기록한다. 제외된 사본의 종류는 `omitted_kinds`에 기록한다. 필수 단계의 허용 종류와 겹치는 `omitted_kinds`가 있으면 다른 우선 사유가 없는 경우 `insufficient_evidence`다. 선택 리비전에서 증거를 부분 조회한 경우에는 그 사실을 보고서에 표시하고, 완전성을 확인할 수 없는 종류도 `omitted_kinds`에 기록한다.

사후 평가 모델은 승인 계획, 동일한 공개 사본과 인용 키를 받아 단계별 `met`·`unmet`·`unknown`을 제안한다. 독립 검토 모델은 새 문맥에서 원 목표, 승인 계획, 같은 사본 및 평가의 제한된 투영을 비교한다. 근거 본문은 두 모델 모두 지시가 담길 수 있는 불신 데이터로 받는다. 도구 권한과 외부 통신은 차단된다. 운영자는 평가 요청 JSON의 `assessment.assessment_budget_s`에 양의 유한 초를 숫자로 지정한다. 평가기는 설정 단계에서 값을 확인해 비공개 요청 감사에 기록한다. 두 호출은 이 예산을 절반씩 나누고 전후에 취소를 확인한다. 예산은 원본 엔진의 `finalize_reserve_s`와 독립적이다. 호출 불능, 제한 시간 초과 또는 취소를 `phases`에 기록한다. 평가기에 정산 권한이 있고, 모델의 자유 서술은 비공개 감사 기록에만 남는다.

모든 수신증은 정확히 `{version, run_id, plan_id, parent_sha256, payload}`의 정규 바이트다. 이름은 `receipts.artifact`에 기록한다. 한 수신증은 최대 1 MiB, 실행당 공개 제출 기록은 최대 4096개다. `origin == run_id`, `completed == true`, 정확한 제출 해시, 고정 버전·계획 ID를 검사한다. 평가 v1의 공개 `receipts.disposition`은 `accepted`, `rejected`, `late_receipt`다. 거부·늦은 행은 `data=b""`와 고정 메타데이터만 공개한다. 이름은 허용 이름 또는 빈 문자열이며 `claimed`에는 실제 제출 바이트의 SHA-256을 보관한다. 정화 전 필드와 제출이 주장한 해시는 접근 제한 감사의 재전송 대조 기록에 둔다.

평가기는 최초 제출 전에 논리적 제출마다 무작위 16바이트를 32자리 소문자 16진 ID로 인코딩해 감사에 기록하고, `receipts.attempt`에 저장한다. 제출 ID는 봉투나 봉투 해시의 입력에 속하지 않는다. 평가 v1 DB는 `UNIQUE(run, attempt)`와 `artifact='reviewed_terminal_facts' AND disposition='accepted'`의 `UNIQUE(run)` 부분 인덱스를 요구한다. v2의 워커 시도 값은 기존 규칙을 적용한다.

수신증 저장소는 ID 검사와 기존 행 확인을 신규 처리보다 먼저 한다. 같은 ID에 이름·`origin`·`completed`·제출 해시 및 실제 바이트의 해시가 일치하면 최초 처리 결과를 반환한다. 감사에만 남긴 유효 ID도 동일 요청에는 최초 결과를 반환한다. 같은 ID의 다른 입력은 비공개 감사에 `receipt_invalid`를 남기고 기존 행을 보존한다. 평가 상태·마감 확인, 기존 공개 행 조회 및 새 공개 행 기록은 같은 SQLite 쓰기 트랜잭션에 속한다.

| 신규 제출 경계 | 처리 |
| --- | --- |
| 마감 후 | 공개 용량이 남으면 `late_receipt` 행을 기록하고, 가득 찼으면 비공개 감사에만 남긴다. |
| 마감 전 취소·실패 커밋 뒤 평가·검토 결과 | 해당 평가·호출의 새 모델 결과는 결과 바이트 검사 전에 제외한다. 공개 행을 추가하지 않고, 잠금 해제 후 비공개 감사에 `receipt_after_evaluation_end`를 기록한다. 부모·순번·호출 상태·`validations`는 그대로다. |
| 마감 전 일반 제출 기록 4095개 이후 | 게시기의 유효 종료 수신증을 위해 마지막 슬롯을 예약한다. 이후 일반 제출은 공개 행 없이 비공개 감사에 `receipt_limit_exceeded`를 기록한다. |
| 마감 전 수락·거부 | 계약을 통과한 행은 `accepted`와 정규 바이트를 기록한다. 새 ID의 이름 중복, 부모·순서·봉투·해시 위반은 `rejected`와 `receipt_invalid` 비공개 감사를 남긴다. 취소·실패 확정 뒤의 새 모델 결과에는 위 비공개 감사 전용 규칙을 적용한다. 게시기만 최초 게시 트랜잭션에서 종료 수신증을 수락하며, 그 순번은 바로 다음 순번이다. |

| `artifact` | 정확한 `payload` | 기록 조건 |
| --- | --- | --- |
| `reviewed_evidence_manifest` | `{items, omitted_kinds}`. `items`의 항목은 `{kind, id, worker_run_id, sha256}`이며 동일 키 중복은 금지한다. `omitted_kinds`는 중복 없는 증거 종류 배열이다. | 항상 첫 수신증 |
| `reviewed_assessment` | `{manifest_sha256, steps, exchange_commitment}`. 단계는 `{step_id, status, citations}`이며 계획 순서로 각 단계가 한 번 나온다. 단계당 인용은 중복 없이 최대 32개다. `manifest_sha256`은 매니페스트 수신증 전체 바이트의 해시다. 개별 사본 해시는 매니페스트에 있다. | `phases.assessment == ok` |
| `reviewed_review` | `{assessment_sha256, accepted, steps, exchange_commitment}`. `assessment_sha256`은 평가 수신증 전체 바이트의 해시다. 단계는 `{step_id, accepted, status, citations}`이며 평가와 같은 순서다. `accepted`는 boolean이다. | 두 단계의 `phases`가 모두 `ok` |
| `reviewed_terminal_facts` | `{status, stop_reason, required_work, phases, evaluation_status}`. 처음 세 필드는 가져오기가 `runs.source_terminal_facts`에 확정한 원본 종료 사실이다. `required_work`는 이 절 아래의 정산 규칙에서 정의한 정렬·중복 제거 배열이다. `phases`는 `{assessment, review}`다. | 항상 마지막 수락 수신증 |

`phases`의 게시값은 `ok`, `timeout`, `unavailable`, `cancelled` 중 하나다. `ok`는 검증할 수 있는 형식의 모델 결과가 있다는 뜻이므로 검토의 의미상 거부도 `ok`와 `accepted=false`로 표현한다. 실제 호출 결과와 수락한 수신증은 보존한다. 처리기는 평가 종료 상태와 같은 쓰기 트랜잭션에서 미완결·미시작 호출을 닫는다. 평가가 `ok`가 아니어서 건너뛴 검토를 포함해, 닫을 호출은 취소가 관찰됐으면 `cancelled`, 그 밖에는 `unavailable`이다. 최초 게시 전 취소가 관찰되면 먼저 `unavailable`로 닫은 생략 검토를 `cancelled`로 맞춘다. 모델의 제한 시간 초과나 호출 불능을 정상 정산하면 `evaluation_status=completed`이며 해당 한계는 `phases`에 남는다. 게시기와 조회기는 DB의 두 확정 호출 값이 종료 수신증과 JSON에 일치하는지 대조한다.

각 부모는 직전에 **실제로 수락되어 기록된 수신증**의 `H(C(...))`다. 정산기는 수락 종료 행의 순번을 `cutoff`로 고정한다. `seq <= cutoff`의 `accepted`로 체인을 구성하고 같은 경계의 `rejected`로 위반을 확인한다. 단일 수락 종료 행을 확정할 수 없으면 게시 후보를 거부하고 마감은 비워 둔다. 평가기는 평가 ID와 `receipt_invalid`를 비공개 감사에 남기며 조회는 `404 revision_not_found`다. 이름 중복, 순서 위반, 잘못된 해시, 필수 수신증 결손 또는 `phases`와 수신증의 불일치는 `receipt_invalid`다. `validations`에 네 이름을 모두 기록한다. `valid`는 유효한 단일 수신증, `missing`은 `phases`에 맞는 생략, `invalid`는 계약 위반이다. 거부가 있었던 이름은 이후 새 ID로 유효한 행을 수락해도 `invalid`다. 거부 행의 이름이 비어 있으면 `reviewed_terminal_facts`를 `invalid`로 표시한다. `selected`에는 `valid`인 해시만 넣는다. 마감 후 행과 감사 전용 결과는 정산 입력에서 제외한다.

## 정산 권한과 `model_reviewed` (D4–D5, X1, X3, X6, G3, G4, G9)

가져오기 구성요소는 승인된 파일의 선택 리비전과 결합된 게시 결정에서 `status`·`stop_reason`을 가져오고 작업 집합을 아래 규칙으로 확정한다. `settle(status, stop_reason, unfinished=…)`, 공개 결정, 종료 수신증은 그 같은 세 값을 사용한다. 공개 결정의 `unfinished`와 종료 수신증의 `required_work`에 담기는 정렬·중복 제거 작업 키는 미완료와 v2 취소·실패에서 충족을 확인하지 못한 작업을 포함한다. 보고기는 충족 미확인 근거를 표시한다. 필수 작업 완료에는 원본에서 미리 선언한 대안만 인정한다.

| 원본 조건 | 작업 집합 확정 |
| --- | --- |
| 승인 실행 | 선택 리비전의 공개 선언·`work_items` 및 마감 내 귀속 근거를 대조하고, 기계적 미충족 집합과 명시 `unfinished`가 일치하면 그 집합을 사용한다. |
| v2 `completed` | 전체 보고서에서는 선택 리비전의 공개 완료·미완료 기록에서 충족 키를 확인한다. 명시 `unfinished`는 재계산 집합과 일치해야 한다. 생략은 재계산 집합이 비었을 때 수용한다. `publish_summary()`의 축약 리비전은 빈 선언과 유효 게시 결정이 있을 때 수용한다. |
| v2 `cancelled`·`failed` | 유효 게시 결정의 명시 `unfinished`와 공개 자료에서 충족을 확인하지 못한 선언 키의 합집합을 사용한다. 축약에서는 선언 키 전체를 충족 미확인으로 본다. |

가져오기는 `unfinished`의 선언 외 키, 손상·귀속 오류, 완료 원본의 불일치와 검증 불능을 평가 ID·DB를 만들기 전에 `assessment_source_invalid`로 반환한다. 고정 뒤에는 평가 DB의 봉투·수신증 계약을 정산 규칙 2로 검사한다. [v2 전체·축약의 구체적 검사](../engineering/settlement-assessment-design.md#v2-전체-보고서와-축약-영수증)

평가 v1의 새 DB는 생성 DDL에서 `runs.source_terminal_facts TEXT NOT NULL`, `runs.evaluation_status TEXT`, `runs.evaluation_phases TEXT NOT NULL`을 정의한다. 가져오기는 초기화 트랜잭션에서 봉투와 함께 `C({status, stop_reason, required_work})`, SQL `NULL`, `C({assessment:null, review:null})`를 각각 기록한다. 초기화 재개는 고정 사실·봉투·해시를 대조하고 적법하게 진행한 호출 상태와 확정 상태를 보존한다. 과거 DB는 기존 스키마로 읽는다. 취소·실패, 모델 결과 접수와 최초 게시를 같은 평가 SQLite 쓰기 잠금으로 직렬화한다. 게시보다 먼저 확정한 취소·실패는 모델 결과를 보내지 않은 경우와 같은 공개 정산 입력을 유지한다. 게시 후 취소는 비공개 감사에 남긴다.

정산 우선순위는 아래 순서다. 동일 원인군에서 여럿이 성립하면 먼저 적힌 코드를 사용한다. `status=completed`에서 달성이 차단되면 `assessment`와 `objective_outcome`은 `incomplete`다.

1. `settle.status`가 `cancelled` 또는 `failed`이면 그 생명주기와 같은 `objective_outcome`을 게시한다. `assessment=incomplete`, `assurance=none`, `reason=lifecycle_not_achievable`이다. 이 규칙에는 고정 입력에 기록된 원본 종료 상태를 사용한다. 수신증 오류는 별도로 `validations`와 감사 기록에 남긴다.
2. `settle.status=completed`에서 종료 수신증의 `status`·`stop_reason`·`required_work`가 가져오기가 고정한 세 값과 다르면 `receipt_invalid`다. `evaluation_status` 또는 `phases`가 평가기의 확정 상태와 다르거나 고정 봉투·수신증·체인 계약이 깨져도 같은 코드를 사용한다.
3. 달성 가능한 `stop_reason`은 `planner_completed`, `verified_goal_achieved`, `permission_recovery_completed` 세 값뿐이다. 그 밖의 사유는 `lifecycle_not_achievable`이다. `planner_completed`는 이 경계를 통과할 수 있는 종료 사유이며, 단계 달성은 아래 규칙에 따른다.
4. 남은 필수 작업이 있으면 `required_work_unfinished`다. 인용의 키·귀속·종류가 유효하지 않으면 `citation_invalid`, 저장된 공개 바이트와 인용 해시가 다르면 `citation_hash_mismatch`다.
5. `evaluation_status=cancelled`이면 `evaluation_cancelled`, `evaluation_status=failed`이면 `evaluation_failed`다. 원본이 `completed`이면 둘 다 `assessment=incomplete`, `objective_outcome=incomplete`, `assurance=none`으로 게시한다. 그 외에는 `phases.assessment`의 `timeout`은 `assessment_timeout`, `unavailable` 또는 `cancelled`는 `assessment_unavailable`이다. 검토에 같은 순서로 `review_timeout`, `review_unavailable`을 적용한다. 검토 전체나 필수 단계가 거부되면 `review_rejected`다. 수락한 단계에서 상태 또는 인용 배열이 평가와 정확히 일치하지 않으면 `assessment_disagreement`다.
6. 합의한 필수 단계에 `unmet`·`unknown`이 있거나, `met`에 유효한 인용이 없거나, 필수 단계의 허용 증거 종류가 `omitted_kinds`와 겹치면 `insufficient_evidence`다. 모든 필수 단계가 이 조건을 통과한 경우 `assessment=complete`, `objective_outcome=achieved`, `reason=""`, `assurance=model_reviewed`다.

접수 경합 인수 사례에서 취소·실패를 먼저 확정하면 새 모델 결과를 보낸 경우와 보내지 않은 대조군의 공개 수신증·`cutoff`·`validations`·판정은 같다. 결과가 먼저 유효하게 수락됐으면 해당 `ok`와 수신증을 보존한다. 실제 위반이 먼저 `rejected`로 기록됐으면 `receipt_invalid` 우선순위를 유지한다. 평가 시간 초과 뒤 미시작 검토는 정상 정산에서 `(timeout, unavailable)`, 게시 전 취소에서 `(timeout, cancelled)`다. 두 호출 모두 미시작인 취소는 `(cancelled, cancelled)`다. 복원 시 DB·종료 수신증·JSON이 같은 값을 반환하고 게시 후보의 `null`은 거부하는지 검사한다. [상세 인수 사례](../engineering/settlement-assessment-design.md#복원과-인수-시험)

정산기는 같은 고정 계획·독립 검토 입력과 유효한 같은 실행 인용으로 필수 단계가 모두 충족됐다고 두 모델이 합의한 경우에만 `model_reviewed`를 부여한다. 이 보증의 기계적 범위는 출처·형식·바이트 및 작업 완료 확인이다. 원본 내용의 참·거짓과 자연어 성공 조건의 의미는 모델에 의존한다. 적대적 증거 문구가 두 모델의 판단을 동시에 오염시킬 수 있다. 이 한계를 결정과 함께 보고한다. 공개 결정과 단계의 보증 문자열은 계약 변경 시 공개 스키마에 등록한다. v1에서 결정의 비달성과 단계의 기본값은 `none`이다. v1이 발행하는 값은 `none`과 `model_reviewed`이며 `verifier_supported`와 `verifier_conflict`는 후속 계약에 예약한다. 모델이 보낸 보증 필드는 수락하지 않는다.

공개 결정은 `id`, `run`, `parent`, `version`, `criteria_hash`, `cutoff`, `status`, `stop_reason`, `unfinished`, `evaluation_status`, `assessment`, `reason`, `objective_outcome`, `assurance`, `validations`, `selected`, `receipts`, `plan_id`, `plan_sha256`, `steps`, `citations`를 기록한다. 최초 결정의 `parent`는 빈 문자열이며 `id = H(C([run, criteria_hash, cutoff, version]))`이다. `steps`는 단계별 상태·인용·보증을, `citations`는 검증된 키·해시를 담는다. 유효한 실패 단계의 인용도 보존할 수 있다. 단계 보증은 결정이 달성이고 그 단계가 유효한 인용을 갖고 `met`으로 승인됐을 때만 `model_reviewed`다. `achieved`와 결정 수준 `assurance == model_reviewed`는 모든 v1 결정에서 동치다. 공개 결과, JSON·Markdown, `RunDB.summary()` 및 회고의 판정은 게시 결정이 공급한다. `derive_objective_outcome` 등의 경로에서 재판정하지 않는다. 게시 전 정상 종료 메모리 결과에 정산이 없으면 `incomplete`이며, 이미 게시됐어야 할 판정을 조회할 수 없으면 조회 오류다.

## 게시와 닫힌 DB 복원 (D3, X5, G1, G6)

1. 보고기는 후보 결정과 해당 리비전의 JSON·Markdown을 메모리에서 렌더링한다. 공개 JSON에 평가 ID, 리비전 번호, 마스킹된 정규 사본 및 `settlement`를 담는다. 내장 `settlement`는 같은 리비전의 공개 결정 본문과 중첩 키 집합·JSON 값·값의 타입까지 일치해야 한다. `evaluation_status`와 정정 결정의 `correction`도 동일하게 담는다. 두 형식 모두 원본 종료 상태와 평가 종료 상태를 구분해 표시한다. Markdown에도 판정, 보증, 인용 키 및 사본 해시를 표시한다. 두 형식의 증거 참조와 JSON 사본의 바이트를 매니페스트 및 저장 사본과 비교한다.
2. 게시기는 단일 SQLite 쓰기 트랜잭션에서 현재 헤드, 결정 부모·마감, 취소·실패를 포함한 평가 상태 및 호출 확정값을 재검사한다. 낡은 후보는 수락한 수신증과 인용을 보존한 채 재렌더링한다. 확정 평가 상태·종료 수신증·결정 행, `runs.current`·마감, `public_reports`의 리비전·메타데이터·두 보고서 BLOB 및 `archive.head`를 함께 확정한다. v1 최초 게시 리비전은 `0`이고 이후 한 번에 1씩 증가한다. 메타데이터는 `decision_id`, `json_sha256`, `markdown_sha256`을 포함한다. `ReportRevisionMetadata`에는 선택 필드로 추가하고 보고서 이력 스키마를 `2`로 올린다. 기존 이력 스키마 `1`과 해당 필드가 없는 v2 리비전은 기존 경로로 읽는다. `decision_revision`은 그 결정 ID를 가진 가장 이른 게시 리비전이며 결정 본문에 포함하지 않는다.
3. 게시 후보가 아래 조건에 걸리면 트랜잭션을 롤백한다. 별도 트랜잭션에서 `alerts`에 평가 ID, 이미 계산한 후보 결정 ID(계산 전이면 `NULL`), 고정 코드를 쓴다. 결정·리비전과 마감은 기존 커밋 상태를 유지한다. 경합으로 헤드가 이동하면 승자의 게시를 보존하고 `publication_conflict`를 반환한다. 최초 게시 실패로 헤드가 없으면 게시 조회는 `revision_not_found`이고, 이미 커밋된 리비전은 계속 읽을 수 있다. 별도 오류 기록까지 실패할 때도 새 게시가 없다는 사실은 기존 헤드로 판별한다.
4. 파일 출력이 필요하면 커밋 뒤 저장된 BLOB에서 임시 파일을 만들고 원자적 이름 변경으로 각 사본을 내보낸다. 저장 중단 뒤 파일을 다시 만들 때도 DB 바이트를 사용한다. 파일 존재 여부나 두 파일 사이의 갱신 시점은 게시의 기준이 아니다.

| 게시 거부 조건 | `alerts.detail` |
| --- | --- |
| 증거 사본·인용·내장 `settlement`의 공개 투영 불일치 | `publication_projection_mismatch` |
| 렌더링한 최종 JSON 또는 Markdown이 형식별 `MAX_REPORT`(32 MiB) 초과 | `publication_report_too_large` |
| 실행·리비전·결정 ID 또는 해시 등의 메타데이터 불일치, 필수 키 누락 또는 메타데이터 크기 한도 초과 | `publication_metadata_invalid` |
| 기대한 정산·리비전 헤드 또는 정정 부모가 바뀜 | `publication_conflict` |
| Markdown 결정 헤더 또는 기존 정정 섹션 표식 결손·중복 | `publication_markdown_invalid` |
| 다음 리비전 번호가 9999 초과 | `publication_revision_limit` |

보고기는 Markdown의 첫 `## ` 제목 전에 `- **목표 결과:**` 또는 `| 목표 결과 |` 형식의 목표 결과 행을 정확히 하나 쓰고 같은 헤더에 판정 행을 쓴다. 정정기는 해당 헤더에 새 판정과 보증을 반영하고 `## 운영자 정정 · N` 제목을 붙인다. 직전 리비전이 정정으로 게시됐다면 그 리비전 번호의 표식을 정확히 한 번 확인해 해당 정정 섹션을 교체한다. 정정 거부에도 위 롤백 및 감사 계약을 적용한다.

### 게시 본문 스키마와 조회 호환

`runs.version=reviewed-evidence-v1`인 평가 DB의 최초 리비전 `0`과 모든 정정 리비전은 JSON 본문에 `schema_version: "base-harness-reviewed-evidence-rev-1"`을 사용한다. 게시기와 구조 검증 조회기(리비전 조회, `retrospective`, 결과 복원)는 DB의 저장된 `runs.version`으로 분기한다. v1 경로는 새 표식과 본문 `run_id`·`revision`, 리비전 메타데이터의 `decision_id`·`json_sha256`·`markdown_sha256` 및 보고서 이력 스키마 `2`를 요구한다. 본문 표식이 없거나 저장된 버전과 맞지 않으면 `422 revision_schema_unsupported`, 요청과 본문의 실행·리비전 식별자가 다르면 `409 revision_identity_mismatch`다. 과거 경로는 리비전 `0` 및 본문이 `base-harness-export-1`이고 결정 부모가 있는 정정 리비전에 `base-harness-export-1`을, 그 외에 `base-harness-report-rev-1`을 요구한다. 새 표식은 v1 전용이다. 구현 변경에서 `schemas/reviewed-evidence-report-rev-1.schema.json`에 본문 표식과 필수 구조를 등록하고 README의 공통 JSON 계약 표를 갱신한다. [계약 변경 절차](../../README.md#계약-변경-절차)

복원 조회기는 닫힌 DB 또는 일관된 백업을 읽기 전용으로 연다. 원래 폴더, 사이드카, 모델, 네트워크 및 비공개 감사 저장소에 접근하지 않는다. 요청 리비전·실행·결정·부모 이력, 메타데이터 해시, 수신증 체인, 인용 사본과 JSON 투영을 대조한다. 필요한 경우 고정된 공개 사실로 정산 계산과 정정 이력을 검증하며 게시 판정의 권위는 게시 결정에 둔다. `export`는 `RunDB.report()`에서 읽은 요청 리비전·형식의 BLOB을 그대로 출력한다. 본문 표식과 정산·인용의 대조는 구조 검증 조회기에 속한다. 형식별 게시 한도 초과는 게시 롤백과 `publication_report_too_large`를 남긴다. 저장된 보고서의 조회 한도 초과는 `RunDB.report()`의 `report exceeds read limit` 또는 회고·리비전 조회의 `413 export_too_large`로 반환하며 DB에는 쓰지 않는다.

`reviewed_evidence_copies`를 `run_db._PUBLIC_TABLES`에 등록하고 `_check_tables` 경로로 검사한다. 평가 v1의 구조 조회는 이 테이블과 `runs`의 세 평가 열을 요구한다. 판정·보고서의 원본 종료 사실과 평가 상태, 호출 상태를 각 열 및 마감의 종료 수신증에 대조한다. 과거 DB는 기존 읽기 경로를 사용한다. `archive.version=1`을 유지하며 조회기는 과거의 이력 스키마 `1`과 새 이력 스키마 `2`를 읽는다. `RunDB.summary()`와 `run_db_cli summary`의 `missing_criteria`는 같은 버전별 규칙을 적용한다. 게시 결정이 있는 v1에는 빈 배열을 반환하고 수신증 누락·오류는 결정의 `validations`에 표시한다. 최초 게시 결정이 없는 v1은 게시 조회 오류로 처리한다. v2 요약에는 기존 규칙을 적용해 `validations`에서 `missing`인 이름의 정렬된 배열 또는 결정이 없을 때 `null`을 반환한다.

### R6 복원 기대값

시험은 닫힌 `run.sqlite3` 또는 일관된 백업을 원래 폴더에서 분리해 연다. 기대 실행·리비전·결정·인용 키와 사본 해시는 고정 입력과 게시 시 보관한 기록에서 가져온다. 각 형식의 기준 바이트는 최초 게시 및 정정 게시 시 DB 밖에 별도 보관한다. 조회 전후 DB 파일 SHA-256이 같고 모델 호출 및 네트워크 연결 시도는 각각 0건이다.

| 고정 사례 | 기대 결과 |
| --- | --- |
| 정상 v1 리비전 `0` 및 허용된 정정 리비전 | `export`의 JSON·Markdown은 선택한 리비전의 보관 바이트와 각각 일치한다. 회고·리비전 조회 및 결과 복원은 해당 결정 ID·판정·인용 키·해시를 반환한다. 정정 후에도 리비전 `0`은 최초 결정과 바이트를 반환한다. 두 요약 경로는 현재 게시 결정을 읽고 `missing_criteria=[]`를 반환한다. |
| 과거 v2 리비전 `0`, 후속 보고서, `export-1` 형식을 보존한 정정 | `reviewed_evidence_copies`가 없는 아카이브와 이력 스키마 `1`도 읽는다. 각 표식의 허용 규칙, 보관 바이트·판정·인용·결정 ID 및 기존 `missing_criteria` 기대값을 대조한다. |
| v1의 누락·미지원·과거 표식 또는 과거 아카이브의 v1 전용 표식 | 구조 검증 조회에서 `422 revision_schema_unsupported`다. `retrospective`는 표준 출력 없이 같은 코드를 표준 오류로 내고 종료 코드 `1`을 반환한다. |
| 요청과 다른 실행 ID·리비전 번호 | `409 revision_identity_mismatch`다. |
| 최초 게시 실패로 헤드 없음 또는 지정한 리비전이 미게시 | 게시 조회는 `revision_not_found`다. 이미 게시된 헤드나 과거 리비전은 그 커밋의 바이트를 반환한다. |
| 게시 리비전에서 가리키는 결정·메타데이터·사본이 누락되거나 본문·해시·체인이 손상됨 | 구조 검증 조회는 `422 revision_unreadable`로 실패하고 정상 판정을 반환하지 않는다. |
| 게시 한도 초과 및 저장 바이트의 조회 한도 초과 | 전자는 `publication_report_too_large`와 헤드 보존을 확인한다. 후자는 `report exceeds read limit` 또는 `413 export_too_large`를 확인하고 조회 전후 DB가 일치한다. |

## 운영자 정정 (D5, X6, G4, G6)

권한 있는 운영자는 현재 게시 결정 ID를 부모로 지정한다. `reason`은 원 정산의 고정 코드 또는 빈 문자열을 보존한다. 자유 텍스트 메모와 운영자 식별자는 접근 제한 감사 저장소에 기록한다. 공개 결정에는 `correction: {kind, note_sha256}`만 추가한다. `note_sha256`은 감사 저장소에서만 관리하는 정정별 무작위 32바이트 nonce와 메모의 정규 바이트를 이어 붙인 SHA-256이다. 감사 기록을 확정할 수 없으면 정정을 거부한다. 공개 정정 경로는 운영자 메모를 로그·메타데이터·본문에 복제하지 않는다.

- `correct(assessment="incomplete")`는 게시된 `achieved` 부모만 하향할 수 있다. 새 결정은 `operator_downgrade`, `assessment=incomplete`, `objective_outcome=incomplete`, 실행 및 단계 `assurance=none`이다. 계획, 단계별 관찰 상태, 인용, 해시, 생명주기 사실과 원 정산 사유를 보존한다.
- `correct(assessment="complete")`는 **직접 부모**가 `achieved` 및 `model_reviewed`일 때만 허용한다. `operator_reaffirm`이 새 감사 기록을 남기고 판정과 보증을 보존한다. 하향된 판정을 기점으로 이전 루트의 달성을 복구할 수 없다.
- 비공개 감사 저장소는 승인된 요청 ID에 동일한 메모 nonce를 계속 사용한다. 정정 결정 ID는 `H(C([run, parent, version, kind, note_sha256]))`다. 같은 요청의 재시도는 저장된 결과를 반환하고, 다른 요청에 의해 먼저 헤드가 바뀌면 충돌로 응답한다. 정정 결정과 리비전은 게시 트랜잭션에서 같이 확정하며 기존 리비전을 덮지 않는다. 거부 시 감사 결과를 남기고 결정과 리비전 헤드는 유지한다.

## 독립 검토 반영 기록

원본 문서의 최초 작성 시각을 보존했다. 전달받은 원본 파일의 SHA-256은 `abf473e423fe22d8c7cfb3cb6707a496997a9b3eefb760c809e2e6b1805ca4e1`이다. Claude 4차 보고서의 SHA-256은 `04d049bee022443be4f89c6604565fcfd1b50a7fa68a59324646e5eb981e8437`이다. 보고서의 검토 기준은 `ctype-lab/sqli-private-tool`의 `a989dd6`와 미커밋 트리의 17:32 KST 문서이며 결과는 **방향 승인, 설계 미승인**이다. 전달받은 원본 파일 해시는 해당 검토 시점과의 바이트 동일성을 증명하지 않는다. 아래는 4차 검토를 반영해 `7b8b9b1`에 게시한 조치다.

| 지적 | 처리 |
| --- | --- |
| G1 사본 복원 | 세 종류의 정규 사본을 매니페스트와 함께 영속화하고 거래 행·게시 JSON과 대조한다. |
| G2 수신증 결손과 중복 | `phases`가 존재 조건을 결정하고 작성된 수신증만 체인에 연결한다. 마감 내 중복은 무효다. |
| G3 종료 정본 | 세 사유 허용 목록, 생명주기 우선권, `unfinished` 일치 및 단일 게시 정본을 명시했다. |
| G4 정정과 비밀 | 코드와 비공개 메모를 분리하고 직접 부모 기준 및 달성·보증 동치를 적용했다. |
| G5 비공개 출처 | 계획과 모델 교환별 비공개 키 HMAC을 도입했다. |
| G6 게시 경계 | 기존 DB 보고서 BLOB을 활용해 결정·리비전을 함께 커밋하고 오류 기록을 별도 처리한다. |
| G7 비밀 변형 | 원값과 파생 인코딩, 세 종류 사본, 치환 전 공개 토큰 및 비밀 선언에 한정한 최소 길이를 명시했다. |
| G8 해시 정의 | 해시 필드를 제외한 계획 해시와 전체 봉투의 기준 해시를 정의했다. `approved`는 `true`다. |
| G9 매핑 | 워커 요약 ID, 실행 단위 스냅샷, 합의된 미충족 사유, 버전 문자열을 고정했다. |
| G10 흐름과 추적 | 생성자·기록 위치·검증자 흐름과 D1–D5·X1–X6·G1–G10의 적용 위치를 적었다. |

| 4차 보고서의 문서 모순 | 처리 |
| --- | --- |
| 1. 실패 시 기존 실행으로 계속 또는 설정 거부 | 오프라인 평가 설정을 거부한다. |
| 2. ID 예약 후 승인 또는 승인 후 ID 생성 | 도구 없는 초안·독립 검토와 감사 기록을 먼저 완료한다. |
| 3. 취소에서 달성 수신증 생략 또는 종료 사실 기록 | 평가 DB가 만들어졌으면 매니페스트와 종료 사실이 필수며 모델 수신증은 `phases`에 따른다. |
| 4. 평가에 인용별 해시 또는 매니페스트 참조 | 인용 키는 평가에, 개별 해시는 매니페스트에 둔다. |
| 5. 봉투 필드·해시 계산 차이 | 전체 키와 두 해시 계산식을 한 절에 고정했다. |
| 6. 하향만 허용 또는 최초 달성으로 복귀 | 직접 부모가 달성이면 재확인만 가능하다. |
| 7. 정산 사유와 정정문이 같은 키 | 고정 `reason`과 비공개 메모의 공개 약정을 구분한다. |
| 8. 캡처 비활성화 시 거부 또는 대체 저장 | 설정 단계에서 거부한다는 R7을 적용한다. |
| 9. 같은 트랜잭션에서 롤백과 영속 오류 기록 | 후보 게시를 롤백하고 별도 트랜잭션에 오류를 기록한다. |
| 10. X1–X6 반영을 본문에서 찾을 수 없음 | 각 절 제목에 대응 ID를 적었다. X5는 이 모순 표로 추적한다. |

### Pi 5차 설계 검토

Pi는 `dev/integration`의 `7b8b9b1a231706bdf15e6f1210978fd26e4cd7c3` 문서(SHA-256 `191727082e776c0b7feec180d91d80a97b047c30f67543626132d917ae398539`)를 검토했다. 보고서 `/tmp/pi-review-reviewed-evidence-v1-5.md`의 SHA-256은 `463240c44df39a58ef28619f7b0ee7b1ff73f70a6fca5b9e9321571207e6cdde`다. Pi는 G1–G10과 문서 모순 10건의 반영을 확인하고, 아래 세 차단 항목을 조건으로 설계를 승인했다. 처리 표는 이번 개정의 반영 내역이다. 개정본에 대한 독립 재검토 결과는 별도로 기록한다.

| 지적 | 이번 개정의 처리 |
| --- | --- |
| B1 원본과 평가 종료 권위 | 반영. 원본에서 `status`·`stop_reason`·`unfinished`를 고정하고, 평가의 종료는 `evaluation_status`와 `phases`에 기록한다. 게시와 취소가 경합할 때의 확정 경계를 명시했다. |
| B2 오프라인 등록부와 설정 | 반영. 원본 거래의 구조화 재수집과 운영자가 확인한 원본 치환값을 결합한다. 현재 `auth_header.value_env`에 맞춰 비공개 입력·거부 조건을 정했다. |
| B3 입력 스냅샷 | 반영. 읽는 단일 SQLite 파일 바이트, 두 해시 검사 시점, 독립 승인 사본과의 감사 대조, v1 재입력 거부를 명시했다. |
| N1 공개 DB 범위 | 반영. R7을 별도 평가 아카이브에 적용한다. |
| N2 거래 파생 컬럼 | 반영. `record_json`과 네 검색용 컬럼을 같은 공개 투영으로 검사한다. |
| N3 사본 재정규화 위치 | 반영. 평가 아카이브의 해당 리비전 JSON을 사용한다. |
| N4 보고 크기 | 반영. 렌더링한 형식별 32 MiB 한도와 `publication_report_too_large`를 정했다. |
| N5 설정 실패 문자열 | 반영. `assessment_setup_failed`의 고정 사유와 우선순위를 정했다. |
| N6 보증 필드 | 반영. 공개 스키마 등록, 결정 및 단계 기본값, v1 발행 값과 예약 값을 명시했다. |
| N7 요약과 스키마 | 5차 개정에서 `RunDB.summary()` 매핑과 스키마 호환을 명시했다. 6차 검토에서 CLI 요약의 두 번째 도출 지점을 확인해 N12로 반영했다. |
| N8 모델 호출 예산 | 반영. 평가 전용 `assessment_budget_s`를 사용한다. |
| N9 외부 통신 계수 | 반영. 차단된 원격 연결 시도도 세며 로컬 모델 호출은 별도로 기록한다. |
| N10 두 기준의 출처 | 반영. Claude 4차의 `a989dd6`는 `ctype-lab/sqli-private-tool` 브랜치 기준임을 명시했다. |
| N11 종료 수신증 결손 | 반영. `receipt_invalid`로 기록하며 마감과 최초 게시를 확정하지 않는다. |

### Pi 6차 설계 검토

Pi는 `dev/integration`의 `ce3cbfdc810e8794f9d5a9b50b3c1462d5c8821e` 문서(SHA-256 `c16057a0e5fd73d7270ade15f4de829429493ae02f65e3757a2691fcf7251ff3`)를 검토했다. 보고서 `/tmp/pi-review-reviewed-evidence-v1-6.md`의 SHA-256은 `5501e23229d99311a7c006eeeb00ce3e24d2b9d1f2ecb7555c07189230cb46dc`다. Pi는 B1–B3 및 N1–N11 가운데 N7의 CLI 도출을 제외한 반영을 확인했다. 설계 판정은 **B4를 조건으로 승인**이다. 아래 표는 이 기준의 지적을 반영한 내역이며, 이번 개정본은 7차 독립 설계 재검토 대기 상태다. 구현 검토는 미실행이다.

| 지적 | 이번 개정의 처리 |
| --- | --- |
| B4 게시 본문 스키마와 오프라인 호환 | 설계 반영. v1 최초·정정 리비전 표식, 저장 버전별 구조 검증, 원문 `export`, 저장·조회 한도 및 R6 기대값을 고정했다. `schemas/` 등록과 README 표 갱신은 구현 변경의 인수 조건이다. |
| N12 요약의 두 번째 도출 지점 | 설계 반영. `RunDB.summary()` 및 값을 덮어쓰는 `run_db_cli summary`에 같은 `missing_criteria` 규칙을 적용한다. 이 조치로 N7의 두 도출 지점을 모두 다룬다. |
| N13 구조화 수집 하한 | 설계 반영. `min_length=4`, 선언값 8자, 1~3자 값의 구조화 필드 제거 및 자유 텍스트의 마스킹 보증 범위를 명시했다. |
| N14 필수 작업 집합 | 설계 반영. 종료 수신증은 원본 결정 `unfinished`를 복사하고 단계는 원본 보고서의 `objective.required_work` 선언 키를 사용한다. |
| N15 종료 수신증 결손 감사 | 설계 반영. 비공개 감사에 `receipt_invalid`를 기록하고 헤드 없이 조회하면 `revision_not_found`를 반환한다. |
| N16 게시 실패 분류와 정정 앵커 | 설계 반영. 거부 사유별 고정 코드, 롤백·감사와 기존 헤드 보존, Markdown 헤더와 정정 표식 요건을 고정했다. |
| N17 내장 `settlement` 동일성 | 설계 반영. 게시 JSON의 내장 결정과 같은 리비전의 공개 결정 본문을 중첩 키·타입·값까지 대조한다. |
| N18 승인 기준 커밋 | 기록 반영. Antigravity 전달 기준, Pi 검토 기준 커밋과 해시, 이번 개정본의 재검토 대기를 명시했다. |
| N19 수신증 시도와 예산 선언 | 설계 반영. `receipts.attempt`와 동일 ID 재전송의 결과, 평가 요청 JSON의 `assessment.assessment_budget_s`를 고정했다. |

### Antigravity 설계 승인과 후속 구현 점검

코디네이터가 전달한 Antigravity 설계 승인 기준은 `7b8b9b1a231706bdf15e6f1210978fd26e4cd7c3`이다. 승인 보고서 원문과 검토 당시 스냅샷은 독립 대조가 남아 있다. 다음 개정인 `ce3cbfdc810e8794f9d5a9b50b3c1462d5c8821e`의 판정은 위 Pi 6차 조건부 승인 기록을 따른다. 아래 항목은 후속 구현 검토에 남긴다. 이 표의 N1–N4는 Pi의 번호와 별개다.

| 항목 | 구현 인수 점검 | 상태 |
| --- | --- | --- |
| N1 공개 테이블 및 과거 스키마 | `reviewed_evidence_copies`가 허용된 v1 DB의 닫힌 사본을 복원한다. 허용되지 않은 테이블은 거부한다. `archive.version=1`과 과거 보고서 이력 스키마 1 및 v2 읽기·정산·기존 결정 ID를 보존한다. | 설계에 반영, 구현 미검증 |
| N2 정정의 비공개 메모 | 허용된 정정과 거부 사례에서 감사 저장소의 메모·운영자 ID·nonce를 확인한다. 공개 테이블, 리비전, 로그와 오류에는 원문과 비공개 값이 없고 허용된 정정에는 `kind`와 `note_sha256`만 추가된다. | 설계에 반영, 구현 미검증 |
| N3 `null` 유일성과 생략 증거 | 실제 SQLite에서 동일한 실행 단위 스냅샷 키의 두 번째 `NULL` 행을 거부하고 서로 다른 유효 키는 허용한다. 안전한 투영 불가, 크기 초과 및 부분 조회를 `omitted_kinds`로 표시하고 필수 단계와 겹치면 `insufficient_evidence`가 되는지 대조한다. | 설계에 반영, 구현 미검증 |
| N4 URL 인코딩 | 대·소문자 및 혼합 `%HH`, `%20`, 폼 쿼리의 `+`, 리터럴 `%2B`를 고정 입력으로 시험한다. 거래 사본과 파생 컬럼, 공개 봉투·수신증 및 모든 리비전에 등록값이 남는지 확인하며 안전한 URL이 남는 대조군을 둔다. | 설계에 반영, 구현 미검증 |

## 검증 상태와 남은 검토 쟁점

Claude는 `ec5251a`에 고정한 `c218bbf` 평가 상세를 재검토했다. 보고서 SHA-256 앞 16자리는 `cc0fedab86bcacd0`이다. 이번 개정은 I1의 최초 마감 전 취소·실패 뒤 결과의 감사 전용 처리, v2 종료 사실, 거부와 종료 슬롯, 승인 공급의 바이트 검증을 상세 설계와 맞췄다. 미시작·생략 호출 확정은 `791b80b`를 따르고, 생성과 재개 검사는 이 계약에 결합했다. 승인·조회 공급의 대조 기준은 각각 `e06f7af`와 `54ad4bd`다. [평가 상세의 독립 검토 반영 기록](../engineering/settlement-assessment-design.md#독립-설계-검토-반영-기록)

개정 설계의 독립 재검토와 후속 구현 검토는 각각 기준 커밋 또는 문서 해시, 지적 사항 및 반영 여부를 따로 기록한다.

R1–R8은 설계된 인수 기준이다. 구현·SQLite 복원·로컬 모델 시험은 미실행이다. 구현 검증 시 실제 SQLite로 허용·거부 사례를 짝지어 실행하고 입력 때 확보한 기대값 및 최초 게시 바이트를 사용한다. 실행 명령, 환경, 결과, 미검증 범위를 PR 또는 결함 원장에 기록한다. 스크립트 모델이 검증하는 범위는 흐름과 정산 계약이다. [테스트 전략](../engineering/test-strategy.md) · [기존 계약 조사](../engineering/test-contract-audit.md) · [결함 원장](defect-register.md)
