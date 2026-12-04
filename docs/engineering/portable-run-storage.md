# 실행 공개 기록을 SQLite 한 파일로 전달하기
작성 일시: 2026-11-24 17:24 KST (UTC+09:00)
수정 일시: 2026-12-04 16:14 KST (UTC+09:00)

반복 엔진의 공개 기록 원본은 `<run-dir>/run.sqlite3`다. 보고서 게시자가 JSON·Markdown을 한 번 렌더링하고 **그때의 바이트 둘 다** DB에 보관한다. 검토자는 같은 패키지가 설치된 다른 컴퓨터에서 복사본 한 개로 읽는다. 원본 폴더 이름, 워커 로그, 모델 설정, 네트워크는 필요하지 않다.

## 백업과 조회

실행 중에는 파일 복사 대신 SQLite backup API를 쓴다. 아래 명령은 원본 DB의 커밋된 시점을 고정하고 새 파일을 만든다. 기존 목적지는 덮어쓰지 않는다.

```sh
python -c 'from base_harness.run_db import RunDB; import sys; RunDB(sys.argv[1]).backup(sys.argv[2])' runs/sample/run.sqlite3 case.db
python -m base_harness.run_db_cli summary case.db
python -m base_harness.run_db_cli revisions case.db
python -m base_harness.run_db_cli export case.db --revision 0 --format md > initial.md
python -m base_harness.run_db_cli export case.db > current.json
```

모든 연결이 정상 종료되고 WAL·저널이 사라진 DB라면 일반 파일 복사도 가능하다. `case.db`처럼 이름을 바꿔도 된다. `RunDB(path).run_id()`로 내부 실행 ID를 읽고, `.traffic(run_id, worker_run_id, transaction_id)`로 공개 거래를, `.result(run_id).evidence_snapshots`로 당시 근거를 조회한다. 보고서의 `snapshot_id`와 `quote_span`은 각각 근거 레코드와 해당 인용 구간을 가리킨다. 공개 보고서의 `started_at`·`ended_at`과 각 리비전의 `created_at`은 파일 수정 시각이 아니다. [CLI 명세](../api/run-db-cli.md).

## 누가 무엇을 보관하는가

| 생산자 | DB 기록 | 소비자 |
|---|---|---|
| 엔진·관리자 | `archive`의 실행 ID·버전·시각·최신 리비전, `public_events`의 순번과 공개 이벤트. 워커 이벤트의 대화 내용 대신 이벤트 종류·식별자만 저장 | 서비스·SSE와 CLI가 순번/라운드로 읽음 |
| `TrafficStore` | 기존 마스킹 및 본문 길이 제한을 거친 `traffic_entries`, `traffic_meta`. 실행 전용 DB에 다른 실행 ID를 추가할 수 없음 | 저장된 트래픽 검색, 인용 검증 |
| 호출자·정산 엔진 | `runs`의 고정 목표 기준, `receipts`의 공개 CSV·행 수 요약, `decisions`의 최초/정정 판정과 `alerts`. 민감 열이나 형식에 맞지 않는 입력 등은 원문을 남기지 않음 | 결과·CLI·감사 조회 |
| 초기 보고서 작성기, `TrafficReporter`, 정정 작성자 | `public_reports`에 `revision`, 공개 메타데이터(인용 범위 포함), JSON/Markdown BLOB. 파일 경로를 따라가서 기존 보고서를 수입하지 않음 | `RunDB.report()`와 API가 최신 또는 지정 리비전의 게시된 바이트를 읽음 |
| 재검증 이력 작성기 | `public_revalidation`에 마스킹된 결과와 시각. 과거 보고서를 다시 그리는 데 재검증이나 원본 작업이 필요하지 않음 | 다음 리비전 게시자가 공개 이력을 참조 |

원본 증거 보관소의 서명된 참조 ID가 있을 수 있지만, 보관소의 비공개 원본이나 개인키는 복사하지 않는다. 보고서 바이트를 **읽는 것**과 외부 보관소의 서명을 **독립 검증하는 것**은 별도 작업이다. 파일 자체의 출처 인증이나 임의 DB 변조 탐지를 제공하는 서명 포맷은 아니다.

## 트랜잭션과 조회 경계

- `TrafficStore`가 SQLite `user_version=1` 및 트래픽 스키마 버전을 관리한다. 공개 아카이브 버전은 `archive.version`, 평가기 버전은 `runs.version`이다. 공개 아카이브는 WAL을 사용한다. 스키마를 임의로 업그레이드하거나 기존 실행을 이어서 스케줄링하지 않는다.
- 실제 엔진의 최초 판정·초기 보고서·종료 이벤트는 같은 `BEGIN IMMEDIATE` 트랜잭션에 게시한다. 보고서 훅이 실패하면 성공 판정을 커밋하지 않는다. 관리자는 실패 판정과 공개 실패 요약을 게시한다. 각 리비전은 이전 head를 확인하여 메타데이터·두 BLOB과 head를 함께 바꾼다. 정정 후에도 이전 리비전을 조회할 수 있다.
- 공개 이벤트·리비전 메타데이터 및 영수증은 각각 1 MiB, 보고서는 형식당 32 MiB로 제한한다. 복사 시간/크기는 60초/4 GiB, 복사 단위는 128페이지다. 초과하면 성공한 백업처럼 보이는 파일을 남기지 않는다.
- 새 관리자에서 일반 실행 폴더를 ID로 조회하거나 `manager.mount_archive(Path("case.db"))`로 다른 이름의 사본을 등록할 수 있다. 등록은 읽기 전용이다. API의 결과, 최신 공개 내보내기, 이벤트, 이력, 인용 뷰가 DB를 읽는다. 명시적으로 요청한 파일형 내보내기는 사본이다.

## 남는 파일

| 파일 | 목적 |
|---|---|
| `run.sqlite3-wal`, `-shm`, 복구 중 `-journal` | SQLite 자체 저널/잠금. 실행 중 DB 본체만 복사하면 안 된다. |
| `workers/<intent>/<worker>.events.jsonl` | 실행 당시 워커 로컬 진단. 공개 DB의 재렌더 입력이 아니며 전송 대상도 아니다. 반복 실행에서 워커별 거래 JSONL·JSON/Markdown 보고서를 추가로 쓰지 않는다. |
| `experiment.effective.json`, 운영자가 제공한 프로필/설정 | 실행 조건·로컬 준비 정보. 공개 보고서의 내용으로 수입하지 않는다. |
| 요청된 CSV, ZIP, JSON/Markdown 내보내기, `exports/rev-*`, 백업 파일 | 전달용 파생 사본. 최신 리비전의 기준은 DB의 head다. |
| 비공개 원본, 별도 영수증·인증 자료, 외부 감사·벤치 결과 | 별도 소유자가 관리한다. 이 폴더를 순회해 DB에 넣지 않는다. |
| 기존 `engine.events.jsonl`, `traffic.sqlite3`, `settlement.sqlite3`, `revisions/*` | 과거 형식. 신규 반복 실행에서 병행 기록하지 않는다. 별도 단일 워커/단일 스캔 API는 이번 변경 대상이 아니다. |

## 수정 검토와 검증

- Claude의 `required_work_unfinished` 반례: 정상 CSV가 있어도 필수 작업이 미수행이면 `incomplete`. `producer="worker_output"`은 사전에 선언한 시도가 정상 종료하여 실제로 반환한 바이트만 검사한다. `producer="evidence_inventory"`는 같은 실행의 실제 스냅샷 ID로 비어 있지 않은 CSV를 생성한다. 판정 등급을 기록하는 실행(`assurance_policy`가 있는 실행)에서는 엔진이 워커가 직접 수집해 승인된 HTTP 응답 기록(`collected-<워커 실행 ID>-<트랜잭션 ID>`)으로 목록을 고정하고, 정산이 그 목록으로 CSV를 만든다. 보고용 Finding이 어떤 증거를 인용하는지는 이 수신증에 영향을 주지 않는다. 등급 기록 이전 실행은 기존 스냅샷 ID 경로를 그대로 쓴다. 이는 **목록의 완성**을 증명하며, 자유 서술 목표 일반을 증명하지 않는다.
- 같은 소스를 참조하고 행 수가 같은 요약은 키 순서 차이로 충돌하지 않는다. 정정 후 동일 정산 재요청은 최신 판정을 반환한다. 백엔드 인수 도구는 플래너가 멈춘 사실과 검증된 산출물을 분리해 기록한다. 이 도구의 `planner_completed`만으로 `live_status=ok`가 되지 않는다.
- `tests/test_portable_run.py`: 실제 Harness + 스크립트 모델의 성공·미달성, 실패한 보고서 훅 롤백, 트래픽/인용 리비전, 미커밋 WAL 상태의 backup, 모든 연결 종료 후 복사, 소스 삭제 및 다른 디렉터리의 별도 Python 프로세스에서 두 형식의 바이트 동일성, 관리자 재시작·임의 이름 마운트, 프로세스 강제 종료 후 이전 head 유지. 임의의 인접 보고서 파일에 넣은 표식이 백업 DB에 없는지도 확인한다.
- 검증하지 않은 범위: 전체 테스트 모음과 실서비스/대상 접속. 이전 독립 검토에서 실패한 백엔드 인수 3건은 각각 프록시와 로컬 HTTP 대상, 재검증을 실행하므로 이 작업의 **대상 상호작용 금지** 조건에서 재실행하지 않았다. 해당 소비자와 기대하는 산출물은 수정했으나 세 항목의 통과로 보고하지 않는다. 기존 테스트 중 파일 경로·원본 DB 훼손 후 별도 저장소에 계속 쓰기를 전제로 한 시나리오는 새 단일 DB 계약과 다르다. DB가 손상되면 그 DB에 새 리비전을 게시할 수 없다.

검증 명령(저장소 루트, `.venv/bin/`):

```sh
pytest tests/test_portable_run.py tests/test_run_db_cli.py tests/test_objective_settlement.py tests/test_time_budgets.py tests/test_manager_operations.py tests/test_architecture.py tests/test_planner_defects.py tests/test_reporter.py tests/test_evidence_output_boundaries.py -k 'not http_result'
# 210 passed, 2 deselected
pytest tests/test_traffic_integration.py tests/test_engine.py tests/test_experiment.py -k 'custom_tools_preserve_prior_behavior or iterative_worker_uses_its_model or precancelled_token or worker_failure or injected_model_and_redacted or run_cli_reports_settled or incomplete_outcome_maps'
# 8 passed, 80 deselected
```
