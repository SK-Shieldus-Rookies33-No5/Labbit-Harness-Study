# 게시된 실행 보고서의 사후 분석 조회

작성 일시: 2026-11-26 15:21 KST (UTC+09:00)
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

> 이 문서는 끝난 실행의 최초 보고서와 뒤에 보강된 증거를 비교하는 운영자를 위한 안내입니다. 핵심은 게시된 리비전의 인용과 정산 기록을 읽기 전용으로 조회하는 것입니다.

## 이 문서에서 쓰는 말

- **리비전**: `run.sqlite3`에 번호를 붙여 게시한 보고서 버전입니다. `0`부터 올라갑니다.
- **정산**: 종료 시점에 모은 결과를 정해진 기준과 대조해 목표 결과와 미완료 작업을 확정하는 일입니다.
- **기준선**: 비교의 출발점으로 쓰는 첫 게시 리비전이며, 보통 리비전 `0`입니다.
- **출처 확인용 해시**: 선택한 리비전의 JSON 원문과 Markdown 원문에 붙는 두 SHA-256 값입니다.
- **아카이브**: 게시 과정에서 저장한 결정·정산·보고서 기록의 묶음입니다.

운영자는 종료 후 체크포인트가 끝난 공개 `run.sqlite3`의 사본이나 일관된 SQLite 백업을 지정합니다. 실행 중인 DB 본체만 복사하거나 `-wal` 등 보조 파일을 삭제해 단독 사본을 만들지 않습니다. 조회 중 사본은 변경하지 않습니다.

```sh
uv run python -m base_harness.run_db_cli revisions ./offline/run.sqlite3
uv run python -m base_harness.run_db_cli retrospective ./offline/run.sqlite3 --run-id RUN_ID --revision 0
```

`RUN_ID`는 보관된 실행의 ID로 바꿉니다. `--run-id`와 `--revision`은 모두 필수입니다. 먼저 `revisions`로 게시 목록을 확인하고 `0`~`9999` 중 실제 게시된 번호를 선택합니다.

**종료 코드 `0`은 조회 성공**이지 목표 달성이나 취약점 부재를 뜻하지 않습니다. 요약본에 finding 목록이 보관되지 않았다면 실제 관측된 0건으로 해석하지 않습니다.

**게시 당시의 보고서 원문**이 필요하면 [기존 `export` 명령](run-db-cli.md)을 사용합니다. 예를 들어 `uv run python -m base_harness.run_db_cli export ./offline/run.sqlite3 --revision 0 --format md`는 저장된 Markdown 바이트를 그대로 출력합니다.

**최초 인용과 나중에 추가된 증거를 대조**하려면 `retrospective`를 사용합니다. 엔진이 최초 보고서(리비전 0)를 게시하고 `TrafficReporter`가 거래와 인용을 연결한 후속 리비전을 게시했다면, 조회기는 선택한 리비전과 최초 리비전(있을 때), 공개 정산 기록을 읽습니다. 그리고 `retrospective_accounting_view` JSON을 표준 출력으로 보냅니다. 두 보고서의 JSON 바이트 해시로 출처를 확인할 수 있습니다. 비교 기준은 선택한 보고서에 연결된 정산이며, 현재 정산 ID가 있으면 별도로 표시합니다. 조회는 새 리비전을 만들지 않고, 비공개 모델 로그·네트워크·점검 재실행도 사용하지 않습니다.

승인 아카이브는 `retrospective_accounting_view`에 스키마 `retrospective_accounting_view.v5`를 반환합니다. 선택한 리비전의 `settlement`와 `decision_provenance`, 검증된 최초 리비전의 `baseline`을 제공합니다. 작업 항목과 증거 인용은 `settlement.work_items`에 있습니다. 출처를 확인하는 두 SHA-256은 선택한 리비전의 JSON 원문과 Markdown 원문에 귀속합니다. 정정 뒤에도 리비전 0을 요청하면 최초 결정을 반환합니다.

기존 v2는 `retrospective_accounting_view.v4_erratum`을 반환합니다. v2 결정이 빠졌거나 서로 맞지 않으면 `completeness_and_accounting_status`에 `settlement_integrity_error`를 기록하고 종료 코드 `0`으로 끝냅니다. 반면 승인 아카이브에서 결정·기준선·공개 참조가 빠지거나 손상됐으면 `revision_unreadable`과 종료 코드 `1`을 반환합니다.

조회 실패는 표준 출력을 비우고 표준 오류에 사유를 기록하며 `1`로 종료합니다. 예: `revision_not_found`(DB 또는 리비전 없음), `revision_identity_mismatch`(실행 ID 불일치), `archive_not_offline`(SQLite 보조 파일 존재), `unsafe_revision_path`(안전하지 않은 경로), `archive_changed_during_read`(조회 중 사본 변경), `revision_unreadable`(읽을 수 없는 사본). 명령 인자 오류는 `2`입니다.
