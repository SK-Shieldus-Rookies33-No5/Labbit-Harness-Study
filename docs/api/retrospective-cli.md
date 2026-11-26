# 게시된 실행 보고서의 사후 분석 조회

작성 일시: 2026-11-26 15:21 KST (UTC+09:00)
수정 일시: 2026-11-27 06:42 KST (UTC+09:00)

운영자는 종료 후 체크포인트가 끝난 공개 `run.sqlite3`의 사본이나 일관된 SQLite 백업을 지정한다. 실행 중인 DB 본체만 복사하거나 `-wal` 등 보조 파일을 삭제해 단독 사본을 만들지 않는다. 조회 중 사본은 변경하지 않는다.

```sh
uv run python -m base_harness.run_db_cli revisions ./offline/run.sqlite3
uv run python -m base_harness.run_db_cli retrospective ./offline/run.sqlite3 --run-id RUN_ID --revision 0
```

`RUN_ID`는 보관된 실행의 ID로 바꾼다. `--run-id`와 `--revision`은 모두 필수다. 먼저 `revisions`로 게시 목록을 확인하고 `0`~`9999` 중 실제 게시된 번호를 선택한다.

**게시 당시의 보고서 원문**이 필요하면 [기존 `export` 명령](run-db-cli.md)을 사용한다. 예를 들어 `uv run python -m base_harness.run_db_cli export ./offline/run.sqlite3 --revision 0 --format md`는 저장된 Markdown 바이트를 그대로 출력한다.

**최초 인용과 나중에 추가된 증거를 대조**하려면 `retrospective`를 사용한다. 엔진이 최초 보고서(리비전 0)를 게시하고 `TrafficReporter`가 거래와 인용을 연결한 후속 리비전을 게시했다면, 조회기는 선택한 리비전과 최초 리비전(있을 때), 공개 정산 기록을 읽어 `retrospective_accounting_view` JSON을 표준 출력으로 보낸다. 두 보고서의 JSON 바이트 해시로 출처를 확인할 수 있다. 비교 기준은 선택한 보고서에 연결된 정산이며, 현재 정산 ID가 있으면 별도로 표시한다. 조회는 새 리비전을 만들지 않고, 비공개 모델 로그·네트워크·점검 재실행도 사용하지 않는다.

승인 아카이브는 `retrospective_accounting_view`에 스키마 `retrospective_accounting_view.v5`를 반환한다. 선택 리비전의 `settlement`와 `decision_provenance`, 검증된 최초 리비전의 `baseline`을 제공한다. 작업 항목과 증거 인용은 `settlement.work_items`에 있으며, 출처의 두 SHA-256은 선택 리비전의 JSON·Markdown 원문에 귀속한다. 정정 뒤에도 리비전 0을 요청하면 최초 결정을 반환한다.

기존 v2는 `retrospective_accounting_view.v4_erratum`을 반환한다. v2 결정 결손·불일치는 `completeness_and_accounting_status`에 `settlement_integrity_error`를 기록하고 종료 0이다. 승인 아카이브의 결정·기준선·공개 참조 결손이나 손상은 `revision_unreadable`과 종료 1이다.

**종료 코드 `0`은 조회 성공**이지 목표 달성이나 취약점 부재를 뜻하지 않는다. 요약본에 finding 목록이 보관되지 않았다면 실제 관측된 0건으로 해석하지 않는다.

조회 실패는 표준 출력을 비우고 표준 오류에 사유를 기록하며 `1`로 종료한다. 예: `revision_not_found`(DB 또는 리비전 없음), `revision_identity_mismatch`(실행 ID 불일치), `archive_not_offline`(SQLite 보조 파일 존재), `unsafe_revision_path`(안전하지 않은 경로), `archive_changed_during_read`(조회 중 사본 변경), `revision_unreadable`(읽을 수 없는 사본). 명령 인자 오류는 `2`다.
