# Inspect a standalone run database
작성 일시: 2026-11-24 17:22 KST (UTC+09:00)
수정 일시: 2026-12-27 12:23 KST (UTC+09:00)

> 이 문서는 닫힌 `run.sqlite3` 사본을 조사하는 운영자와 개발자를 위한 안내입니다. 핵심은 실행을 다시 돌리지 않고 게시된 기록과 바이트를 읽기 전용으로 확인하는 것입니다.

## 이 문서에서 쓰는 말

- **닫힌 단독 DB**: 쓰기가 끝나고 SQLite 곁파일 없이 혼자 있는 공개 데이터베이스 사본입니다.
- **곁파일**: SQLite가 `run.sqlite3` 옆에 만드는 `-wal`, `-shm`, 롤백 저널 같은 보조 파일입니다.
- **정산**: 종료 시점에 모은 결과를 정해진 기준과 대조해 목표 결과와 미완료 작업을 확정하는 일입니다.
- **리비전**: `run.sqlite3`에 번호를 붙여 게시한 보고서 버전입니다.
- **커서**: 다음 페이지를 이어 받을 때 쓰는 위치 값입니다.

보고서 게시자는 공개 리비전의 JSON·Markdown 바이트를 실행 DB에 기록합니다. 운영자는 종료된 DB나 일관된 백업 사본을 이 CLI로 조회합니다. `export`는 새 판정을 계산하지 않고 저장된 리비전의 바이트를 그대로 반환합니다. 최초 인용과 후속 리비전에서 보강된 증거를 대조하려면 [사후 분석 조회(`retrospective`)](retrospective-cli.md)를 사용합니다.

**닫힌 단독 공개 데이터베이스**(또는 일관된 단독 백업)의 경로를 넘깁니다. 파일 이름과 폴더는 원래 실행과 달라도 됩니다. 설정이나 자격 증명은 필요하지 않습니다. 명령은 `RunDB`로 데이터베이스만 읽으며, 새 실행을 시작하거나 데이터베이스를 이행하거나 보고서 파일을 찾지 않습니다. SQLite 곁파일이 있는 보관본은 먼저 그 소유자가 백업해야 합니다.

```sh
python -m base_harness.run_db_cli summary ./case.db
python -m base_harness.run_db_cli events ./case.db --round 2 --after 0 --limit 25
python -m base_harness.run_db_cli capture-graph-review ./case.db --provider-file ./provider.json
python -m base_harness.run_db_cli revisions ./case.db
python -m base_harness.run_db_cli export ./case.db --revision 0 --format md > report.md
```

`capture-graph-review`는 지정한 DB에서 임시로 만든 일관된 사본을 읽어 정산 여부를 확인합니다. 검토 플래너는 첫 페이지부터 직접 읽고, 요약과 출처 대조에 필요한 역할을 배정합니다. 배정된 워커는 같은 사본에서 자기 역할의 페이지를 독립적으로 읽습니다. 각 역할의 유일한 도구는 `read_capture_graph(after, limit)`이며, 한 페이지 최대 25개 응답, 역할당 최대 8회입니다. 공개 그래프 페이지와 출처 ID는 지정한 모델 제공자에게 전달됩니다. 결과 JSON의 `planner_pages`, `reports.<역할>.pages`로 실제 조회 범위를 확인합니다. 보고서는 표준 출력으로만 반환하며 원래 실행의 판정·보고서 리비전을 변경하지 않습니다.

- **summary**는 `stop_reason`, `objective_outcome`, `missing_criteria`(게시된 결정이 `missing`으로 표시한 산출물 ID)가 든 JSON을 반환합니다. 정산 전에는 세 값이 모두 `null`입니다. 빈 목록은 `missing`으로 표시된 산출물이 없다는 뜻일 뿐, 성공을 뜻하지 않습니다.
- **events**는 `{ "events": [...], "next_after": ... }`를 시퀀스 오름차순으로 반환합니다. `--after`는 그 값보다 큰 항목만 주며 기본값은 `0`입니다. `--limit`은 기본 `50`이고 `1–100`을 받습니다. `--round`를 생략하면 모든 라운드를 봅니다. 다음 페이지에는 `next_after`와 같은 라운드 필터를 넘깁니다. 빈 페이지의 커서는 `null`입니다.
- **revisions**는 게시 순서대로 `revisions`를 반환하고, 최신 ID를 `current_revision`에 둡니다(게시된 것이 없으면 `null`). 리비전 `0`도 유효한 ID입니다. 승인 아카이브의 응답에는 `schema_version`이 `2`로 들어가고, 각 행에는 `decision_id`, `json_sha256`, `markdown_sha256`이 들어갑니다. 명령은 등록된 메타데이터와 head를 확인합니다. 예를 들어 등록 정보가 손상됐으면 표준 오류에 `run-db: revision_unreadable`을 남기고 표준 출력을 비운 채 종료 코드 `1`로 끝납니다.
- **export**는 게시된 바이트를 원래 줄바꿈까지 그대로 표준 출력에 씁니다. `--format`은 `md` 또는 `json`(기본)을 받습니다. `--revision`을 생략하면 현재 보고서를 씁니다.

성공한 조회는 실행의 목표 결과와 관계없이 종료 코드 `0`으로 끝납니다. 파일이 없거나 게시되지 않은 리비전처럼 읽기 오류가 나면 `1`, 잘못된 인자는 `2`입니다. 오류는 표준 오류에 씁니다.
