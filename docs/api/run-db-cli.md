# Inspect a standalone run database
작성 일시: 2026-11-24 17:22 KST (UTC+09:00)
수정 일시: 2026-11-27 06:34 KST (UTC+09:00)

보고서 게시자는 공개 리비전의 JSON·Markdown 바이트를 실행 DB에 기록한다.
운영자는 종료된 DB나 일관된 백업 사본을 이 CLI로 조회한다. `export`는 새 판정을 계산하지 않고 저장된 리비전의 바이트를 그대로 반환한다.
최초 인용과 후속 리비전에서 보강된 증거를 대조하려면 [사후 분석 조회(`retrospective`)](retrospective-cli.md)를 사용한다.

Pass the path to a **closed, standalone public database** (or a consistent standalone backup).
The filename and directory need not match the original run. No configuration or credentials
are required. Commands read the database through `RunDB`; they do not start a run, migrate the
database, or look for report files. An archive with SQLite sidecars must be backed up by its
owner first.

```sh
python -m base_harness.run_db_cli summary ./case.db
python -m base_harness.run_db_cli events ./case.db --round 2 --after 0 --limit 25
python -m base_harness.run_db_cli capture-graph-review ./case.db --provider-file ./provider.json
python -m base_harness.run_db_cli revisions ./case.db
python -m base_harness.run_db_cli export ./case.db --revision 0 --format md > report.md
```

`capture-graph-review`는 지정한 DB의 임시 일관 사본에서 정산 여부를 확인한다.
검토 플래너는 첫 페이지부터 직접 읽고 요약·출처 대조 중 필요한 역할을 배정한다.
배정된 워커는 같은 사본에서 독립적으로 페이지를 읽는다. 각 역할의 유일한 도구는
`read_capture_graph(after, limit)`이며, 한 페이지 최대 25개 응답, 역할당 최대 8회다.
공개 그래프 페이지와 출처 ID는 지정한 모델 제공자에게 전달된다. 결과 JSON의
`planner_pages`, `reports.<역할>.pages`로 실제 조회 범위를 확인한다. 보고서는 표준
출력으로만 반환하며 원래 실행의 판정·보고서 리비전을 변경하지 않는다.

- **summary** returns JSON with `stop_reason`, `objective_outcome`, and `missing_criteria`
  (artifact IDs marked `missing` by the published decision). Before settlement these are
  `null`. An empty list means no artifact was marked missing; it does not imply success.
- **events** returns `{ "events": [...], "next_after": ... }` in increasing sequence order.
  `--after` is exclusive and defaults to `0`; `--limit` defaults to `50` and accepts `1–100`.
  Omit `--round` for all rounds. For the next page pass `next_after` and the same round filter.
  An empty page has a `null` cursor.
- **revisions** returns `revisions` in publication order, with the latest ID in
  `current_revision` (`null` if none has been published). Revision `0` is a valid ID.
  For an approval archive, the response includes `schema_version` equal to `2` and
  each row includes `decision_id`, `json_sha256`, and `markdown_sha256`. The
  command checks the registered metadata and head. For example, a damaged registration
  exits `1` with `run-db: revision_unreadable` on standard error and empty standard output.
- **export** writes the exact published bytes to standard output, including original line
  endings. `--format` accepts `md` or `json` (default); omit `--revision` for the current report.

A successful read exits `0` regardless of the run's objective outcome. Read errors, including
a missing file or unpublished revision, exit `1`; invalid arguments exit `2`. Errors go to
standard error.
