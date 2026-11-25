# Inspect a standalone run database
작성 일시: 2026-11-24 17:22 KST (UTC+09:00)
수정 일시: 2026-11-24 17:23 KST (UTC+09:00)

보고서 게시자는 공개 리비전의 JSON·Markdown 바이트를 실행 DB에 기록한다.
운영자는 종료된 DB나 일관된 백업 사본을 이 CLI로 조회한다. `export`는 새 판정을 계산하지 않고 저장된 리비전의 바이트를 그대로 반환한다.

Pass the path to a **closed, standalone public database** (or a consistent standalone backup).
The filename and directory need not match the original run. No configuration or credentials
are required. Commands read the database through `RunDB`; they do not start a run, migrate the
database, or look for report files. An archive with SQLite sidecars must be backed up by its
owner first.

```sh
python -m base_harness.run_db_cli summary ./case.db
python -m base_harness.run_db_cli events ./case.db --round 2 --after 0 --limit 25
python -m base_harness.run_db_cli revisions ./case.db
python -m base_harness.run_db_cli export ./case.db --revision 0 --format md > report.md
```

- **summary** returns JSON with `stop_reason`, `objective_outcome`, and `missing_criteria`
  (artifact IDs marked `missing` by the published decision). Before settlement these are
  `null`. An empty list means no artifact was marked missing; it does not imply success.
- **events** returns `{ "events": [...], "next_after": ... }` in increasing sequence order.
  `--after` is exclusive and defaults to `0`; `--limit` defaults to `50` and accepts `1–100`.
  Omit `--round` for all rounds. For the next page pass `next_after` and the same round filter.
  An empty page has a `null` cursor.
- **revisions** returns `revisions` in publication order, with the latest ID in
  `current_revision` (`null` if none has been published). Revision `0` is a valid ID.
- **export** writes the exact published bytes to standard output, including original line
  endings. `--format` accepts `md` or `json` (default); omit `--revision` for the current report.

A successful read exits `0` regardless of the run's objective outcome. Read errors, including
a missing file or unpublished revision, exit `1`; invalid arguments exit `2`. Errors go to
standard error.
