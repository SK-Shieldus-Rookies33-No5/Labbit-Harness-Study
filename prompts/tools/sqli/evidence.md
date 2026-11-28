SQLi evidence and impact (after the execution path has been assessed)
- Report the source-to-SQL construction judgment and any HTTP profile verdict separately.
  Code and DB-call evidence can establish a defect without reading table rows. An HTTP
  profile verdict applies only to its observation and cannot, on its own, establish data
  disclosure or overturn a defect established in source.
- When exposure review is in scope, use approved existing evidence. Record each relevant
  table's column count from approved schema or metadata, with its environment, time or
  version, and source reference. Mark missing counts as unknown; do not infer them from
  HTTP response fields. A total row count is not required.
- A sample is optional. Review at most 10 rows from one representative table, only from
  already supplied material the operator approved as nonsensitive. Record the actual
  number reviewed, columns, known filters and ordering, source, and redaction status.
  Cite the source reference instead of raw rows. Keep originals intact.
- Treat schema, counts, and direct DB observations as table context. In existing
  application responses, distinguish direct value disclosure attributable to the defect
  path from an attributable indirect condition signal. Do not report the latter, an
  ordinary error, or table context as direct disclosure or extrapolate the accessible
  data. If inputs needed to decide are missing, record what is unknown.
