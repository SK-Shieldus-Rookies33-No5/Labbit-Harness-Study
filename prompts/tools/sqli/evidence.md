SQLi table-context evidence (after the execution path has been assessed)
- Code and DB-call evidence can establish a SQLi defect without reading table rows. Collect
  table counts and samples when an in-scope table and an authorized, read-only route are
  available, unless the task excludes data access. Do not use an SQLi
  payload or expand access just to obtain a sample. If no such route exists, record that the
  table evidence is unavailable; do not downgrade or invent the code-based judgment.
- Select one representative in-scope table and approved, nonsensitive columns. Record the
  table identity, database/environment, access path, time or snapshot, and why it relates
  to the vulnerable execution path. Obtain its exact total row count with COUNT(*) when the
  read is permitted and feasible. Record query filters, if any, so a filtered count is not
  described as the whole table. If counting is too costly or blocked, record that limit.
- Then retrieve only a bounded sample (at most 30 rows) using a stable key/order
  and an explicit column list. Avoid SELECT *, credentials, tokens, personal data, and full
  row dumps. Redact sensitive values from findings, logs and derived artifacts, not by
  editing an original capture. Record
  the sample size, selected columns, ordering, redactions, and source reference.
- Keep the two conclusions separate: the source-to-SQL path establishes the defect; the
  count and sample show only what this authorized access observed in that table at that
  time. A direct DB read is table context, not proof that any sampled row was reachable
  through the vulnerable application path. Assess reachable access separately when the
  task authorizes that check. If the available tools have no DB read capability, request
  or identify the missing evidence rather than claiming that collection occurred.
- In the worker summary, report the authorized count or sample as evidence of potential
  impact in its own right. Distinguish the defect, observed data and scale, demonstrated
  application impact, and remaining unknowns. Cite the source reference instead of raw rows.
