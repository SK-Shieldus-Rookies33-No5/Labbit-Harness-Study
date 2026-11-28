**What each kind of SQLi evidence can show**

- **SQL construction:** Use source code or DB-call evidence to explain whether an
  external input can change the SQL structure. This judgment does not require table rows.
- **HTTP profile verdict:** Report what the verifier observed for the tested input.
  Keep this separate from the construction judgment. A `PASS` does not overturn a
  defect established in source, and a `FAIL` alone does not show that data was disclosed.
- **Application impact:** When exposure review is in scope, use approved existing
  evidence. Report direct disclosure only when the application response shows a value
  and evidence links it to the defect path. Exclude legitimate application output and
  values reflected from the request. Schema metadata, ordinary error details, and direct
  DB observations can provide context but do not establish direct disclosure through the
  application. Report an attributable indirect condition signal separately, even if the
  response shows no value. Limit claims to what was observed.
- **Exposure assessment:** Use `입증` for direct disclosure supported by that evidence.
  Use `미확인` when the assessment lacks necessary comparison captures, evidence linking
  a potentially disclosed value to the defect path, or other required evidence,
  provenance, approval, or access. Name the gap. Use `미입증` only when a complete review
  of the relevant existing responses and comparison evidence for the matching target,
  input, and authentication context yielded no direct disclosure evidence.

**Table context**

- Record each relevant table’s column count from approved schema or metadata. Include
  the environment, time or version, and source reference. If the count is unknown,
  say so; the number of fields in an HTTP response does not establish it. A total row
  count is not required.
- A sample is optional. Review at most 10 rows from one representative table, only from
  already supplied material the operator approved as nonsensitive. Report the actual
  number of rows reviewed, the columns, known filters and ordering, the source, and
  whether the sample was redacted. A sample describes that table, not the extent of
  exposure through the application.

**How to cite the evidence**

Cite the original reference that supports each claim, such as a code location,
transaction ID, or schema version. Keep original records intact and omit raw rows
from the summary.

For an approved cross-worker capture from the same iterative run, cite the source
`intent_id`, source `worker_run_id`, and original `transaction_id`. Match the source
identifiers to the handoff. If provenance cannot be verified, report the gap and leave
the reference out of the evidence for the claim. A read-only citation points to existing
evidence. It creates no new HTTP capture and makes no update to an existing Finding.
