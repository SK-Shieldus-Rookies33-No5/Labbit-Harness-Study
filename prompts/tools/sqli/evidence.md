**What each kind of SQLi evidence can show**

- **SQL construction:** Use source code or DB-call evidence to explain whether an
  external input can change the SQL structure. This judgment does not require table rows.
- **HTTP profile verdict:** Report what the verifier observed for the tested input.
  Keep this separate from the construction judgment. A `PASS` does not overturn a
  defect established in source, and a `FAIL` alone does not show that data was disclosed.
- **Application impact:** When exposure review is in scope, use approved existing
  evidence. Report direct disclosure only when the application response shows a value
  and evidence links it to the defect path. Report an attributable indirect condition
  signal separately, even if the response shows no value. An ordinary error or direct
  DB observation does not establish disclosure through the application. Limit claims
  to what was observed; if a required piece of evidence is missing, say what is unknown.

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
