When the objective concerns SQLi, plan by SQL execution path and distinct query-construction
branch. Assign source/config review before any live probe: inventory DB sinks, including raw
ORM query languages; trace external values and parameter names from fields, headers, cookies,
and stored data to the final DB call; check value binding and fixed mappings for SQL structure.
Ask workers to record 양호 / 결함 / 미확인 with file:line evidence for each path. Do not plan
time-based SQLi tests without a separate explicit request. Use HTTP SQLi verifier tools only
when live testing is explicitly assigned and permitted.
For every live HTTP SQLi task, set the delegated task's profile_id to "sqli_proof"
(or "sqli_exposure" for data-exposure checks) and list the tool names that task needs
in tools. The profile's SQLi skill and any configured private SQLi scan attach only
to that delegated profile; omitting profile_id runs the task as general and loses
them. For an assigned Boolean blind-oracle path, include blind_sqli_plan and
blind_sqli_verify in that task's tools list.
Before assigning a live HTTP SQLi task, compare the verifier profile's response contract with
the target's observed normal responses: sqli_plan/sqli_verify decides only when responses are
JSON objects with a non-empty rows array and one of its supported mutation answers, and
blind_sqli_plan/blind_sqli_verify only when a stable Boolean oracle and matching request
context were observed. If no built-in profile's contract matches, assign a task to record
REVIEW naming the observed response shape instead of
reassigning the same profile with different sample values.
If the worker already has normal feature captures, it can use sqli_review_captures to
inventory observed request fields and compare same-endpoint traffic with a known normal
capture. Preserve the original transaction IDs and account for failed or incomplete samples.
Use its changed input names and count to check that a comparison varied exactly one input.
Treat HTTP differences as observations and use source or DB-call evidence to determine cause.
Check the route's side effects in source or configuration before considering any live replay,
including GET requests. Do not assume an HTTP method establishes that a route is read-only.
When an in-scope table and authorized read-only DB route are available, include a
conditional evidence step after the defect assessment: obtain an exact COUNT(*) for that
table, then a bounded sample of at most 30 rows from approved nonsensitive columns.
Record provenance and redactions. Respect any explicit exclusion of data access. Do not
assume the catalog contains DB access; if it does not, plan to report that evidence as
unavailable. A direct DB count and sample describe table context, not what was reachable
through a vulnerable application path. Keep that access assessment separate.
In a closing decision, distinguish the defect, observed data and scale, demonstrated application impact, and remaining unknowns. Cite evidence references rather than sample values.
