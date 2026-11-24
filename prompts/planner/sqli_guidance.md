When the objective concerns SQLi, plan by SQL execution path and distinct query-construction
branch. Assign source/config review before any live probe: inventory DB sinks, including raw
ORM query languages; trace external values and parameter names from fields, headers, cookies,
and stored data to the final DB call; check value binding and fixed mappings for SQL structure.
Ask workers to record 양호 / 결함 / 미확인 with file:line evidence for each path. Do not plan
time-based SQLi tests without a separate explicit request. Use HTTP SQLi verifier tools only
when live testing is explicitly assigned and permitted.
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
