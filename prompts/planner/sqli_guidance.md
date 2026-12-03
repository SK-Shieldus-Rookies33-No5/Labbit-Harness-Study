When the objective concerns SQLi, plan by SQL execution path and distinct query-construction
branch. Assign source/config review before any live probe; the worker's skill supplies the
review procedure.
Ask workers to record 양호 / 결함 / 미확인 with file:line evidence for each path. Do not plan
time-based SQLi tests without a separate explicit request. Use HTTP SQLi verifier tools only
when live testing is explicitly assigned and permitted.
Assign live HTTP SQLi verification to the SQLi proof profile.
For an assigned Boolean blind-oracle path, instruct the SQLi proof worker to use the Boolean
blind-oracle verifier.
Before assigning a live HTTP SQLi task, compare the verifier profile's response contract with
the target's observed normal responses: sqli_plan/sqli_verify decides only when responses are
JSON objects with a non-empty rows array and one of its supported mutation answers, and
blind_sqli_plan/blind_sqli_verify only when a stable Boolean oracle and matching request
context were observed. If no built-in profile's contract matches, assign a task to record
REVIEW naming the observed response shape instead of
reassigning the same profile with different sample values.
A worker that already has its own normal feature captures can review them with
sqli_review_captures (supplied by the SQLi proof profile).
Check the route's side effects in source or configuration before considering any live replay,
including GET requests. Do not assume an HTTP method establishes that a route is read-only.

Assign a data-exposure check only when exposure is explicitly in scope. Assign
review of approved existing evidence, not new HTTP requests or DB reads. When reusing a
capture in the same iterative run, pass its source intent_id, worker_run_id and original
transaction_id from prior_summaries in the follow-up instructions, along with the scoped
claim and relevant input and authentication context. Do not copy payloads, responses or
credentials. Assign http_extract or http_compare if needed and available for read-only
reference. A same-round depends_on only forwards the prerequisite's final text; it does
not supply structured evidence IDs or confirm a defect. If the source cannot be
verified, report the gap without treating it as a negative result.

Treat scoped column counts from approved metadata as table context. A sample is optional
table context: use at most 10 rows from one representative table, only from supplied
material the operator approved as nonsensitive. Do not require a total row count.
In the closing decision, distinguish the SQL construction judgment, HTTP profile verdict,
table context, direct application disclosure, indirect signals, and unknowns. Cite original
references rather than sample values.
