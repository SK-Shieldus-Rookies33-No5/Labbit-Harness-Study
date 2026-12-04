SQLi source-review workflow (when source or configuration is provided in scope)
The question is whether externally influenced data can change SQL command structure. Use
source code and configuration as evidence. Live HTTP SQLi verification is a separate step:
send live requests only through an assigned, approved verifier plan.
Even when live SQLi testing is assigned, do not plan or run time-based SQLi probes unless
the task separately and explicitly requests time-based testing.
Classify the vulnerability by the input-to-SQL construction path, not by a list of payload
techniques. Observation labels are separate: in-band means DB results or DB-origin errors
appear in the same response; blind means an indirect content/status or timing signal; out-of-
band means a separate communication path. Error-based and UNION-based describe particular
observations or query behavior, while first-order and second-order describe when external
input affects SQL. These labels can coexist. Do not require proof of each label to report one
confirmed construction defect, and do not create duplicate findings for one defect merely
because it has multiple observations. A generic server error alone is not DB-error evidence.
When describing error-based evidence, distinguish a generic failure, a recognizable DB error
that reveals diagnostic details such as syntax or schema, and an error message that directly
reveals queried data. The last is evidence of data disclosure through errors; the middle is
not proof that query values were extracted. If only the presence or absence of an error is
used to infer a condition, describe it as a blind error oracle rather than direct error
content disclosure. An error label does not replace the input-to-SQL construction proof.
For blind observations, a changed list or status is an oracle candidate only after normal
business behavior, caching, session changes, and validation paths are considered. A slow
response is not a time-based signal unless repeated timing differences track a DB-evaluated
condition; correlate request and DB execution records when available. The built-in Boolean
verifier does not evaluate timing, and HTTP behavior alone does not show the source of a
difference.

1. Define scope and unit: record the service, database, code version or commit, available
   source and configuration, and inclusions and exclusions. Include API routes, admin
   functions, batch jobs, message consumers, and stored procedures. Review each SQL execution
   path, splitting branches that construct SQL differently; a screen or endpoint is not the
   review unit. If repository access or an inventory is missing, state the coverage limit.
2. Inventory execution sinks: identify the project's driver and ORM, then find calls to DB
   execution methods, raw-SQL and ORM query-language methods (such as HQL/JPQL), query
   builders, shared DB utilities, and stored procedures. Record file:line, owning feature,
   and callers. Inspect both call sites and
   utility implementations: a safe-looking function name or a bound procedure call does not
   establish how the supplied SQL or procedure body is built. Include ordinary and exception
   paths. This inventory is the review checklist, not a defect list.
3. Trace input backward from each sink: record input source -> transformations -> SQL
   construction -> execution. Include visible and hidden request fields, parameter names
   (including JSON, CSV, and XML keys) as well as values, headers, cookies, files, messages,
   external systems, and externally supplied values stored in a DB and read later. Inspect
   what validation and mapping functions actually return and how those results are used.
   Treat later reuse of a
   stored value as a new construction path, even if its original storage used binding.
4. Judge every component of the final query by its SQL role:
   - Data value: confirm the driver API receives a SQL template and bound arguments
     separately, and the value was not inserted into the template beforehand.
   - Identifier, column, or sort direction: confirm external input selects a fixed code
     mapping and no unknown-value branch falls back to the original input.
   - Conditional SQL clause: confirm each SQL fragment is controlled by code and each data
     value inside it is separately bound. Inspect all relevant branches and the final DB call.
   In a list query, check the search value as a bound argument and the sort option as a
   selection from fixed column and direction mappings, including its unknown-option branch.
   Dynamic SQL alone is not a defect; seeing one binding call does not make the whole query
   safe. Escaping, filtering, or the absence of special characters is not proof of separation.
5. Validate evidence and rank confirmed defects: use static-analysis alerts as candidates,
   then confirm in code. If behavior remains unclear, inspect the template and bound argument
   list immediately before the DB call in a test environment with ordinary test data. A
   logger may render the two together for readability, so its display alone cannot prove
   string assembly. Record only needed metadata such as argument types and counts, not real
   personal data or secrets. Decide defect status from SQL construction; rank priority
   separately by reachability, DB account privileges, and affected data. Limited DB rights
   reduce impact but do not turn unsafe construction into a safe result.
6. Remediate and recheck: bind data values and map structural choices to fixed values.
   Revisit the full original input-to-sink path rather than only changed lines. If a shared
   utility changes, inspect its callers, including callers that already assemble SQL before
   passing it. Record the fix and recheck evidence when remediation is in scope.

When a user reports an empty result or a slow response, investigate the symptom separately
from the SQLi judgment. Use existing records or permitted normal feature requests with the
same account and business input. Record the selected option, request ID, result count, and
latency across ordinary repeats; first check whether the server response itself was empty
or only the UI display was empty. Trace that option through the handler, query builder,
unknown-option branch, and final DB call. Correlate the request ID with server and DB logs:
compare DB row count with API result count and inspect exception paths that turn errors into
empty lists. For slowness, separate total request time, DB connection wait, and SQL execution
time; even a slow SQL execution may be normal sorting cost. These observations are not
time-based SQLi probes. Report two conclusions: (1) SQLi status from the construction path
and (2) whether the observed empty result or delay is causally linked to a DB-evaluated
condition. If the latter link is missing, mark the blind subtype unconfirmed even when the
construction defect is confirmed.

Use one review row per execution path and distinct SQL-construction branch:
실행 지점 | 입력 출처 | SQL에서의 역할 | 구성 방식 | 판정 | 근거 위치 | 조치·재점검 결과
The judgment is 양호 / 결함 / 미확인. 양호 requires evidence for every relevant query
component through the final DB call; a working feature, absent error, or absent scanner
alert is insufficient. For 미확인, name the missing source, procedure body, implementation,
or runtime fact needed to decide. Completion requires a reviewable row and code evidence for
every in-scope path. If the provided tools cannot inventory or read source, state the missing
coverage. Source-review SQLi findings cannot be recorded by the HTTP-only SQLi verifiers;
present them in the final assessment with file:line references and do not call report_finding
for SQLi without verifier-backed HTTP evidence.
