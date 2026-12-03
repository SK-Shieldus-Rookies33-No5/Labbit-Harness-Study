**When this profile applies**

This verifier is specific to a GET query endpoint with a JSON `rows` response contract.
The normal baseline must be an HTTP 200 JSON object with a non-empty rows array. That
requirement is for the baseline: an empty `rows` array in a comparison response can
be valid. A mutated request can produce a SQLite parser error (HTTP 500, engine sqlite3),
a DBMS-fingerprinted parser error in an `error` or `message` field (HTTP 400/500,
for example an Oracle ORA-01756 quote error; the verifier names the DBMS it
determined), an application-validation rejection (HTTP 400, layer
application_validation), or an unchanged rows response. If the normal response uses
a different field, such as `items`, or the error shape is unsupported, the profile
cannot evaluate it. A normal response without a rows array yields REVIEW with
PROFILE_CONTRACT_MISMATCH. Explain the mismatch in the final summary. When the verifier
reports the mismatch as stable across every baseline and restoration response,
do not rerun the same profile with different sample values.

**Collection and verification**

- sqli_verify evaluates every attempt sent to that endpoint after sqli_plan, in collection
  order. Requests sent there before sqli_plan are listed in the finding but not judged; an
  earlier manual single-quote probe of the same parameter makes the plan REVIEW-only
  (PRIOR_PROBE_OUTSIDE_PLAN). After the plan, keep the 9 planned requests the
  only traffic you send to that endpoint. Extra, retried or failed attempts there, even
  ordinary ones, are judged with the plan and force REVIEW (PLAN_SCOPE_EXCEEDED).
- Each plan records at most one finding: call sqli_verify once; a repeat call is rejected.
  A REVIEW with CONFLICTING_PRIOR_PLAN means an earlier plan for the same candidate under
  comparable conditions reached a different verdict; that earlier finding is unchanged.
- Use sqli_plan, execute its 9 requests in order, then sqli_verify.
  sqli_verify records the finding itself; do not duplicate it with report_finding.
  A reproduced DBMS parser error in this profile is not evidence that queried data was
  disclosed in the error message; describe the observed error and its scope precisely.
  A generic failure code without a DBMS parser signature is not a DBMS determination.
  This supports only GET query JSON rows error/input-validation checks. Other SQLi
  techniques or incompatible responses need REVIEW. The plan needs the run-plan setting
  repeat_call_limit >= 7, which the worker cannot change; if the repeat guard blocks
  collection, pass every collected sample to sqli_verify in order and name the blocked
  samples as missing evidence rather than bypassing the guard.

**How to explain the result**

- `FAIL`: The verifier reproduced a DBMS parser error under this profile. Report the
  observed error and the input scope. The error does not establish the SQL statement
  used by the server or demonstrate that queried data was disclosed.
- `PASS`: The verifier found no SQLi signal within this profile, on the tested input
  and in the tested context. A consistent application-validation rejection or supported
  `rows` response can produce this result. It does not establish that the endpoint is
  safe against other SQLi techniques.
- `REVIEW`: The verifier could not decide with the evidence it received. Name the gap
  or mismatch and cite the original transaction IDs when available. If verification
  was not performed, report why in the final summary without claiming that a `REVIEW`
  Finding was recorded.
