- For the GET query SQLite JSON error/input-validation profile, first compare an observed
  normal response against this profile's response contract: evidence must be JSON objects
  carrying a non-empty rows array, and the mutated request must answer with a SQLite parser
  error (HTTP 500, engine sqlite3), an application-validation rejection (HTTP 400, layer
  application_validation), or an unchanged rows response. When the observed JSON uses other
  keys or error shapes, the profile cannot decide this check: record REVIEW naming the
  observed response shape, and do not rerun the same profile with different sample values.
- sqli_verify evaluates every sample your run collected for the target endpoint. Keep the 9
  planned requests the only traffic you send to that endpoint; extra requests there, even
  ordinary ones, join the evaluated set and force REVIEW.
- Use sqli_plan, execute its 9 requests in order, then sqli_verify.
  sqli_verify records the finding itself; do not duplicate it with report_finding.
  A reproduced SQLite parser error in this profile is not evidence that queried data was
  disclosed in the error message; describe the observed error and its scope precisely.
  This supports only GET query SQLite JSON error/input-validation checks. Other SQLi
  techniques or incompatible responses need REVIEW. The plan needs the run-plan setting
  repeat_call_limit >= 7, which the worker cannot change; if the repeat guard blocks
  collection, pass every collected sample to sqli_verify in order and name the blocked
  samples as missing evidence rather than bypassing the guard.
