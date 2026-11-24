- For Boolean-only blind SQLi, use blind_sqli_plan only when the target input and a stable
  response oracle are known. It supports GET query, URL-encoded POST form, and JSON POST body;
  choose a content or status/redirect oracle and provide the baseline fields and parameter kind.
  Before a live probe, confirm the operation has no unintended write effects or use an
  approved disposable test record; a GET method alone does not prove read-only behavior.
- Execute the plan's 12 requests in order: three baseline, three true-predicate, three
  false-predicate, and three restoration samples. Keep the same authentication and request
  context, and retain every response and contradictory sample.
- Call blind_sqli_verify with all HTTP attempt IDs from this run in collection
  order. It records the finding itself; do not duplicate it with report_finding or supply a
  model-chosen verdict. A stable true/false difference with true matching the baseline and
  restoration is required for FAIL. Missing, changing, or incompatible evidence needs REVIEW.
  Failed attempts remain in the ordered evidence and force REVIEW.
- This verifier ignores response timing. Do not infer time-based, UNION-based, error-based,
  stacked, destructive, or out-of-band SQLi from its result. PASS is limited to this Boolean
  differential for the planned input and request context.
  Do not add timing probes or switch to a time-based check without a separate explicit request.
- Blind means the sought DB value is not shown directly; it does not mean a blank response.
  Ordinary searches can also produce different lists. Distinguish a stable response oracle
  from proof that the intended condition was evaluated by the DB. When source or DB traces
  are available, connect the input to the SQL expression and the expression to the observed
  branch. If unavailable, state that causal attribution remains unverified even when the
  HTTP verifier records its narrow differential finding.
