**When this profile applies**

In this profile, “blind” means the database value is not shown directly. The oracle is
the response feature being compared: content or status/redirect. A response need not
be blank, and a changed list can also be normal application behavior.

- For Boolean-only blind SQLi, use blind_sqli_plan only when the target input and a stable
  response oracle are known. It supports GET query, URL-encoded POST form, and JSON POST body;
  choose a content or status/redirect oracle and provide the baseline fields and parameter kind.
  Before a live probe, confirm the operation has no unintended write effects or use an
  approved disposable test record; a GET method alone does not prove read-only behavior.

**Collection and verification**

- Execute the plan's 12 requests in order: three baseline, three true-predicate, three
  false-predicate, and three restoration samples. Keep the same authentication and request
  context, and retain every response and contradictory sample.
- Call blind_sqli_verify with all HTTP attempt IDs from this run in collection
  order. It records the finding itself; do not duplicate it with report_finding or supply a
  model-chosen verdict.
  Failed attempts remain in the ordered evidence and force REVIEW.
- Do not add timing probes or switch to a time-based check without a separate explicit request.

**How to explain the result**

- `FAIL`: The verifier found a stable HTTP response difference between the true and false
  cases, with the true case matching the baseline and restoration. Report the response
  feature that differed. The result alone does not establish which SQL expression the
  database evaluated or whether data was disclosed. If source or DB traces do not connect
  the difference to SQL execution, say that the cause remains unverified.
- `PASS`: The verifier found no true/false difference in the selected response feature
  for this input and request context. It does not rule out SQLi in other contexts.
- `REVIEW`: The verifier could not decide because the evidence was missing, unstable,
  or incompatible. Name the gap. If verification was not performed, explain why in the
  final summary without claiming that a `REVIEW` Finding was recorded.

The verifier ignores response timing. Its verdict applies only to the Boolean response
comparison; it does not establish results for other techniques.
