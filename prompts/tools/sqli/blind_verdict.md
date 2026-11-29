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
  database evaluated or whether data was disclosed.
- `PASS`: The verifier found no true/false difference in the selected response feature
  for this input and request context. It does not rule out SQLi in other contexts.
- `REVIEW`: The verifier could not decide because the evidence was missing, unstable,
  or incompatible. Name the gap. If verification was not performed, explain why in the
  final summary without claiming that a `REVIEW` Finding was recorded.

The verifier ignores response timing. Its verdict applies only to the Boolean response
comparison; it does not establish results for other techniques.

**Attribution of an observed HTTP difference**

- Use approved existing evidence. When available, cite a dependable link between the
  HTTP transaction, the corresponding application event, and the relevant DB call,
  such as a request or trace ID whose provenance and scope are known. Explain how the
  evidence connects the call's outcome to the response feature that changed. A nearby
  timestamp or a matching ID that only shows the request reached a DB call is insufficient
  to explain the difference. The harness has no default access to server logs or the database.
- Report the observed difference with an unverified cause if the request cannot be
  dependably linked to the relevant DB call, or if the evidence fails to connect the
  call's outcome to the changed response feature even when the request and call can be
  linked. Note plausible alternatives supported by the context, such as input validation,
  filtering, caching, or ordinary application branching. A construction defect established
  in source can coexist with an unverified cause for the HTTP difference.
- For a claim about SQL structure, cite source that shows how external input reaches SQL
  construction and the final DB call, or a trustworthy DB-call record that distinguishes
  statement structure from bound values. A rendered log line may combine the two for display.
  A guessed query supplies no evidence about what the database executed.
