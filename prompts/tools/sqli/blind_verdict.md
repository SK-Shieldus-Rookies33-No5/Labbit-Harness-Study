**blind_sqli_plan → 12 requests → blind_sqli_verify (Boolean-only oracle)**

The oracle is the compared response feature (content or status/redirect); a changed list can be normal application behavior.

1. Baseline check: use blind_sqli_plan when the target input and a stable response oracle are known. It supports GET query, URL-encoded POST form, and JSON POST body; choose the oracle and provide the baseline fields and parameter kind. A GET method alone does not prove read-only behavior: if the operation could write, use an approved disposable test record.
2. Planned requests: execute the plan's 12 requests in order (three each of baseline, true-predicate, false-predicate, restoration) with the same authentication and request context. Retain every response, contradictory ones included.
3. One blind_sqli_verify call with no arguments: the host verifies all HTTP attempt IDs from this run in collection order (transaction_ids is optional and must list exactly those). Send no other request in this worker before it. It records the finding itself; do not duplicate it with report_finding or supply a verdict. Failed attempts stay in the ordered evidence and force REVIEW. An error records nothing and lists this run's attempt IDs and the next action.

The verifier ignores response timing and decides only the Boolean comparison; add a time-based check only on a separate explicit request.

- `FAIL`: a stable response difference between the true and false cases, with the true case matching the baseline and restoration. Report the feature that differed; it does not establish which SQL expression ran or whether data was disclosed.
- `PASS`: no true/false difference in the selected feature for this input and request context. It does not rule out SQLi in other contexts.
- `REVIEW`: the evidence was missing, unstable, or incompatible. Name the gap; an unperformed verification is reported with its reason, not as a recorded `REVIEW` Finding.

Attribution: report the difference with an unverified cause unless approved existing evidence dependably links the HTTP transaction to the relevant DB call (a request or trace ID of known provenance) and that call's outcome to the changed feature; a nearby timestamp is insufficient. Note plausible alternatives such as validation, filtering, or caching. A claim about SQL structure needs source or a trustworthy DB-call record, not a guessed query.
