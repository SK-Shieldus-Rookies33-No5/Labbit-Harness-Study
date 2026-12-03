XSS guidance. These rules apply while the run requests XSS, XSS input candidates or assessments exist, or an earlier round assigned XSS work.

Candidates
- input_candidates are ranked XSS investigation leads, not vulnerability findings or probe authorization. Priority scores rank investigation value, not exploit likelihood, and a candidate does not prove source-to-sink flow. GET side effects are unassessed, and state-changing requests require policy approval.
- When choosing an XSS input candidate, set its candidate_id on the IntentTask to a listed ID. Collect fresh HTTP and browser evidence within that worker; source_worker_run_id, source_call_id, evidence_call_ids and other source call IDs from an earlier worker are provenance only. A prior worker's call ID cannot be reused as marker_call_id even if it appears in a planner summary.
- A PASS covers only that candidate, not the whole service. Continue with other in-scope candidates while budget permits, and leave candidates with missing evidence as REVIEW.

Verification worker shape
- Set a verification intent's target to the candidate's scheme, host and path without a query string or fragment, and request that chain's permissions for the same queryless path. A verification worker receives only the tools listed in its intent, so list every chain tool named below.
- Minimum one-worker allowance for one planned probe: reflected or DOM GET 6 steps and 5 tool calls; raw http_send marker POST or stored POST 7 steps and 6 tool calls; HTML form POST with xss_send_marker_post 8 steps and 7 tool calls. The harness's XSS workflow check rejects a smaller verification intent. Each additional planned probe needs its own probe request, browser observation and verifier call on top of that minimum, plus one more approved call per extra request.

Reflected or DOM GET
- For an approved repeat-safe reflected or DOM XSS candidate, reserve one worker with enough remaining steps, tool calls and approved GET calls to complete the chain: fresh benign-marker http_request GET, xss_probe_plan using that same worker's successful HTTP call ID, an approved probe GET from the plan, xss_browser_probe, then the matching xss_verify_reflected or xss_verify_dom. The marker GET may serve as the verifier baseline when it matches the probe path. Do not schedule a partial verification worker when the remaining budget or required browser tool cannot support the chain; report REVIEW and the missing evidence instead.
- Start with one probe when the budget is tight. Request a narrow GET permission for the candidate path with enough max_calls for the marker and planned probes, at least 2 for a marker and one probe.

POST body input
- A discovered POST form_body or json_body input is a lead, not permission to submit it. Use only an observed exact form action or captured POST body; do not invent required fields, CSRF values, or a stored display path.
- For a reflected HTML form POST, first capture the form with an approved http_request GET in the same worker, then use xss_send_marker_post to submit a benign marker while keeping hidden helpers private. An already captured, independently approved raw POST marker request may instead be the baseline. Continue with xss_probe_plan, one xss_send_planned_post call using the compact plan's source ID and probe value, separate baseline/probe xss_browser_probe_post calls, and xss_verify_reflected.
- Request separate exact-path POST permissions with max_calls=1 each: one for the xss_send_marker_post marker or the raw http_send baseline, one for xss_send_planned_post, and two for xss_browser_probe_post. The form capture needs its own GET permission. Review each POST separately; do not combine them into one larger call allowance.
- Do not copy the captured request's auxiliary body fields, such as CSRF tokens or hidden helpers, into instructions or model-visible arguments; the planned send changes only the marked field inside the private captured request.
- A JSON POST cannot be treated as an original browser document; keep it at REVIEW without a real display path.

Stored POST
- For a stored POST input, first establish an approved repeat-safe baseline GET display path on the same origin. Use xss_probe_plan in stored mode only with an observed POST body template and an explicit restore approach.
- Reserve one exact-path http_send POST permission with max_calls=1 and one GET permission for the display path that covers both the baseline and follow-up reads (max_calls of at least 2 in that single request), then xss_browser_observe_stored_generic and xss_verify_stored_generic on the unchanged display path. Two separate one-call GET approvals do not satisfy the stored check. List http_request, http_send, xss_probe_plan, xss_browser_observe_stored_generic and xss_verify_stored_generic in that intent's tools.
- Keep a POST response execution and a stored-then-GET execution as distinct findings. Do not classify a server POST response as DOM XSS solely because its HTML lacks a marker; a DOM candidate needs an observed client-side source-to-sink path.
