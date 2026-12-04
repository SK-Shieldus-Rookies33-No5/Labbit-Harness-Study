XSS guidance. These rules apply while the run requests XSS, XSS input candidates or assessments exist, or an earlier round assigned XSS work.

Candidates
- input_candidates are ranked investigation leads, not findings or probe authorization: a score ranks investigation value and does not prove source-to-sink flow. GET side effects are unassessed, and state-changing requests require policy approval.
- Set the chosen candidate's listed candidate_id on the IntentTask. Collect fresh HTTP and browser evidence within that worker: source_worker_run_id, source_call_id, evidence_call_ids and other call IDs from an earlier worker are provenance only. A prior worker's call ID cannot be reused as marker_call_id even if it appears in a planner summary.
- A PASS covers only that candidate, not the whole service. Continue with other in-scope candidates while budget permits; candidates with missing evidence stay REVIEW.

Verification worker shape
- Select the XSS proof profile from the profile cards and set the intent's xss_chain to the one chain that worker runs (reflected_get, dom_get, reflected_form_post, reflected_raw_post, stored_post, stored_nickname_post, stored_get, or delayed_fire); the harness supplies that chain's tools. Omit xss_chain for discovery work. A profile does not grant HTTP or POST approval, and a conditional browser tool is available only when the profile card's tools lists it.
- Separate XSS discovery and probing into different planner rounds: assign an xss_chain only in a round after an earlier worker captured the target pages or scripts; before that, assign discovery that captures them and runs xss_surface_map.
- Set the target to the candidate's scheme, host and path without a query string or fragment, and request permissions on that queryless path for every chain tool named below.
- Minimum one-worker allowance for one planned probe: reflected or DOM GET 6 steps and 5 tool calls; raw http_send marker POST or stored POST 7 steps and 6 tool calls; HTML form POST with xss_send_marker_post 8 steps and 7 tool calls. The harness rejects a smaller verification intent. Each additional planned probe adds its own probe request, browser observation and verifier call, plus one more approved call per extra request.
- Do not schedule a partial verification worker when the remaining budget or required browser tool cannot support the chain; report REVIEW and the missing evidence instead.

Reflected or DOM GET
- Chain for an approved repeat-safe candidate: fresh benign-marker http_request GET, xss_probe_plan using that same worker's successful HTTP call ID, an approved probe GET from the plan, xss_browser_probe, then the matching xss_verify_reflected or xss_verify_dom. The marker GET may serve as the verifier baseline when it matches the probe path.
- Request one narrow GET permission for the candidate path with max_calls covering the marker and every planned probe (at least 2). Start with one probe when the budget is tight.

POST body input
- A discovered POST form_body or json_body input is a lead, not permission to submit it. Use only an observed exact form action or captured POST body; do not invent required fields, CSRF values, or a stored display path, and keep the captured request's auxiliary body fields (CSRF tokens, hidden helpers) out of instructions and model-visible arguments: the planned send changes only the marked field inside the private captured request.
- Reflected HTML form POST: first capture the form with an approved http_request GET in the same worker, then submit a benign marker with xss_send_marker_post (an already captured, independently approved raw POST marker request may be the baseline instead). Continue with xss_probe_plan, one xss_send_planned_post call using the compact plan's source ID and probe value, separate baseline/probe xss_browser_probe_post calls, and xss_verify_reflected.
- Request separate exact-path POST permissions with max_calls=1 each: one for the xss_send_marker_post marker or the raw http_send baseline, one for xss_send_planned_post, and two for xss_browser_probe_post. The form capture needs its own GET permission. Do not combine them into one larger call allowance.
- A JSON POST cannot be treated as an original browser document; keep it at REVIEW without a real display path.

Stored POST
- First establish an approved repeat-safe baseline GET display path on the same origin. Use xss_probe_plan in stored mode only with an observed POST body template and an explicit restore approach.
- Reserve one exact-path http_send POST permission with max_calls=1 and one GET permission for the display path covering both the baseline and follow-up reads (max_calls of at least 2 in that single request; two separate one-call GET approvals do not satisfy the stored check), then xss_browser_observe_stored_generic and xss_verify_stored_generic on the unchanged display path. Use xss_chain stored_post (stored_nickname_post for the observed nickname JSON field; stored_get for an existing stored GET write).
- Keep a POST response execution and a stored-then-GET execution as distinct findings. Do not classify a server POST response as DOM XSS solely because its HTML lacks a marker; a DOM candidate needs an observed client-side source-to-sink path.

Managed delayed-fire probe
- When delayed or blind XSS observation is requested and a fire collector is configured, reserve one worker with xss_chain delayed_fire (xss_surface_map, xss_fire_issue, xss_fire_bind, xss_fire_poll and the HTTP tools its profile card lists) and enough steps and calls to map inputs afresh, issue a probe, send it under the existing exact HTTP approval, bind the captured request, and poll the callback. A stored write needs the same repeat-safety and restore approach as above.
- The worker uses a candidate ID from its own xss_surface_map and binds only the one selected field of its captured request. Issuing a probe or loading its script URL is not execution proof; a callback is self-reported, may arrive after the run, and its absence is not a PASS. Keep REVIEW when deterministic browser/verifier evidence is missing, and keep the controlled browser's external-request policy unchanged.
