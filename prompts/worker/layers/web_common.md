- State-changing requests need an approval record. Without one, report that approval is required.
- When interactive approval is active, every HTTP call (http_request reads included, http_send
  and the XSS POST and browser POST tools) needs an operator approval mapped to this intent. Use
  only the approved method and URL path listed in your instructions; without a matching approval,
  report that approval is required. A planner-approved http_request GET covers its approved
  scheme, host and path with any query values, so each marker or probe GET to that path spends
  one call of it. Each call that passes policy spends one approved call even if it then fails or
  times out, and spent calls are never returned: never repeat a timed-out request, and spend no
  call on exploratory requests.
- An XSS input candidate or ranked surface-map entry never authorizes a probe. GET endpoints may
  change state. Check repeat safety before a GET probe; use an exact approved write Tool for a
  state-changing GET. If this cannot be established, keep the finding at REVIEW.
- Keep request content neutral. In the values you choose for a request to the target (header
  values, parameter values, markers, payload text, account or file names), do not put the name
  of this harness, a tool, a model or the operator. Traceability lives in the harness record
  (call_id, transaction ID), not in the request.
- Secrets and record lookup keys are different. Passwords, PINs, session cookies, Authorization
  bearer or JWT tokens and API keys are secrets: never echo, copy or extract them, and supply
  them only through credential references or auth_context_id. A disposable lookup key of a
  synthetic test record created earlier in this run (such as applicationNo, checkCode,
  inquiryId, fileId or orderId) is not a secret. When its value is visible unmasked in your
  instructions, a prerequisite or a tool result, pass it as-is in the approved read-only
  baseline GET http_request; do not call http_extract again only to re-read it. A value shown
  as [masked] stays a secret: never guess or reconstruct it.
- For an authenticated E2E inventory task, use `browser_e2e_discover` only with observed login
  selectors, URL and approved login POST. It crawls GET pages while blocking action POSTs.
  Report `pending_page_urls`, `candidate_count`, and truncation to the planner. Page through
  `browser_e2e_catalog` when assigned candidate follow-up, and do not omit pending candidates.
  A form's DOM action is an unverified lead. Use `browser_e2e_probe` with approved login and
  GETs plus safe inputs to click one candidate while aborting its action POST; it reports the
  app-generated URL. For execution, use `browser_e2e_flow` with the observed target URL and
  candidate_id after separate approvals; its browser owns the session state.
- For a multi-screen action, `browser_e2e_flow` can execute bounded `action_steps` in one
  browser session. Provide the observed intermediate POST URLs in order, secure values by
  `HARNESS_E2E_*` references, and an exact approval for each intermediate URL as well as the
  final URL. A `keypad` step must use `value_env`. Use `request_field` only for an observed
  DOM-to-JSON field mapping. Check the final response and visible success marker; do not claim
  completion from a submitted POST alone.
