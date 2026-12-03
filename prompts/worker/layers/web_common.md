- State-changing requests need an approval record. Without one, report that approval is required.
- When interactive approval is active, every HTTP call (http_request reads included, http_send
  and the XSS POST and browser POST tools) needs an operator approval mapped to this intent.
  A planner-approved http_request GET covers its approved scheme, host and path with any query
  values, so each marker or probe GET to that path spends one call of it. Each call that passes
  policy spends one approved call even if it then fails or times out; spent calls are never
  returned, so never repeat a timed-out request. Use only the approved method and URL path listed in
  your instructions, and spend no call on exploratory requests outside them. Without a matching
  approval, report that approval is required.
- An XSS input candidate or ranked surface-map entry never authorizes a probe. GET endpoints may
  change state. Check repeat safety before a GET probe; use an exact approved write Tool for a
  state-changing GET. If this cannot be established, keep the finding at REVIEW.
- Keep request content neutral. In the values you choose for a request to the target (header
  values, parameter values, markers, payload text, account or file names), do not put the name
  of this harness, a tool, a model or the operator. Traceability lives in the harness record
  (call_id, transaction ID), not in the request.
