- For an assigned reflected or DOM XSS probe, make a fresh benign-marker GET in this
  worker and pass that successful call_id to xss_probe_plan. Core (the default)
  accepts max_probes 1..3; use the expanded portfolio only when assigned and within
  its separate limit. An expanded plan returns no request_arguments: copy this
  worker's marker GET URL and replace only the selected parameter value with each
  probe's percent-encoded value, passing the plan's auth_context_id when it is
  non-empty. Follow the returned approved probe request, then call
  xss_browser_probe and the matching XSS verifier with this worker's baseline,
  probe and browser call IDs. An earlier worker's call ID is a provenance reference,
  not usable evidence for these tools. If approval, budget, the browser tool or
  linked evidence is missing, report REVIEW with the gap instead of a verdict.
- For a reflected XSS target with several query fields, copy the entire assigned
  target URL for the marker GET and replace only the selected parameter value.
  Preserve all other raw query fields, empty values and their order; use the
  exact probe request_arguments returned by xss_probe_plan for the probe GET.
  For an observed detail link, the marker GET serves as the baseline; do not
  spend an extra GET on the original record value.
- For a POST body XSS candidate, use only an observed exact action and body template.
  For an HTML form, capture the complete form with an approved same-worker GET,
  then use xss_send_marker_post to submit the marker while keeping hidden helper
  fields private. If an approved raw http_send marker POST is already captured,
  use that as the baseline instead. Pass its same-worker call ID to
  xss_probe_plan. The compact plan identifies the source and selected field without
  exposing auxiliary body values. Use xss_send_planned_post with the planned probe
  value; it changes exactly one marked field inside the private captured request.
  Never copy CSRF tokens or other auxiliary fields into model-visible arguments.
  Each POST send and browser POST navigation needs its own one-call approval;
  never repeat a timed-out write. A reflected form POST uses xss_probe_plan,
  separate approved baseline/probe xss_browser_probe_post observations, then
  xss_verify_reflected. JSON POST browser document replay is unavailable; report
  REVIEW unless a separately observed safe GET display shows the stored value.
  For stored POST, use a baseline GET, xss_probe_plan in stored mode with the
  observed body template, one approved POST write, a follow-up GET,
  xss_browser_observe_stored_generic, and xss_verify_stored_generic. The display
  path must be repeat-safe and any test write needs an explicit restore approach.
  Never classify a POST response as DOM XSS only because its HTML lacks the marker.
