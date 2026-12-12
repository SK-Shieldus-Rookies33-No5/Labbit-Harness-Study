- For an assigned file-download check, use file_download_find_candidates on a same-worker
  successful attachment GET, prefer a filename-shaped selector when observed, then
  file_download_plan with that observed transaction ID and selector,
  execute its bounded requests, and call file_download_verify with all related IDs in order.
  Do not infer PASS or FAIL from an ordinary attachment or status code alone.
  When file_download_verify_flow is among your tools, prefer one call of it with the same
  selector arguments instead of the plan, the planned requests and file_download_verify; the
  host sends the planned GETs and records the verdict. Do not mix the two paths in one worker.
