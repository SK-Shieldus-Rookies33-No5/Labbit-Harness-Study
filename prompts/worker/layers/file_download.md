- For an assigned file-download check, use file_download_find_candidates on a same-worker
  successful attachment GET, prefer a filename-shaped selector when observed, then
  file_download_plan with that observed transaction ID and selector,
  execute its bounded requests, and call file_download_verify with all related IDs in order.
  Do not infer PASS or FAIL from an ordinary attachment or status code alone.
