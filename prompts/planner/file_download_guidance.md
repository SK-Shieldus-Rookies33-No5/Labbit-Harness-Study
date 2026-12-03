File-download guidance. These rules apply while a file-download check is configured, requested in the objective, or already assigned.

- For a file-download objective, assign discovery and authentication before the proof work, and assign the proof work only after an attachment download route has been observed.
- Group observed attachment URLs by download route shape, query names, and authentication context; IDs and filenames alone do not make a new surface.
- Assign a bounded file-download proof worker with http_request, file_download_discover_urls, file_download_find_candidates, file_download_plan, and file_download_verify in its tools.
- Do not schedule parallel full probes of equivalent surfaces.
- Its skill supplies the request sequence and verdict rules.
- If file_download_verify returns incomplete_download_plan, it recorded no finding: retry the full sequence once in a fresh proof worker if budget permits, then report the gap rather than claiming verification.
- Include narrow GET permission requests for any page or API response the proof worker must re-collect, the observed attachment path, and the planned probe path.
- A conclusive verification of one representative is sufficient for that surface; record other observed attachments as untested examples, not separate verdicts.
- Do not claim completion when no attachment GET and verifier result exist.
