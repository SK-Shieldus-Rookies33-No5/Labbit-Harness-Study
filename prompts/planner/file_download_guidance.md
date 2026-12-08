File-download guidance. These rules apply while a file-download check is configured, requested in the objective, or already assigned.

- For a file-download objective, assign discovery and authentication before the proof work, and assign the proof work only after an attachment download route has been observed.
- Group observed attachment URLs by download route shape, query names, and authentication context; IDs and filenames alone do not make a new surface.
- Assign a bounded file-download proof worker using the file-download proof profile, which supplies the file-download verification tools.
- Do not schedule parallel full probes of equivalent surfaces.
- Its skill supplies the request sequence and verdict rules.
- If file_download_verify returns incomplete_download_plan, it recorded no finding: retry the full sequence once in a fresh proof worker if budget permits, then report the gap rather than claiming verification.
- Include narrow GET permission requests for any page or API response the proof worker must re-collect, the observed attachment path, and the planned probe path.
- Size the attachment-path GET approval for the whole proof before dispatch: with a configured traversal target, one selector needs max_depth + 5 GET calls on that path (9 at the default max_depth 4), counting the re-collected attachment GET. A smaller approval cannot produce a verifiable sequence.
- A conclusive verification of one representative is sufficient for that surface; record other observed attachments as untested examples, not separate verdicts.
- Do not claim completion when no attachment GET and verifier result exist.
