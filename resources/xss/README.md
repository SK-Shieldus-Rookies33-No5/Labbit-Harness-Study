# XSS reference payload corpus

The local, untracked `reference_payloads.txt` is the exact, unmodified text attachment supplied by the operator for this project. It contains 667 nonempty lines and 654 distinct lines after exact-match deduplication (653 after trimming surrounding whitespace). Its original upstream source and license have not been established, so the corpus is not published with this repository.

This file is **reference material**, not an executable payload queue. It mixes HTML and JavaScript contexts, event handlers, encoded and malformed syntax, browser-specific historical techniques, interactive examples, external URLs, cookie-reading examples, placeholders, and non-payload notes. A literal `\xNN` sequence in this file is text unless a target-specific transformation is verified; no decoder should silently rewrite it before a request.

Automatic XSS checks must use separately reviewed templates that:

- match a measured reflection or DOM sink context;
- replace alert, prompt, confirmation, cookie access, and external delivery with a unique local `window.__xss_probe…` signal;
- declare whether browser interaction or frame observation is needed;
- have a controlled-browser execution test and an evidence-backed verifier;
- remain within the approved request, origin, path, and attempt limits.

The reference corpus should never be loaded wholesale by the scanner or treated as proof of a vulnerability merely because one of its strings appears in an HTTP response.
