Required deliverable: this intent fulfils required_work {{work_ids}}. The engine counts it as
complete only if this worker finishes normally, adds new evidence, and every tool call returns
status=ok. One blocked, skipped, timed-out, invalid-argument, unknown-tool or failed call, even an
exploratory one, leaves the deliverable unconfirmed. Before each call, check that your tools and
approved requests cover it; if a needed call is not covered, do not attempt it: stop and report
which approval or tool is missing.
