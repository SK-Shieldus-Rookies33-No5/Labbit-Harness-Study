Required deliverable: this intent fulfils required_work {{work_ids}}. The engine counts it as
complete only if this worker finishes normally, adds new evidence, and every tool call returns
status=ok. One blocked, skipped, timed-out or failed call, even an exploratory one, leaves the
deliverable unconfirmed. The only exception is an invalid-argument call that the harness
rejected before running it: a later status=ok call of the same tool in this worker recovers it,
so fix the arguments and call that tool again. An unknown-tool call cannot be recovered this
way, because a name outside your tool list never returns status=ok in this worker. Before each call, check that your
tools and approved requests cover it; if a needed call is not covered, do not attempt it: stop
and report which approval or tool is missing.
