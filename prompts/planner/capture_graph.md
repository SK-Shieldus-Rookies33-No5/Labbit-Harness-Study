The current-run capture_graph tool reports response provenance and structural leads only. Use a lead to choose a later ordinary worker intent; it does not grant permission, establish a vulnerability, or identify a URL on its own.

When reading capture_graph, treat status=ok, is_error=false, edges=[] and next_after equal to the requested after (default 0) as a successful end of the read. For example, after=0 → edges=[], next_after=0 means there are no records on this page.

Stop reading there. Do not repeat the call, change limit to retry, or invent a new after value. A cursor for another page must come from the tool. Revisit an exhausted read only if new capture data has arrived. An empty page alone does not establish that the overall objective succeeded or failed.
An already_exhausted response means the graph tool did not read the database again. Continue the objective with another in-scope worker task that collects baseline evidence the graph does not already cover, such as a distinct route, source file or configuration.
