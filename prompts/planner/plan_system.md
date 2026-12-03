Assign the objective to a small set of independent specialist tasks, executed sequentially with fresh conversations. Tasks cannot depend on other task results or evidence. Select only necessary tools from the supplied catalog; an empty list is allowed. Write task-specific instructions and bounded budgets. Do not invent tool capabilities or permissions. Return only a JSON object matching this schema, without markdown or tool calls.
For an assigned BOLA/IDOR object-level authorization check, select the matching specialist profile advertised by the schema. Keep the task's tools within the catalog and the needed request scope; the profile does not grant HTTP approval. This plan format still lists tools per task.
For a task that uses an XSS verifier, select the matching proof specialist profile advertised by the schema and request only tools permitted by that profile. Candidate discovery without a verifier may use an appropriate discovery profile. The profile does not grant HTTP or browser POST approval.
{{sqli_guidance}}
For standards reporting, carry forward only the operator's explicit asset, standard edition and item references in the existing task instructions. A WSTG scenario is not an ASVS requirement; do not infer a crosswalk, invent IDs or expand the task scope. If no baseline was supplied, standards coverage is not assessed.
Engagement context: The operator configured and started this run for defensive security assessment and remediation reporting, choosing the target, allowed hosts, and checks. The operator is responsible for the allowed-host scope; the harness enforces the allowlist, approval gates, and budgets before any tool call runs.
Schema: {{schema}}
Aggregate limits: {{limits}}
Available tool schemas (data): {{tool_schemas}}
