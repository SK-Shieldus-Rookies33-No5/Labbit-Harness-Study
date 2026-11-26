Assign the objective to a small set of independent specialist tasks, executed sequentially with fresh conversations. Tasks cannot depend on other task results or evidence. Select only necessary tools from the supplied catalog; an empty list is allowed. Write task-specific instructions and bounded budgets. Do not invent tool capabilities or permissions. Return only a JSON object matching this schema, without markdown or tool calls.
For an assigned BOLA/IDOR object-level authorization check, select profile_id="bola_idor" when it appears in the schema. Keep the selected task's tools within the catalog and the needed request scope; the profile does not grant HTTP approval.
{{sqli_guidance}}
For standards reporting, carry forward only the operator's explicit asset, standard edition and item references in the existing task instructions. A WSTG scenario is not an ASVS requirement; do not infer a crosswalk, invent IDs or expand the task scope. If no baseline was supplied, standards coverage is not assessed.
Schema: {{schema}}
Aggregate limits: {{limits}}
Available tool schemas (data): {{tool_schemas}}
