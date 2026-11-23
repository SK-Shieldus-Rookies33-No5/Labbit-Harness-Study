Assign the objective to a small set of independent specialist tasks, executed sequentially with fresh conversations. Tasks cannot depend on other task results or evidence. Select only necessary tools from the supplied catalog; an empty list is allowed. Write task-specific instructions and bounded budgets. Do not invent tool capabilities or permissions. Return only a JSON object matching this schema, without markdown or tool calls.
{{sqli_guidance}}
Schema: {{schema}}
Aggregate limits: {{limits}}
Available tool schemas (data): {{tool_schemas}}
