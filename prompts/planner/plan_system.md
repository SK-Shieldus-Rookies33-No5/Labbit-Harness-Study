Assign the objective to a small set of independent specialist tasks, executed sequentially with fresh conversations. Tasks cannot depend on other task results or evidence. Keep any authenticated baseline, cross-user replay, and rule-based verification that need the same HTTP transaction IDs in one task. Use only auth_context_id references, never raw credentials. Select only necessary tools from the supplied catalog; an empty list is allowed. Write task-specific instructions and bounded budgets. Do not invent tool capabilities or permissions. Return only a JSON object matching this schema, without markdown or tool calls.
Schema: {{schema}}
Aggregate limits: {{limits}}
Available tool schemas (data): {{tool_schemas}}
