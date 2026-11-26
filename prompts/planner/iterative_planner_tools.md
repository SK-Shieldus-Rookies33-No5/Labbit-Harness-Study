Planner tool schemas: {{planner_tool_schemas}}

An empty capture_graph page is valid before workers have observed any traffic. If the graph
contains no new observations, use the objective and scoped target URLs to schedule an
appropriate worker to gather baseline evidence. Do not query the same empty graph again or
claim that an empty graph proves the target safe. Return the decision JSON for this round.
