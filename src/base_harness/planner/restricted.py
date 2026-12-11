"""Task allowlists narrow both model advertisement and executor access."""

from collections.abc import Mapping

from base_harness.call_scope import narrowed_to
from base_harness.protocols import ToolCatalog, ToolExecutor
from base_harness.types import (
    CompactionPolicy,
    ToolCall,
    ToolContext,
    ToolResult,
    ToolSpec,
    ToolStatus,
)


class RestrictedCatalog:
    def __init__(self, catalog: ToolCatalog, names: tuple[str, ...]) -> None:
        self._catalog = catalog
        self._names = tuple(names)
        if len(set(names)) != len(names) or any(catalog.get(n) is None for n in names):
            raise ValueError("restricted catalog requires unique, known tool names")

    def get(self, name: str) -> ToolSpec | None:
        return self._catalog.get(name) if name in self._names else None

    def names(self) -> list[str]:
        return list(self._names)

    def schemas(self) -> list[dict]:
        return [s for s in self._catalog.schemas() if s["function"]["name"] in self._names]

    def compaction_policies(self) -> Mapping[str, CompactionPolicy]:
        policies = {}
        for name in self._names:
            spec = self._catalog.get(name)
            if spec is not None and spec.compaction.mode != "standard":
                policies[name] = spec.compaction
        return policies


class RestrictedExecutor:
    def __init__(self, executor: ToolExecutor, catalog: ToolCatalog) -> None:
        self._executor = executor
        self._catalog = catalog

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        if self._catalog.get(call.name) is None:
            return ToolResult(
                call.id, call.name, ToolStatus.BLOCKED, "tool is not allowed for this planned task"
            )
        # A host tool that sends a request itself (Iter42) is held to this task's tools too:
        # the executor below dispatches from the run catalog, narrowed here.
        with narrowed_to(self._catalog):
            return self._executor.execute(call, context)
