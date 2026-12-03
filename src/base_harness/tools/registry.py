"""등록 시 정의를 검증하고 등록 순서대로 도구를 제공한다."""

import re
from collections.abc import Iterable, Mapping
from typing import Any

from jsonschema import Draft202012Validator

from base_harness.errors import ToolRegistrationError
from base_harness.types import REVIEW_TOOL_NAMES, CompactionPolicy, ToolSpec


class ToolRegistry:
    """중복 없는 도구 목록과 함수 스키마를 보관한다."""

    def __init__(self, *, allow_run_archive: bool = False) -> None:
        self._specs: dict[str, ToolSpec] = {}
        self._allow_run_archive = allow_run_archive

    def register(self, spec: ToolSpec) -> None:
        if spec.name.startswith("text_"):
            raise ToolRegistrationError("text_ namespace reserved for private supplied-text tools")
        if spec.name in REVIEW_TOOL_NAMES and not self._allow_run_archive:
            raise ToolRegistrationError("tool name reserved for run archive adapters")
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,63}", spec.name):
            raise ToolRegistrationError(f"invalid tool name: {spec.name!r}")
        if spec.name in self._specs:
            raise ToolRegistrationError(f"duplicate tool: {spec.name}")
        try:
            Draft202012Validator.check_schema(spec.parameters)
            if spec.parameters.get("type") != "object":
                raise ValueError("parameters must have type object")
            properties = spec.parameters.get("properties", {})
            for name in (*spec.url_params, *spec.path_params):
                if name not in properties:
                    raise ValueError(f"scope parameter {name!r} is not declared in properties")
        except Exception as exc:
            raise ToolRegistrationError(f"invalid schema for {spec.name}: {exc}") from exc
        self._specs[spec.name] = spec

    def register_all(self, specs: Iterable[ToolSpec]) -> None:
        for spec in specs:
            self.register(spec)

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def names(self) -> list[str]:
        return list(self._specs)

    def schemas(self) -> list[dict[str, Any]]:
        return [spec.function_schema() for spec in self._specs.values()]

    def compaction_policies(self) -> Mapping[str, CompactionPolicy]:
        """Non-standard context compaction policies by tool name (never model-visible)."""
        return {
            name: spec.compaction
            for name, spec in self._specs.items()
            if spec.compaction.mode != "standard"
        }
