"""Finite, offline supplied-text operations. Manifests configure, never implement, code."""

import re
from collections.abc import Callable, Mapping
from copy import deepcopy
from dataclasses import dataclass, replace
from difflib import unified_diff
from types import MappingProxyType

from jsonschema import Draft202012Validator

from base_harness.types import REVIEW_TOOL_NAMES, ToolResult, ToolSpec, ToolStatus

_TRUNCATED = "\n[truncated: incomplete text tool output]"


def _line_diff(inputs, options):
    lines = unified_diff(
        inputs["before"].split("\n"),
        inputs["after"].split("\n"),
        fromfile="before",
        tofile="after",
        lineterm="",
        n=options["context_lines"],
    )
    return "\n".join(lines) or "No textual changes."


@dataclass(frozen=True, slots=True)
class Primitive:
    inputs: tuple[str, ...]
    input_cap: int
    # Required integer options with inclusive bounds.
    options: Mapping[str, tuple[int, int]]
    run: Callable[[Mapping[str, str], Mapping[str, int]], str]

    def schema(self, cap: int):
        return {
            "type": "object",
            "additionalProperties": False,
            "properties": {key: {"type": "string", "maxLength": cap} for key in self.inputs},
            "required": list(self.inputs),
        }


PRIMITIVES = MappingProxyType(
    {
        "line_diff": Primitive(
            ("before", "after"),
            8192,
            MappingProxyType({"context_lines": (0, 10)}),
            _line_diff,
        ),
    }
)


@dataclass(frozen=True, slots=True)
class TextTool:
    id: str
    description: str
    primitive: Primitive
    options: Mapping[str, int]
    input_max_chars: int
    eligible_profiles: tuple[str, ...]

    @classmethod
    def parse(cls, data):
        fields = {
            "schema_version",
            "id",
            "description",
            "operation",
            "options",
            "input_max_chars",
            "eligible_profiles",
        }
        if not isinstance(data, dict) or set(data) != fields:
            raise ValueError("expected exact text tool manifest fields")
        version, name, desc = data["schema_version"], data["id"], data["description"]
        if type(version) is not int or version != 1:
            raise ValueError("unsupported schema_version")
        if not isinstance(name, str) or not re.fullmatch(r"text_[a-z0-9_]{1,40}", name):
            raise ValueError("invalid text tool id")
        if name in REVIEW_TOOL_NAMES:
            raise ValueError("reserved tool id")
        if (
            not isinstance(desc, str)
            or not 1 <= len(desc) <= 200
            or not desc.isprintable()
            or not desc.strip()
        ):
            raise ValueError("invalid text tool description")
        op = data["operation"]
        if not isinstance(op, str) or op not in PRIMITIVES:
            raise ValueError("unknown text operation")
        primitive = PRIMITIVES[op]
        options = data["options"]
        if (
            not isinstance(options, dict)
            or options.keys() != primitive.options.keys()
            or any(
                type(options[k]) is not int or not lo <= options[k] <= hi
                for k, (lo, hi) in primitive.options.items()
            )
        ):
            raise ValueError("invalid operation options")
        cap = data["input_max_chars"]
        if type(cap) is not int or not 1 <= cap <= primitive.input_cap:
            raise ValueError("invalid input_max_chars")
        ids = data["eligible_profiles"]
        if (
            not isinstance(ids, list)
            or not ids
            or any(not isinstance(i, str) for i in ids)
            or len(set(ids)) != len(ids)
        ):
            raise ValueError("invalid eligible_profiles")
        return cls(name, desc, primitive, MappingProxyType(dict(options)), cap, tuple(ids))

    def spec(self):
        def handler(inputs, _context):
            output = self.primitive.run(inputs, self.options)
            if not isinstance(output, str):
                raise ValueError("invalid primitive output")
            return output

        return ToolSpec(
            self.id, self.description, self.primitive.schema(self.input_max_chars), handler
        )


class PrivateTextCatalog:
    """Built for one task, with no public registration interface."""

    def __init__(self, tools: tuple[TextTool, ...]):
        specs = {}
        for tool in tools:
            spec = tool.spec()
            if (
                not isinstance(spec, ToolSpec)
                or spec.name != tool.id
                or not callable(spec.handler)
                or spec.mutating
                or spec.url_params
                or spec.path_params
                or spec.parameters != tool.primitive.schema(tool.input_max_chars)
            ):
                raise ValueError("invalid private supplied-text spec")
            Draft202012Validator.check_schema(spec.parameters)
            specs[tool.id] = spec
        self._specs = MappingProxyType(specs)

    def get(self, name):
        return self._specs.get(name)

    def names(self):
        return list(self._specs)

    def schemas(self):
        # Worker/model adapters receive their own JSON objects, not executor validation state.
        return [deepcopy(spec.function_schema()) for spec in self._specs.values()]

    @staticmethod
    def limit_output(result: ToolResult, cap: int | None) -> ToolResult:
        """Only explicitly limited diffs are shortened; schema-bounded operands bound the rest."""
        if cap is None or len(result.content) <= cap:
            return result
        if cap < len(_TRUNCATED):
            return replace(
                result,
                status=ToolStatus.ERROR,
                truncated=True,
                content="Incomplete text tool output: limit too small for notice.",
            )
        return replace(
            result, truncated=True, content=result.content[: cap - len(_TRUNCATED)] + _TRUNCATED
        )
