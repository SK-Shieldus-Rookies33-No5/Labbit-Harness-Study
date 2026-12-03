"""Concrete local Skill ToolSpec adapter composing configured ToolSpecs.

Trust contract
--------------
Skill instructions are trusted harness assets; composed tool output is untrusted target data.
The agent loop places every tool-channel result inside an ``UNTRUSTED_TOOL_OUTPUT`` fence, so
anything this adapter returns from a ToolSpec handler is read by the model as data, never as
instructions. Mixing the two in one payload would either demote the skill text to "data the
model must not follow" or dress target output up as skill guidance (trust inversion).

Therefore:

* No ToolSpec handler produced here ever carries the skill instruction text. Handler payloads
  carry only a ``harness_skill_guidance`` *reference* (skill name, digest, size, truncation,
  ``delivery="system_prompt"``) so the model can tell which skill applies without the text being
  re-delivered through the untrusted channel.
* Target output is isolated from harness metadata: wrapped tools return it under
  ``untrusted_output``; execute/pipeline modes return per-step tool results under
  ``steps[*].content`` (every step record is untrusted tool output).
* Callers obtain the trusted text with :meth:`SkillAdapter.system_guidance` and place
  :meth:`SkillGuidance.as_system_block` in the system prompt, outside any fence.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Lock
from typing import Any

from base_harness.config import ToolLimits
from base_harness.errors import ToolRegistrationError
from base_harness.protocols import PolicyGuard, ToolExecutor
from base_harness.tools.executor import DefaultToolExecutor
from base_harness.tools.registry import ToolRegistry
from base_harness.types import (
    Finding,
    PolicyDecision,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolResult,
    ToolSpec,
    ToolStatus,
    redact_event_data,
)

from .shell import _truncate_text, _validate_positive_float, _validate_tool_name


def _parse_frontmatter(raw: str) -> tuple[dict[str, Any], str]:
    lines = raw.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, raw.strip()
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, raw.strip()

    meta: dict[str, Any] = {}
    current_list_key: str | None = None
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_list_key is not None:
            meta.setdefault(current_list_key, []).append(stripped[2:].strip().strip("'\""))
            continue
        current_list_key = None
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if not val:
            meta[key] = []
            current_list_key = key
        elif val.startswith("[") and val.endswith("]"):
            items = [item.strip().strip("'\"") for item in val[1:-1].split(",")]
            meta[key] = [item for item in items if item]
        else:
            meta[key] = val.strip("'\"")
    body = "\n".join(lines[end_idx + 1 :]).strip()
    return meta, body


class _AllowUnscopedReadOnlyGuard:
    """Internal guard allowed only when all composed ToolSpecs are non-mutating and unscoped."""

    def check(self, spec: ToolSpec, arguments: dict[str, Any]) -> PolicyDecision:
        if spec.mutating or spec.url_params or spec.path_params:
            return PolicyDecision.deny(
                "skill_guard",
                f"tool {spec.name!r} requires an explicit PolicyGuard",
            )
        return PolicyDecision.allow()


class _DeadlineCatalog:
    """Catalog wrapper capping each tool's timeout_s to the remaining skill deadline."""

    def __init__(self, base: ToolRegistry, max_timeout_s: float) -> None:
        self._base = base
        self._max_timeout_s = max_timeout_s

    def get(self, name: str) -> ToolSpec | None:
        spec = self._base.get(name)
        if spec is None:
            return None
        capped = (
            min(spec.timeout_s, self._max_timeout_s)
            if spec.timeout_s is not None
            else self._max_timeout_s
        )
        return replace(spec, timeout_s=capped)

    def names(self) -> list[str]:
        return self._base.names()

    def schemas(self) -> list[dict[str, Any]]:
        return self._base.schemas()


@dataclass(frozen=True, slots=True)
class SkillDefinition:
    """Validated local skill definition with concrete instructions and optional tool allowlist."""

    name: str
    description: str
    instructions: str
    source_path: Path | None = None
    allowed_tools: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_tool_name(self.name, label="skill name")
        if not isinstance(self.description, str):
            raise ToolRegistrationError("skill description must be a string")
        if not isinstance(self.instructions, str) or not self.instructions.strip():
            raise ToolRegistrationError("skill instructions must be a non-empty string")
        object.__setattr__(self, "description", self.description.strip())
        object.__setattr__(self, "instructions", self.instructions.strip())

        seen: set[str] = set()
        normalized_tools: list[str] = []
        for tool_name in self.allowed_tools:
            _validate_tool_name(tool_name, label="skill allowed_tools entry")
            if tool_name in seen:
                raise ToolRegistrationError(f"duplicate tool in skill allowed_tools: {tool_name!r}")
            seen.add(tool_name)
            normalized_tools.append(tool_name)
        object.__setattr__(self, "allowed_tools", tuple(normalized_tools))

        if self.source_path is not None and not isinstance(self.source_path, Path):
            object.__setattr__(self, "source_path", Path(self.source_path))

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        skill_root: str | Path,
        name: str = "",
        description: str = "",
        max_bytes: int = 32_768,
    ) -> SkillDefinition:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ToolRegistrationError("max_bytes must be a positive integer")
        resolved_root = Path(skill_root).expanduser().resolve()
        if not resolved_root.is_dir():
            raise ToolRegistrationError(
                f"skill_root is not an existing directory: {resolved_root}"
            )
        resolved_path = Path(path).expanduser().resolve()
        if not resolved_path.is_relative_to(resolved_root):
            raise ToolRegistrationError(
                f"skill file {resolved_path} escapes skill_root {resolved_root}"
            )
        if not resolved_path.is_file():
            raise ToolRegistrationError(f"skill file does not exist: {resolved_path}")

        with resolved_path.open("rb") as handle:
            raw_bytes = handle.read(max_bytes + 1)
        if not raw_bytes:
            raise ToolRegistrationError(f"skill file is empty: {resolved_path}")
        if len(raw_bytes) > max_bytes:
            raise ToolRegistrationError(
                f"skill file exceeds max_bytes={max_bytes}: {resolved_path}"
            )

        text = raw_bytes.decode("utf-8", errors="replace")
        meta, body = _parse_frontmatter(text)
        if not body:
            raise ToolRegistrationError(
                f"skill file has no concrete instructions body: {resolved_path}"
            )

        raw_name = name or meta.get("name") or (
            resolved_path.parent.name if resolved_path.name == "SKILL.md" else resolved_path.stem
        )
        raw_desc = description or meta.get("description") or f"Local skill {raw_name}"
        if not isinstance(raw_desc, str):
            raise ToolRegistrationError("skill frontmatter description must be a string")

        raw_allowed = meta.get("allowed_tools", ())
        if isinstance(raw_allowed, str):
            allowed = tuple(part.strip() for part in raw_allowed.split(",") if part.strip())
        elif isinstance(raw_allowed, (list, tuple)):
            allowed = tuple(str(item).strip() for item in raw_allowed if str(item).strip())
        else:
            raise ToolRegistrationError("skill frontmatter allowed_tools must be a list or string")

        return cls(
            name=str(raw_name),
            description=raw_desc,
            instructions=body,
            source_path=resolved_path,
            allowed_tools=allowed,
        )

    @classmethod
    def from_directory(
        cls,
        directory: str | Path,
        *,
        skill_root: str | Path,
        filename: str = "SKILL.md",
        max_bytes: int = 32_768,
    ) -> SkillDefinition:
        if (
            not isinstance(filename, str)
            or not filename.strip()
            or "/" in filename
            or "\\" in filename
        ):
            raise ToolRegistrationError(f"invalid skill filename: {filename!r}")
        return cls.from_file(
            Path(directory) / filename,
            skill_root=skill_root,
            max_bytes=max_bytes,
        )


GUIDANCE_DELIVERY = "system_prompt"
"""The only channel through which skill instruction text may reach the model."""


@dataclass(frozen=True, slots=True)
class SkillGuidance:
    """Trusted, bounded skill instruction text for the system prompt (never the tool channel)."""

    skill: str
    text: str
    truncated: bool
    sha256: str
    source_path: str = ""

    def as_system_block(self) -> str:
        """Render the guidance for appending to a system prompt, outside any untrusted fence."""
        return f"## Skill: {self.skill}\n\n{self.text}"

    def reference(self) -> dict[str, Any]:
        """Text-free reference safe to embed in tool payloads (which are fenced as untrusted)."""
        return {
            "skill": self.skill,
            "delivery": GUIDANCE_DELIVERY,
            "sha256": self.sha256,
            "chars": len(self.text),
            "truncated": self.truncated,
        }


def _block_label(decision: PolicyDecision) -> str:
    """Match DefaultToolExecutor: ``rule:code`` when a structured block code is present."""
    return f"{decision.rule}:{decision.code}" if decision.code else decision.rule


class SkillAdapter:
    """Composes local SkillDefinition instructions with configured ToolSpecs via executor/guard.

    Skill instruction text is exposed only through :meth:`system_guidance`; ToolSpec handlers
    return target output (``untrusted_output`` / ``steps[*].content``) with a text-free
    guidance reference.
    """

    def __init__(
        self,
        skill: SkillDefinition,
        *,
        tools: Sequence[ToolSpec],
        guard: PolicyGuard | None = None,
        executor: ToolExecutor | None = None,
        limits: ToolLimits | None = None,
        max_steps: int = 4,
        max_instruction_chars: int = 8_000,
        max_output_chars: int = 16_000,
        timeout_s: float | None = None,
        tool_name: str = "",
        mutating: bool | None = None,
    ) -> None:
        if not isinstance(skill, SkillDefinition):
            raise ToolRegistrationError("skill must be a SkillDefinition")
        if not tools:
            raise ToolRegistrationError("SkillAdapter requires at least one ToolSpec")

        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
            raise ToolRegistrationError("max_steps must be >= 1")
        if (
            isinstance(max_instruction_chars, bool)
            or not isinstance(max_instruction_chars, int)
            or max_instruction_chars < 1
        ):
            raise ToolRegistrationError("max_instruction_chars must be >= 1")
        if (
            isinstance(max_output_chars, bool)
            or not isinstance(max_output_chars, int)
            or max_output_chars < 1
        ):
            raise ToolRegistrationError("max_output_chars must be >= 1")
        if timeout_s is not None:
            _validate_positive_float(timeout_s, label="timeout_s")

        registry = ToolRegistry()
        for spec in tools:
            if not isinstance(spec, ToolSpec):
                raise ToolRegistrationError("tools entries must be ToolSpec")
            registry.register(spec)

        bound_names = set(registry.names())
        if skill.allowed_tools:
            allowed_set = set(skill.allowed_tools)
            if bound_names != allowed_set:
                missing = sorted(allowed_set - bound_names)
                extra = sorted(bound_names - allowed_set)
                raise ToolRegistrationError(
                    "bound tools do not match skill allowed_tools "
                    f"(missing={missing}, extra={extra})"
                )

        requires_guard = any(
            spec.mutating or spec.url_params or spec.path_params
            for spec in (registry.get(name) for name in registry.names())
            if spec is not None
        )
        effective_limits = limits or ToolLimits(max_output_chars=max_output_chars)
        if executor is None:
            if requires_guard and guard is None:
                raise ToolRegistrationError(
                    "guard or executor is required when composing tools with "
                    "url_params, path_params, or mutating=True"
                )
            effective_guard: PolicyGuard = guard or _AllowUnscopedReadOnlyGuard()
            effective_executor: ToolExecutor = DefaultToolExecutor(
                registry, effective_guard, effective_limits
            )
            extra_guard: PolicyGuard | None = None
            owns_executor = True
        else:
            effective_guard = guard or _AllowUnscopedReadOnlyGuard()
            effective_executor = executor
            extra_guard = guard
            owns_executor = False

        resolved_tool_name = tool_name or f"skill_{skill.name}"
        _validate_tool_name(resolved_tool_name, label="skill tool_name")

        self._skill = skill
        self._registry = registry
        self._limits = effective_limits
        self._guard = effective_guard
        self._owns_executor = owns_executor
        self._executor = effective_executor
        self._extra_guard = extra_guard
        self._max_steps = max_steps
        self._max_instruction_chars = max_instruction_chars
        self._max_output_chars = max_output_chars
        self._timeout_s = float(timeout_s) if timeout_s is not None else None
        self._tool_name = resolved_tool_name
        self._mutating = False if mutating is None else bool(mutating)
        self._lock = Lock()
        self._closed = False
        guidance_text, guidance_truncated = _truncate_text(
            skill.instructions, max_instruction_chars
        )
        self._guidance = SkillGuidance(
            skill=skill.name,
            text=guidance_text,
            truncated=guidance_truncated,
            sha256=hashlib.sha256(skill.instructions.encode("utf-8")).hexdigest(),
            source_path=str(skill.source_path) if skill.source_path else "",
        )

    @property
    def skill(self) -> SkillDefinition:
        return self._skill

    @property
    def tool_names(self) -> tuple[str, ...]:
        return tuple(self._registry.names())

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def __enter__(self) -> SkillAdapter:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True

    def system_guidance(self) -> SkillGuidance:
        """Return the trusted, bounded skill instructions for the system prompt.

        This is the only accessor for skill instruction text. Do not forward it through a
        ToolSpec handler: tool results are fenced as untrusted data by the agent loop.
        """
        return self._guidance

    def _guidance_reference(self) -> dict[str, Any]:
        return self.system_guidance().reference()

    def _serialize_payload(self, payload: dict[str, Any]) -> str:
        safe = redact_event_data(payload, max_str_chars=max(400, self._max_output_chars))
        encoded = json.dumps(safe, ensure_ascii=False)
        if len(encoded) <= self._max_output_chars:
            return encoded
        if "untrusted_output" in safe and isinstance(safe["untrusted_output"], str):
            safe["untrusted_output"], truncated = _truncate_text(
                safe["untrusted_output"], max(64, self._max_output_chars // 2)
            )
            safe["untrusted_output_truncated"] = truncated
        if "steps" in safe and isinstance(safe["steps"], list):
            budget = max(64, self._max_output_chars // max(1, len(safe["steps"]) * 2))
            for item in safe["steps"]:
                if isinstance(item, dict) and isinstance(item.get("content"), str):
                    item["content"], truncated = _truncate_text(item["content"], budget)
                    item["truncated"] = item.get("truncated", False) or truncated
        encoded = json.dumps(safe, ensure_ascii=False)
        if len(encoded) <= self._max_output_chars:
            return encoded
        bounded, _ = _truncate_text(encoded, self._max_output_chars)
        return bounded

    def _run_step(
        self,
        *,
        step_index: int,
        tool_name: str,
        step_args: Mapping[str, Any],
        context: ToolContext,
        evidence_ids: frozenset[str],
        remaining_s: float,
    ) -> ToolResult:
        call_id = f"{context.call_id}.step.{step_index}"
        spec = self._registry.get(tool_name)
        if spec is None:
            return ToolResult(
                call_id,
                tool_name,
                ToolStatus.UNKNOWN_TOOL,
                f"available tools: {', '.join(self._registry.names())}",
            )
        args_dict = dict(step_args)
        if self._extra_guard is not None:
            decision = self._extra_guard.check(spec, args_dict)
            if not decision.allowed:
                return ToolResult(
                    call_id,
                    tool_name,
                    ToolStatus.BLOCKED,
                    f"blocked by policy [{_block_label(decision)}]: {decision.reason}",
                )
        step_context = ToolContext(
            run_id=context.run_id,
            call_id=call_id,
            evidence_ids=evidence_ids,
            timeout_s=remaining_s,
        )
        if self._owns_executor:
            step_limits = replace(
                self._limits, timeout_s=min(self._limits.timeout_s, remaining_s)
            )
            step_executor = DefaultToolExecutor(
                _DeadlineCatalog(self._registry, remaining_s),
                self._guard,
                step_limits,
            )
            return step_executor.execute(ToolCall(call_id, tool_name, args_dict), step_context)
        return self._executor.execute(ToolCall(call_id, tool_name, args_dict), step_context)

    def _compute_deadline(self, context: ToolContext) -> float:
        budgets: list[float] = []
        if self._timeout_s is not None:
            budgets.append(self._timeout_s)
        if context.timeout_s > 0:
            budgets.append(float(context.timeout_s))
        budget_s = min(budgets) if budgets else self._limits.timeout_s
        return time.monotonic() + budget_s

    def _handle(self, arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        if self.closed:
            return ToolOutput("skill adapter is closed", is_error=True)

        mode = arguments.get("mode", "execute")
        guidance_ref = self._guidance_reference()

        if mode == "instructions":
            # Catalog only: the instruction text itself is delivered via system_guidance().
            tools_info = []
            for name in self._registry.names():
                spec = self._registry.get(name)
                if spec is not None:
                    tools_info.append(
                        {
                            "name": spec.name,
                            "description": spec.description,
                            "mutating": spec.mutating,
                            "url_params": list(spec.url_params),
                            "path_params": list(spec.path_params),
                            "parameters": dict(spec.parameters),
                        }
                    )
            payload = {
                "skill": self._skill.name,
                "mode": "instructions",
                "description": self._skill.description,
                "source_path": str(self._skill.source_path) if self._skill.source_path else "",
                "harness_skill_guidance": guidance_ref,
                "available_tools": tools_info,
            }
            return ToolOutput(self._serialize_payload(payload))

        if mode == "execute":
            target_tool = arguments.get("tool")
            if not target_tool:
                names = self._registry.names()
                if len(names) == 1:
                    target_tool = names[0]
                else:
                    return ToolOutput(
                        "tool is required in execute mode when skill binds multiple tools",
                        is_error=True,
                    )
            step_args = arguments.get("arguments", {})
            if not isinstance(step_args, Mapping):
                return ToolOutput("arguments must be an object", is_error=True)
            steps_input: list[dict[str, Any]] = [{"tool": target_tool, "arguments": step_args}]
        elif mode == "pipeline":
            raw_steps = arguments.get("steps")
            if not isinstance(raw_steps, list) or not raw_steps:
                return ToolOutput("steps must be a non-empty array in pipeline mode", is_error=True)
            if len(raw_steps) > self._max_steps:
                return ToolOutput(
                    f"pipeline steps count {len(raw_steps)} exceeds max_steps={self._max_steps}",
                    is_error=True,
                )
            steps_input = raw_steps
        else:
            return ToolOutput(f"unsupported skill mode: {mode!r}", is_error=True)

        deadline = self._compute_deadline(context)
        evidence_ids = set(context.evidence_ids)
        step_records: list[dict[str, Any]] = []
        findings: list[Finding] = []
        failed = False
        synthetic = False

        for idx, step in enumerate(steps_input, start=1):
            if self.closed:
                return ToolOutput("skill adapter was closed during execution", is_error=True)
            step_tool = step.get("tool")
            step_args = step.get("arguments", {})
            if not isinstance(step_tool, str) or not isinstance(step_args, Mapping):
                return ToolOutput(
                    "each step requires string tool and object arguments", is_error=True
                )
            remaining_s = deadline - time.monotonic()
            if remaining_s <= 0:
                step_records.append(
                    {
                        "call_id": f"{context.call_id}.step.{idx}",
                        "tool": step_tool,
                        "status": ToolStatus.TIMEOUT.value,
                        "content": f"skill deadline exceeded before step {idx} could start",
                        "truncated": False,
                        "approval_ref": "",
                        "duration_ms": 0,
                    }
                )
                failed = True
                break
            result = self._run_step(
                step_index=idx,
                tool_name=step_tool,
                step_args=step_args,
                context=context,
                evidence_ids=frozenset(evidence_ids),
                remaining_s=remaining_s,
            )
            step_records.append(
                {
                    "call_id": result.call_id,
                    "tool": result.name,
                    "status": result.status.value,
                    "content": result.content,
                    "truncated": result.truncated,
                    "approval_ref": result.approval_ref,
                    "duration_ms": result.duration_ms,
                }
            )
            if result.findings:
                findings.extend(result.findings)
            if not result.ok:
                failed = True
                break
            if result.synthetic:
                synthetic = True
            else:
                evidence_ids.add(result.call_id)

        payload = {
            "skill": self._skill.name,
            "mode": mode,
            "source_path": str(self._skill.source_path) if self._skill.source_path else "",
            "harness_skill_guidance": guidance_ref,
            "steps": step_records,
            "completed_steps": sum(
                1 for item in step_records if item["status"] == ToolStatus.OK.value
            ),
        }
        return ToolOutput(
            self._serialize_payload(payload),
            findings=tuple(findings),
            is_error=failed,
            synthetic=synthetic,
        )

    def as_tool_spec(self) -> ToolSpec:
        tool_enum = self._registry.names()
        spec_timeout = (self._timeout_s + 0.1) if self._timeout_s is not None else None
        return ToolSpec(
            name=self._tool_name,
            description=(
                f"{self._skill.description} "
                f"(Skill '{self._skill.name}' composing {', '.join(tool_enum)})."
            ).strip(),
            parameters={
                "type": "object",
                "properties": {
                    "mode": {
                        "type": "string",
                        "enum": ["instructions", "execute", "pipeline"],
                        "default": "execute",
                    },
                    "tool": {
                        "type": "string",
                        "enum": tool_enum,
                    },
                    "arguments": {
                        "type": "object",
                        "default": {},
                    },
                    "steps": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": self._max_steps,
                        "items": {
                            "type": "object",
                            "properties": {
                                "tool": {"type": "string", "enum": tool_enum},
                                "arguments": {"type": "object", "default": {}},
                            },
                            "required": ["tool"],
                            "additionalProperties": False,
                        },
                    },
                },
                "additionalProperties": False,
            },
            handler=self._handle,
            mutating=self._mutating,
            timeout_s=spec_timeout,
        )

    def wrapped_tool_specs(self, *, prefix: str = "") -> tuple[ToolSpec, ...]:
        """Expose each composed ToolSpec individually under the skill's name.

        The wrapped result isolates the composed tool's content under ``untrusted_output`` and
        carries only a text-free ``harness_skill_guidance`` reference; deliver the instruction
        text itself through :meth:`system_guidance`.
        """
        wrapped: list[ToolSpec] = []
        for name in self._registry.names():
            spec = self._registry.get(name)
            if spec is None:
                continue
            wrapped_name = f"{prefix}{spec.name}"
            _validate_tool_name(wrapped_name, label="wrapped skill tool name")

            def _make_handler(bound_spec: ToolSpec):
                def _wrapped_handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
                    if self.closed:
                        return ToolOutput("skill adapter is closed", is_error=True)
                    raw_out = bound_spec.handler(arguments, context)
                    output = (
                        raw_out if isinstance(raw_out, ToolOutput) else ToolOutput(str(raw_out))
                    )
                    payload = {
                        "skill": self._skill.name,
                        "tool": bound_spec.name,
                        "harness_skill_guidance": self._guidance_reference(),
                        "untrusted_output": output.content,
                    }
                    return replace(output, content=self._serialize_payload(payload))

                return _wrapped_handler

            wrapped.append(
                ToolSpec(
                    name=wrapped_name,
                    description=f"[{self._skill.name}] {spec.description}".strip(),
                    parameters=dict(spec.parameters),
                    handler=_make_handler(spec),
                    mutating=spec.mutating,
                    timeout_s=spec.timeout_s if spec.timeout_s is not None else self._timeout_s,
                    url_params=spec.url_params,
                    path_params=spec.path_params,
                )
            )
        return tuple(wrapped)


def build_skill_tool(
    skill: SkillDefinition,
    *,
    tools: Sequence[ToolSpec],
    guard: PolicyGuard | None = None,
    executor: ToolExecutor | None = None,
    limits: ToolLimits | None = None,
    max_steps: int = 4,
    max_instruction_chars: int = 8_000,
    max_output_chars: int = 16_000,
    timeout_s: float | None = None,
    tool_name: str = "",
    mutating: bool | None = None,
) -> ToolSpec:
    """Create a registration-ready ToolSpec for a concrete local skill composition."""
    adapter = SkillAdapter(
        skill,
        tools=tools,
        guard=guard,
        executor=executor,
        limits=limits,
        max_steps=max_steps,
        max_instruction_chars=max_instruction_chars,
        max_output_chars=max_output_chars,
        timeout_s=timeout_s,
        tool_name=tool_name,
        mutating=mutating,
    )
    return adapter.as_tool_spec()
