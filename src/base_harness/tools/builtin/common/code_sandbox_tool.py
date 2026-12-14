"""Opt-in `code_sandbox` tool: run bounded Python/JavaScript over captured data.

Nothing registers this tool by default. A host that wants it builds the spec with
`make_code_sandbox_tool(...)` and registers it on its own `ToolRegistry`. Network access is
only possible when the host passes its recording `proxy_url`; the model can ask for
`allow_network`, but without a host proxy the call fails closed with `proxy_required`.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from base_harness.tools.code_sandbox import (
    DEFAULT_LIMITS,
    MAX_CODE_BYTES,
    MAX_INPUT_FILES,
    MAX_TIMEOUT_S,
    SandboxErrorCode,
    SandboxLimits,
    SandboxResult,
    SandboxStatus,
    SecretIndex,
    run_code,
)
from base_harness.types import ToolContext, ToolOutput, ToolSpec

InputProvider = (
    Mapping[str, str | bytes] | Callable[[str, ToolContext], str | bytes | None]
)
TOOL_NAME = "code_sandbox"
_CLEANUP_MARGIN_S = 2.0
_ERROR_STATUSES = frozenset({SandboxStatus.REJECTED, SandboxStatus.ERROR, SandboxStatus.TIMEOUT})


class InputRefRejected(Exception):  # noqa: N818 - a refusal, not a crash
    """Raised by an `input_provider` callable to refuse one ref with a model-safe reason.

    Returning None reports `unknown input_ref`; raising this states why a ref that may exist
    (another worker's capture, an unscreenable one) is not mounted. The message must not
    carry the ref's content.
    """


def _rejection(language: str, message: str) -> ToolOutput:
    result = SandboxResult(
        status=SandboxStatus.REJECTED, language=language,
        error_code=SandboxErrorCode.INVALID_INPUT, error=message,
    )
    return ToolOutput(json.dumps(result.public_dict(), ensure_ascii=False), is_error=True)


def make_code_sandbox_tool(
    *,
    input_provider: InputProvider | None = None,
    proxy_url: str | None = None,
    proxy_ca_file: str | os.PathLike[str] | None = None,
    proxy_credentials: tuple[str, str] | None = None,
    known_secrets: Sequence[str] = (),
    secret_index: SecretIndex | None = None,
    limits: SandboxLimits = DEFAULT_LIMITS,
    python_executable: str | None = None,
    node_executable: str | None = None,
) -> ToolSpec:
    """Build the `code_sandbox` spec.

    `input_provider` resolves the model's `input_refs` to host-held bytes (a mapping of ref to
    content, or a callable returning None for an unknown ref); each ref is mounted read-only
    as `inputs/<ref>`. `proxy_url` is the host's loopback recording proxy; without it every
    `allow_network=true` call is refused. `proxy_credentials` is the host's per-call proxy
    session (never model input; masked in output). `known_secrets` and `secret_index` redact
    or withhold output that would reveal run credentials. An `input_provider` callable may
    raise `InputRefRejected` to refuse a ref with a stated reason.
    """

    def resolve(ref: str, context: ToolContext) -> str | bytes | None:
        if input_provider is None:
            return None
        if callable(input_provider):
            return input_provider(ref, context)
        return input_provider.get(ref)

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        language = arguments["language"]
        inputs: dict[str, str | bytes] = {}
        for ref in arguments.get("input_refs", []):
            try:
                content = resolve(ref, context)
            except InputRefRejected as exc:
                return _rejection(language, f"input_ref {ref!r} refused: {exc}")
            if content is None:
                return _rejection(language, f"unknown input_ref: {ref!r}")
            inputs[ref] = content
        requested = float(arguments.get("timeout_s", 15))
        # Finish (and clean up) before the executor stops waiting for this call.
        budget = max(1.0, min(requested, MAX_TIMEOUT_S, context.timeout_s - _CLEANUP_MARGIN_S))
        result = run_code(
            language, arguments["code"],
            allow_network=bool(arguments.get("allow_network", False)), proxy_url=proxy_url,
            proxy_ca_file=proxy_ca_file, proxy_credentials=proxy_credentials,
            input_files=inputs, timeout_s=budget, limits=limits,
            known_secrets=known_secrets, secret_index=secret_index,
            python_executable=python_executable, node_executable=node_executable,
        )
        return ToolOutput(
            json.dumps(result.public_dict(), ensure_ascii=False),
            is_error=result.status in _ERROR_STATUSES,
        )

    return ToolSpec(
        name=TOOL_NAME,
        description=(
            "Run a short Python or JavaScript (Node) program in an isolated sandbox to parse "
            "captured data (JS bundles, JSON, HTML). input_refs are mounted read-only under "
            "inputs/<ref>. No network unless allow_network=true, and then only through the "
            "harness recording proxy; recorded HTTP calls are returned in recorded_transactions "
            "(call_id, method, url, status) and can be cited directly in report_finding.evidence. "
            "Only preinstalled packages; no pip/npm install, no subprocesses. stdout/stderr are "
            "capped and redacted."
        ),
        parameters={
            "type": "object",
            "properties": {
                "language": {"type": "string", "enum": ["python", "javascript"]},
                "code": {"type": "string", "minLength": 1, "maxLength": MAX_CODE_BYTES},
                "allow_network": {"type": "boolean", "default": False},
                "timeout_s": {
                    "type": "integer", "minimum": 1, "maximum": int(MAX_TIMEOUT_S), "default": 15,
                },
                "input_refs": {
                    "type": "array",
                    "items": {"type": "string", "pattern": r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"},
                    "maxItems": MAX_INPUT_FILES,
                    "uniqueItems": True,
                },
            },
            "required": ["language", "code"],
            "additionalProperties": False,
        },
        handler=handler,
        timeout_s=MAX_TIMEOUT_S + 15,
    )
