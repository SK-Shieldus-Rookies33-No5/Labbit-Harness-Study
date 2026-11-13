"""인자 검증·정책 검사·제한 실행의 결과를 예외 없이 반환한다."""

from dataclasses import replace
from itertools import islice
from queue import Empty, Queue
from threading import Thread
from time import monotonic

from jsonschema import Draft202012Validator

from base_harness.config import ToolLimits
from base_harness.protocols import PolicyGuard, ToolCatalog
from base_harness.types import ToolCall, ToolContext, ToolOutput, ToolResult, ToolStatus


class DefaultToolExecutor:
    """주입된 목록과 정책으로 도구 호출 하나를 실행한다."""

    def __init__(self, catalog: ToolCatalog, guard: PolicyGuard, limits: ToolLimits) -> None:
        self.catalog = catalog
        self.guard = guard
        self.limits = limits

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        started = monotonic()
        try:
            result = self._execute(call, context)
        except Exception as exc:
            result = ToolResult(
                call.id, call.name, ToolStatus.ERROR, f"{type(exc).__name__}: {exc}"
            )
        content = result.content
        truncated = len(content) > self.limits.max_output_chars
        if truncated:
            dropped = len(content) - self.limits.max_output_chars
            content = (
                content[: self.limits.max_output_chars] + f"\n[truncated: {dropped} chars dropped]"
            )
        return replace(
            result,
            content=content,
            truncated=truncated,
            duration_ms=int((monotonic() - started) * 1000),
        )

    def _execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        def result(status: ToolStatus, content: str) -> ToolResult:
            return ToolResult(call.id, call.name, status, content)

        spec = self.catalog.get(call.name)
        if spec is None:
            return result(
                ToolStatus.UNKNOWN_TOOL, f"available tools: {', '.join(self.catalog.names())}"
            )
        if call.arguments is None:
            return result(
                ToolStatus.INVALID_ARGS, call.parse_error or "arguments could not be parsed"
            )
        errors = list(islice(Draft202012Validator(spec.parameters).iter_errors(call.arguments), 5))
        if errors:
            messages = [
                f"{'.'.join(map(str, error.absolute_path)) or '$'}: {error.message[:400]}"
                for error in errors
            ]
            return result(ToolStatus.INVALID_ARGS, "invalid arguments: " + "; ".join(messages))
        decision = self.guard.check(spec, call.arguments)
        if not decision.allowed:
            return result(
                ToolStatus.BLOCKED, f"blocked by policy [{decision.rule}]: {decision.reason}"
            )
        timeout = spec.timeout_s or self.limits.timeout_s
        output_queue: Queue[str | ToolOutput | BaseException] = Queue(maxsize=1)

        def run() -> None:
            try:
                output_queue.put(spec.handler(call.arguments, replace(context, timeout_s=timeout)))
            except BaseException as exc:
                output_queue.put(exc)

        # A daemon thread is not joined at shutdown, unlike ThreadPoolExecutor workers.
        Thread(target=run, daemon=True).start()
        try:
            output = output_queue.get(timeout=timeout)
        except Empty:
            outcome = result(ToolStatus.TIMEOUT, f"tool timed out after {timeout:g}s")
        else:
            outcome = self._normalise(call, output)
        # 승인으로 허용된 호출은 결과와 무관하게(타임아웃 포함) 승인 기록을 남긴다.
        return replace(outcome, approval_ref=decision.approval_ref)

    @staticmethod
    def _normalise(call: ToolCall, output: object) -> ToolResult:
        if isinstance(output, BaseException):
            status, content = ToolStatus.ERROR, f"{type(output).__name__}: {output}"
        elif isinstance(output, str):
            status, content = ToolStatus.OK, output
        elif isinstance(output, ToolOutput):
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.ERROR if output.is_error else ToolStatus.OK,
                output.content,
                findings=output.findings,
            )
        else:
            status = ToolStatus.ERROR
            content = f"invalid handler return type: {type(output).__name__}"
        return ToolResult(call.id, call.name, status, content)
