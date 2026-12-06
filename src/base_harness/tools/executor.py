"""인자 검증·정책 검사·제한 실행의 결과를 예외 없이 반환한다."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from itertools import islice
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic
from typing import TYPE_CHECKING

from jsonschema import Draft202012Validator

from base_harness.config import ToolLimits
from base_harness.deadline import DeadlineExceeded, effective_timeout
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.protocols import PolicyGuard, ToolCatalog
from base_harness.redaction import mask_known_secrets
from base_harness.text_tools import PrivateTextCatalog
from base_harness.types import ToolCall, ToolContext, ToolOutput, ToolResult, ToolStatus

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from base_harness.bola_read_gate import BolaReadGate


class DefaultToolExecutor:
    """주입된 목록과 정책으로 도구 호출 하나를 실행한다."""

    def __init__(
        self, catalog: ToolCatalog, guard: PolicyGuard, limits: ToolLimits,
        *,
        bola_read_gate: BolaReadGate | None = None,
        extra_secrets: Callable[[], Sequence[str]] | None = None,
        http_request_url_check: Callable[[str], bool] | None = None,
    ) -> None:
        self.catalog = catalog
        self.guard = guard
        self.limits = limits
        self.bola_read_gate = bola_read_gate
        self._extra_secrets = extra_secrets
        self._http_request_url_check = http_request_url_check

    def with_catalog(self, catalog: ToolCatalog) -> DefaultToolExecutor:
        return DefaultToolExecutor(
            catalog, self.guard, self.limits,
            bola_read_gate=self.bola_read_gate,
            extra_secrets=self._extra_secrets,
            http_request_url_check=self._http_request_url_check,
        )

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        started = monotonic()
        try:
            result = self._execute(call, context)
        except Exception as exc:
            result = ToolResult(
                call.id, call.name, ToolStatus.ERROR, f"{type(exc).__name__}: {exc}"
            )
        content = result.content
        if self._extra_secrets is not None:
            secrets = self._extra_secrets()
            if secrets:
                content = mask_known_secrets(content, secrets)
                result = replace(result, content=content)
        if isinstance(self.catalog, PrivateTextCatalog) and result.ok:
            result = self.catalog.limit_output(result, self.limits.max_output_chars)
            return replace(result, duration_ms=int((monotonic() - started) * 1000))
        if call.name == "api_inventory" and result.ok and not result.synthetic:
            # Keep the complete handler document in process for worker aggregation.
            # The public result below is still capped for the model and audit log.
            if len(content) <= 2_000_000:
                result = replace(result, internal_content=content)
            else:
                result = replace(result, internal_content_overflow=True)
        cap = self.limits.public_output_chars
        truncated = len(content) > cap
        if truncated:
            dropped = len(content) - cap
            content = content[:cap] + f"\n[truncated: {dropped} chars dropped]"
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
        if call.name == "http_request" and self._http_request_url_check is not None:
            url = call.arguments.get("url", "")
            method = call.arguments.get("method", "GET")
            if (
                method != "GET"
                or not isinstance(url, str)
                or not self._http_request_url_check(url)
            ):
                return result(ToolStatus.BLOCKED, "blocked by XSS exact GET scope")
        arguments = call.arguments
        if spec.resolve_arguments is not None:
            # The guard below decides on what the host resolved, never on a call that names
            # its URL only indirectly. Nothing is spent when resolution fails.
            try:
                # A copy: the call as the model made it stays the audited call.
                arguments = spec.resolve_arguments(deepcopy(call.arguments), context)
            except Exception as exc:
                return result(
                    ToolStatus.INVALID_ARGS, f"invalid arguments: {type(exc).__name__}: {exc}"
                )
            if not isinstance(arguments, dict):
                return result(
                    ToolStatus.INVALID_ARGS, "invalid arguments: resolution returned no object"
                )
            # What the host resolved meets the same schema as a direct call (method enum,
            # header patterns, bounds) before the guard sees it.
            errors = list(islice(Draft202012Validator(spec.parameters).iter_errors(arguments), 5))
            if errors:
                messages = [
                    f"{'.'.join(map(str, error.absolute_path)) or '$'}: {error.message[:400]}"
                    for error in errors
                ]
                return result(
                    ToolStatus.INVALID_ARGS, "invalid resolved arguments: " + "; ".join(messages)
                )
        try:
            # 설정된 도구 타임아웃을 현재 단계의 남은 시간으로만 줄인다(요청 상한은 적용 안 함).
            # 시간이 없으면 정책 검사·승인 소비 전에 시작하지 않는다.
            timeout = effective_timeout(spec.timeout_s or self.limits.timeout_s, request=False)
        except DeadlineExceeded as exc:
            return result(ToolStatus.TIMEOUT, f"not started: {exc}")
        assert timeout is not None
        read_reserved = bool(
            self.bola_read_gate is not None
            and call.name == "http_request"
            and self.bola_read_gate.claim_for(context.run_id) is not None
        )
        if read_reserved and not self.bola_read_gate.preflight(
            context.run_id, context.call_id,
            str(call.arguments.get("method", "GET")), str(call.arguments.get("url", "")),
            str(call.arguments.get("auth_context_id", "")),
        ):
            return result(ToolStatus.BLOCKED, "blocked by BOLA read case grant")
        output_queue: Queue[str | ToolOutput | BaseException] = Queue(maxsize=1)
        policy_finished = Event()
        allowed = False

        def run() -> None:
            policy_finished.wait()
            if not allowed:
                return
            try:
                output_queue.put(
                    spec.handler(
                        arguments,
                        replace(
                            context,
                            timeout_s=timeout,
                            approval_ref=decision.approval_ref,
                        ),
                    )
                )
            except BaseException as exc:
                output_queue.put(exc)

        try:
            # 승인 소비 전에 대기 중인 데몬 스레드의 시작을 확인한다.
            Thread(target=run, daemon=True).start()
            decision = (
                self.guard.check(spec, arguments, worker_run_id=context.run_id)
                if isinstance(self.guard, DefaultPolicyGuard)
                else self.guard.check(spec, arguments)
            )
            if not decision.allowed:
                if read_reserved:
                    self.bola_read_gate.cancel(context.run_id, context.call_id)
                label = (
                    f"{decision.rule}:{decision.code}" if decision.code else decision.rule
                )
                return result(
                    ToolStatus.BLOCKED, f"blocked by policy [{label}]: {decision.reason}"
                )
            allowed = True
        finally:
            policy_finished.set()

        remaining = decision.approval_remaining
        try:
            output = output_queue.get(timeout=timeout)
        except Empty:
            outcome = result(ToolStatus.TIMEOUT, f"tool timed out after {timeout:g}s")
        else:
            outcome = self._normalise(call, output, self_authorizing=spec.self_authorizing)
            if isinstance(output, (str, ToolOutput)):
                # Only a handler that actually ran and returned output is attributable to this spec.
                outcome = replace(outcome, dispatched_spec=spec)
            if (
                read_reserved and isinstance(self.guard, DefaultPolicyGuard)
                and not self.bola_read_gate.was_dispatched(context.run_id, context.call_id)
                and decision.approval_ref
            ):
                self.guard.refund_read_permission(decision.approval_ref)
                if remaining is not None:
                    remaining += 1
        if not decision.approval_ref and remaining is None and outcome.approval_ref:
            # The handler asked the guard for the URL it resolved; keep what it consumed.
            return outcome
        # 승인으로 허용된 호출은 결과와 무관하게(타임아웃 포함) 승인 기록을 남긴다.
        return replace(
            outcome,
            approval_ref=decision.approval_ref,
            approval_remaining=remaining,
        )

    @staticmethod
    def _normalise(
        call: ToolCall, output: object, *, self_authorizing: bool = False
    ) -> ToolResult:
        if isinstance(output, BaseException):
            status, content = ToolStatus.ERROR, f"{type(output).__name__}: {output}"
        elif isinstance(output, str):
            status, content = ToolStatus.OK, output
        elif isinstance(output, ToolOutput):
            if output.policy_blocked and self_authorizing:
                # Denied by the guard inside the handler: nothing ran, nothing is carried.
                return ToolResult(call.id, call.name, ToolStatus.BLOCKED, output.content)
            # Approval fields count only from a spec declared to ask the guard itself. Any
            # other handler that fills them cannot make the loop record an approval use or a
            # policy block that the guard never decided.
            return ToolResult(
                call.id,
                call.name,
                ToolStatus.ERROR if output.is_error else ToolStatus.OK,
                output.content,
                findings=output.findings,
                synthetic=output.synthetic,
                verifier_artifact_sha256=output.verifier_artifact_sha256,
                approval_ref=output.approval_ref if self_authorizing else "",
                approval_remaining=output.approval_remaining if self_authorizing else None,
            )
        else:
            status = ToolStatus.ERROR
            content = f"invalid handler return type: {type(output).__name__}"
        return ToolResult(call.id, call.name, status, content)
