"""인자 검증·정책 검사·제한 실행의 결과를 예외 없이 반환한다."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from itertools import islice
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic
from typing import TYPE_CHECKING

import httpx
from jsonschema import Draft202012Validator

from base_harness.call_scope import (
    HostPolicyEvent,
    deliver_host_policy_events,
    open_scope,
    serving,
)
from base_harness.config import ToolLimits
from base_harness.deadline import DeadlineExceeded, effective_timeout
from base_harness.policy.guard import DefaultPolicyGuard
from base_harness.policy.write_policy import WRITE_POLICY_REF_PREFIX
from base_harness.protocols import PolicyGuard, ToolCatalog
from base_harness.redaction import mask_known_secrets
from base_harness.text_tools import PrivateTextCatalog
from base_harness.tools.auth import AuthContextError, public_auth_reason
from base_harness.types import ToolCall, ToolContext, ToolOutput, ToolResult, ToolStatus

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from jsonschema import ValidationError

    from base_harness.bola_read_gate import BolaReadGate
    from base_harness.types import PublicBound, ToolSpec

# Schema keywords a quiet error may name; anything else prints as "invalid".
_QUIET_KEYWORDS = frozenset({
    "type", "enum", "const", "pattern", "format", "minLength", "maxLength", "minimum",
    "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minItems", "maxItems",
    "uniqueItems", "minProperties", "maxProperties", "required", "additionalProperties",
    "oneOf", "anyOf", "allOf", "not", "items", "prefixItems", "contains", "dependentRequired",
    "propertyNames", "unevaluatedProperties", "if", "then", "else",
})
# Never echo submitted values or undeclared keys in these tools' validation messages.
ALWAYS_QUIET_SCHEMA_TOOLS = frozenset({
    "verifier_baseline", "run_api_inventory", "record_discovery", "sqli_review_captures",
    "file_download_verify_flow", "blind_sqli_verify",
})


def _bounded_text(content: str, bound: PublicBound, secrets: Sequence[str], cap: int) -> str:
    """Project masked text once. A projection can reassemble a secret or break the schema."""
    try:
        text = bound.project(content) if bound.project is not None else content
        if (
            isinstance(text, str)
            and mask_known_secrets(text, secrets) == text
            and (bound.validate is None or bound.validate(text))
            and len(text.encode("utf-8")) <= min(bound.max_bytes, cap)
        ):
            return text
    except Exception:
        # A failing projector or validator may include private input in its exception.
        pass
    return bound.overflow


def _exception_text(exc: BaseException) -> str:
    """Worker-visible text of an exception a handler raised or the executor hit (BUG-15).

    An `AuthContextError` shows only its reviewed public reason (`public_auth_reason`), and an
    httpx exception only its class name: their messages can quote a proxy URL, a request URL,
    a header or a server-chosen value. `httpx.StreamError` (StreamConsumed, StreamClosed,
    ResponseNotRead, RequestNotRead) derives from RuntimeError, not `httpx.HTTPError`, so it is
    named separately. Other exceptions keep `Type: message`."""
    name = type(exc).__name__
    if isinstance(exc, AuthContextError):
        reason = public_auth_reason(exc)
        return f"{name}: {reason}" if reason else name
    if isinstance(
        exc, (httpx.HTTPError, httpx.StreamError, httpx.InvalidURL, httpx.CookieConflict)
    ):
        return name
    return f"{name}: {exc}"


def _declared_property_names(schema: object) -> frozenset[str]:
    """Every property name declared anywhere in a tool's parameter schema."""
    names: set[str] = set()
    stack = [schema]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict):
                names.update(key for key in properties if isinstance(key, str))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return frozenset(names)


def _quiet_schema_message(error: ValidationError, declared: frozenset[str]) -> str:
    """`<path>: <keyword>` built from schema-side data only.

    Never reads `error.message` or `error.context`, and prints no instance value and no
    model-chosen key: a path component that is not a declared property name prints `?`.
    """
    path = ".".join(
        str(part) if isinstance(part, int) or part in declared else "?"
        for part in error.absolute_path
    ) or "$"
    keyword = error.validator if error.validator in _QUIET_KEYWORDS else "invalid"
    if keyword == "additionalProperties":
        return f"{path}: unexpected property"
    if keyword == "required":
        required = error.validator_value if isinstance(error.validator_value, list) else []
        present = error.instance if isinstance(error.instance, dict) else {}
        # Only declared names are printed; the instance is used for membership alone.
        missing = [
            name for name in required
            if isinstance(name, str) and name in declared and name not in present
        ]
        return f"{path}: required" + (f" {','.join(missing)}" if missing else "")
    return f"{path}: {keyword}"


class DefaultToolExecutor:
    """주입된 목록과 정책으로 도구 호출 하나를 실행한다."""

    def __init__(
        self, catalog: ToolCatalog, guard: PolicyGuard, limits: ToolLimits,
        *,
        bola_read_gate: BolaReadGate | None = None,
        extra_secrets: Callable[[], Sequence[str]] | None = None,
        http_request_url_check: Callable[[str], bool] | None = None,
        quiet_schema_tools: frozenset[str] = frozenset(),
    ) -> None:
        self.catalog = catalog
        self.guard = guard
        self.limits = limits
        self.bola_read_gate = bola_read_gate
        self._extra_secrets = extra_secrets
        self._http_request_url_check = http_request_url_check
        # Opt-in per tool name: schema errors that never quote an instance value or key.
        # Empty (the default) keeps every message byte as before.
        self._quiet_schema_tools = frozenset(quiet_schema_tools)

    def with_catalog(self, catalog: ToolCatalog) -> DefaultToolExecutor:
        return DefaultToolExecutor(
            catalog, self.guard, self.limits,
            bola_read_gate=self.bola_read_gate,
            extra_secrets=self._extra_secrets,
            http_request_url_check=self._http_request_url_check,
            quiet_schema_tools=self._quiet_schema_tools,
        )

    def _schema_messages(self, spec: ToolSpec, errors: list[ValidationError]) -> list[str]:
        if spec.name in self._quiet_schema_tools or spec.name in ALWAYS_QUIET_SCHEMA_TOOLS:
            declared = _declared_property_names(spec.parameters)
            return [_quiet_schema_message(error, declared) for error in errors]
        return [
            f"{'.'.join(map(str, error.absolute_path)) or '$'}: {error.message[:400]}"
            for error in errors
        ]

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        started = monotonic()
        try:
            result, bound = self._execute(call, context)
        except Exception as exc:
            result = ToolResult(call.id, call.name, ToolStatus.ERROR, _exception_text(exc))
            bound = None
        try:
            result = self._public_result(result, bound)
        except Exception:
            # Dispatch and audit delivery have finished. Neither the raw output nor
            # exception text is safe to display if masking or output limiting failed.
            result = replace(
                result, status=ToolStatus.ERROR if result.ok else result.status,
                content="Tool output unavailable.",
            )
        return replace(result, duration_ms=int((monotonic() - started) * 1000))

    def _public_result(self, result: ToolResult, bound: PublicBound | None) -> ToolResult:
        if result.synthetic:
            bound = None
        elif bound is None and result.ok and result.dispatched_spec is not None:
            bound = result.dispatched_spec.public_bound
        content = result.content
        secrets = tuple(self._extra_secrets()) if self._extra_secrets is not None else ()
        if secrets:
            content = mask_known_secrets(content, secrets)
            result = replace(result, content=content)
        if bound is None and isinstance(self.catalog, PrivateTextCatalog) and result.ok:
            return self.catalog.limit_output(result, self.limits.max_output_chars)
        if result.name == "api_inventory" and result.ok and not result.synthetic:
            # Keep the complete handler document in process for worker aggregation.
            # The public result below is still capped for the model and audit log.
            if len(content) <= 2_000_000:
                result = replace(result, internal_content=content)
            else:
                result = replace(result, internal_content_overflow=True)
        cap = self.limits.public_output_chars
        if bound is not None:
            content = _bounded_text(content, bound, secrets, cap)
        truncated = len(content) > cap
        if truncated:
            dropped = len(content) - cap
            content = content[:cap] + f"\n[truncated: {dropped} chars dropped]"
        return replace(result, content=content, truncated=truncated)

    def _execute(
        self, call: ToolCall, context: ToolContext
    ) -> tuple[ToolResult, PublicBound | None]:
        def result(status: ToolStatus, content: str) -> tuple[ToolResult, None]:
            return ToolResult(call.id, call.name, status, content), None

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
            messages = self._schema_messages(spec, errors)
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
                messages = self._schema_messages(spec, errors)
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
        # The worker's narrowed catalog, this call's deadline and the decisions on requests
        # the handler sends itself (Iter42 host GETs), entered in the handler's thread.
        scope = open_scope(self.catalog, timeout)

        def run() -> None:
            policy_finished.wait()
            if not allowed:
                return
            try:
                with serving(scope):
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
                self.guard.check(
                    spec, arguments, worker_run_id=context.run_id, call_id=context.call_id,
                )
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
            # A handler still running may not start another request of its own. A host request
            # it is deciding right now (gate, guard, grant spend) is waited for, so the grant it
            # spends is in this snapshot; once closed, no further decision is made.
            recorded = scope.close()
            outcome, bound = result(ToolStatus.TIMEOUT, f"tool timed out after {timeout:g}s")
        else:
            # The handler returned or raised: everything it decided is recorded by now.
            recorded = scope.close()
            if (
                isinstance(self.guard, DefaultPolicyGuard)
                and decision.approval_ref.startswith(WRITE_POLICY_REF_PREFIX)
            ):
                # ENH-08 (RFC 2.3): the call is over, so its write ticket can no longer be
                # redeemed by a later proxy request (retry, redirect hop). Never refunded.
                self.guard.release_write_ticket(context.run_id, context.call_id)
            outcome, bound = self._normalise(call, output, self_authorizing=spec.self_authorizing)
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
            deliver_host_policy_events(_not_carried(
                recorded, outcome, outcome.approval_ref, outcome.approval_remaining,
            ))
            return outcome, bound
        # 승인으로 허용된 호출은 결과와 무관하게(타임아웃 포함) 승인 기록을 남긴다.
        final = replace(
            outcome,
            approval_ref=decision.approval_ref,
            approval_remaining=remaining,
        )
        deliver_host_policy_events(_not_carried(recorded, final, ""))
        return final, bound

    @staticmethod
    def _normalise(
        call: ToolCall, output: object, *, self_authorizing: bool = False
    ) -> tuple[ToolResult, PublicBound | None]:
        if isinstance(output, BaseException):
            status, content = ToolStatus.ERROR, _exception_text(output)
        elif isinstance(output, str):
            status, content = ToolStatus.OK, output
        elif isinstance(output, ToolOutput):
            if output.policy_blocked and self_authorizing:
                # Denied by the guard inside the handler: nothing ran, nothing is carried.
                return ToolResult(
                    call.id, call.name, ToolStatus.BLOCKED, output.content
                ), output.public_bound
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
                verifier_subject=output.verifier_subject,
                approval_ref=output.approval_ref if self_authorizing else "",
                approval_remaining=output.approval_remaining if self_authorizing else None,
                child_evidence_ids=output.child_evidence_ids,
            ), output.public_bound
        else:
            status = ToolStatus.ERROR
            content = f"invalid handler return type: {type(output).__name__}"
        return ToolResult(call.id, call.name, status, content), None


def _not_carried(
    recorded: Sequence[HostPolicyEvent], result: ToolResult, carried_ref: str,
    carried_remaining: int | None = None,
) -> tuple[HostPolicyEvent, ...]:
    """Host-request decisions the result itself does not already report to the loop.

    `carried_ref` is a handler-reported grant the result carries as its `approval_ref`, with
    `carried_remaining` its `approval_remaining`: the one spent grant that is that very
    decision is left out, so a grant spent twice in one call is reported with each balance
    once (1 delivered here, 0 on the result) and never the carried balance twice (Astra 6.2,
    BLOCK 2). That is the latest recorded spend of the reference with the carried balance (a
    handler reports its last GET's grant), else the latest spend of the reference. A BLOCKED
    result already makes the loop write
    one policy block (the last recorded denial is left out). Everything else (a second grant
    spent in the same call, a grant spent before a later denial, a denial inside a call that
    still succeeded) is delivered so the loop writes an APPROVAL_USED / POLICY_BLOCK event."""
    events = list(recorded)
    if carried_ref:
        spends = [
            index for index, event in enumerate(events)
            if not event.blocked_reason and event.approval_ref == carried_ref
        ]
        exact = [
            index for index in spends if events[index].approval_remaining == carried_remaining
        ]
        if exact or spends:
            del events[(exact or spends)[-1]]
    if result.status is ToolStatus.BLOCKED:
        for index in range(len(events) - 1, -1, -1):
            if events[index].blocked_reason:
                del events[index]
                break
    return tuple(events)
