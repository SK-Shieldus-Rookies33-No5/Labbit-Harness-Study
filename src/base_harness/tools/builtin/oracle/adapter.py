"""The `pentest_oracle` tool: one bounded machine-oracle run over a recorded request.

The model names a recorded request, one parameter of it (a query parameter of a GET, or a
top-level field of a POST JSON or form body) and an oracle kind. Everything else is
the host's: it resolves the request, asks for approval of the resolved URL, replays the
baseline, runs the pinned ptai recipe in a child process behind a loopback gateway that records
every request, checks what the child returned, decides from host records (`verdict.decide`)
and writes the private artifacts whose manifest digest the loop attests.

Credentials stay in this process. The gateway injects the auth context when it sends; the
child's arguments, environment, input and the responses it reads hold none.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from weakref import WeakKeyDictionary

import httpx

from base_harness.config import PentestOracleSettings, ToolLimits
from base_harness.prompts import load_prompt
from base_harness.protocols import OracleAuthorize
from base_harness.redaction import (
    MASK,
    binds_recorded_context,
    is_sensitive_name,
    mask_known_secrets,
    mask_text,
)
from base_harness.supersession import verifier_subject
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.http import (
    ProxySource,
    RecordedSendRefused,
    display_body_text,
    display_secrets,
    send_recorded,
)
from base_harness.tools.builtin.common.refusal import INPUT_REJECTION_STATUSES
from base_harness.tools.builtin.common.request_budget import NetworkRequestBudget
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EvidenceRef,
    Finding,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
    VerifierSubjectRejection,
)
from base_harness.worker_profiles import PENTEST_ORACLE_TOOL

from .baseline import BaselineError, BaselineRequest, is_replayable, resolve_baseline
from .capsule import OracleOutputInvalid, portable_capsule, seal, validate_result
from .catalog import (
    CONTROL_VALUE,
    LOCATION_METHODS,
    ORACLE_KINDS,
    OracleKindSpec,
    kinds_for_bundles,
    param_value,
    replay_count,
    require_pinned_version,
    response_status,
)
from .gateway import ROLE_ORACLE_REQUEST, OracleGateway
from .runner_process import OracleProcesses, RunnerOutcome, build_job, run_ptai
from .verdict import (
    BASELINE_BLOCKED,
    BASELINE_NOT_REPRODUCED,
    BASELINE_UNREACHABLE,
    NOT_OBSERVABLE,
    ORACLE_ARTIFACT_WRITE_FAILED,
    ORACLE_EXECUTION_FAILED,
    ORACLE_OUTPUT_INVALID,
    GatewayCounters,
    OracleDecision,
    OracleRun,
    RunnerReport,
    decide,
)

Record = dict[str, Any]

MANIFEST_SCHEMA = "base-harness-oracle-1"
ROLE_BASELINE_REPLAY = "baseline_replay"
# The host's benign control: the baseline with the target parameter set to the inert control
# value. Sent once, after the child, and only when an oracle request was refused.
ROLE_BENIGN_CONTROL = "benign_control"
CONTROL_SUFFIX = ".control"
# Shorter than ptai's own 8 s request limit, so a request the child gave up on is never left
# in the records as a success it did not see.
UPSTREAM_TIMEOUT_S = 7.0
_CLEANUP_GRACE_S = 5.0
_BASELINE_STOPS = frozenset({BASELINE_UNREACHABLE, BASELINE_BLOCKED, BASELINE_NOT_REPRODUCED})

ORACLE_NOT_APPROVED = "ORACLE_NOT_APPROVED"
ORACLE_ARTIFACT_CONFLICT = "ORACLE_ARTIFACT_CONFLICT"
AUTH_CONTEXT_UNAVAILABLE = "AUTH_CONTEXT_UNAVAILABLE"
ORACLE_KIND_UNSUPPORTED = "ORACLE_KIND_UNSUPPORTED"

# Recovery steps the AUTH_CONTEXT_UNAVAILABLE details end with (BUG-21). None names the
# recorded id or relaxes the binding: the fix is always a baseline sent under the caller's own
# current context, which the host then binds exactly as before.
_AUTH_ID_SOURCE = (
    "pass the auth_context_id value auth_context_handoff returned in this worker, unchanged"
)
_RERECORD = (
    "to use the auth context you hold, record the baseline again in this worker with it "
    "(verifier_baseline with account_id, or http_request with auth_context_id) and pass that "
    "new baseline_call_id together with the same auth_context_id"
)

_SOURCE_ROOT = Path(__file__).resolve().parents[5]
_RUNNER_NAME = "ptai_replay_runner.py"


def default_runner() -> Path:
    """The runner shipped with the harness: the repository copy, else the packaged asset."""
    source = _SOURCE_ROOT / "oracle_runners" / _RUNNER_NAME
    if source.is_file():
        return source
    return Path(__file__).resolve().parents[3] / "_assets" / "oracle_runners" / _RUNNER_NAME


def _error(code: str, detail: str) -> ToolOutput:
    return ToolOutput(f"{code}: {detail}", is_error=True)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_component(value: str) -> str:
    if value not in {".", ".."} and value and all(
        ch.isascii() and (ch.isalnum() or ch in "_.-") for ch in value
    ):
        return value
    prefix = "".join(ch if ch.isascii() and (ch.isalnum() or ch in "_.-") else "_" for ch in value)
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    return f"{prefix[:24].strip('._-') or 'id'}-{digest}"


def artifact_directory(root: Path, worker_run_id: str, call_id: str) -> Path:
    """`root/<worker run>/<call>`, with unsafe names replaced by a digest-bearing form."""
    resolved = root.resolve()
    directory = resolved / _safe_component(worker_run_id) / _safe_component(call_id)
    if not directory.resolve().is_relative_to(resolved):
        raise ValueError("artifact directory escaped artifact_root")
    return directory


def _atomic_bytes(path: Path, data: bytes) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")


def _body_sha256(part: Any) -> str:
    body = part.get("body") if isinstance(part, Mapping) else None
    text = body.get("text") if isinstance(body, Mapping) else None
    return _sha256(text.encode("utf-8")) if isinstance(text, str) else ""


# The pre-send baseline rule of each tool `pentest_oracle_tool` built, by its handler: the
# run's enabled kinds and locations, its approval scope and methods. Read by
# `accepts_baseline` (Iter42 verifier_baseline offers an argument object only for a baseline
# this rule accepts). Weak keys: a closed run's tool leaves no entry behind.
_BASELINE_RULES: WeakKeyDictionary[
    Callable[..., Any], Callable[[Mapping[str, Any], ToolContext], bool]
] = WeakKeyDictionary()


def accepts_baseline(
    spec: ToolSpec, arguments: Mapping[str, Any], context: ToolContext,
) -> bool:
    """Whether this `pentest_oracle` spec's own `resolve_baseline` accepts these arguments
    before anything is sent: an enabled kind and location, the recorded method, the approved
    oracle scope, a real exchange with a status from 200, a plain HTTP(S) URL and the target
    exactly once. Reads only. False for a spec this module did not build."""
    rule = _BASELINE_RULES.get(spec.handler)
    return rule is not None and rule(arguments, context)


def pentest_oracle_tool(
    store: TransactionStore,
    *,
    settings: PentestOracleSettings,
    artifact_root: Path,
    limits: ToolLimits,
    authorize: OracleAuthorize,
    approval_url: str,
    methods: Sequence[str] = ("GET",),
    auth_store: AuthContextStore | None = None,
    proxy: ProxySource | None = None,
    transport: httpx.BaseTransport | None = None,
    network_budget: NetworkRequestBudget | None = None,
    extra_secrets: Callable[[], Sequence[str]] | None = None,
    runner: Path | None = None,
    processes: OracleProcesses | None = None,
) -> ToolSpec:
    """Build the tool for one run. Raises ValueError for settings the catalog does not know.

    `authorize` is called with the resolved method and URL (no query) and the worker run ID
    before anything is sent; `approval_url` bounds which recorded requests may be a baseline.
    The method is the recorded one, so a POST baseline is sent only under a POST approval;
    `methods` (the methods the run holds approvals for) also limits the offered locations.
    `processes` lets the owner stop children that are still alive when a run is closed."""
    require_pinned_version(settings.ptai_version)
    n = replay_count(settings.intensity)
    enabled = {spec.kind: spec for spec in kinds_for_bundles(settings.bundles)}
    if not settings.python:
        raise ValueError("pentest oracle python interpreter is not set")
    if settings.max_requests < 2 or settings.timeout_s <= 0:
        raise ValueError("pentest oracle max_requests must be >= 2 and timeout_s positive")
    runner_path = runner if runner is not None else default_runner()
    live = processes if processes is not None else OracleProcesses()

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        started = time.monotonic()
        deadline = started + settings.timeout_s
        spec = enabled.get(arguments["oracle_kind"])
        if spec is None or arguments["location"] not in spec.locations:
            return _error(ORACLE_KIND_UNSUPPORTED, "this oracle kind or location is not enabled")
        target_param = arguments["target_param"]
        auth_id = arguments.get("auth_context_id")
        if auth_id is not None and (auth_store is None or not auth_store.exists(auth_id)):
            return _error(
                AUTH_CONTEXT_UNAVAILABLE,
                f"auth_context_id is not a known auth context; {_AUTH_ID_SOURCE}",
            )
        baseline = resolve_baseline(
            store, context, arguments, spec, approval_url=approval_url, methods=methods
        )
        if isinstance(baseline, BaselineError):
            return _error(baseline.code, baseline.detail)
        refused = _auth_binding_error(baseline, auth_id, context)
        if refused is not None:
            return _error(AUTH_CONTEXT_UNAVAILABLE, refused)
        try:
            directory = artifact_directory(artifact_root, context.run_id, context.call_id)
        except (OSError, ValueError) as exc:
            return _error(ORACLE_ARTIFACT_CONFLICT, type(exc).__name__)
        if directory.exists():
            return _error(
                ORACLE_ARTIFACT_CONFLICT,
                "artifacts of this call ID already exist; nothing was sent",
            )

        known = tuple(extra_secrets()) if extra_secrets is not None else ()
        # Also the credentials of the baseline record itself (cookie and token values): one of
        # them in the URL path or the target value would reach the child with the job.
        recorded = store.get(context.run_id, baseline.call_id) if baseline.owned else None
        if recorded is not None:
            known += tuple(secret for secret in display_secrets(recorded) if secret not in known)
        value = baseline.value_of(target_param) or ""
        replayable = (
            is_replayable(baseline, known)
            and not is_sensitive_name(target_param)
            and mask_known_secrets(value, known) == value
        )
        run = _Run(
            spec=spec, n=n, target_param=target_param, baseline=baseline, context=context,
            arguments=arguments, known_secrets=known,
        )
        if replayable:
            decision = authorize(baseline.method, baseline.url_without_query, context.run_id)
            if not decision.allowed:
                reason = decision.code or decision.rule or "denied"
                # A guard denial, reported as one: the executor turns it into a blocked result
                # and the loop writes the POLICY_BLOCK audit event.
                return replace(
                    _error(
                        ORACLE_NOT_APPROVED,
                        f"{reason}: {mask_text(decision.reason)[:300]}; nothing was sent",
                    ),
                    policy_blocked=True,
                )
            # The approval is spent from here on, whatever happens next (as for http_send).
            spent = {
                "approval_ref": decision.approval_ref,
                "approval_remaining": decision.approval_remaining,
            }
            try:
                directory.mkdir(parents=True)
            except OSError:
                return replace(
                    _error(ORACLE_ARTIFACT_CONFLICT, "artifact directory could not be created"),
                    **spent,
                )
            try:
                _execute(run, auth_id, deadline)
            except OSError as exc:
                # No scratch directory or no loopback socket: the call ends as a REVIEW that
                # still reports the approval it spent, instead of an error without it.
                run.start_error = type(exc).__name__
            return replace(_conclude(run, replayable, directory, auth_id), **spent)
        else:
            try:
                directory.mkdir(parents=True)
            except OSError:
                return _error(ORACLE_ARTIFACT_CONFLICT, "artifact directory could not be created")
        return _conclude(run, replayable, directory, auth_id)

    def _auth_binding_error(
        baseline: BaselineRequest, auth_id: str | None, context: ToolContext
    ) -> str | None:
        """Why `auth_id` may not replay this baseline, or None. A baseline sent with an auth
        context is replayed only with that context (an own record: the same id; another
        worker's: the id its context_ref was issued for), never unauthenticated or under
        another account; any context must belong to this run and the baseline's origin and
        not be invalidated. No message names the recorded id."""
        if baseline.auth_context_id:
            if auth_id is None:
                return (
                    "the baseline was sent with an auth context; pass the auth_context_id it "
                    f"was sent with, or {_RERECORD}"
                )
            recorded = {
                "auth_context_id": baseline.auth_context_id,
                "context_ref": baseline.context_ref,
            }
            if not binds_recorded_context(recorded, auth_id, baseline.context_scope):
                return (
                    "auth_context_id is not the auth context the baseline was sent with "
                    f"(a baseline is replayed only under its own context); {_RERECORD}"
                )
        if auth_id is not None and (
            auth_store is None
            or not auth_store.usable_for(
                auth_id, run_id=store.cookie_run_id(context.run_id), origin=baseline.origin
            )
        ):
            return (
                "auth_context_id is not usable for this run and the baseline origin "
                "(another run or origin, or invalidated: a context replaced by acquire or "
                f"revalidate no longer replays what was sent under it); {_RERECORD}"
            )
        return None

    # ------------------------------------------------------------------ sending

    def _send(run: _Run, auth_id: str | None, deadline: float) -> Callable[..., Record]:
        def send(
            transaction_id: str, url: str, headers: Mapping[str, str], role: str,
            body: str | None = None,
        ) -> Record:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("oracle call deadline passed")
            request: dict[str, Any] = {
                "url": url, "method": run.baseline.method, "headers": dict(headers),
            }
            if auth_id is not None:
                request["auth_context_id"] = auth_id
            record = send_recorded(
                request, body,
                ToolContext(
                    run_id=run.context.run_id, call_id=transaction_id,
                    timeout_s=min(UPSTREAM_TIMEOUT_S, remaining),
                ),
                store=store, limits=limits, transport=transport, proxy=proxy,
                auth_store=auth_store, network_budget=network_budget,
                producer_call_id=run.context.call_id,
            )
            run.sent.append((role, record))
            return record
        return send

    def _execute(run: _Run, auth_id: str | None, deadline: float) -> None:
        send = _send(run, auth_id, deadline)
        baseline = run.baseline
        url, body = baseline.rebuilt()
        try:
            run.replay = send(
                run.context.call_id, url, dict(baseline.replay_headers),
                ROLE_BASELINE_REPLAY, body,
            )
        except (RecordedSendRefused, TimeoutError):
            return
        if decide(run.oracle_run(True)).reason_code.partition(":")[2] in _BASELINE_STOPS:
            return  # the baseline no longer answers as recorded: no child is started
        budget = min(settings.max_requests - 1, run.spec.max_requests(run.n))
        scratch = Path(tempfile.mkdtemp(prefix="base-harness-oracle-"))
        started: list[subprocess.Popen[bytes]] = []

        def on_start(process: subprocess.Popen[bytes]) -> None:
            started.append(process)
            live.add(process)

        try:
            with OracleGateway(
                baseline, call_id=run.context.call_id, target_param=run.target_param,
                max_requests=budget, send=send, child_body=run.child_text,
            ) as gateway:
                run.gateway_url = gateway.base_url
                run.job = build_job(
                    run.spec, baseline, gateway.base_url, run.target_param,
                    call_id=run.context.call_id, intensity=settings.intensity,
                    ptai_version=settings.ptai_version,
                )
                try:
                    run.outcome = run_ptai(
                        settings.python, runner_path, run.job,
                        timeout_s=max(0.1, deadline - time.monotonic()),
                        scratch=scratch, on_start=on_start,
                    )
                except OSError as exc:
                    run.start_error = type(exc).__name__
                finally:
                    # The child is stopped; the gateway closes after it, so its counters and
                    # the records are final when they are read.
                    for process in started:
                        live.discard(process)
                run.counters = gateway.counters()
            run.counters = gateway.counters()
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        _send_control(run, send)

    def _send_control(run: _Run, send: Callable[..., Record]) -> None:
        """One benign control when an oracle request was refused and no control was recorded.

        It tells an attack block from the application rejecting the input form (row 12).
        Within the call's request limit and deadline; a refused or late send leaves none."""
        children = run.children()
        counters = run.counters
        if (
            # A latched gateway refusal (scope, budget, denied request) ends the call's
            # sending: the host does not add a request the gateway would have refused.
            counters.denied
            or counters.scope_violation
            or counters.budget_exceeded
            or run.start_error
            # A 429 is rate limiting, never an input rejection: a control cannot change it.
            or not any(response_status(child) in INPUT_REJECTION_STATUSES for child in children)
            or any(param_value(child, run.target_param) == CONTROL_VALUE for child in children)
            or len(run.sent) >= settings.max_requests
        ):
            return
        url, body = run.baseline.rebuilt(run.target_param, CONTROL_VALUE)
        try:
            run.control = send(
                run.context.call_id + CONTROL_SUFFIX, url, dict(run.baseline.replay_headers),
                ROLE_BENIGN_CONTROL, body,
            )
        except (RecordedSendRefused, TimeoutError):
            return

    # ------------------------------------------------------------------ deciding

    def _conclude(
        run: _Run, replayable: bool, directory: Path, auth_id: str | None
    ) -> ToolOutput:
        report = run.runner_report()
        oracle_run = run.oracle_run(replayable, report)
        decision = decide(oracle_run)
        digest = ""
        try:
            digest = _write_artifacts(run, decision, directory, auth_id)
        except OSError:
            decision = OracleDecision(
                verdict=Verdict.REVIEW,
                reason_code=f"{NOT_OBSERVABLE}:{ORACLE_ARTIFACT_WRITE_FAILED}",
                review_class=NOT_OBSERVABLE,
                evidence_call_ids=tuple(
                    str(record.get("transaction_id")) for _, record in run.sent
                ),
                rationale=(
                    "The oracle artifacts could not be written, so the run has no manifest "
                    "digest and no verdict is given. " + decision.rationale
                ),
                limitations=decision.limitations,
                missing_evidence=("The artifact manifest of this oracle call.",),
                next_checks=("Check the run directory and repeat the oracle call.",),
            )
        finding = _finding(run, decision)
        receipt = report.receipt if report is not None else None
        replay = receipt.get("replay", {}) if isinstance(receipt, Mapping) else {}
        summary = {
            "verdict": finding.verdict,
            "reason_code": finding.reason_code,
            "oracle_kind": run.spec.kind,
            "check": run.spec.check,
            "receipt": {
                "verdict": receipt.get("verdict") if isinstance(receipt, Mapping) else None,
                "successes": replay.get("successes"),
                "attempts": replay.get("attempts"),
            },
            "requests_recorded": len(run.sent),
            "evidence_call_ids": list(decision.evidence_call_ids),
        }
        return ToolOutput(
            json.dumps(summary, ensure_ascii=False),
            findings=(finding,),
            verifier_artifact_sha256=digest,
            verifier_subject=_subject(run, auth_id),
        )

    def _subject(run: _Run, auth_id: str | None) -> dict[str, Any] | VerifierSubjectRejection:
        """Iter42 supersession subject, for the host only (`ToolOutput.verifier_subject`): the
        replayed route and its one target parameter; authenticated only when the gateway
        injected an auth context. A route or name holding a run secret is rejected
        (`supersession.REJECTED_SUBJECT`), so the finding's target does not stand in."""
        return verifier_subject(
            run.mask(run.baseline.url_without_query), [run.target_param],
            authenticated=auth_id is not None, secrets=run.secrets(),
        )

    def _finding(run: _Run, decision: OracleDecision) -> Finding:
        spec, baseline = run.spec, run.baseline
        failed = decision.verdict is Verdict.FAIL
        return Finding(
            check=spec.check,
            verdict=decision.verdict,
            # Masked like every artifact: a path that holds a secret is not replayed (row 1),
            # and its finding must not publish the secret either.
            title=run.mask(f"{spec.title}: {baseline.method} {baseline.path} ({run.target_param})"),
            target=run.mask(baseline.url_without_query),
            rationale=run.mask(decision.rationale),
            evidence=tuple(EvidenceRef(call_id=call_id) for call_id in decision.evidence_call_ids),
            remediation=spec.remediation if failed else "",
            reason_code=decision.reason_code,
            missing_evidence=decision.missing_evidence,
            limitations=decision.limitations,
            next_checks=decision.next_checks,
            confirmed_impact=spec.confirmed_impact if failed else "",
            potential_impact=spec.potential_impact if failed else "",
        )

    # ------------------------------------------------------------------ artifacts

    def _write_artifacts(
        run: _Run, decision: OracleDecision, directory: Path, auth_id: str | None
    ) -> str:
        """Write the private artifacts and return the SHA-256 of the manifest bytes."""
        baseline, outcome = run.baseline, run.outcome
        files: dict[str, bytes] = {
            "request.json": _json_bytes(run.mask({
                "arguments": dict(run.arguments),
                "baseline": {
                    "call_id": baseline.call_id,
                    "owned": baseline.owned,
                    "method": baseline.method,
                    "origin": baseline.origin,
                    "path": baseline.path,
                    "location": baseline.location,
                    "query_names": [name for name, _ in baseline.query],
                    "body_names": [name for name, _ in baseline.body],
                    "header_names": [name for name, _ in baseline.replay_headers],
                },
                "oracle_kind": run.spec.kind,
                "ptai_oracle": run.spec.ptai_oracle,
                "intensity": settings.intensity,
                "n": run.n,
                "max_requests": settings.max_requests,
                "timeout_s": settings.timeout_s,
            })),
            "runner.stdout.log": run.mask(outcome.stdout if outcome else "").encode("utf-8"),
            "runner.stderr.log": run.mask(outcome.stderr if outcome else "").encode("utf-8"),
        }
        result = run.result
        if result is not None and result.ok:
            files["receipt.json"] = _json_bytes(run.mask(dict(result.receipt or {})))
            files["capsule.json"] = _json_bytes(run.mask(dict(result.capsule or {})))
            if decision.verdict is Verdict.FAIL:
                # Masked first, then sealed: the portable copy verifies as written.
                portable = portable_capsule(
                    result.capsule or {}, baseline, run.gateway_url,
                    # The capsule shows what the child sent: a GET with one parameter. A
                    # recorded POST is not that request, so its copy never replays alone.
                    replayable_without_harness=(
                        auth_id is None and baseline.location == "query"
                        and len(baseline.query) == 1
                    ),
                )
                files["capsule.portable.json"] = _json_bytes(seal(run.mask(portable)))
        for name, data in files.items():
            _atomic_bytes(directory / name, data)
        binding = store.get_worker_binding(run.context.run_id)
        counters = run.counters
        manifest = {
            "schema_version": MANIFEST_SCHEMA,
            "run_id": binding[0] if binding else "",
            "worker_run_id": run.context.run_id,
            "call_id": run.context.call_id,
            "oracle_kind": run.spec.kind,
            "check": run.spec.check,
            "ptai_version": settings.ptai_version,
            "intensity": settings.intensity,
            "n": run.n,
            "verdict": decision.verdict.value,
            "reason_code": decision.reason_code,
            "gateway": {
                "admitted": counters.admitted,
                "denied": counters.denied,
                "budget_exceeded": counters.budget_exceeded,
                "scope_violation": run.mask(counters.scope_violation),
                "upstream_errors": counters.upstream_errors,
            },
            "return_code": outcome.return_code if outcome else None,
            "timed_out": bool(outcome and outcome.timed_out),
            "transactions": [
                {
                    "transaction_id": record.get("transaction_id"),
                    "role": role,
                    "status": response_status(record),
                    "request_body_sha256": _body_sha256(record.get("request")),
                    "response_body_sha256": _body_sha256(record.get("response")),
                }
                for role, record in run.sent
            ],
            "files": {name: _sha256(data) for name, data in sorted(files.items())},
        }
        data = _json_bytes(manifest)
        _atomic_bytes(directory / "manifest.json", data)
        return _sha256(data)

    kinds = sorted(enabled)
    # Only the locations whose recorded method this run holds an approval for.
    locations = [
        location for location, method in LOCATION_METHODS.items() if method in methods
    ]

    def accepts(arguments: Mapping[str, Any], context: ToolContext) -> bool:
        kind = enabled.get(str(arguments.get("oracle_kind", "")))
        if kind is None or arguments.get("location", "query") not in kind.locations:
            return False
        return not isinstance(
            resolve_baseline(
                store, context, arguments, kind, approval_url=approval_url, methods=methods,
            ),
            BaselineError,
        )

    _BASELINE_RULES[handler] = accepts
    return ToolSpec(
        name=PENTEST_ORACLE_TOOL,
        description=load_prompt("tools/pentest_oracle/description.md"),
        parameters={
            "type": "object",
            "properties": {
                "baseline_call_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "source_worker_run_id": {"type": "string", "minLength": 1, "maxLength": 64},
                "target_param": {"type": "string", "minLength": 1, "maxLength": 128},
                "location": {"type": "string", "enum": locations},
                "oracle_kind": {"type": "string", "enum": kinds},
                "auth_context_id": {"type": "string", "minLength": 1, "maxLength": 64},
            },
            "required": ["baseline_call_id", "target_param", "location", "oracle_kind"],
            "additionalProperties": False,
        },
        handler=handler,
        mutating=False,
        timeout_s=settings.timeout_s + _CLEANUP_GRACE_S,
        url_params=(),
        # The handler asks the guard for the URL it resolved from the baseline record.
        self_authorizing=True,
    )


class _Run:
    """The state of one tool call: what was sent, what the child returned."""

    def __init__(
        self, *, spec: OracleKindSpec, n: int, target_param: str, baseline: BaselineRequest,
        context: ToolContext, arguments: Mapping[str, Any], known_secrets: tuple[str, ...],
    ) -> None:
        self.spec = spec
        self.n = n
        self.target_param = target_param
        self.baseline = baseline
        self.context = context
        self.arguments = arguments
        self.known_secrets = known_secrets
        self.sent: list[tuple[str, Record]] = []
        self.replay: Record | None = None
        self.control: Record | None = None
        self.counters = GatewayCounters()
        self.gateway_url = ""
        self.job: dict[str, Any] | None = None
        self.outcome: RunnerOutcome | None = None
        self.start_error = ""
        self.result: Any = None  # capsule.RunnerResult once validated

    def secrets(self) -> tuple[str, ...]:
        """Registered secrets of the run and every credential value the records hold."""
        found = set(self.known_secrets) | set(display_secrets(*(r for _, r in self.sent)))
        return tuple(sorted(found - {"", MASK}, key=len, reverse=True))

    def mask(self, value: Any) -> Any:
        return mask_known_secrets(value, self.secrets())

    def child_text(self, text: str) -> str:
        """The copy of a response text the child may read. For a body, the latest record is
        the one being answered, and it is masked exactly as an HTTP tool shows it."""
        secrets = self.secrets()
        latest = self.sent[-1][1] if self.sent else None
        body = (latest.get("response") or {}).get("body") if latest else None
        if isinstance(body, Mapping) and body.get("text") == text:
            return display_body_text(latest, secrets)
        return mask_known_secrets(text, secrets)

    def children(self) -> tuple[Record, ...]:
        return tuple(record for role, record in self.sent if role == ROLE_ORACLE_REQUEST)

    def runner_report(self) -> RunnerReport | None:
        """What the child run amounts to, with its result validated. None: no child started."""
        outcome = self.outcome
        if outcome is None:
            if self.start_error:
                return RunnerReport(error=ORACLE_EXECUTION_FAILED)
            return None
        if outcome.timed_out:
            return RunnerReport(timed_out=True, return_code=outcome.return_code)
        if outcome.output_overflow or outcome.return_code != 0:
            return RunnerReport(error=ORACLE_EXECUTION_FAILED, return_code=outcome.return_code)
        try:
            self.result = validate_result(
                outcome.result, job=self.job or {}, spec=self.spec, n=self.n
            )
        except (OracleOutputInvalid, KeyError, TypeError):
            return RunnerReport(error=ORACLE_OUTPUT_INVALID, return_code=outcome.return_code)
        if not self.result.ok:
            return RunnerReport(error=ORACLE_EXECUTION_FAILED, return_code=outcome.return_code)
        return RunnerReport(receipt=self.result.receipt, return_code=outcome.return_code)

    def oracle_run(self, replayable: bool, report: RunnerReport | None = None) -> OracleRun:
        return OracleRun(
            spec=self.spec, n=self.n, target_param=self.target_param, baseline=self.baseline,
            baseline_replayable=replayable, replay=self.replay, children=self.children(),
            counters=self.counters, runner=report, control=self.control,
        )


__all__ = [
    "MANIFEST_SCHEMA",
    "ORACLE_ARTIFACT_CONFLICT",
    "ORACLE_KINDS",
    "ORACLE_NOT_APPROVED",
    "OracleProcesses",
    "accepts_baseline",
    "artifact_directory",
    "default_runner",
    "pentest_oracle_tool",
]
