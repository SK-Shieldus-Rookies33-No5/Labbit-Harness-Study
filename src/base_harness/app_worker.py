"""Intent worker execution and worker prompt composition."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path
from typing import Any
from uuid import uuid4

from base_harness import worker_profiles
from base_harness.app_events import _ForwardingEventSink
from base_harness.app_summary import _sqli_attestation_records, _summarize_worker
from base_harness.audit import JsonlEventLog
from base_harness.bola_post_gate import BolaPostGate
from base_harness.bola_read_gate import BolaReadGate
from base_harness.config import HarnessConfig, LoopLimits, PolicyConfig, normalize_origin_from_url
from base_harness.discovery_release import DiscoveryLedger
from base_harness.errors import ModelError, ToolRegistrationError
from base_harness.loop import DEFAULT_SYSTEM_PROMPT, AgentLoop
from base_harness.planner import RestrictedCatalog, RestrictedExecutor
from base_harness.prompts import compose_worker_layers, load_prompt
from base_harness.protocols import (
    ModelClient,
    ToolCatalog,
    ToolExecutor,
    accepted_model_kwargs,
    complete_model,
    model_supports_tool_choice_none,
)
from base_harness.redaction import fence_untrusted, harvest_record_secrets, mask_known_secrets
from base_harness.report.reporter import url_in_scope
from base_harness.retry_requests import masked_retry_hint
from base_harness.run_notes import (
    WORKER_BOUNDARY_LENGTH,
    RunNoteCatalog,
    RunNoteExecutor,
    RunNotesStore,
    record_run_note_spec,
    render_worker_notes_block,
)
from base_harness.safety import PatternOutputGuard
from base_harness.text_tools import PrivateTextCatalog
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.adapters.skill import SkillDefinition
from base_harness.tools.auth import OPERATOR_PHP_AUTH_CONTEXT_ID, AuthContextStore
from base_harness.tools.browser_session import BrowserSessions
from base_harness.tools.builtin.bola.discovery_seed import AccountDiscoverySeedRegistry
from base_harness.tools.builtin.bola.family_receipts import BolaFamilyReceiptRegistry
from base_harness.tools.builtin.bola.list_receipts import BolaListReceiptRegistry
from base_harness.tools.builtin.bola.observed_post import ObservedPostRegistry
from base_harness.tools.builtin.common.credential_refs import CREDENTIAL_GUIDANCE_SUFFIX
from base_harness.tools.builtin.sqli import SqliVerifierBinding
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    AssurancePolicy,
    EventType,
    IntentTask,
    Message,
    ModelResponse,
    RunResult,
    ScopeSpec,
    SqliChainRecord,
    SqliReviewRecord,
    StopReason,
    ToolCall,
    ToolContext,
    ToolOutput,
    ToolResult,
    ToolSpec,
    WorkerExecutionArtifact,
)
from base_harness.verdict_tiers import (
    host_family_for_intent,
    rebind_assessments,
    rebind_host_attestations,
)
from base_harness.worker_profiles import (
    COVERAGE_VERIFIER_TOOLS,
    HOST_VERIFIER_TOOLS,
    CapabilitySnapshot,
    WorkerProfileDefinition,
    effective_tools,
    tool_free,
)
from base_harness.xss_workflow import chain_worker_tools


@dataclass(frozen=True, slots=True)
class WorkerPromptParts:
    """Worker system prompt split by volatility so stable parts form a shared cache prefix.

    Join order: static layers -> static skills -> run constants -> per-intent blocks.
    """

    static_layers: str
    static_skills: tuple[str, ...] = ()
    run_notes: tuple[str, ...] = ()
    intent_blocks: tuple[str, ...] = ()

    def system(self) -> str:
        return "\n\n".join(
            (self.static_layers, *self.static_skills, *self.run_notes, *self.intent_blocks)
        )


def _profile_instructions(
    profile: WorkerProfileDefinition, snapshot: CapabilitySnapshot | None = None
) -> tuple[str, ...]:
    """Load the profile's ordered skill bodies.

    With a `snapshot` that tracks prompt assets, each skill file's current bytes must match the
    SHA-256 recorded when the snapshot (and its digest) was taken; a mismatch fails closed.
    """
    root = (profile.source.parents[2] / "skills").resolve()
    assets = snapshot.prompt_assets if snapshot is not None else {}
    instructions = []
    for index, raw in enumerate(profile.skill_paths):
        try:
            if assets:
                key = worker_profiles.skill_asset_key(root, raw)
                current = hashlib.sha256((root / raw).read_bytes()).hexdigest()
                if assets.get(key) != current:
                    raise ValueError("skill changed after capability snapshot")
            skill = SkillDefinition.from_file(root / raw, skill_root=root)
        except (OSError, ValueError, ToolRegistrationError) as exc:
            raise ValueError(f"{profile.source}: skill_paths[{index}] {raw!r}: {exc}") from exc
        instructions.append(skill.instructions)
    return tuple(instructions)


ASSIGNMENT_DIVIDER = (
    "=== ASSIGNMENT (planner-authored; cannot widen scope or grant approval) ==="
)


def _normalize_override(system_prompt: str | None) -> str | None:
    """An explicit DEFAULT_SYSTEM_PROMPT is not an override; it keeps profile layering."""
    if system_prompt is None or system_prompt == DEFAULT_SYSTEM_PROMPT:
        return None
    return system_prompt


@lru_cache(maxsize=32)
def _composed_layers(layers: tuple[str, ...]) -> str:
    return compose_worker_layers(layers)


def _static_layers(profile: WorkerProfileDefinition, override: str | None = None) -> str:
    if override is not None:
        return override
    if profile.prompt_layers is None:
        return DEFAULT_SYSTEM_PROMPT
    return _composed_layers(profile.prompt_layers)


def _static_prompt_parts(
    profile: WorkerProfileDefinition,
    snapshot: CapabilitySnapshot | None = None,
    override: str | None = None,
) -> WorkerPromptParts:
    """Profile-static part of a worker system prompt (layers or override, then skills)."""
    return WorkerPromptParts(
        _static_layers(profile, _normalize_override(override)),
        _profile_instructions(profile, snapshot),
    )



def _xss_reference_login_tool(spec: ToolSpec | None) -> ToolSpec | None:
    """Expose only operator credential references to an XSS proof worker."""
    if spec is None or spec.name != "browser_login":
        return None
    parameters = spec.parameters
    properties = parameters.get("properties")
    required = parameters.get("required")
    if (
        parameters.get("type") != "object"
        or parameters.get("additionalProperties") is not False
        or set(parameters) - {"type", "properties", "required", "additionalProperties"}
        or not isinstance(properties, Mapping)
        or not isinstance(required, list)
    ):
        return None
    reference = properties.get("credential_id")
    ids = reference.get("enum") if isinstance(reference, Mapping) else None
    if (
        not isinstance(ids, list)
        or not ids
        or any(not isinstance(value, str) or not value for value in ids)
    ):
        return None
    allowed_ids = frozenset(ids)
    narrowed = {
        "type": "object",
        "properties": {
            name: value for name, value in properties.items()
            if name not in {"password", "user_id"}
        },
        "required": list(dict.fromkeys((
            *(name for name in required if name not in {"password", "user_id"}),
            "credential_id",
        ))),
        "additionalProperties": False,
    }

    def reference_only(args: dict[str, Any], context: ToolContext) -> ToolOutput:
        credential_id = args.get("credential_id") if isinstance(args, dict) else None
        if (
            not isinstance(args, dict)
            or "password" in args
            or "user_id" in args
            or not isinstance(credential_id, str)
            or credential_id not in allowed_ids
        ):
            return ToolOutput("XSS login requires an operator credential_id only", is_error=True)
        return spec.handler(args, context)

    return replace(
        spec,
        description=(
            spec.description.removesuffix(CREDENTIAL_GUIDANCE_SUFFIX)
            + " For this XSS profile, use only an operator-configured credential_id; "
            "password and user_id arguments are unavailable."
        ),
        parameters=narrowed,
        handler=reference_only,
    )


def _observed_post_policy_writer(intent: IntentTask) -> bool:
    """Whether this intent's write-policy-charged POSTs may reach observed BOLA POST routes.

    A route is guarded once any worker's ordinary POST to it is observed. A BOLA worker (the
    bola_idor profile, or any intent bound to a BOLA candidate) still needs an exact
    operator-reviewed grant there, so it cannot replay the source as a cross-account write.
    Every other worker keeps the write policy's own deny, budget, body and account checks."""
    return intent.profile_id != "bola_idor" and not intent.bola_candidate_id


def _task_tooling(
    snapshot: CapabilitySnapshot,
    profile: WorkerProfileDefinition,
    names: tuple[str, ...],
    budget: int,
    public: ToolCatalog,
    executor: DefaultToolExecutor,
    private_sqlmap_tool: ToolSpec | None = None,
    *,
    derive_from_profile: bool = False,
    private_oracle_tool: ToolSpec | None = None,
) -> tuple[ToolCatalog, ToolExecutor]:
    """Worker catalog and executor for one task.

    `derive_from_profile=True` (iterative workers): the planner never selects tools, so
    `names` is empty unless the harness stamped a narrower stage set; a zero tool budget gives
    an empty catalog and otherwise the profile's tools (narrowed by `names`) intersected with
    the registry. `False` (one-shot `_run_plan`) keeps the original semantics: `names` is
    the task's own list and an empty list means no public tools.
    """
    if derive_from_profile and budget <= 0:
        empty = RestrictedCatalog(public, ())
        return empty, RestrictedExecutor(executor, empty)
    if budget > 0 and profile.private_tools:
        if names or not isinstance(executor, DefaultToolExecutor):
            raise ValueError("private tools require empty public tools and the scoped executor")
        tools = tuple(snapshot.tools[name] for name in profile.private_tools)
        if (
            profile.allowed_tools != ()
            or profile.selection is None
            or any(profile.id not in tool.eligible_profiles for tool in tools)
        ):
            raise ValueError("private tool is not eligible for this profile")
        catalog = PrivateTextCatalog(tools)
        return catalog, executor.with_catalog(catalog)
    assigned = (
        effective_tools(profile, names, public.names())
        if derive_from_profile
        else profile.tools_for(names)
    )
    # Coverage Unlock: its host verifiers are served only to the profiles their
    # HOST_VERIFIER_TOOLS binding serves, whatever a profile or a task lists.
    assigned = tuple(
        name for name in assigned
        if name not in COVERAGE_VERIFIER_TOOLS
        or HOST_VERIFIER_TOOLS[name].serves(profile.id)
    )
    # auth_context_handoff is granted like any other tool: by the profile (an empty, derived
    # tool list) or by the task's own list. A task or stage list that omits it excluded it,
    # and nothing here adds it back (BUG-15).
    if profile.id == "xss_proof":
        reference_login = _xss_reference_login_tool(public.get("browser_login"))
        if reference_login is None:
            assigned = tuple(name for name in assigned if name != "browser_login")
        restricted = RestrictedCatalog(public, assigned)
        scoped = ToolRegistry(allow_run_archive=True)
        scoped.register_all(
            reference_login if name == "browser_login" else public.get(name)
            for name in restricted.names()
        )
        return scoped, executor.with_catalog(scoped)
    restricted = RestrictedCatalog(public, assigned)
    # A private host verifier is served only to the profile HOST_VERIFIER_TOOLS binds it to
    # (sqlmap_sqli_scan -> sqli_proof, pentest_oracle -> pentest_oracle), and only while the
    # task still has a tool call to spend.
    private_host_tools = tuple(
        tool for tool in (private_sqlmap_tool, private_oracle_tool)
        if tool is not None
        and (binding := HOST_VERIFIER_TOOLS.get(tool.name)) is not None
        and binding.serves(profile.id)
    ) if budget > 0 else ()
    if private_host_tools:
        combined = ToolRegistry(allow_run_archive=True)
        combined.register_all(public.get(name) for name in restricted.names())
        combined.register_all(private_host_tools)
        return combined, executor.with_catalog(combined)
    return restricted, RestrictedExecutor(executor, restricted)



def _scope_check(scope: ScopeSpec) -> Callable[[str], tuple[bool, str]]:
    """실행 ObjectiveSpec 범위로 URL을 검사하는 코드 측 바인딩(Reporter와 같은 판정 함수)."""

    def check(url: str) -> tuple[bool, str]:
        return url_in_scope(url, scope)

    return check



class _CancellableModelClient:
    def __init__(self, inner: ModelClient, cancel_check: Callable[[], bool] | None) -> None:
        self._inner = inner
        self._cancel_check = cancel_check

    @property
    def model_config(self) -> Any:
        return getattr(self._inner, "model_config", None)

    @property
    def supports_tool_choice_none(self) -> bool:
        return model_supports_tool_choice_none(self._inner)

    def estimate_payload_bytes(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> int | None:
        fn = getattr(self._inner, "estimate_payload_bytes", None)
        if not callable(fn):
            return None
        kwargs = accepted_model_kwargs(
            fn, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )
        return fn(messages, tools, **kwargs)

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse:
        if self._cancel_check is not None and self._cancel_check():
            raise ModelError("run cancelled")
        return complete_model(
            self._inner,
            messages,
            tools,
            tool_choice=tool_choice,
            prompt_cache_key=prompt_cache_key,
        )


class _WorkerSecrets:
    """Credential values observed in one worker's raw HTTP transactions.

    Values are harvested from the in-memory `TransactionStore` only while the worker runs and
    are never persisted. They let worker-authored prose (findings, final text, event payloads)
    be masked before it leaves the worker boundary, while the raw records stay available to
    tools for evidence verification.
    """

    def __init__(
        self,
        store: TransactionStore,
        worker_run_id: str,
        provider_keys: Sequence[str] = (),
        extra_secrets: Callable[[], Sequence[str]] | None = None,
    ) -> None:
        self._store = store
        self._worker_run_id = worker_run_id
        self._seen = -1
        self._secrets: tuple[str, ...] = ()
        self._provider_keys = tuple(provider_keys)
        self._extra_secrets = extra_secrets

    def __call__(self) -> tuple[str, ...]:
        ids = self._store.ids(self._worker_run_id)
        if len(ids) != self._seen:
            records = (self._store.get(self._worker_run_id, tx_id) for tx_id in ids)
            self._secrets = harvest_record_secrets(r for r in records if r is not None)
            self._seen = len(ids)
        extra = tuple(self._extra_secrets()) if self._extra_secrets is not None else ()
        return self._provider_keys + extra + self._secrets


def _mask_worker_result(result: RunResult, secrets: Sequence[str]) -> RunResult:
    """Mask observed credential values in model-authored text of a worker `RunResult`."""
    if not secrets:
        return result

    def text(value: str) -> str:
        return mask_known_secrets(value, secrets)

    def texts(values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(text(value) for value in values)

    findings = tuple(
        replace(
            # A retry hint holds identifiers only: a secret value is dropped, never rewritten.
            masked_retry_hint(finding, text),
            title=text(finding.title),
            target=text(finding.target),
            rationale=text(finding.rationale),
            confirmed_impact=text(finding.confirmed_impact),
            potential_impact=text(finding.potential_impact),
            remediation=text(finding.remediation),
            evidence=tuple(
                replace(ref, note=text(ref.note), quote=text(ref.quote)) for ref in finding.evidence
            ),
            missing_evidence=texts(finding.missing_evidence),
            limitations=texts(finding.limitations),
            next_checks=texts(finding.next_checks),
        )
        for finding in result.findings
    )
    return replace(
        result,
        final_text=text(result.final_text),
        findings=findings,
        error=text(result.error),
        # Masking is a host rewrite of the stored claim: carry each assessment's binding over.
        assessments=rebind_assessments(result.findings, findings, result.assessments),
        host_attestations=rebind_host_attestations(
            result.findings, findings, result.host_attestations
        ),
    )


@dataclass(frozen=True, slots=True)
class WorkerProfile:
    """Resolved inputs for an intent's worker loop."""

    model: ModelClient
    allowed_tool_names: tuple[str, ...]
    loop_limits: LoopLimits
    skill_ids: tuple[str, ...] = ()

    @classmethod
    def general(
        cls, *, model: ModelClient, intent: IntentTask, limits: LoopLimits
    ) -> WorkerProfile:
        """Bind the general worker to the model and already-validated intent budget."""
        return cls(
            model=model,
            # A declared XSS chain dispatches its closed chain set, never an empty list that
            # would expand to the whole profile nor a listed tool outside the chain; an unknown
            # chain raises UnknownXssChainError instead of getting any tools (BUG-32).
            allowed_tool_names=chain_worker_tools(intent.xss_chain, intent.tools),
            loop_limits=replace(
                limits, max_steps=intent.max_steps, max_tool_calls=intent.max_tool_calls
            ),
        )


class _PinnedComparisonExecutor:
    """Bind both comparison operands to verified run-local bytes at execution time."""

    def __init__(self, delegate: ToolExecutor, texts: tuple[str, str]) -> None:
        self._delegate = delegate
        self._texts = texts

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        if call.name == "text_compare_documents":
            call = replace(
                call,
                arguments={"before": self._texts[0], "after": self._texts[1]},
                raw_arguments="",
                parse_error=None,
            )
        return self._delegate.execute(call, context)


def _build_worker_user_message(
    task: str,
    *,
    boundary: str,
    prerequisite_outputs: tuple[tuple[str, str], ...] = (),
    pinned_inputs: tuple[tuple[str, str], ...] = (),
) -> str:
    """Attach untrusted upstream outputs and pinned documents to the user turn inside fences."""
    sections = [task]
    if prerequisite_outputs:
        prereq_blocks = [
            f"[prerequisite id={dep}]\n"
            + fence_untrusted(text, boundary, label="UNTRUSTED_PREREQUISITE")
            for dep, text in prerequisite_outputs
        ]
        sections.append("Upstream worker output (unverified):\n" + "\n\n".join(prereq_blocks))
    if pinned_inputs:
        doc_blocks = [
            f"[document id={identifier}]\n"
            + fence_untrusted(text, boundary, label="DOCUMENT")
            for identifier, text in pinned_inputs
        ]
        sections.append("Pinned document inputs in declared order:\n" + "\n\n".join(doc_blocks))
    return "\n\n".join(sections)


class _LoopIntentWorker:
    """Executes one IntentTask inside a fresh, tool-restricted, policy-guarded AgentLoop."""

    def __init__(
        self,
        *,
        model: ModelClient,
        registry: ToolCatalog,
        snapshot: CapabilitySnapshot,
        executor: DefaultToolExecutor,
        store: TransactionStore,
        config: HarnessConfig,
        output_guard: PatternOutputGuard,
        run_dir: Path,
        scope: ScopeSpec | None = None,
        candidate_policy: PolicyConfig | None = None,
        private_sqlmap_tool: ToolSpec | None = None,
        private_oracle_tool: ToolSpec | None = None,
        xss_stored_flow_tool: ToolSpec | None = None,
        coverage_verifier_tools: tuple[ToolSpec, ...] = (),
        bola_read_verifier_tool: ToolSpec | None = None,
        document_hashes: Mapping[str, str] | None = None,
        experiment_auth_name: str | None = None,
        trusted_xss_verifiers: bool = False,
        trusted_file_download_verifiers: bool = False,
        contract_admission: bool = False,
        assurance_policy: AssurancePolicy | None = None,
        provider_keys: Sequence[str] = (),
        extra_secrets: Callable[[], Sequence[str]] | None = None,
        source_pin_callback: Callable[[str, str, str], None] | None = None,
        observed_post_registry: ObservedPostRegistry | None = None,
        observed_post_gate: BolaPostGate | None = None,
        observed_post_write_admission: Callable[[str, str, str, str], bool] | None = None,
        bola_list_registry: BolaListReceiptRegistry | None = None,
        bola_family_registry: BolaFamilyReceiptRegistry | None = None,
        bola_discovery_registry: AccountDiscoverySeedRegistry | None = None,
        bola_read_gate: BolaReadGate | None = None,
        system_prompt: str | None = None,
        worker_profile_models: Mapping[str, ModelClient] | None = None,
        sqli_binding: SqliVerifierBinding | None = None,
        auth_store: AuthContextStore | None = None,
        browser_sessions: BrowserSessions | None = None,
        discovery_ledger: DiscoveryLedger | None = None,
        run_notes_store: RunNotesStore | None = None,
    ) -> None:
        if sqli_binding is not None and sqli_binding.store is not store:
            raise ValueError("sqli_binding was built for a different transaction store")
        # Iter43 3.3: the run's admitted discoveries; a worker's summary takes them from here.
        self._discovery_ledger = discovery_ledger
        # Iter54: the run's shared notes store, only in a `run_notes: true` run. None (the
        # default) leaves every prompt, tool list and event of a worker unchanged.
        self._run_notes_store = run_notes_store
        # `system_prompt` keeps its historical name; it is an override of the static layers.
        self._snapshot = snapshot
        self._scope = scope
        self._candidate_policy = candidate_policy
        self._private_sqlmap_tool = private_sqlmap_tool
        self._private_oracle_tool = private_oracle_tool
        # The run-registry spec of xss_verify_stored_flow (None when the run has none): a
        # public tool of the xss_proof profile, trusted for host attestation by identity.
        self._xss_stored_flow_tool = xss_stored_flow_tool
        # The run-registry specs of the Coverage Unlock host verifiers this run registered
        # (none unless a preset enables one): public tools of their bound profile, trusted for
        # host attestation by identity like xss_verify_stored_flow.
        self._coverage_verifier_tools = coverage_verifier_tools
        # The run-registry spec of bola_verify_case; None when `bola_read_attestation` is off.
        self._bola_read_verifier_tool = bola_read_verifier_tool
        self._model = model
        self._worker_profile_models = dict(worker_profile_models or {})
        self._registry = registry
        self._executor = executor
        self._store = store
        self._auth_store = auth_store
        # Session-reuse runs only: the host-side worker_run_id -> profile_id binding.
        self._browser_sessions = browser_sessions
        self._config = config
        self._prompt_override = _normalize_override(system_prompt)
        self._run_notes: list[str] = []
        if experiment_auth_name is not None:
            self._run_notes.append(
                "This experiment has an operator-provided authentication header named "
                f"{experiment_auth_name}. For authenticated HTTP tool calls, set "
                "auth_context_id to experiment_auth. The credential is held by the HTTP "
                "tool; do not supply its value or combine this context with session_id. "
                "Omit auth_context_id for anonymous requests."
            )
        self._output_guard = output_guard
        self._run_dir = run_dir
        self._document_hashes = dict(document_hashes or {})
        self._experiment_auth_name = experiment_auth_name
        self._trusted_xss_verifiers = trusted_xss_verifiers
        self._trusted_file_download_verifiers = trusted_file_download_verifiers
        self._contract_admission = contract_admission
        self._assurance_policy = assurance_policy
        self._sqli_binding = sqli_binding
        self._provider_keys = provider_keys
        self._extra_secrets = extra_secrets
        self._source_pin_callback = source_pin_callback
        self._observed_post_registry = observed_post_registry
        self._observed_post_gate = observed_post_gate
        # (worker_run_id, call_id, method, url) -> the run's write-policy ledger holds this
        # call's ticket. None (no write policy) keeps every observed POST route exact-grant only.
        self._observed_post_write_admission = observed_post_write_admission
        self._bola_list_registry = bola_list_registry
        self._bola_family_registry = bola_family_registry
        self._bola_discovery_registry = bola_discovery_registry
        self._bola_read_gate = bola_read_gate

    @property
    def run_notes_store(self) -> RunNotesStore | None:
        """The run's shared notes store (the engine checkpoints and restores it), or None."""
        return self._run_notes_store

    def _login_account_ref(self, arguments: Mapping[str, Any]) -> str | None:
        """Opaque account identity of one browser_login call, or None outside the target.

        A configured credential reference and a direct user_id name the same account, so the
        reference is resolved to its user first. Only the hash leaves this method."""
        url = arguments.get("url")
        origin = normalize_origin_from_url(url, require_origin_only=False) if isinstance(
            url, str
        ) else None
        if origin is None or (
            self._candidate_policy is not None
            and self._candidate_policy.url_scope_error("login url", url) is not None
        ):
            return None
        user = arguments.get("user_id")
        reference = arguments.get("credential_id")
        if isinstance(reference, str) and reference:
            configured = self._config.login_credentials.get(reference)
            if configured is None:
                return None
            user = configured.user_id
        if not isinstance(user, str) or not user.strip():
            return None
        material = json.dumps([origin, user.strip()], ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(material.encode()).hexdigest()[:32]

    def enable_operator_php_session(self, origin: str) -> None:
        """Tell workers the non-secret context ID without exposing the session value."""
        self._run_notes.append(
            "An operator supplied a PHP session for the exact origin "
            f"{json.dumps(origin)}. Use auth_context_id "
            f"{OPERATOR_PHP_AUTH_CONTEXT_ID!r} on same-origin HTTP and XSS tool requests. "
            "Never place the Cookie header or its value in tool arguments or reports. "
            "Do not use this auth context for other origins."
        )

    def prompt_parts(
        self,
        intent: IntentTask,
        definition: WorkerProfileDefinition,
        pinned_texts: tuple[str, ...] = (),
        required_work_ids: tuple[str, ...] = (),
        *,
        trust_boundary: str | None = None,
    ) -> WorkerPromptParts:
        """Assemble layers -> skills -> run notes -> per-intent harness & assignment blocks.

        `pinned_texts` is retained only for call-site compatibility; document contents
        never enter `role="system"` and are delivered fenced in the user message instead.
        """
        _ = pinned_texts
        blocks: list[str] = []
        if trust_boundary:
            blocks.append(f"[harness: trust_boundary={trust_boundary}]")
        blocks.extend(
            (
                ASSIGNMENT_DIVIDER,
                load_prompt("worker/intent_header.md", intent_id=intent.id, intent=intent.intent),
            )
        )
        if intent.target:
            blocks.append(load_prompt("worker/intent_target.md", target=intent.target))
        if required_work_ids:
            # Engine-computed IDs (validated by normalize_required_work), never planner text.
            blocks.append(
                load_prompt("worker/required_work.md", work_ids=", ".join(required_work_ids))
            )
        if intent.candidate_id:
            blocks.append(
                f"Selected XSS input candidate: {intent.candidate_id}. "
                "Collect new HTTP evidence in this worker; previous-worker call IDs only "
                "identify where the candidate was discovered. Do not infer PASS or FAIL "
                "from a candidate URL, response text, or another parameter's test."
            )
        if intent.bola_candidate_id:
            blocks.append(
                f"Selected BOLA candidate: {intent.bola_candidate_id}. "
                "For an observed POST, use only the private operator-bound case tool if it "
                "is present; its absence or REVIEW result does not authorize a generic write. "
                "Do not count a plan or approval as an executed verification."
            )
        blocks.append(intent.instructions)
        return WorkerPromptParts(
            _static_layers(definition, self._prompt_override),
            _profile_instructions(definition, self._snapshot),
            tuple(self._run_notes),
            tuple(blocks),
        )

    def execute_intent(
        self,
        intent: IntentTask,
        *,
        run_id: str,
        round_index: int,
        event_callback: Callable[[dict[str, Any]], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
        required_work_ids: tuple[str, ...] = (),
        prerequisite_outputs: tuple[tuple[str, str], ...] = (),
    ) -> WorkerExecutionArtifact:
        worker_run_id = uuid4().hex
        worker_boundary = uuid4().hex[:WORKER_BOUNDARY_LENGTH]
        worker_dir = self._run_dir / "workers" / intent.id
        worker_dir.mkdir(parents=True, exist_ok=True, mode=0o700 if intent.inputs else 0o777)
        if intent.inputs:
            worker_dir.chmod(0o700)
        log_path = worker_dir / f"{worker_run_id}.events.jsonl"

        definition = self._snapshot.profiles[intent.profile_id]
        intent_model = self._worker_profile_models.get(intent.profile_id, self._model)
        profile = WorkerProfile.general(model=intent_model, intent=intent, limits=self._config.loop)
        catalog, executor = _task_tooling(
            self._snapshot,
            definition,
            profile.allowed_tool_names,
            intent.max_tool_calls,
            self._registry,
            self._executor,
            self._private_sqlmap_tool,
            derive_from_profile=True,
            private_oracle_tool=self._private_oracle_tool,
        )
        pinned_texts: tuple[str, ...] = ()
        if intent.inputs:
            from base_harness.documents import read_document

            pinned_texts = tuple(
                read_document(self._run_dir, identifier, self._document_hashes[identifier])
                for identifier in intent.inputs
            )
            if intent.profile_id == "document_comparison":
                if len(pinned_texts) != 2 or any(len(text) > 8192 for text in pinned_texts):
                    raise ValueError("input_unavailable")
                executor = _PinnedComparisonExecutor(executor, pinned_texts)
        system_prompt = self.prompt_parts(
            intent,
            definition,
            required_work_ids=required_work_ids,
            trust_boundary=worker_boundary,
        ).system()
        user_task = _build_worker_user_message(
            intent.task,
            boundary=worker_boundary,
            prerequisite_outputs=prerequisite_outputs,
            pinned_inputs=(
                tuple(zip(intent.inputs, pinned_texts, strict=True)) if pinned_texts else ()
            ),
        )

        masked_transactions: dict[str, dict[str, Any]] = {}
        try:
            with (
                self._store.worker_binding(
                    worker_run_id,
                    run_id,
                    intent.id,
                    _scope_check(self._scope) if self._scope is not None else None,
                ),
                (
                    self._browser_sessions.bind_worker(worker_run_id, intent.profile_id)
                    if self._browser_sessions is not None else nullcontext()
                ),
                JsonlEventLog(log_path, worker_run_id) as raw_sink,
            ):
                if intent.bola_candidate_id and self._bola_list_registry is not None:
                    self._bola_list_registry.bind_selected_candidate(
                        worker_run_id, intent.bola_candidate_id
                    )
                    claim = self._bola_list_registry.claim_for(worker_run_id)
                    if claim is None and self._bola_family_registry is not None:
                        claim = self._bola_family_registry.claim_for(worker_run_id)
                    if claim is not None and self._bola_read_gate is not None:
                        self._bola_read_gate.arm(worker_run_id, claim)
                if (
                    intent.bola_candidate_id
                    and self._observed_post_registry is not None
                    and self._store.designate_pinned_observed_post(
                        worker_run_id, intent.bola_candidate_id
                    )
                ):
                    self._observed_post_registry.bind_selected_candidate(
                        worker_run_id, intent.bola_candidate_id
                    )
                if (
                    self._observed_post_gate is not None
                    and self._observed_post_write_admission is not None
                    and _observed_post_policy_writer(intent)
                ):
                    admission = self._observed_post_write_admission
                    self._observed_post_gate.bind_policy_writer(
                        worker_run_id,
                        lambda call_id, method, url: admission(
                            worker_run_id, call_id, method, url
                        ),
                    )
                known_secrets = _WorkerSecrets(
                    self._store,
                    worker_run_id,
                    self._provider_keys,
                    extra_secrets=self._extra_secrets,
                )
                # Iter54 run notes: a private-visibility worker (pinned private documents or a
                # private text-tool profile) neither receives nor writes shared notes. Any other
                # worker gets the screened notes at the end of its user message, never in the
                # system prompt, so the profile's cached system prefix is unchanged.
                notes_store = (
                    self._run_notes_store
                    if not (intent.inputs or definition.private_tools) else None
                )
                notes_delivery: dict[str, Any] | None = None
                if notes_store is not None:
                    delivered, withheld = notes_store.deliverable(known_secrets())
                    block = render_worker_notes_block(delivered, boundary=worker_boundary)
                    if block:
                        user_task = f"{user_task}\n\n{block}"
                    notes_delivery = {
                        "count": len(delivered),
                        "withheld": withheld,
                        "bytes": len(block.encode("utf-8")),
                        "note_ids": [note.note_id for note in delivered],
                    }
                sink = _ForwardingEventSink(
                    raw_sink,
                    worker_run_id,
                    None if intent.inputs else event_callback,
                    known_secrets,
                    public_task=intent.task if user_task != intent.task else None,
                    login_account_ref=self._login_account_ref,
                    run_notes=self._run_notes_store is not None,
                )
                if notes_store is not None and notes_delivery is not None:
                    sink.emit(EventType.RUN_NOTE_DELIVERED, **notes_delivery)
                    # A stamped task allowlist is closed at dispatch (BUG-32).
                    if (intent.max_tool_calls > 0 and not profile.allowed_tool_names
                            and not tool_free(definition)):
                        catalog = RunNoteCatalog(catalog, record_run_note_spec())
                        executor = RunNoteExecutor(
                            executor,
                            notes_store,
                            round_index=round_index,
                            producer_intent_id=intent.id,
                            private=False,
                            extra_secret_values=known_secrets,
                            on_event=lambda name, data, sink=sink: sink.emit(
                                EventType(name), **data
                            ),
                        )
                loop = AgentLoop(
                    _CancellableModelClient(profile.model, cancel_check),
                    catalog,
                    executor,
                    sink,
                    profile.loop_limits,
                    cancel_check=cancel_check,
                    system_prompt=system_prompt,
                    output_guard=self._output_guard,
                    trusted_xss_verifiers=self._trusted_xss_verifiers,
                    trusted_file_download_verifiers=self._trusted_file_download_verifiers,
                    trusted_sqli_verifier=(
                        self._sqli_binding.verify if self._sqli_binding is not None else None
                    ),
                    # The private host verifier specs built for this run's store; the loop
                    # attests only a result the executor dispatched to that exact object, and
                    # binds it to this engine run.
                    trusted_host_verifiers={
                        tool.name: tool
                        for tool in (
                            self._private_sqlmap_tool, self._private_oracle_tool,
                            self._xss_stored_flow_tool, *self._coverage_verifier_tools,
                        )
                        if tool is not None
                    } or None,
                    trusted_bola_read_verifier=self._bola_read_verifier_tool,
                    host_run_id=run_id,
                    enable_budget_warnings=True,
                    enable_wrapup=True,
                    contract_admission=self._contract_admission,
                    assurance_policy=self._assurance_policy,
                    evidence_lookup=(
                        lambda call_id: self._store.record(worker_run_id, call_id)
                    ),
                )
                result = _mask_worker_result(
                    loop.run(
                        user_task,
                        run_id=worker_run_id,
                        capability_digest=self._snapshot.digest,
                        boundary=worker_boundary,
                        # Family of the host-assigned work (profile, selected candidate,
                        # declared chain): a renamed check cannot leave its family.
                        host_family=host_family_for_intent(
                            profile_id=intent.profile_id,
                            candidate_id=intent.candidate_id,
                            bola_candidate_id=intent.bola_candidate_id,
                            xss_chain=intent.xss_chain,
                        ),
                    ),
                    known_secrets(),
                )
                if result.task != intent.task:
                    result = replace(result, task=intent.task)
                if self._source_pin_callback is not None:
                    self._source_pin_callback(worker_run_id, run_id, intent.id)
            masked_transactions = self._store.records(worker_run_id)
            sqli_chain_records: tuple[SqliChainRecord, ...] = ()
            sqli_review_records: tuple[SqliReviewRecord, ...] = ()
            if self._sqli_binding is not None:
                # Facts come from the unmasked captures the verifier itself read.
                sqli_chain_records, sqli_review_records = _sqli_attestation_records(
                    self._store, worker_run_id, result
                )
            eligible_normal_get_ids = frozenset(
                tx_id for tx_id in masked_transactions
                if self._store.normal_preview_source_status(worker_run_id, tx_id) is True
            )
            eligible_discovery_get_ids = (
                self._bola_discovery_registry.eligible_ids(worker_run_id)
                if self._bola_discovery_registry is not None else frozenset()
            )
        finally:
            # The worker's admitted discoveries leave the ledger whether or not a summary is
            # built from them: a worker without a summary contributes no discovery.
            admitted = (
                self._discovery_ledger.take(worker_run_id)
                if self._discovery_ledger is not None else ()
            )
            if self._auth_store is not None:
                self._auth_store.release_unpublished_worker_logins(worker_run_id)
            if self._bola_list_registry is not None:
                self._bola_list_registry.clear_selected_candidate(worker_run_id)
            if self._observed_post_registry is not None:
                self._observed_post_registry.clear_selected_candidate(worker_run_id)
            if self._observed_post_gate is not None:
                self._observed_post_gate.release_policy_writer(worker_run_id)
            self._store.discard(worker_run_id)

        if intent.inputs:
            # The model may quote either document or a comparison excerpt. Keep the
            # detailed worker log private; publish only a fixed completion marker.
            result = replace(
                result,
                final_text=(
                    "Private document work completed."
                    if result.stop_reason is StopReason.COMPLETED else ""
                ),
                findings=(),
                verified_xss_executions=(),
                verified_file_download_executions=(),
                verified_sqli_executions=(),
                attested_sqli_reviews=(),
                verified_bola_read_executions=(),
                host_attestations=(),
                assessments=(),
                error="document_worker_failed" if result.error else "",
            )
            sink.records.clear()
            sqli_chain_records = ()
            sqli_review_records = ()
            admitted = ()
        result = replace(result, log_path=str(log_path))
        summary = _summarize_worker(
            intent=intent,
            worker_run_id=worker_run_id,
            round_index=round_index,
            result=result,
            records=sink.records,
            masked_transactions=masked_transactions,
            eligible_normal_get_ids=eligible_normal_get_ids,
            eligible_discovery_get_ids=eligible_discovery_get_ids,
            surface_maps=sink.xss_surface_maps,
            document_link_input_leads=sink.document_link_input_leads,
            api_inventories=sink.api_inventories,
            api_inventory_failures=sink.api_inventory_failures,
            api_inventory_attempts=sink.api_inventory_attempts,
            api_inventory_omitted_count=sink.api_inventory_omitted_count,
            run_api_inventory_pages=sink.run_api_inventory_pages,
            e2e_observations=sink.e2e_observations,
            candidate_policy=self._candidate_policy,
            login_results=sink.login_results,
            sqli_chain_records=sqli_chain_records,
            sqli_review_records=sqli_review_records,
            admitted_discoveries=admitted,
        )
        if self._observed_post_gate is not None:
            for candidate in summary.discovered_bola_candidates:
                if candidate.method == "POST" and candidate.source_kind == "observed_post":
                    self._observed_post_gate.guard_observed_url(candidate.url)
        return WorkerExecutionArtifact(
            intent_id=intent.id,
            worker_run_id=worker_run_id,
            result=result,
            log_path=str(log_path),
            transactions_path="",
            reports={},
            summary=summary,
            masked_transactions=masked_transactions,
        )
