"""Per-run host wiring of the opt-in research tools `web_search` and `code_sandbox`.

The engine registers both specs on every run registry it builds from the default tools; a
profile still decides who receives them (`general` lists `web_search`, only the
`sandbox_only` comparison profile lists `code_sandbox`). Every safety input is bound to the
one engine run here, never to the model:

* `web_search`: the backend comes from host environment only (`build_search_provider_from_env`;
  none or an invalid one means every call returns `search_provider_unconfigured`). A query is
  screened against the run's literal secrets, auth context handles, credential shapes and the
  run-secret index (`run_notes.screen_note_text`, fail-closed on an unanswered probe), and
  against every scope target host and allowed host of the run.
* `code_sandbox`: `allow_network=true` is bound at call time to the run's live recording proxy
  and its CA file. Without a running proxy the call fails closed with `proxy_required` before
  anything is spawned. Output is redacted with the run's literal secrets and withheld when the
  run-secret index matches or cannot answer.
* Iter67: each networked call gets its own proxy session credential (`register_session`),
  bound to the calling worker, its planner run and intent, and revoked when the call returns.
  The proxy files the child's captures under that worker (`sandbox-<uuid>` transaction IDs),
  never as a verified sender. The credential reaches only the child's proxy variables and is
  masked in its output.
* Iter67: `input_refs` name captures of the calling worker (its own tool calls, or its own
  proxy captures such as earlier sandbox requests). Each is mounted as its masked transaction
  record JSON; another worker's capture, an unknown ID, or a record the run's secrets screen
  matches (or cannot certify) is refused before anything is spawned.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from typing import Any, Protocol
from urllib.parse import urlsplit

from base_harness.protocols import OutputGuard
from base_harness.redaction import expand_literal_secrets, mask_record, mask_text
from base_harness.run_notes import screen_note_text
from base_harness.tools.builtin.common.code_sandbox_tool import (
    InputRefRejected,
    make_code_sandbox_tool,
)
from base_harness.tools.builtin.common.web_search_tool import make_web_search_tool
from base_harness.tools.code_sandbox import MAX_TIMEOUT_S
from base_harness.tools.web_search import (
    SecretMatcher,
    WebSearchProvider,
    build_search_provider_from_env,
)
from base_harness.types import ToolContext, ToolOutput, ToolSpec

WEB_SEARCH_TOOL = "web_search"
CODE_SANDBOX_TOOL = "code_sandbox"
RESEARCH_TOOL_NAMES = frozenset({WEB_SEARCH_TOOL, CODE_SANDBOX_TOOL})
# `TransactionStore.run_text_contains_secret` answers None (a match) above 8,192 characters.
# Overlapping windows let a sandbox output up to its 64 KiB cap be probed; a fingerprinted
# secret of at most `_SECRET_WINDOW_STEP` characters always lies wholly inside one window.
_SECRET_WINDOW = 8192
_SECRET_WINDOW_STEP = 4096
# Transaction-ID prefix (and `execution.session_binding`) of sandbox proxy captures.
SANDBOX_SESSION_LABEL = "sandbox"
# A session outlives the longest sandbox call (60 s plus cleanup) and is revoked on return.
_SESSION_TTL_S = MAX_TIMEOUT_S + 30.0
WorkerBinding = Callable[[str], "tuple[str, str] | None"]


class RunSecretStore(Protocol):
    def run_text_contains_secret(self, run_id: str, text: str) -> bool | None: ...


class RecordingProxy(Protocol):
    @property
    def is_running(self) -> bool: ...

    @property
    def proxy_url(self) -> str: ...

    @property
    def ca_file(self) -> str: ...


class WorkerCaptureStore(Protocol):
    """The part of `TransactionStore` the sandbox input mount reads."""

    def record(self, run_id: str, transaction_id: str) -> dict[str, Any] | None: ...

    def get_worker_binding(self, worker_run_id: str) -> tuple[str, str] | None: ...

    @property
    def traffic_store(self) -> Any | None: ...


def research_blocked_hosts(
    target_urls: Iterable[str], *host_lists: Iterable[str],
) -> tuple[str, ...]:
    """Host names a public search query must never carry: scope targets and allowed hosts.

    A `host:port` or `[v6]:port` entry is reduced to its host. An entry that does not parse is
    kept as written, so query screening rejects every query (fail closed) rather than silently
    dropping a target.
    """
    hosts: dict[str, None] = {}
    for url in target_urls:
        try:
            name = urlsplit(url).hostname
        except ValueError:
            name = None
        hosts.setdefault(name or url, None)
    for entries in host_lists:
        for entry in entries:
            try:
                name = urlsplit("//" + entry).hostname
            except ValueError:
                name = None
            hosts.setdefault(name or entry, None)
    return tuple(host for host in hosts if host)


def run_secret_matcher(
    store: RunSecretStore,
    run_id: str,
    *,
    known_secrets: Callable[[], Sequence[str]],
    context_ids: Callable[[], Iterable[str]] | None = None,
) -> SecretMatcher:
    """A coverage-aware secret matcher bound to one engine run, for `web_search`.

    True on any screen hit (the run notes screen: literal secrets, auth handles, credential
    shapes, run-secret index); an unanswered index probe is a hit too. False certifies a miss.
    """

    def matches(text: str) -> bool:
        hit = screen_note_text(
            text,
            known_secrets(),
            run_secret_check=lambda form: store.run_text_contains_secret(run_id, form),
            context_ids=tuple(context_ids()) if context_ids is not None else (),
        )
        return hit is not None

    return matches


class RunSecretIndexView:
    """`code_sandbox.SecretIndex` over one engine run's secret index.

    `contains` is True for a match and for an unanswered probe (an incomplete index cannot
    certify absence), so the sandbox withholds that output.
    """

    def __init__(self, store: RunSecretStore, run_id: str) -> None:
        self._store = store
        self._run_id = run_id

    def contains(self, decoded_path: str) -> bool:
        start = 0
        while True:
            window = decoded_path[start:start + _SECRET_WINDOW]
            if self._store.run_text_contains_secret(self._run_id, window) is not False:
                return True
            if start + _SECRET_WINDOW >= len(decoded_path):
                return False
            start += _SECRET_WINDOW_STEP


def run_web_search_tool(
    *,
    output_guard: OutputGuard,
    secret_matcher: SecretMatcher,
    blocked_hosts: Iterable[str],
    provider_factory: Callable[[], WebSearchProvider | None] | None = None,
) -> ToolSpec:
    """The run's one `web_search` spec (its call budget is shared by every worker of the run).

    The backend comes from the host environment; a misconfigured one (for example an invalid
    `SEARXNG_BASE_URL`) registers the tool unconfigured instead of failing the run.
    """
    try:
        provider = (provider_factory or build_search_provider_from_env)()
    except ValueError:
        provider = None
    return make_web_search_tool(
        provider,
        output_guard=output_guard,
        secret_matcher=secret_matcher,
        blocked_hosts=tuple(blocked_hosts),
    )


def _live_proxy(
    source: Callable[[], RecordingProxy | None],
) -> tuple[RecordingProxy, str, str] | None:
    """(proxy, proxy_url, ca_file) of the run's running recording proxy, or None (fail closed)."""
    try:
        proxy = source()
        if proxy is None or not proxy.is_running:
            return None
        url, ca_file = proxy.proxy_url, proxy.ca_file
    except Exception:
        return None
    if not url or not ca_file:
        return None
    return proxy, url, ca_file


def _correlation(
    worker_binding: WorkerBinding | None, worker_run_id: str,
) -> tuple[str, str]:
    """(planner run, intent) of a worker; an unbound worker is its own run (as http.py)."""
    binding = worker_binding(worker_run_id) if worker_binding is not None else None
    return binding if binding is not None else (worker_run_id, "")


_MAX_REPORTED_TRANSACTIONS = 50


def run_code_sandbox_tool(
    *,
    proxy_source: Callable[[], RecordingProxy | None],
    known_secrets: Callable[[], Sequence[str]],
    secret_index: RunSecretIndexView | None,
    worker_binding: WorkerBinding | None = None,
    input_provider: Callable[[str, ToolContext], str | bytes | None] | None = None,
    ingest_transaction: Callable[[str, str], bool] | None = None,
    factory: Callable[..., ToolSpec] = make_code_sandbox_tool,
) -> ToolSpec:
    """The run's `code_sandbox` spec, bound per call to the live recording proxy and secrets.

    The proxy starts with the run's resources (after the registry is built) and stops with
    them, so the binding is read when each call runs. No proxy means no `proxy_url`, and a
    call with `allow_network=true` returns `proxy_required`. A proxy that issues sessions
    (`HttpForwardProxy.register_session`) gets one per networked call, bound to the calling
    worker (`context.run_id`) and revoked when the call returns; a proxy that should issue
    one but cannot is treated as absent (`proxy_required`).
    """
    prototype = factory()

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput | str:
        live = _live_proxy(proxy_source) if arguments.get("allow_network") else None
        session: tuple[str, str] | None = None
        close_fn: Callable[[str], tuple[tuple[str, str, str, int], ...]] | None = None
        revoke: Callable[[str], None] | None = None
        if live is not None:
            register = getattr(live[0], "register_session", None)
            if callable(register):
                parent_run_id, intent_id = _correlation(worker_binding, context.run_id)
                reg_kwargs: dict[str, Any] = {
                    "worker_run_id": context.run_id,
                    "parent_run_id": parent_run_id,
                    "intent_id": intent_id,
                    "label": SANDBOX_SESSION_LABEL,
                    "ttl_s": _SESSION_TTL_S,
                }
                if "parent_call_id" in inspect.signature(register).parameters:
                    reg_kwargs["parent_call_id"] = context.call_id
                try:
                    session = register(**reg_kwargs)
                    maybe_close = getattr(live[0], "close_session", None)
                    close_fn = maybe_close if callable(maybe_close) else None
                    revoke = live[0].revoke_session
                except Exception:
                    live = None  # no attributable session: no network (fail closed)
        secrets_tuple = tuple(known_secrets())
        captured: tuple[tuple[str, str, str, int], ...] = ()
        try:
            bound = factory(
                proxy_url=live[1] if live is not None else None,
                proxy_ca_file=live[2] if live is not None else None,
                proxy_credentials=session,
                input_provider=input_provider,
                known_secrets=secrets_tuple,
                secret_index=secret_index,
            )
            result = bound.handler(arguments, context)
        finally:
            if session is not None:
                if close_fn is not None:
                    captured = close_fn(session[0])
                elif revoke is not None:
                    revoke(session[0])
        if not captured:
            return result
        ingested_ids: list[str] = []
        if ingest_transaction is not None:
            for tx_id, _method, _url, _status in captured:
                if ingest_transaction(context.run_id, tx_id):
                    ingested_ids.append(tx_id)
        content = result.content if isinstance(result, ToolOutput) else str(result)
        is_error = result.is_error if isinstance(result, ToolOutput) else False
        try:
            payload = json.loads(content)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            expanded_secrets = expand_literal_secrets(secrets_tuple)
            payload["recorded_transactions"] = [
                {
                    "call_id": tx_id,
                    "method": method,
                    "url": mask_text(url, expanded_secrets),
                    "status": status,
                }
                for tx_id, method, url, status in captured[:_MAX_REPORTED_TRANSACTIONS]
            ]
            payload["recorded_transaction_count"] = len(captured)
            payload["recorded_transactions_truncated"] = (
                len(captured) > _MAX_REPORTED_TRANSACTIONS
            )
            content = json.dumps(payload, ensure_ascii=False)
        if isinstance(result, ToolOutput):
            return replace(
                result, content=content, child_evidence_ids=tuple(ingested_ids),
            )
        return ToolOutput(
            content, is_error=is_error, child_evidence_ids=tuple(ingested_ids),
        )

    return replace(prototype, handler=handler)


def run_sandbox_input_provider(
    store: WorkerCaptureStore,
    *,
    known_secrets: Callable[[], Sequence[str]],
    secret_index: RunSecretIndexView | None,
) -> Callable[[str, ToolContext], bytes | None]:
    """Resolve a `code_sandbox` input ref to one of the calling worker's own captures.

    Looked up in order: the worker's in-memory tool captures (`TransactionStore.record`, a
    masked copy) and the run's durable traffic rows filed under this worker (its proxy
    captures, including earlier sandbox requests; `reference` rows copy another worker's
    capture and are skipped). The mount is the masked record as JSON. A ref captured only by
    another worker of the run is refused by name; an unknown one returns None. Content that
    still shows a literal run secret, or that the run-secret index matches or cannot certify,
    is refused (fail closed).
    """

    def screen(content: str) -> None:
        if any(secret in content for secret in expand_literal_secrets(known_secrets())):
            raise InputRefRejected("withheld: it may contain a run secret")
        if secret_index is not None:
            try:
                hit = secret_index.contains(content)
            except Exception:
                hit = True
            if hit:
                raise InputRefRejected("withheld: it may contain a run secret")

    def provide(ref: str, context: ToolContext) -> bytes | None:
        worker_run_id = context.run_id
        record: dict[str, Any] | None = store.record(worker_run_id, ref)
        if record is None:
            parent_run_id, _ = _correlation(store.get_worker_binding, worker_run_id)
            sink = store.traffic_store
            if sink is None:
                return None
            try:
                own = sink.get(
                    run_id=parent_run_id, worker_run_id=worker_run_id, transaction_id=ref,
                )
                if own is not None and getattr(own, "source", "") != "reference":
                    record = mask_record(dict(own.record))
                elif sink.search(run_id=parent_run_id, transaction_id=ref, limit=1):
                    raise InputRefRejected(
                        "captured by another worker; only this worker's own captures mount"
                    )
            except InputRefRejected:
                raise
            except Exception as exc:
                raise InputRefRejected("capture lookup failed") from exc
            if record is None:
                return None
        content = json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
        screen(content)
        return content.encode("utf-8")

    return provide


_MAX_UNRESOLVED_SEARCH_QUERIES = 5
_MAX_UNRESOLVED_SEARCH_RESULTS = 3


def supplement_unresolved_hints(
    queries: Sequence[str],
    *,
    output_guard: OutputGuard | None = None,
    secret_matcher: SecretMatcher,
    blocked_hosts: Sequence[str],
    provider: WebSearchProvider | None = None,
    max_queries: int = _MAX_UNRESOLVED_SEARCH_QUERIES,
    max_results: int = _MAX_UNRESOLVED_SEARCH_RESULTS,
) -> tuple[dict[str, Any], ...]:
    """H77 (2a17a63): host-mediated, read-only public search supplement at the unresolved boundary.

    Runs each bounded query through the run's fail-closed `web_search` tool spec (rejecting
    secrets, target hosts, private IPs, or an unconfigured provider). Every returned entry is
    explicitly marked `evidence_eligible=False` and never enters findings, evidence, or verdicts.
    """
    if not queries or max_queries < 1 or max_results < 1:
        return ()
    if output_guard is None:
        from base_harness.safety import PatternOutputGuard

        output_guard = PatternOutputGuard()
    capped_queries = min(max_queries, _MAX_UNRESOLVED_SEARCH_QUERIES)
    capped_results = min(max_results, _MAX_UNRESOLVED_SEARCH_RESULTS)
    spec = run_web_search_tool(
        output_guard=output_guard,
        secret_matcher=secret_matcher,
        blocked_hosts=blocked_hosts,
        provider_factory=(
            (lambda: provider) if provider is not None else build_search_provider_from_env
        ),
    )
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    ctx = ToolContext("unresolved-search", "unresolved-search")
    for raw_query in queries:
        if len(entries) >= capped_queries:
            break
        if not isinstance(raw_query, str):
            continue
        query = " ".join(raw_query.split()).strip()
        if not query or query.lower() in seen:
            continue
        seen.add(query.lower())
        out = spec.handler({"query": query, "max_results": capped_results}, ctx)
        if isinstance(out, ToolOutput) and out.is_error:
            continue
        content = out.content if isinstance(out, ToolOutput) else str(out)
        try:
            payload = json.loads(content)
        except ValueError:
            continue
        if not isinstance(payload, dict) or payload.get("error"):
            continue
        results = payload.get("results")
        if not isinstance(results, list) or not results:
            continue
        entries.append({
            "query": query,
            "evidence_eligible": False,
            "results": results[:capped_results],
        })
    return tuple(entries)


__all__ = [
    "CODE_SANDBOX_TOOL",
    "RESEARCH_TOOL_NAMES",
    "WEB_SEARCH_TOOL",
    "SANDBOX_SESSION_LABEL",
    "RunSecretIndexView",
    "research_blocked_hosts",
    "run_code_sandbox_tool",
    "run_sandbox_input_provider",
    "run_secret_matcher",
    "run_web_search_tool",
    "supplement_unresolved_hints",
]
