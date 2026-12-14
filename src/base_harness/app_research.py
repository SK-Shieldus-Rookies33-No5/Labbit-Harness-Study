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
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from typing import Any, Protocol
from urllib.parse import urlsplit

from base_harness.protocols import OutputGuard
from base_harness.run_notes import screen_note_text
from base_harness.tools.builtin.common.code_sandbox_tool import make_code_sandbox_tool
from base_harness.tools.builtin.common.web_search_tool import make_web_search_tool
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


class RunSecretStore(Protocol):
    def run_text_contains_secret(self, run_id: str, text: str) -> bool | None: ...


class RecordingProxy(Protocol):
    @property
    def is_running(self) -> bool: ...

    @property
    def proxy_url(self) -> str: ...

    @property
    def ca_file(self) -> str: ...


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


def _live_proxy(source: Callable[[], RecordingProxy | None]) -> tuple[str, str] | None:
    """(proxy_url, ca_file) of the run's running recording proxy, or None (fail closed)."""
    try:
        proxy = source()
        if proxy is None or not proxy.is_running:
            return None
        url, ca_file = proxy.proxy_url, proxy.ca_file
    except Exception:
        return None
    if not url or not ca_file:
        return None
    return url, ca_file


def run_code_sandbox_tool(
    *,
    proxy_source: Callable[[], RecordingProxy | None],
    known_secrets: Callable[[], Sequence[str]],
    secret_index: RunSecretIndexView | None,
    factory: Callable[..., ToolSpec] = make_code_sandbox_tool,
) -> ToolSpec:
    """The run's `code_sandbox` spec, bound per call to the live recording proxy and secrets.

    The proxy starts with the run's resources (after the registry is built) and stops with
    them, so the binding is read when each call runs. No proxy means no `proxy_url`, and a
    call with `allow_network=true` returns `proxy_required`.
    """
    prototype = factory()

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput | str:
        proxy = _live_proxy(proxy_source)
        bound = factory(
            proxy_url=proxy[0] if proxy is not None else None,
            proxy_ca_file=proxy[1] if proxy is not None else None,
            known_secrets=tuple(known_secrets()),
            secret_index=secret_index,
        )
        return bound.handler(arguments, context)

    return replace(prototype, handler=handler)


__all__ = [
    "CODE_SANDBOX_TOOL",
    "RESEARCH_TOOL_NAMES",
    "WEB_SEARCH_TOOL",
    "RunSecretIndexView",
    "research_blocked_hosts",
    "run_code_sandbox_tool",
    "run_secret_matcher",
    "run_web_search_tool",
]
