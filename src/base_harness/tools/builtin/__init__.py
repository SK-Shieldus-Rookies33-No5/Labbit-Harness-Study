"""기본 HTTP 수집·파일 조회·판정 기록 도구를 제공한다."""

import httpx

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.protocols import ModelClient
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.browser_agent import (
    BrowserApprovalPrompt, BrowserCredentialStore, autonomous_browser_observer_tool,
)
from base_harness.tools.browser_observer import BrowserObservationStore, browser_observer_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolSpec

from .bola.access_plan import bola_plan_tool
from .bola.candidates import bola_find_candidates_tool
from .bola.case import bola_case_tools
from .bola.inventory import bola_register_inventory_tool
from .bola.replay import bola_replay_plan_tool
from .bola.scan_plan import bola_scan_plan_tool
from .bola_legacy import bola_tools as legacy_bola_tools
from .bola_case import bola_case_tools as legacy_bola_case_tools
from .common.browser_login import browser_login_tool
from .common.e2e_body import prepare_e2e_body_tool
from .common.endpoints import discover_endpoints_tool
from .common.files import read_file_tool
from .common.findings import report_finding_tool
from .common.http import ProxySource, http_tools
from .http_legacy import http_tools as legacy_http_tools
from .file_download.case import TraversalCase
from .file_download.plan import file_download_plan_tool
from .file_download.surface import surface_tools
from .file_download.verify import file_download_verify_tool
from .sqli import sqli_tools
from .sqli.blind_sqli import blind_sqli_tools
from .sqli.capture_review import sqli_review_captures_tool
from .sqli.sqlmap import sqlmap_scan_tool
from .xss.browser_runtime import BrowserObserver, xss_browser_observe_tool
from .xss.discovery import xss_discover_inputs_tool
from .xss.js_discovery import xss_js_discover_inputs_tool
from .xss.probe_plan import xss_probe_plan_tool
from .xss.reflected_dom import (
    xss_browser_probe_tool,
    xss_verify_dom_tool,
    xss_verify_reflected_tool,
)
from .xss.stored_generic import (
    xss_browser_observe_stored_generic_tool,
    xss_verify_stored_generic_tool,
)
from .xss.verdict import XssObservationStore, xss_verify_stored_tool
from .xss.xss_context import xss_reflection_context_tool

__all__ = [
    "blind_sqli_tools",
    "browser_login_tool",
    "prepare_e2e_body_tool",
    "bola_find_candidates_tool",
    "bola_register_inventory_tool",
    "bola_plan_tool",
    "bola_case_tools",
    "bola_scan_plan_tool",
    "bola_replay_plan_tool",
    "default_tools",
    "discover_endpoints_tool",
    "file_download_plan_tool",
    "file_download_verify_tool",
    "http_tools",
    "read_file_tool",
    "report_finding_tool",
    "sqlmap_scan_tool",
    "surface_tools",
    "xss_reflection_context_tool",
    "xss_discover_inputs_tool",
    "xss_js_discover_inputs_tool",
    "xss_probe_plan_tool",
    "XssObservationStore",
    "BrowserObserver",
    "xss_browser_observe_tool",
    "xss_browser_probe_tool",
    "xss_verify_reflected_tool",
    "xss_verify_dom_tool",
    "xss_verify_stored_tool",
    "xss_verify_stored_generic_tool",
    "xss_browser_observe_stored_generic_tool",
]


def default_tools(
    store: TransactionStore,
    limits: ToolLimits,
    *,
    auth_store: AuthContextStore | None = None,
    browser_store: BrowserObservationStore | None = None,
    browser_credentials: BrowserCredentialStore | None = None,
    browser_model: ModelClient | None = None,
    browser_approval_prompt: BrowserApprovalPrompt | None = None,
    legacy_bola: bool = False,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
    xss_observations: XssObservationStore | None = None,
    xss_live_browser: bool = False,
    xss_browser_policy: PolicyConfig | None = None,
    xss_browser_observer: BrowserObserver | None = None,
    observed_download_urls: tuple[str, ...] = (),
    file_download_case: TraversalCase | None = None,
    browser_login_policy: PolicyConfig | None = None,
) -> list[ToolSpec]:
    """기본 제공 도구를 등록 순서대로 반환한다. 모두 같은 트랜잭션 저장소를 쓴다."""
    observations = xss_observations if xss_observations is not None else XssObservationStore()
    if xss_live_browser and xss_browser_policy is None:
        raise ValueError("xss_live_browser requires an explicit browser policy")
    if xss_live_browser and xss_browser_observer is None:
        raise ValueError("xss_live_browser requires a network-confined operator observer")
    tools = [
        *(legacy_http_tools if legacy_bola else http_tools)(
            store, limits, auth_store=auth_store, transport=transport, proxy=proxy
        ),
        *(
            [browser_login_tool(auth_store, browser_login_policy)]
            if auth_store is not None and browser_login_policy is not None
            else []
        ),
        read_file_tool(),
        *(
            [prepare_e2e_body_tool(browser_login_policy)]
            if browser_login_policy is not None
            else []
        ),
        discover_endpoints_tool(store),
        *(surface_tools(observed_download_urls) if observed_download_urls else []),
        *(
            [
                file_download_plan_tool(file_download_case),
                file_download_verify_tool(store, file_download_case),
            ]
            if file_download_case is not None
            else []
        ),
        bola_find_candidates_tool(store),
        bola_scan_plan_tool(),
        *([legacy_bola_tools(store, auth_store)[0] if legacy_bola else bola_plan_tool(auth_store)]
          if auth_store is not None else []),
        *([legacy_bola_tools(store, auth_store)[1]] if legacy_bola and auth_store is not None else []),
        *([bola_replay_plan_tool(store, auth_store)] if auth_store is not None else []),
        *([bola_register_inventory_tool(store, auth_store)] if auth_store is not None else []),
        *((legacy_bola_case_tools if legacy_bola else bola_case_tools)(store, auth_store)
          if auth_store is not None else []),
        xss_reflection_context_tool(store),
        xss_discover_inputs_tool(store),
        xss_js_discover_inputs_tool(store),
        xss_probe_plan_tool(store, repeat_safe_targets=(
            xss_browser_policy.repeat_safe_get_targets if xss_browser_policy else ()
        )),
        xss_verify_stored_tool(store, observations),
        xss_verify_stored_generic_tool(store, observations),
        xss_verify_reflected_tool(store, observations),
        xss_verify_dom_tool(store, observations),
        *(
            [
                xss_browser_observe_tool(
                    store,
                    observations,
                    xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
                xss_browser_probe_tool(
                    store,
                    observations,
                    xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
                xss_browser_observe_stored_generic_tool(
                    store,
                    observations,
                    xss_browser_observer,
                    policy=xss_browser_policy,
                    auth_store=auth_store,
                ),
            ]
            if xss_live_browser
            else []
        ),
        report_finding_tool(
            store,
            require_sqli_verifier=True,
            require_bola_verifier=True,
            require_xss_verifier=True,
            require_file_download_verifier=True,
        ),
        *sqli_tools(store),
        *blind_sqli_tools(store),
        sqli_review_captures_tool(store),
    ]
    if browser_store is not None:
        tools.append(browser_observer_tool(browser_store))
        if browser_credentials is not None and browser_model is not None:
            tools.append(autonomous_browser_observer_tool(
                browser_store, browser_credentials, browser_model,
                approval_prompt=browser_approval_prompt,
            ))
    return tools
