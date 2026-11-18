"""기본 HTTP 수집·파일 조회·판정 기록 도구를 제공한다."""


import httpx

from base_harness.config import ToolLimits
from base_harness.protocols import ModelClient
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.browser_agent import (
    BrowserApprovalPrompt,
    BrowserCredentialStore,
    autonomous_browser_observer_tool,
)
from base_harness.tools.browser_observer import BrowserObservationStore, browser_observer_tool
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolSpec

from .blind_sqli import blind_sqli_tools
from .bola import bola_tools
from .bola_case import bola_case_tools
from .bola_discovery import bola_discovery_tools
from .bola_scan_plan import bola_scan_plan_tool
from .files import read_file_tool
from .findings import report_finding_tool
from .http import ProxySource, http_tools
from .sqli import sqli_tools
from .sqlmap import sqlmap_scan_tool

__all__ = [
    "blind_sqli_tools",
    "bola_tools",
    "bola_case_tools",
    "bola_discovery_tools",
    "bola_scan_plan_tool",
    "default_tools",
    "http_tools",
    "read_file_tool",
    "report_finding_tool",
    "sqlmap_scan_tool",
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
    allow_bola_inventory_registration: bool = False,
    transport: httpx.BaseTransport | None = None,
    proxy: ProxySource | None = None,
) -> list[ToolSpec]:
    """기본 제공 도구를 등록 순서대로 반환한다. 모두 같은 트랜잭션 저장소를 쓴다."""
    auth_store = auth_store if auth_store is not None else AuthContextStore()
    tools = [
        *http_tools(store, limits, auth_store=auth_store, transport=transport, proxy=proxy),
        read_file_tool(),
        report_finding_tool(
            store, require_sqli_verifier=True, require_bola_verifier=True
        ),
        *sqli_tools(store),
        *blind_sqli_tools(store),
        *bola_discovery_tools(
            store,
            auth_store,
            allow_inventory_registration=allow_bola_inventory_registration,
        ),
        bola_scan_plan_tool(),
        *bola_tools(store, auth_store),
        *bola_case_tools(store, auth_store),
    ]
    if browser_store is not None:
        tools.append(browser_observer_tool(browser_store))
        if browser_credentials is not None and browser_model is not None:
            tools.append(
                autonomous_browser_observer_tool(
                    browser_store,
                    browser_credentials,
                    browser_model,
                    approval_prompt=browser_approval_prompt,
                )
            )
    return tools
