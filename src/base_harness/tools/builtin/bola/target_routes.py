"""BOLA discovery route definitions of the current test target, owned by the BOLA tools.

These paths and patterns describe the account and inquiry API shape of the current
test target. They moved here verbatim from the former shared module
`base_harness.bola_routes`: the planner may import only shared contracts (see
tests/test_architecture.py), so it no longer imports them. The composition root
(`base_harness.app`) passes `BANK_ROUTES` to the planner as a
`base_harness.protocols.BolaRouteSet`, and itself, like the operator CLI, imports
the URL helpers from here.
"""

from __future__ import annotations

import re
from types import MappingProxyType

IDENTITY_PATH = "/api/users/me"
ACCOUNT_LIST_PATH = "/api/accounts"
INQUIRY_LIST_PATH = "/api/inquiries"

_PLACEHOLDER = r"/\{[A-Za-z_][A-Za-z0-9_]*\}"

# An observed or approved account object route, optionally with a sub-path.
ACCOUNT_OBJECT_ROUTE = re.compile(
    re.escape(ACCOUNT_LIST_PATH) + r"/\{object\}(?:/[^{}]*)?"
)
# JavaScript route leads that can start an approved discovery stage.
ACCOUNT_DETAIL_LEAD = re.compile(re.escape(ACCOUNT_LIST_PATH) + _PLACEHOLDER)
ACCOUNT_TRANSACTIONS_LEAD = re.compile(
    re.escape(ACCOUNT_LIST_PATH) + _PLACEHOLDER + "/transactions"
)
INQUIRY_DETAIL_LEAD = re.compile(re.escape(INQUIRY_LIST_PATH) + _PLACEHOLDER)

# Discovery stage -> the pin tool that stage must call.
DISCOVERY_STAGE_TOOLS = {
    "list": "bola_seed_account_list",
    "detail": "bola_seed_account_detail",
    "transactions": "bola_seed_account_transactions",
    "inquiry_list": "bola_seed_inquiry_list",
    "inquiry_family": "bola_pin_inquiry_family",
}


def identity_url(origin: str) -> str:
    return origin + IDENTITY_PATH


def account_list_url(origin: str) -> str:
    return origin + ACCOUNT_LIST_PATH


def inquiry_list_url(origin: str) -> str:
    return origin + INQUIRY_LIST_PATH


def account_list_grants(origin: str) -> dict[str, int]:
    """Exact GET grants for one identity+account-list pair per account (two accounts)."""
    return {identity_url(origin): 2, account_list_url(origin): 2}


def inquiry_list_grants(origin: str) -> dict[str, int]:
    """Exact GET grants for one identity+inquiry-list pair per account (two accounts)."""
    return {identity_url(origin): 2, inquiry_list_url(origin): 2}


def inquiry_family_grants(origin: str, detail_url: str) -> dict[str, int]:
    """Exact GET grants for one account's identity, inquiry list and own detail."""
    return {identity_url(origin): 1, inquiry_list_url(origin): 1, detail_url: 1}



class BankRoutes:
    """The bank target's routes, shaped as `base_harness.protocols.BolaRouteSet`.

    Only the composition root (`base_harness.app`) hands this to the planner; the planner
    itself never names a target path or a discovery pin tool.
    """

    __slots__ = ()

    identity_path = IDENTITY_PATH
    account_list_path = ACCOUNT_LIST_PATH
    inquiry_list_path = INQUIRY_LIST_PATH
    account_object_route = ACCOUNT_OBJECT_ROUTE
    account_detail_lead = ACCOUNT_DETAIL_LEAD
    account_transactions_lead = ACCOUNT_TRANSACTIONS_LEAD
    inquiry_detail_lead = INQUIRY_DETAIL_LEAD
    discovery_stage_tools = MappingProxyType(DISCOVERY_STAGE_TOOLS)
    identity_url = staticmethod(identity_url)
    account_list_url = staticmethod(account_list_url)
    inquiry_list_url = staticmethod(inquiry_list_url)
    account_list_grants = staticmethod(account_list_grants)
    inquiry_list_grants = staticmethod(inquiry_list_grants)
    inquiry_family_grants = staticmethod(inquiry_family_grants)


BANK_ROUTES = BankRoutes()


__all__ = (
    "BANK_ROUTES",
    "ACCOUNT_DETAIL_LEAD",
    "ACCOUNT_LIST_PATH",
    "ACCOUNT_OBJECT_ROUTE",
    "ACCOUNT_TRANSACTIONS_LEAD",
    "BankRoutes",
    "DISCOVERY_STAGE_TOOLS",
    "IDENTITY_PATH",
    "INQUIRY_DETAIL_LEAD",
    "INQUIRY_LIST_PATH",
    "account_list_grants",
    "account_list_url",
    "identity_url",
    "inquiry_family_grants",
    "inquiry_list_grants",
    "inquiry_list_url",
)
