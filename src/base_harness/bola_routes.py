"""BOLA discovery route definitions shared by the engine and the BOLA tools.

These paths and patterns describe the account and inquiry API shape of the
current test target. The engine (planner, app wiring and operator CLI) reads
them from here instead of spelling target paths inline. The planner may import
only shared contracts (see tests/test_architecture.py), so the definitions live
in this neutral module rather than in `tools/builtin/bola`.
"""

from __future__ import annotations

import re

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


__all__ = (
    "ACCOUNT_DETAIL_LEAD",
    "ACCOUNT_LIST_PATH",
    "ACCOUNT_OBJECT_ROUTE",
    "ACCOUNT_TRANSACTIONS_LEAD",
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
