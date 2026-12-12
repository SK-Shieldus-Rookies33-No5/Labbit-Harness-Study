"""`auth_token_tamper_verify` factory (docs/engineering/coverage-unlock-rfc.md section 3).

Seam stub (Coverage Unlock Slice 0): the settings type and the factory signature are fixed for
Slice 3, which fills the handler (and `AuthContextStore.inject_variant`). Until then the tool
is registered only when a preset declares it, and every call is refused with nothing sent.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.auth_handoff import HostGetSender
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec
from base_harness.worker_profiles import AUTH_TOKEN_TAMPER_TOOL

AUTH_TOKEN_TAMPER_UNAVAILABLE = (
    "auth_token_tamper_verify is not available in this build; nothing was sent"
)
# Section 3.1 preset default and ceiling of tampered requests per declared account.
MAX_TAMPERED_REQUESTS_PER_ACCOUNT = 12


@dataclass(frozen=True, slots=True)
class AuthTokenTamperSettings:
    """`$.private_tools.auth_token_tamper_verify` as validated by run_plan.

    `accounts`: the declared test accounts (login credential ids) whose contexts may be
    tampered; an `operator_static` context is never one of them (R7)."""

    accounts: tuple[str, ...]
    max_tampered_requests_per_account: int = MAX_TAMPERED_REQUESTS_PER_ACCOUNT

    def __post_init__(self) -> None:
        if (
            not self.accounts
            or len(set(self.accounts)) != len(self.accounts)
            or not all(isinstance(item, str) and item.strip() for item in self.accounts)
        ):
            raise ValueError("accounts must be unique, nonblank account ids")
        cap = self.max_tampered_requests_per_account
        if (
            isinstance(cap, bool) or not isinstance(cap, int)
            or not 1 <= cap <= MAX_TAMPERED_REQUESTS_PER_ACCOUNT
        ):
            raise ValueError(
                "max_tampered_requests_per_account must be an integer in "
                f"1..{MAX_TAMPERED_REQUESTS_PER_ACCOUNT}"
            )

    def to_json(self) -> dict[str, Any]:
        return {
            "accounts": list(self.accounts),
            "max_tampered_requests_per_account": self.max_tampered_requests_per_account,
        }


def auth_token_tamper_verify_tool(
    store: TransactionStore,
    auth_store: AuthContextStore,
    sender: HostGetSender,
    *,
    settings: AuthTokenTamperSettings,
    artifact_root: Path,
) -> ToolSpec:
    """The ENH-09 host verifier over this run's stores and its `http_request` sending seam.

    Every replay goes through `sender.get(..., credential_variant=...)` (R1), so forged
    values are registered by `AuthContextStore.inject_variant` before the send (R2) and the
    stored context is never touched (R3). `artifact_root` holds each call's manifest."""
    del store, auth_store, sender, settings, artifact_root

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        del arguments, context
        return ToolOutput(AUTH_TOKEN_TAMPER_UNAVAILABLE, is_error=True)

    return ToolSpec(
        name=AUTH_TOKEN_TAMPER_TOOL,
        description=(
            "Host-side credential tampering check of one recorded GET of this worker. Not "
            "available in this build."
        ),
        parameters={
            "type": "object",
            "properties": {
                "baseline_call_id": {"type": "string", "pattern": "\\S"},
                "mutation": {"enum": [
                    "jwt_alg_none", "jwt_sig_strip", "jwt_sig_corrupt", "jwt_claim_swap",
                    "cookie_value_corrupt",
                ]},
                "claim": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "pattern": "\\S"},
                        "value_from": {"type": "string", "pattern": "^(account|literal):\\S"},
                    },
                    "required": ["name", "value_from"],
                    "additionalProperties": False,
                },
            },
            "required": ["baseline_call_id", "mutation"],
            "additionalProperties": False,
        },
        handler=handler,
        self_authorizing=True,
    )
