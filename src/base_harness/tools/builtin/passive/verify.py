"""`passive_http_verify` factory (docs/engineering/coverage-unlock-rfc.md section 4).

Seam stub (Coverage Unlock Slice 0): the signature below is fixed for Slice 1, which fills the
handler. Until then the tool is registered only when a preset enables it, and every call is
refused with nothing sent and no finding.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.auth_handoff import HostGetSender
from base_harness.tools.transactions import TransactionStore
from base_harness.types import ToolContext, ToolOutput, ToolSpec
from base_harness.worker_profiles import PASSIVE_HTTP_CHECKS, PASSIVE_HTTP_VERIFY_TOOL

PASSIVE_HTTP_VERIFY_UNAVAILABLE = (
    "passive_http_verify is not available in this build; nothing was sent"
)


def passive_http_verify_tool(
    store: TransactionStore,
    sender: HostGetSender,
    *,
    auth_store: AuthContextStore | None,
    declared_secrets: Callable[[str], Sequence[str]],
    artifact_root: Path,
) -> ToolSpec:
    """The ENH-10 host verifier over this run's store and its `http_request` sending seam.

    - `store`: the worker's transactions; the fresh capture is read raw from it (section 4.1),
      and M3 scans the run's raw stored requests;
    - `sender`: the run's one `HostGetSender` (gate parity); the CORS probe passes
      `extra_headers={"Origin": ...}`;
    - `auth_store`: resolves an optional `account_id` to its context (None: no account reads);
    - `declared_secrets`: original declared passwords and PINs scoped to the supplied URL's
      origin (section 4.2 M2);
    - `artifact_root`: where each call's manifest is written (attestation, F8)."""
    del store, sender, auth_store, declared_secrets, artifact_root

    def handler(arguments: dict[str, Any], context: ToolContext) -> ToolOutput:
        del arguments, context
        return ToolOutput(PASSIVE_HTTP_VERIFY_UNAVAILABLE, is_error=True)

    return ToolSpec(
        name=PASSIVE_HTTP_VERIFY_TOOL,
        description=(
            "Host-graded passive HTTP check of one read (security headers, CORS, cookie "
            "flags, disclosure). Not available in this build."
        ),
        parameters={
            "type": "object",
            "properties": {
                "check": {"enum": sorted(PASSIVE_HTTP_CHECKS)},
                "source_call_id": {"type": "string", "pattern": "\\S"},
                "url": {"type": "string", "pattern": "\\S"},
                "account_id": {"type": "string", "pattern": "\\S"},
            },
            "required": ["check"],
            "additionalProperties": False,
        },
        handler=handler,
        # The host asks the guard itself for its one GET (HostGetSender).
        self_authorizing=True,
    )
