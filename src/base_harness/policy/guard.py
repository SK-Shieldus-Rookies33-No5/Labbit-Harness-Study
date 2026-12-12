"""규칙을 순서대로 적용하고 검사 실패 시 실행을 거부한다."""

from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from threading import Lock
from typing import TYPE_CHECKING, Any

from base_harness.config import Approval, PolicyConfig
from base_harness.types import INTERACTIVE_HTTP_GUARD_TOOLS, PolicyDecision, ToolSpec

from .approvals import (
    ApprovalLedger,
    approval_url_matches,
    interactive_permission_url_matches,
)
from .rules import path_scope, url_scope
from .write_policy import WritePolicyLedger

if TYPE_CHECKING:
    from base_harness.tools.auth import AuthContextStore

Rule = Callable[[ToolSpec, dict[str, Any]], PolicyDecision | None]

# The existing missing-grant denial text (`_missing_permission`), reused when every selected
# candidate was withdrawn between selection and the spend (RFC v6, section 5.5).
_NOT_GRANTED_REASON = (
    "HTTP target and method need interactive approval; no approval covers this "
    "method and URL — do not retry, report the missing approval"
)


class DefaultPolicyGuard:
    """첫 거부 결정을 반환하는 기본 정책 검사기.

    규칙 순서가 의미를 가진다: 범위 규칙을 먼저 통과해야 승인 예산을 소비한다. 규칙을
    추가하려면 `_rules`에 한 줄을 넣는다.
    """

    def __init__(
        self,
        config: PolicyConfig,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        require_http_permissions: bool = False,
        write_ledger: WritePolicyLedger | None = None,
        auth_store: "AuthContextStore | None" = None,
    ) -> None:
        self._clock = clock
        # Coverage Unlock seam (RFC section 2.3, L1): the run's write-policy ledger. Stored and
        # unused until the write-policy rule exists; without one that rule can never allow.
        self._write_ledger = write_ledger
        # Coverage Unlock seam (RFC section 2.2, W7): the run's host-owned auth-context store, the
        # only trusted source of an `auth_context_id`'s account. Stored and unused until the
        # write-policy rule exists; a guard built without one can never resolve an account, so
        # W7 has no opinion and no policy write can be allowed (fail closed).
        self._auth_store = auth_store
        self._require_http_permissions = require_http_permissions
        self._http_permissions: tuple[Approval, ...] = ()
        self._permission_intents: dict[str, str] = {}
        self._worker_intent_resolver: Callable[[str], str | None] | None = None
        self._permission_used: dict[str, int] = {}
        self._permission_lock = Lock()
        # Serializes competing withdrawals; outermost, never taken under either other lock.
        self._revoke_lock = Lock()
        self._ledger = ApprovalLedger(config.approvals, clock=clock)
        self._rules: tuple[tuple[str, Rule], ...] = (
            ("url_scope", partial(url_scope, config=config)),
            ("path_scope", partial(path_scope, config=config)),
            ("approval", self._ledger.check),
        )

    @property
    def write_ledger(self) -> WritePolicyLedger | None:
        """The run's write-policy ledger this guard was built with (None: none injected)."""
        return self._write_ledger

    @property
    def auth_store(self) -> "AuthContextStore | None":
        """The run's auth-context store this guard was built with (None: none injected)."""
        return self._auth_store

    def grant_approval(self, approval: Approval, *, intent_id: str = "") -> None:
        self._ledger.grant(approval)
        self.grant_http_permission(approval, intent_id=intent_id)

    def has_available_approval(
        self, tool: str, method: str, url: str, *, worker_run_id: str = "",
    ) -> bool:
        """Check an exact write approval without consuming its allowance."""
        with self._permission_lock:
            matching = tuple(
                item for item in self._http_permissions
                if item.tool == tool and item.method == method
                and interactive_permission_url_matches(item, tool, url)
            )
            if any(item.approval_ref in self._permission_intents for item in matching):
                intent_id = (
                    self._worker_intent_resolver(worker_run_id)
                    if worker_run_id and self._worker_intent_resolver else None
                )
                allowed_refs = frozenset(
                    item.approval_ref for item in matching
                    if intent_id and self._permission_intents.get(item.approval_ref) == intent_id
                )
            else:
                allowed_refs = None
        return self._ledger.has_available(
            tool, method, url, allowed_refs=allowed_refs,
        )

    def set_worker_intent_resolver(
        self, resolver: Callable[[str], str | None],
    ) -> None:
        """Bind a worker's trusted run ID to its parent intent for scoped grants."""
        self._worker_intent_resolver = resolver

    def grant_http_permission(
        self, permission: Approval, *, intent_id: str = "",
    ) -> None:
        with self._permission_lock:
            self._http_permissions = (*self._http_permissions, permission)
            if intent_id:
                self._permission_intents[permission.approval_ref] = intent_id

    def revoke_permission(self, approval_ref: str) -> tuple[int, int]:
        """Withdraw a grant made during this run (RFC v6, section 5.5): (max_calls, used).

        Ledger side first, under its own lock: remove the mutating approval and read its usage.
        Then, without nesting the locks, the guard side in one acquisition of the lock the read
        spend increments under: remove every entry with this ref and its intent binding, and
        read the guard usage. The binding outlives the ledger approval, so a check during the
        retirement still enforces the bound owner; it never sees an unbound live approval. A
        spend of the ref either completed before a removal (and is in the value read) or is
        refused afterwards. Unknown or already revoked ref: (0, 0) and no change. Usage
        counters are kept. Overlapping withdrawals are serialized by `_revoke_lock`, so the one
        that removes the ledger approval also removes the guard entries and reports the spend.
        """
        with self._revoke_lock:
            with self._permission_lock:
                if not any(
                    item.approval_ref == approval_ref for item in self._http_permissions
                ):
                    return 0, 0
            _ledger_max, ledger_used = self._ledger.revoke(approval_ref)
            with self._permission_lock:
                removed = tuple(
                    item for item in self._http_permissions if item.approval_ref == approval_ref
                )
                if not removed:
                    return 0, 0
                self._http_permissions = tuple(
                    item for item in self._http_permissions if item.approval_ref != approval_ref
                )
                self._permission_intents.pop(approval_ref, None)
                guard_used = self._permission_used.get(approval_ref, 0)
            return sum(item.max_calls for item in removed), guard_used + ledger_used

    def refund_read_permission(self, approval_ref: str) -> None:
        """Return a read call proven to have stopped before transport dispatch."""
        with self._permission_lock:
            used = self._permission_used.get(approval_ref, 0)
            if used > 0:
                self._permission_used[approval_ref] = used - 1

    def check(
        self, spec: ToolSpec, arguments: dict[str, Any], *, worker_run_id: str = "",
        call_id: str = "",
    ) -> PolicyDecision:
        # `call_id` (Coverage Unlock seam, RFC P2): the executor's call, or the proxy's
        # consumed ticket transaction; accepted and unused until the write-policy rule.
        del call_id
        matching_permissions: tuple[Approval, ...] = ()
        approval_ref = ""
        approval_remaining: int | None = None
        for name, rule in self._rules:
            allowed_refs: frozenset[str] | None = None
            interactive_tool = spec.name in INTERACTIVE_HTTP_GUARD_TOOLS
            if name == "approval" and (interactive_tool or spec.name == "http_proxy"):
                try:
                    method = str(arguments.get("method", "GET")).upper()
                    url = arguments.get("url", "")
                    bound = False
                    matching: tuple[Approval, ...] = ()
                    if isinstance(url, str):
                        with self._permission_lock:
                            matching = tuple(
                                item for item in self._http_permissions
                                if item.tool == spec.name
                                and item.method == method
                                and interactive_permission_url_matches(item, spec.name, url)
                            )
                            bound = any(
                                item.approval_ref in self._permission_intents
                                for item in matching
                            )
                            if bound:
                                intent_id = (
                                    self._worker_intent_resolver(worker_run_id)
                                    if worker_run_id and self._worker_intent_resolver else None
                                )
                                matching_permissions = tuple(
                                    item for item in matching
                                    if intent_id and self._permission_intents.get(
                                        item.approval_ref
                                    ) == intent_id
                                )
                            else:
                                matching_permissions = matching
                        if bound:
                            allowed_refs = frozenset(
                                item.approval_ref for item in matching_permissions
                            )
                except Exception as exc:
                    return PolicyDecision.deny("permission", f"{type(exc).__name__}: {exc}")
                if (
                    (self._require_http_permissions and interactive_tool) or bound
                ) and not matching_permissions:
                    code, reason = self._missing_permission(
                        spec.name, method, url, matching, worker_run_id
                    )
                    return PolicyDecision.deny("permission", reason, code)
            try:
                decision = (
                    self._ledger.check(spec, arguments, allowed_refs=allowed_refs)
                    if name == "approval" and spec.mutating
                    else rule(spec, arguments)
                )
            except Exception as exc:
                return PolicyDecision.deny(name, f"{type(exc).__name__}: {exc}")
            if decision is None:
                continue
            if not decision.allowed:
                return decision
            approval_ref = decision.approval_ref or approval_ref
            if decision.approval_remaining is not None:
                approval_remaining = decision.approval_remaining
        if matching_permissions and not spec.mutating:
            try:
                return self._consume_read_permission(matching_permissions)
            except Exception as exc:
                return PolicyDecision.deny("permission", f"{type(exc).__name__}: {exc}")
        return PolicyDecision.allow(
            approval_ref=approval_ref,
            approval_remaining=approval_remaining,
        )

    def _missing_permission(
        self,
        tool: str,
        method: str,
        url: Any,
        matching: tuple[Approval, ...],
        worker_run_id: str,
    ) -> tuple[str, str]:
        """Classify a missing interactive grant without exposing other intents' grants."""
        if matching:
            # Only grants bound to other intents matched; never echo their URL or ref.
            return (
                "PERMISSION_OTHER_INTENT",
                "the matching approval belongs to another worker; do not retry — "
                "report the missing approval",
            )
        if isinstance(url, str) and url:
            intent_id = (
                self._worker_intent_resolver(worker_run_id)
                if worker_run_id and self._worker_intent_resolver else None
            )
            with self._permission_lock:
                candidates = tuple(
                    item for item in self._http_permissions
                    if item.tool == tool and item.method == method
                    and self._permission_intents.get(item.approval_ref, intent_id) == intent_id
                )
            for item in candidates:
                try:
                    same_path = approval_url_matches(item.url, url)
                except ValueError:
                    continue
                if same_path:
                    return (
                        "PERMISSION_EXACT_URL_MISMATCH",
                        "this approval covers only its exact URL (query string included); "
                        "use that exact URL or report the gap — do not retry",
                    )
        return (
            "PERMISSION_NOT_GRANTED",
            "HTTP target and method need interactive approval; no approval covers this "
            "method and URL — do not retry, report the missing approval",
        )

    def _consume_read_permission(self, matching: tuple[Approval, ...]) -> PolicyDecision:
        with self._permission_lock:
            # Liveness at the spend: a candidate withdrawn after selection is skipped.
            live = {item.approval_ref for item in self._http_permissions}
            selected = bool(matching)
            matching = tuple(item for item in matching if item.approval_ref in live)
            if selected and not matching:
                return PolicyDecision.deny(
                    "permission", _NOT_GRANTED_REASON, "PERMISSION_NOT_GRANTED",
                )
            if any(item.expires_at for item in matching):
                now = self._clock()
                matching = tuple(
                    item
                    for item in matching
                    if not item.expires_at or datetime.fromisoformat(item.expires_at) > now
                )
                if not matching:
                    return PolicyDecision.deny(
                        "permission",
                        "interactive approval expired; do not retry — report the expired approval",
                        "PERMISSION_EXPIRED",
                    )
            for item in matching:
                used = self._permission_used.get(item.approval_ref, 0)
                if used < item.max_calls:
                    used += 1
                    self._permission_used[item.approval_ref] = used
                    return PolicyDecision.allow(
                        approval_ref=item.approval_ref,
                        approval_remaining=max(0, item.max_calls - used),
                    )
            return PolicyDecision.deny(
                "permission",
                "approved call budget exhausted; approved calls are used up, do not retry",
                "PERMISSION_BUDGET_EXHAUSTED",
            )
