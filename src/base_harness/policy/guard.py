"""규칙을 순서대로 적용하고 검사 실패 시 실행을 거부한다."""

from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from functools import partial
from threading import Lock
from typing import TYPE_CHECKING, Any

from base_harness.config import Approval, PolicyConfig
from base_harness.types import (
    INTERACTIVE_HTTP_GUARD_TOOLS,
    PERMISSION_REQUEST_TOOLS,
    PolicyDecision,
    ToolSpec,
)

from .approvals import (
    ApprovalLedger,
    approval_url_matches,
    interactive_permission_url_matches,
)
from .rules import path_scope, url_scope
from .write_policy import (
    WRITE_POLICY_BUDGET_EXHAUSTED,
    WRITE_POLICY_RULE,
    WritePolicyLedger,
    resolve_write_account,
    screen_write,
    write_ref,
)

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
        # ENH-08 (RFC section 2.3, L1): the run's write-policy ledger, the only owner of the
        # write budget and tickets. Without one (or with another policy's) W8 has no opinion,
        # so W9 is unreachable; W1-W5 still refuse.
        self._write_ledger = write_ledger
        # ENH-08 (RFC section 2.2, W7): the run's host-owned auth-context store, the only trusted
        # source of an `auth_context_id`'s account. A guard built without one can never resolve
        # an account, so W7 has no opinion and no policy write can be allowed (fail closed).
        self._auth_store = auth_store
        self._write_policy = config.write_policy
        self._require_http_permissions = require_http_permissions
        self._http_permissions: tuple[Approval, ...] = ()
        # approval_ref -> the intents it is bound to (one, or every intent of a shared grant).
        # An unbound ref (no planner mapping) is absent.
        self._permission_intents: dict[str, frozenset[str]] = {}
        self._worker_intent_resolver: Callable[[str], str | None] | None = None
        self._permission_used: dict[str, int] = {}
        self._permission_lock = Lock()
        # Serializes competing withdrawals; outermost, never taken under either other lock.
        self._revoke_lock = Lock()
        self._ledger = ApprovalLedger(config.approvals, clock=clock)
        self._rules: tuple[tuple[str, Rule], ...] = (
            ("url_scope", partial(url_scope, config=config)),
            ("path_scope", partial(path_scope, config=config)),
            # ENH-08 W0-W9; decided in `check` (it needs the worker run and call id). An allow
            # here is terminal (I6): the approval rule and interactive grants are skipped.
            (WRITE_POLICY_RULE, lambda _spec, _arguments: None),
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

    def grant_approval(
        self, approval: Approval, *, intent_id: str = "", intent_ids: Iterable[str] = (),
    ) -> None:
        """Grant a spendable ledger approval and its guard entry as one atomic publication.

        The intent binding and guard entry are recorded before the ledger approval becomes
        spendable, all under `_permission_lock` (lock order: guard, then ledger), and `check`
        selects owners and spends the ledger in one acquisition of the same lock. So no check
        can observe a bound grant as unbound and spend it with `allowed_refs=None` (P1, 9e6b693:
        the ledger used to be published first, outside the lock)."""
        owners = self._owners(intent_id, intent_ids)
        with self._permission_lock:
            self._publish_permission_locked(approval, owners)
            self._ledger.grant(approval)

    @staticmethod
    def _owners(intent_id: str, intent_ids: Iterable[str]) -> frozenset[str]:
        return frozenset(
            item for item in (intent_id, *intent_ids) if isinstance(item, str) and item
        )

    def _publish_permission_locked(self, permission: Approval, owners: frozenset[str]) -> None:
        """Bind first, then publish the guard entry (caller holds `_permission_lock`)."""
        if owners:
            self._permission_intents[permission.approval_ref] = owners
        self._http_permissions = (*self._http_permissions, permission)

    def _bound_to(self, approval_ref: str, intent_id: str | None) -> bool:
        """Whether a bound grant belongs to this worker's intent (caller holds the lock)."""
        owners = self._permission_intents.get(approval_ref)
        return bool(intent_id) and owners is not None and intent_id in owners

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
                    if self._bound_to(item.approval_ref, intent_id)
                )
            else:
                allowed_refs = None
            # Same acquisition as the selection, so a grant cannot land in between.
            return self._ledger.has_available(
                tool, method, url, allowed_refs=allowed_refs,
            )

    def set_worker_intent_resolver(
        self, resolver: Callable[[str], str | None],
    ) -> None:
        """Bind a worker's trusted run ID to its parent intent for scoped grants."""
        self._worker_intent_resolver = resolver

    def grant_http_permission(
        self, permission: Approval, *, intent_id: str = "", intent_ids: Iterable[str] = (),
    ) -> None:
        """Grant one interactive permission, bound to the intents the planner mapped it to.

        `intent_id` binds one intent; `intent_ids` binds every intent of a shared grant (one
        allowance spent by any of them, usable by no other intent). A grant with neither is
        unbound. A shared grant used to be left unbound, so an older grant of the same URL
        bound to another intent shadowed it and a mapped worker got PERMISSION_OTHER_INTENT
        (run 11023254, round 13): binding the whole set fixes that without widening it."""
        owners = self._owners(intent_id, intent_ids)
        with self._permission_lock:
            self._publish_permission_locked(permission, owners)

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
        # `call_id` (RFC P2/P3): the executor's call id, or the transaction id of the binding
        # ticket the proxy consumed; the write-policy ticket key with `worker_run_id`.
        matching_permissions: tuple[Approval, ...] = ()
        approval_ref = ""
        approval_remaining: int | None = None
        for name, rule in self._rules:
            if name == WRITE_POLICY_RULE:
                try:
                    verdict = self._write_policy_check(spec, arguments, worker_run_id, call_id)
                except Exception as exc:
                    return PolicyDecision.deny(name, f"{type(exc).__name__}: {exc}")
                if verdict is not None:
                    return verdict  # a deny, or the terminal allow of W9 / a redeemed ticket
                continue
            allowed_refs: frozenset[str] | None = None
            interactive_tool = spec.name in INTERACTIVE_HTTP_GUARD_TOOLS
            # Owner filtering covers every grantable tool, not only those that require an
            # interactive grant: the login tools are ledger-only (configured approvals work
            # without a grant) but a grant the planner mapped to intents binds them too, or
            # the ledger gets allowed_refs=None and an outsider spends it (P1, 37d2410).
            owner_scoped = spec.name in PERMISSION_REQUEST_TOOLS or spec.name == "http_proxy"
            decision: PolicyDecision | None = None
            if name == "approval" and (interactive_tool or owner_scoped):
                method = str(arguments.get("method", "GET")).upper()
                url = arguments.get("url", "")
                bound = False
                missing = False
                matching: tuple[Approval, ...] = ()
                # One acquisition covers owner selection and the ledger spend: a grant (bound
                # before it is spendable, see `grant_approval`) lands wholly before or after,
                # never between them, so an outsider never spends it as unbound (P1, 9e6b693).
                with self._permission_lock:
                    try:
                        if isinstance(url, str):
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
                                    if self._bound_to(item.approval_ref, intent_id)
                                )
                                allowed_refs = frozenset(
                                    item.approval_ref for item in matching_permissions
                                )
                            else:
                                matching_permissions = matching
                    except Exception as exc:
                        return PolicyDecision.deny(
                            "permission", f"{type(exc).__name__}: {exc}",
                        )
                    missing = (
                        (self._require_http_permissions and interactive_tool) or bound
                    ) and not matching_permissions
                    if not missing:
                        try:
                            decision = self._ledger.check(
                                spec, arguments, allowed_refs=allowed_refs,
                            )
                        except Exception as exc:
                            return PolicyDecision.deny(name, f"{type(exc).__name__}: {exc}")
                if missing:
                    # Outside the lock: `_missing_permission` takes it itself.
                    code, reason = self._missing_permission(
                        spec.name, method, url, matching, worker_run_id
                    )
                    return PolicyDecision.deny("permission", reason, code)
            else:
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

    def _write_policy_check(
        self, spec: ToolSpec, arguments: dict[str, Any], worker_run_id: str, call_id: str,
    ) -> PolicyDecision | None:
        """ENH-08 W0-W9 for `http_send` and the redeem-only proxy path (RFC 2.2, 2.3).

        None is no opinion: the rules after this one decide exactly as without a policy."""
        policy = self._write_policy
        if policy is None or not policy.active:
            return None  # W0
        ledger = self._write_ledger
        usable_ledger = ledger is not None and ledger.policy == policy
        method = str(arguments.get("method", "")).upper()
        url = arguments.get("url", "")
        if spec.name == "http_proxy":
            # P1/P4/P5: the proxy evaluates no W-rule; it only redeems a decision the tool guard
            # already made and charged, by the trusted key of a consumed binding ticket.
            if (
                not spec.mutating or not usable_ledger or not worker_run_id or not call_id
                or not isinstance(url, str)
            ):
                return None
            entry = ledger.redeem(worker_run_id, call_id, method, url)
            return None if entry is None else PolicyDecision.allow(approval_ref=write_ref(entry))
        if spec.name != "http_send":
            return None  # I5: every other tool keeps today's flow
        screened = screen_write(policy, arguments)  # W1-W6
        if screened is None or isinstance(screened, PolicyDecision):
            return screened
        # W7: a declared, run-owned, verified login account; never operator_static or session_id.
        store = self._auth_store
        if (
            not usable_ledger or store is None or "session_id" in arguments
            or not worker_run_id or not call_id or not isinstance(url, str)
        ):
            return None
        account = resolve_write_account(
            store, run_id=ledger.engine_run_id, origin=policy.target_origin,
            context_id=arguments.get("auth_context_id"),
        )
        if account is None or not ledger.account_allowed(account):
            return None
        if not ledger.reserve(worker_run_id, call_id, method, url, screened):  # W8
            return PolicyDecision.deny(
                WRITE_POLICY_RULE,
                "write policy budget is exhausted for this run, path or entry; do not retry — "
                "report the write as not attempted",
                WRITE_POLICY_BUDGET_EXHAUSTED,
            )
        return PolicyDecision.allow(  # W9: terminal allow, charged once with one ticket
            approval_ref=write_ref(screened),
            approval_remaining=ledger.remaining(url, screened),
        )

    def release_write_ticket(self, worker_run_id: str, call_id: str) -> None:
        """Drop the call's unredeemed write ticket once the call is over (no refund, I2)."""
        if self._write_ledger is not None and worker_run_id and call_id:
            self._write_ledger.release(worker_run_id, call_id)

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
                    and (
                        item.approval_ref not in self._permission_intents
                        or self._bound_to(item.approval_ref, intent_id)
                    )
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
