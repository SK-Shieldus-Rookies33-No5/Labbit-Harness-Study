"""ENH-08 safe test-account write policy (docs/engineering/coverage-unlock-rfc.md section 2).

Coverage Unlock Slice 0 (seam) fixes the data types, the preset parser's signature, and the
run-scoped ledger's API; Slice 2 owns every body (parser, rules W0-W9, ledger state).

Seam behaviour, all fail closed:

- `parse_write_policy` refuses every declaration, so no preset can run believing a write
  policy (and its hard-deny rules) is enforced before the guard rule exists.
- `WritePolicyLedger` is a shell: `reserve` charges nothing and refuses, `redeem` never
  finds a ticket. No guard calls it yet (`DefaultPolicyGuard` only stores it).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from threading import Lock
from typing import Any

WRITE_POLICY_RULESET = "write-policy-1"
WRITE_POLICY_MODES = frozenset({"off", "test_account"})
# Methods an `allow` entry may name in write-policy-1 (D2: never DELETE).
WRITE_POLICY_METHODS = frozenset({"POST", "PUT", "PATCH"})
WRITE_POLICY_UNAVAILABLE = (
    "write_policy_unavailable: ruleset write-policy-1 is not implemented in this build"
)


@dataclass(frozen=True, slots=True)
class WritePolicyEntry:
    """One `allow` / `allow_value_transfer` entry: a path pattern and its methods.

    `path` uses the `allowed_url_paths` grammar (exact or `/**` suffix). `max_calls` is
    the per-entry budget (None: only the run total and per-path budgets apply)."""

    path: str
    methods: tuple[str, ...]
    max_calls: int | None = None

    def to_json(self) -> dict[str, Any]:
        result: dict[str, Any] = {"path": self.path, "methods": list(self.methods)}
        if self.max_calls is not None:
            result["max_calls"] = self.max_calls
        return result


@dataclass(frozen=True, slots=True)
class WritePolicy:
    """`$.write_policy` of an experiment, frozen; carried as `PolicyConfig.write_policy`.

    Pure data: it holds no counter, so every copy of a `PolicyConfig` (scoped, proxy, XSS)
    shares nothing between runs (L2). The run's spend lives in `WritePolicyLedger`."""

    mode: str
    lab_confirmed: bool
    accounts: tuple[str, ...]
    allow: tuple[WritePolicyEntry, ...]
    allow_value_transfer: tuple[WritePolicyEntry, ...] = ()
    deny: tuple[str, ...] = ()
    max_writes_total: int = 300
    max_writes_per_path: int = 20
    max_body_bytes: int = 16384
    ruleset: str = WRITE_POLICY_RULESET

    def to_json(self) -> dict[str, Any]:
        """The effective-config record: the whole object plus its ruleset id."""
        return {
            "mode": self.mode,
            "lab_confirmed": self.lab_confirmed,
            "accounts": list(self.accounts),
            "allow": [entry.to_json() for entry in self.allow],
            "allow_value_transfer": [entry.to_json() for entry in self.allow_value_transfer],
            "deny": list(self.deny),
            "max_writes_total": self.max_writes_total,
            "max_writes_per_path": self.max_writes_per_path,
            "max_body_bytes": self.max_body_bytes,
            "ruleset": self.ruleset,
        }


class WritePolicyError(ValueError):
    """A `$.write_policy` declaration that cannot be used; `path` names the JSON location."""

    def __init__(self, path: str, why: str) -> None:
        super().__init__(f"{path}: {why}")
        self.path = path
        self.why = why


def parse_write_policy(raw: object, *, target_base_url: str) -> WritePolicy:
    """Validate `$.write_policy` (section 2.1) when the experiment file is loaded: shape,
    `lab_confirmed`, path grammar, methods (no DELETE), budgets. Raises `WritePolicyError`.

    Seam: refuses every declaration until Slice 2 implements write-policy-1."""
    del raw, target_base_url
    raise WritePolicyError("$.write_policy", WRITE_POLICY_UNAVAILABLE)


def check_write_policy_accounts(
    policy: WritePolicy,
    *,
    target_base_url: str,
    account_origins: Mapping[str, str | None],
) -> None:
    """At run start, once the login credentials are known: every `accounts` entry is a
    declared login credential (`account_origins`: credential id -> its origin) whose origin is
    the target's origin. Raises `WritePolicyError`.

    Seam: unreachable (no policy parses) and refuses."""
    del policy, target_base_url, account_origins
    raise WritePolicyError("$.write_policy.accounts", WRITE_POLICY_UNAVAILABLE)


class WritePolicyLedger:
    """The one owner of write-policy state for one engine run (section 2.3, L1-L4).

    Created by app.py at each run entry point that builds a run guard (keyed by the engine run
    id) and closed with that run. Seam shell: no state, `reserve` refuses, `redeem` misses."""

    def __init__(self, engine_run_id: str, policy: WritePolicy) -> None:
        if not isinstance(engine_run_id, str) or not engine_run_id.strip():
            raise ValueError("engine_run_id must be a nonempty string")
        self._engine_run_id = engine_run_id
        self._policy = policy
        self._lock = Lock()
        self._closed = False

    @property
    def engine_run_id(self) -> str:
        return self._engine_run_id

    @property
    def policy(self) -> WritePolicy:
        return self._policy

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def reserve(
        self, worker_run_id: str, call_id: str, method: str, url: str, entry: int,
    ) -> bool:
        """Charge one write of `allow` entry `entry` and store one ticket keyed by
        `(worker_run_id, call_id)` atomically; False refuses (W8). Seam: always False."""
        del worker_run_id, call_id, method, url, entry
        return False

    def redeem(
        self, worker_run_id: str, transaction_id: str, method: str, url: str,
    ) -> int | None:
        """Pop the pending ticket of this key when method and canonical URL match: the entry
        index it was charged to (no new charge), else None (P4, P5). Seam: always None."""
        del worker_run_id, transaction_id, method, url
        return None

    def close(self) -> None:
        """Drop every pending ticket; a closed ledger reserves and redeems nothing."""
        with self._lock:
            self._closed = True


__all__ = [
    "WRITE_POLICY_METHODS",
    "WRITE_POLICY_MODES",
    "WRITE_POLICY_RULESET",
    "WRITE_POLICY_UNAVAILABLE",
    "WritePolicy",
    "WritePolicyEntry",
    "WritePolicyError",
    "WritePolicyLedger",
    "check_write_policy_accounts",
    "parse_write_policy",
]
