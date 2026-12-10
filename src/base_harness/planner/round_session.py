"""Cross-round planner conversation for models that resume an append-only session.

Each planning round normally sends two messages: the system prompt and the whole planner
state. A client that resumes sessions (`protocols.model_resumes_sessions`, today the Claude
Code CLI) reads everything it was sent before from the provider's prompt cache, but only when
a call extends the previous call's messages plus its reply. `PlannerRoundSession` gives the
planner that shape across rounds:

* the first round, and every round after a reset, sends the whole state (a *snapshot*);
* a later round sends the previous round's messages, the decision the model returned, and
  one new user message holding only what changed in the state (`round_delta`).

The state the model has read always adds up to the state the host validates against: a change
list is sent only after it rebuilt the new payload exactly, and a round is extended only when
every request of it went out as written and its snapshot was not compacted. Anything else
makes the next round a snapshot again:

* compaction by the planner, a refusal retry on the minimal context, a salvaged or failed
  round, a round abandoned at its deadline, a changed system prompt;
* the engine did not record the round as the model decided it (`recorded`): the decision was
  discarded, the round was asked again, or intents were dropped or changed;
* the client no longer keeps the session, for example because the CLI compacted it
  (`protocols.model_holds_session`);
* the new state no longer carries some guidance value of the previous one (`REVOCABLE`:
  removed, or replaced by another, also in the same list slot): a revoked instruction is
  never left to the model to subtract from what it read earlier;
* too many or too large updates, a conversation near the input budget.

Each run has its own conversation and its own `prompt_cache_key`, so two runs that share a
planner never share a client session. When a run starts again from a snapshot, the sessions
of its superseded conversation are released (`protocols.release_model_sessions`).

A `RoundTurn` is one round's part of this. For a model that does not resume sessions it
returns the snapshot messages untouched and does nothing else.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from threading import Lock
from uuid import uuid4

from base_harness.planner.round_delta import (
    Change,
    DeltaError,
    apply_state_delta,
    marked_values,
    same_json,
    state_delta,
)
from base_harness.prompts import load_prompt
from base_harness.protocols import (
    model_holds_session,
    model_resumes_sessions,
    release_model_sessions,
)
from base_harness.types import Message

# Rounds that may extend one snapshot before the state is sent whole again. It bounds how many
# change lists the model has to combine, and how much superseded state the conversation keeps.
# Replayed on the 45 round states of run ...-19751271, 8 and 12 cost the same within 1% (cache
# reads grow as fast as cache writes shrink), so the smaller number is used.
MAX_DELTA_ROUNDS = 8
# A change list longer than this share of the whole state is not worth a longer conversation.
MAX_DELTA_SHARE = 0.5
# Share of the input budget a continued conversation may fill when the round starts. The rest
# is room for the round's correction turns and for the error of the byte-based estimate.
SESSION_BUDGET_SHARE = 0.6
# A state field whose name contains this is an instruction to the model. When the next state
# lacks any of its values (a list counts per item), the round is a snapshot: the instruction
# is then simply absent. Added guidance is sent as an update.
REVOCABLE = "guidance"
# Runs one planner keeps a conversation for. An older run starts again from a snapshot.
MAX_RUNS = 8
_UPDATE_PROMPT = "planner/round_update.md"


@dataclass(frozen=True, slots=True)
class _Base:
    """An accepted round: `transcript` ends on its decision and adds up to `state`."""

    round_index: int
    transcript: tuple[Message, ...]
    state: str  # the round's whole payload, serialized
    delta_rounds: int
    decision: object  # what the engine must have recorded for the round (`RoundTurn.accept`)


@dataclass(slots=True)
class _Run:
    """One run's conversation. `cache_key` is never used for another run."""

    cache_key: str = field(default_factory=lambda: f"planner-{uuid4().hex}")
    base: _Base | None = None
    current: RoundTurn | None = None


class PlannerRoundSession:
    """What the next planning round of each run may extend. Thread-safe."""

    def __init__(
        self, model: object, *, enabled: bool = True, max_delta_rounds: int = MAX_DELTA_ROUNDS
    ) -> None:
        self.enabled = enabled and model_resumes_sessions(model)
        self.max_delta_rounds = max_delta_rounds
        self._model = model
        self._lock = Lock()
        self._runs: dict[str, _Run] = {}  # least recently planned first

    def open(self, run_id: str | None) -> RoundTurn:
        """Start a round of `run_id`. A round that never closed (abandoned) resets the run.

        Without a run ID the caller cannot be told from any other, so the round is inert:
        the whole state, no conversation, no `prompt_cache_key`.
        """
        if not self.enabled or not run_id:
            return RoundTurn(self, None)
        with self._lock:
            run = self._runs.pop(run_id, None) or _Run()
            self._runs[run_id] = run
            dropped = [self._runs.pop(old) for old in list(self._runs)[:-MAX_RUNS]]
            if run.current is not None:
                run.base = None
            turn = run.current = RoundTurn(self, run)
        for old in dropped:
            self._release(old)
        return turn

    def cache_key(self, run_id: str) -> str | None:
        """The `prompt_cache_key` of `run_id`'s conversation, if the planner keeps one."""
        with self._lock:
            run = self._runs.get(run_id)
        return None if run is None else run.cache_key

    def _release(self, run: _Run) -> None:
        release_model_sessions(self._model, run.cache_key)

    def _base_for(self, turn: RoundTurn, run: _Run) -> _Base | None:
        with self._lock:
            return run.base if run.current is turn else None

    def _close(self, turn: RoundTurn, run: _Run, accepted: _Base | None) -> None:
        with self._lock:
            if run.current is turn:  # else a later round began: this one was abandoned
                run.current = None
                run.base = accepted


class RoundTurn:
    """One round's messages: a snapshot, or the previous round extended by a state update."""

    def __init__(self, session: PlannerRoundSession, run: _Run | None) -> None:
        self._session = session
        self._run = run  # None: the model does not resume sessions, or the run has no ID
        self.messages: list[Message] = []
        self.prompt_cache_key: str | None = None
        self._snapshot: tuple[Message, ...] | None = None  # set while the round is continued
        self._prefix = 0
        self._state: str | None = None  # None: this round cannot be extended
        self._round_index = 0
        self._delta_rounds = 0
        self._accepted: _Base | None = None

    @property
    def continued(self) -> bool:
        return self._snapshot is not None

    def start(
        self,
        snapshot: list[Message],
        payload: Mapping[str, object],
        *,
        round_index: int,
        resumable: bool,
        fits: Callable[[Sequence[Message], float], bool],
        recorded: object = None,
    ) -> list[Message]:
        """The messages this round sends first: `snapshot` itself, or a continued list.

        `snapshot` is the round's `[system, user(state)]` pair and `payload` the state it was
        serialized from. `fits(messages, share)` tells whether `messages` stay within `share`
        of the input budget. `resumable` is False for a round whose requests do not all have
        one shape (planner tools change the tool list and reply mode within a round).
        `recorded` describes the decision the engine recorded for the previous round; the
        round is continued only when it equals what `accept` was given for that round.
        """
        self.messages = snapshot
        run = self._run
        if run is None:
            return snapshot
        if not resumable or len(snapshot) != 2:
            # The run leaves the conversation (it now uses planner tools): what it kept is
            # superseded, and `close` resets the base because nothing is accepted.
            self._session._release(run)
            return snapshot
        self.prompt_cache_key = run.cache_key
        continued = self._continued(run, snapshot, payload, round_index, fits, recorded)
        if continued is None:
            # The run's earlier conversation is superseded: nothing resumes its sessions.
            self._session._release(run)
            return snapshot
        self.messages = continued
        return continued

    def _continued(
        self,
        run: _Run,
        snapshot: list[Message],
        payload: Mapping[str, object],
        round_index: int,
        fits: Callable[[Sequence[Message], float], bool],
        recorded: object,
    ) -> list[Message] | None:
        state = _json(payload)
        if snapshot[1].content != state:
            return None  # compacted to fit: not a state a later round can extend
        self._state, self._round_index = state, round_index
        base = self._session._base_for(self, run)
        if (
            base is None
            or round_index != base.round_index + 1
            or base.decision != recorded
            or base.transcript[0] != snapshot[0]
            or base.delta_rounds >= self._session.max_delta_rounds
            or not model_holds_session(self._session._model, run.cache_key)
        ):
            return None
        changes = _state_changes(base, state)
        if changes is None or len(_json(changes)) > MAX_DELTA_SHARE * len(state):
            return None
        update = {
            "planner_state_update": {
                "round_index": round_index,
                "previous_round_index": base.round_index,
                "how_to_read": load_prompt(_UPDATE_PROMPT),
                "changes": changes,
            }
        }
        continued = [*base.transcript, Message("user", _json(update))]
        if not fits(continued, SESSION_BUDGET_SHARE):
            return None
        self._snapshot, self._prefix = tuple(snapshot), len(continued)
        self._delta_rounds = base.delta_rounds + 1
        return continued

    def rebase(self) -> bool:
        """Replace a continued round's earlier rounds by its snapshot, in place.

        The messages this round added after its state update are kept. Returns False when
        the round already is a snapshot.
        """
        if self._snapshot is None or self._run is None:
            return False
        self.messages[:] = [*self._snapshot, *self.messages[self._prefix:]]
        self._snapshot, self._delta_rounds = None, 0
        self._session._release(self._run)
        return True

    def discard(self) -> None:
        """The model did not read this round's whole state: the next round is a snapshot."""
        self._state = None

    def accept(self, content: str, *, sent_as_written: bool, decision: object = None) -> None:
        """Record the model's accepted decision text as what the next round may extend.

        `sent_as_written` is False when any request of the round was a compacted projection
        of `messages`; such a round is not extended. `decision` describes the decision as
        returned to the engine: the next round extends this one only when the engine recorded
        the same (`start`'s `recorded`), so a decision the engine discarded or changed is
        never left in the conversation as if it had been carried out.
        """
        if self._state is not None and sent_as_written:
            self._accepted = _Base(
                self._round_index, (*self.messages, Message("assistant", content)),
                self._state, self._delta_rounds, decision,
            )

    def close(self) -> None:
        """End the round. Without an accepted decision the next round is a snapshot."""
        if self._run is not None:
            self._session._close(self, self._run, self._accepted)


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def _state_changes(base: _Base, state: str) -> list[Change] | None:
    """The changes from `base.state` to `state`, or None when they must not be sent.

    That is when they do not rebuild `state` exactly, or when `state` no longer carries a
    guidance value of the base state (removed, or replaced by another, in any position).
    """
    old, new = json.loads(base.state), json.loads(state)
    if marked_values(old, REVOCABLE) - marked_values(new, REVOCABLE):
        return None  # some guidance was removed or replaced: the model gets the state whole
    changes = state_delta(old, new)
    try:
        rebuilt = apply_state_delta(old, changes)
    except DeltaError:
        return None
    return changes if same_json(rebuilt, new) else None
