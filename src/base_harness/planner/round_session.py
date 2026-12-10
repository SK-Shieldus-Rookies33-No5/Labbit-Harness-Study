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
(compaction, a refusal retry on the minimal context, a salvaged or failed round, a round
abandoned at its deadline, a changed system prompt, too many or too large updates, a
conversation near the input budget) makes the next round a snapshot again.

A `RoundTurn` is one round's part of this. For a model that does not resume sessions it
returns the snapshot messages untouched and does nothing else.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from threading import Lock
from uuid import uuid4

from base_harness.planner.round_delta import (
    Change,
    DeltaError,
    apply_state_delta,
    same_json,
    state_delta,
)
from base_harness.prompts import load_prompt
from base_harness.protocols import model_resumes_sessions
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
_UPDATE_PROMPT = "planner/round_update.md"


@dataclass(frozen=True, slots=True)
class _Base:
    """An accepted round: `transcript` ends on its decision and adds up to `state`."""

    run_id: str
    round_index: int
    transcript: tuple[Message, ...]
    state: str  # the round's whole payload, serialized
    delta_rounds: int


class PlannerRoundSession:
    """What the next planning round of one run may extend. Thread-safe."""

    def __init__(
        self, model: object, *, enabled: bool = True, max_delta_rounds: int = MAX_DELTA_ROUNDS
    ) -> None:
        self.enabled = enabled and model_resumes_sessions(model)
        # Scopes the client's session reuse to this planner: rounds run on different threads.
        self.cache_key = f"planner-{uuid4().hex}"
        self.max_delta_rounds = max_delta_rounds
        self._lock = Lock()
        self._base: _Base | None = None
        self._open: RoundTurn | None = None

    def open(self) -> RoundTurn:
        """Start a round. A round that never closed (abandoned at its deadline) resets."""
        turn = RoundTurn(self)
        with self._lock:
            if self._open is not None:
                self._base = None
            self._open = turn
        return turn

    def _base_for(self, turn: RoundTurn) -> _Base | None:
        with self._lock:
            return self._base if self._open is turn else None

    def _close(self, turn: RoundTurn, accepted: _Base | None) -> None:
        with self._lock:
            if self._open is turn:  # else a later round began: this one was abandoned
                self._open = None
                self._base = accepted


class RoundTurn:
    """One round's messages: a snapshot, or the previous round extended by a state update."""

    def __init__(self, session: PlannerRoundSession) -> None:
        self._session = session
        self.messages: list[Message] = []
        self.prompt_cache_key: str | None = None
        self._snapshot: tuple[Message, ...] | None = None  # set while the round is continued
        self._prefix = 0
        self._state: str | None = None  # None: this round cannot be extended
        self._identity = ("", 0)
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
        run_id: str,
        round_index: int,
        resumable: bool,
        fits: Callable[[Sequence[Message], float], bool],
    ) -> list[Message]:
        """The messages this round sends first: `snapshot` itself, or a continued list.

        `snapshot` is the round's `[system, user(state)]` pair and `payload` the state it was
        serialized from. `fits(messages, share)` tells whether `messages` stay within `share`
        of the input budget. `resumable` is False for a round whose requests do not all have
        one shape (planner tools change the tool list and reply mode within a round).
        """
        self.messages = snapshot
        if not (self._session.enabled and resumable) or len(snapshot) != 2:
            return snapshot
        self.prompt_cache_key = self._session.cache_key
        state = _json(payload)
        if snapshot[1].content != state:
            return snapshot  # compacted to fit: not a state a later round can extend
        self._state, self._identity = state, (run_id, round_index)
        base = self._session._base_for(self)
        if (
            base is None
            or base.run_id != run_id
            or base.round_index >= round_index
            or base.transcript[0] != snapshot[0]
            or base.delta_rounds >= self._session.max_delta_rounds
        ):
            return snapshot
        changes = _state_changes(base, state)
        if changes is None or len(_json(changes)) > MAX_DELTA_SHARE * len(state):
            return snapshot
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
            return snapshot
        self._snapshot, self._prefix = tuple(snapshot), len(continued)
        self._delta_rounds = base.delta_rounds + 1
        self.messages = continued
        return continued

    def rebase(self) -> bool:
        """Replace a continued round's earlier rounds by its snapshot, in place.

        The messages this round added after its state update are kept. Returns False when
        the round already is a snapshot.
        """
        if self._snapshot is None:
            return False
        self.messages[:] = [*self._snapshot, *self.messages[self._prefix:]]
        self._snapshot, self._delta_rounds = None, 0
        return True

    def discard(self) -> None:
        """The model did not read this round's whole state: the next round is a snapshot."""
        self._state = None

    def accept(self, content: str, *, sent_as_written: bool) -> None:
        """Record the model's accepted decision text as what the next round extends.

        `sent_as_written` is False when any request of the round was a compacted projection
        of `messages`; such a round is not extended.
        """
        if self._state is not None and sent_as_written:
            run_id, round_index = self._identity
            self._accepted = _Base(
                run_id, round_index, (*self.messages, Message("assistant", content)),
                self._state, self._delta_rounds,
            )

    def close(self) -> None:
        """End the round. Without an accepted decision the next round is a snapshot."""
        self._session._close(self, self._accepted)


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def _state_changes(base: _Base, state: str) -> list[Change] | None:
    """The changes from `base.state` to `state`, or None unless they rebuild it exactly."""
    old, new = json.loads(base.state), json.loads(state)
    changes = state_delta(old, new)
    try:
        rebuilt = apply_state_delta(old, changes)
    except DeltaError:
        return None
    return changes if same_json(rebuilt, new) else None
