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
* the round no longer repeats some host brief of the previous round: the user messages the
  planner sends after the state, outside its payload (`start`'s `instructions`), are kept
  by the conversation like guidance values, so a brief that was withdrawn or reworded is
  treated as revoked guidance (a brief added this round is sent after the update);
* too many or too large updates, a conversation near the input budget.

A round is continued only with rule D's needles (`needles`) of its base: other needles were
never checked against what the conversation carries. Every message of a model exchange the
round would replay (replies, drafts, corrections) is checked against them with rule D's own
match, on its text and on every string of it read as JSON; a message that is not one plain
JSON value counts as a match when there are needles (fail closed).
Rule R (`release_stamp`) has one narrower path for a transcript-replay client (BUG-29):
when the stamps differ only because the decision of the round being extended now matches
rule D, with the same withdrawals, that decision was never part of a
state message (a state lists earlier rounds' decisions only). The round is then continued
with the base round's own exchange (rejected attempts, corrections, reply) replaced by its
accepted reply with `summary` and `stop_reason` reading `[withheld]`, as the state shows it,
and every other string of it that rule D matches reading `[withheld]` too. The same collapse
applies when the stamp is unchanged but a message of the exchange matches. A reply that is
not a plain JSON object, an earlier exchange that matches, or a resuming client (its session
keeps the reply as written) makes the round a snapshot.

Each run has its own conversation and its own `prompt_cache_key`, so two runs that share a
planner never share a client session. When a run starts again from a snapshot, the sessions
of its superseded conversation are released (`protocols.release_model_sessions`).

A stateless client that opts in (`protocols.model_replays_transcript`, the OpenAI Responses
client with `cross_round_delta` in its provider file) takes the same conversation, sent whole
with every request: what it gains is that each round's request starts with the bytes of the
previous request and its reply, which a provider-side prefix cache can reuse. Such a client
keeps no session, so it is never sent the run's `prompt_cache_key` (the provider file's own
static key, if any, is still sent), its rounds are bounded by `model_replay_rounds`
(`MAX_REPLAY_ROUNDS` when it names none), and a round is not continued when the conversation
would be longer than `MAX_REPLAY_GROWTH` times the round's own snapshot. A client that both
resumes sessions and replays is treated as resuming.

For a replay client every request the round is charged a model step for is described by
`RoundTurn.shape` at the time it is sent (the planner's `planner_round_shape` event); a round
without a run ID, which keeps no conversation, is described as a snapshot.

A `RoundTurn` is one round's part of this. For a model that neither resumes sessions nor
replays the transcript it returns the snapshot messages untouched and does nothing else.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from threading import Lock
from uuid import uuid4

from base_harness.discovery_release import WITHHELD_TEXT, rule_d_matches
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
    model_replay_rounds,
    model_replays_transcript,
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
# Transcript replay (a stateless client that opted in): rounds on one snapshot when the client
# names no bound. Smaller than MAX_DELTA_ROUNDS: a local model must combine every change list.
MAX_REPLAY_ROUNDS = 4
# Transcript replay: a round is a snapshot again when the continued conversation would be longer
# than this many times its own snapshot. Every replayed character is sent (and prefilled when
# the provider did not keep it), so the conversation never costs more than twice the state.
MAX_REPLAY_GROWTH = 2.0
# Values of `RoundTurn.shape()["mode"]`, written to the run's event log (planner_round_shape).
# These strings are a log contract.
SHAPE_SNAPSHOT = "snapshot"
SHAPE_DELTA = "delta"
# Runs one planner keeps a conversation for. An older run starts again from a snapshot.
MAX_RUNS = 8
_UPDATE_PROMPT = "planner/round_update.md"
# Decision texts rule D replaces; a replayed reply carries them withheld (BUG-29).
_WITHHELD_KEYS = ("summary", "stop_reason")


@dataclass(frozen=True, slots=True)
class _Base:
    """An accepted round: `transcript` ends on its decision and adds up to `state`."""

    round_index: int
    transcript: tuple[Message, ...]
    state: str  # the round's whole payload, serialized
    delta_rounds: int
    decision: object  # what the engine must have recorded for the round (`RoundTurn.accept`)
    instructions: tuple[Message, ...] = ()  # the round's briefs after its state (`start`)
    # Iter43 rule R: `(withdrawals, scrubbed)` of the request this base was built from.
    release_stamp: tuple[int, frozenset[int]] = (0, frozenset())
    # Messages of `transcript` sent before the round's own replies and correction turns.
    opening: int = 0
    # Rule D's needles for the request this base was built from (`start`'s `needles`).
    needles: frozenset[str] = frozenset()
    # `(start, end)` of every model exchange in `transcript`: replies and corrections.
    exchanges: tuple[tuple[int, int], ...] = ()


@dataclass(slots=True)
class _Run:
    """One run's conversation. `cache_key` is never used for another run."""

    cache_key: str = field(default_factory=lambda: f"planner-{uuid4().hex}")
    base: _Base | None = None
    current: RoundTurn | None = None


def planner_delta_rounds(model: object) -> int:
    """Rounds that may extend one snapshot for `model`: its replay bound, else MAX_DELTA_ROUNDS."""
    if not model_resumes_sessions(model) and model_replays_transcript(model):
        return model_replay_rounds(model) or MAX_REPLAY_ROUNDS
    return MAX_DELTA_ROUNDS


class PlannerRoundSession:
    """What the next planning round of each run may extend. Thread-safe."""

    def __init__(
        self, model: object, *, enabled: bool = True, max_delta_rounds: int | None = None
    ) -> None:
        """`max_delta_rounds` None: MAX_DELTA_ROUNDS, or the replay client's own bound."""
        self.resumes = model_resumes_sessions(model)
        # A stateless client that opted in is sent the whole conversation with every request.
        self.replays = not self.resumes and model_replays_transcript(model)
        self.enabled = enabled and (self.resumes or self.replays)
        self.max_delta_rounds = (
            planner_delta_rounds(model) if max_delta_rounds is None else max_delta_rounds
        )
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
        self._instructions: tuple[Message, ...] = ()
        self._release_stamp: tuple[int, frozenset[int]] = (0, frozenset())
        self._needles: frozenset[str] = frozenset()
        self._exchanges: tuple[tuple[int, int], ...] = ()  # those of the replayed transcript
        self._opening = 0  # messages sent before this round's replies and corrections
        self._carried = 0  # messages of a continued round carried over unchanged

    @property
    def continued(self) -> bool:
        return self._snapshot is not None

    def shape(self) -> dict[str, object] | None:
        """What a request of `messages` sent now holds, for a transcript-replay client; else None.

        `mode` is SHAPE_DELTA when the request extends the previous round's request and reply,
        else SHAPE_SNAPSHOT. `prefix_chars` counts the message characters carried over from
        the previous round unchanged (0 for a snapshot), `total_chars` those of every message
        in `messages`, `delta_rounds` how many rounds now extend the same snapshot. It is read
        when the request is sent, so a request after a rebase inside the round is a snapshot.
        A round without a run ID (no conversation kept) is a snapshot too.
        """
        if not self._session.replays:
            return None
        carried = self._carried if self.continued else 0
        return {
            "mode": SHAPE_DELTA if self.continued else SHAPE_SNAPSHOT,
            "delta_rounds": self._delta_rounds,
            "prefix_chars": _chars(self.messages[:carried]),
            "total_chars": _chars(self.messages),
        }

    def start(
        self,
        snapshot: list[Message],
        payload: Mapping[str, object],
        *,
        round_index: int,
        resumable: bool,
        fits: Callable[[Sequence[Message], float], bool],
        recorded: object = None,
        instructions: Sequence[Message] = (),
        release_stamp: tuple[int, frozenset[int]] = (0, frozenset()),
        needles: Iterable[str] = (),
    ) -> list[Message]:
        """The messages this round sends first: `snapshot` itself, or a continued list.

        `snapshot` is the round's `[system, user(state)]` pair and `payload` the state it was
        serialized from. `instructions` are the round's host briefs: messages sent after the
        state but not part of `payload`. Both forms end with them, and the round is continued
        only when they repeat every brief of the round it extends (a brief withdrawn or changed
        is revoked guidance the model would otherwise still read). `fits(messages, share)`
        tells whether `messages` stay within `share` of the input budget. `resumable` is
        False for a round whose requests do not all have one shape (planner tools change the
        tool list and reply mode within a round).
        `recorded` describes the decision the engine recorded for the previous round; the
        round is continued only when it equals what `accept` was given for that round.
        `release_stamp` is Iter43's `(withdrawals, scrubbed)` (rule R): the round is continued
        only when it equals the stamp of the base, so no earlier message that showed a
        withdrawn record or a summary rule D now withholds is sent again. `needles` are rule
        D's needles for this request (`discovery_release.planner_needles`): the round is
        continued only with the needles of its base, and every model exchange it would
        replay is checked against them (`_replayed`, module docstring, BUG-29).
        """
        self._instructions = tuple(instructions)
        self._release_stamp = (int(release_stamp[0]), frozenset(release_stamp[1]))
        self._needles = frozenset(needles)
        self._exchanges = ()
        whole = [*snapshot, *self._instructions] if self._instructions else snapshot
        self.messages = whole
        self._opening = len(whole)
        run = self._run
        if run is None:
            return whole
        if not resumable or len(snapshot) != 2:
            # The run leaves the conversation (it now uses planner tools): what it kept is
            # superseded, and `close` resets the base because nothing is accepted.
            self._session._release(run)
            return whole
        if self._session.resumes:
            # The client finds the run's session by this key. A replay client keeps none, and
            # a field the provider file did not set could be rejected by a local server.
            self.prompt_cache_key = run.cache_key
        continued = self._continued(run, snapshot, whole, payload, round_index, fits, recorded)
        if continued is None:
            # The run's earlier conversation is superseded: nothing resumes its sessions.
            self._session._release(run)
            return whole
        self.messages = continued
        self._opening = len(continued)
        return continued

    def _continued(
        self,
        run: _Run,
        snapshot: list[Message],
        whole: list[Message],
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
            or _brief_keys(base.instructions) - _brief_keys(self._instructions)
            # Other needles (a record withheld or released, a note added under a withheld
            # ID): what the conversation carries was never checked against them.
            or base.needles != self._needles
        ):
            return None
        replayed = self._replayed(base)
        if replayed is None:
            return None  # rule R / rule D: the earlier conversation is not sent again
        transcript, carried, exchanges = replayed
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
        head = [*transcript, Message("user", _json(update))]
        continued = [*head, *self._instructions]
        if self._session.replays and _chars(continued) > MAX_REPLAY_GROWTH * _chars(whole):
            return None  # every replayed character is sent again: bounded growth
        if not fits(continued, SESSION_BUDGET_SHARE):
            return None
        self._snapshot, self._prefix, self._carried = tuple(snapshot), len(head), carried
        self._exchanges = exchanges
        self._delta_rounds = base.delta_rounds + 1
        return continued

    def _replayed(
        self, base: _Base
    ) -> tuple[tuple[Message, ...], int, tuple[tuple[int, int], ...]] | None:
        """The transcript this round replays, how many of its messages are carried over
        unchanged and its model exchanges, or None when the round must be a snapshot.

        Rule D's needles are the base's (`needles`). Every message of an earlier model
        exchange (replies, drafts and the corrections that quote them) was checked against
        them when first replayed, and is checked again here. The base round's own exchange
        is replayed as written only when the stamp is the base's and no message of it
        matches. Otherwise a replay client gets the exchange collapsed to the accepted reply
        with every matching string, and, when the stamp differs by the base round's decision
        (rule R), its `summary` and `stop_reason`, reading `[withheld]`; any other stamp
        change, a resuming client or a reply that cannot be rewritten is a snapshot.
        """
        needles = self._needles
        transcript = base.transcript
        head, exchange = transcript[:base.opening], transcript[base.opening:]
        retained = tuple(span for span in base.exchanges if span[1] <= base.opening)
        if any(_carries(m, needles) for start, end in retained for m in transcript[start:end]):
            return None
        collapse = base.release_stamp != self._release_stamp
        if collapse and not self._only_base_decision_scrubbed(base):
            return None
        if not collapse and not any(_carries(m, needles) for m in exchange):
            return transcript, len(transcript), base.exchanges
        if (
            not self._session.replays
            or not head
            or not exchange
            or exchange[-1].role != "assistant"
        ):
            return None
        reply = _withheld_reply(exchange[-1].content, needles, decision_text=collapse)
        if reply is None:
            return None
        span = (len(head), len(head) + 1)
        return (*head, Message("assistant", reply)), len(head), (*retained, span)

    def _only_base_decision_scrubbed(self, base: _Base) -> bool:
        """Whether the stamps differ only by the base round's decision now matching rule D."""
        withdrawals, scrubbed = self._release_stamp
        base_withdrawals, base_scrubbed = base.release_stamp
        return (
            withdrawals == base_withdrawals
            and base.round_index not in base_scrubbed
            and scrubbed == base_scrubbed | {base.round_index}
        )

    def rebase(self) -> bool:
        """Replace a continued round's earlier rounds by its snapshot, in place.

        The messages this round added after its state update are kept. Returns False when
        the round already is a snapshot.
        """
        if self._snapshot is None or self._run is None:
            return False
        self.messages[:] = [*self._snapshot, *self.messages[self._prefix:]]
        self._opening += len(self._snapshot) - self._prefix
        self._exchanges = ()  # the earlier rounds are gone with the transcript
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
                self._state, self._delta_rounds, decision, self._instructions,
                self._release_stamp, self._opening, self._needles,
                (*self._exchanges, (self._opening, len(self.messages) + 1)),
            )

    def close(self) -> None:
        """End the round. Without an accepted decision the next round is a snapshot."""
        if self._run is not None:
            self._session._close(self, self._run, self._accepted)


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def _chars(messages: Sequence[Message]) -> int:
    return sum(len(message.content) for message in messages)


class _Unread:
    """A message that is not one plain JSON value (fenced, cut, too deeply nested)."""


_UNREAD = _Unread()


def _parsed(content: str) -> object:
    try:
        return json.loads(content)
    except (ValueError, RecursionError):
        return _UNREAD


def _carries(message: Message, needles: frozenset[str]) -> bool:
    """Whether a model exchange message may carry a rule D needle (fails closed).

    The text and every string of it read as JSON (escapes such as `\\u002f` decoded) are
    matched as rule D matches. A message that is not one plain JSON value is taken to carry
    one: a fenced reply or a correction quoting a draft can hold an escaped needle that a
    plain text search does not see. Without needles nothing matches and nothing is parsed.
    """
    if not needles:
        return False
    if rule_d_matches(message.content, needles):
        return True
    value = _parsed(message.content)
    if value is _UNREAD:
        return True
    return any(rule_d_matches(text, needles) for text in _strings(value))


def _withheld_reply(
    content: str, needles: frozenset[str], *, decision_text: bool
) -> str | None:
    """A decision reply with every string rule D matches reading `[withheld]`, or None.

    `decision_text`: `summary` and `stop_reason` read `[withheld]` whatever they hold (the
    decision is in rule R's `scrubbed`). None when the reply is not a plain JSON object with
    a string `summary`, when a key matches, or when the result still matches.
    """
    decision = _parsed(content)
    if not isinstance(decision, dict) or not isinstance(decision.get("summary"), str):
        return None
    if decision_text:
        for key in _WITHHELD_KEYS:
            if isinstance(decision.get(key), str) and decision[key]:
                decision[key] = WITHHELD_TEXT
    try:
        reply = _json(_scrub(decision, needles))
        # `\ud800` in the model's JSON decodes to a lone surrogate that `ensure_ascii=False`
        # writes raw: a request holding it cannot be sent as UTF-8.
        reply.encode("utf-8")
    except (ValueError, RecursionError):  # UnicodeEncodeError is a ValueError
        return None
    return None if _carries(Message("assistant", reply), needles) else reply


def _scrub(value: object, needles: frozenset[str]) -> object:
    """`value` with each string rule D matches replaced; ValueError when a key matches."""
    if isinstance(value, str):
        return WITHHELD_TEXT if rule_d_matches(value, needles) else value
    if isinstance(value, dict):
        if any(rule_d_matches(key, needles) for key in value):
            raise ValueError("a key matches rule D")
        return {key: _scrub(item, needles) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item, needles) for item in value]
    return value


def _strings(value: object) -> Iterator[str]:
    """Every string of a JSON value, keys included; iterative, so any depth is read."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            for key, child in item.items():
                yield key
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


def _brief_keys(messages: Sequence[Message]) -> set[tuple[str, str]]:
    """Briefs compared by role and text: a withdrawn or reworded brief is no longer in the set."""
    return {(message.role, message.content) for message in messages}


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
