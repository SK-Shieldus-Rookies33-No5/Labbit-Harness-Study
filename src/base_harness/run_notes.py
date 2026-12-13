"""Opt-in shared worker run notes (Iter54, `ObjectiveSpec.run_notes`; H30-aligned).

A worker of a `run_notes: true` run may record a short navigation fact (a login modal selector,
a JSON body field contract, an SPA hash route, a known 403/404/WAF behaviour) with the
`record_run_note` tool, and every later non-private worker of the run receives the stored notes
at the end of its initial user message. The design keeps six invariants:

1. Provenance: every note records `note_id`, `round_index`, `producer_intent_id`, `topic`
   (`NOTE_TOPICS`), `origin` (a normalized in-scope origin or ""), `fact` (<= 280 characters)
   and optional `limitations` (<= 160 characters; keeps a partial result's uncertainty).
2. Permission independence: a note grants no HTTP, tool or auth permission. The tool sends no
   request and the rendered block says so.
3. Evidence independence: the tool result is synthetic (never an evidence call ID, never an
   `owned_http_anchor`); the block is labelled ADVISORY NAVIGATION NOTES ONLY.
4. Verdict independence: a note carries no check status; nothing reads a verdict from it.
5. Privacy and secrets (fail-closed): a private-visibility worker cannot write; fact, limitations,
   origin and producer ID are screened at write, at delivery and at checkpoint restore
   (`screen_note_text`); any hit, or a run-secret index that cannot answer, refuses the note.
6. Anti-bloat: append-only, deduplicated by (topic, origin, normalized fact), at most
   `MAX_NOTES` entries and `MAX_RENDERED_BYTES` UTF-8 bytes of rendered block. A full store
   refuses a new note; nothing is truncated silently.

With `run_notes` false (the default) nothing here is constructed or called.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from enum import StrEnum
from threading import Lock
from typing import Any
from urllib.parse import unquote, unquote_plus

from base_harness.config import normalize_origin_from_url
from base_harness.prompts import load_prompt
from base_harness.redaction import MASK, expand_literal_secrets, fence_untrusted, mask_url
from base_harness.types import ToolCall, ToolContext, ToolResult, ToolSpec, ToolStatus

RECORD_RUN_NOTE_TOOL = "record_run_note"
NOTE_TOPICS: tuple[str, ...] = ("auth_ui", "api_contract", "spa_route", "blocker", "other")
MAX_FACT_CHARS = 280
MAX_LIMITATIONS_CHARS = 160
MAX_ORIGIN_CHARS = 2048
MAX_NOTES = 32
MAX_RENDERED_BYTES = 4096
WORKER_BOUNDARY_LENGTH = 16
RUN_NOTES_HEADING = "## Shared Run Notes (Advisory Only — Not Evidence or Permission)"
RUN_NOTES_FENCE_LABEL = "RUN_NOTES"
STORE_VERSION = 1

# Literal secrets shorter than this are never probed (too many collateral matches); those of
# 4..7 characters only at word boundaries, like `redaction.run_credential_pattern`.
_MIN_PROBED_SECRET = 4
_SHORT_SECRET = 8


class RunNoteRejection(StrEnum):
    """Why a note was not stored or not delivered. Values appear in logs: a contract."""

    INVALID_ARGUMENT = "invalid_argument"
    PRIVATE_WORKER = "private_worker"
    SECRET_SCREEN = "secret_screen"
    SECRET_INDEX_INCOMPLETE = "secret_index_incomplete"
    ORIGIN_OUT_OF_SCOPE = "origin_out_of_scope"
    DUPLICATE = "duplicate"
    ENTRY_CAP = "entry_cap"
    BYTE_CAP = "byte_cap"


class ScreenHit(StrEnum):
    """What `screen_note_text` matched. Never the matched value. Values are a log contract."""

    KNOWN_SECRET = "known_secret"
    RUN_SECRET = "run_secret"
    RUN_SECRET_UNANSWERED = "run_secret_unanswered"
    AUTH_CONTEXT_HANDLE = "auth_context_handle"
    JWT = "jwt"
    AUTH_SCHEME_TOKEN = "auth_scheme_token"
    CREDENTIAL_HEADER = "credential_header"
    CREDENTIAL_ASSIGNMENT = "credential_assignment"
    URL_CREDENTIAL = "url_credential"
    OPAQUE_TOKEN = "opaque_token"
    MASKED_VALUE = "masked_value"


_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")
# Leave the argument available as a potential next scheme in phrases like "token Bearer …".
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic|digest|token)\s+(?=([A-Za-z0-9\-._~+/]+=*))")
_CREDENTIAL_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?:proxy-authorization|authorization|set-cookie|cookie|x-api-key|"
    r"x-auth-token|x-access-token|x-refresh-token|x-csrf-token|x-xsrf-token|x-session-id)"
    r"""["']?\s*[:=]\s*\S"""
)
_CREDENTIAL_NAME = (
    r"password|passwd|pwd|passcode|pin|otp|secret|client_secret|api[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?id|sessionid|"
    r"phpsessid|jsessionid|sid|token|csrf[_-]?token|xsrf[_-]?token|credentials?"
)
_CREDENTIAL_ASSIGNMENT_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_])[\"']?(?:{_CREDENTIAL_NAME})[\"']?\s*[:=]\s*[\"']?([^\s\"',;&}}\]]*)"
)
# A value of an assignment that names a type or a placeholder, not a credential: a JSON body
# contract like `{"password": "<string>"}` stays writable.
_PLACEHOLDER_VALUES = frozenset({
    "", "string", "str", "text", "number", "int", "integer", "null", "none", "required",
    "optional", "redacted", "masked", "empty", "any", "value", "field", "bool", "boolean",
})
_PLACEHOLDER_LITERALS = frozenset(f"<{name}>" for name in _PLACEHOLDER_VALUES if name)
# A PIN or password literal written as prose ("PIN 1234", "password is 0000").
_PROSE_CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:pin|otp|passcode|password|passwd|pwd)\b\s*(?:(?:is|was|of)\s+)?[\"']?\d{4,}"
)
_AUTH_CONTEXT_RE = re.compile(r"(?i)auth_context(?:_id)?|\bctx-[0-9]+\b|\bcr1-[0-9a-f]{8,}")
_INLINE_URL_RE = re.compile(r"(?i)https?://[^\s\"'<>]+")
_OPAQUE_RUN_RE = re.compile(r"[A-Za-z0-9_\-+=]{32,}")
# Single-line Unicode scalar text only. JSON can decode an isolated UTF-16 surrogate.
_INVALID_TEXT_RE = re.compile("[\x00-\x1f\x7f\x85\u2028\u2029\ud800-\udfff]")


def _looks_like_token(scheme: str, value: str) -> bool:
    """A scheme argument that is a credential, not an English word (`Bearer authentication`)."""
    if scheme.casefold() == "bearer" and value.casefold() not in {"authentication", "token"}:
        return True
    if len(value) < 8:
        return False
    if any(not ch.isalpha() for ch in value):
        return True
    return any(ch.isupper() for ch in value[1:])


def _text_forms(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(the text and its percent-decoded forms, those plus their case-folded forms)."""
    raw = tuple(dict.fromkeys((text, unquote(text), unquote_plus(text))))
    return raw, tuple(dict.fromkeys((*raw, *(form.casefold() for form in raw))))


def _literal_hit(forms: Sequence[str], secret_values: Iterable[str]) -> bool:
    raw = [s for s in secret_values if isinstance(s, str) and len(s) >= _MIN_PROBED_SECRET]
    if not raw:
        return False
    long_values = [s for s in raw if len(s) >= _SHORT_SECRET]
    probes = {s for s in long_values} | set(expand_literal_secrets(long_values))
    probes |= {s.casefold() for s in probes}
    for form in forms:
        if any(probe in form for probe in probes):
            return True
    for short in (s for s in raw if len(s) < _SHORT_SECRET):
        pattern = re.compile(rf"(?<![^\W_]){re.escape(short)}(?![^\W_])", re.IGNORECASE)
        if any(pattern.search(form) for form in forms):
            return True
    return False


def screen_note_text(
    text: str,
    secret_values: Iterable[str] = (),
    *,
    run_secret_check: Callable[[str], bool | None] | None = None,
    context_ids: Iterable[str] = (),
) -> ScreenHit | None:
    """The first credential-like thing in `text`, or None when the text may be shared.

    Fail-closed: a literal of `secret_values` (as written, case-folded, percent-decoded or in
    one of `expand_literal_secrets` encodings), a run-secret index match (`run_secret_check`,
    `TransactionStore.run_text_contains_secret`; an unanswered probe counts as a match), an
    auth context handle, a JWT, a Bearer/Basic token, a credential header or assignment, a URL
    with userinfo or a sensitive query value, a long opaque token or a mask marker all refuse.
    Returns the kind only, never the matched value.
    """
    if not text:
        return None
    raw_forms, forms = _text_forms(text)
    if MASK in text:
        return ScreenHit.MASKED_VALUE
    if _literal_hit(forms, secret_values):
        return ScreenHit.KNOWN_SECRET
    handles = [c for c in context_ids if isinstance(c, str) and c]
    if any(_AUTH_CONTEXT_RE.search(form) for form in forms) or any(
        handle.casefold() in form for handle in handles for form in forms
    ):
        return ScreenHit.AUTH_CONTEXT_HANDLE
    for form in raw_forms:
        if _JWT_RE.search(form):
            return ScreenHit.JWT
        if any(_looks_like_token(*m.groups()) for m in _AUTH_SCHEME_RE.finditer(form)):
            return ScreenHit.AUTH_SCHEME_TOKEN
        if _CREDENTIAL_HEADER_RE.search(form):
            return ScreenHit.CREDENTIAL_HEADER
        if _PROSE_CREDENTIAL_RE.search(form):
            return ScreenHit.CREDENTIAL_ASSIGNMENT
        for match in _CREDENTIAL_ASSIGNMENT_RE.finditer(form):
            value = match.group(1).casefold()
            if value not in _PLACEHOLDER_VALUES and value not in _PLACEHOLDER_LITERALS:
                return ScreenHit.CREDENTIAL_ASSIGNMENT
        for url in _INLINE_URL_RE.findall(form):
            if MASK in mask_url(url):
                return ScreenHit.URL_CREDENTIAL
        for run in _OPAQUE_RUN_RE.findall(form):
            if any(ch.isdigit() for ch in run) and any(ch.isalpha() for ch in run):
                return ScreenHit.OPAQUE_TOKEN
    if run_secret_check is not None:
        unanswered = False
        for form in forms:
            try:
                found = run_secret_check(form)
            except Exception:
                found = None
            if found is True:
                return ScreenHit.RUN_SECRET
            if found is not False:
                unanswered = True
        if unanswered:
            return ScreenHit.RUN_SECRET_UNANSWERED
    return None


def _screen_rejection(hit: ScreenHit) -> RunNoteRejection:
    return (
        RunNoteRejection.SECRET_INDEX_INCOMPLETE
        if hit is ScreenHit.RUN_SECRET_UNANSWERED else RunNoteRejection.SECRET_SCREEN
    )


def normalize_fact(fact: str) -> str:
    """The dedup form of a fact: NFKC, case-folded, whitespace collapsed, end punctuation off."""
    folded = unicodedata.normalize("NFKC", fact).casefold()
    return " ".join(folded.split()).rstrip(" .;:!")


@dataclass(frozen=True, slots=True)
class RunNote:
    """One stored note. Text fields are model-authored, screened, single-line data."""

    note_id: str
    round_index: int
    producer_intent_id: str
    topic: str
    origin: str
    fact: str
    limitations: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.note_id, str) or not re.fullmatch(r"N[1-9][0-9]{0,3}", self.note_id):
            raise ValueError("note_id must be N<number>")
        if type(self.round_index) is not int or self.round_index < 0:
            raise ValueError("round_index must be a non-negative int")
        if (
            not isinstance(self.producer_intent_id, str)
            or not self.producer_intent_id
            or len(self.producer_intent_id) > 128
            or _INVALID_TEXT_RE.search(self.producer_intent_id)
        ):
            raise ValueError("producer_intent_id must be a non-empty single-line string")
        if self.topic not in NOTE_TOPICS:
            raise ValueError("topic must be one of " + ", ".join(NOTE_TOPICS))
        if not isinstance(self.origin, str) or _INVALID_TEXT_RE.search(self.origin) or (
            self.origin and normalize_origin_from_url(
                self.origin, require_origin_only=True
            ) != self.origin
        ):
            raise ValueError("origin must be a normalized origin or empty")
        _check_text(self.fact, "fact", MAX_FACT_CHARS, required=True)
        _check_text(self.limitations, "limitations", MAX_LIMITATIONS_CHARS, required=False)

    def dedup_key(self) -> tuple[str, str, str]:
        return (self.topic, self.origin, normalize_fact(self.fact))

    def _screenable_texts(self) -> tuple[str, ...]:
        return self.fact, self.limitations, self.origin, self.producer_intent_id

    def to_dict(self) -> dict[str, Any]:
        return {
            "note_id": self.note_id,
            "round_index": self.round_index,
            "producer_intent_id": self.producer_intent_id,
            "topic": self.topic,
            "origin": self.origin,
            "fact": self.fact,
            **({"limitations": self.limitations} if self.limitations else {}),
        }

    @classmethod
    def from_dict(cls, data: Any) -> RunNote:
        if not isinstance(data, Mapping):
            raise ValueError("run note must be an object")
        allowed = {
            "note_id", "round_index", "producer_intent_id", "topic", "origin", "fact",
            "limitations",
        }
        if set(data) - allowed or not {"note_id", "round_index", "producer_intent_id", "topic",
                                         "origin", "fact"} <= set(data):
            raise ValueError("run note has unexpected or missing keys")
        return cls(
            note_id=data["note_id"],
            round_index=data["round_index"],
            producer_intent_id=data["producer_intent_id"],
            topic=data["topic"],
            origin=data["origin"],
            fact=data["fact"],
            limitations=data.get("limitations", ""),
        )


def _check_text(value: Any, name: str, limit: int, *, required: bool) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if required and not value.strip():
        raise ValueError(f"{name} must not be blank")
    if len(value) > limit:
        raise ValueError(f"{name} must be at most {limit} characters")
    if value != value.strip() or _INVALID_TEXT_RE.search(value):
        raise ValueError(f"{name} must be one trimmed line")


@dataclass(frozen=True, slots=True)
class RunNoteWrite:
    """The outcome of one write: `written`, or `rejected` with a `RunNoteRejection`."""

    written: bool
    note: RunNote | None = None
    reason: RunNoteRejection | None = None
    screen_hit: ScreenHit | None = None
    # The stored note the write duplicated (reason DUPLICATE only).
    existing_note_id: str = ""


def _note_line(note: RunNote) -> str:
    where = f" · {note.origin}" if note.origin else ""
    line = (
        f"- [{note.note_id} · round {note.round_index} · intent {note.producer_intent_id}"
        f" · {note.topic}{where}] {note.fact}"
    )
    if note.limitations:
        line += f" (limitations: {note.limitations})"
    return line


def render_worker_notes_block(notes: Sequence[RunNote], *, boundary: str | None = None) -> str:
    """The advisory Markdown block a worker receives, or "" for no notes.

    With `boundary` (the worker's trust boundary, declared in its system prompt) the note lines
    are fenced as untrusted data. The store budgets for the complete fenced form.
    """
    if not notes:
        return ""
    lines = "\n".join(_note_line(note) for note in notes)
    body = (
        fence_untrusted(lines, boundary, label=RUN_NOTES_FENCE_LABEL)
        if boundary else lines
    )
    return "\n".join((RUN_NOTES_HEADING, load_prompt("worker/run_notes.md"), body))


def rendered_size(notes: Sequence[RunNote]) -> int:
    # The real worker boundary is random hex. Only its byte length affects the budget.
    block = render_worker_notes_block(notes, boundary="0" * WORKER_BOUNDARY_LENGTH)
    return len(block.encode("utf-8"))


SecretSource = Callable[[], Iterable[str]]
RunSecretCheck = Callable[[str], "bool | None"]


class RunNotesStore:
    """The run's append-only, thread-safe, bounded, screened note store.

    The screening sources bound here (`secret_values`, `run_secret_check`, `context_ids`) are
    the run's; a write or delivery adds the calling worker's own (`extra_secret_values`).
    `origin_check(origin)` answers whether a normalized origin is in the run's scope; without
    one, only an empty origin is accepted.
    """

    def __init__(
        self,
        *,
        secret_values: SecretSource | None = None,
        run_secret_check: RunSecretCheck | None = None,
        coverage_verified: Callable[[], bool] | None = None,
        context_ids: SecretSource | None = None,
        origin_check: Callable[[str], bool] | None = None,
        max_notes: int = MAX_NOTES,
        max_rendered_bytes: int = MAX_RENDERED_BYTES,
    ) -> None:
        self._lock = Lock()
        self._notes: list[RunNote] = []
        self._last_note_number = 0
        self._keys: dict[tuple[str, str, str], str] = {}
        self._secret_values = secret_values
        self._run_secret_check = run_secret_check
        self._coverage_verified = coverage_verified
        self._context_ids = context_ids
        self._origin_check = origin_check
        self._max_notes = min(MAX_NOTES, max_notes)
        self._max_rendered_bytes = min(MAX_RENDERED_BYTES, max_rendered_bytes)

    # ------------------------------------------------------------------ screening
    def _screen(self, texts: Iterable[str], extra_secret_values: Iterable[str]) -> ScreenHit | None:
        try:
            if self._coverage_verified and self._coverage_verified() is not True:
                return ScreenHit.RUN_SECRET_UNANSWERED
            known = self._secret_values() if self._secret_values else ()
            secrets = [*known, *extra_secret_values]
            contexts = tuple(self._context_ids()) if self._context_ids else ()
        except Exception:
            return ScreenHit.RUN_SECRET_UNANSWERED
        for text in texts:
            hit = screen_note_text(
                text, secrets, run_secret_check=self._run_secret_check, context_ids=contexts,
            )
            if hit is not None:
                return hit
        return None

    def _check_origin(self, origin: str) -> str | None:
        """The normalized in-scope origin, "" for none, None when refused."""
        if origin == "":
            return ""
        if len(origin) > MAX_ORIGIN_CHARS:
            return None
        normalized = normalize_origin_from_url(origin.strip(), require_origin_only=True)
        if normalized is None or self._origin_check is None:
            return None
        try:
            return normalized if self._origin_check(normalized) else None
        except Exception:
            return None

    # ------------------------------------------------------------------ write
    def write(
        self,
        *,
        round_index: int,
        producer_intent_id: str,
        topic: Any,
        fact: Any,
        origin: Any = "",
        limitations: Any = "",
        private: bool = False,
        extra_secret_values: Iterable[str] = (),
    ) -> RunNoteWrite:
        """Screen and append one note; never raises for model input."""
        if private:
            return RunNoteWrite(False, reason=RunNoteRejection.PRIVATE_WORKER)
        if not isinstance(origin, str) or not isinstance(fact, str) or not isinstance(
            limitations, str
        ) or topic not in NOTE_TOPICS:
            return RunNoteWrite(False, reason=RunNoteRejection.INVALID_ARGUMENT)
        fact, limitations = fact.strip(), limitations.strip()
        try:
            _check_text(fact, "fact", MAX_FACT_CHARS, required=True)
            _check_text(limitations, "limitations", MAX_LIMITATIONS_CHARS, required=False)
        except ValueError:
            return RunNoteWrite(False, reason=RunNoteRejection.INVALID_ARGUMENT)
        if (not isinstance(producer_intent_id, str) or _INVALID_TEXT_RE.search(producer_intent_id)
                or _INVALID_TEXT_RE.search(origin)):
            return RunNoteWrite(False, reason=RunNoteRejection.INVALID_ARGUMENT)
        extra = tuple(extra_secret_values)
        hit = self._screen((fact, limitations, origin, producer_intent_id), extra)
        if hit is not None:
            return RunNoteWrite(False, reason=_screen_rejection(hit), screen_hit=hit)
        normalized_origin = self._check_origin(origin)
        if normalized_origin is None:
            return RunNoteWrite(False, reason=RunNoteRejection.ORIGIN_OUT_OF_SCOPE)
        if normalized_origin != origin:
            hit = self._screen((normalized_origin,), extra)
            if hit is not None:
                return RunNoteWrite(False, reason=_screen_rejection(hit), screen_hit=hit)
        with self._lock:
            try:
                note = RunNote(
                    note_id=f"N{self._last_note_number + 1}",
                    round_index=round_index,
                    producer_intent_id=producer_intent_id,
                    topic=topic,
                    origin=normalized_origin,
                    fact=fact,
                    limitations=limitations,
                )
            except ValueError:
                return RunNoteWrite(False, reason=RunNoteRejection.INVALID_ARGUMENT)
            return self._append_locked(note)

    def _append_locked(self, note: RunNote) -> RunNoteWrite:
        existing = self._keys.get(note.dedup_key())
        if existing is not None:
            return RunNoteWrite(
                False, reason=RunNoteRejection.DUPLICATE, existing_note_id=existing
            )
        if len(self._notes) >= self._max_notes:
            return RunNoteWrite(False, reason=RunNoteRejection.ENTRY_CAP)
        if rendered_size((*self._notes, note)) > self._max_rendered_bytes:
            return RunNoteWrite(False, reason=RunNoteRejection.BYTE_CAP)
        self._notes.append(note)
        self._last_note_number += 1
        self._keys[note.dedup_key()] = note.note_id
        return RunNoteWrite(True, note=note)

    # ------------------------------------------------------------------ read
    def notes(self) -> tuple[RunNote, ...]:
        with self._lock:
            return tuple(self._notes)

    def deliverable(
        self, extra_secret_values: Iterable[str] = ()
    ) -> tuple[tuple[RunNote, ...], int]:
        """(notes that pass a fresh screen, count withheld). The store is not changed: a note
        withheld now (for example while the run-secret index cannot answer) stays stored."""
        extra = tuple(extra_secret_values)
        kept: list[RunNote] = []
        withheld = 0
        for note in self.notes():
            if self._screen(note._screenable_texts(), extra) is None:
                kept.append(note)
            else:
                withheld += 1
        return tuple(kept), withheld

    # ------------------------------------------------------------------ checkpoint
    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "version": STORE_VERSION,
                "last_note_number": self._last_note_number,
                "notes": [note.to_dict() for note in self._notes],
            }

    def reset(self) -> None:
        with self._lock:
            self._notes.clear()
            self._keys.clear()
            self._last_note_number = 0

    def restore(self, data: Any) -> int:
        """Replace the store with checkpointed `data`; returns the number of notes dropped.

        Every note is validated, re-screened with the run's current sources and re-admitted
        through dedup and both caps. A note that fails is dropped (fail-closed); one whose
        screen the run-secret index cannot answer is dropped as well. Raises ValueError for a
        document that is not a run notes store."""
        if not isinstance(data, Mapping) or data.get("version") != STORE_VERSION or not (
            isinstance(data.get("notes"), list)
        ):
            raise ValueError("not a run notes store")
        dropped = 0
        # Older snapshots contain only the notes. Reserve even the IDs whose text the
        # current screen withholds, since earlier public events can still reference them.
        last_note_number = data.get("last_note_number", 0)
        if type(last_note_number) is not int or not 0 <= last_note_number <= 9999:
            raise ValueError("invalid last note number")
        admitted: list[RunNote] = []
        for raw in data["notes"]:
            try:
                note = RunNote.from_dict(raw)
            except (ValueError, TypeError):
                dropped += 1
                continue
            last_note_number = max(last_note_number, int(note.note_id[1:]))
            if self._screen(note._screenable_texts(), ()) is not None or (
                note.origin and self._check_origin(note.origin) != note.origin
            ):
                dropped += 1
                continue
            admitted.append(note)
        with self._lock:
            self._last_note_number = last_note_number
            self._notes.clear()
            self._keys.clear()
            for note in admitted:
                # Restored IDs stay as written; dedup and caps hold for the restored set.
                if note.dedup_key() in self._keys or note.note_id in self._keys.values():
                    dropped += 1
                    continue
                if len(self._notes) >= self._max_notes or rendered_size(
                    (*self._notes, note)
                ) > self._max_rendered_bytes:
                    dropped += 1
                    continue
                self._notes.append(note)
                self._keys[note.dedup_key()] = note.note_id
        return dropped


# ---------------------------------------------------------------------- the worker tool

RECORD_RUN_NOTE_PARAMETERS: Mapping[str, Any] = {
    "type": "object",
    "properties": {
        "topic": {"type": "string", "enum": list(NOTE_TOPICS)},
        "fact": {"type": "string", "minLength": 1, "maxLength": MAX_FACT_CHARS},
        "origin": {"type": "string", "maxLength": MAX_ORIGIN_CHARS},
        "limitations": {"type": "string", "maxLength": MAX_LIMITATIONS_CHARS},
    },
    "required": ["topic", "fact"],
    "additionalProperties": False,
}


def _refusal_handler(arguments: dict[str, Any], context: ToolContext) -> str:
    """Never called: `RunNoteExecutor` answers `record_run_note` itself."""
    raise RuntimeError("record_run_note is served by RunNoteExecutor")


def record_run_note_spec() -> ToolSpec:
    """The model-facing spec. It sends no request, so it has no URL parameter and is not
    mutating; the executor wrapper below serves it."""
    return ToolSpec(
        name=RECORD_RUN_NOTE_TOOL,
        description=load_prompt("tools/record_run_note/description.md"),
        parameters=RECORD_RUN_NOTE_PARAMETERS,
        handler=_refusal_handler,
    )


class RunNoteCatalog:
    """A worker catalog with `record_run_note` appended last (the shared prefix is kept)."""

    def __init__(self, base: Any, spec: ToolSpec) -> None:
        self._base = base
        self._spec = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._spec if name == self._spec.name else self._base.get(name)

    def names(self) -> list[str]:
        return [*(n for n in self._base.names() if n != self._spec.name), self._spec.name]

    def schemas(self) -> list[dict[str, Any]]:
        return [
            *(s for s in self._base.schemas() if s["function"]["name"] != self._spec.name),
            self._spec.function_schema(),
        ]

    def compaction_policies(self) -> Mapping[str, Any]:
        policies = getattr(self._base, "compaction_policies", None)
        return policies() if callable(policies) else {}


NoteEvent = Callable[[str, Mapping[str, Any]], None]


class RunNoteExecutor:
    """Serves `record_run_note` for one worker and delegates every other call.

    The result is synthetic: the loop never adds its call ID to the worker's evidence IDs and
    the summary never counts it as an observation (invariant 3). It carries no finding, no
    approval and no transaction (invariant 2)."""

    def __init__(
        self,
        delegate: Any,
        store: RunNotesStore,
        *,
        round_index: int,
        producer_intent_id: str,
        private: bool,
        extra_secret_values: Callable[[], Iterable[str]],
        on_event: NoteEvent | None = None,
    ) -> None:
        self._delegate = delegate
        self._store = store
        self._round_index = round_index
        self._producer_intent_id = producer_intent_id
        self._private = private
        self._extra_secret_values = extra_secret_values
        self._on_event = on_event

    def execute(self, call: ToolCall, context: ToolContext) -> ToolResult:
        if call.name != RECORD_RUN_NOTE_TOOL:
            return self._delegate.execute(call, context)
        args = call.arguments
        if not isinstance(args, dict) or set(args) - set(
            RECORD_RUN_NOTE_PARAMETERS["properties"]
        ):
            outcome = RunNoteWrite(False, reason=RunNoteRejection.INVALID_ARGUMENT)
        else:
            outcome = self._store.write(
                round_index=self._round_index,
                producer_intent_id=self._producer_intent_id,
                topic=args.get("topic"),
                fact=args.get("fact"),
                origin=args.get("origin", ""),
                limitations=args.get("limitations", ""),
                private=self._private,
                extra_secret_values=tuple(self._extra_secret_values()),
            )
        return self._result(call, outcome)

    def _result(self, call: ToolCall, outcome: RunNoteWrite) -> ToolResult:
        if outcome.written and outcome.note is not None:
            note = outcome.note
            self._emit("run_note_written", {
                "note_id": note.note_id, "topic": note.topic, "origin": note.origin,
                "round_index": note.round_index, "producer_intent_id": note.producer_intent_id,
                "fact_bytes": len(note.fact.encode("utf-8")),
                "has_limitations": bool(note.limitations),
            })
            content = {
                "recorded": True, "note_id": note.note_id, "advisory_only": True,
                "note": "Stored for later workers as an advisory navigation note. It is not "
                        "evidence, grants no permission and decides no check.",
            }
            return ToolResult(
                call.id, call.name, ToolStatus.OK, json.dumps(content), synthetic=True
            )
        reason = outcome.reason or RunNoteRejection.INVALID_ARGUMENT
        self._emit("run_note_rejected", {
            "reason": reason.value,
            **({"screen_hit": outcome.screen_hit.value} if outcome.screen_hit else {}),
            **({"existing_note_id": outcome.existing_note_id}
               if outcome.existing_note_id else {}),
        })
        content = {
            "recorded": False, "reason": reason.value,
            **({"screen_hit": outcome.screen_hit.value} if outcome.screen_hit else {}),
            **({"existing_note_id": outcome.existing_note_id}
               if outcome.existing_note_id else {}),
        }
        status = ToolStatus.OK if reason is RunNoteRejection.DUPLICATE else ToolStatus.ERROR
        return ToolResult(call.id, call.name, status, json.dumps(content), synthetic=True)

    def _emit(self, event: str, data: Mapping[str, Any]) -> None:
        if self._on_event is not None:
            with suppress(Exception):
                self._on_event(event, data)


__all__ = [
    "MAX_FACT_CHARS",
    "MAX_LIMITATIONS_CHARS",
    "MAX_NOTES",
    "MAX_RENDERED_BYTES",
    "NOTE_TOPICS",
    "RECORD_RUN_NOTE_TOOL",
    "RUN_NOTES_HEADING",
    "RunNote",
    "RunNoteCatalog",
    "RunNoteExecutor",
    "RunNoteRejection",
    "RunNoteWrite",
    "RunNotesStore",
    "ScreenHit",
    "record_run_note_spec",
    "render_worker_notes_block",
    "rendered_size",
    "screen_note_text",
]
