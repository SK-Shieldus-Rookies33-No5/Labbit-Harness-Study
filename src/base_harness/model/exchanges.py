"""Run-local, private records of model API exchanges."""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import sqlite3
import stat
from collections.abc import Callable, Iterable, Sequence
from contextlib import AbstractContextManager, closing, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any
from uuid import uuid4

from base_harness.errors import ModelExchangeCaptureError
from base_harness.model.scripted import ScriptedClient
from base_harness.protocols import (
    ModelClient,
    accepted_model_kwargs,
    complete_model,
    model_holds_session,
    model_replay_rounds,
    model_replays_transcript,
    model_resumes_sessions,
    model_supports_tool_choice_none,
    observe_model_sends,
    release_model_sessions,
)
from base_harness.types import Message, ModelResponse, to_jsonable

_DB_NAME = "model_exchanges.sqlite3"
_SCHEMA = """
    CREATE TABLE attempts (
        seq INTEGER PRIMARY KEY,
        logical_call_id TEXT NOT NULL,
        attempt INTEGER NOT NULL,
        phase TEXT NOT NULL,
        request_body BLOB NOT NULL,
        request_bytes INTEGER NOT NULL,
        request_redactions TEXT NOT NULL,
        offered_tools INTEGER,
        response_state TEXT NOT NULL DEFAULT 'pending',
        http_status INTEGER,
        content_encoding TEXT,
        response_bytes INTEGER,
        response_wire_bytes INTEGER,
        response_encoding_observation TEXT,
        response_body BLOB,
        response_redactions TEXT,
        provider_status TEXT,
        provider_finish_reason TEXT,
        provider_incomplete_reason TEXT,
        provider_tool_calls INTEGER,
        normalized_response BLOB,
        normalized_redactions TEXT,
        normalized_finish_reason TEXT,
        normalized_tool_calls INTEGER,
        decision_validation TEXT,
        disposition TEXT,
        UNIQUE (logical_call_id, attempt)
    )
"""


def _private_file(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
        raise OSError("invalid private audit file")


def _check_directory(path: Path) -> None:
    mode = path.lstat().st_mode
    if not stat.S_ISDIR(mode) or stat.S_IMODE(mode) != 0o700:
        raise OSError("invalid private audit directory")


def _connect(path: Path, mode: str) -> sqlite3.Connection:
    _check_directory(path.parent)
    _private_file(path)
    for suffix in ("-wal", "-shm", "-journal"):
        with suppress(FileNotFoundError):
            _private_file(path.with_name(path.name + suffix))
    return sqlite3.connect(path.absolute().as_uri() + f"?mode={mode}", uri=True, timeout=2)


class ExchangeSchemaError(sqlite3.DatabaseError):
    """The file is a SQLite database, but not an exchange archive of a known version."""


class ExchangeArchiveNotClosedError(OSError):
    """A -wal or -journal with pending writes lies next to the archive; sidecar names it."""

    def __init__(self, sidecar: Path) -> None:
        super().__init__(f"exchange archive is not closed ({sidecar} holds pending writes)")
        self.sidecar = sidecar


def _guard_reader(db: sqlite3.Connection) -> None:
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    if db.execute("PRAGMA user_version").fetchone() != (1,):
        raise ExchangeSchemaError("unknown exchange schema")


def open_closed_exchange_db(path: Path) -> sqlite3.Connection:
    """Open a closed exchange archive for reading without writing anything next to it.

    For archives of finished runs, wherever they lie: a copy, a read-only directory, a path
    behind a symlink. The private-mode checks of the run's own reader are not applied here.
    A run that is still being written is read with read_exchanges(run_dir) instead.

    mode=ro alone is not enough. The archive is a WAL database, and a read-only connection to
    one creates -shm and -wal files next to it and fails where it cannot. immutable=1 creates
    nothing, but it also ignores a write-ahead log, so an archive with a non-empty -wal or
    -journal is refused instead of read stale. SQLite keeps those files next to the database
    file itself, so symlinks are resolved first: the check covers the resolved file and the
    path as given, and the resolved file is the one opened.

    The check is one stat per sidecar, not a lock: the archive must stay unchanged while the
    connection is in use, and a writer that starts afterwards goes undetected.

    Raises OSError when the path does not lead to a regular file (RuntimeError for a symlink
    loop), ExchangeArchiveNotClosedError for pending writes, ExchangeSchemaError for another
    schema version and sqlite3.Error for anything else SQLite cannot read.
    """
    target = path.resolve(strict=True)
    if not target.is_file():
        raise OSError(f"exchange archive is not a regular file: {path}")
    for database in dict.fromkeys((target, path.absolute())):
        for suffix in ("-wal", "-journal"):
            sidecar = database.with_name(database.name + suffix)
            try:
                pending = sidecar.stat().st_size > 0
            except FileNotFoundError:
                pending = False
            except OSError:
                pending = True  # Unreadable is not known to be empty.
            if pending:
                raise ExchangeArchiveNotClosedError(sidecar)
    db = sqlite3.connect(target.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        _guard_reader(db)
    except BaseException:
        db.close()
        raise
    return db


def _json_object(body: bytes) -> dict:
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


class ExchangeCapture:
    """Serialize writes and latch the first failure for every caller on the run."""

    def __init__(self, run_dir: Path) -> None:
        self._path = run_dir.absolute() / "private" / _DB_NAME
        self._lock = Lock()
        self._failed = False
        self._ready = False
        self._keys: set[str] = set()
        # Run credentials of any length (short UI passwords, PINs), redacted only in this
        # private store; see `redaction_keys`.
        self._short_keys: set[str] = set()
        self._decisions: dict[int, tuple[object, LogicalCall]] = {}
        self._salvaged: tuple[object, LogicalCall] | None = None

    @property
    def keys(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._keys, key=len, reverse=True))

    def add_keys(self, keys: Iterable[str]) -> None:
        with self._lock:
            for key in keys:
                if isinstance(key, str) and key:
                    self._keys.add(key)

    @property
    def redaction_keys(self) -> tuple[str, ...]:
        """`keys` plus every offered run credential, short ones included: what this store
        and provider error text redact. `keys` itself stays the long-secret set shared with
        public event, lineage and report consumers, whose enums a 4-character value such as
        "comp" would rewrite."""
        with self._lock:
            return tuple(sorted(self._keys | self._short_keys, key=len, reverse=True))

    def add_run_credentials(self, values: Iterable[str]) -> None:
        """Raw run credentials of any length, for `redaction_keys` only."""
        with self._lock:
            for value in values:
                if isinstance(value, str) and value:
                    self._short_keys.add(value)

    @property
    def failed(self) -> bool:
        return self._failed

    def fail(self) -> None:
        self._failed = True
        raise ModelExchangeCaptureError() from None

    def check(self) -> None:
        if self._failed:
            raise ModelExchangeCaptureError()

    def prepare(self) -> None:
        with self._lock:
            self.check()
            if self._ready:
                return
            try:
                self._path.parent.parent.mkdir(parents=True, exist_ok=True)
                self._path.parent.mkdir(mode=0o700, exist_ok=True)
                _check_directory(self._path.parent)
                try:
                    fd = os.open(self._path, os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600)
                except FileExistsError:
                    new = False
                else:
                    os.close(fd)
                    new = True
                with closing(_connect(self._path, "rw")) as db, db:
                    if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
                        raise sqlite3.OperationalError("audit requires WAL")
                    db.execute("PRAGMA synchronous=FULL")
                    if new:
                        db.execute("BEGIN IMMEDIATE")
                        db.execute(_SCHEMA)
                        db.execute("PRAGMA user_version=1")
                    elif db.execute("PRAGMA user_version").fetchone() != (1,):
                        raise ExchangeSchemaError("unknown exchange schema")
                    db.execute(
                        "SELECT decision_validation, disposition, response_encoding_observation "
                        "FROM attempts LIMIT 0"
                    )
                self._ready = True
            except (OSError, sqlite3.Error):
                self.fail()

    def write(self, sql: str, values: tuple) -> None:
        self.prepare()
        with self._lock:
            self.check()
            try:
                with closing(_connect(self._path, "rw")) as db, db:
                    db.execute("PRAGMA synchronous=FULL")
                    if db.execute(sql, values).rowcount != 1:
                        raise sqlite3.DatabaseError("missing attempt")
            except (OSError, sqlite3.Error, OverflowError):
                self.fail()

    def finish_judge(self, call_id, reason, verdict, *, allow_no_attempt=False):
        """Record disposition only on this item's attempts, even across a late completion."""
        self.prepare()
        with self._lock:
            self.check()
            try:
                with closing(_connect(self._path, "rw")) as db, db:
                    db.execute("PRAGMA synchronous=FULL")
                    rows = db.execute(
                        "SELECT seq,phase,offered_tools,normalized_finish_reason,"
                        "normalized_tool_calls FROM attempts WHERE logical_call_id=? ORDER BY seq",
                        (call_id,),
                    ).fetchall()
                    if not rows and allow_no_attempt:
                        return None
                    if not rows or any(r[1:3] != ("judge", 0) for r in rows):
                        self.fail()
                    if verdict != "REVIEW" and rows[-1][3:] != ("stop", 0):
                        self.fail()
                    changed = db.execute(
                        "UPDATE attempts SET decision_validation=?,disposition=? WHERE seq=?",
                        (reason, verdict, rows[-1][0]),
                    )
                    if changed.rowcount != 1:
                        self.fail()
                    return call_id
            except (OSError, sqlite3.Error):
                self.fail()

    def await_decision(self, decision: object, call: LogicalCall) -> None:
        with self._lock:
            self._decisions[id(decision)] = (decision, call)

    def await_salvaged(self, decision: object, call: LogicalCall) -> None:
        """Mark `call` ("invalid", "salvaged") if the engine accepts `decision`.

        One slot only: it is replaced by the next salvage and cleared when the next planner
        decision call starts, so an unaccepted salvaged decision is never retained.
        """
        with self._lock:
            self._salvaged = (decision, call)

    def clear_salvaged(self) -> None:
        with self._lock:
            self._salvaged = None

    def accept_decision(self, decision: object) -> None:
        with self._lock:
            pending = self._decisions.pop(id(decision), None)
            salvaged = self._salvaged
            if salvaged is not None and salvaged[0] is decision:
                self._salvaged = None
            else:
                salvaged = None
        if pending is not None:
            pending[1].outcome("valid", "accepted")
        if salvaged is not None:
            salvaged[1].outcome("invalid", "salvaged")

    @staticmethod
    def supports(model: ModelClient) -> bool:
        from base_harness.model.anthropic import AnthropicClient
        from base_harness.model.claude_cli import ClaudeCliClient
        from base_harness.model.failover import FailoverModelClient
        from base_harness.model.openai_compat import OpenAICompatClient

        if type(model) is FailoverModelClient:
            return all(ExchangeCapture.supports(member) for member in model.clients)
        return type(model) is ScriptedClient or (
            type(model) in (OpenAICompatClient, AnthropicClient, ClaudeCliClient)
            and model.can_capture_exchanges
        )

    @staticmethod
    def bind(
        model: ModelClient, capture: ExchangeCapture | None, *, logical_call_id: str | None = None,
    ) -> ModelClient:
        """Bind capture; a caller-supplied ID reserves the wrapper for one logical call."""
        if capture is None or type(model) is ScriptedClient:
            return model
        from base_harness.model.failover import model_members

        if not ExchangeCapture.supports(model):
            capture._failed = True
        else:
            # A failover chain registers every member's key: any of them may serve the call.
            capture._keys.update(
                key
                for member in model_members(model)
                if type(member) is not ScriptedClient and (key := member.exchange_api_key)
            )
        return _AuditedModel(model, capture, logical_call_id)

    @classmethod
    def for_models(
        cls, enabled: bool, run_dir: Path, *models: ModelClient
    ) -> ExchangeCapture | None:
        if enabled and any(type(model) is not ScriptedClient for model in models):
            return cls(run_dir)
        return None


_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _percent_key_pattern(key: str) -> bytes:
    """Any percent-encoding of `key`: each byte literal (when unreserved) or %XX in either
    hex case, so upper, lower and mixed-case encoders are all matched."""
    parts = []
    for byte in key.encode():
        hexed = f"{byte:02x}"
        escaped = b"%" + b"".join(
            b"[" + c.encode() + c.upper().encode() + b"]" if c.isalpha() else c.encode()
            for c in hexed
        )
        if byte in _UNRESERVED:
            parts.append(b"(?:" + re.escape(bytes([byte])) + b"|" + escaped + b")")
        elif bytes([byte]) == b" ":
            parts.append(b"(?:\\+|" + escaped + b")")
        else:
            parts.append(escaped)
    return b"".join(parts)


def _encoded_key_variants(key: str) -> set[bytes]:
    """Base64 and URL-safe base64 forms of `key` that differ from the key itself.

    The exact encodings (padded and unpadded) cover a key encoded on its own. Inside larger
    encoded data the output depends on the key's offset modulo 3, so each alignment also
    contributes the run of whole 4-character groups that encode only key bytes, however
    short the key.
    """
    raw = key.encode()
    variants: set[bytes] = set()
    for encode in (base64.b64encode, base64.urlsafe_b64encode):
        exact = encode(raw)
        variants.update({exact, exact.rstrip(b"=")})
        for skip in range(3):
            aligned = raw[skip:]
            aligned = aligned[: len(aligned) - len(aligned) % 3]
            if aligned:
                variants.add(encode(aligned))
    variants.discard(raw)
    return {variant for variant in variants if variant}


def _redact(body: bytes, keys: tuple[str, ...]) -> tuple[bytes, str]:
    if not keys:
        return body, "[]"
    # The key may appear verbatim or escaped one or more times inside a JSON string, and
    # percent- or base64-encoded (for example echoed inside a URL or an encoded blob).
    patterns = []
    for key in keys:
        patterns.append(re.escape(key.encode()))
        patterns.append(_percent_key_pattern(key))
        # Longest first so a padded exact encoding wins over its aligned core.
        patterns.extend(
            re.escape(variant)
            for variant in sorted(_encoded_key_variants(key), key=len, reverse=True)
        )
        for depth in range(1, 4):
            character_patterns = []
            for char in key:
                plain = char
                hex_units = char.encode("utf-16-be").hex()
                escaped = "".join("\\u" + hex_units[i : i + 4] for i in range(0, len(hex_units), 4))
                for _ in range(depth):
                    plain = json.dumps(plain, ensure_ascii=False)[1:-1]
                for _ in range(depth - 1):
                    escaped = json.dumps(escaped)[1:-1]
                # Hexadecimal digits in JSON escapes are case-insensitive.
                escape_pattern = re.sub(
                    rb"[a-f]",
                    lambda m: b"[" + m[0] + m[0].upper() + b"]",
                    re.escape(escaped.encode()),
                )
                character_patterns.append(
                    b"(?:" + re.escape(plain.encode()) + b"|" + escape_pattern + b")"
                )
            patterns.append(b"".join(character_patterns))
    pattern = re.compile(b"|".join(patterns))
    spans = [match.span() for match in pattern.finditer(body)]
    spans.extend(_base64_runs_holding(body, keys))
    if not spans:
        return body, "[]"
    # Union of overlapping spans; offsets and lengths refer to the original body.
    merged: list[list[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out = bytearray()
    positions = []
    cursor = 0
    for start, end in merged:
        out += body[cursor:start] + b"[redacted]"
        positions.append({"offset": start, "length": end - start})
        cursor = end
    out += body[cursor:]
    return bytes(out), json.dumps(positions)


# A JSON string token (escapes consumed whole) or a container bracket of a json.dumps document.
_JSON_TOKEN = re.compile(rb'"(?:[^"\\]|\\.)*"|[{}\[\]]')
# Keys of the normalized ModelResponse envelope (`to_jsonable(ModelResponse)`): readers such as
# the UI trace depend on them, so they are kept even when a short credential ("sage") occurs
# in one. Every other key, and every key inside a model-controlled `arguments` value, is
# redacted like a string value.
_NORMALIZED_SCHEMA_KEYS = frozenset({
    "message", "role", "content", "tool_calls", "tool_call_id", "id", "name", "arguments",
    "raw_arguments", "parse_error", "type", "function", "finish_reason", "model", "latency_s",
    "usage", "prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens",
    "cache_creation_tokens", "cache_creation_5m_tokens", "cache_creation_1h_tokens",
    "reasoning", "reasoning_tokens",
})


def _redact_json_strings(document: bytes, keys: tuple[str, ...]) -> tuple[bytes, str]:
    """Redact inside the string tokens of serialized JSON only.

    A numeric PIN such as "1234" must not turn a token count `1234` into `[redacted]`
    (invalid JSON), so numbers, booleans, null and structure are never touched. Each string's
    escaped body is redacted as `_redact` would (raw, escaped, percent and base64 forms); if
    that would split an escape sequence, the whole string body is redacted instead, so the
    result always parses. Positions refer to the original document, as in `_redact`.

    String values are always redacted. An object key is kept only when it is an envelope key
    (`_NORMALIZED_SCHEMA_KEYS`) outside any `arguments` value; keys the model controls
    (tool-call argument names at any depth) and unknown keys are redacted too.
    """
    if not keys:
        return document, "[]"
    out = bytearray()
    positions: list[dict[str, int]] = []
    cursor = 0
    in_arguments = [False]  # per open container: inside a model-controlled arguments value
    after_arguments_key = False
    for match in _JSON_TOKEN.finditer(document):
        token = match[0]
        if token in (b"{", b"["):
            in_arguments.append(in_arguments[-1] or after_arguments_key)
            after_arguments_key = False
            continue
        if token in (b"}", b"]"):
            if len(in_arguments) > 1:
                in_arguments.pop()
            after_arguments_key = False
            continue
        is_key = document[match.end():].lstrip()[:1] == b":"
        if is_key:
            try:
                name = json.loads(token)
            except ValueError:
                name = None
            after_arguments_key = name == "arguments" and not in_arguments[-1]
            if name in _NORMALIZED_SCHEMA_KEYS and not in_arguments[-1]:
                continue  # an envelope key: the reader's schema
        else:
            after_arguments_key = False
        start, end = match.start() + 1, match.end() - 1
        inner = document[start:end]
        safe, spans = _redact(inner, keys)
        if safe == inner:
            continue
        try:
            json.loads(b'"' + safe + b'"')
        except ValueError:
            safe, spans = b"[redacted]", json.dumps([{"offset": 0, "length": len(inner)}])
        out += document[cursor:start] + safe
        cursor = end
        positions.extend(
            {"offset": start + span["offset"], "length": span["length"]}
            for span in json.loads(spans)
        )
    out += document[cursor:]
    return bytes(out), json.dumps(positions)


_B64_RUNS = (
    (re.compile(rb"[A-Za-z0-9+/]+=*"), b"+/"),
    (re.compile(rb"[A-Za-z0-9_-]+=*"), b"-_"),
)


def _b64_decode_loose(chars: bytes, alphabet: bytes) -> bytes:
    chars = chars.rstrip(b"=")
    chars = chars[: len(chars) - 1] if len(chars) % 4 == 1 else chars
    if alphabet == b"-_":
        chars = chars.translate(bytes.maketrans(b"-_", b"+/"))
    try:
        return binascii.a2b_base64(chars + b"=" * (-len(chars) % 4))
    except (binascii.Error, ValueError):
        return b""


def _base64_runs_holding(body: bytes, keys: tuple[str, ...]) -> list[tuple[int, int]]:
    """Spans of base64 or URL-safe base64 runs whose decoding contains a key.

    Every run is decoded from each of its four character alignments, so a key of any
    length (even shorter than one 4-character group) is found wherever it sits in the
    encoded bytes. The whole run is masked: partial groups at its edges also carry key bits.
    """
    needles = [key.encode() for key in keys if key]
    if not needles:
        return []
    shortest = min(len(needle) for needle in needles)
    min_chars = -(-shortest * 4 // 3)
    spans = []
    for run_pattern, alphabet in _B64_RUNS:
        for match in run_pattern.finditer(body):
            run = match[0]
            if len(run) < min_chars:
                continue
            for start in range(4):
                decoded = _b64_decode_loose(run[start:], alphabet)
                if any(needle in decoded for needle in needles):
                    spans.append(match.span())
                    break
    return spans


@dataclass
class LogicalCall:
    capture: ExchangeCapture
    phase: str
    id: str
    attempt: int = 0

    def request(self, body: bytes) -> None:
        safe, positions = _redact(body, self.capture.redaction_keys)
        tools = _json_object(body).get("tools", [])
        self.attempt += 1
        self.capture.write(
            "INSERT INTO attempts (logical_call_id, attempt, phase, request_body, "
            "request_bytes, request_redactions, offered_tools) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                self.id,
                self.attempt,
                self.phase,
                safe,
                len(body),
                positions,
                len(tools) if isinstance(tools, list) else None,
            ),
        )

    def response(
        self,
        state: str,
        status: int | None = None,
        encoding: str | None = None,
        body: bytes | None = None,
        observed_bytes: int | None = None,
        wire_bytes: int | None = None,
        encoding_observation: str | None = None,
    ) -> None:
        safe, positions = (
            _redact(body, self.capture.redaction_keys) if body is not None else (None, None)
        )
        if encoding is not None:
            encoding = _redact(encoding.encode(), self.capture.redaction_keys)[0].decode()
        obj = _json_object(safe) if safe is not None else {}
        provider_status = obj.get("status")
        reason = obj.get("finish_reason")
        incomplete = obj.get("incomplete_details")
        incomplete_reason = incomplete.get("reason") if isinstance(incomplete, dict) else None
        output = obj.get("output")
        tool_type = "function_call"
        if obj.get("type") == "message" and "output" not in obj:
            # Anthropic Messages API: stop_reason and tool_use content blocks.
            reason = obj.get("stop_reason")
            output = obj.get("content")
            tool_type = "tool_use"
        self.capture.write(
            "UPDATE attempts SET response_state=?, http_status=?, content_encoding=?, "
            "response_bytes=?, response_wire_bytes=?, response_encoding_observation=?, "
            "response_body=?, response_redactions=?, "
            "provider_status=?, "
            "provider_finish_reason=?, provider_incomplete_reason=?, provider_tool_calls=? "
            "WHERE logical_call_id=? AND attempt=?",
            (
                state,
                status,
                encoding,
                len(body) if body is not None else observed_bytes,
                wire_bytes,
                encoding_observation,
                safe,
                positions,
                provider_status if isinstance(provider_status, str) else None,
                reason if isinstance(reason, str) else None,
                incomplete_reason if isinstance(incomplete_reason, str) else None,
                sum(
                    isinstance(item, dict) and item.get("type") == tool_type
                    for item in output
                )
                if isinstance(output, list)
                else None,
                self.id,
                self.attempt,
            ),
        )

    def normalized(self, result: ModelResponse) -> None:
        if not self.attempt:
            self.capture.fail()
        payload = json.dumps(to_jsonable(result), ensure_ascii=False).encode()
        # String values only: a numeric PIN never rewrites a usage count or other number.
        safe, positions = _redact_json_strings(payload, self.capture.redaction_keys)
        self.capture.write(
            "UPDATE attempts SET normalized_response=?, normalized_redactions=?, "
            "normalized_finish_reason=?, normalized_tool_calls=? "
            "WHERE logical_call_id=? AND attempt=? "
            "AND response_state='received' AND response_body IS NOT NULL",
            (
                safe,
                positions,
                result.finish_reason.value,
                len(result.message.tool_calls),
                self.id,
                self.attempt,
            ),
        )

    def outcome(self, validation: str, disposition: str) -> None:
        if self.attempt:
            self.capture.write(
                "UPDATE attempts SET decision_validation=?, disposition=? "
                "WHERE logical_call_id=? AND attempt=?",
                (validation, disposition, self.id, self.attempt),
            )


active_call: ContextVar[LogicalCall | None] = ContextVar("model_exchange", default=None)
_decision_call: ContextVar[LogicalCall | None] = ContextVar("model_exchange_decision", default=None)


class _AuditedModel:
    def __init__(self, model, capture: ExchangeCapture, logical_call_id=None) -> None:
        self._logical_call_id = logical_call_id
        self._model = model
        self._capture = capture

    @property
    def model_config(self) -> Any:
        return getattr(self._model, "model_config", None)

    @property
    def supports_tool_choice_none(self) -> bool:
        return model_supports_tool_choice_none(self._model)

    @property
    def resumes_sessions(self) -> bool:
        return model_resumes_sessions(self._model)

    @property
    def replays_transcript(self) -> bool:
        return model_replays_transcript(self._model)

    @property
    def replay_rounds(self) -> int | None:
        return model_replay_rounds(self._model)

    def holds_session(self, prompt_cache_key: str) -> bool:
        return model_holds_session(self._model, prompt_cache_key)

    def release_sessions(self, prompt_cache_key: str) -> None:
        release_model_sessions(self._model, prompt_cache_key)

    def observe_sends(self, on_send: Callable[[], None]) -> AbstractContextManager[object]:
        return observe_model_sends(self._model, on_send)

    def estimate_payload_bytes(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> int | None:
        fn = getattr(self._model, "estimate_payload_bytes", None)
        if not callable(fn):
            return None
        kwargs = accepted_model_kwargs(
            fn, tool_choice=tool_choice, prompt_cache_key=prompt_cache_key
        )
        return fn(messages, tools, **kwargs)

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse:
        return self.complete_phase(
            "worker",
            messages,
            tools,
            tool_choice=tool_choice,
            prompt_cache_key=prompt_cache_key,
        )

    def complete_phase(
        self,
        phase: str,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]],
        *,
        tool_choice: str | None = None,
        prompt_cache_key: str | None = None,
    ) -> ModelResponse:
        self._capture.prepare()
        if phase == "planner_decision":
            self._capture.clear_salvaged()  # a new round's decision: drop an unaccepted one
        call = LogicalCall(self._capture, phase, self._logical_call_id or uuid4().hex)
        context = active_call.set(call)
        try:
            _decision_call.set(None)
            result = complete_model(
                self._model,
                messages,
                tools,
                tool_choice=tool_choice,
                prompt_cache_key=prompt_cache_key,
            )
            try:
                call.normalized(result)
            except (ValueError, TypeError, RecursionError):
                self._capture.fail()
            if phase.startswith("planner_"):
                _decision_call.set(call)
            return result
        finally:
            active_call.reset(context)

    def decision_outcome(
        self, validation: str, disposition: str, *, pending: object | None = None
    ) -> LogicalCall | None:
        call = _decision_call.get()
        if call is not None and call.capture is self._capture:
            _decision_call.set(None)
            call.outcome(validation, disposition)
            if pending is not None:
                call.capture.await_decision(pending, call)
            return call
        return None

    def await_salvaged_decision(self, decision: object, source: object) -> None:
        """On acceptance, mark the rejected source response of a salvaged decision."""
        if isinstance(source, LogicalCall) and source.capture is self._capture:
            self._capture.await_salvaged(decision, source)


def read_exchanges(run_dir: Path, *, closed_archive: bool = False) -> list[dict]:
    """Read one committed SQLite snapshot. Represent all body bytes losslessly.

    By default the run may still be writing: the private directory and file modes are checked
    and SQLite may create its sidecars. closed_archive=True reads through
    open_closed_exchange_db instead: nothing is created, a read-only copy works, pending
    writes are refused, and the private-mode checks do not apply.
    """
    path = run_dir / "private" / _DB_NAME
    with closing(open_closed_exchange_db(path) if closed_archive else _connect(path, "ro")) as db:
        if not closed_archive:
            _guard_reader(db)
        db.row_factory = sqlite3.Row
        records = []
        for row in db.execute("SELECT * FROM attempts ORDER BY seq"):
            record = dict(row)
            for field in ("request_body", "response_body", "normalized_response"):
                body = record[field]
                record[field] = None if body is None else base64.b64encode(body).decode("ascii")
            for field in ("request_redactions", "response_redactions", "normalized_redactions"):
                if record[field] is not None:
                    record[field] = json.loads(record[field])
            records.append(record)
        return records
