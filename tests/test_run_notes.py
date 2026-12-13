"""Iter54: opt-in shared worker run notes (`ObjectiveSpec.run_notes`, `base_harness.run_notes`).

Contracts protected here, with who owns them and what a user would see if they broke:

* Provenance (`RunNote`, `RunNotesStore.write`): every note names its round, producer intent,
  topic and in-scope origin; a broken store would hand later workers unattributable text.
* Permission / evidence / verdict independence (`RunNoteExecutor`, `_LoopIntentWorker`): the
  tool result is synthetic, sends nothing, records no transaction and carries no finding; a
  break would let a note count as an observation or an `owned_http_anchor`.
* Privacy and secrets, fail-closed (`screen_note_text`, the store, the worker): a credential,
  token, auth handle or run secret is refused at write and withheld at delivery and restore;
  a private-visibility worker neither writes nor receives notes.
* Anti-bloat (`RunNotesStore`): dedup, 32 entries, 4096 rendered bytes, refused not truncated.
* Delivery (`_LoopIntentWorker.execute_intent`): notes go to the end of the initial user
  message, never the system prompt, with distinct telemetry events.
* Checkpoint (`engine/checkpoint.py`, `engine/runtime.py`): a real SQLite store keeps the notes
  at a round commit and a resume restores them, re-screened.
* Default parity: with `run_notes` false (the default) no prompt, tool list, event, spec
  serialization, spec digest or compatibility document changes.
"""

from __future__ import annotations

import base64
import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import quote

import pytest
from test_enh06_checkpoint_contract import _writer
from test_experiment import BASE, write
from test_pi_compaction import FakeWorker, PiModel, constraints, go
from test_worker_prompt_layers import _worker

from base_harness import private_files
from base_harness.app import Harness, _run_notes_store
from base_harness.app_events import _ForwardingEventSink
from base_harness.audit import JsonlEventLog
from base_harness.config import HarnessConfig
from base_harness.documents import pin_document
from base_harness.engine import ExplorationEngine, checkpoint
from base_harness.engine.checkpoint import spec_shape_digest
from base_harness.model import ScriptedClient
from base_harness.planner import Planner
from base_harness.prompts import load_prompt
from base_harness.run_checkpoint import STORE_NAME, CheckpointSupport, CloseReason
from base_harness.run_notes import (
    MAX_NOTES,
    MAX_RENDERED_BYTES,
    NOTE_TOPICS,
    RECORD_RUN_NOTE_TOOL,
    RUN_NOTES_HEADING,
    RunNote,
    RunNoteRejection,
    RunNotesStore,
    ScreenHit,
    record_run_note_spec,
    render_worker_notes_block,
    rendered_size,
    screen_note_text,
)
from base_harness.run_plan import load_experiment
from base_harness.tools import ToolRegistry
from base_harness.tools.secret_index import CoverageGap
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EventType,
    FinishReason,
    IntentTask,
    Message,
    ModelResponse,
    ObjectiveSpec,
    RunConstraints,
    ScopeSpec,
    ToolCall,
    to_jsonable,
)

ORIGIN = "https://t.example"
BENIGN = "Login modal opens from button#login-btn; fields #userId and #userPw"
# spec_shape_digest of ObjectiveSpec("o", constraints=RunConstraints(context_mode=mode)) at the
# base commit b64f362, before run_notes existed (computed from a checkout of that commit).
BASE_SPEC_DIGESTS = {
    "legacy": "a6bb04e056bc7eb0098a984539722fbf9b3e4e2a7cee960e4b70f5f03e9c8599",
    "intent_lineage": "4a4ca9e1c5a0d41ab03d64816e41589d7cf84605769507254d8c6865e1974cf7",
    "pi_compaction": "6e027fd3fb417374cb7a35aa2cb7d3263589751d89c5999c45b6460bfaee5467",
}


def _store(**kwargs) -> RunNotesStore:
    kwargs.setdefault("origin_check", lambda origin: origin == ORIGIN)
    return RunNotesStore(**kwargs)


def _write(store: RunNotesStore, fact: str = BENIGN, **kwargs):
    kwargs.setdefault("round_index", 1)
    kwargs.setdefault("producer_intent_id", "i1")
    kwargs.setdefault("topic", "auth_ui")
    return store.write(fact=fact, **kwargs)


def _text(text: str) -> ModelResponse:
    return ModelResponse(Message("assistant", text), FinishReason.STOP)


def _calls(*calls: ToolCall) -> ModelResponse:
    return ModelResponse(Message("assistant", tool_calls=calls), FinishReason.TOOL_CALLS)


def _note_call(call_id: str = "c1", **arguments) -> ToolCall:
    arguments.setdefault("topic", "auth_ui")
    arguments.setdefault("fact", BENIGN)
    return ToolCall(call_id, RECORD_RUN_NOTE_TOOL, arguments)


def _intent(intent_id: str, *, tool_calls: int = 2, **kwargs) -> IntentTask:
    return IntentTask(
        intent_id, "map", f"Map {intent_id}", "Do it.", (), 4, tool_calls,
        profile_id=kwargs.pop("profile_id", "general"), **kwargs,
    )


def _events(log_path: str) -> list[dict]:
    return [json.loads(line) for line in Path(log_path).read_text().splitlines()]


def _norm(text: str) -> str:
    return re.sub(r"[0-9a-f]{16}", "B", text)


# ============================================================================ 1. provenance


def test_a_written_note_records_its_full_provenance() -> None:
    store = _store()
    outcome = _write(
        store, round_index=3, producer_intent_id="i7", origin="HTTPS://T.example:443/",
        limitations="Seen only on the desktop layout",
    )
    assert outcome.written and outcome.reason is None
    assert store.notes() == (RunNote(
        "N1", 3, "i7", "auth_ui", ORIGIN, BENIGN, "Seen only on the desktop layout",
    ),)
    assert store.notes()[0].to_dict() == {
        "note_id": "N1", "round_index": 3, "producer_intent_id": "i7", "topic": "auth_ui",
        "origin": ORIGIN, "fact": BENIGN, "limitations": "Seen only on the desktop layout",
    }
    # Every topic of the enum is writable; an origin-less note keeps "".
    for index, topic in enumerate(NOTE_TOPICS[1:], 2):
        assert _write(store, f"fact {index}", topic=topic).written
    assert {n.topic for n in store.notes()} == set(NOTE_TOPICS)
    assert store.notes()[-1].origin == ""


@pytest.mark.parametrize("change", [
    {"topic": "verdict"}, {"topic": None}, {"fact": ""}, {"fact": "   "},
    {"fact": "x" * 281}, {"fact": "two\nlines"}, {"limitations": "y" * 161},
    {"limitations": "a\rb"}, {"origin": 7}, {"fact": 5}, {"fact": "\udc00"},
    {"origin": "https://\udc00.example"}, {"limitations": "\ud800"},
])
def test_an_invalid_argument_is_refused_and_stores_nothing(change) -> None:
    store = _store()
    outcome = store.write(
        round_index=1, producer_intent_id="i1",
        **{"topic": "auth_ui", "fact": BENIGN, "origin": "", "limitations": "", **change},
    )
    assert not outcome.written and outcome.reason is RunNoteRejection.INVALID_ARGUMENT
    assert store.notes() == ()
    # The paired limits are accepted: 280 and 160 characters exactly.
    assert _write(store, "x" * 280, limitations="y" * 160).written


@pytest.mark.parametrize("origin", [
    "https://other.example", "https://t.example/login", "ftp://t.example",
    "https://user@t.example", "t.example",
])
def test_an_origin_must_be_a_bare_in_scope_origin(origin) -> None:
    store = _store()
    outcome = _write(store, origin=origin)
    # Userinfo is caught by the secret screen first; either way nothing is stored.
    assert outcome.reason in {
        RunNoteRejection.ORIGIN_OUT_OF_SCOPE, RunNoteRejection.SECRET_SCREEN}
    assert outcome.reason is RunNoteRejection.ORIGIN_OUT_OF_SCOPE or "@" in origin
    assert store.notes() == ()
    assert _write(store, origin=ORIGIN).written
    # Without a scope check only an empty origin is accepted (fail-closed).
    unscoped = RunNotesStore()
    assert _write(unscoped, origin=ORIGIN).reason is RunNoteRejection.ORIGIN_OUT_OF_SCOPE
    assert _write(unscoped).written


# ============================================================================ 5. secrets


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"


@pytest.mark.parametrize(("fact", "hit"), [
    (f"token {JWT} works", ScreenHit.JWT),
    ("send Bearer abcDEF1234567890xyz", ScreenHit.AUTH_SCHEME_TOKEN),
    ("Bearer sampletoken", ScreenHit.AUTH_SCHEME_TOKEN),
    ("Bearer a12", ScreenHit.AUTH_SCHEME_TOKEN),
    ("token Bearer sampletoken", ScreenHit.AUTH_SCHEME_TOKEN),
    ("Basic dXNlcjpwYXNzd29yZA== accepted", ScreenHit.AUTH_SCHEME_TOKEN),
    ("Authorization: anything here", ScreenHit.CREDENTIAL_HEADER),
    ('{"Authorization":"opaque"}', ScreenHit.CREDENTIAL_HEADER),
    ('{"Cookie":"sample=value"}', ScreenHit.CREDENTIAL_HEADER),
    ("Cookie=sample", ScreenHit.CREDENTIAL_HEADER),
    ("Cookie: PHPSESSID=abc", ScreenHit.CREDENTIAL_HEADER),
    ("login with password=hunter22", ScreenHit.CREDENTIAL_ASSIGNMENT),
    ("password=$example123", ScreenHit.CREDENTIAL_ASSIGNMENT),
    ('{"password":"hunter22"}', ScreenHit.CREDENTIAL_ASSIGNMENT),
    ("PIN 1234 unlocks transfer", ScreenHit.CREDENTIAL_ASSIGNMENT),
    ("api_key: k-live-0001", ScreenHit.CREDENTIAL_ASSIGNMENT),
    ("use auth_context_id experiment_auth", ScreenHit.AUTH_CONTEXT_HANDLE),
    ("ctx-3 is the admin context", ScreenHit.AUTH_CONTEXT_HANDLE),
    ("https://u:p@t.example/admin", ScreenHit.URL_CREDENTIAL),
    ("key 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
     ScreenHit.OPAQUE_TOKEN),
    ("value [masked] came back", ScreenHit.MASKED_VALUE),
])
def test_credential_shapes_are_refused_fail_closed(fact, hit) -> None:
    assert screen_note_text(fact) is hit
    store = _store()
    for field in ("fact", "limitations"):
        kwargs = {"limitations": fact} if field == "limitations" else {}
        outcome = _write(store, BENIGN if kwargs else fact, **kwargs)
        assert not outcome.written
        assert outcome.reason is RunNoteRejection.SECRET_SCREEN and outcome.screen_hit is hit
    assert store.notes() == ()
    # The paired benign note is stored: the store does not refuse everything.
    assert _write(store).written


@pytest.mark.parametrize("fact", [
    BENIGN,
    'POST /api/v1/login expects JSON {"username": "<string>", "password": "<string>"}',
    "SPA uses a hash router: /#/home/dashboard and /#/accounts/list",
    "GET /admin returns 403 from the WAF for a non-browser User-Agent",
    "The API expects Bearer token authentication",
    "password: required, minimum 8 characters; PIN pad has 6 digits",
    "https://t.example/#/transfer renders the account select",
])
def test_ordinary_navigation_facts_pass_the_screen(fact) -> None:
    assert screen_note_text(fact) is None
    assert _write(_store(), fact).written


SECRET = "S3cr3t-Pa55word"


@pytest.mark.parametrize(("field", "secret"), [
    ("producer_intent_id", "private-label"),
    ("origin", ORIGIN),
])
def test_note_metadata_is_screened_at_write_delivery_and_restore(field, secret) -> None:
    secrets = [secret]
    store = _store(secret_values=lambda: tuple(secrets))
    metadata = {field: secret}
    rejected = _write(store, **metadata)
    assert rejected.reason is RunNoteRejection.SECRET_SCREEN
    assert rejected.screen_hit is ScreenHit.KNOWN_SECRET
    assert store.notes() == ()

    secrets.clear()
    safe = _write(store, "public label")
    assert safe.written
    assert _write(store, **metadata).written
    snapshot = store.to_dict()
    assert store.deliverable() == (store.notes(), 0)
    assert store.deliverable(extra_secret_values=(secret,)) == ((safe.note,), 1)
    secrets.append(secret)
    assert store.deliverable() == ((safe.note,), 1)
    assert store.restore(snapshot) == 1
    assert store.notes() == (safe.note,)


def test_secret_screen_covers_the_stored_form_of_an_origin() -> None:
    normalized = "https://t.example:444"
    store = _store(secret_values=lambda: (normalized,), origin_check=lambda s: s == normalized)
    rejected = _write(store, origin="https://t.example:0444/")
    assert rejected.screen_hit is ScreenHit.KNOWN_SECRET
    assert store.notes() == ()
    assert _write(store).written


@pytest.mark.parametrize("form", [
    SECRET, SECRET.lower(), SECRET.upper(), quote(SECRET, safe=""),
    base64.b64encode(SECRET.encode()).decode(), f"prefix{SECRET}suffix",
])
def test_a_known_secret_in_any_encoding_is_refused(form) -> None:
    store = _store(secret_values=lambda: (SECRET,))
    outcome = _write(store, f"the account uses {form} here")
    assert outcome.reason is RunNoteRejection.SECRET_SCREEN
    assert outcome.screen_hit is ScreenHit.KNOWN_SECRET and store.notes() == ()
    # A worker's own harvested secret (extra) is screened as well.
    other = _store()
    assert _write(other, f"x {form}", extra_secret_values=(SECRET,)).reason is (
        RunNoteRejection.SECRET_SCREEN)
    assert _write(other).written


def test_a_short_secret_matches_only_as_a_word() -> None:
    store = _store(secret_values=lambda: ("4321",))
    assert _write(store, "transfer limit dialog asks for 4321 again").reason is (
        RunNoteRejection.SECRET_SCREEN)
    assert _write(store, "route /#/r14321x renders a list").written


def test_the_run_secret_index_refuses_a_match_and_an_unanswered_probe() -> None:
    transactions = TransactionStore()
    transactions.register_run_secrets("run", "harvested-session-value")
    store = _store(
        run_secret_check=lambda text: transactions.run_text_contains_secret("run", text))
    outcome = _write(store, "copy harvested-session-value into the form")
    assert outcome.reason is RunNoteRejection.SECRET_SCREEN
    assert outcome.screen_hit is ScreenHit.RUN_SECRET
    assert _write(store).written
    transactions.mark_run_secret_coverage_incomplete("run", CoverageGap.RESUMED)
    blocked = _write(store, "another ordinary navigation fact")
    assert blocked.reason is RunNoteRejection.SECRET_INDEX_INCOMPLETE
    assert blocked.screen_hit is ScreenHit.RUN_SECRET_UNANSWERED
    assert len(store.notes()) == 1


def test_notes_require_coverage_of_the_runs_durable_captures() -> None:
    class Traffic:
        captures = 0

        def count(self, *, run_id, source=None):
            return self.captures if source is None else 0

    traffic = Traffic()
    transactions = TransactionStore(durable_sink=traffic)
    store = _run_notes_store(ObjectiveSpec("o", run_notes=True), transactions, "r",
                             known_secrets=tuple)
    assert store is not None and _write(store).written
    assert not transactions.run_secret_index_present("r")
    snapshot = store.to_dict()
    traffic.captures = 1
    assert _write(store, "another field").reason is RunNoteRejection.SECRET_INDEX_INCOMPLETE
    assert store.deliverable() == ((), 1)
    assert store.restore(snapshot) == 1 and store.notes() == ()


def test_run_auth_context_ids_and_host_handles_are_refused() -> None:
    store = _run_notes_store(
        ObjectiveSpec("o", scope=ScopeSpec(target_urls=(ORIGIN + "/",)), run_notes=True),
        TransactionStore(), "run", known_secrets=tuple,
        context_ids=lambda: frozenset({"acct-ctx-7"}),
    )
    assert store is not None
    for handle in ("acct-ctx-7", "ui-phpsessid", "experiment_auth"):
        outcome = _write(store, f"reuse {handle} for the next call")
        assert outcome.screen_hit is ScreenHit.AUTH_CONTEXT_HANDLE, handle
    assert _write(store, origin=ORIGIN).written
    assert _write(store, "x", origin="https://other.example").reason is (
        RunNoteRejection.ORIGIN_OUT_OF_SCOPE)
    assert store.notes()[0].origin == ORIGIN


def test_a_private_worker_cannot_write() -> None:
    store = _store()
    outcome = _write(store, private=True)
    assert outcome.reason is RunNoteRejection.PRIVATE_WORKER and store.notes() == ()
    assert _write(store).written


# ============================================================================ 6. anti-bloat


def test_duplicates_are_refused_by_topic_origin_and_normalized_fact() -> None:
    store = _store()
    assert _write(store, "Login modal opens from #login").written
    duplicate = _write(store, "  login   MODAL opens from #LOGIN.  ".strip(),
                       producer_intent_id="i9")
    assert duplicate.reason is RunNoteRejection.DUPLICATE
    assert duplicate.existing_note_id == "N1"
    # Another topic or origin is another note.
    assert _write(store, "Login modal opens from #login", topic="other").written
    assert _write(store, "Login modal opens from #login", origin=ORIGIN).written
    assert [n.note_id for n in store.notes()] == ["N1", "N2", "N3"]


def test_the_entry_cap_refuses_the_33rd_note_without_truncating() -> None:
    store = _store(max_notes=MAX_NOTES + 1)
    for index in range(MAX_NOTES):
        assert _write(store, f"r{index}", topic="spa_route").written
    before = store.notes()
    assert _write(store, "one more", topic="spa_route").reason is RunNoteRejection.ENTRY_CAP
    assert store.notes() == before and len(before) == MAX_NOTES
    assert rendered_size(before) <= MAX_RENDERED_BYTES


def test_the_byte_cap_refuses_a_note_that_does_not_fit() -> None:
    store = _store()
    written = 0
    while True:
        outcome = _write(store, f"{written:03d} " + "f" * 270, limitations="l" * 150)
        if not outcome.written:
            break
        written += 1
    assert outcome.reason is RunNoteRejection.BYTE_CAP and written < MAX_NOTES
    assert rendered_size(store.notes()) <= MAX_RENDERED_BYTES
    assert all(len(n.fact) == 274 for n in store.notes())  # nothing was shortened
    # A smaller note may still fit; the store stays bounded either way.
    _write(store, "tiny")
    assert rendered_size(store.notes()) <= MAX_RENDERED_BYTES


def test_rendered_byte_cap_includes_escaped_text_and_both_fences() -> None:
    store = _store(max_rendered_bytes=MAX_RENDERED_BYTES * 2)
    for index in range(MAX_NOTES):
        result = _write(store, f"field {index} " + "<<<>>>" * 42)
        if not result.written:
            assert result.reason is RunNoteRejection.BYTE_CAP
            break
        block = render_worker_notes_block(store.notes(), boundary="0123456789abcdef")
        assert len(block.encode("utf-8")) <= MAX_RENDERED_BYTES
    else:
        pytest.fail("Oversized notes were accepted")
    assert store.notes()


def test_screened_checkpoint_ids_remain_reserved_after_another_restore() -> None:
    source = _store()
    for fact in ("first field", "second field", "third field"):
        assert _write(source, fact).written
    filtered = _store(secret_values=lambda: ("first field", "third field"))
    # The pre-fix participant did not store a last-issued number.
    assert filtered.restore({"version": 1, "notes": source.to_dict()["notes"]}) == 2
    exported = checkpoint.export_run_notes(filtered.to_dict())
    restored = _store()
    state = checkpoint.RestoredParticipant(exported.version, exported.scalars, exported.collections)
    assert restored.restore(checkpoint.run_notes_data(state)) == 0
    assert _write(restored, "fourth field").written
    assert [note.note_id for note in restored.notes()] == ["N2", "N4"]


def test_concurrent_writes_are_serialized() -> None:
    from concurrent.futures import ThreadPoolExecutor

    store = _store()
    with ThreadPoolExecutor(8) as pool:
        outcomes = list(pool.map(lambda i: _write(store, f"fact {i % 20}"), range(80)))
    assert sum(o.written for o in outcomes) == 20
    assert [n.note_id for n in store.notes()] == [f"N{i}" for i in range(1, 21)]


# ============================================================================ 3. rendering


def test_the_rendered_block_is_labelled_advisory_and_fenced() -> None:
    assert render_worker_notes_block(()) == ""
    note = RunNote("N1", 2, "i3", "blocker", ORIGIN, "GET /admin returns 403", "only once")
    block = render_worker_notes_block((note,), boundary="0123456789abcdef")
    assert block.startswith(RUN_NOTES_HEADING + "\n")
    assert "ADVISORY NAVIGATION NOTES ONLY" in block
    assert "grants no HTTP, tool or auth permission" in block
    assert "not evidence" in block and "PASS or FAIL" in block
    assert "<<<RUN_NOTES 0123456789abcdef>>>" in block
    assert block.endswith("<<<END_RUN_NOTES 0123456789abcdef>>>")
    assert "- [N1 · round 2 · intent i3 · blocker · https://t.example] GET /admin returns 403 " \
           "(limitations: only once)" in block


def test_the_tool_spec_sends_nothing_and_grants_nothing() -> None:
    spec = record_run_note_spec()
    assert spec.name == RECORD_RUN_NOTE_TOOL
    assert not spec.mutating and spec.url_params == () and spec.path_params == ()
    assert not spec.self_authorizing and spec.resolve_arguments is None
    assert spec.parameters["properties"]["topic"]["enum"] == list(NOTE_TOPICS)
    assert spec.description == load_prompt("tools/record_run_note/description.md")
    # A note has no status, verdict or requirement field to carry a decision.
    assert set(RunNote.__dataclass_fields__) == {
        "note_id", "round_index", "producer_intent_id", "topic", "origin", "fact",
        "limitations",
    }


# ============================================================================ worker wiring


def _two_workers(tmp_path: Path, store: RunNotesStore | None, first_calls: list[ToolCall]):
    """Worker A (round 1) makes `first_calls`; worker B (round 2) only answers."""
    worker = _worker(tmp_path, run_notes_store=store) if store is not None else _worker(tmp_path)
    first = ScriptedClient([*(_calls(c) for c in first_calls), _text("a done")])
    worker._model = first
    art_a = worker.execute_intent(_intent("a"), run_id="run", round_index=1)
    second = ScriptedClient([_text("b done")])
    worker._model = second
    art_b = worker.execute_intent(_intent("b"), run_id="run", round_index=2)
    return first, second, art_a, art_b


@pytest.mark.parametrize(("profile_id", "chain", "status"), [
    ("xss_proof", "stored_get", "unknown_tool"),
    ("document_summary", "", "blocked"),
])
def test_restricted_worker_cannot_advertise_or_write_a_run_note(
    tmp_path, profile_id, chain, status,
) -> None:
    store = _store()
    worker = _worker(tmp_path, run_notes_store=store)
    model = ScriptedClient([_calls(_note_call()), _text("done")])
    worker._model = model
    intent = _intent("restricted", profile_id=profile_id, xss_chain=chain)
    artifact = worker.execute_intent(intent, run_id="run", round_index=1)
    assert RECORD_RUN_NOTE_TOOL not in [tool["function"]["name"] for tool in model.calls[0][1]]
    assert store.notes() == ()
    results = [e["data"] for e in _events(artifact.log_path) if e["event"] == "tool_result"]
    assert [(r["name"], r["status"]) for r in results] == [(RECORD_RUN_NOTE_TOOL, status)]


def test_disabled_note_name_keeps_the_existing_public_event_projection(tmp_path) -> None:
    worker = _worker(tmp_path)
    worker._model = ScriptedClient([_calls(_note_call()), _text("done")])
    events = []
    worker.execute_intent(
        _intent("plain"), run_id="run", round_index=1, event_callback=events.append,
    )
    call, = (ev["data"] for ev in events if ev["event"] == "tool_call")
    assert call["arguments"] == {"fact": BENIGN, "topic": "auth_ui"}


def test_a_worker_writes_a_note_and_the_next_worker_receives_it_in_its_user_message(
    tmp_path,
) -> None:
    store = _store()
    first, second, art_a, art_b = _two_workers(
        tmp_path, store, [_note_call(origin=ORIGIN, limitations="desktop only")])
    (note,) = store.notes()
    assert (note.round_index, note.producer_intent_id, note.origin) == (1, "a", ORIGIN)

    # Evidence and permission independence: synthetic result, no evidence ID, no
    # transaction, no finding, no approval.
    assert art_a.summary.evidence_ids == ()
    assert art_a.masked_transactions == {}
    assert art_a.result.findings == ()
    results = [e for e in _events(art_a.log_path) if e["event"] == "tool_result"]
    (result,) = results
    assert result["data"]["synthetic"] is True and result["data"]["status"] == "ok"
    assert json.loads(result["data"]["content"])["recorded"] is True
    assert not result["data"].get("approval_ref")

    # The tool is offered last; the system prompt carries no note.
    assert first.calls[0][1][-1]["function"]["name"] == RECORD_RUN_NOTE_TOOL
    system_b, user_b = second.calls[0][0][0], second.calls[0][0][-1]
    assert system_b.role == "system" and "Shared Run Notes" not in system_b.content
    assert user_b.role == "user" and user_b.content.startswith("Map b\n\n" + RUN_NOTES_HEADING)
    assert BENIGN in user_b.content and user_b.content.endswith(">>>")

    # Telemetry: written by A, delivered to A (0) and to B (1), measured apart.
    events_a = {e["event"]: e["data"] for e in _events(art_a.log_path)}
    events_b = {e["event"]: e["data"] for e in _events(art_b.log_path)}
    assert events_a["run_note_delivered"]["count"] == 0
    assert events_a["run_note_written"]["note_id"] == "N1"
    assert BENIGN not in json.dumps(events_a["run_note_written"])
    assert events_b["run_note_delivered"] == {
        "count": 1, "withheld": 0, "note_ids": ["N1"],
        "bytes": events_b["run_note_delivered"]["bytes"],
    }
    # The public run_start task stays the planner's task, without the notes.
    run_start = next(e for e in _events(art_b.log_path) if e["event"] == "run_start")
    assert "Shared Run Notes" not in json.dumps(run_start)


def test_the_system_prompt_is_identical_with_and_without_delivered_notes(tmp_path) -> None:
    store = _store()
    assert _write(store).written
    worker = _worker(tmp_path / "on", run_notes_store=store)
    plain = _worker(tmp_path / "off")
    systems = []
    for w in (worker, plain):
        model = ScriptedClient([_text("done")])
        w._model = model
        w.execute_intent(_intent("b"), run_id="run", round_index=2)
        systems.append(_norm(model.calls[0][0][0].content))
    assert systems[0] == systems[1]


@pytest.mark.parametrize("known", [(), ("record",)])
def test_public_note_call_hides_arguments_even_if_tool_name_is_masked(tmp_path, known) -> None:
    forwarded = []
    with closing(JsonlEventLog(tmp_path / "private.jsonl", "run")) as log:
        sink = _ForwardingEventSink(
            log, "run", forwarded.append, known_secrets=lambda: known, run_notes=True,
        )
        for topic in ("other", SECRET):
            sink.emit(
                EventType.TOOL_CALL, name=RECORD_RUN_NOTE_TOOL,
                arguments={"topic": topic, "fact": SECRET, "limitations": SECRET, "origin": ORIGIN},
            )
        sink.emit(EventType.MODEL_RESPONSE, tool_calls=[
            {"id": "c1", "name": RECORD_RUN_NOTE_TOOL, "arguments": {"fact": SECRET}},
        ])
    assert forwarded == sink.records
    assert [event["data"]["arguments"] for event in forwarded[:2]] == [{"topic": "other"}, {}]
    assert SECRET not in json.dumps(forwarded)
    assert SECRET not in (tmp_path / "private.jsonl").read_text()


@pytest.mark.parametrize(("captured", "logged_name"), [
    (False, RECORD_RUN_NOTE_TOOL), (True, "[masked]_run_note"), (True, "another_tool"),
])
def test_node_trace_withholds_rejected_note_arguments_from_both_sources(
    tmp_path, captured, logged_name,
) -> None:
    from test_ui_node_trace import _CALL, _INTENT, _RUN, _WORKER, _normalized, _write_exchanges

    from base_harness.ui_node_trace import read_node_trace

    canary = "fixture-private-context"
    call = {"id": _CALL, "name": RECORD_RUN_NOTE_TOOL, "arguments": {"fact": canary}}
    worker_dir = tmp_path / "workers" / _INTENT
    worker_dir.mkdir(parents=True)
    log = worker_dir / f"{_WORKER}.events.jsonl"
    with closing(JsonlEventLog(log, _WORKER)) as sink:
        sink.emit(EventType.RUN_NOTE_DELIVERED, count=0)
        sink.emit(EventType.MODEL_RESPONSE, tool_calls=[{**call, "name": logged_name}])
        sink.emit(EventType.RUN_NOTE_REJECTED, reason="secret_screen")
    if captured:
        _write_exchanges(tmp_path)
        with closing(sqlite3.connect(tmp_path / "private" / "model_exchanges.sqlite3")) as db, db:
            db.execute("UPDATE attempts SET normalized_response=? WHERE seq=2",
                       (_normalized("", "", [call]),))
    trace = read_node_trace(tmp_path, _RUN, [{"intent_id": _INTENT, "worker_run_id": _WORKER}],
                            intent_id=_INTENT, public_state=None)
    turn, = trace["workers"][0]["turns"]
    assert turn["source"] == ("model_exchanges" if captured else "worker_log")
    assert turn["tool_calls"][0]["id"] == _CALL
    assert canary not in json.dumps(trace)


def test_a_refused_note_is_reported_without_echoing_it(tmp_path) -> None:
    store = _store()
    first, _second, art_a, _ = _two_workers(
        tmp_path, store, [_note_call(fact=f"session {JWT}"), _note_call("c2")])
    assert [n.note_id for n in store.notes()] == ["N1"]
    events = _events(art_a.log_path)
    rejected = next(e["data"] for e in events if e["event"] == "run_note_rejected")
    assert rejected == {"reason": "secret_screen", "screen_hit": "jwt"}
    tool_result = next(e["data"] for e in events if e["event"] == "tool_result")
    assert tool_result["status"] == "error" and tool_result["synthetic"] is True
    assert JWT not in tool_result["content"]
    # The forwarded (public) record of the call names the topic only.
    call_record = next(
        r for r in art_a.summary.tool_activities if r.tool_name == RECORD_RUN_NOTE_TOOL)
    assert JWT not in call_record.preview


def test_a_delivery_rescreens_and_withholds_a_note_that_became_secret(tmp_path) -> None:
    secrets: list[str] = []
    store = _store(secret_values=lambda: tuple(secrets))
    assert _write(store, "use account opsadmin-2024 for the login form").written
    secrets.append("opsadmin-2024")
    worker = _worker(tmp_path, run_notes_store=store)
    model = ScriptedClient([_text("done")])
    worker._model = model
    art = worker.execute_intent(_intent("b"), run_id="run", round_index=2)
    assert "opsadmin-2024" not in model.calls[0][0][-1].content
    assert "Shared Run Notes" not in model.calls[0][0][-1].content
    delivered = next(e["data"] for e in _events(art.log_path)
                     if e["event"] == "run_note_delivered")
    assert delivered["count"] == 0 and delivered["withheld"] == 1
    assert len(store.notes()) == 1  # withheld, not rewritten


def test_a_private_document_worker_neither_receives_nor_can_write_notes(tmp_path) -> None:
    store = _store()
    assert _write(store).written
    digest = pin_document(tmp_path, "doc1", b"private document text")
    worker = _worker(tmp_path, run_notes_store=store, document_hashes={"doc1": digest})
    model = ScriptedClient([_text("done")])
    worker._model = model
    worker.execute_intent(
        _intent("d", profile_id="document_summary", inputs=("doc1",)),
        run_id="run", round_index=2,
    )
    (messages, tools) = model.calls[0]
    assert all(t["function"]["name"] != RECORD_RUN_NOTE_TOOL for t in tools)
    assert all("Shared Run Notes" not in m.content for m in messages)
    assert len(store.notes()) == 1


def test_a_worker_without_tool_budget_receives_notes_but_gets_no_tool(tmp_path) -> None:
    store = _store()
    assert _write(store).written
    worker = _worker(tmp_path, run_notes_store=store)
    model = ScriptedClient([_text("done")])
    worker._model = model
    worker.execute_intent(_intent("z", tool_calls=0), run_id="run", round_index=2)
    (messages, tools) = model.calls[0]
    assert tools == [] and RUN_NOTES_HEADING in messages[-1].content


# ============================================================================ Harness run


def _item(intent_id: str) -> dict:
    return dict(id=intent_id, profile_id="general", task=f"Do {intent_id}",
                instructions="Report.", max_steps=3, max_tool_calls=2, intent="check")


def _decision(*ids: str) -> ModelResponse:
    return _text(json.dumps(dict(
        action="continue" if ids else "complete", summary="s",
        intents=[_item(i) for i in ids], **({} if ids else {"proposed_outcome": "achieved"}),
    )))


def _harness_run(tmp_path: Path, spec: ObjectiveSpec, first: ModelResponse):
    worker = ScriptedClient([first, _text("a done"), _text("b done")])
    planner = ScriptedClient([_decision("a"), _decision("b"), _decision()])
    harness = Harness(HarnessConfig(log_dir=tmp_path), model=worker, tools=[])
    harness.run_iterative(spec, planner_model=planner)
    return worker, planner


@pytest.mark.parametrize("mode", ["legacy", "intent_lineage", "pi_compaction"])
def test_an_opted_in_harness_run_shares_notes_between_rounds(tmp_path, mode) -> None:
    spec = ObjectiveSpec("route", constraints=RunConstraints(context_mode=mode), run_notes=True)
    worker, _ = _harness_run(tmp_path, spec, _calls(_note_call(
        topic="spa_route", fact="Hash router serves /#/accounts")))
    names = [t["function"]["name"] for t in worker.calls[0][1]]
    assert names[-1] == RECORD_RUN_NOTE_TOOL
    last_user = worker.calls[-1][0][-1].content
    assert "Hash router serves /#/accounts" in last_user and RUN_NOTES_HEADING in last_user
    assert len(worker.calls[0][0][0].content) == len(worker.calls[-1][0][0].content)


def _dump(worker: ScriptedClient, planner: ScriptedClient) -> str:
    def norm(text: str) -> str:
        return re.sub(r"[0-9a-f]{32}|[0-9a-f]{16}", "X", text)

    return json.dumps({
        "worker": [[[m.role, norm(m.content)] for m in msgs] + [tools]
                   for msgs, tools in worker.calls],
        "planner": [[[m.role, norm(m.content)] for m in msgs] for msgs, _ in planner.calls],
    }, sort_keys=True, default=str)


def test_default_and_explicit_false_runs_are_byte_identical_and_note_free(tmp_path) -> None:
    default = _dump(*_harness_run(tmp_path / "d", ObjectiveSpec("route"), _text("a done")))
    explicit = _dump(*_harness_run(
        tmp_path / "e", ObjectiveSpec("route", run_notes=False), _text("a done")))
    assert default == explicit
    assert RECORD_RUN_NOTE_TOOL not in default and "Shared Run Notes" not in default
    for path in (tmp_path / "d").rglob("*.events.jsonl"):
        assert "run_note" not in path.read_text()


def test_default_spec_serialization_digest_and_compat_are_unchanged() -> None:
    for mode, digest in BASE_SPEC_DIGESTS.items():
        plain = ObjectiveSpec("o", constraints=RunConstraints(context_mode=mode))
        assert spec_shape_digest(plain) == digest
        assert "run_notes" not in to_jsonable(plain)
        assert to_jsonable(plain) == to_jsonable(
            ObjectiveSpec("o", constraints=RunConstraints(context_mode=mode), run_notes=False))
        compat = dict(context_mode=mode, assurance_policy=None, harness_version="h",
                      evaluator_version="e")
        assert checkpoint.compat_document(**compat) == checkpoint.compat_document(
            **compat, run_notes=False)
        assert checkpoint.RUN_NOTES not in json.loads(checkpoint.compat_document(**compat))[
            "participants"]
        opted = ObjectiveSpec("o", constraints=RunConstraints(context_mode=mode), run_notes=True)
        assert to_jsonable(opted)["run_notes"] is True
        assert spec_shape_digest(opted) != digest
        assert json.loads(checkpoint.compat_document(**compat, run_notes=True))[
            "participants"][checkpoint.RUN_NOTES] == 1
    assert _run_notes_store(
        ObjectiveSpec("o"), TransactionStore(), "r", known_secrets=tuple) is None
    with pytest.raises(ValueError, match="run_notes"):
        ObjectiveSpec("o", run_notes=1)


# ============================================================================ configuration


def test_experiment_parses_exports_and_round_trips_run_notes(tmp_path) -> None:
    from base_harness.run_plan import ExperimentError

    plain = load_experiment(write(tmp_path, BASE, "plain.json"))
    assert plain.run_notes is False and "run_notes" not in plain.to_dict()
    assert plain.objective_options()["run_notes"] is False
    opted = load_experiment(write(tmp_path, {**BASE, "run_notes": True}, "opted.json"))
    assert opted.objective_options()["run_notes"] is True
    exported = opted.to_dict()
    assert exported["run_notes"] is True
    assert load_experiment(write(tmp_path, exported, "again.json")).run_notes is True
    exported.pop("run_notes")
    assert exported == plain.to_dict()
    explicit = load_experiment(write(tmp_path, {**BASE, "run_notes": False}, "false.json"))
    assert explicit.to_dict() == plain.to_dict()
    with pytest.raises(ExperimentError, match=r"\$\.run_notes"):
        load_experiment(write(tmp_path, {**BASE, "run_notes": "yes"}, "bad.json"))


def test_ui_unrelated_save_keeps_the_file_only_run_notes(tmp_path) -> None:
    from tests.test_ui_job_edit_guards import (
        _get,
        _output_fixture,
        _put,
        _server,
        _sheet_edit,
        _stored,
    )

    path = _output_fixture(tmp_path, "j", None, run_notes=True)
    with _server(tmp_path) as (_svc, srv):
        status, out = _put(srv, "j", _sheet_edit(tmp_path, _get(srv, "j")))
        assert status == 200, out
    stored = _stored(tmp_path, "j")
    assert stored["objective"].endswith("Edited.")
    assert stored["run_notes"] is True
    assert load_experiment(path).run_notes is True


# ============================================================================ checkpoint


class NotesWorker(FakeWorker):
    """A FakeWorker that writes one note per round into its run notes store."""

    def __init__(self, store: RunNotesStore) -> None:
        super().__init__()
        self.run_notes_store = store

    def execute_intent(self, intent, *, run_id, round_index, **kwargs):
        self.run_notes_store.write(
            round_index=round_index, producer_intent_id=intent.id, topic="spa_route",
            fact=f"route /#/r{round_index} renders a list",
        )
        return super().execute_intent(intent, run_id=run_id, round_index=round_index, **kwargs)


def _checkpointed_round_two(tmp_path: Path):
    """Run 3 rounds with a real checkpoint store; return the states of a copy taken while
    round 3 was planned (round 2 committed) and the live store's notes."""
    writer, pinned, _ = _writer(tmp_path)
    path = tmp_path / "run" / "private" / STORE_NAME
    backup = tmp_path / "round-two.sqlite3"

    def snapshot_then(reply):
        def answer(_messages):
            with closing(sqlite3.connect(path)) as src, closing(sqlite3.connect(backup)) as dst:
                src.backup(dst)
            return reply
        return answer

    objective = ObjectiveSpec(
        "Assess.", constraints=constraints(context_mode="legacy", max_rounds=3), run_notes=True)
    live = NotesWorker(RunNotesStore())
    try:
        ExplorationEngine(
            Planner(PiModel([go(1), go(2), snapshot_then(go(3))]), ToolRegistry()), live,
        ).run(objective, run_id="run", checkpoint=writer)
        assert writer.reason is CloseReason.LOOP_EXIT
    finally:
        writer.shutdown()
        pinned.close()
    with closing(sqlite3.connect(backup)) as db:
        _meta, generations, states = checkpoint.read_store(db, "run")
    return objective, generations, states, live


@pytest.mark.skipif(not private_files.platform_supported(), reason="private store")
def test_a_real_checkpoint_keeps_the_notes_and_a_resume_restores_them_rescreened(
    tmp_path,
) -> None:
    objective, generations, states, live = _checkpointed_round_two(tmp_path)
    assert [n.fact for n in live.run_notes_store.notes()] == [
        f"route /#/r{i} renders a list" for i in (1, 2, 3)]
    assert generations[-1].round_index == 2
    data = checkpoint.run_notes_data(states[checkpoint.RUN_NOTES])
    assert data == {"version": 1, "last_note_number": 2, "notes": [
        {"note_id": f"N{i}", "round_index": i, "producer_intent_id": f"i{i}",
         "topic": "spa_route", "origin": "", "fact": f"route /#/r{i} renders a list"}
        for i in (1, 2)]}

    # Tamper the restored copy: a note carrying a JWT must not come back.
    states[checkpoint.RUN_NOTES].collections["notes"].append(RunNote(
        "N9", 2, "i2", "other", "", "harmless", "").to_dict() | {"fact": f"jwt {JWT}"})
    states[checkpoint.RUN_NOTES].scalars["note_count"] += 1
    plan = checkpoint.ResumePlan("run", 2, 3, states)
    # The resumed run's literal secrets now include text of N2.
    resumed = NotesWorker(RunNotesStore(secret_values=lambda: ("r2 renders",)))
    resumed.run_notes_store.write(
        round_index=0, producer_intent_id="stale", topic="other", fact="PRIOR-RUN-NOTE")
    engine = ExplorationEngine(Planner(PiModel([go(3)]), ToolRegistry()), resumed)
    transactions = TransactionStore()
    transactions.register_run_secrets("run")
    engine.checkpoint_support = CheckpointSupport(
        transactions, "run",
        mark_resumed=lambda: transactions.mark_run_secret_coverage_incomplete(
            "run", CoverageGap.RESUMED),
    )
    engine.run(objective, run_id="run", resume=plan)
    facts = [n.fact for n in resumed.run_notes_store.notes()]
    assert facts[0] == "route /#/r1 renders a list"  # restored
    assert "route /#/r2 renders a list" not in facts  # re-screened out (known secret)
    assert not any(JWT in f or "PRIOR-RUN-NOTE" in f for f in facts)
    assert facts[-1] == "route /#/r3 renders a list"  # written after the resume


def test_restore_drops_every_note_while_the_run_secret_index_cannot_answer() -> None:
    source = _store()
    assert _write(source).written and _write(source, "second fact", topic="other").written
    transactions = TransactionStore()
    transactions.register_run_secrets("run")
    transactions.mark_run_secret_coverage_incomplete("run", CoverageGap.RESUMED)
    target = _store(
        run_secret_check=lambda text: transactions.run_text_contains_secret("run", text))
    assert target.restore(source.to_dict()) == 2 and target.notes() == ()
    clean = _store()
    assert clean.restore(source.to_dict()) == 0 and clean.notes() == source.notes()
    with pytest.raises(ValueError):
        clean.restore({"version": 2, "notes": []})


def test_the_participant_round_trips_and_rejects_a_wrong_count() -> None:
    source = _store()
    assert _write(source).written
    exported = checkpoint.export_run_notes(source.to_dict())
    stored = checkpoint.RestoredParticipant(
        exported.version, dict(exported.scalars),
        {k: list(v) for k, v in exported.collections.items()})
    assert checkpoint.run_notes_data(stored) == source.to_dict()
    stored.scalars["note_count"] = 5
    with pytest.raises(checkpoint.RecoveryRefused):
        checkpoint.run_notes_data(stored)


def test_event_types_are_additive() -> None:
    assert EventType.RUN_NOTE_WRITTEN.value == "run_note_written"
    assert EventType.RUN_NOTE_REJECTED.value == "run_note_rejected"
    assert EventType.RUN_NOTE_DELIVERED.value == "run_note_delivered"
