"""ENH-06 checkpoint contracts that hold without running an engine.

Protected contracts (RFC docs/engineering/enh06-sqlite-checkpoint-rfc.md, revision 5):
- AT-17 census: each `_RunAccumulator.__init__` attribute, every `RoundLoopState` field,
  every name `_run_observed()` binds before its round loop, and every `EngineEventType`
  member has a row. Each stored dataclass field is classed K or A. A new attribute, local,
  event or field fails here until someone classes it.
- The codec keeps container types, refuses a class K text outside its grammar and a type
  outside the table, and collects every class A text for the proof (2.3).
- The proof (3.4) refuses a text holding a registered run secret window, an operator credential,
  unverified coverage, and an index that changes during the proof.
- The store refuses to be replaced under its writer (`superseded`), and a closed store's file
  holds no generation (3.5).
- The close protocol records its first reason once; event and log strings are a contract.
"""

from __future__ import annotations

import ast
import inspect
import textwrap
from dataclasses import fields
from pathlib import Path

import pytest
from discovery_release_support import ScriptPlanner, ScriptWorker

from base_harness import private_files, run_checkpoint
from base_harness.engine import checkpoint, runtime
from base_harness.engine.pause import PauseControl
from base_harness.engine.round_state import RoundLoopState
from base_harness.engine.run_state import _RunAccumulator
from base_harness.run_checkpoint import (
    FIELD_TABLE,
    STORE_NAME,
    CheckpointStore,
    CheckpointSupport,
    CheckpointWriter,
    CloseReason,
    ContractViolation,
    ParticipantState,
    decode,
    encode,
    prove_texts,
)
from base_harness.tools.auth import AuthContextError, AuthContextStore
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EngineEventType,
    IntentTask,
    ObjectiveSpec,
    PlannerAction,
    PlannerDecision,
    ScopeSpec,
)

pytestmark = pytest.mark.skipif(
    not private_files.platform_supported(), reason="needs Linux /proc/self/fd and flock"
)


# --------------------------------------------------------------------------- AT-17 census
def _init_attributes() -> set[str]:
    tree = ast.parse(textwrap.dedent(inspect.getsource(_RunAccumulator.__init__)))
    names = set()
    for node in ast.walk(tree):
        targets = node.targets if isinstance(node, ast.Assign) else (
            [node.target] if isinstance(node, ast.AnnAssign) else []
        )
        for target in targets:
            if isinstance(target, ast.Attribute) and getattr(target.value, "id", "") == "self":
                names.add(target.attr)
    return names


def test_every_accumulator_attribute_has_a_state_class() -> None:
    assigned = _init_attributes()
    assert assigned, "census read nothing"
    assert assigned == set(checkpoint.ACCUMULATOR_CLASSES)
    assert set(checkpoint.ACCUMULATOR_CLASSES.values()) <= {"C", "R", "Z", "D", "bind"}


class _RunScope(ast.NodeVisitor):
    """Names bound in `_run_observed()`: not inside nested functions, lambdas, classes or
    comprehensions (their own scopes). Loop and with targets count: they are run locals too."""

    def __init__(self) -> None:
        self.names: set[str] = set()
        self.functions: set[str] = set()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self.functions.add(node.name)

    visit_AsyncFunctionDef = visit_FunctionDef  # noqa: N815

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        self.functions.add(node.name)

    def visit_Lambda(self, node: ast.Lambda) -> None:  # noqa: N802
        return

    def _comprehension(self, node: ast.AST) -> None:
        return

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = _comprehension  # noqa: N815

    def visit_Name(self, node: ast.Name) -> None:  # noqa: N802
        if isinstance(node.ctx, ast.Store):
            self.names.add(node.id)


def _loop_locals() -> tuple[set[str], set[str]]:
    source = textwrap.dedent(inspect.getsource(runtime.ExplorationEngine._run_observed))
    func = ast.parse(source).body[0]
    scope = _RunScope()
    for stmt in func.body:
        if isinstance(stmt, ast.For) and getattr(stmt.target, "id", "") == "round_index":
            return scope.names, scope.functions
        scope.visit(stmt)
    raise AssertionError("round loop not found")


def test_every_run_local_before_the_loop_has_a_state_class() -> None:
    names, functions = _loop_locals()
    assert {"acc", "events", "rounds", "state", "work_deadline"} <= names, "census read nothing"
    round_fields = {field.name for field in fields(RoundLoopState)}
    # started_at is read before constructing the state and stored through the state thereafter.
    assert names & round_fields == {"started_at"}
    # Nested functions are code, not state; every other name needs a row (2.2).
    assert (names - functions) | round_fields == set(checkpoint.LOOP_CLASSES)
    persisted = {name for name in round_fields if checkpoint.LOOP_CLASSES[name] == "C"}
    assert persisted == (set(checkpoint.LOOP_SCALARS) | set(checkpoint.LOOP_TEXTS)) - {
        "work_elapsed_s"
    }
    quiescent = {
        node.slice.value
        for node in ast.walk(ast.parse(inspect.getsource(checkpoint.check_loop_quiescent)))
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name)
        and node.value.id == "values" and isinstance(node.slice, ast.Constant)
    }
    assert round_fields - persisted == quiescent
    assert all(checkpoint.LOOP_CLASSES[name] == "Z" for name in quiescent)


def test_every_engine_event_has_a_tail_row() -> None:
    assert set(checkpoint.TAIL_TABLE) == {member.value for member in EngineEventType}


def test_every_stored_dataclass_field_is_classed_once() -> None:
    for name, (k_fields, a_fields) in FIELD_TABLE.items():
        cls = run_checkpoint._DATACLASSES[name]
        k, a = set(k_fields.split()), set(a_fields.split())
        assert not k & a, name
        assert {f.name for f in fields(cls)} == k | a, name


def test_new_event_and_reason_strings_are_the_log_contract() -> None:
    assert EngineEventType.RUN_RECOVERED.value == "run_recovered"
    assert EngineEventType.CHECKPOINT_CLOSED.value == "checkpoint_closed"
    assert [r.value for r in CloseReason] == [
        "unproven_text", "state_not_quiescent", "withheld_state", "coverage_unverified",
        "index_unstable", "proof_budget", "contract_violation", "write_failed", "late_secret",
        "loop_exit", "superseded",
    ]
    assert run_checkpoint.CANCEL_CLOSE_UNRECORDED == "checkpoint_close_unrecorded"


# --------------------------------------------------------------------------- codec
def _decision() -> PlannerDecision:
    task = IntentTask(
        "w1", "Explore w1", "Execute w1", "Use the probe.", "general", (), 3, 2,
    )
    return PlannerDecision(1, PlannerAction.CONTINUE, "keep going", (task,))


def test_codec_round_trips_and_collects_class_a_text() -> None:
    texts: list[str] = []
    value = {"decision": _decision(), "seen": {("a", 1), ("b", 2)}, "frozen": frozenset({"x"})}
    node = encode(value, "A", texts)
    assert decode(node) == value
    assert {"Explore w1", "Execute w1", "Use the probe.", "keep going", "a", "b", "x"} <= set(
        texts
    )


def test_codec_refuses_class_k_text_and_unknown_types() -> None:
    with pytest.raises(ContractViolation):
        encode("free text with spaces", "K", [])
    with pytest.raises(ContractViolation):
        encode(Path("/tmp"), "A", [])
    with pytest.raises(ContractViolation):
        encode(float("nan"), "A", [])


# --------------------------------------------------------------------------- proof
def _store_with_index(run: str, *secrets: str) -> TransactionStore:
    store = TransactionStore()
    store.register_run_secrets(run, *secrets)
    return store


def test_proof_refuses_secret_windows_credentials_and_unverified_coverage() -> None:
    store = _store_with_index("r", "hunter2-secret-value")
    assert prove_texts(store, "r", ["a clean summary"]) is None
    assert prove_texts(store, "r", ["saw hunter2-secret-value here"]) is CloseReason.UNPROVEN_TEXT
    assert prove_texts(store, "r", ["the key sk-operator"], ["sk-operator"]) is (
        CloseReason.UNPROVEN_TEXT
    )
    store.mark_run_secret_coverage_incomplete("r")
    assert prove_texts(store, "r", ["a clean summary"]) is CloseReason.COVERAGE_UNVERIFIED
    assert prove_texts(TransactionStore(), "absent", ["x"]) is CloseReason.COVERAGE_UNVERIFIED


def test_proof_reports_an_index_that_keeps_changing() -> None:
    store = _store_with_index("r", "s3cret-one")
    calls = {"n": 0}
    real = store.run_text_contains_secret

    def changing(run_id: str, window: str):
        calls["n"] += 1
        store.register_run_secrets(run_id, f"another-secret-{calls['n']}")
        return real(run_id, window)

    store.run_text_contains_secret = changing  # type: ignore[method-assign]
    assert prove_texts(store, "r", ["clean"]) is CloseReason.INDEX_UNSTABLE
    assert calls["n"] == 2  # voided once, retried once


# --------------------------------------------------------------------------- store and writer
def test_checkpoint_support_preserves_positional_budget_and_traffic_hooks():
    restored = []
    support = CheckpointSupport(
        TransactionStore(), "run", tuple, lambda: None, lambda cb: None, lambda: None,
        lambda: 4, restored.append, lambda: 17,
    )
    support.set_gap_listener(None)
    support.restore_login_floor(3)
    assert (support.login_floor(), restored, support.traffic_seq()) == (4, [3], 17)


def _writer(tmp_path: Path, store: TransactionStore | None = None):
    run_dir = tmp_path / "run"
    run_dir.mkdir(mode=0o700)
    pinned = private_files.PinnedRunDir(tmp_path, "run", create_private=True)
    meta = {
        "run_id": "run", "writer_token": b"t" * 16, "effective_sha256": "e" * 64,
        "spec_shape_sha256": "s" * 64, "criteria_sha256": "c" * 64, "capability_digest": "d",
        "compat_json": b"{}",
    }
    cstore = CheckpointStore.create(pinned, meta)
    txs = store or _store_with_index("run")
    support = CheckpointSupport(
        proof_source=txs, index_run_id="run",
        set_observer=lambda cb: txs.set_run_secret_observer("run", cb),
    )
    writer = CheckpointWriter("run", support, store=cstore, pinned=pinned, writer_token=b"t" * 16)
    return writer, pinned, txs


def _export(text: str):
    return lambda: {
        checkpoint.ACCUMULATOR: ParticipantState(1, {"n": 1}, {"summaries": [text]}),
    }


def test_busy_close_steps_do_not_count_as_a_failed_attempt(tmp_path):
    writer, pinned, _ = _writer(tmp_path)
    try:
        writer.close(CloseReason.LOOP_EXIT)
        for step in ("empty", "witness", "unlink"):
            assert writer._claim(step)
        assert not writer.loop_exit_check()
        assert not writer.close_unrecorded
    finally:
        writer.shutdown()
        pinned.close()


@pytest.mark.parametrize("values, expected, failure", [
    ([0, 42, None, 43], [0, 42, 43], False),
    ([42, None, None, None], [42], True),
    ([42, 0], [42], True),
    ([-1], [], True),
    ([False], [], True),
])
def test_traffic_sequence_never_falls_back_to_zero(tmp_path, values, expected, failure):
    writer, _, _ = _writer(tmp_path)
    pending = iter(values)

    def traffic():
        value = next(pending)
        if value is None:
            raise OSError("unavailable")
        return value

    writer.support.traffic_seq = traffic
    try:
        for i in range(len(expected) + int(failure)):
            writer.commit_round(i, _export("ok"), first=i == 0)
        with writer.store.connect() as db:
            assert [s for s, in db.execute("SELECT traffic_seq FROM generations")] == expected
        assert writer.reason is (CloseReason.WRITE_FAILED if failure else None)
    finally:
        writer.shutdown()


@pytest.mark.parametrize("when", [
    "token", "journal", "checkpoint_between_identity_reads", "checkpoint_unlink",
])
def test_cleanup_fences_new_owner_even_after_another_close(tmp_path, monkeypatch, when):
    writer, pinned, _ = _writer(tmp_path)
    path = pinned.run_dir / "private" / STORE_NAME
    emitted = []
    try:
        writer.commit_round(0, _export("safe"), first=True)
        writer.close(CloseReason.LOOP_EXIT)
        writer.bind_emit(lambda *a, **kw: emitted.append(kw))
        if when == "token":
            with writer.store.connect() as db:
                db.execute("UPDATE checkpoint_meta SET writer_token=?", (b"new",))
            expected = path.read_bytes()
        elif when == "journal":
            expected = path.read_bytes()
            path.with_name(run_checkpoint.JOURNAL_NAME).write_bytes(b"journal")
        else:
            expected = b"replacement"

            def replace_store():
                path.unlink()
                path.write_bytes(expected)
                path.chmod(0o600)
                path.with_name(run_checkpoint.JOURNAL_NAME).write_bytes(b"journal")

            monkeypatch.setitem(private_files._FAULTS, when, replace_store)
        writer.finish_close()
        assert writer.boundary() == run_checkpoint.CANCEL_SUPERSEDED
        writer.finish_close()
        assert path.read_bytes() == expected
        if when != "checkpoint_unlink":
            assert emitted == []
        if when != "token":
            assert path.with_name(run_checkpoint.JOURNAL_NAME).read_bytes() == b"journal"
    finally:
        writer.shutdown()


def test_exception_in_loop_restores_outer_dispatch_recorder(tmp_path, monkeypatch):
    writer, pinned, _ = _writer(tmp_path)

    def fail(*args, **kwargs):
        assert callable(runtime._DISPATCH_RECORDER.get())
        assert runtime._DISPATCH_RECORDER.get() is not outer
        raise RuntimeError("injected commit failure")

    def outer(index, intents):
        return True

    monkeypatch.setattr(writer, "commit_round", fail)
    token = runtime._DISPATCH_RECORDER.set(outer)
    try:
        engine = runtime.ExplorationEngine(ScriptPlanner([]), ScriptWorker())
        with pytest.raises(RuntimeError, match="injected commit failure"):
            engine.run("work", run_id="run", checkpoint=writer)
        assert runtime._DISPATCH_RECORDER.get() is outer
    finally:
        runtime._DISPATCH_RECORDER.reset(token)
        writer.shutdown()
        pinned.close()


def test_store_replaced_under_the_writer_is_superseded_without_witness(tmp_path: Path) -> None:
    writer, pinned, _ = _writer(tmp_path)
    try:
        assert writer.commit_round(0, _export("round zero"), first=True) is None
        assert writer.head_generation == 1
        path = tmp_path / "run" / "private" / STORE_NAME
        replacement = path.with_name("other")
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(0o600)
        replacement.replace(path)
        emitted: list = []
        writer.bind_emit(lambda *a, **k: emitted.append((a, k)))
        assert writer.commit_round(1, _export("round one")) is CloseReason.SUPERSEDED
        assert writer.boundary() == run_checkpoint.CANCEL_SUPERSEDED
        assert emitted == []
        assert path.exists()  # another writer's file is never removed
    finally:
        writer.shutdown()
        pinned.close()


def test_late_secret_on_a_stored_text_latches_and_empties_the_file(tmp_path: Path) -> None:
    writer, pinned, txs = _writer(tmp_path)
    try:
        assert writer.commit_round(0, _export("contains tok-ABCDEF123456"), first=True) is None
        assert writer.head_generation == 1
        txs.register_run_secrets("run", "tok-ABCDEF123456")
        writer.shutdown()  # joins the closer thread after it ran the close
        assert writer.reason is CloseReason.LATE_SECRET
        assert not (tmp_path / "run" / "private" / STORE_NAME).exists()
        log = (tmp_path / "run" / "private" / "checkpoint.log").read_text()
        assert "late_secret" in log and "tok-" not in log
    finally:
        writer.shutdown()
        pinned.close()


@pytest.mark.parametrize("dispatch", [False, True])
def test_returning_text_requires_fresh_proof(tmp_path: Path, dispatch: bool) -> None:
    """AT-05(g'): the observer cannot cover a value absent at registration."""
    writer, pinned, txs = _writer(tmp_path)
    secret = "tok-ZZ123456789"
    text = f"pending {secret}"
    path = tmp_path / "run" / "private" / STORE_NAME
    try:
        assert writer.commit_round(0, _export(text), first=True) is None
        assert writer.commit_round(1, _export("pending nothing")) is None
        txs.register_run_secrets("run", secret)
        assert not writer.latched
        if dispatch:
            task = IntentTask(text, "work", "task", "do", (), 3, 2)
            reason = writer.record_dispatch(2, [task], None)
        else:
            reason = writer.commit_round(2, _export(text))
        assert reason is CloseReason.UNPROVEN_TEXT
        assert writer.latched and writer.head_generation == 2
        assert secret.encode() not in path.read_bytes()
    finally:
        writer.shutdown()
        pinned.close()


def test_a_secret_unrelated_to_stored_text_keeps_the_store(tmp_path: Path) -> None:
    writer, pinned, txs = _writer(tmp_path)
    try:
        assert writer.commit_round(0, _export("a clean summary"), first=True) is None
        txs.register_run_secrets("run", "unrelated-secret-value")
        assert writer.latched is False
        assert writer.commit_round(1, _export("another clean summary")) is None
        assert writer.head_generation == 2
    finally:
        writer.shutdown()
        pinned.close()


def test_a_commit_holding_a_registered_secret_is_refused(tmp_path: Path) -> None:
    writer, pinned, txs = _writer(tmp_path, _store_with_index("run", "pa55w0rd-value"))
    try:
        reason = writer.commit_round(0, _export("login with pa55w0rd-value"), first=True)
        assert reason is CloseReason.UNPROVEN_TEXT
        assert writer.head_generation == 0
        writer.finish_close()
        assert not (tmp_path / "run" / "private" / STORE_NAME).exists()
    finally:
        writer.shutdown()
        pinned.close()


# --------------------------------------------------------------------------- participants
def test_auth_login_floor_spans_a_recovery_for_every_account() -> None:
    """AT-11: the highest login count before the crash bounds every account after it."""
    before = AuthContextStore(max_account_logins=1)
    before.register("ctx-1", origin="http://t")
    before.begin_account_login("r", "http://t", "alice")
    before.finish_account_login("r", "http://t", "alice", "ctx-1")
    assert before.login_floor() == 1
    # Without the floor, a fresh store would let both accounts log in again.
    AuthContextStore(max_account_logins=1).begin_account_login("r", "http://t", "bob")
    after = AuthContextStore(max_account_logins=1)
    after.restore_login_floor(before.login_floor())
    for account in ("alice", "bob"):
        with pytest.raises(AuthContextError, match="refresh limit"):
            after.begin_account_login("r", "http://t", account)
    with pytest.raises(ValueError):
        after.restore_login_floor(-1)


def test_pause_time_is_restored_only_on_an_unused_gate() -> None:
    gate = PauseControl(max_total_pause_s=10)
    gate.restore_total_paused(4.5)
    assert gate.total_paused_seconds == 4.5
    assert gate.unclaimed_paused_seconds == 0  # never credited to the new deadline
    with pytest.raises(RuntimeError):
        gate.restore_total_paused(1.0)
    with pytest.raises(ValueError):
        PauseControl(max_total_pause_s=10).restore_total_paused(float("nan"))


def test_objective_node_is_never_stored_and_must_lead_the_graph() -> None:
    """AT-30: the objective node carries the resolved objective (class X); it is rebuilt."""
    spec = ObjectiveSpec(
        "secret objective text", scope=ScopeSpec(allowed_hosts=("t",), target_urls=("http://t/",))
    )
    acc = _RunAccumulator("run-1", spec)
    state = checkpoint.export_accumulator(acc)
    texts: list[str] = []
    for items in state.collections.values():
        for item in items:
            encode(item, "A", texts)
    assert not any("secret objective text" in text for text in texts)
    restored = _RunAccumulator("run-1", spec)
    checkpoint.restore_accumulator(restored, checkpoint.RestoredParticipant(
        state.version, state.scalars,
        {k: list(v) for k, v in state.collections.items()},
    ))
    assert restored.nodes[0] == acc.nodes[0]
    acc.nodes.append(acc.nodes[0])
    with pytest.raises(run_checkpoint.QuiescenceError):
        checkpoint.export_accumulator(acc)


def test_run_index_is_created_once_before_generation_one(tmp_path: Path) -> None:
    """AT-32: `ensure_run_index` runs once, before the first generation is written."""
    writer, pinned, txs = _writer(tmp_path)
    calls: list[int] = []
    writer.support.ensure_run_index = lambda: calls.append(writer.head_generation)
    try:
        writer.commit_round(0, _export("one"), first=True)
        writer.commit_round(1, _export("two"), first=True)  # a retried first iteration
        assert calls == [0]
        assert writer.head_generation == 2
    finally:
        writer.shutdown()
        pinned.close()
