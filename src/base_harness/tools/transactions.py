"""HTTP 트랜잭션 저장소: 도구가 주고받은 요청·응답 원본을 실행 단위로 보관한다.

레코드는 day2 "공통 수집 레코드"(proposal-2)의 부분집합이다. `transaction_id`는 그 요청을
보낸 도구 호출의 call_id와 같아서, 판정 → 이벤트 로그 → HTTP 원본을 하나의 id로 잇는다.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock
from typing import Any, Literal

from base_harness.redaction import (
    MASK,
    harvest_record_secrets,
    mask_record,
    mask_text,
    public_transaction,
    redact_traffic_record,
)
from base_harness.tools.cookie_sessions import CookieSessionStore
from base_harness.tools.secret_index import (
    _MAX_INDEXED_SECRETS as _MAX_INDEXED_SECRETS,
)
from base_harness.tools.secret_index import (
    _SECRET_ANCHOR_LENGTH as _SECRET_ANCHOR_LENGTH,
)
from base_harness.tools.secret_index import (
    CoverageGap,
    GapProducer,
    _ProxySecretCapture,
    _RunSecretIndex,
)

SCHEMA_VERSION = "base-harness-tx-1"
TIMING_DEFINITION = (
    "요청 전송 시작부터 응답 본문 수신 완료(또는 수신 상한 도달)까지의 클라이언트 측 시간. "
    "서버 처리 시간이나 네트워크 RTT가 아니다."
)

Record = dict[str, Any]


def _notifies_run_secret_observer(method: Callable[..., Any]) -> Callable[..., Any]:
    """ENH-06: deliver the forms a capture method indexed to the run's late-secret observer.

    The method queues forms while it holds the store lock; they are handed over here, after the
    method returned and the lock was released, on the same thread. An observer that raises does
    not reach the capture site.
    """

    @functools.wraps(method)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        local = self._secret_forms
        outer = getattr(local, "pending", None)
        local.pending = [] if outer is None else outer
        try:
            return method(self, *args, **kwargs)
        finally:
            if outer is None:
                pending, local.pending = local.pending, None
                for run_id, forms in pending:
                    with self._lock:
                        callback = self._run_secret_observers.get(run_id)
                    if callback is not None:
                        # An observer's exception never reaches the capture site.
                        with suppress(Exception):
                            callback(forms)

    return wrapper


@dataclass(frozen=True, slots=True)
class PinnedObservedPost:
    """One private source POST and its bounded B-state proof for one verifier intent."""

    parent_run_id: str
    source_worker_id: str
    source_call_id: str
    candidate_id: str
    verifier_intent_id: str
    source_sha256: str
    expires_at: datetime
    source_record: Record = field(repr=False)
    raw_body: bytes = field(repr=False)
    b_records: dict[str, Record] = field(repr=False)
    source_receipts: tuple[Any, Any] = field(repr=False)
    b_order: tuple[str, ...] = field(repr=False)
    b_context_id: str
    b_object_id: str
    b_object_url: str
    b_object_pointer: str
    b_restore_body_sha256: str = ""

ScopeCheck = Callable[[str], tuple[bool, str]]
"""요청 URL이 실행의 ObjectiveSpec 범위 안인지 `(허용 여부, 거부 사유)`로 답하는 코드 측 바인딩."""

REFERENCE_SOURCE = "reference"
REFERENCE_KEY = "reference"
_MAX_CANDIDATES = 20
# Durable proxy rows of one finishing worker read to attribute their origins; more than this
# leaves the worker unsummarized (every origin of the run fails closed).
_MAX_RETIRED_PROXY_ROWS = 10_000

RetiredInputSummarizer = Callable[[Any, bool], tuple[str, Any]]
"""(request mapping, raw capture?) -> (origin token or "" when unknown, opaque summary)."""


@dataclass(frozen=True, slots=True)
class RetiredWorkerInputs:
    """What `discard` keeps of a finished bound worker's request inputs (passive M3).

    `summaries`: one (origin, summary) per request the worker captured, from the registered
    summarizer; None when it could not be summarized (no summarizer, or durable rows whose
    origin could not be read), which leaves every origin of the run incomplete. `rows`: the
    worker's non-reference durable rows at discard (None without a countable sink)."""

    summaries: tuple[tuple[str, Any], ...] | None
    rows: int | None


@dataclass(frozen=True, slots=True)
class RunInputHistory:
    """One consistent snapshot of a planner run's request inputs (`run_input_history`)."""

    parent_run_id: str
    workers: frozenset[str]
    # Raw records of every live worker of the run.
    records: tuple[Record, ...] = field(repr=False)
    retired: Mapping[str, RetiredWorkerInputs] = field(repr=False)
    # Workers that captured but are neither live nor retired through a bound `discard`
    # (unbound first, then discarded): their inputs and origins are unknown.
    untracked: frozenset[str]
    multiple: bool
    # Non-raw inputs of live workers, including durable proxy-only rows.
    partial: tuple[tuple[str, Any], ...] = field(default=(), repr=False)
    sink_accounted: bool = False


class PointerError(LookupError):
    """JSON Pointer가 문서의 값을 가리키지 않는다."""


def resolve_pointer(document: Any, pointer: str) -> Any:
    """RFC 6901 JSON Pointer를 해석한다. 빈 문자열은 문서 전체다."""
    if pointer == "":
        return document
    if not pointer.startswith("/"):
        raise PointerError(f"pointer must start with '/': {pointer!r}")
    current = document
    for raw in pointer[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif isinstance(current, list) and token.isdecimal() and int(token) < len(current):
            current = current[int(token)]
        else:
            raise PointerError(f"no value at {pointer!r} (stopped at {token!r})")
    return current


class TransactionStore:
    """실행(run_id)별 트랜잭션 보관소. 하네스 인스턴스 하나가 소유한다.

    워커 실행 중에는 `worker_run_id` 단위 원문 트랜잭션을 메모리에 보관하며,
    선택적 `durable_sink`(예: `TrafficStore`)가 연결되면
    `bind_worker(worker_run_id, run_id, intent_id)` 매핑을 통해 마스킹된 영구 저장소에도
    동시에 기록한다.
    """

    def __init__(
        self,
        durable_sink: Any | None = None,
        *,
        traffic_store: Any | None = None,
        extra_secrets: Callable[[], Sequence[str]] | Sequence[str] = (),
    ) -> None:
        if (
            durable_sink is not None
            and traffic_store is not None
            and durable_sink is not traffic_store
        ):
            raise ValueError("pass only one of durable_sink or traffic_store")
        self._durable_sink: Any | None = durable_sink if durable_sink is not None else traffic_store
        self._extra_secrets = extra_secrets
        self._runs: dict[str, dict[str, Record]] = {}
        # Raw request bodies stay private and die with the worker capture. They
        # must not be embedded in a record that can be projected or exported.
        self._raw_request_bodies: dict[str, dict[str, bytes]] = {}
        # A browser-aborted preview cannot become replay evidence merely because
        # the common sender stored a REVIEW transaction. Absent means ordinary HTTP.
        self._normal_preview_sources: dict[
            tuple[str, str], tuple[str, str, str, bool]
        ] = {}
        self._pinned_observed_posts: dict[str, PinnedObservedPost] = {}
        self._pinned_observed_claims: dict[str, str] = {}
        self._worker_bindings: dict[str, tuple[str, str]] = {}
        self._worker_scopes: dict[str, ScopeCheck | None] = {}
        # Keep only a capture-presence marker after raw worker records are discarded.
        self._run_capture_workers: dict[str, tuple[str, bool]] = {}
        # Passive M3: every worker that captured per planner run, and what `discard` kept of
        # a finished bound worker's inputs (see `RetiredWorkerInputs`).
        self._run_capture_ids: dict[str, set[str]] = {}
        self._nonraw_input_ids: dict[str, set[str]] = {}
        self._durable_input_ids: dict[str, set[str]] = {}
        self._retired_inputs: dict[str, dict[str, RetiredWorkerInputs]] = {}
        self._retired_input_summarizer: RetiredInputSummarizer | None = None
        self._run_secret_indices: dict[str, _RunSecretIndex] = {}
        # A trusted proxy may fingerprint its raw capture before durable redaction.
        # Keep only request identity and coverage, never raw proxy data or digests of secrets.
        self._proxy_secret_captures: dict[tuple[str, str], _ProxySecretCapture] = {}
        # 워커별 읽기 전용 참조(이전 워커의 마스킹 사본). 캡처가 아니므로 `_runs`와 분리한다.
        self._references: dict[str, dict[str, Record]] = {}
        self._persisted_references: set[tuple[str, str]] = set()
        # 워커별 읽기 도구 호출 ID → 그 호출이 읽은 트랜잭션 ID. 호스트가 기록한다.
        self._read_calls: dict[str, dict[str, str]] = {}
        self.cookie_sessions = CookieSessionStore()
        self._lock = Lock()
        # ENH-06: per planner run, one late-secret observer. It receives the newly indexed
        # forms in memory, after the store lock is released, on the capturing thread.
        self._run_secret_observers: dict[str, Callable[[tuple[str, ...]], None]] = {}
        self._secret_forms = threading.local()
        # Iter58a: per planner run, one listener for the first coverage-gap transition.
        self._run_secret_gap_listeners: dict[str, Callable[[dict[str, Any]], None]] = {}

    @property
    def durable_sink(self) -> Any | None:
        with self._lock:
            return self._durable_sink

    def _current_extra_secrets(self) -> tuple[str, ...]:
        own = self._extra_secrets() if callable(self._extra_secrets) else self._extra_secrets
        sink_secrets = getattr(self._durable_sink, "extra_secrets", ())
        if callable(sink_secrets):
            sink_secrets = sink_secrets()
        combined = tuple(dict.fromkeys([*own, *sink_secrets]))
        return combined

    @property
    def traffic_store(self) -> Any | None:
        with self._lock:
            return self._durable_sink

    def set_durable_sink(self, sink: Any | None) -> None:
        """영구 트래픽 저장소 싱크를 설정하거나 해제한다."""
        with self._lock:
            if sink is not self._durable_sink:
                self._durable_input_ids.clear()
                for workers in self._retired_inputs.values():
                    for worker, history in workers.items():
                        workers[worker] = replace(history, rows=None)
            self._durable_sink = sink

    def bind_worker(
        self,
        worker_run_id: str,
        run_id: str,
        intent_id: str = "",
        scope_check: ScopeCheck | None = None,
    ) -> None:
        """워커 실행 ID를 상위 `(run_id, intent_id)` 상관관계에 명시적으로 바인딩한다.

        `scope_check`는 같은 실행의 이전 워커 트랜잭션을 참조(읽기)할 때 원본 요청 URL이
        실행 범위 안인지 검사하는 코드 측 바인딩이다. 없으면 교차 워커 참조는 거부된다.
        """
        if not isinstance(worker_run_id, str) or not worker_run_id.strip():
            raise ValueError("worker_run_id must be a nonempty string")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a nonempty string")
        if not isinstance(intent_id, str):
            raise ValueError("intent_id must be a string")
        target = (run_id, intent_id)
        with self._lock:
            existing = self._worker_bindings.get(worker_run_id)
            if existing is not None and existing != target:
                raise ValueError(
                    f"worker_run_id {worker_run_id!r} is already bound to {existing!r}"
                )
            self._worker_bindings[worker_run_id] = target
            if scope_check is not None:
                self._worker_scopes[worker_run_id] = scope_check

    def unbind_worker(self, worker_run_id: str) -> None:
        """워커 실행 ID의 상위 상관관계 바인딩을 해제한다(멱등)."""
        with self._lock:
            self._worker_bindings.pop(worker_run_id, None)
            self._worker_scopes.pop(worker_run_id, None)

    def unbind(self, worker_run_id: str) -> None:
        """`unbind_worker`의 별칭."""
        self.unbind_worker(worker_run_id)

    def get_worker_binding(self, worker_run_id: str) -> tuple[str, str] | None:
        """워커 실행 ID에 바인딩된 `(run_id, intent_id)`를 반환한다."""
        with self._lock:
            return self._worker_bindings.get(worker_run_id)

    def register_normal_preview_attempt(
        self, worker_run_id: str, transaction_id: str, request_sha256: str
    ) -> None:
        """Mark a reviewed preview transaction ineligible before its HTTP call."""
        with self._lock:
            binding = self._worker_bindings.get(worker_run_id)
            key = (worker_run_id, transaction_id)
            if (
                binding is None or not transaction_id or len(request_sha256) != 64
                or key in self._normal_preview_sources
                or transaction_id in self._runs.get(worker_run_id, {})
                or transaction_id in self._references.get(worker_run_id, {})
            ):
                raise ValueError("invalid or duplicate normal preview attempt")
            self._normal_preview_sources[key] = (*binding, request_sha256, False)

    def promote_normal_preview_source(
        self, worker_run_id: str, transaction_id: str, request_sha256: str
    ) -> None:
        """Trusted sender promotes only its complete, matching private capture."""
        with self._lock:
            key = (worker_run_id, transaction_id)
            marked = self._normal_preview_sources.get(key)
            record = self._runs.get(worker_run_id, {}).get(transaction_id)
            if (
                marked is None or marked[3] or marked[2] != request_sha256
                or self._worker_bindings.get(worker_run_id) != marked[:2]
                or record is None
                or (record.get("execution") or {}).get("prepared_request_sha256")
                != request_sha256
                or (record.get("response") or {}).get("status") != 200
                or (record.get("response") or {}).get("body", {}).get("truncated") is not False
            ):
                raise ValueError("normal preview source is not complete and matching")
            self._normal_preview_sources[key] = (*marked[:3], True)

    def normal_preview_source_status(
        self, worker_run_id: str, transaction_id: str
    ) -> bool | None:
        """None for ordinary HTTP; False for pending/REVIEW; True for promoted."""
        with self._lock:
            marked = self._normal_preview_sources.get((worker_run_id, transaction_id))
            if marked is None:
                return None
            record = self._runs.get(worker_run_id, {}).get(transaction_id)
            return bool(
                marked[3]
                and self._worker_bindings.get(worker_run_id) == marked[:2]
                and record is not None
                and (record.get("execution") or {}).get("prepared_request_sha256")
                == marked[2]
            )

    def has_other_worker_captures(self, worker_run_id: str) -> bool:
        """Whether this store has seen captures by another worker in the same planner run."""
        with self._lock:
            binding = self._worker_bindings.get(worker_run_id)
            run_id = binding[0] if binding is not None else worker_run_id
            first_worker, multiple = self._run_capture_workers.get(run_id, (worker_run_id, False))
            return multiple or first_worker != worker_run_id

    # ------------------------------------------------------------------ run input history

    def set_retired_input_summarizer(self, summarizer: RetiredInputSummarizer | None) -> None:
        """Register how `discard` summarizes a finishing bound worker's request inputs before
        its raw records go (passive_http_verify M3). Without one, a finished worker that
        captured leaves the whole run's input history incomplete."""
        with self._lock:
            self._retired_input_summarizer = summarizer

    def _retire_inputs(self, parent_run_id: str, worker_run_id: str) -> None:
        # Caller holds self._lock; the worker is still bound and its records still resident.
        records = self._runs.get(worker_run_id, {})
        summarizer = self._retired_input_summarizer
        nonraw = self._nonraw_input_ids.get(worker_run_id, set())
        summaries: list[tuple[str, Any]] = []
        rows = None
        try:
            for tx, record in records.items():
                if summarizer is None:
                    raise ValueError("missing input summarizer")
                summaries.append(summarizer(record.get("request"), tx not in nonraw))
            if self._durable_sink is not None:
                cutoff = self._durable_sink.last_seq(parent_run_id)
                rows = self._worker_input_rows(parent_run_id, worker_run_id, cutoff, summaries)
            workers = self._retired_inputs.setdefault(parent_run_id, {})
            if worker_run_id in workers:
                # A reused ID can no longer distinguish rows from the two worker lifetimes.
                raise ValueError("reused retired worker id")
            workers[worker_run_id] = RetiredWorkerInputs(tuple(summaries), rows)
        except Exception:
            self._retired_inputs.setdefault(parent_run_id, {})[worker_run_id] = (
                RetiredWorkerInputs(None, rows)
            )

    def _input_count(self, scope: dict[str, Any]) -> int:
        count = self._durable_sink.count
        if type(scope["as_of_seq"]) is not int or scope["as_of_seq"] < 0:
            raise ValueError("missing durable input snapshot")
        total = count(**scope)
        references = count(**scope, source=REFERENCE_SOURCE)
        if type(total) is not int or type(references) is not int or not 0 <= references <= total:
            raise ValueError("invalid durable input counts")
        return total - references

    def _worker_input_rows(
        self, parent: str, worker: str, cutoff: int, summaries: list[tuple[str, Any]],
    ) -> int:
        """Account for one worker's non-reference rows through a fixed SQLite sequence.
        IDs recorded by add() cover only rows written to or observed in this sink."""
        scope = dict(run_id=parent, worker_run_id=worker, as_of_seq=cutoff)
        rows = self._input_count(scope)
        captured = self._durable_input_ids.get(worker, set())
        extra = rows - len(captured)
        if extra == 0:
            return rows
        summarizer = self._retired_input_summarizer
        if extra < 0 or summarizer is None:
            raise ValueError("unaccounted capture rows")
        found = 0
        offset = 0
        while offset < _MAX_RETIRED_PROXY_ROWS:
            page = self._durable_sink.search(**scope, source="proxy", offset=offset)
            if not page:
                break
            for entry in page:
                if entry.transaction_id not in captured:
                    summaries.append(summarizer(entry.record.get("request"), False))
                    found += 1
            if found == extra:
                return rows
            offset += len(page)
        raise ValueError("unaccounted capture rows")

    def run_input_history(self, worker_run_id: str) -> RunInputHistory:
        """Every request input of `worker_run_id`'s planner run this store can account for:
        live raw records, what `discard` kept of finished workers, and which capturing
        workers are neither (passive_http_verify M3)."""
        with self._lock:
            parent = self._worker_bindings.get(worker_run_id, (worker_run_id, ""))[0]
            workers = {
                worker for worker, binding in self._worker_bindings.items()
                if binding[0] == parent
            }
            workers.update({worker_run_id, parent})
            records = []
            partial = []
            retired = dict(self._retired_inputs.get(parent, {}))
            capture_ids = self._run_capture_ids.get(parent, set())
            resident = {worker for worker in workers if self._runs.get(worker)}
            summarized = {worker for worker, item in retired.items() if item.summaries is not None}
            untracked = frozenset(capture_ids - resident - summarized)
            first, multiple = self._run_capture_workers.get(parent, ("", False))
            accounted = True
            try:
                for worker in workers:
                    nonraw = self._nonraw_input_ids.get(worker, set())
                    for tx, record in self._runs.get(worker, {}).items():
                        if tx in nonraw:
                            if self._retired_input_summarizer is None:
                                raise ValueError("missing input summarizer")
                            partial.append(self._retired_input_summarizer(
                                record.get("request"), False,
                            ))
                        else:
                            records.append(record)
                if self._durable_sink is not None:
                    # add/discard take this lock before the sink lock. Proxy writers release
                    # the sink lock before notifying this store; concurrent later appends
                    # cannot cancel an unknown row in either side of the reconciliation.
                    cutoff = self._durable_sink.last_seq(parent)
                    total = self._input_count(dict(run_id=parent, as_of_seq=cutoff))
                    covered = sum(
                        self._worker_input_rows(parent, worker, cutoff, partial)
                        for worker in workers
                    )
                    accounted = not (workers & retired.keys()) and all(
                        history.rows is not None for history in retired.values()
                    ) and total == covered + sum(history.rows or 0 for history in retired.values())
            except Exception:
                accounted = False
        return RunInputHistory(
            parent, frozenset(workers), tuple(records), retired, untracked,
            multiple or bool(first and first not in resident), tuple(partial), accounted,
        )

    def run_secret_index_state(self, worker_run_id: str) -> tuple[bool, int]:
        """Whether all TransactionStore captures in this planner run were indexed."""
        with self._lock:
            binding = self._worker_bindings.get(worker_run_id)
            run_id = binding[0] if binding is not None else worker_run_id
            index = self._run_secret_indices.get(run_id)
            return (index.complete, index.capture_count) if index is not None else (True, 0)

    def run_secret_coverage(self, run_id: str) -> SecretCoverage:
        """Reconcile a run's index with durable captures under the same store lock."""
        with self._lock:
            binding = self._worker_bindings.get(run_id)
            if binding is not None:
                run_id = binding[0]
            index = self._run_secret_indices.get(run_id)
            if index is not None and not index.complete:
                return SecretCoverage(False, True, "index_gap")
            sink = self._durable_sink
            if sink is not None:
                try:
                    total = sink.count(run_id=run_id)
                    references = sink.count(run_id=run_id, source=REFERENCE_SOURCE)
                    captures = total - references
                except Exception:
                    return SecretCoverage(False, index is not None, "count_failed")
                if captures != (index.capture_count if index is not None else 0):
                    return SecretCoverage(False, index is not None, "count_mismatch")
            # An empty run can be complete without a live index. Proofs need both flags.
            return SecretCoverage(True, index is not None, "")

    def candidate_contains_run_secret(self, worker_run_id: str, decoded_path: str) -> bool | None:
        """Check a bounded public path without releasing prior-worker secret values or digests."""
        if len(decoded_path) > 512:
            return None
        with self._lock:
            binding = self._worker_bindings.get(worker_run_id)
            run_id = binding[0] if binding is not None else worker_run_id
            index = self._run_secret_indices.get(run_id)
            if index is None:
                return False
            return index.contains(decoded_path) if index.complete else None

    def run_text_contains_secret(self, run_id: str, text: str) -> bool | None:
        """Whether `text` contains a fingerprinted secret of planner run `run_id`.

        Keyed by run ID; returns no value and no digest. A known fingerprint is a match even
        under a coverage gap; a miss is False only with complete coverage, else None. None for a
        text longer than 8,192 characters (the caller treats None as a match)."""
        if not isinstance(text, str) or len(text) > 8192:
            return None
        with self._lock:
            index = self._run_secret_indices.get(run_id)
            if index is None:
                return False
            if index.contains(text):
                return True
            return False if index.complete else None

    def run_secret_index_present(self, run_id: str) -> bool:
        """Whether planner run `run_id` has a secret index at all (no value, no digest). A run
        without one has fingerprinted nothing, so a miss there proves nothing."""
        with self._lock:
            return run_id in self._run_secret_indices

    def run_secret_epoch(self, run_id: str) -> tuple[int, bool]:
        """(fingerprint count, complete) of the run-secret index; (0, True) without one."""
        with self._lock:
            index = self._run_secret_indices.get(run_id)
            return (len(index.fingerprints), index.complete) if index is not None else (0, True)

    def run_secret_coverage_gaps(self, run_id: str) -> dict[str, int]:
        """Reason-coded gap counts of the run-secret index, first transition first; no values."""
        with self._lock:
            index = self._run_secret_indices.get(run_id)
            return {str(reason): count for reason, count in index.gaps.items()} if index else {}

    def set_run_secret_observer(
        self, run_id: str, callback: Callable[[tuple[str, ...]], None] | None
    ) -> None:
        """ENH-06 (J-2): register the late-secret observer of planner run `run_id`, or remove it.

        After new forms are indexed for the run and the store lock is released, the capturing
        thread passes those forms to the callback. A callback that raises is ignored here: the
        observer latches its own close on any exception of its own.
        """
        with self._lock:
            if callback is None:
                self._run_secret_observers.pop(run_id, None)
            else:
                self._run_secret_observers[run_id] = callback

    def set_run_secret_gap_listener(
        self, run_id: str, callback: Callable[[dict[str, Any]], None] | None,
        *, include_prior: bool = False,
    ) -> None:
        """Iter58a: register the first-gap listener of planner run `run_id`, or remove it.

        It is called at most once per run, when the run's secret index first becomes
        incomplete, with `{"gap", "producer", "capture_seq", "traffic_seq"}`: two enum codes
        and two counters, never a secret value or digest. A gap opened while no listener is
        registered is delivered only if the subscriber requests it with `include_prior`.
        """
        pending = None
        with self._lock:
            if callback is None:
                self._run_secret_gap_listeners.pop(run_id, None)
            else:
                self._run_secret_gap_listeners[run_id] = callback
                index = self._run_secret_indices.get(run_id)
                if include_prior and index is not None:
                    pending, index.pending_first_gap = index.pending_first_gap, None
        if callback is not None and pending is not None:
            with suppress(Exception):
                callback(pending)

    @contextmanager
    def _track_first_gap(
        self, run_id: str, producer: GapProducer, *, parent_id: bool = False,
    ) -> Iterator[str]:
        """Pin the listener, first reason and counters in the same lock hold as the mutation."""
        data = None
        callback = None
        try:
            with self._lock:
                if not parent_id:
                    run_id = self._worker_bindings.get(run_id, (run_id, ""))[0]
                index = self._run_secret_indices.get(run_id)
                was_complete = index is None or index.complete
                try:
                    yield run_id
                finally:
                    index = self._run_secret_indices.get(run_id)
                    if was_complete and index is not None and not index.complete:
                        data = self._first_gap_data(run_id, index, producer)
                        callback = self._run_secret_gap_listeners.get(run_id)
                        if callback is None:
                            index.pending_first_gap = data
        finally:
            if callback is not None and data is not None:
                with suppress(Exception):
                    callback(data)

    def _first_gap_data(
        self, run_id: str, index: _RunSecretIndex, producer: GapProducer,
    ) -> dict[str, Any]:
        try:
            source = GapProducer(producer)
        except ValueError:
            source = GapProducer.UNSPECIFIED
        traffic_seq = 0
        if self._durable_sink is not None:
            with suppress(Exception):
                seq = self._durable_sink.last_seq(run_id)
                if type(seq) is int and seq >= 0:
                    traffic_seq = seq
        return {
            "gap": next(iter(index.gaps)).value, "producer": source.value,
            "capture_seq": index.capture_count, "traffic_seq": traffic_seq,
        }

    def _queue_secret_forms(self, run_id: str, forms: tuple[str, ...]) -> None:
        # Caller holds self._lock; the forms are delivered by _notifies_run_secret_observer.
        if forms and run_id in self._run_secret_observers:
            pending = getattr(self._secret_forms, "pending", None)
            if pending is not None:
                pending.append((run_id, forms))

    def clear_run_secret_index(self, run_id: str) -> None:
        """Discard private fingerprints and the per-run key when the planner run closes."""
        with self._lock:
            self._run_secret_indices.pop(run_id, None)
            self._run_capture_workers.pop(run_id, None)
            self._run_capture_ids.pop(run_id, None)
            self._retired_inputs.pop(run_id, None)
            self._run_secret_gap_listeners.pop(run_id, None)
            self._proxy_secret_captures = {
                key: capture for key, capture in self._proxy_secret_captures.items()
                if capture.parent_run_id != run_id
            }

    @_notifies_run_secret_observer
    def observe_proxy_secret_capture(
        self, parent_run_id: str, worker_run_id: str, record: Record
    ) -> None:
        """Index a trusted proxy's raw, durably saved capture before it is discarded."""
        transaction_id = record.get("transaction_id")
        with self._track_first_gap(parent_run_id, GapProducer.PROXY_CAPTURE, parent_id=True):
            index = self._run_secret_indices.setdefault(parent_run_id, _RunSecretIndex())
            if (
                not isinstance(transaction_id, str) or not transaction_id
                or not worker_run_id or not parent_run_id
                or (binding := self._worker_bindings.get(worker_run_id)) is not None
                and binding[0] != parent_run_id
                or (worker_run_id, transaction_id) in self._proxy_secret_captures
            ):
                index.record_gap(CoverageGap.PROXY_IDENTITY_MISMATCH)
                return
            sink = self._durable_sink
            try:
                entry = sink.get(
                    run_id=parent_run_id, worker_run_id=worker_run_id,
                    transaction_id=transaction_id,
                ) if sink is not None else None
                request = record["request"]
                response = record["response"]
                execution = record["execution"]
                digest = execution["proxy_request_sha256"]
                status = response["status"] if response is not None else None
                response_body = response.get("body") if isinstance(response, dict) else None
                response_text = (
                    response_body.get("text") if isinstance(response_body, dict) else None
                )
                response_hmac = (
                    hmac.digest(index.key, response_text.encode("utf-8"), "sha256")
                    if isinstance(response_text, str)
                    and response_body.get("state") == "captured"
                    and response_body.get("truncated") is False
                    else None
                )
                projected_response = (
                    redact_traffic_record(
                        record,
                        max_body_bytes=getattr(sink, "_max_body_bytes", None),
                        extra_secrets=self._current_extra_secrets(),
                    ).get("response")
                    if sink is not None else None
                )
                try:
                    proxy_sent_at = datetime.fromisoformat(execution["sent_at"])
                    if proxy_sent_at.tzinfo is None:
                        proxy_sent_at = None
                except (KeyError, TypeError, ValueError):
                    proxy_sent_at = None
                if (
                    entry is None or entry.source != "proxy"
                    or entry.method != request["method"]
                    or entry.url != request["url"]
                    or entry.status_code != status
                    or json.dumps(
                        entry.record.get("response"), sort_keys=True, ensure_ascii=False
                    ) != json.dumps(
                        projected_response, sort_keys=True, ensure_ascii=False
                    )
                    or entry.record["execution"]["proxy_request_sha256"] != digest
                    or (entry.record.get("execution") or {}).get("sent_at")
                    != execution.get("sent_at")
                    or not isinstance(digest, str) or len(digest) != 64
                ):
                    index.record_gap(CoverageGap.PROXY_IDENTITY_MISMATCH)
                    return
                self._queue_secret_forms(parent_run_id, index.add(record))
                request_partial = (
                    request.get("body", {}).get("truncated") is not False
                    or "\ufffd" in str(request.get("body", {}).get("text", ""))
                )
                response_partial = response is not None and (
                    execution.get("error") is not None
                    or response.get("body", {}).get("truncated") is not False
                    or "\ufffd" in str(response.get("body", {}).get("text", ""))
                )
                # When upstream connect/timeout fails before any response is captured
                # (response is None with an execution error), HttpForwardProxy returns a
                # synthetic 502/504 and forwards zero upstream bytes to the client, while
                # the full request was already harvested above. Still fail closed if a
                # response is missing without an error.
                unexplained_missing_response = (
                    response is None and execution.get("error") is None
                )
                if request_partial or response_partial or unexplained_missing_response:
                    index.record_gap(CoverageGap.PROXY_CAPTURE_PARTIAL)
                self._proxy_secret_captures[(worker_run_id, transaction_id)] = (
                    _ProxySecretCapture(
                        parent_run_id, request["method"], request["url"],
                        digest, status, response_hmac,
                        hmac.digest(
                            index.key,
                            json.dumps(
                                entry.record.get("response"), sort_keys=True,
                                ensure_ascii=False,
                            ).encode("utf-8"),
                            "sha256",
                        ),
                        proxy_sent_at,
                    )
                )
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError, UnicodeError):
                index.record_gap(CoverageGap.PROXY_IDENTITY_MISMATCH)

    def matches_proxy_response(
        self, worker_run_id: str, transaction_id: str,
        record: Record, approved_at: datetime,
    ) -> bool:
        """Privately compare sender response with raw proxy ingress and approval order."""
        with self._lock:
            binding = self._worker_bindings.get(worker_run_id)
            if binding is None or approved_at.tzinfo is None:
                return False
            capture = self._proxy_secret_captures.get((worker_run_id, transaction_id))
            index = self._run_secret_indices.get(binding[0])
            if capture is None or index is None or not index.complete:
                return False
            response = record.get("response") or {}
            body = response.get("body") or {}
            text = body.get("text")
            execution = record.get("execution") or {}
            request = record.get("request") or {}
            sink = self._durable_sink
            try:
                entry = sink.get(
                    run_id=binding[0], worker_run_id=worker_run_id,
                    transaction_id=transaction_id,
                ) if sink is not None else None
                actual_sent = capture.proxy_sent_at
                return bool(
                    capture.parent_run_id == binding[0]
                    and capture.method == request.get("method")
                    and capture.url == request.get("url")
                    and capture.request_sha256 == execution.get("prepared_request_sha256")
                    and capture.status == response.get("status") == 200
                    and capture.response_body_hmac is not None
                    and isinstance(text, str)
                    and body.get("state") == "captured"
                    and body.get("truncated") is False
                    and hmac.compare_digest(
                        capture.response_body_hmac,
                        hmac.digest(index.key, text.encode("utf-8"), "sha256"),
                    )
                    and actual_sent is not None
                    and approved_at <= actual_sent <= datetime.now(UTC)
                    and entry is not None and entry.source == "proxy"
                    and entry.status_code == capture.status
                    and hmac.compare_digest(
                        capture.durable_response_hmac,
                        hmac.digest(
                            index.key,
                            json.dumps(
                                entry.record.get("response"), sort_keys=True,
                                ensure_ascii=False,
                            ).encode("utf-8"),
                            "sha256",
                        ),
                    )
                    and datetime.fromisoformat(
                        (entry.record.get("execution") or {})["sent_at"]
                    ) == actual_sent
                )
            except (AttributeError, KeyError, TypeError, ValueError, UnicodeError):
                return False

    @_notifies_run_secret_observer
    def register_run_secrets(self, worker_run_id: str, *secrets: str) -> None:
        """Fingerprint browser-login credentials without retaining raw values or adding captures."""
        with self._track_first_gap(worker_run_id, GapProducer.SECRET_REGISTRATION) as run_id:
            index = self._run_secret_indices.get(run_id)
            if index is None:
                index = _RunSecretIndex()
                self._run_secret_indices[run_id] = index
            try:
                if any(not isinstance(secret, str) or not secret for secret in secrets):
                    raise ValueError("run secret must be a nonempty string")
                self._queue_secret_forms(run_id, index.add_values(secrets))
            except (TypeError, ValueError, RecursionError, UnicodeError):
                index.record_gap(CoverageGap.INVALID_SECRET)

    def mark_run_secret_coverage_incomplete(
        self, worker_run_id: str, reason: CoverageGap = CoverageGap.PRODUCER_UNATTESTED,
        *, producer: GapProducer = GapProducer.UNSPECIFIED,
    ) -> None:
        """Fail closed when a producer cannot attest its raw credential-bearing data.

        `producer` only names the caller's category in the first-gap diagnostic event."""
        reason = CoverageGap(reason)
        with self._track_first_gap(worker_run_id, producer) as run_id:
            index = self._run_secret_indices.get(run_id)
            if index is None:
                index = _RunSecretIndex()
                self._run_secret_indices[run_id] = index
            index.record_gap(reason)

    def cookie_run_id(self, worker_run_id: str) -> str:
        """Resolve a worker to its planner run for explicit cookie sessions."""
        with self._lock:
            binding = self._worker_bindings.get(worker_run_id)
            return binding[0] if binding is not None else worker_run_id

    @contextmanager
    def worker_binding(
        self,
        worker_run_id: str,
        run_id: str,
        intent_id: str = "",
        scope_check: ScopeCheck | None = None,
    ) -> Iterator[None]:
        """블록 실행 동안 워커 상관관계를 바인딩하고 종료 시 해제한다."""
        self.bind_worker(worker_run_id, run_id, intent_id, scope_check)
        try:
            yield
        finally:
            self.unbind_worker(worker_run_id)

    @_notifies_run_secret_observer
    def add(
        self,
        run_id: str,
        record: Record,
        *,
        secret_capture_provenance: Literal[
            "raw", "sanitized", "unattested", "pre_attested"
        ] = "raw",
        raw_request_body: bytes | None = None,
    ) -> None:
        if REFERENCE_KEY in record:
            raise ValueError("'reference' provenance is written by code only, not by captures")
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a nonempty string")
        with self._track_first_gap(run_id, GapProducer.TOOL_CAPTURE) as parent_run_id:
            if secret_capture_provenance not in {"raw", "sanitized", "unattested", "pre_attested"}:
                raise ValueError("invalid secret capture provenance")
            if raw_request_body is not None and not isinstance(raw_request_body, bytes):
                raise TypeError("raw_request_body must be bytes")
            transaction_id = record["transaction_id"]
            if not isinstance(transaction_id, str) or not transaction_id.strip():
                raise ValueError("transaction_id must be a nonempty string")
            if transaction_id in self._runs.get(run_id, {}):
                raise ValueError(f"duplicate transaction_id in run {run_id!r}: {transaction_id!r}")
            sink = self._durable_sink
            already_proxied = False
            if sink is not None:
                binding = self._worker_bindings.get(run_id)
                if binding is not None:
                    durable_run_id, durable_intent_id = binding
                    durable_worker_run_id = run_id
                else:
                    durable_run_id = run_id
                    durable_intent_id = str(record.get("intent_id") or "")
                    durable_worker_run_id = str(record.get("worker_run_id") or run_id)

                get_fn = getattr(sink, "get", None)
                if callable(get_fn):
                    existing = get_fn(
                        run_id=durable_run_id,
                        worker_run_id=durable_worker_run_id,
                        transaction_id=transaction_id,
                    )
                    if existing is not None and getattr(existing, "source", None) == "proxy":
                        already_proxied = True

                if not already_proxied:
                    sink.append(
                        run_id=durable_run_id,
                        intent_id=durable_intent_id,
                        worker_run_id=durable_worker_run_id,
                        record=record,
                        source="tool",
                        context_scope=run_id,
                    )
            self._runs.setdefault(run_id, {})[transaction_id] = record
            if raw_request_body is not None:
                self._raw_request_bodies.setdefault(run_id, {})[transaction_id] = raw_request_body
            index = self._run_secret_indices.get(parent_run_id)
            if index is None:
                index = _RunSecretIndex()
                self._run_secret_indices[parent_run_id] = index
            proxy_capture = self._proxy_secret_captures.get((run_id, transaction_id))
            # "pre_attested": the producer already registered secrets from its raw source, so
            # this sanitized copy is counted as a capture but neither indexed nor a gap.
            pre_attested = secret_capture_provenance == "pre_attested"
            if already_proxied and proxy_capture is not None:
                if not pre_attested:
                    try:
                        self._queue_secret_forms(
                            parent_run_id,
                            index.add_values(harvest_record_secrets((record,), min_length=4)),
                        )
                    except (TypeError, ValueError, RecursionError, UnicodeError):
                        index.record_gap(CoverageGap.HARVEST_ERROR)
                request = record.get("request") or {}
                response = record.get("response")
                execution = record.get("execution") or {}
                proxy_matches = (
                    proxy_capture.parent_run_id == parent_run_id
                    and proxy_capture.method == request.get("method")
                    and proxy_capture.url == request.get("url")
                    and proxy_capture.request_sha256 == execution.get("prepared_request_sha256")
                    and proxy_capture.status == (
                        response.get("status") if isinstance(response, dict) else None
                    )
                )
            elif pre_attested:
                index.capture_count += 1
                proxy_matches = False
            else:
                self._queue_secret_forms(parent_run_id, index.add(record))
                proxy_matches = False
            if already_proxied and not proxy_matches:
                # The proxy captured the actual wire request first. This tool record
                # can lack proxy-visible credentials, including injected auth headers.
                index.record_gap(CoverageGap.PROXY_IDENTITY_MISMATCH)
            # Sanitized and unattested records also cannot certify raw secrets.
            if secret_capture_provenance == "sanitized":
                index.record_gap(CoverageGap.CAPTURE_SANITIZED)
            elif secret_capture_provenance == "unattested":
                index.record_gap(CoverageGap.CAPTURE_UNATTESTED)
            first_worker, multiple = self._run_capture_workers.get(parent_run_id, (run_id, False))
            self._run_capture_workers[parent_run_id] = (
                first_worker, multiple or first_worker != run_id
            )
            self._run_capture_ids.setdefault(parent_run_id, set()).add(run_id)
            if secret_capture_provenance != "raw":
                self._nonraw_input_ids.setdefault(run_id, set()).add(transaction_id)
            if sink is not None and durable_worker_run_id == run_id and (
                not already_proxied or proxy_matches
            ):
                self._durable_input_ids.setdefault(run_id, set()).add(transaction_id)

    def get(self, run_id: str, transaction_id: str) -> Record | None:
        with self._lock:
            return self._runs.get(run_id, {}).get(transaction_id)

    def ingest_proxy_transaction(self, run_id: str, transaction_id: str) -> bool:
        """Promote an already-persisted proxy capture into this worker's in-memory store.

        Allows `report_finding` and `app_summary` to bind quotes and build snapshots
        against proxy-recorded HTTP requests (such as `code_sandbox` traffic) without
        writing a duplicate row to the durable traffic store.
        """
        if not run_id or not transaction_id:
            return False
        with self._lock:
            existing = self._runs.get(run_id, {}).get(transaction_id)
            if existing is not None:
                return True
            sink = self._durable_sink
            binding = self._worker_bindings.get(run_id)
        if sink is None:
            return False
        parent_run_id = binding[0] if binding is not None else run_id
        try:
            entry = sink.get(parent_run_id, run_id, transaction_id)
        except Exception:
            return False
        if entry is None or entry.source != "proxy" or not isinstance(entry.record, dict):
            return False
        with self._lock:
            self._runs.setdefault(run_id, {}).setdefault(
                transaction_id, deepcopy(dict(entry.record)),
            )
        return True

    def raw_request_body(self, run_id: str, transaction_id: str) -> bytes | None:
        """Return private bytes only for a local capture, never a prior-worker reference."""
        with self._lock:
            return self._raw_request_bodies.get(run_id, {}).get(transaction_id)

    def pin_observed_post(
        self, source_worker_id: str, source_call_id: str, *,
        verifier_intent_id: str = "", source_sha256: str,
        b_pre_id: str, b_post_id: str, b_final_id: str,
        auth: Any, gate: Any, b_context_id: str, b_object_id: str,
        b_object_url: str, b_object_pointer: str,
        b_restore_id: str = "",
        ttl: timedelta = timedelta(minutes=5),
    ) -> None:
        """Trusted operator pins exactly one attested source before worker teardown."""
        from base_harness.tools.builtin.bola.provenance import attested_capture

        if not all((b_context_id, b_object_id, b_object_url, b_object_pointer)):
            raise ValueError("B state needs exact trusted identity and URL")

        if not timedelta(0) < ttl <= timedelta(minutes=5):
            raise ValueError("invalid capsule lifetime")
        binding = self.get_worker_binding(source_worker_id)
        if binding is None or (verifier_intent_id and binding[1] == verifier_intent_id):
            raise ValueError("source and verifier require different bound intents")
        parent = binding[0]
        ids = (b_pre_id, source_call_id, b_post_id, b_restore_id, b_final_id)
        ids = tuple(item for item in ids if item)
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate capsule evidence ID")
        records = {item: self.get(source_worker_id, item) for item in ids}
        raw = self.raw_request_body(source_worker_id, source_call_id)
        b_restore_raw = (
            self.raw_request_body(source_worker_id, b_restore_id) if b_restore_id else None
        )
        source = records[source_call_id]
        receipts = gate.receipts(source_worker_id, source_call_id)
        grant = gate.grant_for(source_worker_id, source_call_id)
        order = self.ids(source_worker_id)
        try:
            b_state_valid = auth.object_access(b_context_id, b_object_id) == "owner"
            for item in (b_pre_id, b_post_id, b_final_id):
                record = records[item]
                request = record["request"]
                body = record["response"]["body"]
                if (
                    request.get("method") != "GET"
                    or request.get("auth_context_id") != b_context_id
                    or request.get("url") != b_object_url
                    or body.get("state") != "captured"
                    or body.get("truncated") is not False
                    or str(resolve_pointer(json.loads(body["text"]), b_object_pointer))
                    != b_object_id
                ):
                    b_state_valid = False
                    break
        except (AttributeError, KeyError, PointerError, TypeError, ValueError):
            b_state_valid = False
        if (
            not b_state_valid
            or grant is not None and (
                grant.auth_context_id != b_context_id
                or grant.principal_id != auth.principal_id(b_context_id)
            )
            or source is None or raw is None or not receipts[0] or not receipts[1]
            or grant is None or grant.purpose != "source"
            or source["request"].get("method") != "POST"
            or grant.body_sha256 != hashlib.sha256(raw).hexdigest()
            or grant.request_sha256 != source["execution"].get("prepared_request_sha256")
            or receipts[0][0] != grant.request_sha256
            or receipts[1][0] != grant.request_sha256
            or receipts[0][1] != source["execution"].get("auth_snapshot_id")
            or (b_restore_id and b_restore_raw is None)
            or source_sha256 != hashlib.sha256(json.dumps(
                source, sort_keys=True, ensure_ascii=False, separators=(",", ":")
            ).encode()).hexdigest()
            or any(record is None or not attested_capture(
                self, auth, source_worker_id, record
            ) for record in records.values())
            or not (order.index(b_pre_id) < order.index(source_call_id)
                    < order.index(b_post_id) < order.index(b_final_id))
            or (b_restore_id and not (
                order.index(b_post_id) < order.index(b_restore_id) < order.index(b_final_id)
            ))
        ):
            raise ValueError("source POST or bounded B evidence is not attested")
        with self._lock:
            if parent in self._pinned_observed_posts:
                raise ValueError("one pinned source POST per planner run")
            self._pinned_observed_posts[parent] = PinnedObservedPost(
                parent, source_worker_id, source_call_id, grant.candidate_id,
                verifier_intent_id,
                source_sha256, datetime.now(UTC) + ttl,
                deepcopy(source), bytes(raw),
                {item: deepcopy(records[item]) for item in ids if item != source_call_id},
                receipts, ids,
                b_context_id, b_object_id, b_object_url, b_object_pointer,
                hashlib.sha256(b_restore_raw).hexdigest() if b_restore_raw else "",
            )

    def designate_pinned_observed_post(
        self, verifier_worker_id: str, candidate_id: str
    ) -> bool:
        """Bind a pending capsule to the planner-selected candidate's verifier intent."""
        with self._lock:
            binding = self._worker_bindings.get(verifier_worker_id)
            if binding is None:
                return False
            capsule = self._pinned_observed_posts.get(binding[0])
            if (
                capsule is None or capsule.candidate_id != candidate_id
                or not candidate_id or capsule.verifier_intent_id
                or capsule.source_worker_id == verifier_worker_id
                or datetime.now(UTC) >= capsule.expires_at
            ):
                return False
            self._pinned_observed_posts[binding[0]] = replace(
                capsule, verifier_intent_id=binding[1]
            )
            return True

    def pinned_observed_post(self, verifier_worker_id: str) -> PinnedObservedPost | None:
        """Release only to the single designated verifier intent in the same run."""
        with self._lock:
            binding = self._worker_bindings.get(verifier_worker_id)
            if binding is None:
                return None
            capsule = self._pinned_observed_posts.get(binding[0])
            if capsule is None:
                return None
            if datetime.now(UTC) >= capsule.expires_at:
                self._pinned_observed_posts.pop(binding[0], None)
                self._pinned_observed_claims.pop(binding[0], None)
                return None
            if binding[1] != capsule.verifier_intent_id:
                return None
            claimed = self._pinned_observed_claims.get(binding[0])
            if claimed is not None and claimed != verifier_worker_id:
                return None
            self._pinned_observed_claims[binding[0]] = verifier_worker_id
            return deepcopy(capsule)

    def ids(self, run_id: str) -> list[str]:
        with self._lock:
            return list(self._runs.get(run_id, {}))

    def record(self, run_id: str, transaction_id: str) -> Record | None:
        """Masked copy of one of this run's own captures (never a cross-worker reference)."""
        extra_secrets = self._current_extra_secrets()
        with self._lock:
            record = self._runs.get(run_id, {}).get(transaction_id)
        if record is None:
            return None
        return public_transaction(record, run_id, extra_secrets=extra_secrets)

    def records(self, run_id: str) -> dict[str, Record]:
        """실행의 마스킹된 트랜잭션 사본을 반환한다."""
        extra_secrets = self._current_extra_secrets()
        with self._lock:
            return {
                transaction_id: public_transaction(record, run_id, extra_secrets=extra_secrets)
                for transaction_id, record in self._runs.get(run_id, {}).items()
            }

    def export(self, run_id: str, path: Path) -> int:
        """마스킹한 레코드를 JSONL로 쓰고 개수를 반환한다. 기록이 없어도 빈 파일을 만든다."""
        extra_secrets = self._current_extra_secrets()
        with self._lock:
            records = list(self._runs.get(run_id, {}).values())
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as file:
            for record in records:
                safe = public_transaction(record, run_id, extra_secrets=extra_secrets)
                file.write(json.dumps(safe, ensure_ascii=False) + "\n")
        return len(records)

    def discard(self, run_id: str) -> None:
        """끝난 실행의 레코드를 메모리에서 지운다."""
        with self._lock:
            for parent, claimant in tuple(self._pinned_observed_claims.items()):
                if claimant == run_id:
                    self._pinned_observed_claims.pop(parent, None)
                    self._pinned_observed_posts.pop(parent, None)
            binding = self._worker_bindings.get(run_id)
            if binding is not None:
                self._retire_inputs(binding[0], run_id)
            elif self._runs.get(run_id):
                # Keep this loss visible even if the ID is later rebound and captures again.
                for parent, captures in self._run_capture_ids.items():
                    if parent != run_id and run_id in captures:
                        self._retired_inputs.setdefault(parent, {})[run_id] = (
                            RetiredWorkerInputs(None, None)
                        )
            self._nonraw_input_ids.pop(run_id, None)
            self._durable_input_ids.pop(run_id, None)
            self._runs.pop(run_id, None)
            self._raw_request_bodies.pop(run_id, None)
            binding = self._worker_bindings.pop(run_id, None)
            self._worker_scopes.pop(run_id, None)
            if binding is None:
                self._pinned_observed_posts.pop(run_id, None)
                self._pinned_observed_claims.pop(run_id, None)
                self._run_capture_workers.pop(run_id, None)
                self._run_capture_ids.pop(run_id, None)
                self._retired_inputs.pop(run_id, None)
                self._run_secret_indices.pop(run_id, None)
                self._run_secret_gap_listeners.pop(run_id, None)
            self._references.pop(run_id, None)
            self._read_calls.pop(run_id, None)
            self._persisted_references = {
                key for key in self._persisted_references if key[0] != run_id
            }
        self.cookie_sessions.discard(run_id)

    # ------------------------------------------------------------------ 교차 워커 참조

    def note_read_call(self, worker_run_id: str, call_id: str, transaction_id: str) -> None:
        """Record that a read-only tool call (http_extract) read one stored transaction.

        A finding that cites the read call instead of the transaction it read can then be
        bound to that transaction by the host. The call sent no request and captured nothing.
        """
        if call_id and transaction_id and call_id != transaction_id:
            with self._lock:
                self._read_calls.setdefault(worker_run_id, {})[call_id] = transaction_id

    def read_call_transaction(self, worker_run_id: str, call_id: str) -> str | None:
        """The transaction a recorded read call of this worker read, if any."""
        with self._lock:
            return self._read_calls.get(worker_run_id, {}).get(call_id)

    def get_reference(self, worker_run_id: str, transaction_id: str) -> Record | None:
        """이 워커가 이미 읽은 참조 레코드(마스킹 사본). 영구 저장소를 조회하지 않는다."""
        with self._lock:
            return self._references.get(worker_run_id, {}).get(transaction_id)

    def resolve_reference(
        self,
        worker_run_id: str,
        transaction_id: str,
        source_worker_run_id: str | None = None,
    ) -> tuple[Record | None, str]:
        """워커 로컬에 없는 트랜잭션을 **같은 실행**의 영구 트래픽에서 읽기 전용으로 찾는다.

        run_id와 범위 검사는 `bind_worker`의 코드 측 바인딩에서만 오며 도구 인자는 선택자
        (`source_worker_run_id`)뿐이다. 성공하면 `reference` 출처 정보가 코드로 기록된
        마스킹 사본을 돌려주고 워커별로 캐시한다(재조회 없음). 실패하면 `(None, 사유)`.
        """
        with self._lock:
            cached = self._references.get(worker_run_id, {}).get(transaction_id)
            binding = self._worker_bindings.get(worker_run_id)
            scope_check = self._worker_scopes.get(worker_run_id)
            sink = self._durable_sink
        if cached is not None:
            cached_source = cached[REFERENCE_KEY]["source_worker_run_id"]
            if source_worker_run_id is not None and source_worker_run_id != cached_source:
                return None, (
                    f"transaction_id {transaction_id!r} was already referenced from worker "
                    f"{mask_text(cached_source)}; it cannot be re-pointed to another worker"
                )
            return cached, ""
        if binding is None or sink is None:
            return None, (
                f"unknown transaction_id {transaction_id!r} "
                "(no earlier-round traffic is available to this worker)"
            )
        if scope_check is None:
            return None, (
                f"unknown transaction_id {transaction_id!r} "
                "(cross-worker reads are unavailable: no objective scope is bound)"
            )
        run_id, intent_id = binding
        if source_worker_run_id is not None and source_worker_run_id == worker_run_id:
            return None, "source_worker_run_id is this worker; read its own transactions directly"

        try:
            if source_worker_run_id is not None:
                found = sink.get(
                    run_id=run_id,
                    worker_run_id=source_worker_run_id,
                    transaction_id=transaction_id,
                )
                candidates = [found] if found is not None else []
            else:
                candidates = list(
                    sink.search(run_id=run_id, transaction_id=transaction_id, limit=_MAX_CANDIDATES)
                )
        except (ValueError, OSError, RuntimeError) as exc:
            return None, f"durable traffic lookup failed: {mask_text(str(exc))}"
        candidates = [
            c
            for c in candidates
            if getattr(c, "source", "") != REFERENCE_SOURCE and c.worker_run_id != worker_run_id
        ]
        if not candidates:
            return None, f"unknown transaction_id {transaction_id!r}"
        if len(candidates) > 1:
            listing = ", ".join(
                f"{mask_text(c.worker_run_id)} (intent {mask_text(c.intent_id)})"
                for c in candidates
            )
            return None, (
                f"ambiguous transaction_id {transaction_id!r}: captured by several earlier "
                f"workers in this run [{listing}]; pass source_worker_run_id to choose one"
            )
        entry = candidates[0]
        source_record = mask_record(dict(entry.record))
        request = source_record.get("request")
        url = str(request.get("url", "")) if isinstance(request, dict) else ""
        allowed, detail = scope_check(url)
        if not allowed:
            return None, (
                f"source transaction {transaction_id!r} is outside this run's objective scope; "
                f"{mask_text(detail)}"
            )
        reference = dict(source_record)
        reference["run_id"] = worker_run_id
        reference["transaction_id"] = transaction_id
        reference[REFERENCE_KEY] = {
            "kind": "read_only_reference",
            "source_worker_run_id": entry.worker_run_id,
            "source_intent_id": entry.intent_id,
            "source_transaction_id": entry.transaction_id,
            "note": "read-only reference to an earlier capture; no request was sent",
        }
        with self._lock:
            self._references.setdefault(worker_run_id, {})[transaction_id] = reference
        return reference, ""

    def persist_reference(self, worker_run_id: str, transaction_id: str) -> str:
        """읽은 참조를 이 워커 소속 `source='reference'` 영구 항목으로 남긴다(멱등).

        Reporter가 출처(같은 실행·범위 안·동일 마스킹 요청/응답)를 검증한 뒤 증거로 묶는다.
        성공하면 빈 문자열, 실패하면 사유.
        """
        with self._lock:
            reference = self._references.get(worker_run_id, {}).get(transaction_id)
            binding = self._worker_bindings.get(worker_run_id)
            sink = self._durable_sink
            if reference is None or binding is None or sink is None:
                return f"no referenced transaction {transaction_id!r} to persist"
            run_id, intent_id = binding
            if (worker_run_id, transaction_id) in self._persisted_references:
                return ""
        try:
            sink.append(
                run_id=run_id,
                intent_id=intent_id,
                worker_run_id=worker_run_id,
                record=reference,
                source=REFERENCE_SOURCE,
                context_scope=worker_run_id,
            )
        except (ValueError, OSError, RuntimeError) as exc:
            return f"could not persist reference: {mask_text(str(exc))}"
        with self._lock:
            self._persisted_references.add((worker_run_id, transaction_id))
        return ""


@dataclass(frozen=True, slots=True)
class SecretCoverage:
    """Run-wide coverage only. A worker's local capture completeness is separate."""

    verified: bool
    index_present: bool
    reason: Literal["", "index_gap", "count_failed", "count_mismatch"]


__all__ = [
    "MASK",
    "PointerError",
    "REFERENCE_KEY",
    "REFERENCE_SOURCE",
    "Record",
    "ScopeCheck",
    "SCHEMA_VERSION",
    "SecretCoverage",
    "TIMING_DEFINITION",
    "TransactionStore",
    "mask_record",
    "resolve_pointer",
]
