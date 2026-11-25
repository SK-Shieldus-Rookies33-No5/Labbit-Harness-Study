"""PLAN-002: 같은 실행의 이전 워커 트랜잭션을 읽기 전용 참조로 읽고 증거로 묶는 경로를 검증한다."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.config import ToolLimits
from base_harness.report.reporter import EvidenceBindingSpec, TrafficReporter, url_in_scope
from base_harness.run_db import NAME, RunDB
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.traffic import TrafficStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RevalidationStatus,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    ToolContext,
    ToolOutput,
    ToolSpec,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    freeze_mapping,
)

RUN = "run-1"
SCOPE = ScopeSpec(allowed_hosts=("127.0.0.1:18080",))
BODY = '{"users":[{"id":7,"name":"alice-secret-name"}]}'


def _respond(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=BODY, headers={"content-type": "application/json"})


class Env:
    def __init__(self, scope: ScopeSpec | None = SCOPE) -> None:
        self.traffic = TrafficStore(":memory:")
        self.calls = {"get": 0, "search": 0}
        self.scope = scope
        self.store = TransactionStore(durable_sink=self._counting())
        self.tools: dict[str, ToolSpec] = {
            t.name: t
            for t in default_tools(
                self.store, ToolLimits(), transport=httpx.MockTransport(_respond)
            )
        }

    def _counting(self) -> Any:
        env, real = self, self.traffic

        class Sink:
            def append(self, **kw: Any) -> Any:
                return real.append(**kw)

            def get(self, *a: Any, **kw: Any) -> Any:
                env.calls["get"] += 1
                return real.get(*a, **kw)

            def search(self, **kw: Any) -> Any:
                env.calls["search"] += 1
                return real.search(**kw)

        return Sink()

    def check(self) -> Any:
        scope = self.scope
        return (lambda url: url_in_scope(url, scope)) if scope is not None else None

    def worker(
        self, worker_id: str, intent: str, *, run: str = RUN, scope: bool = True
    ) -> Any:
        return self.store.worker_binding(worker_id, run, intent, self.check() if scope else None)

    def call(self, worker_id: str, tool: str, call_id: str, **args: Any) -> ToolOutput:
        out = self.tools[tool].handler(args, ToolContext(worker_id, call_id, timeout_s=1.0))
        assert isinstance(out, ToolOutput)
        return out

    def capture(self, worker_id: str, intent: str, call_id: str, url: str, **kw: Any) -> None:
        """워커 하나를 실행해 요청 1건을 캡처하고 워커 저장소를 버린다."""
        with self.worker(worker_id, intent, **kw):
            out = self.call(worker_id, "http_request", call_id, url=url)
            assert not out.is_error
        self.store.discard(worker_id)


URL = "http://127.0.0.1:18080/api/users"


@pytest.mark.parametrize("kind", ["issued", "anonymous", "raw", "malformed"])
def test_reference_copy_preserves_only_issued_context_and_retries(kind, monkeypatch):
    env = Env()
    request = {"url": URL}
    if kind != "anonymous":
        request["auth_context_id"] = "source-context"
    with env.worker("wA", "intent-a"):
        env.store.add("wA", {"transaction_id": "tx", "request": request})
    with env.worker("wB", "intent-b"):
        ref, error = env.store.resolve_reference("wB", "tx")
        assert ref and not error
        if kind == "raw":
            ref["request"]["auth_context_id"] = "raw"
            ref["request"]["context_ref"] = "cr1-" + "0" * 32
        elif kind == "malformed":
            ref["request"]["context_ref"] = "malformed"
        scopes = []

        def fail(**kwargs):
            scopes.append(kwargs["context_scope"])
            raise RuntimeError("write failed")

        with monkeypatch.context() as patch:
            patch.setattr(env.traffic, "append", fail)
            assert "write failed" in env.store.persist_reference("wB", "tx")
        assert scopes == ["wB"] and env.traffic.get(RUN, "wB", "tx") is None
        assert env.store.persist_reference("wB", "tx") == ""
        assert env.store.persist_reference("wB", "tx") == ""
    [copy] = env.traffic.search(run_id=RUN, worker_run_id="wB")
    saved = copy.record["request"]
    if kind == "issued":
        assert saved == env.traffic.get(RUN, "wA", "tx").record["request"]
        assert saved["auth_context_id"] == "[masked]" and saved["context_ref"].startswith("cr1-")
        assert not TrafficReporter(env.traffic)._reference_provenance_error(copy, _result("wB"))
    elif kind == "anonymous":
        assert "auth_context_id" not in saved and "context_ref" not in saved
    else:
        assert saved["auth_context_id"] == "[masked]" and "context_ref" not in saved


def test_cross_worker_read_after_source_store_discard() -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    assert env.store.ids("wA") == []  # 원본 워커 저장소는 버려졌다
    with env.worker("wB", "intent-b"):
        out = env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        assert not out.is_error
        assert "read-only reference" in out.content and "NO HTTP request was sent" in out.content
        assert "source_worker_run_id=wA" in out.content
        assert "intent_id=intent-a" in out.content and "transaction_id=call-1" in out.content
        assert out.content.rstrip().endswith("200 OK")
        out = env.call(
            "wB", "http_extract", "x2", transaction_id="call-1", part="json", pointer="/users/0/id"
        )
        assert out.content.rstrip().endswith("7")


def test_compare_labels_references() -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    with env.worker("wB", "intent-b"):
        assert not env.call("wB", "http_request", "own", url=URL).is_error
        out = env.call(
            "wB", "http_compare", "cmp", baseline_id="call-1", test_id="own"
        )
        assert not out.is_error
        assert out.content.startswith("baseline: [read-only reference")
        assert "test: [read-only" not in out.content
        assert "body: identical" in out.content


def test_cross_run_id_is_not_resolvable() -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL, run="other-run")
    with env.worker("wB", "intent-b", run=RUN):
        out = env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        assert out.is_error and "unknown transaction_id" in out.content
        # run_id는 인자로 바꿀 수 없다: 스키마가 추가 인자를 거부한다.
        schema = env.tools["http_extract"].parameters
        assert schema["additionalProperties"] is False and "run_id" not in schema["properties"]


def test_out_of_scope_source_rejected() -> None:
    env = Env(scope=ScopeSpec(allowed_hosts=("127.0.0.1:18080",)))
    with env.worker("wA", "intent-a", scope=False):
        env.call("wA", "http_request", "call-1", url="http://127.0.0.1:19999/secret")
    env.store.discard("wA")
    with env.worker("wB", "intent-b"):
        out = env.call("wB", "http_extract", "x1", transaction_id="call-1", part="body")
        assert out.is_error and "outside this run's objective scope" in out.content
        assert "alice" not in out.content


def test_unscoped_worker_binding_fails_closed() -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    with env.worker("wB", "intent-b", scope=False):
        out = env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        assert out.is_error and "no objective scope is bound" in out.content


def test_ambiguous_id_needs_selector() -> None:
    env = Env()
    env.capture("wA1", "intent-a1", "call-1", URL)
    env.capture("wA2", "intent-a2", "call-1", URL + "?v=2")
    with env.worker("wB", "intent-b"):
        out = env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        assert out.is_error and "ambiguous" in out.content
        assert "wA1" in out.content and "wA2" in out.content
        ok = env.call(
            "wB",
            "http_extract",
            "x2",
            transaction_id="call-1",
            part="status",
            source_worker_run_id="wA2",
        )
        assert not ok.is_error and "source_worker_run_id=wA2" in ok.content
        # 자기 자신을 출처로 지정하거나 존재하지 않는 출처는 거부
        bad = env.call(
            "wB",
            "http_extract",
            "x3",
            transaction_id="call-1",
            part="status",
            source_worker_run_id="nope",
        )
        assert bad.is_error


def test_repeated_reads_use_worker_cache() -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    with env.worker("wB", "intent-b"):
        env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        lookups = dict(env.calls)
        for i in range(5):
            out = env.call(
                "wB", "http_extract", f"y{i}", transaction_id="call-1", part="body", length=20
            )
            assert not out.is_error
        assert env.calls == lookups  # 영구 저장소 재조회 없음


def test_reference_is_not_captured_traffic() -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    with env.worker("wB", "intent-b"):
        env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        assert env.store.ids("wB") == []
        assert env.store.records("wB") == {}
        assert env.store.export("wB", Path("/dev/null")) == 0
        assert env.traffic.count(run_id=RUN, worker_run_id="wB") == 0
        assert env.traffic.count(run_id=RUN) == 1  # 원본 캡처 1건만
        # 같은 id의 신규 요청은 참조와 충돌하므로 전송 전에 거부
        dup = env.call("wB", "http_request", "call-1", url=URL)
        assert dup.is_error and "duplicate" in dup.content


def test_add_rejects_forged_reference_key() -> None:
    env = Env()
    record = {"transaction_id": "t", "request": {}, "response": None, "reference": {"x": 1}}
    with pytest.raises(ValueError, match="written by code"):
        env.store.add("wB", record)


# --------------------------------------------------------------------------- Reporter


def _result(worker_id: str, target: str = URL, *, run_id: str = RUN) -> EngineRunResult:
    finding = Finding(
        check="idor",
        verdict=Verdict.REVIEW,
        title="user list access requires review",
        target=target,
        rationale="r",
    )
    vuln = VulnerabilityRecord(
        vulnerability_id="vuln-1",
        run_id=run_id,
        intent_id="intent-b",
        worker_run_id=worker_id,
        finding=finding,
        status=VulnerabilityStatus.REVIEW,
        revalidation_status=RevalidationStatus.NOT_RUN,
    )
    return EngineRunResult(
        run_id=run_id,
        objective=ObjectiveSpec("o", scope=SCOPE, constraints=RunConstraints()),
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=ExplorationState(run_id=run_id, round_index=1),
        vulnerabilities=(vuln,),
        reports=freeze_mapping({}),
    )


def _finding_args(**evidence: Any) -> dict[str, Any]:
    return {
        "check": "idor",
        "verdict": "REVIEW",
        "title": "t",
        "target": URL,
        "rationale": "r",
        "evidence": [{"call_id": "call-1", **evidence}],
    }


def test_finding_in_later_worker_quotes_reference_and_reporter_binds(tmp_path: Path) -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    with env.worker("wB", "intent-b"):
        # 읽기 전에는 인용할 수 없다
        early = env.call("wB", "report_finding", "f0", **_finding_args(quote="alice-secret-name"))
        assert early.is_error
        env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        bad = env.call("wB", "report_finding", "f1", **_finding_args(quote="not-in-body"))
        assert bad.is_error and "quote not found" in bad.content
        definitive = env.call(
            "wB",
            "report_finding",
            "f-definitive",
            **{**_finding_args(quote="alice-secret-name"), "verdict": "FAIL"},
        )
        assert definitive.is_error and not definitive.findings
        assert "must use REVIEW" in definitive.content
        assert env.traffic.get(RUN, "wB", "call-1") is None
        ok = env.call("wB", "report_finding", "f2", **_finding_args(quote="alice-secret-name"))
        assert not ok.is_error and ok.findings and ok.findings[0].verdict is Verdict.REVIEW
    env.store.discard("wB")

    reporter = TrafficReporter(env.traffic)
    revision = reporter.verify_and_bind(
        _result("wB"),
        bindings_by_vulnerability={
            "vuln-1": [EvidenceBindingSpec(transaction_id="call-1", quote="alice-secret-name")]
        },
        auto_discover=False,
        out_dir=tmp_path,
    )
    assert [o.reason_code for o in revision.binding_outcomes] == ["BOUND"]
    snapshot = revision.added_snapshots[0]
    assert snapshot.worker_run_id == "wB"
    assert snapshot.masked_transaction["reference"]["source_worker_run_id"] == "wA"
    # 원본(A) 항목은 변하지 않았고 참조 항목은 source='reference'다.
    assert env.traffic.get(RUN, "wA", "call-1").source == "tool"
    assert env.traffic.get(RUN, "wB", "call-1").source == "reference"
    # 다른 워커의 취약점이 A의 원본 트랜잭션을 직접 지정하는 것은 여전히 거부된다.
    other = reporter.verify_and_bind(
        _result("wC"),
        bindings_by_vulnerability={"vuln-1": [EvidenceBindingSpec(transaction_id="call-1")]},
        auto_discover=False,
        out_dir=tmp_path / "other",
    )
    assert other.binding_outcomes[0].reason_code == "WORKER_SCOPE_MISMATCH"


def _forge(env: Env, **overrides: Any) -> None:
    source = env.traffic.get(RUN, "wA", "call-1")
    record = json.loads(json.dumps(dict(source.record)))
    record["run_id"] = "wB"
    record["reference"] = {
        "kind": "read_only_reference",
        "source_worker_run_id": "wA",
        "source_intent_id": "intent-a",
        "source_transaction_id": "call-1",
        **overrides.pop("provenance", {}),
    }
    for key, value in overrides.pop("record", {}).items():
        record[key] = value
    env.traffic.append(
        run_id=RUN,
        intent_id="intent-b",
        worker_run_id="wB",
        record=record,
        source=overrides.pop("source", "reference"),
    )


@pytest.mark.parametrize("tampered", [False, True])
def test_authenticated_reference_retains_only_original_context(tmp_path, tampered):
    env = Env()
    with env.worker("wA", "intent-a"):
        env.store.add("wA", {
            "transaction_id": "call-1", "run_id": "wA",
            "request": {"url": URL, "method": "GET", "auth_context_id": "fixture-name"},
            "response": {"status": 200},
        })
    source = env.traffic.get(RUN, "wA", "call-1").record
    assert source["request"]["auth_context_id"] == "[masked]"
    ref = source["request"]["context_ref"]
    if tampered:
        _forge(env, record={"request": {**source["request"], "context_ref": "cr1-" + "0" * 32}})
    else:
        with env.worker("wB", "intent-b"):
            copy, error = env.store.resolve_reference("wB", "call-1")
            assert copy is not None and not error
            assert not env.store.persist_reference("wB", "call-1")
        assert env.traffic.get(RUN, "wB", "call-1").record["request"]["context_ref"] == ref
    revision = TrafficReporter(env.traffic).verify_and_bind(
        _result("wB"), bindings_by_vulnerability={"vuln-1": [EvidenceBindingSpec("call-1")]},
        auto_discover=False, out_dir=tmp_path,
    )
    assert revision.binding_outcomes[0].reason_code == (
        "REFERENCE_PROVENANCE_INVALID" if tampered else "BOUND"
    )


def test_unbound_context_scope_matches_public_export(tmp_path):
    env = Env()
    env.store.add("scope-a", {
        "transaction_id": "t", "worker_run_id": "other-worker",
        "request": {"url": URL, "method": "GET", "auth_context_id": "fixture-name"},
    })
    env.store.export("scope-a", tmp_path / "transactions.jsonl")
    exported = json.loads((tmp_path / "transactions.jsonl").read_text())
    durable = env.traffic.get("scope-a", "other-worker", "t")
    assert durable.record["request"]["context_ref"] == exported["request"]["context_ref"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"provenance": {"source_worker_run_id": "ghost"}},  # 존재하지 않는 출처
        {"provenance": {"source_transaction_id": "call-9"}},
        {"provenance": {"source_intent_id": "intent-x"}},
        {"provenance": {"source_worker_run_id": "wB"}},  # 자기 자신
        {"source": "tool"},  # 참조 표기를 가진 일반 캡처
        {"record": {"response": {"status": 200, "reason": "OK", "headers": [], "body": {
            "state": "captured", "text": "tampered", "bytes": 8, "truncated": False}}}},
    ],
)
def test_fake_provenance_rejected(tmp_path: Path, overrides: dict[str, Any]) -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    _forge(env, **overrides)
    out = TrafficReporter(env.traffic).verify_and_bind(
        _result("wB"),
        bindings_by_vulnerability={"vuln-1": [EvidenceBindingSpec(transaction_id="call-1")]},
        auto_discover=False,
        out_dir=tmp_path,
    )
    assert [o.reason_code for o in out.binding_outcomes] == ["REFERENCE_PROVENANCE_INVALID"]
    assert out.added_snapshots == ()


def test_reference_source_out_of_scope_rejected_by_reporter(tmp_path: Path) -> None:
    env = Env()
    with env.worker("wA", "intent-a", scope=False):
        env.call("wA", "http_request", "call-1", url="http://127.0.0.1:19999/x")
    _forge(env)
    out = TrafficReporter(env.traffic).verify_and_bind(
        _result("wB", target="http://127.0.0.1:19999/x"),
        bindings_by_vulnerability={"vuln-1": [EvidenceBindingSpec(transaction_id="call-1")]},
        auto_discover=False,
        out_dir=tmp_path,
    )
    assert out.binding_outcomes[0].reason_code == "REFERENCE_PROVENANCE_INVALID"


def test_markdown_labels_reference_snapshot(tmp_path: Path) -> None:
    env = Env()
    env.capture("wA", "intent-a", "call-1", URL)
    with env.worker("wB", "intent-b"):
        env.call("wB", "http_extract", "x1", transaction_id="call-1", part="status")
        assert not env.call("wB", "report_finding", "f", **_finding_args()).is_error
    env.store.discard("wB")
    revision = TrafficReporter(env.traffic).verify_and_bind(
        _result("wB"),
        bindings_by_vulnerability={"vuln-1": [EvidenceBindingSpec(transaction_id="call-1")]},
        auto_discover=False,
        out_dir=tmp_path,
    )
    assert revision.revision_markdown_path == ""
    markdown = RunDB(tmp_path / NAME).report(RUN, "markdown", revision.revision).decode("utf-8")
    assert "기존 수집 기록 참조 (새 요청 아님)" in markdown
    assert "wA" in markdown
