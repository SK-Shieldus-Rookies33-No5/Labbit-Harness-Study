"""Tests for independent, guarded, safe HTTP vulnerability revalidation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from base_harness.config import PolicyConfig, ToolLimits
from base_harness.policy import DefaultPolicyGuard
from base_harness.protocols import VulnerabilityRevalidator
from base_harness.report.exporter import build_evidence_zip_bytes
from base_harness.report.reporter import resolve_pointer, verify_quote_in_value
from base_harness.report.revalidation import (
    RevalidationError,
    SafeHttpVulnerabilityRevalidator,
    load_revalidation_history,
)
from base_harness.tools import DefaultToolExecutor, ToolRegistry
from base_harness.tools.builtin import default_tools
from base_harness.tools.transactions import TransactionStore
from base_harness.types import (
    EngineRunResult,
    EngineStopReason,
    EvidenceRef,
    EvidenceSnapshot,
    ExplorationState,
    Finding,
    ObjectiveSpec,
    RevalidationStatus,
    RunConstraints,
    RunLifecycleStatus,
    ScopeSpec,
    Verdict,
    VulnerabilityRecord,
    VulnerabilityStatus,
    to_jsonable,
)


def _build_revalidator(
    handler,
    *,
    allowed_hosts: tuple[str, ...] = ("127.0.0.1:18080",),
    with_tx_store: bool = True,
    traffic_store: Any = None,
    out_dir: Path | None = None,
) -> tuple[SafeHttpVulnerabilityRevalidator, TransactionStore | None]:
    tx_store = TransactionStore()
    registry = ToolRegistry()
    registry.register_all(
        default_tools(tx_store, ToolLimits(), transport=httpx.MockTransport(handler))
    )
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=allowed_hosts))
    executor = DefaultToolExecutor(registry, guard, ToolLimits())
    revalidator = SafeHttpVulnerabilityRevalidator(
        executor,
        transaction_store=tx_store if with_tx_store else None,
        traffic_store=traffic_store,
        policy_guard=guard,
        catalog=registry,
        out_dir=out_dir,
    )
    return revalidator, tx_store if with_tx_store else None


def _vuln(
    *,
    vuln_id: str = "vuln-1",
    run_id: str = "run-1",
    check: str = "security-headers",
    verdict: Verdict = Verdict.FAIL,
    target: str = "http://127.0.0.1:18080/api",
    title: str = "Missing security headers",
    rationale: str = "Content-Security-Policy and X-Frame-Options are missing",
    snapshot_ids: tuple[str, ...] = ("snap-orig-1",),
) -> VulnerabilityRecord:
    status = {
        Verdict.FAIL: VulnerabilityStatus.OPEN,
        Verdict.REVIEW: VulnerabilityStatus.REVIEW,
        Verdict.PASS: VulnerabilityStatus.PASSED,
    }[verdict]
    return VulnerabilityRecord(
        vulnerability_id=vuln_id,
        run_id=run_id,
        intent_id="intent-1",
        worker_run_id="worker-orig",
        finding=Finding(
            check=check,
            verdict=verdict,
            title=title,
            target=target,
            rationale=rationale,
            evidence=(EvidenceRef("tx-orig", "initial finding"),),
        ),
        status=status,
        revalidation_status=RevalidationStatus.NOT_RUN,
        snapshot_ids=snapshot_ids,
    )


def test_positive_and_refuted_security_headers_without_replacing_original_evidence(
    tmp_path: Path,
) -> None:
    captured_requests: list[httpx.Request] = []
    mode = {"secure": False}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        if not mode["secure"]:
            return httpx.Response(
                200,
                headers={"X-Content-Type-Options": "nosniff"},
                text="insecure response",
            )
        return httpx.Response(
            200,
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
            text="hardened response",
        )

    run_dir = tmp_path / "run-1"
    revalidator, tx_store = _build_revalidator(handler, out_dir=run_dir)
    assert isinstance(revalidator, VulnerabilityRevalidator)

    orig_snap = EvidenceSnapshot(
        snapshot_id="snap-orig-1",
        run_id="run-1",
        intent_id="intent-1",
        worker_run_id="worker-orig",
        call_id="tx-orig",
        transaction_id="tx-orig",
        finding_check="security-headers",
        finding_target="http://127.0.0.1:18080/api",
        note="Original worker snapshot",
        masked_transaction={
            "request": {
                "method": "POST",
                "url": "http://127.0.0.1:18080/api",
                "headers": [
                    {"name": "Authorization", "value": "Bearer should-not-replay"},
                    {"name": "Cookie", "value": "sid=should-not-replay"},
                ],
                "body": {"state": "captured", "text": "payload=1"},
            }
        },
    )
    vuln = _vuln(snapshot_ids=("snap-orig-1",))
    engine_res = EngineRunResult(
        run_id="run-1",
        objective=ObjectiveSpec(
            "Check headers",
            scope=ScopeSpec(allowed_hosts=("127.0.0.1:18080",)),
            constraints=RunConstraints(),
        ),
        status=RunLifecycleStatus.COMPLETED,
        stop_reason=EngineStopReason.PLANNER_COMPLETED,
        state=ExplorationState(run_id="run-1", findings=(vuln.finding,)),
        vulnerabilities=(vuln,),
        evidence_snapshots=(orig_snap,),
    )

    # First run: headers still missing -> CONFIRMED.
    report1 = revalidator(engine_res, out_dir=run_dir)
    assert len(captured_requests) == 1
    req = captured_requests[0]
    # Must issue a fresh GET without replaying POST, body, Authorization, or Cookie.
    assert req.method == "GET"
    assert req.content == b""
    assert "authorization" not in {k.lower() for k in req.headers}
    assert "cookie" not in {k.lower() for k in req.headers}

    assert report1.outcomes[0].status is RevalidationStatus.CONFIRMED
    assert report1.outcomes[0].reason_code == "HEADERS_MISSING_CONFIRMED"
    assert set(report1.outcomes[0].missing_headers) == {
        "content-security-policy",
        "x-frame-options",
    }
    assert report1.outcomes[0].fresh_snapshot is not None
    fresh1 = report1.outcomes[0].fresh_snapshot
    assert fresh1.run_id == "run-1"
    assert fresh1.snapshot_id.startswith("reval-snap-")
    assert fresh1.worker_run_id.startswith("reval-")
    assert fresh1.note.startswith("revalidation")
    # Original evidence snapshots & snapshot_ids stay intact while fresh snapshot is appended.
    assert engine_res.evidence_snapshots == (orig_snap,)
    assert report1.result.evidence_snapshots == (orig_snap, fresh1)
    assert report1.result.vulnerabilities[0].snapshot_ids == ("snap-orig-1",)
    assert report1.result.vulnerabilities[0].revalidation_status is RevalidationStatus.CONFIRMED

    # Exported Evidence ZIP carries both original and fresh revalidation snapshots.
    _zip_bytes, manifest = build_evidence_zip_bytes(report1.result)
    assert manifest.snapshot_count == 2
    exported_ids = {m.record_id for m in manifest.members if m.kind == "evidence_snapshot"}
    assert exported_ids == {"snap-orig-1", fresh1.snapshot_id}

    # Worker-local TransactionStore for revalidation worker_run_id must be discarded.
    assert tx_store is not None
    assert tx_store.ids(report1.outcomes[0].revalidation_worker_run_id) == []

    # Second run after remediation -> REFUTED, and history retains BOTH entries.
    mode["secure"] = True
    report2 = revalidator.revalidate_run(engine_res, out_dir=run_dir)
    assert report2.outcomes[0].status is RevalidationStatus.REFUTED
    assert report2.outcomes[0].reason_code == "HEADERS_REMEDIATED_REFUTED"
    assert report2.outcomes[0].fresh_snapshot is not None
    assert report2.result.evidence_snapshots == (orig_snap, report2.outcomes[0].fresh_snapshot)
    assert report2.result.vulnerabilities[0].snapshot_ids == ("snap-orig-1",)

    loaded_history = load_revalidation_history(run_dir / "run.sqlite3")
    assert [e.status for e in loaded_history.for_vulnerability("vuln-1")] == [
        RevalidationStatus.CONFIRMED,
        RevalidationStatus.REFUTED,
    ]
    assert loaded_history.latest_for("vuln-1") is not None
    assert loaded_history.latest_for("vuln-1").fresh_snapshot is not None  # type: ignore[union-attr]


def test_pass_finding_refuted_when_headers_missing_and_fallback_without_tx_store() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={}, text="no headers")

    # Also verifies fallback parsing when transaction_store is omitted.
    revalidator, _ = _build_revalidator(handler, with_tx_store=False)
    pass_vuln = _vuln(
        verdict=Verdict.PASS,
        title="Security headers present",
        rationale="All default headers verified",
    )
    res = revalidator.revalidate(pass_vuln, ())
    assert res.status is RevalidationStatus.REFUTED
    assert "refuted PASS finding" in res.detail


def test_unsupported_checks_and_policy_blocked_return_honest_inconclusive() -> None:
    called = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        called["count"] += 1
        return httpx.Response(200, text="should not be called")

    revalidator, _ = _build_revalidator(handler, allowed_hosts=("127.0.0.1:18080",))

    sqli_vuln = _vuln(check="sqli", title="SQL Injection", rationale="Error observed")
    r_sqli = revalidator.revalidate_record(sqli_vuln)
    assert r_sqli.status is RevalidationStatus.INCONCLUSIVE
    assert r_sqli.reason_code == "UNSUPPORTED_CHECK"

    out_of_scope_vuln = _vuln(
        check="security-headers",
        target="http://evil.invalid/admin",
    )
    r_scope = revalidator.revalidate_record(out_of_scope_vuln)
    assert r_scope.status is RevalidationStatus.INCONCLUSIVE
    assert r_scope.reason_code == "POLICY_BLOCKED"

    cred_url_vuln = _vuln(
        check="security-headers",
        target="http://user:pass@127.0.0.1:18080/api",
    )
    r_cred = revalidator.revalidate_record(cred_url_vuln)
    assert r_cred.status is RevalidationStatus.INCONCLUSIVE
    assert r_cred.reason_code == "INVALID_TARGET"

    assert called["count"] == 0


def test_cross_run_mismatch_and_server_error_return_inconclusive_plus_secret_redaction(
    tmp_path: Path,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/boom":
            return httpx.Response(503, text="unavailable")
        return httpx.Response(
            200,
            headers={
                "Set-Cookie": "auth_cookie=super-secret-value; HttpOnly; Secure",
                "X-Token-Echo": "Bearer secret-jwt-token",
            },
            text="ok",
        )

    captured_traffic: list[dict[str, Any]] = []

    class _RecordingTrafficAppender:
        def append(
            self,
            *,
            run_id: str,
            intent_id: str,
            worker_run_id: str,
            record,
            source: str = "tool",
            context_scope: str | None = None,
        ) -> None:
            captured_traffic.append(
                {
                    "run_id": run_id,
                    "intent_id": intent_id,
                    "worker_run_id": worker_run_id,
                    "record": record,
                    "source": source,
                    "context_scope": context_scope,
                }
            )

    run_dir = tmp_path / "run-1"
    revalidator, _ = _build_revalidator(
        handler, traffic_store=_RecordingTrafficAppender(), out_dir=run_dir
    )

    # Cross-run record rejected before sending HTTP.
    cross_entry = revalidator.revalidate_record(
        _vuln(run_id="run-other"),
        expected_run_id="run-1",
    )
    assert cross_entry.status is RevalidationStatus.INCONCLUSIVE
    assert cross_entry.reason_code == "CROSS_RUN_MISMATCH"
    assert cross_entry.fresh_snapshot is None

    # Cross-run snapshot mismatch rejected before sending HTTP.
    foreign_snap = EvidenceSnapshot(
        snapshot_id="snap-foreign",
        run_id="run-other",
        intent_id="intent-1",
        worker_run_id="worker-orig",
        call_id="c1",
        transaction_id="c1",
        finding_check="security-headers",
        finding_target="http://127.0.0.1:18080/api",
    )
    cross_snap_entry = revalidator.revalidate_record(
        _vuln(run_id="run-1"),
        snapshots=(foreign_snap,),
    )
    assert cross_snap_entry.status is RevalidationStatus.INCONCLUSIVE
    assert cross_snap_entry.reason_code == "CROSS_RUN_MISMATCH"

    # 503 response -> honest INCONCLUSIVE.
    boom_entry = revalidator.revalidate_record(
        _vuln(target="http://127.0.0.1:18080/boom"),
        expected_run_id="run-1",
    )
    assert boom_entry.status is RevalidationStatus.INCONCLUSIVE
    assert boom_entry.reason_code == "NON_2XX_HTTP_STATUS"

    # Fresh response with Set-Cookie and Bearer header -> masked in snapshot/history/traffic.
    ok_entry = revalidator.revalidate_record(
        _vuln(target="http://127.0.0.1:18080/api"),
        expected_run_id="run-1",
    )
    assert ok_entry.status is RevalidationStatus.CONFIRMED
    assert ok_entry.fresh_snapshot is not None
    serialized = json.dumps(
        {
            "snap": to_jsonable(ok_entry.fresh_snapshot),
            "history": to_jsonable(load_revalidation_history(run_dir / "run.sqlite3")),
            "traffic": captured_traffic,
        }
    )
    assert "super-secret-value" not in serialized
    assert "secret-jwt-token" not in serialized
    assert "[masked]" in serialized
    assert any(item["source"] == "revalidation" for item in captured_traffic)


def test_protocol_type_error_on_invalid_call_target() -> None:
    revalidator, _ = _build_revalidator(lambda _req: httpx.Response(200))
    with pytest.raises(TypeError, match="VulnerabilityRecord or EngineRunResult"):
        revalidator("not-a-record")  # type: ignore[arg-type]


def test_specific_named_header_aliasing_checks_hsts_only() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Strict-Transport-Security": "max-age=31536000; includeSubDomains"},
            text="ok",
        )

    revalidator, _ = _build_revalidator(handler)
    hsts_vuln = _vuln(
        title="Missing HSTS header",
        rationale="Strict-Transport-Security header was absent",
    )
    entry = revalidator.revalidate_record(hsts_vuln)
    assert entry.checked_headers == ("strict-transport-security",)
    assert entry.status is RevalidationStatus.REFUTED
    assert entry.reason_code == "HEADERS_REMEDIATED_REFUTED"


@pytest.mark.parametrize(
    ("status_code", "expected_reason"),
    [
        (100, "NON_2XX_HTTP_STATUS"),
        (101, "NON_2XX_HTTP_STATUS"),
        (301, "REDIRECT_HTTP_STATUS"),
        (302, "REDIRECT_HTTP_STATUS"),
        (401, "NON_2XX_HTTP_STATUS"),
        (403, "NON_2XX_HTTP_STATUS"),
        (404, "NON_2XX_HTTP_STATUS"),
        (500, "NON_2XX_HTTP_STATUS"),
    ],
)
def test_non_2xx_statuses_return_inconclusive(status_code: int, expected_reason: str) -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, headers={}, text="non-2xx")

    revalidator, _ = _build_revalidator(handler)
    entry = revalidator.revalidate_record(_vuln())
    assert entry.status is RevalidationStatus.INCONCLUSIVE
    assert entry.reason_code == expected_reason


def test_truncated_response_returns_inconclusive() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
            },
            text="X" * 200,
        )

    limits = ToolLimits(max_response_bytes=32)
    tx_store = TransactionStore()
    registry = ToolRegistry()
    registry.register_all(
        default_tools(tx_store, limits, transport=httpx.MockTransport(handler))
    )
    guard = DefaultPolicyGuard(PolicyConfig(allowed_hosts=("127.0.0.1:18080",)))
    executor = DefaultToolExecutor(registry, guard, limits)
    revalidator = SafeHttpVulnerabilityRevalidator(executor, transaction_store=tx_store)

    entry = revalidator.revalidate_record(_vuln())
    assert entry.status is RevalidationStatus.INCONCLUSIVE
    assert entry.reason_code == "INCOMPLETE_OR_ERROR_RESPONSE"


def test_header_false_positives_and_csp_presence_only_semantics() -> None:
    headers_to_serve: dict[str, str] = {}

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers=headers_to_serve, text="ok")

    revalidator, _ = _build_revalidator(handler)

    # 1. X-Content-Type-Options: notnosniff must NOT pass as valid nosniff.
    headers_to_serve = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "notnosniff",
        "X-Frame-Options": "DENY",
    }
    e_notnosniff = revalidator.revalidate_record(_vuln())
    assert e_notnosniff.status is RevalidationStatus.CONFIRMED
    assert e_notnosniff.missing_headers == ("x-content-type-options",)

    e_pass_notnosniff = revalidator.revalidate_record(_vuln(verdict=Verdict.PASS))
    assert e_pass_notnosniff.status is RevalidationStatus.REFUTED
    assert e_pass_notnosniff.missing_headers == ("x-content-type-options",)

    # 2. Arbitrary or weak CSP returns INCONCLUSIVE, never REFUTED.
    for weak_csp in ("bogus-policy", "default-src *", "script-src 'unsafe-inline'"):
        headers_to_serve = {
            "Content-Security-Policy": weak_csp,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
        e_weak = revalidator.revalidate_record(_vuln())
        assert e_weak.status is RevalidationStatus.INCONCLUSIVE
        assert e_weak.reason_code == "INCONCLUSIVE_CSP_DIRECTIVE"

    # 3. Clean valid CSP refutes missing-header FAIL and labels presence-only explicitly.
    headers_to_serve = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "SAMEORIGIN",
    }
    e_remediated = revalidator.revalidate_record(_vuln())
    assert e_remediated.status is RevalidationStatus.REFUTED
    assert "content-security-policy (presence-only)" in e_remediated.detail

    # 4. PASS finding with present CSP is INCONCLUSIVE (presence-only cannot confirm strength).
    e_pass_csp = revalidator.revalidate_record(_vuln(verdict=Verdict.PASS))
    assert e_pass_csp.status is RevalidationStatus.INCONCLUSIVE
    assert e_pass_csp.reason_code == "UNSUPPORTED_CSP_STRENGTH_CLAIM"

    # 5. CSP strength claim in finding -> INCONCLUSIVE before probe.
    e_strength_claim = revalidator.revalidate_record(
        _vuln(
            title="Weak CSP permits unsafe-inline",
            rationale="CSP directive allows unsafe-inline",
        )
    )
    assert e_strength_claim.status is RevalidationStatus.INCONCLUSIVE
    assert e_strength_claim.reason_code == "UNSUPPORTED_CSP_STRENGTH_CLAIM"


def test_no_prose_header_inference_and_unsupported_or_ambiguous_headers() -> None:
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(200, headers={"X-Frame-Options": "DENY"}, text="ok")

    revalidator, _ = _build_revalidator(handler)

    # Rationale prose mentions HSTS and Referrer-Policy, but title names only X-Frame-Options.
    single = _vuln(
        title="Missing X-Frame-Options",
        rationale="Note: Strict-Transport-Security and Referrer-Policy are unrelated.",
    )
    entry = revalidator.revalidate_record(single)
    assert entry.checked_headers == ("x-frame-options",)
    assert entry.status is RevalidationStatus.REFUTED
    assert calls["count"] == 1

    # Unsupported header -> INCONCLUSIVE without probe.
    unsup = _vuln(title="Missing Permissions-Policy header")
    e_unsup = revalidator.revalidate_record(unsup)
    assert e_unsup.status is RevalidationStatus.INCONCLUSIVE
    assert e_unsup.reason_code == "UNSUPPORTED_HEADER_CHECK"

    # Ambiguous multi-header title -> INCONCLUSIVE without probe.
    ambig = _vuln(title="Missing X-Frame-Options and Strict-Transport-Security")
    e_ambig = revalidator.revalidate_record(ambig)
    assert e_ambig.status is RevalidationStatus.INCONCLUSIVE
    assert e_ambig.reason_code == "AMBIGUOUS_HEADER_SCOPE"
    assert calls["count"] == 1


def test_query_credentials_refused_masked_and_fresh_snapshot_quote_valid(
    tmp_path: Path,
) -> None:
    calls = {"count": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        return httpx.Response(
            200,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Set-Cookie": "sid=raw-fresh-cookie; HttpOnly",
            },
            text="ok",
        )

    run_dir = tmp_path / "run-1"
    revalidator, _ = _build_revalidator(handler, out_dir=run_dir)

    # Query secret in target must never be replayed and must be masked everywhere.
    secret_vuln = _vuln(
        target="http://127.0.0.1:18080/api?api_key=raw-query-secret-999&id=1"
    )
    entry_secret = revalidator.revalidate_record(secret_vuln)
    assert calls["count"] == 0
    assert entry_secret.status is RevalidationStatus.INCONCLUSIVE
    assert entry_secret.reason_code == "INVALID_TARGET"
    assert "raw-query-secret-999" not in entry_secret.target
    assert "raw-query-secret-999" not in entry_secret.detail
    assert "raw-query-secret-999" not in entry_secret.result.detail
    assert "[masked]" in entry_secret.target
    history_text = json.dumps(to_jsonable(load_revalidation_history(run_dir / "run.sqlite3")))
    assert "raw-query-secret-999" not in history_text

    # Clean target produces a fresh_snapshot whose quote passes pointer + quote verification.
    ok_entry = revalidator.revalidate_record(_vuln())
    assert ok_entry.fresh_snapshot is not None
    assert ok_entry.fresh_snapshot.field == "/response/headers"
    resolved = resolve_pointer(
        ok_entry.fresh_snapshot.masked_transaction,
        ok_entry.fresh_snapshot.field,
    )
    assert verify_quote_in_value(resolved, ok_entry.fresh_snapshot.quote)


def test_revalidation_history_run_id_validation_and_concurrent_writes(
    tmp_path: Path,
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"X-Frame-Options": "DENY"}, text="ok")

    run_dir = tmp_path / "run-1"
    revalidator, _ = _build_revalidator(handler, out_dir=run_dir)

    def run_one(idx: int) -> str:
        entry = revalidator.revalidate_record(
            _vuln(vuln_id=f"vuln-{idx}", title="Missing X-Frame-Options"),
            expected_run_id="run-1",
        )
        return entry.entry_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        entry_ids = list(pool.map(run_one, range(8)))

    loaded = load_revalidation_history(
        run_dir / "run.sqlite3", expected_run_id="run-1"
    )
    assert len(loaded.entries) == 8
    assert {e.entry_id for e in loaded.entries} == set(entry_ids)

    with pytest.raises(RevalidationError, match="run_id"):
        load_revalidation_history(
            run_dir / "run.sqlite3", expected_run_id="run-other"
        )
    with pytest.raises(RevalidationError, match="run_id"):
        revalidator.revalidate_record(_vuln(run_id="run-other"), out_dir=run_dir)
    assert not revalidator.history(run_id="run-other").entries
    after_rejection = load_revalidation_history(run_dir / "run.sqlite3", expected_run_id="run-1")
    assert after_rejection.entries == loaded.entries

    accepted_id = run_one(8)
    after_acceptance = load_revalidation_history(run_dir / "run.sqlite3", expected_run_id="run-1")
    assert {entry.entry_id for entry in after_acceptance.entries} == {*entry_ids, accepted_id}


def test_revalidation_history_rejects_incompatible_archive_version(tmp_path):
    from base_harness.run_db import NAME, VERSION, RunDB

    archive = RunDB(tmp_path / NAME)
    archive.initialize("run-1")
    with archive.connect(write=True) as db:
        db.execute("UPDATE archive SET version=?", (VERSION + 1,))

    with pytest.raises(RevalidationError, match="version"):
        load_revalidation_history(archive.path, expected_run_id="run-1")
