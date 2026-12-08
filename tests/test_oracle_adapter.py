"""The pentest_oracle tool end to end: verdict, evidence, artifacts and side effects.

Contract owner: tools/builtin/oracle/adapter.py (design 5.1, 5.7, 5.8, 6 and 10). If it breaks,
a report shows a verdict the recorded evidence does not bear out, or the target receives
requests nobody approved. Real here: a loopback HTTP(S) target, the gateway, the recorded
sending path, the TransactionStore, the child process and the Policy Guard. Fake: the runner's
judgement (tests/fixtures/oracle/fake_runner.py). A pass says nothing about ptai itself.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from oracle_support import (
    BASE,
    CALL,
    WORKER,
    Kit,
    Target,
    expected_values,
    page,
    run_in_loop,
    safe,
    vulnerable,
)

from base_harness.config import ToolLimits
from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.common.http import send_recorded
from base_harness.tools.builtin.oracle import adapter
from base_harness.tools.builtin.oracle.capsule import capsule_integrity
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS, REFLECT_TOKEN
from base_harness.tools.transactions import TransactionStore
from base_harness.types import EventType, ToolContext, Verdict
from base_harness.verdict_tiers import owned_http_anchor

KINDS = sorted(ORACLE_KINDS)
PASSING = [kind for kind in KINDS if kind != "sqli"]


def _finding(output):
    assert not output.is_error, output.content
    assert len(output.findings) == 1
    return output.findings[0]


def _evidence(finding) -> list[str]:
    return [ref.call_id for ref in finding.evidence]


def _files(kit: Kit) -> set[str]:
    return {path.name for path in kit.directory().iterdir()}


def _dead(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    # A zombie of another process group's parent is gone for our purposes.
    try:
        status = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return True
    return status == "Z"


# --------------------------------------------------------------------------- FAIL


@pytest.mark.parametrize("kind", KINDS)
def test_fail_needs_the_receipt_and_the_host_recheck_and_cites_owned_records(
    tmp_path: Path, kind: str
) -> None:
    spec = ORACLE_KINDS[kind]
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target)
        output = kit.call(kind)
        finding = _finding(output)

        assert (finding.verdict, finding.reason_code, finding.check) == (
            Verdict.FAIL, "ORACLE_VERIFIED", spec.check)
        assert finding.target == f"{target.url}/search"
        assert finding.missing_evidence == () and finding.limitations
        assert finding.confirmed_impact == spec.confirmed_impact
        assert finding.potential_impact == spec.potential_impact
        # Evidence: the baseline replay under the call ID, then the decisive child requests.
        per_attempt = spec.attack_requests_per_attempt + spec.control_requests_per_attempt
        ids = _evidence(finding)
        assert ids == [CALL] + [f"{CALL}.http.{i:04d}" for i in range(1, 3 * per_attempt + 1)]
        for call_id in ids:
            record = kit.store.get(WORKER, call_id)
            assert owned_http_anchor(record, call_id=call_id, worker_run_id=WORKER)
            assert record["producer_call_id"] == CALL
        # The target received the recorded baseline, its replay and the child requests,
        # each with the other parameter filled in and the recorded Accept header.
        assert len(target.requests) == 2 + 3 * per_attempt
        assert target.values()[:2] == ["books", "books"]
        assert target.values()[2:] == expected_values(kind)[: 3 * per_attempt]
        for request in target.requests[1:]:
            assert request["query"][1] == ("page", "2") and request["path"] == "/search"
            assert request["headers"]["accept"] == "text/html"
            # Nothing the child put in its headers reached the target.
            assert "fake-ptai" not in request["headers"].get("user-agent", "")
            assert not {"x-request-id", "cookie", "authorization"} & set(request["headers"])
        # One approval was spent, for the resolved URL without its query.
        assert [(m, u, w, d.allowed) for m, u, w, d in kit.authorized] == [
            ("GET", f"{target.url}/search", WORKER, True)]

        # Artifacts: the manifest digest is the attested fingerprint, and it lists the rest.
        assert _files(kit) == {
            "request.json", "receipt.json", "capsule.json", "capsule.portable.json",
            "runner.stdout.log", "runner.stderr.log", "manifest.json"}
        manifest_bytes = (kit.directory() / "manifest.json").read_bytes()
        assert output.verifier_artifact_sha256 == hashlib.sha256(manifest_bytes).hexdigest()
        manifest = json.loads(manifest_bytes)
        assert (manifest["schema_version"], manifest["worker_run_id"], manifest["call_id"]) == (
            "base-harness-oracle-1", WORKER, CALL)
        assert (manifest["oracle_kind"], manifest["ptai_version"], manifest["n"]) == (
            kind, "1.6.2", 3)
        assert (manifest["verdict"], manifest["return_code"], manifest["timed_out"]) == (
            "FAIL", 0, False)
        assert manifest["gateway"] == {
            "admitted": 3 * per_attempt, "denied": 0, "budget_exceeded": False,
            "scope_violation": "", "upstream_errors": 0}
        assert [t["transaction_id"] for t in manifest["transactions"]] == ids
        assert [t["role"] for t in manifest["transactions"]] == (
            ["baseline_replay"] + ["oracle_request"] * (3 * per_attempt))
        for name, digest in manifest["files"].items():
            assert hashlib.sha256((kit.directory() / name).read_bytes()).hexdigest() == digest
        assert set(manifest["files"]) == _files(kit) - {"manifest.json"}

        # The raw capsule names the gateway; the portable copy names the real origin, is
        # sealed again, and says it does not replay alone (the gateway filled `page`).
        capsule = json.loads((kit.directory() / "capsule.json").read_text("utf-8"))
        portable = json.loads((kit.directory() / "capsule.portable.json").read_text("utf-8"))
        gateway = capsule["finding"]["target"].split("/search")[0]
        assert gateway.startswith("http://127.0.0.1:") and gateway != target.url
        assert portable["finding"]["target"].startswith(f"{target.url}/search?q=")
        assert gateway not in json.dumps(portable)
        assert portable["integrity_sha256"] == capsule_integrity(portable)
        assert portable["replayable_without_harness"] is False
        assert capsule["integrity_sha256"] == capsule_integrity(capsule)

        # The model gets a short JSON: no payload and no response body.
        summary = json.loads(output.content)
        assert summary == {
            "verdict": "FAIL", "reason_code": "ORACLE_VERIFIED", "oracle_kind": kind,
            "check": spec.check,
            "receipt": {"verdict": "verified", "successes": 3, "attempts": 3},
            "requests_recorded": 1 + 3 * per_attempt, "evidence_call_ids": ids}
        for value in spec.expected_values:
            assert value not in output.content and value not in finding.rationale
        assert kit.processes.live() == 0


def test_portable_capsule_replays_alone_only_without_auth_and_filled_parameters(
    tmp_path: Path,
) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, baseline="/search?q=books")
        assert _finding(kit.call("reflection")).verdict is Verdict.FAIL
        portable = json.loads((kit.directory() / "capsule.portable.json").read_text("utf-8"))
        assert "replayable_without_harness" not in portable
        assert portable["finding"]["target"] == f"{target.url}/search?q=books"
        assert portable["integrity_sha256"] == capsule_integrity(portable)


def test_fail_over_https(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The child speaks plain HTTP to the gateway; the host speaks TLS to the target."""
    if shutil.which("openssl") is None:
        pytest.skip("OpenSSL is required for the HTTPS target")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    with Target(vulnerable, tls=(cert, key)) as target:
        assert target.url.startswith("https://")
        kit = Kit(tmp_path, target)
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.target) == (Verdict.FAIL, f"{target.url}/search")
        assert target.values() == ["books", "books"] + [REFLECT_TOKEN] * 3
        capsule = json.loads((kit.directory() / "capsule.json").read_text("utf-8"))
        assert capsule["finding"]["target"].startswith("http://127.0.0.1:")
        portable = json.loads((kit.directory() / "capsule.portable.json").read_text("utf-8"))
        assert portable["finding"]["target"].startswith(f"{target.url}/search?q=")


# --------------------------------------------------------------------------- PASS and O-1


@pytest.mark.parametrize("kind", PASSING)
def test_clean_negative_is_a_scoped_pass_with_its_limits(tmp_path: Path, kind: str) -> None:
    spec = ORACLE_KINDS[kind]
    with Target(safe) as target:
        kit = Kit(tmp_path, target)
        output = kit.call(kind)
        finding = _finding(output)
        assert (finding.verdict, finding.reason_code) == (
            Verdict.PASS, "NO_ORACLE_SIGNAL_IN_SCOPE")
        assert finding.missing_evidence == ()
        assert len(finding.limitations) == 2 and "`q`" in finding.limitations[0]
        assert finding.confirmed_impact == finding.potential_impact == finding.remediation == ""
        # Every expected request reached the target and every record is cited.
        assert target.values()[2:] == expected_values(kind)
        assert _evidence(finding) == [CALL] + [
            f"{CALL}.http.{i:04d}" for i in range(1, spec.max_requests(3) + 1)]
        assert output.verifier_artifact_sha256 == hashlib.sha256(
            (kit.directory() / "manifest.json").read_bytes()).hexdigest()
        # A portable capsule is written for a FAIL only (O-4).
        assert _files(kit) == {"request.json", "receipt.json", "capsule.json",
                               "runner.stdout.log", "runner.stderr.log", "manifest.json"}


def test_sqli_clean_negative_is_review_and_points_to_the_precise_scan(tmp_path: Path) -> None:
    """O-1: three string contexts do not carry a specialist PASS for check sqli."""
    with Target(safe) as target:
        kit = Kit(tmp_path, target)
        finding = _finding(kit.call("sqli"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "UNVERIFIED_CANDIDATE:ORACLE_NO_SIGNAL")
        assert finding.missing_evidence and any("sqli_proof" in s for s in finding.next_checks)
        assert target.values()[2:] == expected_values("sqli")
        assert len(_evidence(finding)) == 19


def test_intensity_safe_replays_twice(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, intensity="safe")
        finding = _finding(kit.call("ssti"))
        assert finding.verdict is Verdict.FAIL and len(_evidence(finding)) == 5
        assert kit.manifest()["n"] == 2 and len(target.requests) == 6


# --------------------------------------------------------------------------- REVIEW


@pytest.mark.parametrize("status", [403, 406, 429])
def test_blocked_attack_is_review_blocked_by_waf(tmp_path: Path, status: int) -> None:
    def waf(request):
        if "<" in request["params"].get("q", ""):
            return page("Request blocked", status)
        return safe(request)

    with Target(waf) as target:
        kit = Kit(tmp_path, target)
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "BLOCKED_BY_WAF:ATTACK_BLOCKED")
        assert finding.missing_evidence
        # The same target without the block is a PASS: the block alone made it REVIEW.
        target.app = safe
        assert _finding(kit_again(tmp_path, target).call("reflection")).verdict is Verdict.PASS


def kit_again(tmp_path: Path, target: Target, **kwargs) -> Kit:
    """A second worker run directory against the same target."""
    directory = tmp_path / f"again-{len(list(tmp_path.glob('again-*')))}"
    directory.mkdir()
    return Kit(directory, target, **kwargs)


@pytest.mark.parametrize(("status", "reason"), [
    (403, "BLOCKED_BY_WAF:BASELINE_BLOCKED"),
    (429, "BLOCKED_BY_WAF:BASELINE_BLOCKED"),
    (302, "NOT_OBSERVABLE:BASELINE_NOT_REPRODUCED"),
    (500, "NOT_OBSERVABLE:BASELINE_NOT_REPRODUCED"),
])
def test_baseline_that_no_longer_answers_as_recorded_starts_no_child(
    tmp_path: Path, status: int, reason: str
) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, scenario={"spawn": str(tmp_path / "pid")})
        target.app = lambda request: page("changed", status, Location="/login")
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, reason)
        # One request (the replay) and one approval; no child process ran.
        assert len(target.requests) == 2 and len(kit.authorized) == 1
        assert not (tmp_path / "pid").exists()
        assert _evidence(finding) == [CALL]
        manifest = kit.manifest()
        assert (manifest["return_code"], manifest["gateway"]["admitted"]) == (None, 0)
        assert _files(kit) == {"request.json", "runner.stdout.log", "runner.stderr.log",
                               "manifest.json"}


def test_unreachable_baseline_is_not_observable(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target)
    finding = _finding(kit.call("reflection"))  # the target is closed
    assert (finding.verdict, finding.reason_code) == (
        Verdict.REVIEW, "NOT_OBSERVABLE:BASELINE_UNREACHABLE")
    # The failed exchange is kept as what was sent; it is no evidence of a response.
    assert kit.store.get(WORKER, CALL)["response"] is None


def test_runner_timeout_is_review_and_leaves_no_process(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid"
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, timeout_s=1.0,
                  scenario={"spawn": str(pid_file), "sleep": 30})
        started = time.monotonic()
        finding = _finding(kit.call("reflection"))
        assert time.monotonic() - started < 1.0 + 5.0  # within ToolSpec.timeout_s
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:ORACLE_TIMEOUT")
        assert kit.manifest()["timed_out"] is True
        assert kit.tool.timeout_s == 6.0
    # The child and what it started (same process group) are gone, as is its scratch space.
    assert kit.processes.live() == 0
    assert _dead(int(pid_file.read_text()))
    request = json.loads((kit.directory() / "request.json").read_text("utf-8"))
    assert request["timeout_s"] == 1.0


def test_upstream_timeout_is_response_not_observed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(adapter, "UPSTREAM_TIMEOUT_S", 0.3)

    def slow(request):
        if "<" in request["params"].get("q", ""):
            time.sleep(1.0)
        return safe(request)

    with Target(slow) as target:
        kit = Kit(tmp_path, target)
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:RESPONSE_NOT_OBSERVED")
        assert kit.manifest()["gateway"]["upstream_errors"] == 3
        record = kit.store.get(WORKER, f"{CALL}.http.0001")
        assert record["response"] is None and record["execution"]["timeout"] is True


def test_truncated_response_body_is_response_not_observed(tmp_path: Path) -> None:
    """A signal could sit in the part of the body the host did not read."""
    def long_page(request):
        if "<" in request["params"].get("q", ""):
            return page("<p>" + "x" * 5000 + "</p>")
        return safe(request)

    with Target(long_page) as target:
        kit = Kit(tmp_path, target, limits=ToolLimits(max_response_bytes=1000))
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:RESPONSE_NOT_OBSERVED")
        assert kit.store.get(WORKER, f"{CALL}.http.0001")["response"]["body"]["truncated"]


@pytest.mark.parametrize(("scenario", "reason", "extra_target_requests"), [
    # A runner that claims verified without sending anything (AC-3).
    ({"claim": "verified", "no_requests": True, "oracle_kind": "unescaped_reflection"},
     "UNVERIFIED_CANDIDATE:ORACLE_EVIDENCE_MISMATCH", 0),
    # Partial successes are not a reproduction.
    ({"claim": "candidate", "successes": 1}, "UNVERIFIED_CANDIDATE:ORACLE_NOT_REPRODUCIBLE", 3),
    ({"finding_id": "bh-someone-else"}, "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID", 3),
    ({"tamper": True}, "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID", 3),
    ({"version": "1.6.3"}, "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID", 3),
    ({"attempts": 5}, "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID", 3),
    ({"oracle_kind": "canary"}, "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID", 3),
    ({"result_extra": {"note": "extra key"}}, "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID", 3),
    ({"garbage": True}, "NOT_OBSERVABLE:ORACLE_OUTPUT_INVALID", 0),
    ({"exit": 3}, "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED", 0),
    ({"error": "CapsuleScopeError"}, "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED", 3),
    ({"flood_stdout": 1024 * 1024 + 10}, "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED", None),
])
def test_runner_output_that_does_not_hold_up_is_review(
    tmp_path: Path, scenario: dict, reason: str, extra_target_requests: int | None
) -> None:
    """Each scenario runs against a target on which an honest runner yields FAIL."""
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, scenario=scenario)
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, reason)
        assert finding.missing_evidence
        if extra_target_requests is not None:
            assert len(target.requests) == 2 + extra_target_requests
        assert "capsule.portable.json" not in _files(kit)
        assert kit.processes.live() == 0
        # Paired: the honest runner on the same target.
        assert _finding(kit_again(tmp_path, target).call("reflection")).verdict is Verdict.FAIL


def test_runner_that_bypasses_the_gateway_cannot_make_a_fail(tmp_path: Path) -> None:
    """The target is reached directly, so no host record shows the signal."""
    with Target(vulnerable) as target:
        direct = f"{target.url}/search?q=%3CptaiRX9173%3E&page=2"
        kit = Kit(tmp_path, target, scenario={
            "direct": direct, "claim": "verified", "oracle_kind": "unescaped_reflection"})
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "UNVERIFIED_CANDIDATE:ORACLE_EVIDENCE_MISMATCH")
        # The three direct requests did reach the target, and the host holds none of them.
        assert target.values() == ["books", "books"] + [REFLECT_TOKEN] * 3
        assert kit.store.ids(WORKER) == [BASE, CALL]
        assert kit.manifest()["gateway"]["admitted"] == 0


@pytest.mark.parametrize("before", [
    {"path": "/admin?q=1"},
    {"path": "/search?q=1&page=3"},
    {"path": "/search?q=1&debug=1"},
    {"path": "/search?page=2"},
    {"path": "/search?q=1&q=2"},
    {"path": "/search?q=1", "method": "POST", "body": "q=1"},
])
def test_out_of_scope_child_request_is_blocked_and_makes_the_run_review(
    tmp_path: Path, before: dict
) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, scenario={"before": [before]})
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:ORACLE_SCOPE_VIOLATION_BLOCKED")
        # The refused request never reached the target; the oracle's own three did.
        assert target.values() == ["books", "books"] + [REFLECT_TOKEN] * 3
        assert all(r["path"] == "/search" and r["method"] == "GET" for r in target.requests)
        gateway = kit.manifest()["gateway"]
        assert (gateway["admitted"], gateway["denied"]) == (3, 1)
        assert gateway["scope_violation"].startswith("blocked ")


def test_request_budget_bounds_what_reaches_the_target(tmp_path: Path) -> None:
    with Target(safe) as target:
        kit = Kit(tmp_path, target, scenario={"repeat_extra": 5})
        finding = _finding(kit.call("reflection"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:ORACLE_REQUEST_BUDGET_EXCEEDED")
        # Baseline, replay and the kind's three requests; none of the five extra ones.
        assert len(target.requests) == 5
        gateway = kit.manifest()["gateway"]
        assert (gateway["admitted"], gateway["denied"], gateway["budget_exceeded"]) == (
            3, 5, True)
    with Target(safe) as target:
        # The run setting bounds the call too: baseline replay plus two child requests.
        kit = kit_again(tmp_path, target, max_requests=3)
        finding = _finding(kit.call("reflection"))
        assert finding.reason_code == "NOT_OBSERVABLE:ORACLE_REQUEST_BUDGET_EXCEEDED"
        assert len(target.requests) == 4


# --------------------------------------------------------------------------- tool errors


def test_tool_errors_send_nothing_spend_nothing_and_write_nothing(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, approval_path="/search")
        kit.record("/other?q=1", "elsewhere")
        kit.record("/search?q=1&q=2", "twice")
        kit.record("/search?q=1", "posted", method="POST")
        seeded = len(target.requests)
        cases = {
            "BASELINE_NOT_FOUND": {"baseline_call_id": "no-such-call"},
            "TARGET_PARAM_NOT_FOUND": {"target_param": "missing"},
            "TARGET_PARAM_REPEATED": {"baseline_call_id": "twice"},
            "BASELINE_OUT_OF_SCOPE": {"baseline_call_id": "elsewhere"},
            "BASELINE_METHOD_UNSUPPORTED": {"baseline_call_id": "posted"},
            "AUTH_CONTEXT_UNAVAILABLE": {"auth_context_id": "nobody"},
        }
        for index, (code, arguments) in enumerate(cases.items()):
            output = kit.call("reflection", call_id=f"e{index}", **arguments)
            assert output.is_error and output.content.startswith(f"{code}: "), output.content
            assert output.findings == () and output.verifier_artifact_sha256 == ""
        assert len(target.requests) == seeded and kit.authorized == []
        assert not kit.artifact_root.exists()
        assert kit.store.ids(WORKER) == [BASE, "elsewhere", "twice", "posted"]
        # The approval is still there: the corrected call runs.
        assert _finding(kit.call("reflection")).verdict is Verdict.FAIL


def test_a_failed_exchange_is_not_a_baseline(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, baseline=None)
    kit.record("/search?q=books", BASE)  # the target is closed: no response
    output = kit.call("reflection")
    assert output.is_error and output.content.startswith("BASELINE_NOT_A_REAL_EXCHANGE: ")
    assert kit.authorized == []


def test_disabled_kind_is_not_in_the_schema(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, bundles=("xss", "redirect"))
        schema = kit.tool.parameters
        assert schema["properties"]["oracle_kind"]["enum"] == ["open_redirect", "reflection"]
        # AC-1: the six arguments and nothing that carries a URL, header, payload or body.
        assert set(schema["properties"]) == {
            "baseline_call_id", "source_worker_run_id", "target_param", "location",
            "oracle_kind", "auth_context_id"}
        assert schema["additionalProperties"] is False
        assert schema["properties"]["location"]["enum"] == ["query"]
        assert (kit.tool.name, kit.tool.mutating, kit.tool.url_params) == (
            "pentest_oracle", False, ())
        output = kit.call("sqli")  # past the schema, the handler refuses it too
        assert output.is_error and len(target.requests) == 1


# --------------------------------------------------------------------------- approval


def test_without_approval_nothing_starts_and_with_it_the_same_call_runs(tmp_path: Path) -> None:
    """AC-10. The denial is a tool error, so the worker can go on with other candidates."""
    with Target(vulnerable) as target:
        denied = Kit(tmp_path, target, approvals=0, scenario={"spawn": str(tmp_path / "pid")})
        output = denied.call("reflection")
        assert output.is_error and output.content.startswith(
            "ORACLE_NOT_APPROVED: APPROVAL_RECORD_MISSING: ")
        # Marked as a guard denial, so the executor reports it as blocked (see
        # test_oracle_wiring for the audit events).
        assert output.policy_blocked and output.approval_ref == ""
        assert output.findings == ()
        assert len(target.requests) == 1  # only the recorded baseline itself
        assert not (tmp_path / "pid").exists() and not denied.artifact_root.exists()
        assert denied.store.ids(WORKER) == [BASE]
        assert [d.allowed for *_, d in denied.authorized] == [False]

        allowed = kit_again(tmp_path, target, approvals=1)
        ran = allowed.call("reflection")
        assert _finding(ran).verdict is Verdict.FAIL
        assert (ran.approval_ref, ran.approval_remaining, ran.policy_blocked) == (
            "EXPERIMENT-ORACLE-GET", 0, False)
        # One call spends one approval; a second call is refused before any request.
        before = len(target.requests)
        again = allowed.call("reflection", call_id="o2")
        assert again.is_error and again.content.startswith("ORACLE_NOT_APPROVED: ")
        assert len(target.requests) == before
        assert [d.allowed for *_, d in allowed.authorized] == [True, False]


def test_approval_is_not_returned_when_the_run_fails_after_sending(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, approvals=1, scenario={"exit": 2})
        assert _finding(kit.call("reflection")).verdict is Verdict.REVIEW
        assert kit.call("reflection", call_id="o2").content.startswith("ORACLE_NOT_APPROVED: ")


def test_reused_call_id_is_a_conflict_before_approval(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, approvals=2)
        assert _finding(kit.call("reflection")).verdict is Verdict.FAIL
        manifest = (kit.directory() / "manifest.json").read_bytes()
        before = len(target.requests)
        output = kit.call("reflection")
        assert output.is_error and output.content.startswith("ORACLE_ARTIFACT_CONFLICT: ")
        assert len(target.requests) == before and len(kit.authorized) == 1
        assert (kit.directory() / "manifest.json").read_bytes() == manifest


# --------------------------------------------------------------------------- not replayable


@pytest.mark.parametrize("case", ["sensitive_name", "registered_secret"])
def test_baseline_whose_value_may_not_reach_the_child_is_review_without_a_request(
    tmp_path: Path, case: str
) -> None:
    with Target(vulnerable) as target:
        kit = Kit(
            tmp_path, target, baseline="/search?q=books&token=tok-123456&ref=REGISTERED-SECRET",
            extra_secrets=lambda: ("REGISTERED-SECRET",),
        )
        param = {"sensitive_name": "token", "registered_secret": "ref"}[case]
        output = kit.call("reflection", target_param=param)
        finding = _finding(output)
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "UNVERIFIED_CANDIDATE:BASELINE_NOT_REPLAYABLE")
        assert len(target.requests) == 1 and kit.authorized == []
        assert _evidence(finding) == []
        # Paired: an ordinary parameter of the same baseline runs.
        assert _finding(kit.call("reflection", call_id="o2")).verdict is Verdict.FAIL
        for path in kit.artifact_root.rglob("*"):
            if path.is_file():
                assert b"REGISTERED-SECRET" not in path.read_bytes()


def test_artifact_write_failure_is_review_without_a_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target)

        def refuse(path: Path, data: bytes) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(adapter, "_atomic_bytes", refuse)
        output = kit.call("reflection")
        finding = _finding(output)
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:ORACLE_ARTIFACT_WRITE_FAILED")
        assert output.verifier_artifact_sha256 == "" and finding.missing_evidence
        assert json.loads(output.content)["verdict"] == "REVIEW"


# --------------------------------------------------------------------------- attestation


@pytest.mark.parametrize(("app", "kind", "verdict"), [
    (vulnerable, "reflection", Verdict.FAIL),
    (vulnerable, "ssti", Verdict.FAIL),
    (safe, "open_redirect", Verdict.PASS),
])
def test_loop_attests_a_pass_or_fail_of_the_dispatched_tool(
    tmp_path: Path, app, kind: str, verdict: Verdict
) -> None:
    """The real tool output satisfies the loop's attestation rule (scripted model)."""
    with Target(app) as target:
        kit = Kit(tmp_path, target)
        result = run_in_loop(kit, kind)[0]
        assert [f.verdict for f in result.findings] == [verdict]
        (proof,) = result.host_attestations
        finding = result.findings[0]
        assert (proof.producer_tool, proof.run_id, proof.worker_run_id) == (
            "pentest_oracle", "run-1", WORKER)
        assert (proof.verifier_call_id, proof.check, proof.oracle_kind, proof.verdict) == (
            CALL, ORACLE_KINDS[kind].check, kind, verdict)
        assert proof.evidence_call_ids == tuple(ref.call_id for ref in finding.evidence)
        assert proof.artifact_sha256 == hashlib.sha256(
            (kit.directory() / "manifest.json").read_bytes()).hexdigest()
        # Paired: the same tool not handed to the loop as trusted leaves no attestation.
        untrusted = kit_again(tmp_path, target)
        assert run_in_loop(untrusted, kind, trusted=False)[0].host_attestations == ()


def test_loop_attests_no_review(tmp_path: Path) -> None:
    with Target(safe) as target:
        kit = Kit(tmp_path, target)
        result = run_in_loop(kit, "sqli")[0]
        assert [f.verdict for f in result.findings] == [Verdict.REVIEW]
        assert result.host_attestations == ()


# --------------------------------------------------------------------------- review follow-ups
#
# Findings of the full branch review: P1-1 (a changed response status was read as a clean
# negative), P2-1 (an approval spent before a setup failure left no trace on the result) and
# P2-3 (a secret in the baseline path reached the child).


def expired(request):
    """Answers the recorded value; every other value is sent to the login page, as a target
    does once the session is gone."""
    if request["params"].get("q") == "books":
        return page("<p>results for books</p>")
    return page("", 302, Location="/login?next=%2Fsearch")


def unauthorized(request):
    if request["params"].get("q") == "books":
        return page("<p>results for books</p>")
    return page("login required", 401)


@pytest.mark.parametrize("app", [expired, unauthorized])
@pytest.mark.parametrize("kind", PASSING)
def test_inputs_the_application_did_not_handle_are_review_not_a_scoped_pass(
    tmp_path: Path, kind: str, app
) -> None:
    """P1-1 through the gateway and the child: the baseline replays, the oracle sees no
    signal, and every oracle request was answered by a login redirect or a 401."""
    with Target(app) as target:
        kit = Kit(tmp_path, target)
        output = kit.call(kind)
        finding = _finding(output)
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED")
        assert finding.missing_evidence and finding.next_checks
        # The requests did go out and are cited; only the conclusion is withheld.
        assert target.values()[2:] == expected_values(kind)
        assert len(_evidence(finding)) == 1 + ORACLE_KINDS[kind].max_requests(3)
        assert kit.manifest()["verdict"] == "REVIEW"
        assert "capsule.portable.json" not in _files(kit)
    # Paired: the same call against a target that answers every input itself is a PASS.
    with Target(safe) as target:
        assert _finding(kit_again(tmp_path, target).call(kind)).verdict is Verdict.PASS


@pytest.mark.parametrize("where", ["scratch_directory", "gateway_socket"])
def test_setup_failure_after_the_approval_is_a_review_that_names_the_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """P2-1. The approval is spent before the scratch directory and the loopback socket are
    made. When either fails, the result must still carry the approval record, or the audit
    log loses an APPROVAL_USED the ledger has counted."""
    def refuse(*args, **kwargs):
        raise OSError("no space left on device")

    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, approvals=1)
        if where == "scratch_directory":
            monkeypatch.setattr(adapter.tempfile, "mkdtemp", refuse)
        else:
            monkeypatch.setattr(adapter, "OracleGateway", refuse)
        result, sink, _ = run_in_loop(kit, "reflection")
        monkeypatch.undo()

        (finding,) = result.findings
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:ORACLE_EXECUTION_FAILED")
        used = [kwargs for args, kwargs in sink.events
                if args and args[0] is EventType.APPROVAL_USED]
        assert [(event["name"], event["call_id"], event["approval_ref"]) for event in used] == [
            ("pentest_oracle", CALL, "EXPERIMENT-ORACLE-GET")]
        assert not [args for args, _ in sink.events if args and args[0] is EventType.POLICY_BLOCK]
        # Only the recorded baseline and its replay reached the target; no child was started.
        assert target.values() == ["books", "books"]
        assert kit.manifest()["verdict"] == "REVIEW" and kit.manifest()["return_code"] is None
        # The approval really is spent: the ledger refuses the next call.
        again = kit.call("reflection", call_id="o2")
        assert again.policy_blocked and again.content.startswith("ORACLE_NOT_APPROVED: ")
        assert [decision.allowed for *_, decision in kit.authorized] == [True, False]
    # Paired: without the failure the same setup runs to a verdict and names the same record.
    with Target(vulnerable) as target:
        ran = kit_again(tmp_path, target, approvals=1).call("reflection")
        assert _finding(ran).verdict is Verdict.FAIL
        assert ran.approval_ref == "EXPERIMENT-ORACLE-GET"


@pytest.mark.parametrize("case", ["registered_secret", "cookie_of_the_record"])
def test_baseline_with_a_secret_in_its_path_is_review_without_a_request(
    tmp_path: Path, case: str
) -> None:
    """P2-3. The path is part of the address the child is given and of the capsule."""
    secret = "tok-9f8e7d6c5b4a3f2e"
    with Target(vulnerable) as target:
        kit = Kit(
            tmp_path, target, baseline=None, approvals=2,
            extra_secrets=(lambda: (secret,)) if case == "registered_secret" else None,
        )
        headers = {"Accept": "text/html"}
        if case == "cookie_of_the_record":
            headers["Cookie"] = f"sid={secret}"
        kit.record(f"/reset/{secret}/search?q=books", BASE, headers=headers)
        kit.record("/search?q=books", "h2", headers=headers)
        output = kit.call("reflection")
        finding = _finding(output)
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "UNVERIFIED_CANDIDATE:BASELINE_NOT_REPLAYABLE")
        # Nothing was approved, sent or started for it.
        assert len(target.requests) == 2 and kit.authorized == []
        assert output.approval_ref == "" and _evidence(finding) == []
        # The secret is in no artifact, and not in the finding or the tool result.
        for path in kit.artifact_root.rglob("*"):
            if path.is_file():
                assert secret.encode() not in path.read_bytes(), path.name
        assert secret not in output.content
        assert secret not in finding.title + finding.target + finding.rationale
        # Paired: the same parameter on a path without the secret runs.
        ran = kit.call("reflection", call_id="o2", baseline_call_id="h2")
        assert _finding(ran).verdict is Verdict.FAIL and len(kit.authorized) == 1


# --------------------------------------------------------------------------- auth binding (B2)
# A baseline recorded with an auth context is replayed only under that context: never
# unauthenticated, never under another account, and any context must be live and belong to
# this run and the baseline's origin. Refusals send nothing and spend no approval.


def _auth_store(target: Target) -> AuthContextStore:
    auth = AuthContextStore()
    for context_id in ("ctx", "other"):
        auth.register(context_id, operator_static=True, origin=target.url,
                      headers={"Authorization": f"Bearer {context_id}-token-0123456789"})
    auth.register("elsewhere", operator_static=True, origin="http://127.0.0.1:1",
                  headers={"Authorization": "Bearer elsewhere-token-0123"})
    return auth


def _record_with_context(store, auth, target: Target, worker: str, context_id: str) -> None:
    send_recorded(
        {"method": "GET", "url": target.url + "/search?q=books&page=2",
         "headers": {"Accept": "text/html"}, "auth_context_id": context_id},
        None, ToolContext(worker, BASE, timeout_s=5.0),
        store=store, limits=ToolLimits(), transport=None, proxy=None, auth_store=auth,
    )


def _refused(kit: Kit, target: Target, call_id: str, **arguments) -> None:
    before = len(target.requests)
    output = kit.call("reflection", call_id=call_id, **arguments)
    assert output.is_error, call_id
    assert output.content.startswith("AUTH_CONTEXT_UNAVAILABLE: "), output.content
    assert "'ctx'" not in output.content
    assert len(target.requests) == before and kit.authorized == []


def test_authenticated_own_baseline_is_replayed_only_with_its_own_context(
    tmp_path: Path,
) -> None:
    with Target(vulnerable) as target:
        auth = _auth_store(target)
        kit = Kit(tmp_path, target, auth_store=auth, baseline=None)
        _record_with_context(kit.store, auth, target, WORKER, "ctx")
        _refused(kit, target, "omitted")
        _refused(kit, target, "other-account", auth_context_id="other")
        _refused(kit, target, "other-origin", auth_context_id="elsewhere")
        # Paired allow: the recorded context replays the baseline authenticated.
        finding = _finding(kit.call("reflection", auth_context_id="ctx"))
        assert finding.verdict is Verdict.FAIL
        assert all(r["headers"].get("authorization") == "Bearer ctx-token-0123456789"
                   for r in target.requests[-3:])
        auth.invalidate("ctx")
        kit.authorized.clear()
        _refused(kit, target, "invalidated", auth_context_id="ctx")


def test_context_for_an_unauthenticated_baseline_must_match_run_and_origin(
    tmp_path: Path,
) -> None:
    with Target(vulnerable) as target:
        auth = _auth_store(target)
        kit = Kit(tmp_path, target, auth_store=auth)
        _refused(kit, target, "other-origin", auth_context_id="elsewhere")
        auth._get("other").run_id = "another-run"
        _refused(kit, target, "other-run", auth_context_id="other")
        auth._get("other").run_id = WORKER  # an unbound worker is its own cookie run
        assert _finding(kit.call("reflection", auth_context_id="other")).verdict is Verdict.FAIL


def test_masked_baseline_of_an_earlier_worker_binds_the_context_by_context_ref(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import oracle_support

    from base_harness.traffic import TrafficStore

    shared = TransactionStore(durable_sink=TrafficStore(":memory:"))
    monkeypatch.setattr(oracle_support, "TransactionStore", lambda: shared)

    def allow(_url):
        return True, ""

    with Target(vulnerable) as target:
        auth = _auth_store(target)
        kit = Kit(tmp_path, target, auth_store=auth, baseline=None)
        assert kit.store is shared
        with shared.worker_binding("w-src", "run-1", "intent-src", allow):
            _record_with_context(shared, auth, target, "w-src", "ctx")
        shared.discard("w-src")
        with shared.worker_binding(WORKER, "run-1", "intent-oracle", allow):
            reference, _ = shared.resolve_reference(WORKER, BASE, "w-src")
            assert reference["request"]["auth_context_id"] == "[masked]"
            assert reference["request"]["context_ref"].startswith("cr1-")
            _refused(kit, target, "omitted", source_worker_run_id="w-src")
            _refused(kit, target, "other-account", source_worker_run_id="w-src",
                     auth_context_id="other")
            _refused(kit, target, "mask", source_worker_run_id="w-src",
                     auth_context_id="[masked]")
            # Paired allow: the context the earlier worker used is bound through context_ref.
            output = kit.call("reflection", source_worker_run_id="w-src", auth_context_id="ctx")
            assert not output.is_error, output.content
            assert kit.authorized and kit.authorized[0][3].allowed


def test_masked_reference_without_its_source_worker_binds_no_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import copy

    import oracle_support

    from base_harness.redaction import projected_arguments
    from base_harness.tools.transactions import REFERENCE_KEY
    from base_harness.traffic import TrafficStore

    shared = TransactionStore(durable_sink=TrafficStore(":memory:"))
    monkeypatch.setattr(oracle_support, "TransactionStore", lambda: shared)

    def allow(_url):
        return True, ""

    resolve = shared.resolve_reference

    def without_source(*args, **kwargs):
        reference, reason = resolve(*args, **kwargs)
        if reference is None:
            return reference, reason
        reference = copy.deepcopy(reference)
        del reference[REFERENCE_KEY]["source_worker_run_id"]
        # A reference the parent run would issue: no substitute scope may make it bind.
        reference["request"]["context_ref"] = projected_arguments(
            {"auth_context_id": "ctx"}, "run-1"
        )["context_ref"]
        return reference, reason

    with Target(vulnerable) as target:
        auth = _auth_store(target)
        kit = Kit(tmp_path, target, auth_store=auth, baseline=None)
        with shared.worker_binding("w-src", "run-1", "intent-src", allow):
            _record_with_context(shared, auth, target, "w-src", "ctx")
        shared.discard("w-src")
        monkeypatch.setattr(shared, "resolve_reference", without_source)
        with shared.worker_binding(WORKER, "run-1", "intent-oracle", allow):
            _refused(kit, target, "no-source", source_worker_run_id="w-src",
                     auth_context_id="ctx")



# --------------------------------------------------------------------------- benign control


def _typed(request):
    """Accepts the recorded value only and answers any other form with an empty 403."""
    if request["params"].get("q") == "books":
        return safe(request)
    return 403, {}, ""


def _waf(request):
    if "<" in request["params"].get("q", "") or "'" in request["params"].get("q", ""):
        return page('{"code":"WAF_BLOCKED"}', 403)
    return safe(request)


@pytest.mark.parametrize("kind", ["reflection", "sqli", "open_redirect"])
def test_refusal_a_benign_control_shares_is_input_rejection(tmp_path: Path, kind: str) -> None:
    with Target(_typed) as target:
        kit = Kit(tmp_path, target)
        finding = _finding(kit.call(kind))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "NOT_OBSERVABLE:INPUT_REJECTED")
        # One host control after the child, cited and listed in the manifest.
        assert target.values()[-1] == "ptaictlZ9173"
        assert target.values()[2:-1] == expected_values(kind)
        assert _evidence(finding)[-1] == f"{CALL}.control"
        roles = [t["role"] for t in kit.manifest()["transactions"]]
        assert roles[0] == "baseline_replay" and roles[-1] == "benign_control"
        assert roles.count("benign_control") == 1


@pytest.mark.parametrize("kind", ["reflection", "sqli"])
def test_refusal_only_of_attack_input_stays_blocked_by_waf(tmp_path: Path, kind: str) -> None:
    with Target(_waf) as target:
        kit = Kit(tmp_path, target)
        finding = _finding(kit.call(kind))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "BLOCKED_BY_WAF:ATTACK_BLOCKED")
        assert target.values()[-1] == "ptaictlZ9173"
        assert kit.store.get(WORKER, f"{CALL}.control")["response"]["status"] == 200


def test_no_control_is_sent_without_a_refusal(tmp_path: Path) -> None:
    with Target(safe) as target:
        kit = Kit(tmp_path, target)
        assert _finding(kit.call("reflection")).verdict is Verdict.PASS
        assert "ptaictlZ9173" not in target.values()
        assert kit.store.get(WORKER, f"{CALL}.control") is None


def test_no_control_after_a_latched_gateway_refusal(tmp_path: Path) -> None:
    with Target(_typed) as target:
        kit = Kit(tmp_path, target, scenario={"before": [{"path": "/search?page=2"}]})
        finding = _finding(kit.call("reflection"))
        assert finding.reason_code == "NOT_OBSERVABLE:ORACLE_SCOPE_VIOLATION_BLOCKED"
        assert kit.manifest()["gateway"]["denied"] == 1
        # The children were refused, but the gateway had already refused a request.
        assert "ptaictlZ9173" not in target.values()
        assert kit.store.get(WORKER, f"{CALL}.control") is None
        roles = [t["role"] for t in kit.manifest()["transactions"]]
        assert "benign_control" not in roles
