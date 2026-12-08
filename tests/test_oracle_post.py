"""POST baselines (location json_body / form_body) through the whole pentest_oracle tool.

Contract owner: tools/builtin/oracle/adapter.py with baseline.py and gateway.py. If it breaks,
the target receives a state-changing request nobody approved for that method, a body in which
more than the target field changed, or a report shows a verdict the recorded POST exchanges do
not bear out. Real here: a loopback HTTP target that parses the bodies it receives, the
gateway, the recorded sending path, the TransactionStore, the child process and the Policy
Guard. Fake: the runner's judgement (tests/fixtures/oracle/fake_runner.py), which sends what
ptai sends: bodiless GET requests to the gateway. A pass says nothing about ptai itself.
"""

from __future__ import annotations

import json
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

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.oracle.catalog import ORACLE_KINDS, REFLECT_TOKEN
from base_harness.types import Verdict
from base_harness.verdict_tiers import owned_http_anchor

KINDS = sorted(ORACLE_KINDS)
PASSING = [kind for kind in KINDS if kind != "sqli"]
SIBLING = "SIBLING-VALUE-7f3"
BODIES = {
    "json_body": ("application/json", f'{{"q": "books", "page": 2, "note": "{SIBLING}"}}'),
    "form_body": (
        "application/x-www-form-urlencoded; charset=UTF-8", f"q=books&page=2&note={SIBLING}"),
}
LOCATIONS = sorted(BODIES)
# What the target reads from every request of a call: the siblings as they were recorded.
SIBLINGS = {"json_body": {"page": 2, "note": SIBLING}, "form_body": {"page": "2", "note": SIBLING}}


def _record(kit: Kit, location: str, call_id: str = BASE, *, body: str | None = None,
            path: str = "/search") -> None:
    content_type, default = BODIES[location]
    kit.record(path, call_id, method="POST", body=default if body is None else body, headers={
        "Content-Type": content_type, "Accept": "text/html", "User-Agent": "recorder",
        "Cookie": "sid=recorded-cookie"})


def _kit(tmp_path: Path, target: Target, location: str, **options) -> Kit:
    options.setdefault("methods", ("GET", "POST"))
    tmp_path.mkdir(parents=True, exist_ok=True)
    kit = Kit(tmp_path, target, baseline=None, **options)
    _record(kit, location)
    return kit


def _finding(output):
    assert not output.is_error, output.content
    (finding,) = output.findings
    return finding


def _upstream_is_the_recorded_post(target: Target, location: str, *, skip: int = 0) -> None:
    """Every request the target received is the recorded POST with only `q` varying."""
    for request in target.requests[skip:]:
        assert (request["method"], request["path"], request["query"]) == ("POST", "/search", [])
        assert request["headers"]["content-type"] == BODIES[location][0]
        assert request["headers"]["accept"] == "text/html"
        assert {k: v for k, v in request["fields"].items() if k != "q"} == SIBLINGS[location]
        assert list(request["fields"]) == ["q", "page", "note"]
        assert isinstance(request["fields"]["q"], str)


def _answers(status: int):
    """Answers the recorded value as recorded and every other value with `status`."""
    def app(request):
        if request["params"].get("q") == "books":
            return page("<p>results for books</p>")
        if 300 <= status <= 399:
            return page("", status, Location="/login?next=%2Fsearch")
        return page("refused", status)
    return app


# --------------------------------------------------------------------------- FAIL


@pytest.mark.parametrize("location", LOCATIONS)
@pytest.mark.parametrize("kind", KINDS)
def test_fail_over_a_post_body_changes_one_field_and_cites_owned_post_records(
    tmp_path: Path, kind: str, location: str
) -> None:
    spec = ORACLE_KINDS[kind]
    with Target(vulnerable) as target:
        kit = _kit(tmp_path, target, location)
        output = kit.call(kind, location=location)
        finding = _finding(output)
        assert (finding.verdict, finding.reason_code, finding.check) == (
            Verdict.FAIL, "ORACLE_VERIFIED", spec.check)
        assert finding.target == f"{target.url}/search" and "POST /search (q)" in finding.title
        per_attempt = spec.attack_requests_per_attempt + spec.control_requests_per_attempt
        ids = [ref.call_id for ref in finding.evidence]
        assert ids == [CALL] + [f"{CALL}.http.{i:04d}" for i in range(1, 3 * per_attempt + 1)]
        for call_id in ids:
            record = kit.store.get(WORKER, call_id)
            assert owned_http_anchor(record, call_id=call_id, worker_run_id=WORKER)
            assert (record["request"]["method"], record["producer_call_id"]) == ("POST", CALL)
            assert record["request"]["query"] == []
        # The target: the recording, the host's replay of it, then the oracle inputs, all as
        # the recorded POST. The credential of the recording was not sent again.
        assert len(target.requests) == 2 + 3 * per_attempt
        assert target.values()[:2] == ["books", "books"]
        assert target.values()[2:] == expected_values(kind)[: 3 * per_attempt]
        _upstream_is_the_recorded_post(target, location)
        for request in target.requests[1:]:
            assert "cookie" not in request["headers"]
            assert "fake-ptai" not in request["headers"].get("user-agent", "")
        # One approval, of the recorded method, for the URL.
        assert [(m, u, w, d.allowed) for m, u, w, d in kit.authorized] == [
            ("POST", f"{target.url}/search", WORKER, True)]
        assert (output.approval_ref, output.approval_remaining) == ("EXPERIMENT-ORACLE-POST", 0)
        # Artifacts name the fields and hold none of the sibling values; the portable capsule
        # shows the child's GET, so it is marked as not replaying on its own.
        request_json = json.loads((kit.directory() / "request.json").read_text("utf-8"))
        assert request_json["baseline"]["method"] == "POST"
        assert request_json["baseline"]["location"] == location
        assert request_json["baseline"]["body_names"] == ["q", "page", "note"]
        assert request_json["baseline"]["header_names"] == ["Accept", "Content-Type"]
        portable = json.loads((kit.directory() / "capsule.portable.json").read_text("utf-8"))
        assert portable["replayable_without_harness"] is False
        manifest = kit.manifest()
        assert (manifest["verdict"], manifest["gateway"]["denied"]) == ("FAIL", 0)
        assert all(t["request_body_sha256"] for t in manifest["transactions"])
        for path in kit.directory().iterdir():
            assert SIBLING.encode() not in path.read_bytes(), path.name
            assert b"recorded-cookie" not in path.read_bytes(), path.name


@pytest.mark.parametrize("location", LOCATIONS)
def test_child_is_told_one_parameter_and_nothing_of_the_post(tmp_path: Path, location: str) -> None:
    dump = tmp_path / "child_view.json"
    with Target(vulnerable) as target:
        kit = _kit(tmp_path, target, location, scenario={"dump": str(dump)})
        assert _finding(kit.call("reflection", location=location)).verdict is Verdict.FAIL
        raw = dump.read_text("utf-8")
        for hidden in (SIBLING, target.url, f"127.0.0.1:{target.port}", BODIES[location][0],
                       "recorded-cookie"):
            assert hidden not in raw
        job = json.loads(json.loads(raw)["stdin"])
        assert job["finding"]["target"].startswith("http://127.0.0.1:")
        assert job["finding"]["target"].endswith("/search?q=books")
        assert job["finding"]["verification_recipe"] == {"oracle": "http_reflect", "param": "q"}
        # Paired: the sibling value did reach the target in every request of the call.
        assert all(r["fields"]["note"] == SIBLING for r in target.requests)


@pytest.mark.parametrize("location", LOCATIONS)
def test_loop_attests_a_fail_over_a_post_baseline(tmp_path: Path, location: str) -> None:
    with Target(vulnerable) as target:
        kit = _kit(tmp_path, target, location)
        result, _, _ = run_in_loop(kit, "reflection", location=location)
        (finding,) = result.findings
        assert finding.verdict is Verdict.FAIL and len(result.host_attestations) == 1


# --------------------------------------------------------------------------- PASS and REVIEW


@pytest.mark.parametrize("location", LOCATIONS)
@pytest.mark.parametrize("kind", PASSING)
def test_clean_negative_over_a_post_body_is_a_scoped_pass(
    tmp_path: Path, kind: str, location: str
) -> None:
    with Target(safe) as target:
        kit = _kit(tmp_path, target, location)
        finding = _finding(kit.call(kind, location=location))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.PASS, "NO_ORACLE_SIGNAL_IN_SCOPE")
        assert finding.limitations and finding.confirmed_impact == ""
        assert target.values()[2:] == expected_values(kind)
        _upstream_is_the_recorded_post(target, location)
        assert len(finding.evidence) == 1 + ORACLE_KINDS[kind].max_requests(3)
        assert "capsule.portable.json" not in {p.name for p in kit.directory().iterdir()}


def test_sqli_clean_negative_over_a_post_body_stays_review(tmp_path: Path) -> None:
    with Target(safe) as target:
        kit = _kit(tmp_path, target, "json_body")
        finding = _finding(kit.call("sqli", location="json_body"))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "UNVERIFIED_CANDIDATE:ORACLE_NO_SIGNAL")
        assert target.values()[2:] == expected_values("sqli")


@pytest.mark.parametrize("location", LOCATIONS)
@pytest.mark.parametrize(("status", "reason"), [
    (401, "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED"),
    (407, "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED"),
    (302, "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED"),   # a redirect the baseline does not make
    (500, "NOT_OBSERVABLE:RESPONSE_STATUS_CHANGED"),
    (503, "NOT_OBSERVABLE:RESPONSE_NOT_OBSERVED"),
    # Every value but the recorded one gets the same 403, the host's benign control too: the
    # application rejects the input form, which is not an attack block.
    (403, "NOT_OBSERVABLE:INPUT_REJECTED"),
    (429, "BLOCKED_BY_WAF:ATTACK_BLOCKED"),
])
def test_post_inputs_the_application_did_not_handle_are_review_never_pass(
    tmp_path: Path, status: int, reason: str, location: str
) -> None:
    with Target(_answers(status)) as target:
        kit = _kit(tmp_path, target, location)
        finding = _finding(kit.call("reflection", location=location))
        assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, reason)
        assert finding.missing_evidence
        # The requests went out as the recorded POST and are cited; the conclusion is withheld.
        # One benign control follows a 403 (never a 429, which is not about the input).
        controlled = status == 403
        assert target.values()[2:] == [REFLECT_TOKEN] * 3 + ["ptaictlZ9173"] * controlled
        _upstream_is_the_recorded_post(target, location)
        assert len(finding.evidence) == 4 + controlled
        assert kit.manifest()["verdict"] == "REVIEW"
    # Paired: the same call against a target that answers the inputs itself is a PASS.
    with Target(safe) as target:
        again = _kit(tmp_path / "again", target, location)
        assert _finding(again.call("reflection", location=location)).verdict is Verdict.PASS


@pytest.mark.parametrize(("status", "reason"), [
    (403, "BLOCKED_BY_WAF:BASELINE_BLOCKED"),
    (401, "NOT_OBSERVABLE:BASELINE_NOT_REPRODUCED"),
    (500, "NOT_OBSERVABLE:BASELINE_NOT_REPRODUCED"),
])
def test_post_baseline_that_no_longer_answers_as_recorded_starts_no_child(
    tmp_path: Path, status: int, reason: str
) -> None:
    seen: list[int] = []

    def app(request):
        seen.append(1)
        return page("<p>ok</p>") if len(seen) == 1 else page("no", status)

    with Target(app) as target:
        kit = _kit(tmp_path, target, "json_body", scenario={"spawn": str(tmp_path / "pid")})
        finding = _finding(kit.call("reflection", location="json_body"))
        assert (finding.verdict, finding.reason_code) == (Verdict.REVIEW, reason)
        # The recording and the host's one replay of it; no oracle input was sent.
        assert target.values() == ["books", "books"] and not (tmp_path / "pid").exists()


# --------------------------------------------------------------------------- approval


@pytest.mark.parametrize("location", LOCATIONS)
def test_a_get_approval_never_authorizes_a_post_baseline(tmp_path: Path, location: str) -> None:
    """The guard is asked for the recorded method. A run whose tool admits POST baselines but
    whose guard holds only a GET approval sends nothing and spends nothing."""
    with Target(vulnerable) as target:
        kit = _kit(tmp_path, target, location, approval_methods=("GET",),
                   scenario={"spawn": str(tmp_path / "pid")})
        output = kit.call("reflection", location=location)
        assert output.is_error and output.content.startswith("ORACLE_NOT_APPROVED: ")
        assert output.policy_blocked and output.approval_ref == "" and output.findings == ()
        assert [(m, u, d.allowed) for m, u, _, d in kit.authorized] == [
            ("POST", f"{target.url}/search", False)]
        assert len(target.requests) == 1 and target.requests[0]["method"] == "POST"
        assert kit.store.ids(WORKER) == [BASE]
        assert not (tmp_path / "pid").exists() and not kit.artifact_root.exists()
        # The GET approval was not spent on the refusal: a GET baseline still runs once.
        kit.record("/search?q=books&page=2", "g1")
        ran = kit.call("reflection", call_id="o2", baseline_call_id="g1")
        assert _finding(ran).verdict is Verdict.FAIL
        assert (ran.approval_ref, ran.approval_remaining) == ("EXPERIMENT-ORACLE-GET", 0)
        assert [r["method"] for r in target.requests[2:]] == ["GET"] * 4
    # Paired: with a POST approval the refused call runs.
    with Target(vulnerable) as target:
        allowed = _kit(tmp_path / "allowed", target, location)
        ran = allowed.call("reflection", location=location)
        assert _finding(ran).verdict is Verdict.FAIL
        assert ran.approval_ref == "EXPERIMENT-ORACLE-POST"
        # Its GET approval is a different record and is still whole.
        allowed.record("/search?q=books&page=2", "g1")
        get = allowed.call("reflection", call_id="o2", baseline_call_id="g1")
        assert (get.approval_ref, get.approval_remaining) == ("EXPERIMENT-ORACLE-GET", 0)
        # One call each: a second POST call is refused before any request.
        before = len(target.requests)
        again = allowed.call("reflection", call_id="o3", location=location)
        assert again.is_error and again.content.startswith("ORACLE_NOT_APPROVED: ")
        assert len(target.requests) == before


def test_a_run_without_post_offers_no_body_location_and_refuses_a_post_baseline(
    tmp_path: Path,
) -> None:
    with Target(vulnerable) as target:
        kit = _kit(tmp_path, target, "json_body", methods=("GET",))
        assert kit.tool.parameters["properties"]["location"]["enum"] == ["query"]
        for location in ("json_body", "form_body", "query"):
            output = kit.call("reflection", call_id=f"o-{location}", location=location)
            assert output.is_error and output.content.startswith(
                "BASELINE_METHOD_UNSUPPORTED: "), location
        assert kit.authorized == [] and len(target.requests) == 1
        assert not kit.artifact_root.exists()
        # Paired: the GET approval is whole and a GET baseline runs.
        kit.record("/search?q=books&page=2", "g1")
        ran = kit.call("reflection", baseline_call_id="g1")
        assert _finding(ran).verdict is Verdict.FAIL and ran.approval_remaining == 0
    with Target(vulnerable) as target:
        only_post = _kit(tmp_path / "post", target, "json_body", methods=("POST",))
        assert only_post.tool.parameters["properties"]["location"]["enum"] == [
            "json_body", "form_body"]
        only_post.record("/search?q=books", "g1")
        refused = only_post.call("reflection", call_id="o2", baseline_call_id="g1")
        assert refused.content.startswith("BASELINE_METHOD_UNSUPPORTED: ")
        assert only_post.authorized == []
        (tmp_path / "both").mkdir()
        both = Kit(tmp_path / "both", target, methods=("GET", "POST"))
        assert both.tool.parameters["properties"]["location"]["enum"] == [
            "query", "json_body", "form_body"]


def test_rejected_post_calls_send_nothing_and_leave_the_one_approval_for_a_valid_call(
    tmp_path: Path,
) -> None:
    with Target(vulnerable) as target:
        kit = _kit(tmp_path, target, "json_body", approvals=1)
        _record(kit, "form_body", "form")
        _record(kit, "json_body", "nested", body='{"q": "books", "filter": {"x": 1}}')
        _record(kit, "json_body", "broken", body='{"q": "books"')
        _record(kit, "json_body", "queried", path="/search?page=2")
        _record(kit, "json_body", "cut")
        kit.store.get(WORKER, "cut")["request"]["body"]["truncated"] = True
        kit.record("/search?q=books", "get")
        recorded = len(target.requests)
        cases = [
            ({"target_param": "nope"}, "TARGET_PARAM_NOT_FOUND"),
            ({"location": "form_body"}, "BASELINE_BODY_UNSUPPORTED"),       # a JSON record
            ({"location": "query"}, "BASELINE_LOCATION_MISMATCH"),
            ({"baseline_call_id": "form"}, "BASELINE_BODY_UNSUPPORTED"),    # a form record
            ({"baseline_call_id": "get"}, "BASELINE_LOCATION_MISMATCH"),
            ({"baseline_call_id": "nested"}, "BASELINE_BODY_UNSUPPORTED"),
            ({"baseline_call_id": "broken"}, "BASELINE_BODY_UNSUPPORTED"),
            ({"baseline_call_id": "queried"}, "BASELINE_BODY_UNSUPPORTED"),
            ({"baseline_call_id": "cut"}, "BASELINE_BODY_UNSUPPORTED"),
            ({"baseline_call_id": "missing"}, "BASELINE_NOT_FOUND"),
            ({"location": "header"}, "ORACLE_KIND_UNSUPPORTED"),
        ]
        for index, (changes, code) in enumerate(cases):
            arguments = {"location": "json_body", **changes}
            output = kit.call("reflection", call_id=f"bad{index}", **arguments)
            assert output.is_error and output.content.startswith(f"{code}: "), changes
            assert output.findings == () and output.approval_ref == ""
        assert kit.authorized == [] and len(target.requests) == recorded
        assert not kit.artifact_root.exists()
        # The single approval is still there for the valid call.
        ran = kit.call("reflection", location="json_body")
        assert _finding(ran).verdict is Verdict.FAIL
        assert (ran.approval_ref, ran.approval_remaining) == ("EXPERIMENT-ORACLE-POST", 0)


# --------------------------------------------------------------------------- not replayable


@pytest.mark.parametrize(("location", "body"), [
    ("json_body", '{"q": "books", "password": "hunter2-PASSWORD"}'),
    ("json_body", '{"q": "books", "token": "hunter2-PASSWORD"}'),
    ("json_body", '{"q": "books", "ref": "REGISTERED-SECRET"}'),
    ("json_body", '{"q": "books", "note": "[masked]"}'),
    ("form_body", "q=books&password=hunter2-PASSWORD"),
    ("form_body", "q=books&client_secret=hunter2-PASSWORD"),
    ("form_body", "q=books&ref=REGISTERED-SECRET"),
    ("form_body", "q=books&note=%5Bmasked%5D"),
])
def test_post_body_with_a_credential_or_a_mask_is_review_without_a_request(
    tmp_path: Path, location: str, body: str
) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, baseline=None, methods=("GET", "POST"),
                  extra_secrets=lambda: ("REGISTERED-SECRET",))
        _record(kit, location, body=body)
        finding = _finding(kit.call("reflection", location=location))
        assert (finding.verdict, finding.reason_code) == (
            Verdict.REVIEW, "UNVERIFIED_CANDIDATE:BASELINE_NOT_REPLAYABLE")
        assert len(target.requests) == 1 and kit.authorized == [] and finding.evidence == ()
        for path in kit.artifact_root.rglob("*"):
            if path.is_file():
                data = path.read_bytes()
                assert b"hunter2-PASSWORD" not in data and b"REGISTERED-SECRET" not in data
        # Paired: a body of the same shape without it runs, on the approval left whole.
        _record(kit, location, "h2")
        ran = kit.call("reflection", call_id="o2", baseline_call_id="h2", location=location)
        assert _finding(ran).verdict is Verdict.FAIL and ran.approval_remaining == 0


def test_a_credential_named_target_field_is_review_without_a_request(tmp_path: Path) -> None:
    with Target(vulnerable) as target:
        kit = Kit(tmp_path, target, baseline=None, methods=("POST",))
        _record(kit, "form_body", body="q=books&token=abc")
        finding = _finding(kit.call("reflection", location="form_body", target_param="token"))
        assert finding.reason_code == "UNVERIFIED_CANDIDATE:BASELINE_NOT_REPLAYABLE"
        assert len(target.requests) == 1 and kit.authorized == []


# --------------------------------------------------------------------------- auth context

COOKIE = "SECRET-COOKIE-1234567"
TOKEN = "SECRET-TOKEN-abcdefgh"


def _echo(request):
    headers = request["headers"]
    return page(
        f"<p>{request['params'].get('q', '')}</p><p>cookie={headers.get('cookie', '')}</p>"
        f"<p>auth={headers.get('authorization', '')}</p>")


@pytest.mark.parametrize("location", LOCATIONS)
def test_auth_context_is_injected_into_the_rebuilt_post_and_stays_in_the_host(
    tmp_path: Path, location: str
) -> None:
    dump = tmp_path / "child_view.json"
    registered: set[str] = set()
    auth = AuthContextStore(secret_observer=registered.update)
    with Target(_echo) as target:
        auth.register("ctx", origin=target.url, operator_static=True, headers={
            "Cookie": f"sid={COOKIE}", "Authorization": f"Bearer {TOKEN}"})
        kit = _kit(tmp_path, target, location, auth_store=auth,
                   scenario={"dump": str(dump)}, extra_secrets=lambda: tuple(registered))
        finding = _finding(kit.call("reflection", location=location, auth_context_id="ctx"))
        assert finding.verdict is Verdict.FAIL
        # Presence: the replay and every oracle input carried the context's credentials in a
        # POST whose siblings are the recorded ones.
        sent = target.requests[1:]
        assert [r["params"]["q"] for r in sent] == ["books"] + [REFLECT_TOKEN] * 3
        _upstream_is_the_recorded_post(target, location)
        for request in sent:
            assert f"sid={COOKIE}" in request["headers"]["cookie"]
            assert request["headers"]["authorization"] == f"Bearer {TOKEN}"
            assert "child-cookie" not in request["headers"]["cookie"]
        # Absence: what the child was given and read, and every artifact byte.
        raw = dump.read_text("utf-8")
        for mark in (COOKIE, TOKEN, SIBLING):
            assert mark not in raw
            for path in kit.artifact_root.rglob("*"):
                if path.is_file():
                    assert mark.encode() not in path.read_bytes(), path.name
        assert COOKIE in json.dumps(kit.store.get(WORKER, CALL))  # the host's private record
