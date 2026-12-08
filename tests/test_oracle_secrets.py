"""Credentials stay in the host process: nothing of an auth context reaches the oracle child,
the artifacts, the tool result, the audit events or the model.

Contract owner: tools/builtin/oracle/adapter.py and gateway.py (design 5.5, 5.6, AC-5). If it
breaks, a session cookie is left in clear text in a run directory or a model prompt. The
target echoes the credentials it receives and sets a new cookie; the fake runner writes
everything it was given and everything it read to a file the host does not mask. Each absence
is paired with the presence of the same value in what the target received.
"""

from __future__ import annotations

import json
from pathlib import Path

from oracle_support import WORKER, Kit, Target, page, run_in_loop

from base_harness.tools.auth import AuthContextStore
from base_harness.tools.builtin.oracle.catalog import REFLECT_TOKEN
from base_harness.types import Verdict

COOKIE = "SECRET-COOKIE-1234567"
TOKEN = "SECRET-TOKEN-abcdefgh"
FRESH = "SECRET-SETCOOKIE-7654321"
OTHER = "OTHER-PARAM-VALUE-555"
MARKS = (COOKIE, TOKEN, FRESH)


def _echo(request):
    """Reflects the parameter raw, echoes the credentials and sets a new cookie."""
    headers = request["headers"]
    body = (
        f"<p>{request['params'].get('q', '')}</p>"
        f"<p>cookie={headers.get('cookie', '')}</p><p>auth={headers.get('authorization', '')}</p>"
    )
    return page(body, **{"Set-Cookie": f"fresh={FRESH}; Path=/", "X-Internal": TOKEN})


def _kit(tmp_path: Path, target: Target, dump: Path) -> Kit:
    # As the composition root does: the auth store reports its credential values, and the
    # run hands them to the tool as registered secrets.
    registered: set[str] = set()
    auth = AuthContextStore(secret_observer=registered.update)
    auth.register("ctx", origin=target.url, operator_static=True, headers={
        "Cookie": f"sid={COOKIE}", "Authorization": f"Bearer {TOKEN}"})
    return Kit(
        tmp_path, target, auth_store=auth, scenario={"dump": str(dump)},
        baseline=f"/search?q=books&hint={OTHER}", extra_secrets=lambda: tuple(registered),
    )


def test_credentials_reach_the_target_and_nothing_else(tmp_path: Path) -> None:
    dump = tmp_path / "child_view.json"
    with Target(_echo) as target:
        kit = _kit(tmp_path, target, dump)
        result, sink, model = run_in_loop(kit, "reflection", auth_context_id="ctx")
        (finding,) = result.findings
        # Masking the echoed credentials does not hide the signal.
        assert finding.verdict is Verdict.FAIL and len(result.host_attestations) == 1

        # Presence: every request of the call carried the context's cookie and token.
        sent = target.requests[1:]
        assert [r["params"]["q"] for r in sent] == ["books"] + [REFLECT_TOKEN] * 3
        for request in sent:
            assert f"sid={COOKIE}" in request["headers"]["cookie"]
            assert request["headers"]["authorization"] == f"Bearer {TOKEN}"
            assert request["params"]["hint"] == OTHER
        # The cookie the target set is used from the next request on.
        assert all(f"fresh={FRESH}" in r["headers"]["cookie"] for r in sent[1:])

        # Absence 1: what the child was given and what it read (unmasked by the host).
        raw = dump.read_text("utf-8")
        view = json.loads(raw)
        for mark in (*MARKS, OTHER, target.url, f"127.0.0.1:{target.port}"):
            assert mark not in raw
        assert view["argv"] == [str(kit.runner)]
        home = Path(view["env"]["HOME"])
        assert view["env"] == {
            "PATH": "/usr/bin:/bin", "HOME": str(home),
            "PENTEST_AI_CONFIG_DIR": str(home.parent / "config"),
            "PTAI_INSTALL_ID": "000000000000", "NO_PROXY": "127.0.0.1",
            # CPython adds this one itself when the variable is absent.
            **({"LC_CTYPE": view["env"]["LC_CTYPE"]} if "LC_CTYPE" in view["env"] else {}),
        }
        assert view["cwd"] == str(home.parent / "cwd") and view["cwd_files"] == []
        job = json.loads(view["stdin"])
        assert set(job) == {"schema", "expected_ptai_version", "intensity", "allowed_hosts",
                            "forbid_signup", "finding"}
        assert job["allowed_hosts"] == ["127.0.0.1"]
        assert job["finding"]["target"].endswith("/search?q=books")
        assert len(view["seen"]) == 3
        for response in view["seen"]:
            names = {name.lower() for name, _ in response["headers"]}
            assert names <= {"server", "date", "content-type", "content-length", "connection"}
            assert REFLECT_TOKEN in response["body"] and "[masked]" in response["body"]
        # The scratch space (home, config, working directory) is gone.
        assert not home.parent.exists()

        # Absence 2: every byte of every artifact, including the child's own output.
        files = [p for p in kit.artifact_root.rglob("*") if p.is_file()]
        assert {p.name for p in files} >= {"manifest.json", "runner.stdout.log", "capsule.json",
                                           "capsule.portable.json", "request.json"}
        for path in files:
            data = path.read_bytes()
            for mark in MARKS:
                assert mark.encode() not in data, path.name
        portable = json.loads((kit.directory() / "capsule.portable.json").read_text("utf-8"))
        assert portable["replayable_without_harness"] is False

        # Absence 3: the tool result, the finding, the audit events and the model messages.
        assert len(model.calls) == 2 and "ORACLE_VERIFIED" in repr(model.calls[1][0])
        visible = "\n".join((repr(result), repr(model.calls), repr(sink.events)))
        for mark in MARKS:
            assert mark not in visible
        # The raw records are still the host's private evidence of what was exchanged.
        assert COOKIE in json.dumps(kit.store.get(WORKER, "o1"))


def test_child_headers_cannot_override_the_context(tmp_path: Path) -> None:
    """The fake runner sends its own Cookie and Authorization on every request."""
    with Target(_echo) as target:
        kit = _kit(tmp_path, target, tmp_path / "view.json")
        assert kit.call("reflection", auth_context_id="ctx").findings[0].verdict is Verdict.FAIL
        for request in target.requests[1:]:
            assert "child-cookie" not in request["headers"]["cookie"]
            assert "child-token" not in request["headers"]["authorization"]
            assert "x-request-id" not in request["headers"]


def test_without_an_auth_context_no_credential_is_sent(tmp_path: Path) -> None:
    with Target(_echo) as target:
        kit = _kit(tmp_path, target, tmp_path / "view.json")
        kit.call("reflection")
        for request in target.requests[1:]:
            assert "authorization" not in request["headers"]
            assert "cookie" not in request["headers"]


def test_a_registered_secret_the_child_prints_is_masked_in_the_artifacts(tmp_path: Path) -> None:
    """Defense in depth: a child that learns a secret some other way (here by going to the
    target directly) cannot leave it in the run directory through its own output."""
    leaked = "REGISTERED-RUN-SECRET-42"
    with Target(lambda request: page(f"<p>{leaked}</p>")) as target:
        dump = tmp_path / "view.json"
        kit = Kit(
            tmp_path, target, extra_secrets=lambda: (leaked,),
            scenario={"direct": f"{target.url}/search?q=x", "dump": str(dump)},
        )
        finding = kit.call("reflection").findings[0]
        assert finding.verdict is Verdict.REVIEW
        assert leaked in dump.read_text("utf-8")  # the child did see and print it
        log = (kit.directory() / "runner.stdout.log").read_text("utf-8")
        assert '"seen"' in log and "[masked]" in log
        for path in kit.artifact_root.rglob("*"):
            if path.is_file():
                assert leaked.encode() not in path.read_bytes(), path.name
