"""Local synthetic-only originals, separately authorized recovery, and public report projection."""

import io
import json
import os
import stat
import subprocess
import sys
from contextlib import contextmanager
from unittest.mock import Mock
from zipfile import ZipFile

import httpx
import pytest
from test_reporter_workflow import ScriptedEngine

from base_harness.app import Harness
from base_harness.config import HarnessConfig
from base_harness.run_db import NAME, RunDB
from base_harness.server import LocalRunServer, ServerConfig
from base_harness.types import ObjectiveSpec

CANARY = b"SYNTHETIC-PRIVATE-CONTENT-473"
ORIGINAL = b"\x00\xffAuthorization: Bearer " + CANARY + b"\r\n\r\nbody\x00\x80"


def call(vault, key, runs, *argv, data=b"", source=None):
    with key.open("rb") as secret:
        return subprocess.run(
            [
                sys.executable,
                "-m",
                "base_harness.reviewer_vault",
                "--vault",
                str(vault),
                "--runs-root",
                str(runs),
                "--key-fd",
                str(secret.fileno()),
                *argv,
            ],
            input=data if source is None else None,
            stdin=source,
            capture_output=True,
            pass_fds=(secret.fileno(),),
            timeout=20,
        )


@pytest.fixture
def setup(tmp_path):
    reviewer = tmp_path / "reviewer"
    reviewer.mkdir(mode=0o700)
    key = reviewer / "key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    vault = reviewer / "vault"
    runs = tmp_path / "public"
    runs.mkdir()
    init = call(vault, key, runs, "init")
    assert init.returncode == 0, init.stderr
    public = bytes.fromhex(json.loads(init.stdout)["public_verification_key"])
    recovered = reviewer / "recovered"
    recovered.mkdir(mode=0o700)
    return vault, key, runs, public, recovered


@contextmanager
def server(root, public, create=False):
    harness = Harness(HarnessConfig(log_dir=root), original_receipt_public_key=public)
    manager = harness.create_manager(out_dir=root)
    try:
        if create:
            manager._factory = lambda spec, path: ScriptedEngine(path)
            for name in ["run_one", "run_two"]:
                manager.run(ObjectiveSpec("synthetic audit"), run_id=name)
        with (
            LocalRunServer(manager, ServerConfig(port=0)) as srv,
            httpx.Client(base_url=srv.url, trust_env=False) as c,
        ):
            yield c
    finally:
        manager.shutdown()


def submit(v, k, r, data=ORIGINAL, kind="original"):
    return call(v, k, r, "submit", "--run", "run_one", "--kind", kind, data=data)


def test_original_to_public_revision_restart_and_separate_recovery(setup):
    vault, key, runs, public, private = setup
    a = submit(vault, key, runs)
    assert a.returncode == 0 and CANARY not in a.stdout + a.stderr
    eid = json.loads(a.stdout)["evidence_id"]
    sealed = next(vault.glob("*.sealed"))
    assert sealed.stat().st_mode & 0o777 == 0o400 and CANARY not in sealed.read_bytes()
    snapshot = sealed.read_bytes()
    first = "/runs/run_one/report"
    opts = {"auto_discover": False, "original_evidence_ids": [eid]}
    archive_db = RunDB(runs / "run_one" / NAME)
    with server(runs, public, True) as c:
        assert c.post(first, json={"raw_bytes": CANARY.decode()}).status_code == 400
        assert c.post("/runs/run_two/report", json=opts).status_code == 400
        assert [m["revision"] for m in archive_db.history("run_one")] == [0]
        assert [m["revision"] for m in RunDB(runs / "run_two" / NAME).history("run_two")] == [0]
        assert not (runs / "run_two/revisions").exists()
        assert c.post(first, json={"auto_discover": False}).status_code == 200
        unchanged = archive_db.report("run_one", "json", 1)
        r = c.post(first, json=opts)
        assert r.status_code == 200, r.text
        assert CANARY not in r.content
        for fmt in ("json", "markdown", "csv", "evidence_zip"):
            response = c.get("/runs/run_one/exports/" + fmt)
            assert response.status_code == 200, response.text[:80]
            if fmt == "evidence_zip":
                with ZipFile(io.BytesIO(response.content)) as z:
                    assert all(CANARY not in z.read(n) for n in z.namelist())
            else:
                assert CANARY not in response.content
        published = {
            fmt: archive_db.report("run_one", fmt, 2) for fmt in ("json", "markdown")
        }
    # Each CLI invocation and each server instance starts afresh.
    with server(runs, public) as c:
        base = first + "/revisions/"
        assert c.get(base + "1").json()["report"]["original_evidence"] == {
            "status": "not_submitted",
            "ids": [],
        }
        archive = c.get(base + "2").json()
        assert not archive["run_loaded"]
        assert archive["report"]["original_evidence"] == {
            "status": "receipt_verified",
            "ids": [eid],
        }
        for req in [base + "2/items/v-a", base + "2/exports/json", base, first]:
            assert CANARY not in c.get(req).content
        assert c.get("/runs/run_one/originals/" + eid).status_code == 404
        response = c.get(base + "2/exports/evidence_zip")
        assert response.status_code == 200
        with ZipFile(io.BytesIO(response.content)) as z:
            assert all(CANARY not in z.read(n) and snapshot not in z.read(n) for n in z.namelist())
            assert json.loads(z.read("trace.json"))["report"]["original_evidence"]["ids"] == [eid]
    assert archive_db.report("run_one", "json", 1) == unchanged
    restored_db = RunDB(runs.parent / "restored.sqlite3")
    archive_db.backup(restored_db.path)
    for fmt, expected in published.items():
        assert restored_db.report("run_one", fmt, 2) == expected
    assert json.loads(published["json"])["original_evidence"]["ids"] == [eid]
    assert eid.encode() in published["markdown"]
    with archive_db.connect() as db:
        rows = db.execute(
            "SELECT revision, meta, json, markdown FROM public_reports ORDER BY revision"
        ).fetchall()
    assert [row[0] for row in rows] == [0, 1, 2]
    for _, meta, json_bytes, markdown in rows:
        for content in (meta.encode(), json_bytes, markdown):
            assert CANARY not in content and snapshot not in content
    for path in runs.rglob("*"):
        if path.is_file():
            assert CANARY not in path.read_bytes() and snapshot not in path.read_bytes()
    dst = private / "bytes"

    def retrieve(run, k=key, output=dst):
        return call(
            vault, k, runs, "read", "--run", run, "--evidence-id", eid, "--output", str(output)
        )

    wrong = private / "wrong"
    wrong.write_bytes(os.urandom(32))
    wrong.chmod(0o600)
    for r in [
        retrieve("run_two"),
        retrieve("run_one", wrong),
        retrieve("run_one", output=runs / "leak"),
    ]:
        assert r.returncode != 0 and CANARY not in r.stdout + r.stderr and not dst.exists()
    assert not (runs / "leak").exists()
    ok = retrieve("run_one")
    assert ok.returncode == 0 and CANARY not in ok.stdout + ok.stderr
    assert dst.read_bytes() == ORIGINAL and stat.S_IMODE(dst.stat().st_mode) == 0o400
    assert retrieve("run_one").returncode != 0 and dst.read_bytes() == ORIGINAL
    assert sealed.read_bytes() == snapshot
    with server(runs, None) as c:
        r = c.get(first + "/revisions/2")
        assert (r.status_code, r.json()["error"]["code"]) == (
            422,
            "original_reference_unverifiable",
        )


def test_missing_tampered_and_false_references(setup):
    vault, key, runs, public, private = setup
    eid = json.loads(submit(vault, key, runs).stdout)["evidence_id"]
    other = json.loads(submit(vault, key, runs, data=b"different").stdout)["evidence_id"]
    assert eid != other
    with server(runs, public, True) as c:
        report = "/runs/run_one/report"
        damaged = eid[:10] + ("A" if eid[10] != "A" else "B") + eid[11:]
        assert c.post(report, json={"original_evidence_ids": [damaged]}).status_code == 400
        assert (
            c.post(
                report, json={"original_evidence_ids": [eid], "auto_discover": False}
            ).status_code
            == 200
        )
        archive = RunDB(runs / "run_one" / NAME)
        suffixes = ("", "/exports/json", "/exports/evidence_zip")
        for suffix in suffixes:
            assert c.get(report + "/revisions/1" + suffix).status_code == 200
        doc = json.loads(archive.report("run_one", "json", 1))
        doc["original_evidence"]["ids"] = [damaged]
        with archive.connect(write=True) as db:
            db.execute(
                "UPDATE public_reports SET json=? WHERE revision=1", (json.dumps(doc).encode(),)
            )
        for suffix in suffixes:
            resp = c.get(report + "/revisions/1" + suffix)
            assert (resp.status_code, resp.json()["error"]["code"]) == (
                422,
                "original_reference_unverifiable",
            )
    from base_harness.original_receipts import verify_receipt

    file = vault / (verify_receipt(public, "run_one", eid).hex() + ".sealed")
    second = vault / (verify_receipt(public, "run_one", other).hex() + ".sealed")
    file.chmod(0o600)
    original = file.read_bytes()

    def read():
        r = call(
            vault,
            key,
            runs,
            "read",
            "--run",
            "run_one",
            "--evidence-id",
            eid,
            "--output",
            str(private / "out"),
        )
        assert r.returncode != 0 and r.stdout == b"" and not (private / "out").exists()
        return json.loads(r.stderr)["code"]

    for bad in [original[:-1] + bytes([original[-1] ^ 1]), second.read_bytes()]:
        file.write_bytes(bad)
        assert read() == "integrity_failure"
    file.unlink()
    assert read() == "original_missing"
    file.symlink_to(second)
    assert read() == "storage_or_input_failure"


def test_submission_absence_failure_permissions_and_store_isolation(setup, monkeypatch):
    from base_harness import reviewer_vault as vault_module

    vault, key, runs, _, _ = setup
    for kind, reason, data in [
        ("already_masked", "already_masked", b"[masked]"),
        ("not_collected", "not_collected", b""),
        ("original", "empty_submission", b""),
    ]:
        r = submit(vault, key, runs, data, kind)
        assert json.loads(r.stdout) == {"status": "original_unavailable", "reason": reason}
    source = runs / "masked"
    source.write_bytes(b"public only")
    with source.open("rb") as stream:
        r = call(
            vault, key, runs, "submit", "--kind", "original", "--run", "run_one", source=stream
        )
    assert json.loads(r.stdout)["reason"] == "stored_copy"
    assert not list(vault.glob("*.sealed"))
    assert call(runs / "misplaced", key, runs, "init").returncode != 0
    key.chmod(0o644)
    assert json.loads(submit(vault, key, runs).stderr)["code"] == "unsafe_key"
    key.chmod(0o600)
    vault.chmod(0o755)
    assert json.loads(submit(vault, key, runs).stderr)["code"] == "unsafe_storage"
    vault.chmod(0o700)
    # A failed atomic publication emits no receipt, and removes its pending ciphertext.
    from types import SimpleNamespace

    with key.open("rb") as fd:
        args = SimpleNamespace(
            vault=vault,
            runs_root=runs,
            key_fd=fd.fileno(),
            command="submit",
            run="run_one",
            kind="original",
        )
        monkeypatch.setattr(
            sys, "stdin", SimpleNamespace(buffer=io.BytesIO(ORIGINAL), isatty=lambda: False)
        )
        monkeypatch.setattr(os, "link", Mock(side_effect=OSError("synthetic failure")))
        with pytest.raises(vault_module.VaultError, match="storage_failed"):
            vault_module.execute(args)
    assert sorted(p.name for p in vault.iterdir()) == ["settings.json"]


def test_public_absence_reasons_and_no_raw_service_dependency(setup, monkeypatch):
    _, _, runs, public, _ = setup
    monkeypatch.setitem(sys.modules, "base_harness.reviewer_vault", None)
    with server(runs, public, True) as c:
        url = "/runs/run_one/report"
        for n, reason in enumerate(("already_masked", "not_collected", "storage_failed"), 1):
            response = c.post(
                url, json={"auto_discover": False, "original_unavailable_reason": reason}
            )
            assert response.status_code == 200, response.text
            archive = c.get(f"{url}/revisions/{n}").json()["report"]
            assert archive["original_evidence"] == {
                "status": "unavailable",
                "ids": [],
                "reason": reason,
            }
        leak = "arbitrary-unavailability-secret"
        bad = c.post(url, json={"original_unavailable_reason": leak})
        assert bad.status_code == 400 and leak not in bad.text
        assert c.get(url + "/revisions/4").status_code == 404


def test_legacy_archive_unknown_and_refuses_oversized_original(setup):
    vault, key, runs, public, _ = setup
    result = submit(vault, key, runs, data=b"x" * (16 * 1024 * 1024 + 1))
    assert result.returncode == 1 and json.loads(result.stderr)["code"] == "submission_too_large"
    assert not list(vault.glob("*.sealed"))
    with server(runs, public, True) as c:
        assert c.post("/runs/run_one/report", json={"auto_discover": False}).status_code == 200
        archive = RunDB(runs / "run_one" / NAME)
        before = archive.report("run_one", "json", 0)
        assert "original_evidence" not in json.loads(before)
        view = c.get("/runs/run_one/report/revisions/0").json()
        assert view["report"]["original_evidence"] == {"status": "legacy_unknown", "ids": []}
        assert archive.report("run_one", "json", 0) == before


def test_no_overwrite_on_collision_and_wrong_key_location(setup, monkeypatch):
    from types import SimpleNamespace

    from base_harness import reviewer_vault as reviewer
    from base_harness.original_receipts import verify_receipt

    vault, key, runs, public, _ = setup
    existing = json.loads(submit(vault, key, runs).stdout)["evidence_id"]
    token = verify_receipt(public, "run_one", existing)
    sealed = vault / (token.hex() + ".sealed")
    before = sealed.read_bytes()
    urandom = os.urandom
    with key.open("rb") as fd:
        args = SimpleNamespace(
            vault=vault,
            runs_root=runs,
            key_fd=fd.fileno(),
            command="submit",
            run="run_one",
            kind="original",
        )
        with monkeypatch.context() as patch:
            patch.setattr(os, "urandom", lambda n: token if n == 16 else urandom(n))
            patch.setattr(
                sys,
                "stdin",
                SimpleNamespace(buffer=io.BytesIO(b"replacement"), isatty=lambda: False),
            )
            with pytest.raises(reviewer.VaultError, match="storage_failed"):
                reviewer.execute(args)
    assert sealed.read_bytes() == before and list(vault.glob("*.sealed")) == [sealed]
    # A private-looking key under the configured public root must still be refused.
    misplaced = runs / "synthetic-key"
    misplaced.write_bytes(key.read_bytes())
    misplaced.chmod(0o600)
    r = submit(vault, misplaced, runs)
    assert r.returncode != 0 and json.loads(r.stderr)["code"] == "unsafe_key"
