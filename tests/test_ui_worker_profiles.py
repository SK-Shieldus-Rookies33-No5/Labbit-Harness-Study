"""HTTP contract for editing repository-backed worker profiles."""

import json
import urllib.error
import urllib.request
from pathlib import Path

from base_harness import worker_profiles
from base_harness.ui_jobs import UiJobServer, UiJobService


def request(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        response = urllib.request.urlopen(req, timeout=5)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        return response.status, json.load(response)


def test_profile_crud_and_invalid_changes_preserve_files(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "capabilities"
    profiles = root / "profiles" / "workers"
    skills = root / "skills"
    profiles.mkdir(parents=True)
    skills.mkdir()
    (skills / "guide.md").write_text("guide", encoding="utf-8")
    (skills / "unused-dangling.md").symlink_to("missing.md")
    (profiles / "general.json").write_text(json.dumps({
        "schema_version": 1, "id": "general", "allowed_tools": None, "skill_paths": []
    }), encoding="utf-8")
    (profiles / "bola_idor.json").write_text(json.dumps({
        "schema_version": 1, "id": "bola_idor", "allowed_tools": [], "skill_paths": []
    }), encoding="utf-8")
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    svc = UiJobService(experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs")
    try:
        with UiJobServer(svc, port=0) as server:
            url = server.url + "/worker-profiles"
            draft = {"id": "custom", "allowed_tools": ["read_file"],
                     "private_tools": [], "skill_paths": ["guide.md"], "selection": None}
            assert request(url, "POST", draft) == (201, {"id": "custom"})
            assert worker_profiles.select_profile("custom").allowed_tools == ("read_file",)
            assert request(url, "POST", draft)[0] == 409
            path = profiles / "custom.json"
            original = path.read_bytes()
            assert request(url, "POST", {**draft, "id": "dup", "skill_paths": ["guide.md", "./guide.md"]})[0] == 400
            assert not (profiles / "dup.json").exists()
            assert request(url + "/custom", "PUT", {"id": "custom", "skill_paths": []})[0] == 400
            assert path.read_bytes() == original
            assert request(url + "/custom", "PUT", {**draft, "skill_paths": ["../escape.md"]})[0] == 400
            assert path.read_bytes() == original
            assert request(url + "/custom", "PUT", {**draft, "allowed_tools": []}) == (200, {"id": "custom"})
            status, listed = request(url)
            assert status == 200
            assert next(p for p in listed["profiles"] if p["id"] == "custom")["allowed_tools"] == []
            assert next(p for p in listed["profiles"] if p["id"] == "custom")["deletable"] is True
            assert next(p for p in listed["profiles"] if p["id"] == "bola_idor")["editable"] is False
            assert request(url + "/general", "DELETE")[0] == 409
            assert request(url + "/bola_idor", "DELETE")[0] == 409
            assert (profiles / "bola_idor.json").exists()
            assert request(url + "/bola_idor", "PUT", {**draft, "id": "bola_idor"})[0] == 409
            assert (profiles / "general.json").exists()
            assert request(url + "/custom", "DELETE") == (200, {"deleted": "custom"})
            assert not path.exists()
            assert request(url + "/custom", "DELETE")[0] == 404
    finally:
        svc.close()
