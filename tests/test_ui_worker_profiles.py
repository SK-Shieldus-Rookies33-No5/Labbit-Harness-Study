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


def test_profile_prompt_layers_are_listed_validated_and_preserved(
    tmp_path: Path, monkeypatch
) -> None:
    root = tmp_path / "capabilities"
    profiles = root / "profiles" / "workers"
    (root / "skills").mkdir(parents=True)
    profiles.mkdir(parents=True)
    (profiles / "general.json").write_text(json.dumps({
        "schema_version": 1, "id": "general", "allowed_tools": None, "skill_paths": []
    }), encoding="utf-8")
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    svc = UiJobService(experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs")
    try:
        with UiJobServer(svc, port=0) as server:
            url = server.url + "/worker-profiles"
            draft = {"id": "scoped", "allowed_tools": ["read_file"], "skill_paths": [],
                     "prompt_layers": ["web_common", "base"]}
            for bad in (["xss"], ["base", "nope"], ["base", "base"], "full"):
                assert request(url, "POST", {**draft, "prompt_layers": bad})[0] == 400
            assert not (profiles / "scoped.json").exists()
            assert request(url, "POST", draft) == (201, {"id": "scoped"})
            path = profiles / "scoped.json"
            assert json.loads(path.read_text())["prompt_layers"] == ["base", "web_common"]
            listed = {p["id"]: p for p in request(url)[1]["profiles"]}
            assert listed["scoped"]["prompt_layers"] == ["base", "web_common"]
            assert listed["general"]["prompt_layers"] == "legacy_full"
            edit = {k: v for k, v in draft.items() if k != "prompt_layers"}
            narrowed = {**edit, "allowed_tools": []}
            assert request(url + "/scoped", "PUT", narrowed) == (200, {"id": "scoped"})
            assert json.loads(path.read_text())["prompt_layers"] == ["base", "web_common"]
            assert worker_profiles.select_profile("scoped").prompt_layers == ("base", "web_common")
            legacy = {**edit, "prompt_layers": "legacy_full"}
            assert request(url + "/scoped", "PUT", legacy)[0] == 200
            assert "prompt_layers" not in json.loads(path.read_text())
            assert request(url + "/general", "PUT", {
                "id": "general", "allowed_tools": None, "skill_paths": [],
                "prompt_layers": ["base"],
            })[0] in (400, 409)
    finally:
        svc.close()


def test_tool_using_profile_selection_crud_and_xss_proof_is_runtime_immutable(
    tmp_path: Path, monkeypatch
) -> None:
    root = tmp_path / "capabilities"
    profiles = root / "profiles" / "workers"
    (root / "skills").mkdir(parents=True)
    profiles.mkdir(parents=True)
    for name, tools in (("general", None), ("xss_proof", ["http_request"])):
        (profiles / f"{name}.json").write_text(json.dumps({
            "schema_version": 1, "id": name, "allowed_tools": tools, "skill_paths": []
        }), encoding="utf-8")
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    card = {"purpose": "p", "deliverable": "d", "prerequisites": "r", "not_for": "n"}
    svc = UiJobService(experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs")
    try:
        with UiJobServer(svc, port=0) as server:
            url = server.url + "/worker-profiles"
            draft = {"id": "tooled", "allowed_tools": ["read_file"], "skill_paths": [],
                     "selection": card}
            assert request(url, "POST", draft) == (201, {"id": "tooled"})
            assert json.loads((profiles / "tooled.json").read_text())["selection"] == card
            assert worker_profiles.select_profile("tooled").selection is not None
            too_long = {**card, "purpose": "x" * 321}
            assert request(url + "/tooled", "PUT", {**draft, "selection": too_long})[0] == 400
            listed = {p["id"]: p for p in request(url)[1]["profiles"]}
            assert listed["xss_proof"]["editable"] is False
            assert listed["xss_proof"]["deletable"] is False
            assert request(url + "/xss_proof", "PUT", {**draft, "id": "xss_proof"})[0] == 409
            assert request(url + "/xss_proof", "DELETE")[0] == 409
            assert (profiles / "xss_proof.json").exists()
            # P2-5: general cannot be put back to unrestricted from the UI.
            assert listed["general"]["editable"] is False
            assert listed["general"]["deletable"] is False
            unrestricted = {**draft, "id": "general", "allowed_tools": None}
            assert request(url + "/general", "PUT", unrestricted)[0] == 409
            assert request(url + "/general", "DELETE")[0] == 409
    finally:
        svc.close()
