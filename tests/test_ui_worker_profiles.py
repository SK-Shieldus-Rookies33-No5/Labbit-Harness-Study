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



def _grouped_root(tmp_path: Path, monkeypatch) -> Path:
    root = tmp_path / "capabilities"
    profiles = root / "profiles" / "workers"
    groups = root / "profiles" / "groups"
    (root / "skills").mkdir(parents=True)
    profiles.mkdir(parents=True)
    groups.mkdir(parents=True)
    for gid, order in (("late_group", 7), ("early_group", 2)):
        (groups / f"{gid}.json").write_text(json.dumps({
            "schema_version": 1, "id": gid, "title": gid.replace("_", " ").title(),
            "description": f"{gid} work", "display_order": order, "suggested_tier": "strong",
        }), encoding="utf-8")
    (profiles / "general.json").write_text(json.dumps({
        "schema_version": 1, "id": "general", "group": "early_group",
        "allowed_tools": None, "skill_paths": [],
    }), encoding="utf-8")
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    return profiles


def test_profile_catalog_lists_groups_in_order_and_leaf_groups(
    tmp_path: Path, monkeypatch
) -> None:
    profiles = _grouped_root(tmp_path, monkeypatch)
    svc = UiJobService(experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs")
    try:
        with UiJobServer(svc, port=0) as server:
            url = server.url + "/worker-profiles"
            draft = {"id": "custom", "allowed_tools": ["read_file"], "skill_paths": [],
                     "group": "late_group"}
            assert request(url, "POST", {**draft, "group": "no_group"})[0] == 400
            assert request(url, "POST", {**draft, "group": "early_group", "id": "early_group"})[0] == 400
            assert not (profiles / "custom.json").exists()
            assert not (profiles / "early_group.json").exists()
            assert request(url, "POST", draft) == (201, {"id": "custom"})
            assert json.loads((profiles / "custom.json").read_text())["group"] == "late_group"
            status, listed = request(url)
            assert status == 200
            assert listed["groups"] == [
                {"id": "early_group", "title": "Early Group", "description": "early_group work",
                 "display_order": 2, "suggested_tier": "strong", "members": ["general"]},
                {"id": "late_group", "title": "Late Group", "description": "late_group work",
                 "display_order": 7, "suggested_tier": "strong", "members": ["custom"]},
            ]
            by_id = {p["id"]: p for p in listed["profiles"]}
            assert by_id["custom"]["group"] == "late_group"
            assert by_id["general"]["group"] == "early_group"
            # Editing without the key keeps the stored group; an explicit null clears it.
            edit = {k: v for k, v in draft.items() if k != "group"}
            assert request(url + "/custom", "PUT", edit) == (200, {"id": "custom"})
            assert json.loads((profiles / "custom.json").read_text())["group"] == "late_group"
            assert request(url + "/custom", "PUT", {**edit, "group": None})[0] == 200
            assert "group" not in json.loads((profiles / "custom.json").read_text())
            listed = request(url)[1]
            assert next(p for p in listed["profiles"] if p["id"] == "custom")["group"] is None
            assert listed["groups"][1]["members"] == []
    finally:
        svc.close()


def test_profile_catalog_without_groups_dir_lists_no_groups(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "capabilities"
    (root / "profiles" / "workers").mkdir(parents=True)
    (root / "skills").mkdir()
    (root / "profiles" / "workers" / "general.json").write_text(json.dumps({
        "schema_version": 1, "id": "general", "allowed_tools": None, "skill_paths": []
    }), encoding="utf-8")
    monkeypatch.setattr(worker_profiles, "ROOT", root)
    svc = UiJobService(experiments_dir=tmp_path / "experiments", out_dir=tmp_path / "runs")
    try:
        listed = svc.list_worker_profiles()
        assert listed["groups"] == []
        assert listed["profiles"][0]["group"] is None
    finally:
        svc.close()


def test_job_group_provider_ids_roundtrip_and_reject_unknown_groups(tmp_path: Path) -> None:
    from test_ui_existing_jobs import _SPLIT_TARGET, _save, _split_service, _write_provider

    from base_harness.ui_jobs import UiJobApiError

    providers = tmp_path / "providers"
    _write_provider(providers, "prov-a", "UI_GROUP_KEY")
    _write_provider(providers, "prov-b", "UI_GROUP_KEY")
    service = _split_service(tmp_path)
    body = {"name": "grp-job", "objective": "Audit {base_url}/", "target": _SPLIT_TARGET,
            "worker_profiles": ["general", "sqli_proof", "file_download_proof"]}
    try:
        summary = _save(service, "grp-job", {
            **body,
            "worker_profile_provider_ids": {"group:machine_oracle": "prov-a",
                                            "sqli_proof": "prov-b"},
        })
        assert summary["worker_profile_provider_ids"] == {
            "group:machine_oracle": "prov-a", "sqli_proof": "prov-b",
        }
        # Effective per-leaf routes: the group default for file_download_proof, the leaf key
        # for sqli_proof; pentest_oracle is not selected.
        assert {pid: v["file_name"] for pid, v in summary["worker_profile_providers"].items()} == {
            "file_download_proof": "prov-a.json", "sqli_proof": "prov-b.json",
        }
        doc = json.loads((tmp_path / "experiments" / "grp-job.json").read_text())
        assert sorted(doc["worker_profile_provider_files"]) == [
            "group:machine_oracle", "sqli_proof",
        ]
        before = (tmp_path / "experiments" / "grp-job.json").read_bytes()
        try:
            service.update_job("grp-job", {
                **body, "worker_profile_provider_ids": {"group:nope": "prov-a"},
            })
        except UiJobApiError as exc:
            assert exc.status == 400
            assert "unknown worker group" in str(exc.message)
        else:
            raise AssertionError("unknown group key was accepted")
        assert (tmp_path / "experiments" / "grp-job.json").read_bytes() == before
    finally:
        service.close()


def test_job_group_worker_profiles_survive_untouched_saves(tmp_path: Path) -> None:
    from test_ui_existing_jobs import _SPLIT_TARGET, _save, _split_service, _write_provider

    from base_harness.ui_jobs import UiJobApiError

    _write_provider(tmp_path / "providers", "prov-a", "UI_GROUP_SCOPE_KEY")
    service = _split_service(tmp_path)
    declared = ["group:recon_auth", "group:machine_oracle", "group:authz_logic"]
    body = {"name": "grp-scope", "objective": "Audit {base_url}/", "target": _SPLIT_TARGET,
            "worker_profile_provider_ids": {"group:machine_oracle": "prov-a"}}
    path = tmp_path / "experiments" / "grp-scope.json"
    try:
        summary = _save(service, "grp-scope", {**body, "worker_profiles": declared})
        # The editor gets the declaration verbatim plus the leaves it resolves to (live catalog:
        # exactly the shared helper's expansion, with the baseline leaves a subset of it).
        assert summary["worker_profiles"] == declared
        expected = worker_profiles.expand_worker_profile_selectors(
            declared, worker_profiles.load_snapshot()
        )
        assert summary["worker_profiles_resolved"] == list(expected)
        assert {"general", "bola_idor", "pentest_oracle", "sqli_proof",
                "file_download_proof"} <= set(summary["worker_profiles_resolved"])
        assert json.loads(path.read_text())["worker_profiles"] == declared

        # An untouched save omits the explicit list: the stored group selectors stay as written.
        kept = service.update_job("grp-scope", {**body, "name": "grp-scope-renamed"})
        assert kept["worker_profiles"] == declared
        assert json.loads(path.read_text())["worker_profiles"] == declared
        # Echoing the same declaration back is also accepted unchanged.
        echoed = service.update_job("grp-scope", {**body, "worker_profiles": declared})
        assert json.loads(path.read_text())["worker_profiles"] == declared
        assert echoed["worker_profiles_resolved"] == list(expected)

        # The checkboxes cannot represent group selectors, so replacing them is refused with the
        # stored bytes unchanged.
        before = path.read_bytes()
        try:
            service.update_job("grp-scope", {**body, "worker_profiles": ["sqli_proof"]})
        except UiJobApiError as exc:
            assert exc.status == 409
            assert exc.code == "job_scope_unrepresentable"
        else:
            raise AssertionError("a group-selector scope was overwritten by the checkbox editor")
        assert path.read_bytes() == before

        # A leaf-only scope has no resolved companion.
        plain = _save(service, "plain-scope", {
            **body, "name": "plain-scope", "worker_profiles": ["general", "sqli_proof"],
            "worker_profile_provider_ids": {},
        })
        assert plain["worker_profiles"] == ["general", "sqli_proof"]
        assert "worker_profiles_resolved" not in plain
    finally:
        service.close()


def test_job_unknown_group_worker_profile_is_rejected_without_writing(tmp_path: Path) -> None:
    from test_ui_existing_jobs import _SPLIT_TARGET, _save, _split_service

    from base_harness.ui_jobs import UiJobApiError

    service = _split_service(tmp_path)
    try:
        try:
            _save(service, "bad-grp", {
                "name": "bad-grp", "objective": "Audit {base_url}/", "target": _SPLIT_TARGET,
                "worker_profiles": ["group:nonexistent", "general"],
            })
        except UiJobApiError as exc:
            assert exc.status in (400, 422)
        else:
            raise AssertionError("an unknown group selector was saved")
        assert not (tmp_path / "experiments" / "bad-grp.json").exists()
    finally:
        service.close()
