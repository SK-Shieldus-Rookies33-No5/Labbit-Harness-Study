"""start-server.sh --ports: port collisions, viewer diagnostics and provider inventory labeling.

Runs a copy of the launcher in a temporary project root, so fixtures never touch the checkout.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from base_harness.ui_jobs import list_providers

REPO = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.skipif(
    shutil.which("bash") is None or shutil.which("node") is None,
    reason="launcher needs bash and node",
)


def _root(tmp_path: Path, *, assets: bool = False) -> Path:
    root = tmp_path / "project"
    root.mkdir(parents=True)
    shutil.copyfile(REPO / "start-server.sh", root / "start-server.sh")
    if assets:
        (root / "web" / "out-mounted" / "runs").mkdir(parents=True)
        (root / "web" / "out-mounted" / "index.html").write_text("<html></html>", encoding="utf-8")
        detail = root / "web" / "out-mounted" / "runs" / "detail.html"
        detail.write_text("<html></html>", encoding="utf-8")
    return root


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _ports(root: Path, **env: str) -> subprocess.CompletedProcess[str]:
    full_env = {**os.environ, "ARTEX_UI_PORT": "3000", "HARNESS_JOBS_PORT": "8766",
                "HARNESS_READ_PORT": str(_free_port()), **env}
    return subprocess.run(
        ["bash", str(root / "start-server.sh"), "--ports"],
        capture_output=True, text=True, env=full_env, timeout=30, check=False,
    )


def test_launcher_parses() -> None:
    subprocess.run(["bash", "-n", str(REPO / "start-server.sh")], check=True)


@pytest.mark.parametrize(
    ("env", "names"),
    (
        ({"HARNESS_READ_PORT": "3000"}, "ARTEX_UI_PORT와 HARNESS_READ_PORT"),
        ({"HARNESS_READ_PORT": "8766"}, "HARNESS_JOBS_PORT와 HARNESS_READ_PORT"),
        ({"HARNESS_JOBS_PORT": "3000"}, "ARTEX_UI_PORT와 HARNESS_JOBS_PORT"),
    ),
)
def test_every_pair_of_ports_must_differ(tmp_path: Path, env: dict[str, str], names: str) -> None:
    result = _ports(_root(tmp_path), **env)
    assert result.returncode == 1, result.stdout
    assert names in result.stderr
    assert "사용 포트 목록" not in result.stdout


def test_distinct_ports_print_viewer_url_apart_from_reader_origin(tmp_path: Path) -> None:
    read_port = _free_port()
    result = _ports(_root(tmp_path), ARTEX_UI_PORT="3100", HARNESS_READ_PORT=str(read_port))
    assert result.returncode == 0, result.stderr
    assert "화면 주소 (UI 서버에 마운트): http://127.0.0.1:3100/harness-viewer/" in result.stdout
    reader = f"조회 서버 원본 (별도 실행, run-read-server): http://127.0.0.1:{read_port}"
    assert reader in result.stdout


def test_missing_mounted_assets_are_reported_with_the_build_command(tmp_path: Path) -> None:
    result = _ports(_root(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "화면 빌드: 없음" in result.stdout
    assert "npm --prefix web run build:mounted" in result.stdout


def test_offline_reader_is_reported_separately_from_assets(tmp_path: Path) -> None:
    read_port = _free_port()
    result = _ports(_root(tmp_path, assets=True), HARNESS_READ_PORT=str(read_port))
    assert result.returncode == 0, result.stderr
    assert "화면 빌드: 있음" in result.stdout
    assert "build:mounted" not in result.stdout
    assert f"조회 서버: 포트 {read_port} 응답 없음" in result.stdout

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        result = _ports(_root(tmp_path / "online", assets=True), HARNESS_READ_PORT=str(port))
    assert f"조회 서버: 포트 {port} 응답함" in result.stdout


def test_provider_inventory_is_labeled_as_discovered_not_the_jobs_catalog(tmp_path: Path) -> None:
    root = _root(tmp_path)
    providers = root / "providers"
    providers.mkdir()
    (providers / "valid.json").write_text(json.dumps({
        "schema_version": "provider-1", "base_url": "http://127.0.0.1:18081/v1",
        "model": "fixture-model", "api_key_env": "FIXTURE_API_KEY",
    }), encoding="utf-8")
    # No model / api_key_env: the jobs catalog skips it, the endpoint inventory lists it.
    (providers / "incomplete.json").write_text(json.dumps({
        "schema_version": "provider-1", "base_url": "http://127.0.0.1:18082/v1",
    }), encoding="utf-8")
    result = _ports(root)
    assert result.returncode == 0, result.stderr
    assert "providers/*.json 발견 목록 · 작업 카탈로그 검증 아님" in result.stdout
    assert "  - valid: 포트 18081" in result.stdout
    assert "  - incomplete: 포트 18082" in result.stdout
    assert [item["provider_id"] for item in list_providers(providers)] == ["valid"]
