"""예제 스크립트 검증: --help, 인자 검증(네트워크 없음), 그리고 tests/support 의 루프백 대상에 대한
01·02·04 실동작 불변식(마스킹, 프록시 source, 범위 밖 CONNECT 거절, 바인딩 거부/무증거).
모델 호출 없음."""

from __future__ import annotations

import csv
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from example_target import AUTH_SECRET, COOKIE_SECRET, ExampleTarget

from base_harness.traffic import TrafficStore

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = {
    "http_tools": ROOT / "examples" / "01_http_tools" / "http_tools.py",
    "proxy_evidence": ROOT / "examples" / "02_proxy_evidence" / "proxy_evidence.py",
    "planner_rounds": ROOT / "examples" / "03_planner" / "planner_rounds.py",
    "reporter_workflow": ROOT / "examples" / "04_reporting" / "reporter_workflow.py",
}


def run(name: str, *args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS[name]), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=90,
        check=False,
    )


def test_examples_layout_has_no_leftover_simulation_helpers() -> None:
    assert not (ROOT / "examples" / "_shared").exists()
    assert not (ROOT / "examples" / "05_end_to_end").exists()
    for path in SCRIPTS.values():
        text = path.read_text(encoding="utf-8")
        assert "sys.path" not in text and "_shared" not in text and "Scripted" not in text


@pytest.mark.parametrize("name", SCRIPTS)
def test_help_works_from_repo_root_and_another_cwd(name: str, tmp_path: Path) -> None:
    for cwd in (ROOT, tmp_path):
        proc = run(name, "--help", cwd=cwd)
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout.startswith("usage:")


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("http_tools", []),  # --target 필수
        ("http_tools", ["--target", "ftp://x/"]),
        ("http_tools", ["--target", "http://127.0.0.1:9/", "--timeout", "0"]),
        ("http_tools", ["--target", "http://127.0.0.1:9/", "--header", "no-colon"]),
        ("proxy_evidence", ["--target", "https://127.0.0.1:9/"]),  # HTTPS 불가
        ("proxy_evidence", ["--target", "http://127.0.0.1:9/", "--timeout", "-1"]),
        ("planner_rounds", ["--target", "mailto:x"]),
        ("reporter_workflow", ["--run-dir", "/nonexistent/run"]),
    ],
)
def test_argument_validation_fails_fast_without_network(
    name: str, args: list[str], tmp_path: Path
) -> None:
    proc = run(
        name, *args, "--out-dir", str(tmp_path) if name != "reporter_workflow" else str(tmp_path)
    )
    assert proc.returncode == 2
    assert "error" in proc.stderr and not (tmp_path / "summary.json").exists()


def test_http_tools_against_loopback_target(tmp_path: Path) -> None:
    with ExampleTarget() as target:
        proc = run(
            "http_tools",
            "--target",
            f"{target.url}/api/items?id=1",
            "--extract-json-pointer",
            "/items/0/name",
            "--header",
            f"Authorization: Bearer {AUTH_SECRET}",
            "--out-dir",
            str(tmp_path),
        )
        sent = list(target.requests)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    summary = json.loads((tmp_path / "summary.json").read_text())
    assert summary["first"] == summary["second"] == "ok"
    assert summary["out_of_scope"] == "blocked" and summary["post"] == "blocked"
    assert '"alpha"' in proc.stdout and "body: identical" in proc.stdout
    assert len(sent) == 2  # 차단된 두 호출은 대상에 도달하지 않았다
    assert sent[0]["headers"]["authorization"].endswith(AUTH_SECRET)  # 원본은 전송됨
    exported = (tmp_path / "transactions.jsonl").read_text()
    assert AUTH_SECRET not in exported and COOKIE_SECRET not in exported  # 저장본은 마스킹
    assert "[masked]" in exported


def proxy_run(tmp_path: Path, target: ExampleTarget) -> subprocess.CompletedProcess[str]:
    return run(
        "proxy_evidence",
        "--target",
        f"{target.url}/api/items?id=1",
        "--header",
        f"Authorization: Bearer {AUTH_SECRET}",
        "--out-dir",
        str(tmp_path),
    )


def test_proxy_captures_masks_binds_and_refuses_out_of_scope_connect(tmp_path: Path) -> None:
    with ExampleTarget() as target:
        proc = proxy_run(tmp_path, target)
        upstream = list(target.requests)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "source=proxy" in proc.stdout and "('Authorization', '[masked]')" in proc.stdout
    assert "accepted=True BOUND" in proc.stdout and "403 Forbidden" in proc.stdout
    assert upstream[0]["headers"]["authorization"].endswith(AUTH_SECRET)
    assert not [h for h in upstream[0]["headers"] if h.startswith("x-harness-")]
    folder = next((tmp_path / "report").iterdir())
    with TrafficStore(folder / "run.sqlite3") as store:
        entries = store.search(run_id=folder.name)
    assert [e.source for e in entries] == ["proxy"] and entries[0].transaction_id == "tx-1"
    for path in tmp_path.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert AUTH_SECRET.encode() not in data and COOKIE_SECRET.encode() not in data, path
    # 같은 --out-dir 로 다시 실행해도 충돌 없이 두 번째 캡처가 쌓인다.
    with ExampleTarget() as target:
        assert proxy_run(tmp_path, target).returncode == 0


def test_reporter_workflow_on_an_existing_run(tmp_path: Path) -> None:
    # 2번 예제 산출물로 "끝난 실행" 폴더를 만든다(run-report.json + traffic.sqlite3).
    with ExampleTarget() as target:
        assert proxy_run(tmp_path / "proxy", target).returncode == 0
        target_url = f"{target.url}/api/items?id=1"
    run_dir = tmp_path / "run"
    report_dir = next((tmp_path / "proxy" / "report").iterdir())
    shutil.copytree(report_dir, run_dir)
    from base_harness.run_db import RunDB
    archive = RunDB(run_dir / "run.sqlite3")
    run_id = archive.run_id()
    doc = json.loads(archive.report(run_id,"json"))
    extra = json.loads(json.dumps(doc["vulnerabilities"][0]))
    extra.update(vulnerability_id="vuln-2", snapshot_ids=[])
    extra["finding"]["target"] = target_url.replace("/api/items?id=1", "/never-fetched")
    extra["finding"]["evidence"] = []
    doc["vulnerabilities"].append(extra)  # 요청한 적 없는 경로 → 증거 없음 사례
    doc["revision"] = 2
    archive.publish(run_id,2,{**archive.history(run_id)[-1],"revision":2},
                    json.dumps(doc).encode(),archive.report(run_id,"markdown"),previous=1)

    out = tmp_path / "out"
    proc = run(
        "reporter_workflow",
        "--run-dir",
        str(run_dir),
        "--out-dir",
        str(out),
        "--bind",
        "vuln-1",
        "tx-1",
        "/response/body/text",
        "text that is not in the body",
        "--bind",
        "vuln-1",
        "tx-1",
        "/response/status",
        "200",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "vuln-2: no_evidence" in proc.stdout  # 증거 없음
    assert "accepted=False QUOTE_MISMATCH" in proc.stdout  # 거부된 바인딩
    assert "(3, 'reporting example')" in proc.stdout
    assert archive.report(run_id,"json") == json.dumps(doc).encode()
    rows = list(
        csv.DictReader((out / "run.vulnerabilities.csv").open(encoding="utf-8", newline=""))
    )
    assert {r["vulnerability_id"] for r in rows} == {"vuln-1", "vuln-2"}
    assert len(json.loads((out / "run-report.json").read_text())["vulnerabilities"]) == 2
    assert (out / "run-report.md").is_file()
    with zipfile.ZipFile(out / "run.evidence.zip") as zf:
        assert "manifest.json" in zf.namelist()

    legacy_dir = tmp_path / "legacy-run"
    shutil.copytree(run_dir, legacy_dir)
    (legacy_dir / "run.report.json").write_text("unregistered report")
    (legacy_dir / "run.report.md").write_text("unregistered markdown")
    old_json = (legacy_dir / "run.report.json").read_bytes()
    old_markdown = (legacy_dir / "run.report.md").read_bytes()
    legacy_out = tmp_path / "legacy-out"
    legacy_proc = run(
        "reporter_workflow", "--run-dir", str(legacy_dir), "--out-dir", str(legacy_out)
    )
    assert legacy_proc.returncode == 0, legacy_proc.stdout + legacy_proc.stderr
    assert (legacy_dir / "run.report.json").read_bytes() == old_json
    assert (legacy_dir / "run.report.md").read_bytes() == old_markdown
    assert (legacy_out / "run-report.json").is_file()
    assert (legacy_out / "run-report.md").is_file()
