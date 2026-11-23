"""Exercise the peer text processor through its public process boundary."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
GENERATED = "Peer response\nSecond line: café"


@pytest.fixture
def run_peer(tmp_path):
    # Standalone callers must be able to use both modes without the agent loop.
    (tmp_path / "sitecustomize.py").write_text(
        'import sys\nsys.modules["base_harness.loop"] = None\n', encoding="utf-8"
    )
    fake = tmp_path / "claude"
    fake.write_text(
        f"#!{sys.executable}\n"
        f"""import json, sys
from pathlib import Path

root = Path(__file__).parent
(root / "call.json").write_text(json.dumps([*sys.argv[1:], sys.stdin.read()]))
if (root / "fail").exists():
    print("partial response")
    sys.exit("peer unavailable")
print({GENERATED!r})
""",
        encoding="utf-8",
    )
    fake.chmod(0o755)

    def run(mode, text, *, fail=False):
        if fail:
            (tmp_path / "fail").touch()
        return subprocess.run(
            [sys.executable, "-m", "base_harness.postprocess", "--mode", mode],
            cwd=tmp_path,
            env={
                "HOME": str(tmp_path),
                "PATH": str(tmp_path),
                "PYTHONPATH": os.pathsep.join(map(str, (tmp_path, SRC))),
            },
            input=text,
            capture_output=True,
            text=True,
            timeout=10,
        )

    return run


@pytest.mark.parametrize("mode", ["report", "evaluate"])
def test_finalized_text_reaches_peer_as_data(run_peer, tmp_path, mode):
    marker = tmp_path / "shell-ran"
    text = f'Final notes: résumé\n$(echo expanded > "{marker}"); `echo expanded` $HOME'
    result = run_peer(mode, text)

    assert result.returncode == 0, result.stderr
    assert result.stdout.removesuffix("\n") == GENERATED
    received = json.loads((tmp_path / "call.json").read_text())
    assert any(text in field for field in received)
    assert not marker.exists()


def test_failed_peer_does_not_publish_partial_output(run_peer, tmp_path):
    result = run_peer("report", "Final notes", fail=True)

    assert (tmp_path / "call.json").is_file()
    assert result.returncode != 0
    assert result.stdout == ""
    assert result.stderr.strip()


def test_missing_peer_reports_failure(run_peer, tmp_path):
    (tmp_path / "claude").unlink()
    result = run_peer("evaluate", "Final notes")

    assert result.returncode != 0
    assert result.stdout == ""
    assert "claude" in result.stderr.lower()
