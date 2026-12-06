import json
import sqlite3
from contextlib import closing

import pytest

from base_harness.eval_vuln_lab import canonical, file_hash
from base_harness.vuln_lab_campaign import main


def test_campaign_import_isolation():
    import subprocess
    import sys

    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
import base_harness.vuln_lab_campaign
assert not set(sys.modules).intersection({
    'base_harness.app','base_harness.engine','base_harness.model',
    'base_harness.traffic.proxy','httpx','openai','playwright'
})
""",
        ],
        check=True,
    )


@pytest.mark.parametrize("page_size", [1, 32, 51])
def test_campaign_paging_resume_and_merge(tmp_path, page_size, capsys):
    from test_assessment_source import RUN, _v2_case
    from test_checklist_pdf import SAMPLE
    from test_vuln_lab_score import TRUTH

    from base_harness.run_db import RunDB

    if not SAMPLE.is_file() or not TRUTH.is_file():
        pytest.skip("external benchmark inputs unavailable")
    db = tmp_path / "campaign.db"
    origin = "https://lab.invalid"
    assert (
        main(
            [
                "init",
                "--db",
                str(db),
                "--truth",
                str(TRUTH),
                "--checklist-pdf",
                str(SAMPLE),
                "--origin",
                origin,
                "--target-build",
                "fixture",
                "--producer-mode",
                "class_blind",
            ]
        )
        == 0
    )
    identity = json.loads(capsys.readouterr().out)
    from base_harness.eval_vuln_lab import read_truth

    rows = [r for r in read_truth(TRUTH) if r.method == "GET"][:155]
    path = tmp_path / "original.sqlite"
    _v2_case(path)
    with sqlite3.connect(path) as archive:
        for i, r in enumerate(rows):
            data = {"request": {"method": r.method, "url": origin + r.path}}
            archive.execute(
                "INSERT INTO traffic_entries(run_id,worker_run_id,transaction_id,"
                "created_at,record_json) VALUES(?,?,?,?,?)",
                (RUN, "worker", str(i), "fixed", canonical(data).decode()),
            )
    root = tmp_path / RUN
    root.mkdir()
    RunDB(path).backup(root / "run.sqlite3")
    pin = dict(identity, run_id=RUN, revision=0, sha256=file_hash(root / "run.sqlite3"))
    spec = tmp_path / "pin.json"
    spec.write_bytes(canonical(pin))
    args = [
        "import",
        "--db",
        str(db),
        "--run-dir",
        str(root),
        "--pin",
        str(spec),
        "--page-size",
        str(page_size),
    ]
    assert main(args) == 0
    assert "imported" in capsys.readouterr().out
    assert main(args) == 0
    assert "duplicate" in capsys.readouterr().out
    assert main(["status", "--db", str(db)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert sum(s["attributable"] for s in status.values()) == 155
    for field in ("target_build", "catalog_digest", "edition", "inventory_digest"):
        spec.write_bytes(canonical(dict(pin, **{field: "wrong"})))
        assert main(args) == 2
    spec.write_bytes(canonical(dict(pin, generation=2)))
    with closing(sqlite3.connect(db)) as c, c:
        c.execute("""CREATE TRIGGER interrupt BEFORE INSERT ON observations
                   WHEN new.generation=2 BEGIN SELECT RAISE(ABORT,'interrupted'); END""")
    assert main(args) == 2
    with closing(sqlite3.connect(db)) as c, c:
        assert c.execute("SELECT count(*) FROM imports").fetchone() == (1,)
        assert c.execute("SELECT count(*) FROM observations WHERE generation=2").fetchone() == (0,)
        c.execute("DROP TRIGGER interrupt")
    assert main(args) == 0
    output = tmp_path / "merged"
    assert main(["merge", "--db", str(db), "--truth", str(TRUTH), "--output-dir", str(output)]) == 0
    report = list(map(json.loads, (output / "rows.jsonl").read_text().splitlines()))
    assert len(report) == 212
    assert {r["id"] for r in report if r["observed"]} == {r.opaque_id for r in rows}
    assert len(json.loads((output / "checklist.json").read_text())["rows"]) == 80
    assert (
        main(["merge", "--db", str(db), "--truth", str(TRUTH), "--output-dir", str(root / "out")])
        == 2
    )
