import csv
import hashlib
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest

from base_harness.eval_vuln_lab import canonical, file_hash, load_archive, main, read_truth
from base_harness.vuln_lab_score import Decision, Row, match, score

TRUTH = Path("/home/ctype/workspace/LLM-Scanner/vuln-lab-status-70pct.csv")


@pytest.fixture
def truth():
    if not TRUTH.is_file():
        pytest.skip("external pinned benchmark edition is unavailable")
    return read_truth(TRUTH)


def test_import_isolation():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import sys
import base_harness.eval_vuln_lab
assert not set(sys.modules).intersection({
    'base_harness.app','base_harness.engine','base_harness.model',
    'base_harness.traffic.proxy','httpx','openai','playwright'
})
""",
        ],
        check=True,
    )


@pytest.mark.parametrize("suffix", ["wal", "journal"])
def test_non_empty_sqlite_sidecar_is_rejected_and_empty_one_is_not(tmp_path, suffix):
    """An immutable open ignores a WAL and a hot rollback journal, so either is an input error."""
    from base_harness.eval_vuln_lab import _directory_state

    root = tmp_path / "archive"
    root.mkdir()
    path = root / "run.sqlite3"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE t (x)")
    side = root / f"run.sqlite3-{suffix}"
    side.write_bytes(b"")
    assert _directory_state(root)[0] == file_hash(path)
    side.write_bytes(b"uncommitted pages")
    before = (file_hash(path), side.read_bytes())
    with pytest.raises(ValueError, match="closed"):
        load_archive(root, None, "https://lab")
    assert (file_hash(path), side.read_bytes()) == before


def test_edition_and_empty_score(truth, tmp_path):
    out = tmp_path / "out"
    assert main(["--truth", str(TRUTH), "--output-dir", str(out)]) == 0
    rows = list(map(json.loads, (out / "rows.jsonl").read_text().splitlines()))
    summary = json.loads((out / "summary.json").read_text())
    assert len(rows) == 212 and {r["outcome"] for r in rows} == {"unresolved"}
    assert (
        summary["tp"],
        summary["vulnerable"],
        summary["fp"],
        summary["controls"],
        summary["decisive_controls"],
    ) == (0, 149, 0, 63, 0)
    expected = {
        "SQL Injection": (17, 18),
        "부적절한 이용자 인가": (17, 11),
        "XSS": (9, 11),
        "중요정보 평문노출": (9, 11),
        "쿠키 변조": (7, 2),
        "무제한 요청": (7, 2),
        "시스템 운영정보 노출": (9, 0),
        "리다이렉트": (7, 1),
        "CSRF": (7, 0),
        "SSRF": (7, 0),
        "XXE": (7, 0),
        "운영체제 명령실행": (7, 0),
        "LDAP Injection": (0, 7),
        "SSI Injection": (7, 0),
        "포맷 스트링": (7, 0),
        "유추 가능한 식별자": (7, 0),
        "파일 다운로드": (3, 0),
        "디렉토리 목록 노출": (2, 0),
        "고정된 인증정보": (2, 0),
        "기타(평가기준 외)": (2, 0),
        "불충분한 이용자 인증": (2, 0),
        "인증수단 소유자 검증 누락": (2, 0),
        "거래 시 소유주 검증 누락": (1, 0),
        "세션정보 재사용": (1, 0),
        "인증정보 재사용": (1, 0),
        "유추 가능한 인증정보": (1, 0),
        "인증 오류 횟수 제한 없음": (1, 0),
    }
    assert {c: (s["vulnerable"], s["controls"]) for c, s in summary["by_class"].items()} == expected
    assert sum(c["fpr_measurable"] for c in summary["by_class"].values()) == 8
    assert summary["by_class"]["LDAP Injection"]["recall"] is None
    assert summary["by_class"]["CSRF"]["fpr"] is None
    permuted = tmp_path / "truth.csv"
    with TRUTH.open(encoding="utf-8-sig", newline="") as f, permuted.open("w", newline="") as g:
        header, *values = csv.reader(f)
        csv.writer(g).writerows([header, *reversed(values)])
    second = tmp_path / "second"
    assert main(["--truth", str(permuted), "--output-dir", str(second)]) == 0
    assert all(p.read_bytes() == (second / p.name).read_bytes() for p in out.iterdir())
    permuted.write_text(permuted.read_text().replace("SQL Injection", "wrong", 1))
    with pytest.raises(ValueError, match="edition"):
        read_truth(permuted)


@pytest.mark.parametrize("key", ["B1-02", "B1-03", "B1-10", "B1-11", "P-01", "P-06"])
def test_literal_wins(truth, key):
    r = next(r for r in truth if r.key == key)
    assert match(truth, r.method, r.path) == r


def test_screen_and_secondary(truth):
    assert match(truth, "GET", "/info") is None and match(truth, "화면", "/info") is None
    assert len({r.opaque_id for r in truth if r.method == "화면"}) == 8
    keys = {"C3-06", "C3-13", "C3-20", "C4-13", "C5-13", "C5-20", "C6-27", "C4-06"}
    decisions = [
        Decision(r.method, r.path, "시스템 운영정보 노출", "FAIL", "harness_contract", r.key)
        for r in truth
        if r.key in keys
    ]
    _, s = score(truth, decisions)
    assert (s["secondary_label_rows"], s["fp"], s["tp"], s["unlabeled_control_rows"]) == (
        7,
        1,
        0,
        0,
    )


def test_provenance_and_duplicate_claims():
    rows = [Row(str(i), "GET", f"/{i}", "SQL Injection", i < 2) for i in range(5)]

    def d(i, provenance, verdict="FAIL", category="SQL Injection"):
        return Decision("GET", f"/{i}", category, verdict, provenance, f"ref-{i}", True)

    items = [
        d(0, "harness_verifier"),
        d(0, "harness_contract"),
        d(1, "judge"),
        d(2, "harness_contract"),
        d(3, "harness_contract", "PASS"),
        d(4, "harness_contract", category="Cookie attributes"),
        d(1, "owner_supplied"),
        d(1, "retrospective_replay"),
    ]
    results, s = score(rows, items, "class_given")
    assert (s["recall"], s["fpr"], s["decisive_controls"]) == (0.5, 1 / 3, 2)
    assert s["by_provenance"]["retrospective_replay"]["tp"] == 1
    assert s["judge"]["tp"] == 1 and s["unlabeled_control_rows"] == 1
    assert score(list(reversed(rows)), [*reversed(items), items[0]], "class_given") == (results, s)


def test_archives_read_only_restore_and_order(truth, tmp_path, monkeypatch):
    import test_assessment_source as fixtures
    import test_retrospective_accounting as accounting

    from base_harness.run_db import RunDB

    roots = []
    for i in range(2):
        original = tmp_path / f"original-{i}.db"
        run_id = f"archived-run-{i}"
        monkeypatch.setattr(fixtures, "RUN", run_id)
        monkeypatch.setattr(accounting, "RUN", run_id)
        _, doc, traffic = fixtures._v2_case(original)
        expected_json = json.dumps(
            doc, sort_keys=True, ensure_ascii=True, separators=(",", ":")
        ).encode()
        root = tmp_path / str(i)
        root.mkdir()
        path = root / "run.sqlite3"
        RunDB(original).backup(path)
        with closing(sqlite3.connect(f"{path.as_uri()}?immutable=1", uri=True)) as db:
            blob, md = db.execute("SELECT json,markdown FROM public_reports").fetchone()
            assert blob == expected_json and md == b"# Synthetic public report"
            (stored,) = db.execute("SELECT record_json FROM traffic_entries").fetchone()
            assert json.loads(stored) == traffic
        before = file_hash(path)
        path.chmod(0o444)
        root.chmod(0o555)
        _, meta = load_archive(
            root, {"run_id": run_id, "revision": 0, "sha256": before}, "https://lab"
        )
        assert meta["report_sha256"] == hashlib.sha256(blob).hexdigest()
        assert file_hash(path) == before and list(root.iterdir()) == [path]
        roots.append(root)
    outputs = []
    for i, order in enumerate((roots, list(reversed(roots)))):
        dest = tmp_path / f"out-{i}"
        args = ["--truth", str(TRUTH), "--origin", "https://lab", "--output-dir", str(dest)]
        for root in order:
            args += ["--run-dir", str(root)]
        assert main(args) == 0
        outputs.append({p.name: p.read_bytes() for p in dest.iterdir()})
    assert outputs[0] == outputs[1]
    roots[1].chmod(0o755)
    (roots[1] / "run.sqlite3-wal").write_bytes(b"uncheckpointed")
    with pytest.raises(ValueError, match="closed"):
        load_archive(roots[1], None, "https://lab")


def test_published_verifier_requires_owned_bound_evidence(tmp_path):
    from dataclasses import asdict

    from test_assessment_source import RUN, _v2_case

    from base_harness.types import AssurancePolicy, EvidenceRef, Finding, Verdict
    from base_harness.verdict_tiers import bind_public_assurance, claim_digest, tier_matrix

    root = tmp_path / "closed"
    root.mkdir()
    path = root / "run.sqlite3"
    _, doc, record = _v2_case(path)
    origin = "https://fixture.invalid"
    target = origin + "/items"
    record.update(
        run_id="worker-a",
        request={"method": "GET", "url": target, "headers": []},
        response={"status": 200},
        execution={},
    )
    finding = Finding(
        "sqli", Verdict.FAIL, "Synthetic outcome", target, "Fixture", (EvidenceRef("public-tx"),)
    )
    payload = asdict(finding)
    snapshot = doc["evidence_snapshots"][0]
    snapshot.update(
        masked_transaction=record, finding_target=target, finding_check="sqli", call_id="public-tx"
    )
    doc["vulnerabilities"] = [
        {
            "run_id": RUN,
            "worker_run_id": "worker-a",
            "intent_id": "intent-a",
            "vulnerability_id": "v",
            "revalidation_status": "not_run",
            "snapshot_ids": ["snap-public-tx"],
            "finding": payload,
            "assessment": {
                "assurance_tier": "specialist_verifier",
                "producer_kind": "verifier",
                "producer_tool": "sqlmap_sqli_scan",
                "worker_run_id": "worker-a",
                "decisive_evidence_refs": [{"call_id": "public-tx"}],
                "claim_digest": claim_digest(finding),
            },
        }
    ]
    doc["state"]["findings"] = [payload]
    policy = AssurancePolicy(
        policy_version="assurance-2", llm_admission="review_only"
    ).public_fields()
    doc["assurance_policy"] = policy
    doc["summary"].update(
        assurance_policy=policy,
        by_assurance=tier_matrix([("specialist_verifier", "FAIL")]),
        verdicts={"PASS": 0, "FAIL": 1, "REVIEW": 0},
        llm_assessed_failures=0,
        verifier_confirmed_findings=1,
        verifier_disputed_findings=0,
    )
    bind_public_assurance(doc)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET json=?", (canonical(doc),))
        db.execute("UPDATE traffic_entries SET record_json=?", (canonical(record).decode(),))
    decisions, _ = load_archive(root, None, origin)
    assert [(d.path, d.category, d.verdict) for d in decisions] == [
        ("/items", "SQL Injection", "FAIL")
    ]
    assert load_archive(root, None, "https://other.invalid")[0] == []
    doc["vulnerabilities"][0]["assessment"]["producer_tool"] = "untrusted"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET json=?", (canonical(doc),))
    with pytest.raises(ValueError, match="binding"):
        load_archive(root, None, origin)


def test_judge_sidecar_is_bound_and_advisory():
    from types import SimpleNamespace

    from base_harness.eval_vuln_lab import _judge_decisions
    from base_harness.judge import canonical as judge_json

    record = {"request": {"method": "GET", "url": "https://fixture.invalid/example", "headers": []}}
    data = canonical(record)
    sha = hashlib.sha256(data).hexdigest()
    source = SimpleNamespace(
        run_id="r",
        revision=2,
        snapshot_sha256="a" * 64,
        evidence=[
            SimpleNamespace(kind="traffic", worker_run_id="w", id="tx", data=data, sha256=sha)
        ],
    )
    p = {
        "packet_id": "",
        "packet_digest": "",
        "run_id": "r",
        "source_revision": 2,
        "owner_worker_run_id": "w",
        "owner_intent_id": "i",
        "item_id": "example",
        "check": "disclosure",
        "entries": [
            {"handle": "E1", "transaction_id": "tx", "worker_run_id": "w", "source_digest": sha}
        ],
    }
    fingerprint = hashlib.sha256(
        judge_json({"schema": "judge-packet-2", "manifest": p}).encode()
    ).hexdigest()
    p.update(packet_digest=fingerprint, packet_id="packet-" + fingerprint)
    sidecar = {
        "run_id": "r",
        "source_revision": 2,
        "snapshot_sha256": "a" * 64,
        "packet_manifests": [p],
        "assessments": [
            {
                **{k: p[k] for k in ("packet_id", "packet_digest", "item_id", "check")},
                "verdict": "FAIL",
                "cited_handles": ["E1"],
            }
        ],
    }

    def evaluate():
        return list(
            _judge_decisions(sidecar, source, "https://fixture.invalid", {"disclosure": "example"})
        )

    rows, summary = score([Row("x", "GET", "/example", "example", False)], evaluate())
    assert rows[0]["outcome"] == "unresolved" and summary["fp"] == 0 and summary["judge"]["fp"] == 1
    p["entries"][0]["handle"] = "E2"
    with pytest.raises(ValueError, match="binding"):
        evaluate()


def test_release_gate_writes_complete_score(truth, tmp_path):
    out = tmp_path / "gated"
    assert main(["--truth", str(TRUTH), "--output-dir", str(out), "--release-gate"]) == 3
    assert json.loads((out / "summary.json").read_text())["outcomes"]["unresolved"] == 212
