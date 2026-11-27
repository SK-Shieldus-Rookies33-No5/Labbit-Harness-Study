import base64
import json
import shutil
import sqlite3
from contextlib import closing
from dataclasses import replace
from urllib.parse import quote_plus

import pytest
from test_assessment_source import RUN, _canonical, _sha, _v2_case
from test_run_db_cli import snapshot

from base_harness.report import assessment_input_audit as audit
from base_harness.report.assessment_projection import (
    AssessmentSecretRegistryError,
    AssessmentTrafficColumns,
    project_assessment_evidence,
)
from base_harness.report.assessment_scope import (
    AssessmentEvidenceScope,
    AssessmentScopePoint,
    AssessmentSourceScope,
    select_assessment_source,
)
from base_harness.report.assessment_source_store import freeze_assessment_source

_DECLARED = "synthetic marker"
_BASIC = base64.b64encode(b"a:xy").decode()
_IN = AssessmentScopePoint("synthetic.example.test:443", "/accepted")
_OUT = AssessmentScopePoint("synthetic.example.test:443", "/other")


def _public_db(
    path, *, summary_text=None, snapshot_text=None, summary_key=None, form=None,
    extra_headers=(), response_text=None, search_suffix="",
):
    _, doc, traffic = _v2_case(path)
    traffic.update({
        "request": {
            "url": "https://u:xy@synthetic.example.test/accepted?token=xy&view=general"
            + search_suffix,
            "method": "get",
            "headers": [
                {"name": "Authorization", "value": f"Basic {_BASIC}"},
                {"name": "Cookie", "value": "sid=F0UR"},
                {"name": "Accept", "value": "text/plain"},
                *extra_headers,
            ],
            "query": [{"name": "api_key", "value": "xy"}],
            "body": {"text": '{"password":"xy","description":"F0UR"}'},
        },
        "response": {
            "status": 200,
            "headers": [{"name": "Set-Cookie", "value": "sid=xy; HttpOnly"}],
        },
        "execution": {"sent_at": "2026-11-27T00:00:00+00:00"},
        "note": _DECLARED,
    })
    outside = {
        "transaction_id": "outside", "worker_run_id": "worker-a", "run_id": RUN,
        "request": {"headers": [{"name": "Cookie", "value": "sid=NSCP"}]},
    }
    if response_text is not None:
        traffic["response"]["body"] = {"text": response_text}
    if form is not None:
        traffic["request"]["headers"].append({
            "name": "Content-Type", "value": "application/x-www-form-urlencoded",
        })
        traffic["request"]["body"]["text"] = form
    snap = doc["evidence_snapshots"][0]
    snap["note"] = "F0UR public note a:xy" if snapshot_text is None else snapshot_text
    snap["masked_transaction"] = {
        "transaction_id": "public-tx", "worker_run_id": "worker-a", "run_id": RUN,
        "request": {"headers": [{"name": "Authorization", "value": "xx"}]},
    }
    summary = doc["state"]["summaries"][0]
    summary["transaction_ids"].append("outside")
    summary["preview"] = "mixed" if summary_text is None else summary_text
    if summary_key is not None:
        summary[summary_key] = "safe value"
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE public_reports SET json=?", (_canonical(doc),))
        db.execute(
            "UPDATE traffic_entries SET record_json=? WHERE transaction_id='public-tx'",
            (_canonical(traffic).decode(),),
        )
        db.execute(
            "INSERT INTO traffic_entries"
            "(run_id,transaction_id,worker_run_id,created_at,record_json) VALUES(?,?,?,?,?)",
            (RUN, "outside", "worker-a", "fixed", _canonical(outside).decode()),
        )
    return traffic, outside, snap, summary


def _select(path, rows, *, mixed=True, snapshot_missing=False):
    sha = _sha(path.read_bytes())
    keys = (
        ("traffic", "public-tx", {_IN}), ("traffic", "outside", {_OUT}),
        ("snapshot", "snap-public-tx", {_IN}),
        ("worker_summary", "worker-a", {_IN, _OUT} if mixed else {_IN}),
    )
    scope = AssessmentSourceScope(
        RUN, 0, sha, frozenset({_IN, _OUT}),
        tuple(
            AssessmentEvidenceScope(kind, identifier, "worker-a", _sha(_canonical(row)),
                                    frozenset(points))
            for (kind, identifier, points), row in zip(keys, rows, strict=True)
            if not (snapshot_missing and kind == "snapshot")
        ),
    )
    return select_assessment_source(
        path, run_id=RUN, revision=0, expected_sha256=sha,
        approved_scope=scope, requested_scope=frozenset({_IN}),
    )


def test_projection_rejects_escaped_inline_url_with_form_encoded_secret(tmp_path):
    path = tmp_path / "source.db"
    rows = _public_db(path, summary_text=r"https:\/\/example.test/accepted?view=synthetic+marker")
    selected = _select(path, rows, mixed=False)
    result = project_assessment_evidence(selected, declared_secrets=(_DECLARED,))
    assert [row.kind for row in result.items] == ["traffic", "snapshot"]
    assert result.omitted_kinds == ("worker_summary",)


def test_projection_from_detached_fixed_source_has_exact_public_bytes_and_no_side_effects(tmp_path):
    original = tmp_path / "original.db"
    rows = _public_db(original)
    original_before = snapshot(tmp_path)
    private = tmp_path / "private"
    private.mkdir(0o700)
    sha = _sha(original.read_bytes())
    fixed = freeze_assessment_source(
        original, private, key="fixture-key", run_id=RUN, revision=0, expected_sha256=sha,
    )
    binding = audit.AssessmentInputBinding(
        "fixture-key", RUN, 0, sha, "fixture-subject", "fixture-grant", _sha(b"fixture-scope"),
    )
    audit._record_assessment_input_audit(
        private, binding, phase="source_fixed", verify_operator_authority=lambda _: True,
    )
    detached = tmp_path / "detached"
    shutil.copytree(private, detached)
    path = detached / fixed.path.relative_to(private)
    protected = [snapshot(folder) for folder in sorted(detached.iterdir())]
    original_audit = [snapshot(folder) for folder in sorted(private.iterdir())]

    scoped = _select(path, rows)
    result = project_assessment_evidence(scoped, declared_secrets=(_DECLARED,))
    assert result == project_assessment_evidence(_select(path, rows), declared_secrets=(_DECLARED,))
    assert result.omitted_kinds == ()
    traffic, snap = result.items
    safe_url = "https://synthetic.example.test/accepted?view=general"
    expected_traffic = {
        "run_id": RUN, "transaction_id": "public-tx", "worker_run_id": "worker-a",
        "request": {
            "url": safe_url, "method": "get",
            "headers": [{"name": "Accept", "value": "text/plain"}],
            "query": [], "body": {"text": '{"description":"[masked]"}'},
        },
        "response": {"status": 200, "headers": []},
        "execution": {"sent_at": "2026-11-27T00:00:00+00:00"},
        "note": "[masked]",
    }
    expected_snapshot = rows[2] | {
        "note": "[masked] public note [masked]",
        "masked_transaction": rows[2]["masked_transaction"] | {"request": {"headers": []}},
    }
    for row, data, incoming in (
        (traffic, expected_traffic, rows[0]), (snap, expected_snapshot, rows[2]),
    ):
        assert row.data == _canonical(data)
        assert row.sha256 == _sha(_canonical(data)) != _sha(_canonical(incoming))
        assert not any(marker in row.data for marker in (b"xy", b"F0UR", b"NSCP", _BASIC.encode()))
    assert traffic.traffic == AssessmentTrafficColumns(
        safe_url, "GET", 200, "2026-11-27T00:00:00+00:00",
    )
    assert (traffic.kind, traffic.id, snap.kind, snap.id) == (
        "traffic", "public-tx", "snapshot", "snap-public-tx",
    )
    assert snapshot(tmp_path) == original_before
    assert [snapshot(folder) for folder in sorted(detached.iterdir())] == protected
    assert [snapshot(folder) for folder in sorted(private.iterdir())] == original_audit


@pytest.mark.parametrize("text", [
    base64.b64encode(_DECLARED.encode()).decode(),
    base64.urlsafe_b64encode(_DECLARED.encode()).decode().rstrip("="),
    r"synthetic\u0020ma\u0072ker",
    "s%79nthetic%20m%61r%6Ber",
    "https://synthetic.example.test/?view=" + quote_plus(_DECLARED),
    "https://synthetic.example.test/?view=synthetic%20marker",
])
def test_projection_omits_unmasked_encoded_variants_and_preserves_prior_omission(tmp_path, text):
    path = tmp_path / "source.db"
    rows = _public_db(path, summary_text=text)
    result = project_assessment_evidence(
        _select(path, rows, mixed=False, snapshot_missing=True), declared_secrets=(_DECLARED,),
    )
    assert [row.kind for row in result.items] == ["traffic"]
    assert result.omitted_kinds == ("snapshot", "worker_summary")


def test_plain_plus_in_url_path_and_prose_is_not_form_space(tmp_path):
    path = tmp_path / "source.db"
    text = "synthetic+marker https://synthetic.example.test/synthetic+marker"
    rows = _public_db(path, summary_text=text)
    result = project_assessment_evidence(
        _select(path, rows, mixed=False), declared_secrets=(_DECLARED,),
    )
    summary, = [row for row in result.items if row.kind == "worker_summary"]
    assert json.loads(summary.data)["preview"] == text
    assert result.omitted_kinds == ()


def test_projection_checks_urlsafe_base64_in_json_key_and_form_context(tmp_path):
    path = tmp_path / "source.db"
    declared = "ÿÿÿÿÿÿÿÿ"
    urlsafe = base64.urlsafe_b64encode(declared.encode()).decode().rstrip("=")
    assert "_" in urlsafe
    rows = _public_db(
        path, summary_key=urlsafe, form="password=xyz&value=synthetic+marker",
    )
    result = project_assessment_evidence(
        _select(path, rows, mixed=False), declared_secrets=(_DECLARED, declared),
    )
    assert [(row.kind, row.id) for row in result.items] == [("snapshot", "snap-public-tx")]
    assert result.omitted_kinds == ("traffic", "worker_summary")


def test_projection_removes_short_structured_form_and_keeps_safe_remainder(tmp_path):
    path = tmp_path / "source.db"
    rows = _public_db(path, form="passwd=xyz&view=safe")
    result = project_assessment_evidence(_select(path, rows), declared_secrets=())
    traffic, _ = result.items
    assert json.loads(traffic.data)["request"]["body"]["text"] == "view=safe"


@pytest.mark.parametrize("values", [None, ("short",), ("[masked]",), ("\ud800invalid",)])
def test_unavailable_declaration_is_a_fixed_error(tmp_path, values):
    path = tmp_path / "source.db"
    rows = _public_db(path)
    before = snapshot(tmp_path)
    with pytest.raises(AssessmentSecretRegistryError, match="^assessment_secret_registry_invalid$"):
        project_assessment_evidence(_select(path, rows), declared_secrets=values)
    assert snapshot(tmp_path) == before


def test_projection_checks_canonical_size_and_total_copy_count(tmp_path):
    path = tmp_path / "source.db"
    rows = _public_db(path, snapshot_text="z" * 16384)
    scoped = _select(path, rows)
    result = project_assessment_evidence(scoped, declared_secrets=())
    assert [row.kind for row in result.items] == ["traffic"]
    assert result.omitted_kinds == ("snapshot",)
    sample = scoped.source.evidence[0]
    many = []
    for index in range(257):
        identifier = f"tx-{index}"
        encoded = _canonical(json.loads(sample.data) | {"transaction_id": identifier})
        many.append(replace(sample, id=identifier, sha256=_sha(encoded), data=encoded))
    for count in (256, 257):
        selected = replace(scoped, source=replace(scoped.source, evidence=tuple(many[:count])))
        projection = project_assessment_evidence(selected, declared_secrets=())
        assert len(projection.items) == (256 if count == 256 else 0)
        assert projection.omitted_kinds == (() if count == 256 else ("traffic",))


def _basic_header(name, username, password):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"name": name, "value": f"bAsIc   {token}"}


@pytest.mark.parametrize("name", ["aUtHoRiZaTiOn", "pRoXy-AuThOrIzAtIoN"])
def test_basic_components_masked_in_response_body_and_traffic_search(tmp_path, name):
    path = tmp_path / "source.db"
    username, password = "synthetic-alice", "pw-only:9876"
    rows = _public_db(
        path, extra_headers=(
            _basic_header(name, username, password),
            _basic_header(name.upper(), "secondary-user", "secondary:pass"),
            _basic_header(name, username, password),
        ),
        response_text=f"<p>{password} {username} secondary:pass secondary-user</p>",
        search_suffix=f"&detail={password}",
    )
    before = snapshot(tmp_path)
    scoped = _select(path, rows)
    projection = project_assessment_evidence(scoped, declared_secrets=())
    assert projection == project_assessment_evidence(scoped, declared_secrets=())
    assert projection.omitted_kinds == ()
    traffic, _ = projection.items
    data = json.loads(traffic.data)
    assert data["response"]["body"]["text"] == "<p>[masked] [masked] [masked] [masked]</p>"
    assert data["request"]["headers"] == [{"name": "Accept", "value": "text/plain"}]
    assert data["request"]["url"] == traffic.traffic.url == (
        "https://synthetic.example.test/accepted?view=general&detail=[masked]"
    )
    assert traffic.data == _canonical(data)
    assert traffic.sha256 == _sha(traffic.data) != _sha(_canonical(rows[0]))
    for component in (username, password, "secondary-user", "secondary:pass"):
        assert component.encode() not in traffic.data
        assert component not in traffic.traffic.url
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize("target", ["username", "password"])
@pytest.mark.parametrize("encoding", ["base64", "urlsafe", "percent", "json"])
def test_basic_component_residual_variants_omit_only_affected_copy(tmp_path, target, encoding):
    path = tmp_path / "source.db"
    username, password = "synthetic-izÿ", "pw:îÿ-only"
    value = username if target == "username" else password
    variants = {
        "base64": base64.b64encode(value.encode()).decode(),
        "urlsafe": base64.urlsafe_b64encode(value.encode()).decode().rstrip("="),
        "percent": "".join(f"%{byte:02x}" for byte in value.encode()),
        "json": "".join(f"\\u{ord(char):04x}" for char in value),
    }
    rows = _public_db(
        path, extra_headers=(_basic_header("Proxy-Authorization", username, password),),
        summary_text=variants[encoding],
    )
    before = snapshot(tmp_path)
    scoped = _select(path, rows, mixed=False, snapshot_missing=True)
    result = project_assessment_evidence(scoped, declared_secrets=())
    assert result == project_assessment_evidence(scoped, declared_secrets=())
    assert [row.kind for row in result.items] == ["traffic"]
    assert result.omitted_kinds == ("snapshot", "worker_summary")
    traffic, = result.items
    assert traffic.sha256 == _sha(traffic.data)
    assert snapshot(tmp_path) == before


def test_basic_invalid_and_unregistered_short_components_do_not_change_safe_prose(tmp_path):
    path = tmp_path / "source.db"
    no_delimiter = base64.b64encode(b"fixture-orphan").decode()
    unreadable = base64.b64encode(b"fixture-\xff:invalid-bytes").decode()
    text = "<p>fixture-orphan invalid-bytes 7Q 9Z</p>"
    rows = _public_db(
        path, extra_headers=(
            {"name": "Authorization", "value": "Basic !!!"},
            {"name": "Authorization", "value": f"Basic {no_delimiter}"},
            {"name": "Proxy-Authorization", "value": f"Basic {unreadable}"},
            _basic_header("Proxy-Authorization", "7Q", "9Z"),
            _basic_header("Authorization", "[redacted]", ""),
        ),
        response_text=text,
    )
    projection = project_assessment_evidence(_select(path, rows), declared_secrets=())
    assert projection.omitted_kinds == ()
    traffic, _ = projection.items
    data = json.loads(traffic.data)
    assert data["response"]["body"]["text"] == text
    assert data["request"]["headers"] == [{"name": "Accept", "value": "text/plain"}]
    assert traffic.sha256 == _sha(traffic.data)
