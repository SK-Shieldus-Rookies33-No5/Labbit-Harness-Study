"""CLI review input is explicit, private, and never created by a model."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from base_harness.bola_operator_cli import OperatorReviewSession
from base_harness.bola_post_gate import (
    BolaPostGate,
    ExactPostGrant,
    SourcePostPreview,
    prepared_request_digest,
)
from base_harness.run_plan import build_parser, load_experiment, run_experiment
from base_harness.tools.builtin.bola.family_receipts import BolaFamilySourceReview
from base_harness.tools.builtin.bola.normal_capture import NormalRequestPreview
from base_harness.tools.builtin.bola.operator_proof import OperatorProofRegistry


def _write_private(path: Path, data: dict) -> str:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    content = (json.dumps(data, sort_keys=True) + "\n").encode()
    with os.fdopen(descriptor, "wb") as output:
        output.write(content)
    return hashlib.sha256(content).hexdigest()


def _manifest() -> dict:
    return {
        "version": 1,
        "run_id": "run",
        "candidate_id": "candidate",
        "origin": "https://bank.test",
        "family": "accounts",
        "method": "GET",
        "route_template": "https://bank.test/api/accounts/{object}",
        "id_location": "path",
        "path_index": 2,
        "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
        "reviewed_by": "operator-one",
        "accounts": [
            {
                "account_id": account,
                "expected_principal_id": principal,
                "receipt_id": receipt,
                "identity_transaction_id": "me-" + account,
                "list_transaction_id": "list-" + account,
                "source_sha256": digest * 64,
                "response_sha256": digest * 64,
                "owned_object_ids": [object_id],
                "delegated_object_ids": [],
                "shared_object_ids": [],
                "owned_complete": True,
                "delegated_complete": True,
                "shared_complete": True,
            }
            for account, principal, receipt, object_id, digest in (
                ("test2", "principal-a", "receipt-a", "A1", "a"),
                ("test4", "principal-b", "receipt-b", "B2", "b"),
            )
        ],
    }


def test_cli_flag_is_run_only_and_default_is_absent(tmp_path):
    parser = build_parser()
    ordinary = parser.parse_args(["run", "experiments/bank-idor-bola.json"])
    assert ordinary.bola_operator_review_dir is None
    assert ordinary.bola_use_http_proxy is False
    reviewed = parser.parse_args([
        "run", "experiments/bank-idor-bola.json",
        "--bola-operator-review-dir", str(tmp_path),
    ])
    assert reviewed.bola_operator_review_dir == tmp_path
    proxied = parser.parse_args([
        "run", "experiments/bank-idor-bola.json",
        "--bola-operator-review-dir", str(tmp_path), "--bola-use-http-proxy",
    ])
    assert proxied.bola_use_http_proxy is True
    with pytest.raises(SystemExit):
        parser.parse_args([
            "check", "experiments/bank-idor-bola.json",
            "--bola-operator-review-dir", str(tmp_path),
        ])


def test_read_review_requires_explicit_matching_file_digest(tmp_path):
    root = tmp_path / "reviews"
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    packet = run_dir / "packet.json"
    packet.write_text(json.dumps({"run_id": "run", "candidate_id": "candidate"}))
    expected: list[str] = []

    def prompt(_message: str) -> str:
        return expected[0]

    session = OperatorReviewSession(root, run_dir, "run", prompt=prompt)
    _, review_path = session._packet_path("read", "candidate")
    expected.append(_write_private(review_path, _manifest()))
    registry = session.read_proof(packet)
    assert isinstance(registry, OperatorProofRegistry)
    assert review_path.stat().st_mode & 0o077 == 0
    assert session.directory.stat().st_mode & 0o077 == 0
    assert session.read_proof(packet) is None  # single human decision


def test_wrong_or_nonprivate_review_never_attests(tmp_path):
    root = tmp_path / "reviews"
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    packet = run_dir / "packet.json"
    packet.write_text(json.dumps({"run_id": "run", "candidate_id": "candidate"}))
    session = OperatorReviewSession(root, run_dir, "run", prompt=lambda _message: "0" * 64)
    _, review_path = session._packet_path("read", "candidate")
    _write_private(review_path, _manifest())
    assert session.read_proof(packet) is None

    other = OperatorReviewSession(root, run_dir, "different", prompt=lambda _message: "0" * 64)
    assert other.read_proof(packet) is None


def test_noninteractive_session_and_empty_post_book_deny(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    session = OperatorReviewSession(tmp_path / "reviews", run_dir, "run", prompt=lambda _: "")
    book = session.post_book(run_dir, "run")
    assert book is not None
    assert session.post_book(run_dir, "another") is None
    assert (run_dir / "post_reviews.sqlite3").stat().st_mode & 0o077 == 0
    body = b'{"nickname":"test"}'
    preview = SourcePostPreview(
        "source-worker", "source", "POST", "https://bank.test/api/accounts/B2",
        hashlib.sha256(body).hexdigest(),
        prepared_request_digest("POST", "https://bank.test/api/accounts/B2", (), body),
        "ctx-b", "snapshot-b", (), body,
    )
    assert book.review_source(preview) is None


def test_source_post_requires_separate_review_file_and_exact_grant(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    answers: list[str] = []
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: answers[0]
    )
    book = session.post_book(run_dir, "run")
    assert book is not None
    body = b'{"nickname":"test"}'
    url = "https://bank.test/api/accounts/B2"
    preview = SourcePostPreview(
        "source-worker", "source", "POST", url,
        hashlib.sha256(body).hexdigest(),
        prepared_request_digest("POST", url, (), body),
        "ctx-b", "snapshot-b", (), body,
    )
    expires_at = datetime.now(UTC) + timedelta(minutes=3)
    grant = ExactPostGrant(
        run_id="source-worker", call_id="source", purpose="source", method="POST",
        url=url, body_sha256=preview.body_sha256,
        request_sha256=preview.request_sha256, principal_id="principal-b",
        auth_context_id="ctx-b", auth_snapshot_id="snapshot-b",
        source_transaction_id="", source_sha256="", candidate_id="candidate",
        selector="/accountId", source_side_effect_free=True,
        expires_at=expires_at.isoformat(),
    )
    _, review_path = session._packet_path("post-source", "source-worker:source")
    from dataclasses import asdict

    answers.append(_write_private(review_path, {
        "stage": "source", "approval_ref": "source-review-one",
        "expires_at": expires_at.isoformat(), "source": asdict(grant),
        "requester_restore": None,
    }))
    assert book.review_source(preview) == (grant,)
    assert book.audit_id_for("source", "source-worker", "source")


def test_review_symlink_is_rejected(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: "a" * 64
    )
    packet = run_dir / "packet.json"
    packet.write_text(json.dumps({"run_id": "run", "candidate_id": "candidate"}))
    _, review_path = session._packet_path("read", "candidate")
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(_manifest()))
    review_path.symlink_to(outside)
    assert session.read_proof(packet) is None


def test_existing_packet_must_remain_private_regular_file(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    session = OperatorReviewSession(tmp_path / "reviews", run_dir, "run", prompt=lambda _: "")
    path = session.directory / "packet.json"
    packet = {"run_id": "run", "candidate_id": "candidate"}
    session._write_packet(path, packet)
    session._write_packet(path, packet)
    path.chmod(0o644)
    with pytest.raises(ValueError, match="packet changed"):
        session._write_packet(path, packet)
    path.chmod(0o600)
    path.unlink()
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(packet))
    path.symlink_to(outside)
    with pytest.raises(ValueError, match="packet changed"):
        session._write_packet(path, packet)


def test_normal_flow_review_grants_exact_run_scoped_browser_requests(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    answers: list[str] = []
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: answers[0]
    )
    login = "https://bank.test/login"
    page = "https://bank.test/accounts"
    target = "https://bank.test/api/accounts/B2"
    requests = {("POST", login): 1, ("GET", page): 2}
    entries = [
        {"method": "GET", "url": page, "max_calls": 2},
        {"method": "POST", "url": login, "max_calls": 1},
    ]
    preview = {"method": "POST", "url": target, "max_calls": 1}
    key = f"worker:intent:test2:approval:POST:{target}"
    _, review_path = session._packet_path("capture", key)
    answers.append(_write_private(review_path, {
        "stage": "capture", "run_id": "run", "worker_run_id": "worker",
        "intent_id": "intent", "account_id": "test2", "approval_ref": "approval",
        "login_url": login, "requests": entries, "preview": preview,
        "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
    }))
    grants = session.review_normal_flow(
        run_id="run", worker_run_id="worker", intent_id="intent",
        account_id="test2", approval_ref="approval", allowed_requests=requests,
        preview_method="POST", preview_url=target, login_url=login,
    )
    assert grants is not None and len(grants) == 3
    for grant in grants:
        session.normal_flow_approvals.grant(grant)
    lease = session.normal_flow_approvals.reserve(
        run_id="run", worker_run_id="worker", intent_id="intent",
        account_id="test2", approval_ref="approval", requests=requests,
        preview_method="POST", preview_url=target, login_url=login,
    )
    assert lease is not None
    assert lease.consume("POST", login)
    assert lease.consume("GET", page)
    assert lease.mark_preview()
    lease.close()
    assert session.review_normal_flow(
        run_id="run", worker_run_id="worker", intent_id="intent",
        account_id="test2", approval_ref="approval", allowed_requests=requests,
        preview_method="POST", preview_url=target, login_url=login,
    ) is None


def test_normal_flow_alias_fill_values_are_operator_bound(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    target = "https://bank.test/api/accounts/B2"
    login = "https://bank.test/api/login"
    requests = {("POST", login): 1, ("GET", "https://bank.test/login"): 1}
    entries = [
        {"method": "GET", "url": "https://bank.test/login", "max_calls": 1},
        {"method": "POST", "url": login, "max_calls": 1},
    ]
    key = f"worker:intent:test2:approval:POST:{target}"
    for folder, reviewed_value, accepted in (
        ("mismatch", "different-value", False),
        ("matching", "new-alias", True),
    ):
        answers: list[str] = []
        session = OperatorReviewSession(
            tmp_path / folder, run_dir, "run",
            prompt=lambda _message, selected=answers: selected[0],
        )
        _, path = session._packet_path("capture", key)
        answers.append(_write_private(path, {
            "stage": "capture", "run_id": "run", "worker_run_id": "worker",
            "intent_id": "intent", "account_id": "test2", "approval_ref": "approval",
            "login_url": login, "requests": entries,
            "preview": {"method": "POST", "url": target, "max_calls": 1},
            "action_fills": [{"selector": "#nick", "value": reviewed_value}],
            "action_selectors": ["#edit", "#save"],
            "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
        }))
        grants = session.review_normal_flow(
            run_id="run", worker_run_id="worker", intent_id="intent",
            account_id="test2", approval_ref="approval", allowed_requests=requests,
            preview_method="POST", preview_url=target, login_url=login,
            action_fills=(("#nick", "new-alias"),),
            action_selectors=("#edit", "#save"),
        )
        assert (grants is not None) is accepted


def test_experiment_run_injects_providers_only_with_explicit_opt_in(tmp_path, monkeypatch):
    import base_harness.run_plan as run_plan

    config = tmp_path / "experiment.json"
    config.write_text(json.dumps({
        "schema_version": "experiment-1", "name": "review-test",
        "objective": "Review {base_url}/", "target": {
            "base_url": "https://bank.test/", "allowed_hosts": ["bank.test"],
        },
        "budgets": {"max_rounds": 1, "max_intents_per_round": 1, "max_concurrency": 1},
        "provider_file": "provider.json", "output": {"dir": str(tmp_path / "out")},
    }))
    captured = []

    class Manager:
        def get_result(self, _run_id):
            return None

        def get_artifacts(self, _run_id):
            return {}

        def shutdown(self):
            return None

    class Harness:
        def __init__(self, _config, **kwargs):
            captured.append(kwargs)

        def create_manager(self, **_kwargs):
            return Manager()

        def close(self):
            return None

    monkeypatch.setattr(run_plan, "Harness", Harness)
    monkeypatch.setattr(
        run_plan, "_run_lifecycle",
        lambda *_args, **_kwargs: SimpleNamespace(status=SimpleNamespace(value="done")),
    )
    cfg = load_experiment(config)
    first = run_experiment(cfg, model=object())
    assert captured[-1]["operator_read_proof_provider"] is None
    assert captured[-1]["operator_post_review_provider"] is None
    assert captured[-1]["operator_normal_flow_approval_provider"] is None
    assert captured[-1]["operator_family_source_reviewer"] is None
    assert captured[-1]["operator_family_source_pinner"] is None
    assert captured[-1]["operator_family_role_provider"] is None
    assert captured[-1]["observed_post_source_pinner"] is None
    assert captured[-1]["operator_normal_preview_read_reviewer"] is None
    assert captured[-1]["operator_trusted_principal_binder"] is None
    assert captured[-1]["operator_post_preview_bundle_provider"] is None
    assert captured[-1]["use_http_proxy"] is False
    assert captured[-1]["proxy_config"] is None
    second = run_experiment(
        cfg, model=object(), bola_operator_review_dir=tmp_path / "reviews",
        operator_review_prompt=lambda _message: "",
    )
    assert second.run_id != first.run_id
    providers = captured[-1]
    assert all(callable(providers[name]) for name in (
        "operator_read_proof_provider", "operator_post_review_provider",
        "operator_normal_flow_approval_provider",
        "operator_family_source_reviewer", "operator_family_source_pinner",
        "operator_family_role_provider", "observed_post_source_pinner",
        "operator_normal_preview_read_reviewer",
        "operator_trusted_principal_binder", "operator_post_preview_bundle_provider",
    ))
    ledger, callback = providers["operator_normal_flow_approval_provider"](
        second.run_dir, second.run_id
    )
    assert ledger is not None and callable(callback)
    third = run_experiment(
        cfg, model=object(), bola_operator_review_dir=tmp_path / "reviews",
        operator_review_prompt=lambda _message: "", bola_use_http_proxy=True,
    )
    assert third.run_id not in (first.run_id, second.run_id)
    assert captured[-1]["use_http_proxy"] is True
    proxy = captured[-1]["proxy_config"]
    assert proxy.bind_host == "127.0.0.1" and proxy.bind_port == 0
    assert proxy.allow_non_loopback is False
    assert proxy.max_response_body_bytes == 1_000_000
    base_config = run_plan.HarnessConfig()
    limited_config = replace(
        base_config, tools=replace(base_config.tools, max_response_bytes=128_000),
    )
    monkeypatch.setattr(run_plan, "HarnessConfig", lambda: limited_config)
    run_experiment(
        cfg, model=object(), bola_operator_review_dir=tmp_path / "reviews",
        operator_review_prompt=lambda _message: "", bola_use_http_proxy=True,
    )
    assert captured[-1]["proxy_config"].max_response_body_bytes == 128_000


def test_proxy_requires_review_dir_and_valid_ca_before_harness(tmp_path, monkeypatch):
    import base_harness.run_plan as run_plan

    config = tmp_path / "experiment.json"
    config.write_text(json.dumps({
        "schema_version": "experiment-1", "name": "review-test",
        "objective": "Review {base_url}/", "target": {
            "base_url": "https://bank.test/", "allowed_hosts": ["bank.test"],
        },
        "budgets": {"max_rounds": 1, "max_intents_per_round": 1, "max_concurrency": 1},
        "provider_file": "provider.json", "output": {"dir": str(tmp_path / "out")},
    }))
    cfg = load_experiment(config)
    monkeypatch.setattr(run_plan, "Harness", lambda *a, **k: pytest.fail("built too early"))
    with pytest.raises(run_plan.ExperimentError, match="requires --bola-operator-review-dir"):
        run_experiment(cfg, model=object(), bola_use_http_proxy=True)
    with pytest.raises(run_plan.ExperimentError, match="invalid BOLA upstream CA"):
        run_experiment(
            cfg, model=object(), bola_operator_review_dir=tmp_path / "reviews",
            bola_use_http_proxy=True,
            bola_proxy_upstream_ca_file=tmp_path / "missing.pem",
        )


def test_family_source_review_and_pin_need_exact_human_identity_choice(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    answers = []
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: answers.pop(0)
    )
    review = BolaFamilySourceReview(
        run_id="run", worker_run_id="worker", candidate_id="candidate",
        family="cards", account_id="test2", auth_context_id="ctx",
        auth_snapshot_id="snap", list_transaction_id="list",
        detail_transaction_id="detail", list_url="https://bank.test/cards",
        detail_url="https://bank.test/cards/1", object_id="1",
        list_sha256="a" * 64, detail_sha256="b" * 64,
        source_spec_sha256="c" * 64,
    )
    _, path = session._packet_path("family-source", "worker:candidate")
    answers.append(_write_private(path, {
        "stage": "family-source", **asdict(review),
        "identity_transaction_id": "identity",
    }))
    assert session.family_source_reviewer(review)

    class Registry:
        def __init__(self):
            self.pinned = []

        def pin(self, *args):
            self.pinned.append(args)

    registry = Registry()
    session.family_source_pinner(registry, object(), object(), "worker", "run", "intent")
    assert registry.pinned == [
        ("worker", "candidate", "test2", "ctx", "identity", "list", "detail")
    ]
    session.family_source_pinner(registry, object(), object(), "worker", "run", "intent")
    assert len(registry.pinned) == 1


def test_post_source_pin_requires_saved_dispatch_and_exact_review(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    answers = []
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: answers.pop(0)
    )
    post = {
        "request": {"method": "POST", "url": "https://bank.test/update",
                    "auth_context_id": "ctx"},
        "response": {"status": 200},
    }
    source_hash = hashlib.sha256(json.dumps(
        post, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()).hexdigest()
    def get(call_id):
        return {
            "request": {"method": "GET", "url": "https://bank.test/objects/B",
                        "auth_context_id": "ctx"},
            "response": {"status": 200}, "transaction_id": call_id,
        }

    class Traffic:
        pinned = None

        def get_worker_binding(self, worker):
            return ("run", "intent") if worker == "worker" else None

        def ids(self, _worker):
            return ("pre", "source", "post", "final")

        def get(self, _worker, call_id):
            return post if call_id == "source" else get(call_id)

        def raw_request_body(self, _worker, call_id):
            return b'{"id":"B"}' if call_id == "source" else None

        def pin_observed_post(self, *args, **kwargs):
            self.pinned = args, kwargs

    class Gate:
        def grant_for(self, _worker, call_id):
            if call_id == "source":
                return SimpleNamespace(purpose="source", candidate_id="candidate")
            return None

        def receipts(self, _worker, _call_id):
            return ("sender",), ("proxy",)

    _, path = session._packet_path("post-pin", "worker")
    options = [{
        "transaction_id": "source", "method": "POST", "url": "https://bank.test/update",
        "auth_context_id": "ctx", "status": 200, "candidate_id": "candidate",
        "body_sha256": hashlib.sha256(b'{"id":"B"}').hexdigest(),
        "source_sha256": source_hash,
    }]
    get_options = [{
        "transaction_id": call_id, "method": "GET", "url": "https://bank.test/objects/B",
        "auth_context_id": "ctx", "status": 200,
    } for call_id in ("pre", "post", "final")]
    answers.append(_write_private(path, {
        "stage": "post-pin", "run_id": "run", "worker_run_id": "worker",
        "intent_id": "intent", "post_options": options, "get_options": get_options,
        "note": "Select one saved POST and its B pre/post/final GETs.",
        "source_transaction_id": "source", "source_sha256": source_hash,
        "b_pre_id": "pre", "b_post_id": "post", "b_final_id": "final",
        "b_restore_id": "", "b_context_id": "ctx", "b_object_id": "B",
        "b_object_url": "https://bank.test/objects/B", "b_object_pointer": "/id",
    }))
    traffic = Traffic()
    session.observed_post_source_pinner(traffic, object(), Gate(), "worker", "run", "intent")
    assert traffic.pinned is not None
    assert traffic.pinned[0] == ("worker", "source")
    assert traffic.pinned[1]["source_sha256"] == source_hash


def test_preview_get_requires_exact_human_read_confirmation(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    answers = []
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: answers.pop(0)
    )
    preview = NormalRequestPreview(
        preview_id="preview", worker_run_id="worker", auth_context_id="ctx",
        auth_snapshot_id="snapshot", method="GET", url="https://bank.test/api/cards",
        request_sha256="a" * 64, expires_at=datetime.now(UTC) + timedelta(minutes=3),
        headers=(), raw_body=b"", run_id="run", intent_id="intent", account_id="test2",
        approval_ref="approval",
    )
    packet = {
        "stage": "preview-read", "run_id": "run", "worker_run_id": "worker",
        "intent_id": "intent", "account_id": "test2", "approval_ref": "approval",
        "preview_id": "preview", "transaction_id": "send", "method": "GET",
        "url": "https://bank.test/api/cards", "auth_context_id": "ctx",
        "auth_snapshot_id": "snapshot", "request_sha256": "a" * 64,
        "note": "The browser aborted this GET. Confirm read semantics before one actual send.",
    }
    _, path = session._packet_path("preview-read", "worker:preview:send")
    answers.append(_write_private(path, {
        **packet, "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
        "read_semantics_confirmed": True,
    }))
    grant = session.review_preview_read(preview, "send")
    assert grant is not None
    assert grant.transaction_id == "send" and grant.method == "GET"
    assert session.review_preview_read(preview, "send") is None
    assert session.review_preview_read(
        replace(preview, method="POST"), "another"
    ) is None


def test_post_preview_bundle_uses_saved_baseline_inverse_and_distinct_grants(
    tmp_path, monkeypatch,
):
    import base_harness.bola_operator_cli as cli

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    answers = []
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: answers.pop(0)
    )
    monkeypatch.setattr(cli, "attested_capture", lambda *_args: True)
    baseline_url = "https://bank.test/api/accounts/B"
    source_url = "https://bank.test/api/accounts/alias"
    source_body, inverse_body = b'{"id":"B","name":"new"}', b'{"id":"B","name":"old"}'
    expires = (datetime.now(UTC) + timedelta(minutes=3)).isoformat()
    preview = NormalRequestPreview(
        preview_id="preview", worker_run_id="worker", auth_context_id="ctx",
        auth_snapshot_id="snapshot", method="POST", url=source_url,
        request_sha256="a" * 64, expires_at=datetime.now(UTC) + timedelta(minutes=3),
        headers=(), raw_body=source_body, run_id="run", intent_id="intent",
        account_id="test2", approval_ref="approval",
    )
    source = ExactPostGrant(
        run_id="worker", call_id="source", purpose="source", method="POST",
        url=source_url, body_sha256=hashlib.sha256(source_body).hexdigest(),
        request_sha256="a" * 64, principal_id="principal-b", auth_context_id="ctx",
        auth_snapshot_id="snapshot", source_transaction_id="", source_sha256="",
        candidate_id="candidate", selector="/id", required_restore_call_id="source-restore",
        expires_at=expires,
    )
    inverse = ExactPostGrant(
        run_id="worker", call_id="source-restore", purpose="requester_restore",
        method="POST", url=source_url,
        body_sha256=hashlib.sha256(inverse_body).hexdigest(),
        request_sha256="b" * 64, principal_id="principal-b", auth_context_id="ctx",
        auth_snapshot_id="snapshot", source_transaction_id="source",
        source_sha256="a" * 64, candidate_id="candidate", selector="/id",
        expires_at=expires,
    )
    baseline_text = '{"id":"B","name":"old"}'
    baseline_state = hashlib.sha256(json.dumps(
        json.loads(baseline_text), sort_keys=True, ensure_ascii=False,
        separators=(",", ":"),
    ).encode()).hexdigest()
    records = {
        "inverse": {
            "request": {"method": "POST", "url": source_url, "auth_context_id": "ctx"},
            "response": {"status": 200},
            "execution": {"prepared_request_sha256": "b" * 64,
                          "auth_snapshot_id": "snapshot"},
        },
        "baseline": {
            "request": {"method": "GET", "url": baseline_url, "auth_context_id": "ctx"},
            "response": {"status": 200, "body": {
                "state": "captured", "text": baseline_text, "truncated": False,
            }},
            "execution": {"prepared_request_sha256": "c" * 64,
                          "auth_snapshot_id": "snapshot"},
        },
    }

    class Traffic:
        def get_worker_binding(self, _worker):
            return "run", "intent"

        def ids(self, _worker):
            return tuple(records)

        def get(self, _worker, tx_id):
            return records[tx_id]

        def raw_request_body(self, _worker, tx_id):
            return inverse_body if tx_id == "inverse" else None

    class Auth:
        def observed_principal_id(self, _context):
            return "principal-b"

    class Book:
        def review_source(self, _preview):
            pytest.fail("POST grant activated before bundle validation")

    packet = {
        "stage": "post-preview-bundle", "run_id": "run", "worker_run_id": "worker",
        "intent_id": "intent", "account_id": "test2", "approval_ref": "approval",
        "preview_id": "preview", "source_call_id": "source", "source_url": source_url,
        "source_body_sha256": hashlib.sha256(source_body).hexdigest(),
        "source_body_length": len(source_body), "source_request_sha256": "a" * 64,
        "object_id_locations_supported": ["path", "query", "json", "form"],
        "object_id_selector_rules": (
            "path: zero-based index; query/form: unique name#0; "
            "json: RFC6901 pointer"
        ),
        "auth_context_id": "ctx", "auth_snapshot_id": "snapshot",
        "observed_principal_id": "principal-b",
        "observed_options": [
            {"transaction_id": "inverse", "method": "POST", "url": source_url,
             "status": 200, "request_sha256": "b" * 64,
             "auth_snapshot_id": "snapshot",
             "body_sha256": hashlib.sha256(inverse_body).hexdigest(),
             "body_length": len(inverse_body)},
            {"transaction_id": "baseline", "method": "GET", "url": baseline_url,
             "status": 200, "request_sha256": "c" * 64,
             "auth_snapshot_id": "snapshot", "state_sha256": baseline_state},
        ],
        "note": (
            "Review raw bytes in private traffic store; approve exact "
            "B inverse and reads."
        ),
    }
    def read_grant(tx_id):
        return {
            "run_id": "run", "worker_run_id": "worker", "account_id": "test2",
            "auth_context_id": "ctx", "auth_snapshot_id": "snapshot",
            "transaction_id": tx_id, "url": baseline_url,
            "request_sha256": "c" * 64, "expires_at": expires,
            "read_semantics_confirmed": True,
        }
    _, review_path = session._packet_path(
        "post-preview-bundle", "worker:preview:source"
    )
    answers.append(_write_private(review_path, {
        **packet, "identity_transaction_id": "identity",
        "baseline_transaction_id": "baseline",
        "restore_observation_transaction_id": "inverse",
        "baseline_state_sha256": baseline_state,
        "object_pointer": "/id", "object_id": "B",
        "object_id_location": "json", "object_id_selector": "/id",
        "state_field": "/name", "mutation_field": "/name",
        "safe_reversible": True,
        "source_grant": asdict(source), "restore_grant": asdict(inverse),
        "source_approval_ref": "review-source",
        "post_read": read_grant("source-post"),
        "final_read": read_grant("source-final"),
    }))
    provider = session.post_preview_bundle_provider(
        run_dir, "run", Traffic(), Auth(), Book()
    )
    assert provider is not None
    bundle = provider(preview, "source")
    assert bundle is not None
    assert bundle.identity_transaction_id == "identity"
    assert bundle.baseline_transaction_id == "baseline"
    assert bundle.restore_grant == inverse
    assert bundle.object_id_location == "json"
    assert bundle.object_id_selector == "/id"
    assert bundle.source_approval_ref == "review-source"
    assert bundle.post_read.transaction_id == "source-post"
    assert provider(preview, "source") is None

    other = OperatorReviewSession(
        tmp_path / "other-reviews", run_dir, "run",
        prompt=lambda _message: invalid_answers.pop(0),
    )
    invalid_answers = []
    _, invalid_path = other._packet_path("post-preview-bundle", "worker:preview:source")
    bad = {
        **packet, "identity_transaction_id": "identity",
        "baseline_transaction_id": "baseline",
        "restore_observation_transaction_id": "inverse",
        "baseline_state_sha256": baseline_state,
        "object_pointer": "/id", "object_id": "B",
        "object_id_location": "json", "object_id_selector": "/id",
        "state_field": "/name", "mutation_field": "/name",
        "safe_reversible": True,
        "source_grant": asdict(source),
        "restore_grant": {**asdict(inverse), "body_sha256": "f" * 64},
        "source_approval_ref": "review-source",
        "post_read": read_grant("source-post"),
        "final_read": read_grant("source-final"),
    }
    invalid_answers.append(_write_private(invalid_path, bad))
    invalid_provider = other.post_preview_bundle_provider(
        run_dir, "run", Traffic(), Auth(), Book()
    )
    assert invalid_provider is not None and invalid_provider(preview, "source") is None
    gate = BolaPostGate([source_url])
    assert not gate.check(
        channel="tool", run_id="worker", call_id="source", method="POST",
        url=source_url, headers=(), body=source_body,
    )
    for suffix, broken in (
        ("wrong-selector", {**bad, "restore_grant": asdict(inverse),
                            "object_id_selector": "/missing"}),
        ("missing-selector", {
            key: value for key, value in {
                **bad, "restore_grant": asdict(inverse),
            }.items() if key != "object_id_selector"
        }),
    ):
        decisions = []
        denied = OperatorReviewSession(
            tmp_path / suffix, run_dir, "run",
            prompt=lambda _message, queue=decisions: queue.pop(0),
        )
        _, denied_path = denied._packet_path(
            "post-preview-bundle", "worker:preview:source"
        )
        decisions.append(_write_private(denied_path, broken))
        denied_provider = denied.post_preview_bundle_provider(
            run_dir, "run", Traffic(), Auth(), Book()
        )
        assert denied_provider is not None
        assert denied_provider(preview, "source") is None
        assert gate.grant_for("worker", "source") is None


def test_principal_binder_requires_reviewed_roster_and_saved_identity(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    answers = []
    session = OperatorReviewSession(
        tmp_path / "reviews", run_dir, "run", prompt=lambda _message: answers.pop(0)
    )
    principal = "11111111-1111-4111-8111-111111111111"
    identity_text = json.dumps({"id": principal})

    class Traffic:
        def get_worker_binding(self, _worker):
            return "run", "intent"

        def get(self, _worker, _tx):
            return {
                "request": {"method": "GET", "url": "https://bank.test/api/users/me",
                            "auth_context_id": "ctx"},
                "response": {"status": 200, "body": {
                    "state": "captured", "truncated": False, "text": identity_text,
                }},
                "execution": {"auth_snapshot_id": "snap",
                              "prepared_request_sha256": "a" * 64},
            }

    class Auth:
        bound = None

        def snapshot_id(self, _context, _url):
            return "snap"

        def bind_trusted_principal(self, *args):
            self.bound = args

    auth = Auth()
    callback = session.trusted_principal_binder(run_dir, "run", Traffic(), auth)
    assert callback is not None
    packet = {
        "stage": "principal-bind", "run_id": "run", "worker_run_id": "worker",
        "account_id": "test2", "context_id": "ctx", "origin": "https://bank.test",
        "identity_transaction_id": "identity",
        "identity_url": "https://bank.test/api/users/me",
        "observed_principal_id": principal, "auth_snapshot_id": "snap",
        "request_sha256": "a" * 64,
        "response_sha256": hashlib.sha256(identity_text.encode()).hexdigest(),
        "note": (
            "Confirm this observed UUID against the independent "
            "test-account roster."
        ),
    }
    _, path = session._packet_path("principal-bind", "worker:test2:identity")
    answers.append(_write_private(path, {
        **packet, "expected_principal_id": principal,
        "reviewed_roster_digest": "b" * 64,
        "expires_at": (datetime.now(UTC) + timedelta(minutes=3)).isoformat(),
    }))
    assert callback(
        worker_run_id="worker", account_id="test2", context_id="ctx",
        identity_transaction_id="identity", origin="https://bank.test",
    )
    assert auth.bound is not None
    assert auth.bound[4] == principal and auth.bound[6] == "b" * 64
