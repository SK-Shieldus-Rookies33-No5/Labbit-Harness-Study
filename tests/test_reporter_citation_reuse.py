"""Verify each requested citation against the selected public transaction."""

from dataclasses import replace

import pytest
from test_reporter import _sample_engine_result, _store, _tx

from base_harness.report.reporter import (
    DEFAULT_QUOTE_FIELD,
    EvidenceBindingError,
    EvidenceBindingSpec,
    TrafficReporter,
    VulnerabilityEvidenceStatus,
)
from base_harness.report.revision_view import load_revision_view
from base_harness.run_db import NAME, RunDB
from base_harness.types import EvidenceRef, RevalidationStatus, Verdict

_TX = "shared-transaction"
_TEXT = "alpha beta [masked] repeat repeat"


@pytest.fixture
def observed_report(tmp_path):
    traffic = _store(tmp_path)
    try:
        for worker, body in (("worker-a", _TEXT), ("worker-b", "other-worker only")):
            traffic.append(
                run_id="run-1",
                intent_id="intent-headers",
                worker_run_id=worker,
                record=_tx(_TX, "/items", body),
            )
        folder = tmp_path / "out"
        initial = _sample_engine_result()
        [vuln] = initial.vulnerabilities
        initial = replace(
            initial,
            vulnerabilities=(replace(vuln, revalidation_status=RevalidationStatus.CONFIRMED),),
        )
        reporter = TrafficReporter(traffic)
        observed = reporter(initial, out_dir=folder, include_persisted_revalidation=False)
        [snap] = observed.result.evidence_snapshots
        assert (snap.transaction_id, snap.field, snap.quote) == (_TX, "", "")
        yield folder, reporter, observed
    finally:
        traffic.close()


def _request(result, *refs):
    [vuln] = result.vulnerabilities
    finding = replace(vuln.finding, evidence=(*vuln.finding.evidence, *refs))
    return replace(result, vulnerabilities=(replace(vuln, finding=finding),))


def _publish(reporter, result, folder, **options):
    return reporter(
        result,
        out_dir=folder,
        include_persisted_revalidation=False,
        **options,
    )


def _citations(folder, revision):
    view = load_revision_view(folder, "run-1", revision, "vuln-1", False)
    return {item["snapshot_id"]: item for item in view["snapshots"]}


def test_snapshot_id_attachment_without_call_ref_does_not_repeat_transaction(observed_report):
    folder, reporter, observed = observed_report
    [vuln] = observed.result.vulnerabilities
    [original] = observed.result.evidence_snapshots
    # Older results can link an original request through snapshot_ids only.
    original = replace(
        original,
        masked_transaction={
            "transaction_id": original.transaction_id,
            "request": original.masked_transaction["request"],
        },
    )
    attached = replace(
        observed.result,
        vulnerabilities=(replace(vuln, finding=replace(vuln.finding, evidence=())),),
        evidence_snapshots=(original,),
    )
    automatic = _publish(reporter, attached, folder)
    assert automatic.binding_outcomes == ()
    assert automatic.vulnerability_outcomes[0].status is VulnerabilityEvidenceStatus.ALREADY_BOUND
    assert automatic.vulnerability_outcomes[0].search["coverage"] == "not_searched"
    assert automatic.result.evidence_snapshots == (original,)

    transaction = _publish(
        reporter,
        attached,
        folder,
        bindings_by_vulnerability={vuln.vulnerability_id: [EvidenceBindingSpec(_TX)]},
    )
    [outcome] = transaction.binding_outcomes
    assert (outcome.accepted, outcome.reason_code) == (True, "ALREADY_BOUND")
    assert transaction.result.evidence_snapshots == (original,)

    quote = _publish(reporter, _request(attached, EvidenceRef(_TX, quote="alpha")), folder)
    [outcome] = quote.binding_outcomes
    assert (outcome.accepted, outcome.reason_code) == (True, "BOUND")
    [citation] = quote.added_snapshots
    assert (citation.field, citation.quote) == (DEFAULT_QUOTE_FIELD, "alpha")
    assert quote.result.evidence_snapshots == (original, citation)


@pytest.mark.parametrize("field", ("run_id", "worker_run_id", "intent_id"))
def test_snapshot_id_attachment_cannot_credit_foreign_transaction(observed_report, field):
    _, reporter, observed = observed_report
    [vuln] = observed.result.vulnerabilities
    [original] = observed.result.evidence_snapshots
    attached = replace(
        observed.result,
        reports={},
        vulnerabilities=(replace(vuln, finding=replace(vuln.finding, evidence=())),),
        evidence_snapshots=(replace(original, **{field: "elsewhere"}),),
    )
    checked = reporter.verify_and_bind(
        attached,
        auto_discover=False,
        include_persisted_revalidation=False,
    )
    assert checked.vulnerability_outcomes[0].status is VulnerabilityEvidenceStatus.NO_EVIDENCE
    assert checked.binding_outcomes == ()


def test_each_quote_and_field_are_verified_after_a_transaction_is_bound(observed_report):
    folder, reporter, observed = observed_report
    requested = _request(
        observed.result,
        EvidenceRef(_TX, quote="alpha"),
        EvidenceRef(_TX, field=DEFAULT_QUOTE_FIELD, quote="beta"),
        EvidenceRef(_TX, field="/response/status"),
    )
    revised = _publish(reporter, requested, folder)
    assert [(o.field, o.quote, o.accepted, o.reason_code) for o in revised.binding_outcomes] == [
        (DEFAULT_QUOTE_FIELD, "alpha", True, "BOUND"),
        (DEFAULT_QUOTE_FIELD, "beta", True, "BOUND"),
        ("/response/status", "", True, "BOUND"),
    ]
    original = observed.result.evidence_snapshots
    assert revised.result.evidence_snapshots == (*original, *revised.added_snapshots)
    [vuln] = revised.result.vulnerabilities
    assert vuln.finding.verdict is Verdict.FAIL
    assert vuln.revalidation_status is RevalidationStatus.CONFIRMED
    view = _citations(folder, revised.revision)
    assert [view[s.snapshot_id]["quote_check"] for s in revised.added_snapshots] == [
        "verified",
        "verified",
        "observation_only",
    ]
    again = _publish(reporter, revised.result, folder)
    assert again.binding_outcomes == ()
    assert again.added_snapshots == ()
    assert again.result.evidence_snapshots == revised.result.evidence_snapshots
    assert again.vulnerability_outcomes[0].status is VulnerabilityEvidenceStatus.ALREADY_BOUND
    different_field = _request(
        again.result, EvidenceRef(_TX, field="/response/reason", quote="alpha")
    )
    rejected = _publish(reporter, different_field, folder)
    [outcome] = rejected.binding_outcomes
    assert (outcome.accepted, outcome.reason_code) == (False, "QUOTE_MISMATCH")
    assert rejected.result.evidence_snapshots == again.result.evidence_snapshots


@pytest.mark.parametrize(
    ("field", "quote", "reason"),
    [
        (DEFAULT_QUOTE_FIELD, "absent", "QUOTE_MISMATCH"),
        ("/response/reason", "alpha", "QUOTE_MISMATCH"),
        ("/response/body/missing", "", "INVALID_POINTER"),
        (DEFAULT_QUOTE_FIELD, "other-worker only", "QUOTE_MISMATCH"),
    ],
)
def test_failed_candidate_keeps_existing_observation_and_strict_does_not_publish(
    observed_report,
    field,
    quote,
    reason,
):
    folder, reporter, observed = observed_report
    archive = RunDB(folder / NAME)
    before = archive.report("run-1", "json", observed.revision)
    requested = _request(observed.result, EvidenceRef(_TX, field=field, quote=quote))
    with pytest.raises(EvidenceBindingError):
        _publish(reporter, requested, folder, strict=True)
    assert len(archive.history("run-1")) == 1
    assert archive.report("run-1", "json", observed.revision) == before
    revised = _publish(reporter, requested, folder)
    [outcome] = revised.binding_outcomes
    assert (outcome.field, outcome.accepted, outcome.reason_code) == (field, False, reason)
    assert outcome.quote == ""
    assert revised.result.evidence_snapshots == observed.result.evidence_snapshots
    assert revised.vulnerability_outcomes[0].status is VulnerabilityEvidenceStatus.ALREADY_BOUND


@pytest.mark.parametrize("old_damage", ("stale-value", "foreign-worker", "foreign-intent"))
def test_a_matching_old_key_requires_ownership_and_a_matching_public_value(
    observed_report,
    old_damage,
):
    folder, reporter, observed = observed_report
    requested = _request(observed.result, EvidenceRef(_TX, quote="alpha"))
    snapshot = observed.result.evidence_snapshots[0]
    changes = {
        "stale-value": {
            "masked_transaction": {
                **snapshot.masked_transaction,
                "response": {"status": 200, "body": {"text": "previous value"}},
            },
        },
        "foreign-worker": {"worker_run_id": "worker-b"},
        "foreign-intent": {"intent_id": "other-intent"},
    }[old_damage]
    old = replace(snapshot, field=DEFAULT_QUOTE_FIELD, quote="alpha", **changes)
    # Give the separately supplied snapshot a different ID from the valid observation.
    old = replace(old, snapshot_id="old-citation")
    [vuln] = requested.vulnerabilities
    requested = replace(
        requested,
        evidence_snapshots=(snapshot, old),
        vulnerabilities=(replace(vuln, snapshot_ids=(*vuln.snapshot_ids, old.snapshot_id)),),
    )
    revised = _publish(reporter, requested, folder)
    [outcome] = revised.binding_outcomes
    assert (outcome.accepted, outcome.reason_code) == (True, "BOUND")
    [bound] = revised.added_snapshots
    assert bound.worker_run_id == "worker-a" and bound.intent_id == "intent-headers"
    assert bound.quote == "alpha"
    assert revised.result.evidence_snapshots == (snapshot, old, bound)


def test_placeholder_and_repetition_do_not_prove_any_unrecorded_text_or_position(observed_report):
    folder, reporter, observed = observed_report
    requested = _request(
        observed.result,
        EvidenceRef(_TX, quote="[masked]"),
        EvidenceRef(_TX, quote="repeat"),
    )
    first = _publish(reporter, requested, folder)
    placeholder, ambiguous = first.added_snapshots
    view = _citations(folder, first.revision)
    assert view[placeholder.snapshot_id]["quote_check"] == "placeholder_only"
    assert view[ambiguous.snapshot_id]["quote_check"] == "ambiguous"
    assert view[ambiguous.snapshot_id]["quote_span"] is None
    position = _TEXT.rfind("repeat")
    spec = EvidenceBindingSpec(_TX, quote="repeat", quote_start=position)
    options = {"bindings_by_vulnerability": {"vuln-1": [spec]}}
    explicit = _publish(reporter, first.result, folder, **options)
    [selected] = explicit.added_snapshots
    view = _citations(folder, explicit.revision)
    assert view[selected.snapshot_id]["quote_check"] == "verified"
    assert view[selected.snapshot_id]["quote_span"] == {
        "start": position,
        "end": position + len("repeat"),
        "unit": "codepoint",
    }
    archive = RunDB(folder / NAME)
    for revision, snap, expected in (
        (first.revision, ambiguous, "확인 불가"),
        (explicit.revision, ambiguous, "확인 불가"),
        (explicit.revision, selected, "공개 기록에서 확인 · repeat"),
    ):
        lines = archive.report("run-1", "markdown", revision).decode().splitlines()
        summary = next(i for i, line in enumerate(lines) if line.startswith(
            f"  - {snap.snapshot_id}: "
        ))
        assert lines[summary + 1] == f"    - 근거 필드 {DEFAULT_QUOTE_FIELD}: {expected}"
    assert "마스킹된 발췌는 위에 표시됨" not in "\n".join(lines)
    retry = _publish(reporter, explicit.result, folder, **options)
    [outcome] = retry.binding_outcomes
    assert (outcome.accepted, outcome.reason_code) == (True, "ALREADY_BOUND")
    assert retry.added_snapshots == ()
    assert retry.result.evidence_snapshots == explicit.result.evidence_snapshots
