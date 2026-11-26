"""Select evidence from a fixed archive using already-resolved private scope records."""

from dataclasses import dataclass, field, replace
from pathlib import Path

from .assessment_source import _KINDS, AssessmentSource, _require, read_assessment_source


@dataclass(frozen=True, slots=True)
class AssessmentScopePoint:
    """An exact, resolved host/path pair, or a file path with no host."""

    host: str | None
    path: str


@dataclass(frozen=True, slots=True)
class AssessmentEvidenceScope:
    kind: str
    id: str
    worker_run_id: str | None
    sha256: str
    points: frozenset[AssessmentScopePoint] = field(repr=False)


@dataclass(frozen=True, slots=True)
class AssessmentSourceScope:
    """Independent caller-verified scope and evidence attribution for one source."""

    run_id: str
    revision: int
    snapshot_sha256: str
    points: frozenset[AssessmentScopePoint] = field(repr=False)
    evidence: tuple[AssessmentEvidenceScope, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class ScopedAssessmentSource:
    """Private selection for later masking and projection."""

    source: AssessmentSource = field(repr=False)
    points: frozenset[AssessmentScopePoint] = field(repr=False)


def _scope_points(points):
    _require(isinstance(points, frozenset))
    for point in points:
        _require(
            isinstance(point, AssessmentScopePoint)
            and (point.host is None or (type(point.host) is str and point.host.strip()))
            and type(point.path) is str and point.path.strip()
        )
    return points


def _evidence_key(row):
    return row.kind, row.id, row.worker_run_id


def _scope_evidence(source, attribution):
    _require(isinstance(attribution, tuple))
    expected = {_evidence_key(row): row.sha256 for row in source.evidence}
    scoped = {}
    for row in attribution:
        _require(isinstance(row, AssessmentEvidenceScope))
        _require(type(row.kind) is str and type(row.id) is str)
        _require(row.worker_run_id is None or type(row.worker_run_id) is str)
        key = _evidence_key(row)
        _require(
            type(row.sha256) is str and key in expected and key not in scoped
            and row.sha256 == expected[key]
        )
        points = _scope_points(row.points)
        _require(bool(points))
        scoped[key] = points
    return scoped


def select_assessment_source(
    path: Path, *, run_id: str, revision: int, expected_sha256: str,
    approved_scope: AssessmentSourceScope, requested_scope: frozenset[AssessmentScopePoint],
) -> ScopedAssessmentSource:
    """Read an already-fixed standalone copy and filter its selected revision.

    The internal caller must establish the authoritative source scope, resolve
    both inputs with the approved substitutions, and verify the complete set of
    points covered by each supplied attribution. Points are concrete identities,
    with no pattern expansion or resource access. The archive is independently
    reverified even when the intersection is empty.
    """
    source = read_assessment_source(
        path, run_id=run_id, revision=revision, expected_sha256=expected_sha256,
    )
    _require(isinstance(approved_scope, AssessmentSourceScope))
    _require(type(approved_scope.revision) is int and (
        approved_scope.run_id, approved_scope.revision, approved_scope.snapshot_sha256,
    ) == (source.run_id, source.revision, source.snapshot_sha256))
    points = _scope_points(approved_scope.points) & _scope_points(requested_scope)
    attribution = _scope_evidence(source, approved_scope.evidence)

    selected = []
    omitted = set(source.omitted_kinds)
    for row in source.evidence:
        covered = attribution.get(_evidence_key(row))
        if covered is None:
            omitted.add(row.kind)
        elif covered <= points:
            selected.append(row)
    scoped_source = replace(
        source, evidence=tuple(selected),
        omitted_kinds=tuple(kind for kind in _KINDS if kind in omitted),
    )
    return ScopedAssessmentSource(scoped_source, points)
