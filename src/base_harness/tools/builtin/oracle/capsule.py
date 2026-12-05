"""Checks of what the oracle runner returned, and the portable copy of a Proof Capsule.

The runner's output is untrusted input. Its shape is checked key by key here before anything
reads it; what it claims is checked against host records by `verdict.decide`.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .baseline import BaselineRequest
from .catalog import OracleKindSpec
from .runner_process import RESULT_SCHEMA

_RESULT_OK_KEYS = frozenset({"schema", "ok", "ptai_version", "receipt", "capsule"})
_RESULT_ERROR_KEYS = frozenset({"schema", "ok", "error", "detail"})
_RECEIPT_KEYS = frozenset({
    "schema_version", "finding_id", "verdict", "oracle_kind", "evidence", "replay", "created_at",
})
_EVIDENCE_KEYS = frozenset({"request", "response", "canary", "diff", "artifacts"})
_REPLAY_KEYS = frozenset({"curl", "har", "successes", "attempts"})
_CAPSULE_KEYS = frozenset({
    "capsule_schema_version", "ptai_version", "created_at", "finding", "receipt",
    "integrity_sha256",
})
_VERDICTS = frozenset({"candidate", "verified", "refuted"})
_MAX_DETAIL = 300


class OracleOutputInvalid(ValueError):
    """The runner's result does not have the agreed shape or does not match the job."""


@dataclass(frozen=True, slots=True)
class RunnerResult:
    ok: bool
    ptai_version: str = ""
    receipt: Mapping[str, Any] | None = None
    capsule: Mapping[str, Any] | None = None
    error: str = ""
    detail: str = ""


def capsule_integrity(capsule: Mapping[str, Any]) -> str:
    """ptai's drift check: SHA-256 of the canonical capsule without its own integrity field.
    Not a signature. Anyone can recompute it, so it attests nothing about who made the capsule."""
    body = {key: value for key, value in capsule.items() if key != "integrity_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _need(condition: bool, what: str) -> None:
    if not condition:
        raise OracleOutputInvalid(what)


def _is_int(value: Any) -> bool:
    return type(value) is int


def _optional_text(value: Any) -> bool:
    return value is None or isinstance(value, str)


def validate_result(
    result: Any, *, job: Mapping[str, Any], spec: OracleKindSpec, n: int
) -> RunnerResult:
    """The runner's result, or OracleOutputInvalid naming the first mismatch."""
    _need(isinstance(result, Mapping), "result is not an object")
    _need(result.get("schema") == RESULT_SCHEMA, "unknown result schema")
    ok = result.get("ok")
    _need(isinstance(ok, bool), "ok is not a boolean")
    if not ok:
        _need(set(result) == _RESULT_ERROR_KEYS, "error result keys")
        error, detail = result["error"], result["detail"]
        _need(isinstance(error, str) and 0 < len(error) <= 80, "error name")
        _need(isinstance(detail, str) and len(detail) <= _MAX_DETAIL, "error detail")
        return RunnerResult(ok=False, error=error, detail=detail)

    _need(set(result) == _RESULT_OK_KEYS, "result keys")
    version = result["ptai_version"]
    _need(
        isinstance(version, str) and version == job["expected_ptai_version"], "ptai version"
    )
    receipt, capsule = result["receipt"], result["capsule"]

    _need(isinstance(receipt, Mapping) and set(receipt) == _RECEIPT_KEYS, "receipt keys")
    _need(_is_int(receipt["schema_version"]) and receipt["schema_version"] == 1, "receipt schema")
    _need(receipt["finding_id"] == job["finding"]["id"], "receipt finding_id")
    _need(
        isinstance(receipt["verdict"], str) and receipt["verdict"] in _VERDICTS,
        "receipt verdict",
    )
    _need(_optional_text(receipt["oracle_kind"]), "receipt oracle_kind")
    _need(_optional_text(receipt["created_at"]), "receipt created_at")
    evidence, replay = receipt["evidence"], receipt["replay"]
    _need(isinstance(evidence, Mapping) and set(evidence) == _EVIDENCE_KEYS, "evidence keys")
    _need(
        all(_optional_text(evidence[key]) for key in ("request", "response", "canary", "diff")),
        "evidence text",
    )
    _need(
        isinstance(evidence["artifacts"], list)
        and all(isinstance(item, str) for item in evidence["artifacts"]),
        "evidence artifacts",
    )
    _need(isinstance(replay, Mapping) and set(replay) == _REPLAY_KEYS, "replay keys")
    _need(_optional_text(replay["curl"]) and _optional_text(replay["har"]), "replay text")
    successes, attempts = replay["successes"], replay["attempts"]
    _need(_is_int(successes) and _is_int(attempts), "replay counts")
    _need(attempts == n, "replay attempts")
    _need(0 <= successes <= attempts, "replay successes")
    if receipt["verdict"] == "verified":
        _need(receipt["oracle_kind"] == spec.receipt_kind, "verified oracle_kind")

    _need(isinstance(capsule, Mapping) and set(capsule) == _CAPSULE_KEYS, "capsule keys")
    _need(
        _is_int(capsule["capsule_schema_version"]) and capsule["capsule_schema_version"] == 1,
        "capsule schema",
    )
    _need(capsule["ptai_version"] == version, "capsule ptai version")
    _need(_optional_text(capsule["created_at"]), "capsule created_at")
    _need(capsule["finding"] == job["finding"], "capsule finding")
    _need(capsule["receipt"] == receipt, "capsule receipt")
    _need(capsule["integrity_sha256"] == capsule_integrity(capsule), "capsule integrity")
    return RunnerResult(ok=True, ptai_version=version, receipt=receipt, capsule=capsule)


def _replace(value: Any, old: str, new: str) -> Any:
    if isinstance(value, str):
        return value.replace(old, new)
    if isinstance(value, Mapping):
        return {key: _replace(item, old, new) for key, item in value.items()}
    if isinstance(value, list):
        return [_replace(item, old, new) for item in value]
    return value


def seal(capsule: Mapping[str, Any]) -> dict[str, Any]:
    """The capsule with its integrity value recomputed over its present content."""
    sealed = {key: value for key, value in capsule.items() if key != "integrity_sha256"}
    sealed["integrity_sha256"] = capsule_integrity(sealed)
    return sealed


def portable_capsule(
    capsule: Mapping[str, Any],
    baseline: BaselineRequest,
    gateway_url: str,
    *,
    replayable_without_harness: bool,
) -> dict[str, Any]:
    """A copy a reviewer can hand to `ptai replay`: the gateway address replaced by the real
    origin and the integrity value recomputed. When the harness had to add authentication or
    fill other parameters, the copy says it does not replay on its own."""
    portable = _replace(dict(capsule), gateway_url.rstrip("/"), baseline.origin)
    if not replayable_without_harness:
        portable["replayable_without_harness"] = False
    return seal(portable)
